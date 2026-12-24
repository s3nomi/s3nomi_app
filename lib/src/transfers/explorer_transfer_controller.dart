import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/background_transfer_keepalive.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/s3nomi_error_formatter.dart';

/// Shared view-state adapter passed once to [SingleFileTransferService],
/// [FolderUploadCoordinator], and [FolderDownloadCoordinator].
class ExplorerTransferHost {
  final S3NomiSession Function() getSession;
  final int Function() getBucketSwitchGeneration;
  final String Function() getCurrentPrefix;
  final void Function(String value) setCurrentPrefixRaw;
  final List<String> Function() getSubfolders;
  final bool Function() getFastMode;
  final bool Function() getSyncInProgress;
  final int Function() getMaxWorkers;
  final bool Function() isMounted;
  final bool Function(String bucket, int generation) isSameBucketSession;
  final VoidCallback refreshLocalState;
  final Future<void> Function({bool syncGateway}) loadStateFromRust;
  final Future<void> Function(String normalizedPrefix, String expectedBucket)
  syncRemotePrefixIntoSession;
  final Future<List<ObjectMetadata>> Function(
    String normalizedPrefix,
    String expectedBucket,
  )?
  syncAndCollectRemotePrefixObjects;

  const ExplorerTransferHost({
    required this.getSession,
    required this.getBucketSwitchGeneration,
    required this.getCurrentPrefix,
    required this.setCurrentPrefixRaw,
    required this.getSubfolders,
    required this.getFastMode,
    required this.getSyncInProgress,
    required this.getMaxWorkers,
    required this.isMounted,
    required this.isSameBucketSession,
    required this.refreshLocalState,
    required this.loadStateFromRust,
    required this.syncRemotePrefixIntoSession,
    this.syncAndCollectRemotePrefixObjects,
  });

  S3NomiSession get session => getSession();
  int get bucketSwitchGeneration => getBucketSwitchGeneration();
  String get currentPrefix => getCurrentPrefix();
  List<String> get subfolders => getSubfolders();
  bool get fastMode => getFastMode();
  bool get syncInProgress => getSyncInProgress();
  int get maxWorkers => getMaxWorkers();
}

class _TransferProgressNotifier extends ChangeNotifier {
  bool _isDisposed = false;
  void notify() {
    if (!_isDisposed) notifyListeners();
  }

  @override
  void dispose() {
    _isDisposed = true;
    super.dispose();
  }
}

/// Owns active transfer state, prefix overlap guards, cancellation tokens,
/// ancestor progress updates, and localized completion snackbars/announcements.
class ExplorerTransferController extends ChangeNotifier {
  /// Hard LRU bound on [downloadedTargetDirOwners] (`32.7`): the oldest entries are
  /// evicted first when the map exceeds this size during `reserveDownloadTargetDirectory`.
  static const int maxDownloadedTargetDirOwners = 512;

  final List<UploadingFolderItem> uploadingFolders = <UploadingFolderItem>[];
  final List<DownloadingFolderItem> downloadingFolders =
      <DownloadingFolderItem>[];
  final List<DeletingFolderItem> deletingFolders = <DeletingFolderItem>[];
  final Set<String> scanningFolders = <String>{};
  final Set<String> activeUploadRootPrefixes = <String>{};
  final Set<String> inFlightDownloadKeys = <String>{};
  final Set<String> reservedDownloadTargetDirs = <String>{};
  final Map<String, String> downloadedTargetDirOwners = <String, String>{};
  final Set<String> inFlightObjectDownloadKeys = <String>{};
  final Set<String> inFlightObjectDeleteKeys = <String>{};

  final List<VoidCallback> _activeTransferCancels = <VoidCallback>[];
  final _TransferProgressNotifier _progressNotifier =
      _TransferProgressNotifier();
  final BackgroundTransferKeepalive _keepalive;
  final Set<Object> _activeKeepaliveTokens = <Object>{};
  Object? _sharedKeepaliveLease;
  VoidCallback? _expirationUnsubscribe;
  bool _isDisposed = false;

  ExplorerTransferController({BackgroundTransferKeepalive? keepalive})
    : _keepalive = keepalive ?? BackgroundTransferKeepalive.instance;

  Set<String> _renderedScanning = const <String>{};
  List<UploadingFolderItem> _renderedUploading = const <UploadingFolderItem>[];
  List<String> _renderedUploadingKeys = const <String>[];
  List<DownloadingFolderItem> _renderedDownloading =
      const <DownloadingFolderItem>[];
  List<String> _renderedDownloadingKeys = const <String>[];
  List<DeletingFolderItem> _renderedDeleting = const <DeletingFolderItem>[];
  List<String> _renderedDeletingKeys = const <String>[];

  Listenable get progressListenable => _progressNotifier;

  void registerCancel(VoidCallback cancel) {
    if (!_activeTransferCancels.contains(cancel)) {
      _activeTransferCancels.add(cancel);
    }
  }

  void unregisterCancel(VoidCallback cancel) =>
      _activeTransferCancels.remove(cancel);

  /// Acquires a per-transfer keepalive token backed by the shared
  /// [BackgroundTransferKeepalive] coordinator. Safe across overlapping
  /// transfers, errors, and controller disposal.
  Object acquireTransferKeepalive({String? reason}) {
    final token = Object();
    if (_isDisposed) return token;
    _activeKeepaliveTokens.add(token);
    if (_sharedKeepaliveLease == null) {
      _sharedKeepaliveLease = _keepalive.acquire(reason: reason);
      _expirationUnsubscribe ??= _keepalive.addExpirationListener(
        cancelActiveTransfers,
      );
    }
    return token;
  }

  /// Releases a token returned by [acquireTransferKeepalive] idempotently.
  void releaseTransferKeepalive(Object? token) {
    if (token == null || !_activeKeepaliveTokens.remove(token)) return;
    if (_activeKeepaliveTokens.isEmpty) {
      _releaseSharedKeepaliveIfIdle();
    }
  }

  void _releaseSharedKeepaliveIfIdle() {
    final lease = _sharedKeepaliveLease;
    if (lease == null) return;
    _sharedKeepaliveLease = null;
    _expirationUnsubscribe?.call();
    _expirationUnsubscribe = null;
    unawaited(_keepalive.release(lease));
  }

  /// Executes [action] while keeping a mobile background execution lease alive,
  /// releasing idempotently in `finally` regardless of success, error, or cancel.
  Future<T> runWithBackgroundKeepalive<T>(
    Future<T> Function() action, {
    String? reason,
  }) async {
    final token = acquireTransferKeepalive(reason: reason);
    try {
      return await action();
    } finally {
      releaseTransferKeepalive(token);
    }
  }

  /// Cancels all currently running explorer transfers (for example when iOS
  /// signals background task expiration).
  void cancelActiveTransfers() {
    if (_isDisposed) return;
    abortActiveTransfers(clearLocalDirOwnership: false);
    _progressNotifier.notify();
    notifyListeners();
  }

  void recordRenderedStructure() {
    _renderedScanning = Set<String>.unmodifiable(scanningFolders);
    _renderedUploading = List<UploadingFolderItem>.unmodifiable(
      uploadingFolders,
    );
    _renderedUploadingKeys = List<String>.unmodifiable(
      uploadingFolders.map((u) => u.key),
    );
    _renderedDownloading = List<DownloadingFolderItem>.unmodifiable(
      downloadingFolders,
    );
    _renderedDownloadingKeys = List<String>.unmodifiable(
      downloadingFolders.map((d) => d.key),
    );
    _renderedDeleting = List<DeletingFolderItem>.unmodifiable(deletingFolders);
    _renderedDeletingKeys = List<String>.unmodifiable(
      deletingFolders.map((d) => d.key),
    );
  }

  static bool _sameItems<T>(
    List<T> prev,
    List<String> prevKeys,
    List<T> cur,
    String Function(T) keyOf,
  ) {
    if (prev.length != cur.length || prevKeys.length != cur.length) {
      return false;
    }
    for (int i = 0; i < cur.length; i++) {
      if (!identical(prev[i], cur[i]) || prevKeys[i] != keyOf(cur[i])) {
        return false;
      }
    }
    return true;
  }

  bool hasStructureChanged() =>
      !setEquals(_renderedScanning, scanningFolders) ||
      !_sameItems(
        _renderedUploading,
        _renderedUploadingKeys,
        uploadingFolders,
        (u) => u.key,
      ) ||
      !_sameItems(
        _renderedDownloading,
        _renderedDownloadingKeys,
        downloadingFolders,
        (d) => d.key,
      ) ||
      !_sameItems(
        _renderedDeleting,
        _renderedDeletingKeys,
        deletingFolders,
        (d) => d.key,
      );

  void mutate(VoidCallback fn, {bool forceStructural = false}) {
    fn();
    if (_isDisposed) return;
    _progressNotifier.notify();
    if (forceStructural || hasStructureChanged()) notifyListeners();
  }

  void abortActiveTransfers({required bool clearLocalDirOwnership}) {
    for (final cancel in List<VoidCallback>.from(_activeTransferCancels)) {
      cancel();
    }
    _activeTransferCancels.clear();
    for (final item in uploadingFolders) {
      item.timer?.cancel();
    }
    for (final item in downloadingFolders) {
      item.timer?.cancel();
    }
    uploadingFolders.clear();
    downloadingFolders.clear();
    deletingFolders.clear();
    scanningFolders.clear();
    activeUploadRootPrefixes.clear();
    inFlightDownloadKeys.clear();
    if (clearLocalDirOwnership) {
      reservedDownloadTargetDirs.clear();
      downloadedTargetDirOwners.clear();
    }
    inFlightObjectDownloadKeys.clear();
    inFlightObjectDeleteKeys.clear();
    TransferWorkerPoolLimiter.notifyWaiters();
  }

  bool hasOverlappingUpload(String p) =>
      scanningFolders.any((x) => doTransferPrefixesOverlap(x, p)) ||
      activeUploadRootPrefixes.any((x) => doTransferPrefixesOverlap(x, p)) ||
      uploadingFolders.any((u) => doTransferPrefixesOverlap(u.key, p));

  bool hasOverlappingDownload(String p) =>
      inFlightDownloadKeys.any((x) => doTransferPrefixesOverlap(x, p)) ||
      downloadingFolders.any((d) => doTransferPrefixesOverlap(d.key, p));

  bool hasOverlappingDelete(String p) =>
      deletingFolders.any((d) => doTransferPrefixesOverlap(d.key, p));

  bool hasActiveChildObjectTransfer(String p) =>
      inFlightObjectDownloadKeys.any((k) => doesKeyFallUnderPrefix(k, p)) ||
      inFlightObjectDeleteKeys.any((k) => doesKeyFallUnderPrefix(k, p));

  bool hasAnyOverlappingFolderTransfer(String p) =>
      hasOverlappingUpload(p) ||
      hasOverlappingDownload(p) ||
      hasOverlappingDelete(p) ||
      hasActiveChildObjectTransfer(p);

  bool hasDownloadBlockedByOtherTransfers(String p) =>
      hasOverlappingDownload(p) ||
      hasOverlappingDelete(p) ||
      hasOverlappingUpload(p) ||
      inFlightObjectDeleteKeys.any((k) => doesKeyFallUnderPrefix(k, p));

  bool hasAnyActiveObjectTransfer(String key) {
    final clean = key.replaceAll(RegExp(r'^/+'), '');
    if (clean.isEmpty) return false;
    return inFlightObjectDownloadKeys.contains(clean) ||
        inFlightObjectDeleteKeys.contains(clean) ||
        scanningFolders.any((p) => doesKeyFallUnderPrefix(clean, p)) ||
        activeUploadRootPrefixes.any((p) => doesKeyFallUnderPrefix(clean, p)) ||
        uploadingFolders.any((u) => doesKeyFallUnderPrefix(clean, u.key)) ||
        inFlightDownloadKeys.any((k) => doesKeyFallUnderPrefix(clean, k)) ||
        downloadingFolders.any((d) => doesKeyFallUnderPrefix(clean, d.key)) ||
        deletingFolders.any((d) => doesKeyFallUnderPrefix(clean, d.key));
  }

  /// Pure in-memory `O(1)` true-LRU promotion (`32.12`): re-inserting the key
  /// at the tail of the insertion-ordered [LinkedHashMap] marks it most
  /// recently used. Never touches the filesystem.
  void touchDownloadedTargetDirOwner(String dir) {
    final owner = downloadedTargetDirOwners.remove(dir);
    if (owner != null) {
      downloadedTargetDirOwners[dir] = owner;
    }
  }

  /// Records ownership of a reserved download target directory with true-LRU
  /// promotion and a hard bounded cap (`32.12`): evicts the least-recently-used
  /// `keys.first` while `length >= [maxDownloadedTargetDirOwners]` BEFORE
  /// insertion so the map never exceeds the cap, and zero synchronous
  /// filesystem syscalls run on the UI isolate.
  void recordDownloadedTargetDirOwner(String dir, String ownerKey) {
    downloadedTargetDirOwners.remove(dir);
    while (downloadedTargetDirOwners.length >= maxDownloadedTargetDirOwners) {
      final oldest = downloadedTargetDirOwners.keys.firstOrNull;
      if (oldest == null) break;
      downloadedTargetDirOwners.remove(oldest);
    }
    downloadedTargetDirOwners[dir] = ownerKey;
  }

  String reserveDownloadTargetDirectory({
    required String selectedDirectory,
    required String folderDirName,
    required String ownerKey,
  }) {
    // `32.12`: purely in-memory collision disambiguation — the previous
    // implementation ran up to `512` synchronous `stat()` syscalls
    // (`directoryExistsSync`) on Flutter's UI thread. Ownership staleness is
    // now handled exclusively by the bounded true-LRU eviction in
    // [recordDownloadedTargetDirOwner].
    var target = folderDirName.isNotEmpty
        ? '$selectedDirectory/$folderDirName'
        : selectedDirectory;
    if (folderDirName.isNotEmpty) {
      var counter = 1;
      while (reservedDownloadTargetDirs.contains(target) ||
          (downloadedTargetDirOwners.containsKey(target) &&
              downloadedTargetDirOwners[target] != ownerKey)) {
        target = '$selectedDirectory/$folderDirName ($counter)';
        counter++;
      }
    }
    touchDownloadedTargetDirOwner(target);
    reservedDownloadTargetDirs.add(target);
    return target;
  }

  void _forEachUploadAncestor({
    required String fileKey,
    required int walkStartIndex,
    required Map<String, UploadingFolderItem> folderItemMap,
    required void Function(String prefix, UploadingFolderItem item) onAncestor,
  }) {
    for (
      var slash = fileKey.indexOf('/', walkStartIndex);
      slash != -1;
      slash = fileKey.indexOf('/', slash + 1)
    ) {
      final prefix = fileKey.substring(0, slash + 1);
      final item = folderItemMap[prefix];
      if (item != null) onAncestor(prefix, item);
    }
  }

  void updateUploadAncestorStarting({
    required String fileKey,
    required int walkStartIndex,
    required Map<String, UploadingFolderItem> folderItemMap,
    required String fileNameWithSize,
  }) => _forEachUploadAncestor(
    fileKey: fileKey,
    walkStartIndex: walkStartIndex,
    folderItemMap: folderItemMap,
    onAncestor: (_, item) {
      item.currentFileName = fileNameWithSize;
      if (item.phase != FolderTransferPhase.failed) {
        item.phase = FolderTransferPhase.inProgress;
      }
    },
  );

  bool updateUploadAncestorCompleted({
    required String fileKey,
    required int walkStartIndex,
    required String rootFolderKey,
    required Map<String, UploadingFolderItem> folderItemMap,
    required String datamap,
  }) {
    var retiredSubfolder = false;
    _forEachUploadAncestor(
      fileKey: fileKey,
      walkStartIndex: walkStartIndex,
      folderItemMap: folderItemMap,
      onAncestor: (prefix, item) {
        item.completedFiles++;
        final done = item.completedFiles + item.failedFiles;
        item.progress = item.totalFiles > 0
            ? (done / item.totalFiles).clamp(0.0, 1.0)
            : 1.0;
        item
          ..latestDatamap = datamap
          ..phase = FolderTransferPhase.inProgress
          ..errorDetail = null;
        if (item.key != rootFolderKey && done >= item.totalFiles) {
          uploadingFolders.remove(item);
          folderItemMap.remove(prefix);
          retiredSubfolder = true;
        }
      },
    );
    return retiredSubfolder;
  }

  void updateUploadAncestorFailed({
    required String fileKey,
    required int walkStartIndex,
    required String rootFolderKey,
    required Map<String, UploadingFolderItem> folderItemMap,
    required FolderTransferErrorDetail errorDetail,
  }) => _forEachUploadAncestor(
    fileKey: fileKey,
    walkStartIndex: walkStartIndex,
    folderItemMap: folderItemMap,
    onAncestor: (prefix, item) {
      item
        ..failedFiles = item.failedFiles + 1
        ..phase = FolderTransferPhase.failed
        ..errorDetail = errorDetail;
      final done = item.completedFiles + item.failedFiles;
      item.progress = item.totalFiles > 0
          ? (done / item.totalFiles).clamp(0.0, 1.0)
          : 1.0;
      if (item.key != rootFolderKey && done >= item.totalFiles) {
        uploadingFolders.remove(item);
        folderItemMap.remove(prefix);
      }
    },
  );

  void showPartialFolderUploadSnackbar(
    BuildContext context, {
    required int uploadedCount,
    required int totalCount,
    required int errorCount,
    required Object? lastError,
  }) {
    if (errorCount > 0 && lastError != null) {
      AppDiagnosticLogger.instance.recordOperationalError(
        lastError,
        source: 'folder_upload',
      );
    }
    if (!context.mounted) return;
    final l10n = context.l10n;
    final messenger = ScaffoldMessenger.of(context)..hideCurrentSnackBar();
    messenger.showSnackBar(
      SnackBar(
        key: AppKeys.snackbarFolderUploadPartial,
        duration: const Duration(seconds: 45),
        backgroundColor: Colors.amber.shade900,
        content: SelectableText(
          l10n.partialFolderUploadWarningSnackbar(
            uploadedCount,
            totalCount,
            errorCount,
            S3nomiErrorFormatter.format(lastError, l10n),
          ),
          style: const TextStyle(color: Colors.white),
        ),
        action: SnackBarAction(
          label: l10n.dismissUpper,
          textColor: Colors.white,
          onPressed: () => messenger.hideCurrentSnackBar(),
        ),
      ),
    );
  }

  void showFolderUploadCompletedFeedback(
    BuildContext context, {
    required String baseDirName,
    required int uploadedCount,
    required int errorCount,
    required int totalCount,
    required String cleanPrefix,
    required Object? lastError,
    bool showPartialWarning = true,
  }) {
    if (!context.mounted) return;
    final l10n = context.l10n;
    if (errorCount > 0 && showPartialWarning) {
      showPartialFolderUploadSnackbar(
        context,
        uploadedCount: uploadedCount,
        totalCount: totalCount,
        errorCount: errorCount,
        lastError: lastError,
      );
    } else if (errorCount == 0 && uploadedCount > 0) {
      final label = cleanPrefix.isEmpty ? l10n.rootCrumbLabel : cleanPrefix;
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            content: Text(
              l10n.uploadedFolderIntoPrefixSnackbar(
                baseDirName,
                uploadedCount,
                label,
              ),
            ),
            backgroundColor: Colors.green,
          ),
        );
    }
    if (uploadedCount > 0) {
      AppAccessibility.announce(
        context,
        l10n.uploadedFolderAnnouncement(baseDirName, uploadedCount),
      );
    }
  }

  void showDismissibleErrorSnackbar(
    BuildContext context,
    String message, {
    bool announce = false,
  }) {
    if (!context.mounted) return;
    final l10n = context.l10n;
    final messenger = ScaffoldMessenger.of(context)..hideCurrentSnackBar();
    messenger.showSnackBar(
      SnackBar(
        content: SelectableText(message),
        backgroundColor: Colors.red.shade800,
        duration: const Duration(seconds: 45),
        action: SnackBarAction(
          label: l10n.dismissUpper,
          textColor: Colors.white,
          onPressed: () => messenger.hideCurrentSnackBar(),
        ),
      ),
    );
    if (announce) AppAccessibility.announce(context, message);
  }

  void showFolderPickerUploadError(BuildContext context, Object error) {
    AppDiagnosticLogger.instance.recordOperationalError(
      error,
      source: 'folder_upload',
    );
    if (!context.mounted) return;
    final l10n = context.l10n;
    showDismissibleErrorSnackbar(
      context,
      l10n.folderPickerUploadErrorSnackbar(
        S3nomiErrorFormatter.format(error, l10n),
      ),
      announce: true,
    );
  }

  void completeFolderDownloadWithFeedback(
    BuildContext context, {
    required DownloadingFolderItem downloadItem,
    required String folderDirName,
    required String targetLabel,
    required int downloadedFiles,
    required int failedFiles,
    required Object? lastError,
    S3nomiErrorCode? lastErrorCode,
    required bool Function() isExplorerMounted,
  }) {
    if (!context.mounted) return;
    final l10n = context.l10n;
    mutate(() {
      final totalResolved =
          downloadItem.totalFiles >= downloadedFiles + failedFiles
          ? downloadItem.totalFiles
          : downloadedFiles + failedFiles;
      downloadItem
        ..destinationPath = targetLabel
        ..totalFiles = totalResolved
        ..progress = 1.0
        ..currentFileName = null
        ..completedFiles = downloadedFiles
        ..failedFiles = failedFiles
        ..errorDetail = failedFiles > 0 && lastError != null
            ? FolderTransferErrorDetail(
                error: lastError,
                errorCode: lastErrorCode,
              )
            : null
        ..phase = failedFiles > 0
            ? FolderTransferPhase.failed
            : (downloadedFiles > 0
                  ? FolderTransferPhase.completed
                  : FolderTransferPhase.completedEmpty);
    });

    final messenger = ScaffoldMessenger.of(context)..hideCurrentSnackBar();
    if (downloadedFiles > 0 && failedFiles == 0) {
      final text = downloadedFiles == 1
          ? l10n.downloadedFolderSingleFileSnackbar(folderDirName, targetLabel)
          : l10n.downloadedFolderMultipleFilesSnackbar(
              folderDirName,
              downloadedFiles,
              targetLabel,
            );
      messenger.showSnackBar(
        SnackBar(
          key: AppKeys.snackbarDownloadFolderSuccess,
          content: Text(text),
          backgroundColor: Colors.teal,
          duration: const Duration(seconds: 4),
        ),
      );
      AppAccessibility.announce(
        context,
        l10n.downloadedFolderSuccessAnnouncement(
          folderDirName,
          downloadedFiles,
          targetLabel,
        ),
      );
    } else if (downloadedFiles > 0 && failedFiles > 0) {
      if (lastError != null) {
        AppDiagnosticLogger.instance.recordOperationalError(
          lastError,
          source: 'folder_download',
        );
      }
      final err = S3nomiErrorFormatter.format(
        lastError,
        l10n,
        errorCode: lastErrorCode,
      );
      messenger.showSnackBar(
        SnackBar(
          key: AppKeys.snackbarDownloadFolderWarning,
          content: Text(
            l10n.downloadedFolderWarningSnackbar(
              downloadedFiles,
              targetLabel,
              failedFiles,
              err,
            ),
          ),
          backgroundColor: Colors.orange,
          duration: const Duration(seconds: 6),
        ),
      );
      AppAccessibility.announce(
        context,
        l10n.downloadedFolderWarningAnnouncement(
          downloadedFiles,
          failedFiles,
          targetLabel,
        ),
      );
    } else if (downloadedFiles == 0 && failedFiles > 0) {
      if (lastError != null) {
        AppDiagnosticLogger.instance.recordOperationalError(
          lastError,
          source: 'folder_download',
        );
      }
      final err = S3nomiErrorFormatter.format(
        lastError,
        l10n,
        errorCode: lastErrorCode,
      );
      messenger.showSnackBar(
        SnackBar(
          key: AppKeys.snackbarDownloadFolderFailed,
          content: Text(
            l10n.failedToDownloadFolderSnackbar(folderDirName, err),
          ),
          backgroundColor: Colors.red,
          duration: const Duration(seconds: 6),
        ),
      );
      AppAccessibility.announce(
        context,
        l10n.failedToDownloadFolderAnnouncement(folderDirName, err),
      );
    } else {
      messenger.showSnackBar(
        SnackBar(
          key: AppKeys.snackbarDownloadFolderSuccess,
          content: Text(
            l10n.downloadedEmptyFolderSnackbar(folderDirName, targetLabel),
          ),
          backgroundColor: Colors.teal,
          duration: const Duration(seconds: 4),
        ),
      );
      AppAccessibility.announce(
        context,
        l10n.downloadedEmptyFolderAnnouncement(folderDirName, targetLabel),
      );
    }

    downloadItem.timer?.cancel();
    downloadItem.timer = Timer(const Duration(milliseconds: 2500), () {
      if (_isDisposed || !isExplorerMounted()) {
        downloadingFolders.remove(downloadItem);
        return;
      }
      mutate(() => downloadingFolders.remove(downloadItem));
    });
  }

  void showFolderDownloadErrorFeedback(BuildContext context, Object error) {
    AppDiagnosticLogger.instance.recordOperationalError(
      error,
      source: 'folder_download',
    );
    if (!context.mounted) return;
    final msg = context.l10n.downloadFolderFailedSnackbar(
      S3nomiErrorFormatter.format(error, context.l10n),
    );
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          key: AppKeys.snackbarDownloadFolderFailed,
          content: Text(msg),
          backgroundColor: Colors.red,
        ),
      );
    AppAccessibility.announce(context, msg);
  }

  @override
  void dispose() {
    if (_isDisposed) return;
    _isDisposed = true;
    _activeKeepaliveTokens.clear();
    _releaseSharedKeepaliveIfIdle();
    abortActiveTransfers(clearLocalDirOwnership: true);
    _progressNotifier.dispose();
    super.dispose();
  }
}
