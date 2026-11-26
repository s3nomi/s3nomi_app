import 'dart:async';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/android_saf_bridge.dart';
import '../utils/app_persistence.dart';
import '../utils/apple_storage_bridge.dart';
import '../utils/folder_transfer_workers.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../utils/s3nomi_ffi_validators.dart';
import '../widgets/adaptive/adaptive_action_menu.dart';
import '../widgets/adaptive/adaptive_context.dart';
import 'explorer/explorer_breadcrumbs.dart';
import 'explorer/explorer_catalog_controller.dart';
import 'explorer/explorer_dialogs.dart';
import 'explorer/explorer_drop_handler.dart';
import 'explorer/explorer_focus_registry.dart';
import 'explorer/explorer_item_tiles_and_menus.dart';
import 'explorer/transfer_folder_tiles.dart';
import 'secure_code_view.dart';
import 'upload_dialog.dart';

part 'explorer/explorer_transfer_orchestrator.dart';

typedef BucketExplorerView = StorageExplorerView;

class ExplorerNavigateUpIntent extends Intent {
  const ExplorerNavigateUpIntent();
}

class ExplorerDeleteFocusedIntent extends Intent {
  const ExplorerDeleteFocusedIntent();
}

class ExplorerRefreshIntent extends Intent {
  const ExplorerRefreshIntent();
}

class _ExplorerTransferProgressNotifier extends ChangeNotifier {
  bool _isDisposed = false;

  void notify() {
    if (!_isDisposed) {
      notifyListeners();
    }
  }

  @override
  void dispose() {
    _isDisposed = true;
    super.dispose();
  }
}

class StorageExplorerView extends StatefulWidget {
  final S3NomiSession session;
  final Function(ObjectMetadata item) onInspectDurability;
  final Function({String? filePath, String? title, String? bucket})?
  onOpenCodeVault;
  final Future<String?> Function()? onPickDirectory;
  final DirectoryUploadPoolRunner? directoryUploadPoolRunner;
  final String? selectedBucket;
  final VoidCallback? onBucketsUpdated;
  final bool isActive;

  const StorageExplorerView({
    super.key,
    required this.session,
    required this.onInspectDurability,
    this.onOpenCodeVault,
    this.onPickDirectory,
    this.directoryUploadPoolRunner,
    this.selectedBucket,
    this.onBucketsUpdated,
    this.isActive = true,
  });

  @override
  State<StorageExplorerView> createState() => _StorageExplorerViewState();
}

const int _maxUploadWorkers = 4;

class _StorageExplorerViewState extends State<StorageExplorerView> {
  final ExplorerFocusRegistry _focusRegistry = ExplorerFocusRegistry();
  final ValueNotifier<bool> _isDraggingNotifier = ValueNotifier<bool>(false);
  final _ExplorerTransferProgressNotifier _transferProgressNotifier =
      _ExplorerTransferProgressNotifier();

  late final ExplorerCatalogController _catalog;
  late final ExplorerDropHandler _dropHandler;

  // Active transfer collections (orchestrated in `explorer_transfer_orchestrator.dart`;
  // unified into `ExplorerTransferController` in item 30.16).
  final List<UploadingFolderItem> _uploadingFolders = [];
  final List<DownloadingFolderItem> _downloadingFolders = [];
  final List<DeletingFolderItem> _deletingFolders = [];
  final Set<String> _scanningFolders = {};
  final Set<String> _activeUploadRootPrefixes = {};
  final Set<String> _inFlightDownloadKeys = {};
  final Set<String> _reservedDownloadTargetDirs = {};
  final Map<String, String> _downloadedTargetDirOwners = {};
  final Set<String> _inFlightObjectDownloadKeys = {};
  final Set<String> _inFlightObjectDeleteKeys = {};
  final List<VoidCallback> _activeTransferCancels = [];

  // Last-rendered structural transfer snapshot used to isolate 80-100ms
  // in-place progress ticks onto `_transferProgressNotifier` without calling
  // `setState()` on static breadcrumbs/header/folder/object slivers.
  Set<String> _lastRenderedScanningFolders = const <String>{};
  List<UploadingFolderItem> _lastRenderedUploadingItems =
      const <UploadingFolderItem>[];
  List<String> _lastRenderedUploadingKeys = const <String>[];
  List<DownloadingFolderItem> _lastRenderedDownloadingItems =
      const <DownloadingFolderItem>[];
  List<String> _lastRenderedDownloadingKeys = const <String>[];
  List<DeletingFolderItem> _lastRenderedDeletingItems =
      const <DeletingFolderItem>[];
  List<String> _lastRenderedDeletingKeys = const <String>[];

  int get debugCachedFocusNodeCount => _focusRegistry.cachedNodeCount;

  // Delegated accessors bridging `_ExplorerTransferOrchestrator` to extracted
  // `ExplorerCatalogController` and `ExplorerFocusRegistry`.
  int get _bucketSwitchGeneration => _catalog.bucketSwitchGeneration;
  String get _currentPrefix => _catalog.currentPrefix;
  set _currentPrefix(String value) => _catalog.setCurrentPrefixRaw(value);
  String get _selectedBucket => _catalog.selectedBucket;
  List<String> get _subfolders => _catalog.subfolders;
  bool get _fastMode => _catalog.fastMode;
  bool get _syncInProgress => _catalog.syncInProgress;
  FocusNode get _explorerFocusNode => _focusRegistry.explorerFocusNode;
  FocusNode get _fabUploadFocusNode => _focusRegistry.fabUploadFocusNode;
  FocusNode? get _lastTriggerFocusNode => _focusRegistry.lastTriggerFocusNode;
  set _lastTriggerFocusNode(FocusNode? node) =>
      _focusRegistry.lastTriggerFocusNode = node;

  AppDesignSystem get _activeDesignSystem =>
      AdaptiveShellStyle.resolveDesignSystem(context, session: widget.session);
  AdaptiveShellStyle get _adaptiveStyle =>
      AdaptiveShellStyle.of(context, session: widget.session);
  bool get _isCupertino => _activeDesignSystem == AppDesignSystem.cupertino;
  bool get _isFluent => _activeDesignSystem == AppDesignSystem.fluent;
  int get _effectiveMaxUploadWorkers =>
      kIsWeb ? getEffectiveWebTransferWorkers() : _maxUploadWorkers;

  bool _isSameBucketSession(String bucket, int generation) =>
      mounted && _catalog.isSameBucketGeneration(bucket, generation);

  bool _isDirectChildFile(String fileKey, String prefix) =>
      ExplorerCatalogController.isDirectChildFile(fileKey, prefix);

  void _handleCatalogChanged() {
    if (mounted) {
      setState(() {});
    }
  }

  void _abortActiveViewTransfers({required bool clearLocalDirOwnership}) {
    for (final cancel in List<VoidCallback>.from(_activeTransferCancels)) {
      cancel();
    }
    _activeTransferCancels.clear();
    for (final item in _uploadingFolders) {
      item.timer?.cancel();
    }
    for (final item in _downloadingFolders) {
      item.timer?.cancel();
    }
    _uploadingFolders.clear();
    _downloadingFolders.clear();
    _deletingFolders.clear();
    _scanningFolders.clear();
    _activeUploadRootPrefixes.clear();
    _inFlightDownloadKeys.clear();
    if (clearLocalDirOwnership) {
      _reservedDownloadTargetDirs.clear();
      _downloadedTargetDirOwners.clear();
    }
    _inFlightObjectDownloadKeys.clear();
    _inFlightObjectDeleteKeys.clear();
    TransferWorkerPoolLimiter.notifyWaiters();
  }

  static bool _sameKeyedItems<T>(
    List<T> prevItems,
    List<String> prevKeys,
    List<T> currentItems,
    String Function(T) keyOf,
  ) {
    if (prevItems.length != currentItems.length ||
        prevKeys.length != currentItems.length) {
      return false;
    }
    for (int i = 0; i < currentItems.length; i++) {
      final item = currentItems[i];
      if (!identical(prevItems[i], item) || prevKeys[i] != keyOf(item)) {
        return false;
      }
    }
    return true;
  }

  bool _hasTransferStructureChanged() {
    if (!setEquals(_lastRenderedScanningFolders, _scanningFolders)) {
      return true;
    }
    if (!_sameKeyedItems(
      _lastRenderedUploadingItems,
      _lastRenderedUploadingKeys,
      _uploadingFolders,
      (u) => u.key,
    )) {
      return true;
    }
    if (!_sameKeyedItems(
      _lastRenderedDownloadingItems,
      _lastRenderedDownloadingKeys,
      _downloadingFolders,
      (d) => d.key,
    )) {
      return true;
    }
    if (!_sameKeyedItems(
      _lastRenderedDeletingItems,
      _lastRenderedDeletingKeys,
      _deletingFolders,
      (d) => d.key,
    )) {
      return true;
    }
    return false;
  }

  void _recordRenderedTransferStructure() {
    _lastRenderedScanningFolders = Set<String>.unmodifiable(_scanningFolders);
    _lastRenderedUploadingItems = List<UploadingFolderItem>.unmodifiable(
      _uploadingFolders,
    );
    _lastRenderedUploadingKeys = List<String>.unmodifiable(
      _uploadingFolders.map((u) => u.key),
    );
    _lastRenderedDownloadingItems = List<DownloadingFolderItem>.unmodifiable(
      _downloadingFolders,
    );
    _lastRenderedDownloadingKeys = List<String>.unmodifiable(
      _downloadingFolders.map((d) => d.key),
    );
    _lastRenderedDeletingItems = List<DeletingFolderItem>.unmodifiable(
      _deletingFolders,
    );
    _lastRenderedDeletingKeys = List<String>.unmodifiable(
      _deletingFolders.map((d) => d.key),
    );
  }

  @override
  void initState() {
    super.initState();
    _catalog = ExplorerCatalogController(
      session: widget.session,
      explicitSelectedBucket: widget.selectedBucket,
      onListingUpdated: (subfolders, files) {
        _focusRegistry.pruneStaleNodes(
          subfolders.toSet(),
          files.map((f) => f.key).toSet(),
        );
      },
      onBucketsChanged: () {
        if (widget.onBucketsUpdated != null) {
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (mounted) {
              widget.onBucketsUpdated?.call();
            }
          });
        }
      },
    );
    _catalog.addListener(_handleCatalogChanged);
    _catalog.startDatamapPolling(
      isViewActive: () => mounted && widget.isActive,
      onDatamapsConfirmed: _handleDatamapsConfirmed,
    );

    _dropHandler = ExplorerDropHandler(
      getSession: () => widget.session,
      isMounted: () => mounted,
      isSameBucketSession: _isSameBucketSession,
      uploadDirectoryRecursive: _uploadDirectoryRecursive,
      uploadWebSliceEntriesRecursive: _uploadWebSliceEntriesRecursive,
      uploadFile: _uploadFile,
      uploadBytes: _uploadBytes,
      refreshLocalState: _refreshLocalStateFromRust,
      syncGatewayAfterDrop: () => _loadStateFromRust(syncGateway: true),
    );

    unawaited(_loadStateFromRust(syncGateway: widget.isActive));
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      _focusRegistry.restoreInitialExplorerFocus(
        session: widget.session,
        isActive: widget.isActive,
        activeBucket: _catalog.selectedBucket,
      );
    });
  }

  @override
  void didUpdateWidget(StorageExplorerView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final becameActive = !oldWidget.isActive && widget.isActive;
    if (oldWidget.isActive && !widget.isActive && _isDraggingNotifier.value) {
      _isDraggingNotifier.value = false;
    }

    final sessionChanged = !identical(oldWidget.session, widget.session);
    final nextBucket =
        widget.selectedBucket ??
        (widget.session.isDisposed ? '' : widget.session.currentBucket());
    final allBucketsCleared =
        nextBucket.isEmpty &&
        _catalog.selectedBucket.isNotEmpty &&
        (widget.session.isDisposed || widget.session.listBuckets().isEmpty);
    if (sessionChanged ||
        allBucketsCleared ||
        (nextBucket.isNotEmpty && nextBucket != _catalog.selectedBucket)) {
      _focusRegistry.clearFocusedRowSelection();
      _focusRegistry.pruneStaleNodes(const <String>{}, const <String>{});
      _catalog.resetForSessionOrBucketChange(
        previousSession: oldWidget.session,
        newSession: widget.session,
        explicitSelectedBucket: widget.selectedBucket,
        nextBucket: nextBucket,
        onAbortViewTransfers: () =>
            _abortActiveViewTransfers(clearLocalDirOwnership: false),
      );
      unawaited(_loadStateFromRust(syncGateway: widget.isActive));
    } else {
      _catalog.syncWidgetConfiguration(
        explicitSelectedBucket: widget.selectedBucket,
      );
      if (becameActive) {
        unawaited(
          _loadStateFromRust(
            syncGateway:
                !_catalog.hasCompletedInitialSync && !_catalog.syncInProgress,
          ),
        );
      }
    }

    if (becameActive) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted || !widget.isActive) return;
        _focusRegistry.restorePendingTriggerFocus(
          session: widget.session,
          isActive: widget.isActive,
          activeBucket: _catalog.selectedBucket,
        );
      });
    }
  }

  @override
  void dispose() {
    _catalog.removeListener(_handleCatalogChanged);
    _abortActiveViewTransfers(clearLocalDirOwnership: true);
    _catalog.dispose();
    _transferProgressNotifier.dispose();
    _isDraggingNotifier.dispose();
    _focusRegistry.dispose();
    super.dispose();
  }

  void _handleDatamapsConfirmed(int updated) {
    if (!mounted || !widget.isActive) return;
    final l10n = context.l10n;
    final messenger = ScaffoldMessenger.of(context);
    messenger.hideCurrentSnackBar();
    messenger.showSnackBar(
      SnackBar(
        content: Text(l10n.autonomiConfirmedDatamapsSnackbar(updated)),
        backgroundColor: Colors.teal,
        duration: const Duration(seconds: 3),
      ),
    );
    AppAccessibility.announce(
      context,
      l10n.updatedDatamapsAnnouncement(updated),
    );
  }

  bool _hasOverlappingUpload(String folderPrefix) {
    return _scanningFolders.any(
          (p) => doTransferPrefixesOverlap(p, folderPrefix),
        ) ||
        _activeUploadRootPrefixes.any(
          (p) => doTransferPrefixesOverlap(p, folderPrefix),
        ) ||
        _uploadingFolders.any(
          (u) => doTransferPrefixesOverlap(u.key, folderPrefix),
        );
  }

  bool _hasOverlappingDownload(String folderPrefix) {
    return _inFlightDownloadKeys.any(
          (p) => doTransferPrefixesOverlap(p, folderPrefix),
        ) ||
        _downloadingFolders.any(
          (d) => doTransferPrefixesOverlap(d.key, folderPrefix),
        );
  }

  bool _hasOverlappingDelete(String folderPrefix) {
    return _deletingFolders.any(
      (d) => doTransferPrefixesOverlap(d.key, folderPrefix),
    );
  }

  bool _hasActiveChildObjectTransfer(String folderPrefix) {
    return _inFlightObjectDownloadKeys.any(
          (k) => doesKeyFallUnderPrefix(k, folderPrefix),
        ) ||
        _inFlightObjectDeleteKeys.any(
          (k) => doesKeyFallUnderPrefix(k, folderPrefix),
        );
  }

  bool _hasAnyOverlappingFolderTransfer(String folderPrefix) {
    return _hasOverlappingUpload(folderPrefix) ||
        _hasOverlappingDownload(folderPrefix) ||
        _hasOverlappingDelete(folderPrefix) ||
        _hasActiveChildObjectTransfer(folderPrefix);
  }

  bool _hasAnyActiveObjectTransfer(String key) {
    final cleanKey = key.replaceAll(RegExp(r'^/+'), '');
    if (cleanKey.isEmpty) return false;
    return _inFlightObjectDownloadKeys.contains(cleanKey) ||
        _inFlightObjectDeleteKeys.contains(cleanKey) ||
        _scanningFolders.any((p) => doesKeyFallUnderPrefix(cleanKey, p)) ||
        _activeUploadRootPrefixes.any(
          (p) => doesKeyFallUnderPrefix(cleanKey, p),
        ) ||
        _uploadingFolders.any((u) => doesKeyFallUnderPrefix(cleanKey, u.key)) ||
        _inFlightDownloadKeys.any((k) => doesKeyFallUnderPrefix(cleanKey, k)) ||
        _downloadingFolders.any(
          (d) => doesKeyFallUnderPrefix(cleanKey, d.key),
        ) ||
        _deletingFolders.any((d) => doesKeyFallUnderPrefix(cleanKey, d.key));
  }

  void _refreshLocalStateFromRust() {
    _catalog.refreshLocalStateFromRust();
  }

  Future<void> _loadStateFromRust({
    bool syncGateway = true,
    bool showSyncErrorSnackBar = false,
  }) {
    return _catalog.loadStateFromRust(
      syncGateway: syncGateway,
      showSyncErrorSnackBar: showSyncErrorSnackBar,
      formatSyncError: (err) => mounted
          ? S3nomiErrorFormatter.format(err, context.l10n, singleLine: true)
          : S3nomiErrorFormatter.cleanMessage(err),
      onSyncError: (cleanErr, {required changed, required showSnackBar}) {
        if (!mounted) return;
        if (changed || showSnackBar) {
          AppAccessibility.announce(
            context,
            context.l10n.gatewaySyncFailedMessage(cleanErr),
          );
        }
        if (showSnackBar) {
          final messenger = ScaffoldMessenger.maybeOf(context);
          messenger?.clearSnackBars();
          messenger?.showSnackBar(
            SnackBar(
              key: AppKeys.snackbarGatewaySyncError,
              content: Text(
                context.l10n.gatewaySyncFailedMessage(cleanErr),
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
              backgroundColor: Colors.red.shade800,
            ),
          );
        }
      },
    );
  }

  Future<void> _syncRemotePrefixIntoSession(
    String normalizedPrefix,
    String expectedBucket,
  ) {
    return _catalog.syncRemotePrefixIntoSession(
      normalizedPrefix,
      expectedBucket,
      shouldContinue: () => mounted,
    );
  }

  void _navigateIntoFolder(String folder) {
    if (_hasOverlappingDelete(folder)) return;
    _focusRegistry.clearFocusedRowSelection();
    _catalog.navigateToPrefix(folder);
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.navigatedIntoFolderAnnouncement(folder),
      );
      if (widget.isActive) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    }
  }

  void _navigateUp() {
    if (_catalog.currentPrefix.isEmpty) return;
    _focusRegistry.clearFocusedRowSelection();
    final parentPrefix = _catalog.navigateUp();
    if (parentPrefix == null) return;
    if (mounted) {
      final l10n = context.l10n;
      AppAccessibility.announce(
        context,
        parentPrefix.isEmpty
            ? l10n.navigatedUpToRootAnnouncement
            : l10n.navigatedUpToPrefixAnnouncement(parentPrefix),
      );
      if (widget.isActive) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    }
  }

  void _navigateToPrefix(String prefix) {
    _focusRegistry.clearFocusedRowSelection();
    _catalog.navigateToPrefix(prefix);
    if (mounted) {
      final l10n = context.l10n;
      AppAccessibility.announce(
        context,
        prefix.isEmpty
            ? l10n.navigatedToBucketRootAnnouncement
            : l10n.navigatedToPrefixAnnouncement(prefix),
      );
      if (widget.isActive) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    }
  }

  void _openSecureCodeVault({String? filePath, String? title, String? bucket}) {
    ScaffoldMessenger.maybeOf(context)?.clearSnackBars();
    final targetBucket = bucket ?? widget.session.currentBucket();
    if (widget.onOpenCodeVault != null) {
      widget.onOpenCodeVault!(
        filePath: filePath,
        title: title,
        bucket: targetBucket,
      );
      return;
    }
    unawaited(
      Navigator.of(context)
          .push(
            MaterialPageRoute(
              builder: (ctx) => SecureCodeView(
                session: widget.session,
                initialFilePath: filePath,
                customTitle: title,
                initialBucket: targetBucket,
                onBack: () => Navigator.of(ctx).pop(),
              ),
            ),
          )
          .whenComplete(() {
            if (mounted) {
              _focusRegistry.restorePendingTriggerFocus(
                session: widget.session,
                isActive: widget.isActive,
                activeBucket: _catalog.selectedBucket,
              );
            }
          }),
    );
  }

  void _previewObjectSecureDrm(ObjectMetadata item) {
    _openSecureCodeVault(
      filePath: item.key,
      title: context.l10n.drmSecurePreviewTitle(item.key),
      bucket: widget.session.currentBucket(),
    );
  }

  void _showNewFolderDialog() {
    _focusRegistry.lastTriggerFocusNode = _focusRegistry.newFolderFocusNode;
    unawaited(
      showExplorerNewFolderDialog(
        context: context,
        isCupertino: _isCupertino,
        isFluent: _isFluent,
        currentPrefix: _catalog.currentPrefix,
        returnFocusNode: _focusRegistry.newFolderFocusNode,
        onFolderConfirmed: (fullPath) =>
            unawaited(_startSyncFolderUpload(fullPath)),
      ),
    );
  }

  void _setFastMode(bool enabled) {
    _catalog.setFastMode(enabled);
    unawaited(
      AppPersistenceService.instance.persistUiPreferencesFromSession(
        widget.session,
      ),
    );
    if (mounted) {
      AppAccessibility.announce(
        context,
        enabled
            ? context.l10n.fastModeEnabledAnnouncement
            : context.l10n.syncModeEnabledAnnouncement,
      );
    }
  }

  bool _isEditingText() {
    final primary = FocusManager.instance.primaryFocus;
    final ctx = primary?.context;
    if (ctx == null) return false;
    if (ctx.widget is EditableText) return true;
    return ctx.findAncestorWidgetOfExactType<EditableText>() != null;
  }

  void _handleRefresh() {
    unawaited(
      _loadStateFromRust(syncGateway: true, showSyncErrorSnackBar: true),
    );
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.storageObjectsRefreshedAnnouncement,
      );
    }
  }

  void _handleDeleteShortcut() {
    if (_isEditingText()) return;

    final targetObjectKey = _focusRegistry.resolveFocusedObjectKey();
    if (targetObjectKey != null) {
      final files = _catalog.files;
      final idx = files.indexWhere((f) => f.key == targetObjectKey);
      if (idx >= 0) {
        final item = files[idx];
        unawaited(
          _promptAndDeleteObject(
            item,
            returnFocusNode: _focusRegistry.returnFocusForObject(item.key),
          ),
        );
        return;
      }
    }

    final targetFolder = _focusRegistry.resolveFocusedFolderPrefix();
    if (targetFolder != null && _catalog.subfolders.contains(targetFolder)) {
      unawaited(
        _promptAndDeleteFolder(
          targetFolder,
          returnFocusNode: _focusRegistry.returnFocusForFolder(targetFolder),
        ),
      );
    }
  }

  Future<void> _handleFolderContextMenu(
    BuildContext menuContext,
    Offset globalPosition,
    String folder,
    FocusNode returnFocusNode,
  ) async {
    _focusRegistry.lastTriggerFocusNode = returnFocusNode;
    final selected = await showExplorerFolderContextMenu(
      context: menuContext,
      globalPosition: globalPosition,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
    );
    if (!mounted) return;
    if (selected == null) {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      return;
    }
    switch (selected) {
      case ExplorerFolderMenuAction.open:
        _navigateIntoFolder(folder);
      case ExplorerFolderMenuAction.download:
        await _downloadFolder(folder);
        if (mounted) {
          AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
        }
      case ExplorerFolderMenuAction.delete:
        await _promptAndDeleteFolder(folder, returnFocusNode: returnFocusNode);
    }
  }

  Future<void> _handleFileContextMenu(
    BuildContext menuContext,
    Offset globalPosition,
    ObjectMetadata item,
    FocusNode returnFocusNode,
  ) async {
    _focusRegistry.lastTriggerFocusNode = returnFocusNode;
    final selected = await showExplorerFileContextMenu(
      context: menuContext,
      globalPosition: globalPosition,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
    );
    if (!mounted) return;
    if (selected == null) {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      return;
    }
    switch (selected) {
      case ExplorerFileMenuAction.download:
        await _downloadObject(item.key);
        if (mounted) {
          AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
        }
      case ExplorerFileMenuAction.preview:
        AppAccessibility.recordTriggerFocus(returnFocusNode);
        ExplorerFocusRegistry.recordPendingObjectRestore(
          widget.session,
          item.key,
          bucket: _catalog.selectedBucket,
        );
        _previewObjectSecureDrm(item);
      case ExplorerFileMenuAction.inspect:
        AppAccessibility.recordTriggerFocus(returnFocusNode);
        ExplorerFocusRegistry.recordPendingObjectRestore(
          widget.session,
          item.key,
          bucket: _catalog.selectedBucket,
        );
        widget.onInspectDurability(item);
      case ExplorerFileMenuAction.delete:
        await _promptAndDeleteObject(item, returnFocusNode: returnFocusNode);
    }
  }

  Future<void> _promptAndDeleteFolder(
    String folder, {
    FocusNode? returnFocusNode,
  }) async {
    final normalizedPrefix = s3NormalizeFolderPrefix(folder);
    if (normalizedPrefix.isEmpty) return;
    if (_hasAnyOverlappingFolderTransfer(normalizedPrefix)) {
      if (mounted) {
        AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      }
      return;
    }
    final initialBucket = widget.session.currentBucket();
    final confirmed = await _confirmDeleteFolderDialog(
      folder,
      returnFocusNode: returnFocusNode,
    );
    if (!mounted || widget.session.currentBucket() != initialBucket) return;
    if (confirmed) {
      _focusRegistry.clearFocusedFolderIfEquals(folder);
      await _deleteFolder(folder);
      if (mounted) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    } else {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
    }
  }

  Future<void> _promptAndDeleteObject(
    ObjectMetadata item, {
    FocusNode? returnFocusNode,
  }) async {
    if (_hasAnyActiveObjectTransfer(item.key)) {
      if (mounted) {
        AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      }
      return;
    }
    final initialBucket = widget.session.currentBucket();
    final confirmed = await _confirmDeleteFileDialog(
      item.key,
      returnFocusNode: returnFocusNode,
    );
    if (!mounted || widget.session.currentBucket() != initialBucket) return;
    if (confirmed) {
      _focusRegistry.clearFocusedObjectIfEquals(item.key);
      await _deleteObject(item.key, bucket: initialBucket);
      if (mounted) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    } else {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
    }
  }

  void _updateExplorerState(VoidCallback fn) {
    final prevPrefix = _catalog.currentPrefix;
    fn();
    if (!mounted) return;
    _transferProgressNotifier.notify();
    if (_catalog.currentPrefix != prevPrefix ||
        _hasTransferStructureChanged()) {
      setState(() {});
    }
  }

  @override
  Widget build(BuildContext context) {
    _recordRenderedTransferStructure();

    final screenWidth = MediaQuery.of(context).size.width;
    final screenMode = widget.session.isDisposed
        ? (screenWidth >= 800
              ? AppScreenMode.desktopTablet
              : AppScreenMode.compactMobile)
        : widget.session.resolveScreenLayout(widthDp: screenWidth);
    final isDesktop = screenMode == AppScreenMode.desktopTablet;
    final adaptiveStyle = _adaptiveStyle;
    final isCupertino = adaptiveStyle.isCupertino;
    final isFluent = adaptiveStyle.isFluent;
    final currentPrefix = _catalog.currentPrefix;
    final selectedBucket = _catalog.selectedBucket;
    final subfolders = _catalog.subfolders;
    final files = _catalog.files;
    final gatewaySyncError = _catalog.gatewaySyncError;

    Widget buildScrollableExplorerContents(
      BuildContext context,
      BoxConstraints outerConstraints,
    ) {
      final maxContentWidth = isDesktop ? 1000.0 : 700.0;
      final innerWidth = outerConstraints.maxWidth.isFinite
          ? (outerConstraints.maxWidth - 4.0).clamp(0.0, double.infinity)
          : maxContentWidth + 48.0;
      final availableWidth = (innerWidth - 48.0).clamp(0.0, double.infinity);
      final extraHorizontal = (availableWidth - maxContentWidth).clamp(
        0.0,
        double.infinity,
      );
      final horizontalPadding = 24.0 + extraHorizontal / 2.0;

      final l10n = context.l10n;
      final uploadingKeySet = _uploadingFolders.map((u) => u.key).toSet();
      final downloadingKeySet = _downloadingFolders.map((d) => d.key).toSet();
      final deletingKeySet = _deletingFolders.map((d) => d.key).toSet();
      final normalizedCurrentPrefix = s3NormalizeFolderPrefix(currentPrefix);

      final visibleScanningFolders = _scanningFolders
          .where(
            (k) => ExplorerCatalogController.isDirectChildFolder(
              k,
              normalizedCurrentPrefix,
            ),
          )
          .map((k) {
            final cleanK = s3NormalizeFolderPrefix(k);
            final rel = cleanK.substring(normalizedCurrentPrefix.length);
            return rel.endsWith('/') ? rel.substring(0, rel.length - 1) : rel;
          })
          .toList(growable: false);

      final visibleUploadingFolders = _uploadingFolders
          .where(
            (u) => ExplorerCatalogController.isDirectChildFolder(
              u.key,
              normalizedCurrentPrefix,
            ),
          )
          .toList(growable: false);

      final visibleDownloadingFolders = _downloadingFolders
          .where(
            (d) =>
                ExplorerCatalogController.isDirectChildFolder(
                  d.key,
                  normalizedCurrentPrefix,
                ) ||
                (normalizedCurrentPrefix.isNotEmpty &&
                    s3NormalizeFolderPrefix(d.key) == normalizedCurrentPrefix),
          )
          .toList(growable: false);

      final visibleDeletingFolders = _deletingFolders
          .where(
            (d) =>
                ExplorerCatalogController.isDirectChildFolder(
                  d.key,
                  normalizedCurrentPrefix,
                ) ||
                (normalizedCurrentPrefix.isNotEmpty &&
                    s3NormalizeFolderPrefix(d.key) == normalizedCurrentPrefix),
          )
          .toList(growable: false);

      final visibleSubfolders = subfolders
          .where(
            (f) =>
                !_scanningFolders.contains(f) &&
                !uploadingKeySet.contains(f) &&
                !downloadingKeySet.contains(f) &&
                !deletingKeySet.contains(f),
          )
          .toList(growable: false);

      final directChildDownloadingCount = _downloadingFolders
          .where(
            (d) => ExplorerCatalogController.isDirectChildFolder(
              d.key,
              currentPrefix,
            ),
          )
          .length;
      final directChildDeletingCount = _deletingFolders
          .where(
            (d) => ExplorerCatalogController.isDirectChildFolder(
              d.key,
              currentPrefix,
            ),
          )
          .length;
      final totalFolderCount =
          visibleSubfolders.length +
          visibleScanningFolders.length +
          visibleUploadingFolders.length +
          directChildDownloadingCount +
          directChildDeletingCount;

      final hasTransferTiles =
          visibleScanningFolders.isNotEmpty ||
          visibleUploadingFolders.isNotEmpty ||
          visibleDownloadingFolders.isNotEmpty ||
          visibleDeletingFolders.isNotEmpty;
      final hasFoldersOrTransferTiles =
          hasTransferTiles || visibleSubfolders.isNotEmpty;
      final isEmpty = !hasFoldersOrTransferTiles && files.isEmpty;

      final subfolderIndexByKey = <String, int>{
        for (int i = 0; i < visibleSubfolders.length; i++)
          AppKeys.subfolderItemValue(visibleSubfolders[i]): i,
      };
      final fileIndexByKey = <String, int>{
        for (int i = 0; i < files.length; i++)
          AppKeys.fileItemValue(files[i].key): i,
      };

      final scrollView = CustomScrollView(
        key: AppKeys.viewBucketExplorer,
        slivers: [
          SliverPadding(
            padding: EdgeInsets.fromLTRB(
              horizontalPadding,
              8,
              horizontalPadding,
              (!hasTransferTiles && visibleSubfolders.isEmpty && files.isEmpty)
                  ? 100
                  : 0,
            ),
            sliver: SliverToBoxAdapter(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  ExplorerHeaderToolbar(
                    selectedBucket: selectedBucket,
                    currentPrefix: currentPrefix,
                    totalFolderCount: totalFolderCount,
                    fileCount: files.length,
                    availableWidth: availableWidth,
                    fastMode: _catalog.fastMode,
                    adaptiveStyle: adaptiveStyle,
                    fastModeFocusNode: _focusRegistry.fastModeFocusNode,
                    refreshButtonFocusNode:
                        _focusRegistry.refreshButtonFocusNode,
                    onFastModeChanged: _setFastMode,
                    onRefresh: _handleRefresh,
                  ),
                  const Divider(),
                  if (gatewaySyncError != null)
                    ExplorerGatewaySyncErrorBanner(
                      syncError: gatewaySyncError,
                      adaptiveStyle: adaptiveStyle,
                      onRetry: () => _loadStateFromRust(
                        syncGateway: true,
                        showSyncErrorSnackBar: true,
                      ),
                      onDismiss: _catalog.dismissGatewaySyncError,
                    ),
                  if (isEmpty)
                    Padding(
                      padding: const EdgeInsets.all(32.0),
                      child: Center(child: Text(l10n.emptyFolderMessage)),
                    ),
                ],
              ),
            ),
          ),
          if (hasTransferTiles)
            SliverPadding(
              padding: EdgeInsets.fromLTRB(
                horizontalPadding,
                0,
                horizontalPadding,
                (visibleSubfolders.isEmpty && files.isEmpty) ? 100 : 0,
              ),
              sliver: SliverToBoxAdapter(
                child: ListenableBuilder(
                  listenable: _transferProgressNotifier,
                  builder: (context, _) {
                    return Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        for (final scanningName in visibleScanningFolders) ...[
                          ScanningFolderTile(
                            folderName: scanningName,
                            isCupertino: isCupertino,
                            isFluent: isFluent,
                          ),
                          const SizedBox(height: 6),
                        ],
                        for (
                          int idx = 0;
                          idx < visibleUploadingFolders.length;
                          idx++
                        ) ...[
                          UploadingFolderTile(
                            item: visibleUploadingFolders[idx],
                            currentPrefix: currentPrefix,
                            isCupertino: isCupertino,
                            isFluent: isFluent,
                            onTap: () => _navigateIntoFolder(
                              visibleUploadingFolders[idx].key,
                            ),
                            indicatorKey: idx == 0
                                ? AppKeys.progressSyncUpload
                                : AppKeys.folderSyncUploadProgress(
                                    visibleUploadingFolders[idx].key,
                                  ),
                          ),
                          const SizedBox(height: 6),
                        ],
                        for (final downloading
                            in visibleDownloadingFolders) ...[
                          DownloadingFolderTile(
                            item: downloading,
                            currentPrefix: currentPrefix,
                            isCupertino: isCupertino,
                            isFluent: isFluent,
                            onTap: downloading.key == currentPrefix
                                ? null
                                : () => _navigateIntoFolder(downloading.key),
                          ),
                          const SizedBox(height: 6),
                        ],
                        for (final deleting in visibleDeletingFolders) ...[
                          DeletingFolderTile(
                            item: deleting,
                            currentPrefix: currentPrefix,
                            isCupertino: isCupertino,
                            isFluent: isFluent,
                          ),
                          const SizedBox(height: 6),
                        ],
                      ],
                    );
                  },
                ),
              ),
            ),
          if (visibleSubfolders.isNotEmpty)
            SliverPadding(
              padding: EdgeInsets.fromLTRB(
                horizontalPadding,
                0,
                horizontalPadding,
                files.isEmpty ? 100 : 0,
              ),
              sliver: SliverList.builder(
                itemCount: visibleSubfolders.length,
                findChildIndexCallback: (Key key) {
                  if (key is ValueKey<String>) {
                    return subfolderIndexByKey[key.value];
                  }
                  return null;
                },
                itemBuilder: (context, idx) {
                  final folder = visibleSubfolders[idx];
                  final showDivider = idx > 0 || hasTransferTiles;
                  return Column(
                    key: AppKeys.subfolderItem(folder),
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (showDivider) const Divider(height: 1),
                      ExplorerFolderRow(
                        index: idx,
                        folder: folder,
                        currentPrefix: currentPrefix,
                        adaptiveStyle: adaptiveStyle,
                        scopeFocusNode: _focusRegistry.nodeFor(
                          ExplorerFocusSlot.folderScope,
                          folder,
                        ),
                        tileFocusNode: _focusRegistry.nodeFor(
                          ExplorerFocusSlot.folderTile,
                          folder,
                        ),
                        optionsFocusNode: _focusRegistry.nodeFor(
                          ExplorerFocusSlot.folderOptions,
                          folder,
                        ),
                        onOpenFolder: _navigateIntoFolder,
                        onShowContextMenu:
                            (menuContext, globalPos, returnNode) => unawaited(
                              _handleFolderContextMenu(
                                menuContext,
                                globalPos,
                                folder,
                                returnNode,
                              ),
                            ),
                      ),
                    ],
                  );
                },
              ),
            ),
          if (hasFoldersOrTransferTiles && files.isNotEmpty)
            SliverPadding(
              padding: EdgeInsets.symmetric(horizontal: horizontalPadding),
              sliver: const SliverToBoxAdapter(
                child: Divider(height: 8, thickness: 1),
              ),
            ),
          if (files.isNotEmpty)
            SliverPadding(
              padding: EdgeInsets.fromLTRB(
                horizontalPadding,
                0,
                horizontalPadding,
                100,
              ),
              sliver: SliverList.builder(
                itemCount: files.length,
                findChildIndexCallback: (Key key) {
                  if (key is ValueKey<String>) {
                    return fileIndexByKey[key.value];
                  }
                  return null;
                },
                itemBuilder: (context, idx) {
                  final item = files[idx];
                  final showDivider = idx > 0;
                  return Column(
                    key: AppKeys.fileItem(item.key),
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (showDivider) const Divider(height: 1),
                      ExplorerObjectRow(
                        index: idx,
                        item: item,
                        currentPrefix: currentPrefix,
                        adaptiveStyle: adaptiveStyle,
                        scopeFocusNode: _focusRegistry.nodeFor(
                          ExplorerFocusSlot.objectScope,
                          item.key,
                        ),
                        tileFocusNode: _focusRegistry.nodeFor(
                          ExplorerFocusSlot.objectTile,
                          item.key,
                        ),
                        optionsFocusNode: _focusRegistry.nodeFor(
                          ExplorerFocusSlot.objectOptions,
                          item.key,
                        ),
                        onSelectTile: () =>
                            _focusRegistry.markObjectFocused(item.key),
                        onShowContextMenu:
                            (menuContext, globalPos, returnNode) => unawaited(
                              _handleFileContextMenu(
                                menuContext,
                                globalPos,
                                item,
                                returnNode,
                              ),
                            ),
                      ),
                    ],
                  );
                },
              ),
            ),
        ],
      );
      return Expanded(child: scrollView);
    }

    return ExcludeFocus(
      excluding: !widget.isActive,
      child: Shortcuts(
        shortcuts: <ShortcutActivator, Intent>{
          const SingleActivator(LogicalKeyboardKey.backspace):
              const ExplorerNavigateUpIntent(),
          const SingleActivator(LogicalKeyboardKey.arrowUp, alt: true):
              const ExplorerNavigateUpIntent(),
          const SingleActivator(LogicalKeyboardKey.delete):
              const ExplorerDeleteFocusedIntent(),
          const SingleActivator(LogicalKeyboardKey.f5):
              const ExplorerRefreshIntent(),
          const SingleActivator(LogicalKeyboardKey.keyR, control: true):
              const ExplorerRefreshIntent(),
        },
        child: Actions(
          actions: <Type, Action<Intent>>{
            ExplorerNavigateUpIntent: CallbackAction<ExplorerNavigateUpIntent>(
              onInvoke: (_) {
                if (!_isEditingText()) {
                  _navigateUp();
                }
                return null;
              },
            ),
            ExplorerDeleteFocusedIntent:
                CallbackAction<ExplorerDeleteFocusedIntent>(
                  onInvoke: (_) {
                    _handleDeleteShortcut();
                    return null;
                  },
                ),
            ExplorerRefreshIntent: CallbackAction<ExplorerRefreshIntent>(
              onInvoke: (_) {
                if (!_isEditingText()) {
                  _handleRefresh();
                }
                return null;
              },
            ),
          },
          child: Focus(
            key: AppKeys.focusStorageExplorer,
            focusNode: _explorerFocusNode,
            autofocus: widget.isActive,
            child: Scaffold(
              key: AppKeys.viewStorageExplorer,
              backgroundColor: isCupertino
                  ? cupertino.CupertinoColors.systemGroupedBackground
                        .resolveFrom(context)
                  : (isFluent
                        ? fluent.FluentTheme.maybeOf(context)
                              ?.scaffoldBackgroundColor
                        : null),
              floatingActionButton: ExplorerUploadFab(
                selectedBucket: selectedBucket,
                focusNode: _fabUploadFocusNode,
                onPressed: _openUploadPickerMenu,
                isCupertino: isCupertino,
                isFluent: isFluent,
              ),
              body: DropTarget(
                enable: widget.isActive,
                onDragEntered: (_) {
                  if (!widget.isActive) return;
                  _isDraggingNotifier.value = true;
                },
                onDragExited: (_) {
                  if (_isDraggingNotifier.value) {
                    _isDraggingNotifier.value = false;
                  }
                },
                onDragDone: (detail) {
                  if (_isDraggingNotifier.value) {
                    _isDraggingNotifier.value = false;
                  }
                  unawaited(
                    _dropHandler.handleDropDone(
                      context: context,
                      detail: detail,
                      isActive: widget.isActive,
                      initialBucket: widget.session.isDisposed
                          ? ''
                          : widget.session.currentBucket(),
                      initialBucketGen: _catalog.bucketSwitchGeneration,
                      initialPrefix: _catalog.currentPrefix,
                      fastMode: _catalog.fastMode,
                    ),
                  );
                },
                child: LayoutBuilder(
                  builder: (context, outerConstraints) {
                    final scrollableExplorerContents =
                        buildScrollableExplorerContents(
                          context,
                          outerConstraints,
                        );
                    final breadcrumbBar = ExplorerBreadcrumbBar(
                      currentPrefix: currentPrefix,
                      selectedBucket: selectedBucket,
                      isCupertino: isCupertino,
                      isFluent: isFluent,
                      onNavigateUp: _navigateUp,
                      onNavigateToPrefix: _navigateToPrefix,
                      onNewFolder: _showNewFolderDialog,
                      upButtonFocusNode: _focusRegistry.upButtonFocusNode,
                      newFolderFocusNode: _focusRegistry.newFolderFocusNode,
                    );
                    return ValueListenableBuilder<bool>(
                      valueListenable: _isDraggingNotifier,
                      child: scrollableExplorerContents,
                      builder: (context, isDragging, contentsChild) {
                        final colorScheme = Theme.of(context).colorScheme;
                        return AnimatedContainer(
                          duration: const Duration(milliseconds: 200),
                          decoration: BoxDecoration(
                            border: Border.all(
                              color: isDragging
                                  ? colorScheme.primary
                                  : Colors.transparent,
                              width: 2.0,
                            ),
                            color: isDragging
                                ? colorScheme.primaryContainer.withAlpha(40)
                                : Colors.transparent,
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              Padding(
                                padding: const EdgeInsets.fromLTRB(
                                  24,
                                  20,
                                  24,
                                  8,
                                ),
                                child: Center(
                                  child: ConstrainedBox(
                                    constraints: BoxConstraints(
                                      maxWidth: isDesktop ? 1000 : 700,
                                    ),
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.stretch,
                                      children: [
                                        if (isDragging)
                                          ExplorerDropHoverBanner(
                                            currentPrefix: currentPrefix,
                                          ),
                                        breadcrumbBar,
                                      ],
                                    ),
                                  ),
                                ),
                              ),
                              contentsChild!,
                            ],
                          ),
                        );
                      },
                    );
                  },
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
