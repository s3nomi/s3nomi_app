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
import '../transfers/explorer_transfer_controller.dart';
import '../transfers/folder_download_coordinator.dart';
import '../transfers/folder_upload_coordinator.dart';
import '../transfers/single_file_transfer_service.dart';
import '../transfers/worker_batch_runner.dart' show nextTransferGroupId;
import '../utils/accessibility.dart';
import '../utils/android_saf_bridge.dart';
import '../utils/app_persistence.dart';
import '../utils/apple_storage_bridge.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../utils/s3nomi_ffi_validators.dart';
import '../widgets/adaptive/adaptive_action_menu.dart';
import '../widgets/adaptive/adaptive_context.dart';
import '../widgets/maintenance_window_banner.dart';
import 'explorer/explorer_breadcrumbs.dart';
import 'explorer/explorer_catalog_controller.dart';
import 'explorer/explorer_dialogs.dart';
import 'explorer/explorer_drop_handler.dart';
import 'explorer/explorer_focus_registry.dart';
import 'explorer/explorer_item_tiles_and_menus.dart';
import 'explorer/explorer_notices_and_rescue.dart';
import 'explorer/transfer_folder_tiles.dart';
import 'upload_dialog.dart';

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

class StorageExplorerView extends StatefulWidget {
  final S3NomiSession session;
  final Function(ObjectMetadata item) onInspectDurability;
  final Future<String?> Function()? onPickDirectory;
  final DirectoryUploadPoolRunner? directoryUploadPoolRunner;
  final String? selectedBucket;
  final VoidCallback? onBucketsUpdated;
  final VoidCallback? onExitOfflineRecovery;
  final VoidCallback? onRequireUnlock;
  final bool isActive;

  /// Optional test hook overriding the save-location picker when triggering
  /// manifest backup from the scheduled maintenance banner.
  @visibleForTesting
  static Future<String?> Function({
    required String dialogTitle,
    required String fileName,
  })?
  debugSaveMaintenanceManifestPathPicker;

  const StorageExplorerView({
    super.key,
    required this.session,
    required this.onInspectDurability,
    this.onPickDirectory,
    this.directoryUploadPoolRunner,
    this.selectedBucket,
    this.onBucketsUpdated,
    this.onExitOfflineRecovery,
    this.onRequireUnlock,
    this.isActive = true,
  });

  @override
  State<StorageExplorerView> createState() => _StorageExplorerViewState();
}

const int _maxUploadWorkers = 4;

class _AbortedBySessionChangeException implements Exception {
  const _AbortedBySessionChangeException();
}

class _StorageExplorerViewState extends State<StorageExplorerView> {
  final ExplorerFocusRegistry _focusRegistry = ExplorerFocusRegistry();
  final ValueNotifier<bool> _isDraggingNotifier = ValueNotifier<bool>(false);
  final ExplorerTransferController _transfers = ExplorerTransferController();

  late final ExplorerCatalogController _catalog;
  late final SingleFileTransferService _singleFileTransfers;
  late final FolderUploadCoordinator _folderUploads;
  late final FolderDownloadCoordinator _folderDownloads;
  late final ExplorerDropHandler _dropHandler;
  bool _isRescuingLapsedSubscription = false;
  bool _isBackingUpMaintenanceManifest = false;
  MaintenanceWindowStatus? _maintenanceWindow;
  int _maintenanceProbeGeneration = 0;
  int? _dismissedPendingNoticesAtCount;

  int get debugCachedFocusNodeCount => _focusRegistry.cachedNodeCount;
  bool get debugHasCompletedInitialSync => _catalog.hasCompletedInitialSync;
  bool get debugSyncInProgress => _catalog.syncInProgress;

  FocusNode get _explorerFocusNode => _focusRegistry.explorerFocusNode;
  FocusNode get _fabUploadFocusNode => _focusRegistry.fabUploadFocusNode;

  AppDesignSystem get _activeDesignSystem =>
      AdaptiveShellStyle.resolveDesignSystem(context, session: widget.session);
  AdaptiveShellStyle get _adaptiveStyle =>
      AdaptiveShellStyle.of(context, session: widget.session);
  bool get _isCupertino => _activeDesignSystem == AppDesignSystem.cupertino;
  bool get _isFluent => _activeDesignSystem == AppDesignSystem.fluent;
  bool get _isReadOnlyOobRecovery =>
      !widget.session.isDisposed && widget.session.isOobRecoveryOnly();
  bool get _isRawOnlyOobRecovery =>
      _isReadOnlyOobRecovery && widget.session.isOobRecoveryRawOnly();
  int get _effectiveMaxUploadWorkers =>
      kIsWeb ? getEffectiveWebTransferWorkers() : _maxUploadWorkers;

  Future<bool> _confirmForceRawCiphertext(
    BuildContext dialogContext,
    String targetName,
  ) {
    if (!mounted) return Future.value(false);
    return confirmForceRawCiphertextDownloadDialog(
      context: dialogContext,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      targetName: targetName,
      returnFocusNode:
          _focusRegistry.lastTriggerFocusNode ?? _explorerFocusNode,
    );
  }

  void _handleExitOfflineRecovery() {
    if (!mounted) return;
    scrubPlatformOobWebCaches();
    if (widget.onExitOfflineRecovery != null) {
      widget.onExitOfflineRecovery!.call();
      return;
    }
    if (!widget.session.isDisposed) {
      widget.session.exitOfflineManifestRecovery();
    }
    _refreshLocalStateFromRust();
    AppAccessibility.announce(
      context,
      context.l10n.offlineRecoveryExitedAnnouncement,
    );
    widget.onBucketsUpdated?.call();
  }

  Future<void> _handleOpenAccountNotices() async {
    if (!mounted || widget.session.isDisposed) return;
    await showAccountNoticesDialog(
      context: context,
      session: widget.session,
      onNoticesChanged: () {
        if (!mounted) return;
        setState(() {});
      },
      fallbackFocusNode: _explorerFocusNode,
    );
    if (!mounted) return;
    if (!widget.session.isDisposed &&
        widget.session.pendingAccountNoticesCount() == 0) {
      _dismissedPendingNoticesAtCount = null;
    }
    setState(() {});
  }

  Future<void> _handleLapsedManifestRescue() async {
    if (_isRescuingLapsedSubscription ||
        !mounted ||
        widget.session.isDisposed) {
      return;
    }
    final capturedSession = widget.session;
    setState(() => _isRescuingLapsedSubscription = true);
    try {
      final ok = await executeLapsedManifestRescue(
        context: context,
        session: capturedSession,
        shouldCommitUi: () =>
            mounted && identical(widget.session, capturedSession),
      );
      if (!ok ||
          !mounted ||
          capturedSession.isDisposed ||
          !identical(widget.session, capturedSession)) {
        return;
      }
      _catalog.dismissGatewaySyncError();
      _refreshLocalStateFromRust();
      widget.onBucketsUpdated?.call();
    } finally {
      if (mounted) {
        setState(() => _isRescuingLapsedSubscription = false);
      }
    }
  }

  bool _isSameBucketSession(String bucket, int generation) =>
      mounted && _catalog.isSameBucketGeneration(bucket, generation);

  static MaintenanceWindowStatus? _safeCurrentMaintenanceWindow(
    S3NomiSession session,
  ) {
    if (session.isDisposed) return null;
    try {
      return session.currentMaintenanceWindow();
    } on NoSuchMethodError {
      return null;
    } catch (_) {
      return null;
    }
  }

  void _syncMaintenanceWindowFromSession({bool notify = false}) {
    final next = _safeCurrentMaintenanceWindow(widget.session);
    if (_maintenanceWindow != next) {
      if (notify && mounted) {
        setState(() {
          _maintenanceWindow = next;
        });
      } else {
        _maintenanceWindow = next;
      }
    }
  }

  bool _safeHasPendingGuardianOfflineManifest() {
    if (widget.session.isDisposed) return false;
    try {
      return widget.session.hasPendingGuardianOfflineManifest();
    } on NoSuchMethodError {
      return false;
    }
  }

  Future<void> _probeMaintenanceWindowInBackground() async {
    if (!mounted || widget.session.isDisposed) return;
    if (_isReadOnlyOobRecovery || _safeHasPendingGuardianOfflineManifest()) {
      return;
    }
    final capturedSession = widget.session;
    final gen = ++_maintenanceProbeGeneration;
    try {
      final result = await capturedSession.probeMaintenanceWindow(
        endpointOverride: null,
      );
      if (!mounted ||
          gen != _maintenanceProbeGeneration ||
          !identical(widget.session, capturedSession) ||
          capturedSession.isDisposed) {
        return;
      }
      final next = result ?? _safeCurrentMaintenanceWindow(capturedSession);
      if (_maintenanceWindow != next) {
        setState(() {
          _maintenanceWindow = next;
        });
      }
    } on NoSuchMethodError {
      return;
    } catch (_) {
      if (!mounted ||
          gen != _maintenanceProbeGeneration ||
          !identical(widget.session, capturedSession) ||
          capturedSession.isDisposed) {
        return;
      }
      _syncMaintenanceWindowFromSession(notify: true);
    }
  }

  static String _suggestedMaintenanceManifestFilename(
    S3NomiSession session,
    RecoveryManifestExportFormat format,
  ) {
    final rawBucket = session.isDisposed ? '' : session.currentBucket().trim();
    final safeBucket = rawBucket.isEmpty
        ? 'bucket'
        : rawBucket.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
    final ext = format == RecoveryManifestExportFormat.sealedV3
        ? '.s3nomi-manifest.v3'
        : '.manifest.ndjson';
    return 's3nomi-$safeBucket$ext';
  }

  static String _normalizeMaintenanceManifestTargetPath(
    String rawPath,
    RecoveryManifestExportFormat format,
  ) {
    final trimmed = rawPath.trim();
    final lastSep = trimmed.lastIndexOf(RegExp(r'[/\\]'));
    final leaf = lastSep >= 0 ? trimmed.substring(lastSep + 1) : trimmed;
    if (leaf.isNotEmpty && !leaf.contains('.')) {
      final ext = format == RecoveryManifestExportFormat.sealedV3
          ? '.s3nomi-manifest.v3'
          : '.manifest.ndjson';
      return '$trimmed$ext';
    }
    return trimmed;
  }

  Future<void> _handleBackUpManifestForMaintenance() async {
    if (_isBackingUpMaintenanceManifest ||
        !mounted ||
        widget.session.isDisposed) {
      return;
    }
    const format = RecoveryManifestExportFormat.sealedV3;
    final capturedSession = widget.session;
    final initialBucket = _catalog.selectedBucket;
    final initialBucketGen = _catalog.bucketSwitchGeneration;
    bool isStillValidSession() =>
        mounted &&
        _isSameBucketSession(initialBucket, initialBucketGen) &&
        identical(widget.session, capturedSession) &&
        !capturedSession.isDisposed;
    setState(() => _isBackingUpMaintenanceManifest = true);
    try {
      String? savedTarget;
      var exportedCount = 0;
      final debugPicker =
          StorageExplorerView.debugSaveMaintenanceManifestPathPicker;
      final suggested = _suggestedMaintenanceManifestFilename(
        capturedSession,
        format,
      );

      if (debugPicker == null && AppleStorageBridge.isIOSPlatform) {
        final iosExport = await AppleStorageBridge.exportRecoveryManifestOnIOS(
          session: capturedSession,
          format: format,
          suggestedFileName: suggested,
          isStillValidSession: isStillValidSession,
        );
        savedTarget = iosExport.savedPath;
        exportedCount = iosExport.exportedEntries;
      } else if (debugPicker == null && kIsWeb) {
        final saved = await saveProducedBytesInteractiveOnWeb<int>(
          suggestedFileName: suggested,
          produceBytes: () async {
            if (!isStillValidSession()) {
              throw const _AbortedBySessionChangeException();
            }
            final bundle = await capturedSession
                .exportBucketRecoveryManifestToBytes(format: format);
            if (!isStillValidSession()) {
              bundle.archiveBytes.fillRange(0, bundle.archiveBytes.length, 0);
              throw const _AbortedBySessionChangeException();
            }
            return (
              bytes: bundle.archiveBytes,
              meta: bundle.exportedEntries.toInt(),
            );
          },
        );
        if (saved == null) return;
        savedTarget = saved.savedTarget;
        exportedCount = saved.meta;
      } else if (debugPicker == null && AndroidSafBridge.isAndroidPlatform) {
        final saved =
            await AndroidSafBridge.saveProducedBytesViaSafDocument<int>(
              suggestedFileName: suggested,
              produceBytes: () async {
                if (!isStillValidSession()) {
                  throw const _AbortedBySessionChangeException();
                }
                final bundle = await capturedSession
                    .exportBucketRecoveryManifestToBytes(format: format);
                if (!isStillValidSession()) {
                  bundle.archiveBytes.fillRange(
                    0,
                    bundle.archiveBytes.length,
                    0,
                  );
                  throw const _AbortedBySessionChangeException();
                }
                return (
                  bytes: bundle.archiveBytes,
                  meta: bundle.exportedEntries.toInt(),
                );
              },
            );
        if (saved == null) return;
        savedTarget = saved.savedTarget;
        exportedCount = saved.meta;
      } else {
        final dialogTitle =
            context.l10n.scheduledMaintenanceBackupManifestButton;
        final String? chosenPath;
        if (debugPicker != null) {
          chosenPath = await debugPicker(
            dialogTitle: dialogTitle,
            fileName: suggested,
          );
        } else {
          final selectedDir = await FilePicker.getDirectoryPath(
            dialogTitle: dialogTitle,
          );
          if (selectedDir == null || selectedDir.trim().isEmpty) {
            chosenPath = null;
          } else {
            final cleanDir = selectedDir.trim().replaceFirst(
              RegExp(r'[/\\]+$'),
              '',
            );
            chosenPath = '$cleanDir/$suggested';
          }
        }
        if (!isStillValidSession()) {
          return;
        }
        if (chosenPath == null || chosenPath.trim().isEmpty) {
          return;
        }
        final targetPath = _normalizeMaintenanceManifestTargetPath(
          chosenPath,
          format,
        );
        var allowOverwrite = false;
        if (localFileExistsSync(targetPath)) {
          if (!mounted || !isStillValidSession()) {
            return;
          }
          final confirmed = await confirmOverwriteFilesDialog(
            context: context,
            isCupertino: _isCupertino,
            isFluent: _isFluent,
            conflictCount: 1,
            targetBaseDirPath: targetPath,
          );
          if (!confirmed || !isStillValidSession()) {
            return;
          }
          allowOverwrite = true;
        }
        final exported = await capturedSession
            .exportBucketRecoveryManifestToPath(
              targetPath: targetPath,
              format: format,
              overwrite: allowOverwrite,
            );
        savedTarget = exported.savedPath;
        exportedCount = exported.exportedEntries.toInt();
      }

      if (!mounted ||
          !isStillValidSession() ||
          savedTarget == null ||
          savedTarget.isEmpty) {
        return;
      }
      final msg = context.l10n.recoveryManifestExportedSnackbar(
        exportedCount,
        savedTarget,
      );
      AppAccessibility.announce(context, msg);
      ScaffoldMessenger.maybeOf(context)
        ?..removeCurrentSnackBar()
        ..showSnackBar(SnackBar(content: Text(msg)));
    } on _AbortedBySessionChangeException {
      return;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'maintenance_manifest_backup',
        stackTrace: st,
      );
      if (!mounted || !isStillValidSession()) return;
      final formatted = S3nomiErrorFormatter.format(e, context.l10n);
      AppAccessibility.announce(context, formatted);
      ScaffoldMessenger.maybeOf(context)
        ?..removeCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            content: Text(formatted),
            backgroundColor: Colors.red.shade800,
          ),
        );
    } finally {
      if (mounted) {
        setState(() => _isBackingUpMaintenanceManifest = false);
      }
    }
  }

  void _handleControllerChanged() {
    if (!mounted) return;
    if (!widget.session.isDisposed &&
        widget.session.pendingAccountNoticesCount() == 0) {
      _dismissedPendingNoticesAtCount = null;
    }
    _syncMaintenanceWindowFromSession();
    setState(() {});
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
    _catalog.addListener(_handleControllerChanged);
    _transfers.addListener(_handleControllerChanged);
    _catalog.startDatamapPolling(
      isViewActive: () => mounted && widget.isActive,
      onDatamapsConfirmed: _handleDatamapsConfirmed,
    );

    final transferHost = ExplorerTransferHost(
      getSession: () => widget.session,
      getBucketSwitchGeneration: () => _catalog.bucketSwitchGeneration,
      getCurrentPrefix: () => _catalog.currentPrefix,
      setCurrentPrefixRaw: _catalog.setCurrentPrefixRaw,
      getSubfolders: () => _catalog.subfolders,
      getFastMode: () => _catalog.fastMode,
      getSyncInProgress: () => _catalog.syncInProgress,
      getMaxWorkers: () => _effectiveMaxUploadWorkers,
      isMounted: () => mounted,
      isSameBucketSession: _isSameBucketSession,
      refreshLocalState: _refreshLocalStateFromRust,
      loadStateFromRust: ({bool syncGateway = true}) =>
          _loadStateFromRust(syncGateway: syncGateway),
      syncRemotePrefixIntoSession: _syncRemotePrefixIntoSession,
      syncAndCollectRemotePrefixObjects: (normalizedPrefix, expectedBucket) =>
          _catalog.syncRemotePrefixIntoSession(
            normalizedPrefix,
            expectedBucket,
            shouldContinue: () => mounted,
          ),
    );

    _singleFileTransfers = SingleFileTransferService(
      host: transferHost,
      controller: _transfers,
      confirmForceRawCiphertext: _confirmForceRawCiphertext,
    );
    _folderUploads = FolderUploadCoordinator(
      host: transferHost,
      controller: _transfers,
      singleFileService: _singleFileTransfers,
    );
    _folderDownloads = FolderDownloadCoordinator(
      host: transferHost,
      controller: _transfers,
    );

    _dropHandler = ExplorerDropHandler(
      getSession: () => widget.session,
      isMounted: () => mounted,
      isSameBucketSession: _isSameBucketSession,
      uploadDirectoryRecursive:
          (
            dirPath,
            baseDirName, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) {
            if (!mounted) {
              return Future.value((uploadedCount: 0, errorCount: 0));
            }
            return _folderUploads.uploadFromSource(
              context: context,
              source: PosixIsolateUploadSource(
                dirPath: dirPath,
                baseDirName: baseDirName,
                singleFileService: _singleFileTransfers,
                customPoolRunner: widget.directoryUploadPoolRunner,
              ),
              bucket: bucket,
              prefix: prefix,
              syncGatewayOnComplete: syncGatewayOnComplete,
              showPartialWarningWhenSilent: true,
            );
          },
      uploadWebSliceEntriesRecursive:
          ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) {
            if (!mounted) {
              return Future.value((uploadedCount: 0, errorCount: 0));
            }
            return _folderUploads.uploadFromSource(
              context: context,
              source: WebSliceTreeUploadSource(picked: picked),
              bucket: bucket,
              prefix: prefix,
              syncGatewayOnComplete: emitCompletionSnackbars,
              emitCompletionSnackbars: emitCompletionSnackbars,
            );
          },
      uploadFile: (key, filePath, {required isSync, required bucket}) =>
          _singleFileTransfers.uploadFile(
            key,
            filePath,
            isSync: isSync,
            bucket: bucket,
            advanceVaultEpoch: false,
          ),
      uploadBytes: (key, bytes, {required isSync, required bucket}) =>
          _singleFileTransfers.uploadBytes(
            key,
            bytes,
            isSync: isSync,
            bucket: bucket,
            advanceVaultEpoch: false,
          ),
      uploadDirectoryWithSharing:
          (
            dirPath,
            baseDirName, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
            required allowLinkSharing,
          }) {
            if (!mounted) {
              return Future.value((uploadedCount: 0, errorCount: 0));
            }
            return _folderUploads.uploadFromSource(
              context: context,
              source: PosixIsolateUploadSource(
                dirPath: dirPath,
                baseDirName: baseDirName,
                singleFileService: _singleFileTransfers,
                customPoolRunner: widget.directoryUploadPoolRunner,
              ),
              bucket: bucket,
              prefix: prefix,
              syncGatewayOnComplete: syncGatewayOnComplete,
              showPartialWarningWhenSilent: true,
              allowLinkSharing: allowLinkSharing,
            );
          },
      uploadWebDirectoryWithSharing:
          ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
            required allowLinkSharing,
          }) {
            if (!mounted) {
              return Future.value((uploadedCount: 0, errorCount: 0));
            }
            return _folderUploads.uploadFromSource(
              context: context,
              source: WebSliceTreeUploadSource(picked: picked),
              bucket: bucket,
              prefix: prefix,
              syncGatewayOnComplete: emitCompletionSnackbars,
              emitCompletionSnackbars: emitCompletionSnackbars,
              allowLinkSharing: allowLinkSharing,
            );
          },
      uploadFileWithSharing:
          (
            key,
            filePath, {
            required isSync,
            required allowLinkSharing,
            required bucket,
          }) => _singleFileTransfers.uploadFile(
            key,
            filePath,
            isSync: isSync,
            allowLinkSharing: allowLinkSharing,
            bucket: bucket,
            advanceVaultEpoch: false,
          ),
      uploadBytesWithSharing:
          (
            key,
            bytes, {
            required isSync,
            required allowLinkSharing,
            required bucket,
          }) => _singleFileTransfers.uploadBytes(
            key,
            bytes,
            isSync: isSync,
            allowLinkSharing: allowLinkSharing,
            bucket: bucket,
            advanceVaultEpoch: false,
          ),
      streamWebSlicesWithSharing: streamUploadSlicesWithOptions,
      refreshLocalState: _refreshLocalStateFromRust,
      syncGatewayAfterDrop: () => _loadStateFromRust(syncGateway: true),
    );

    _syncMaintenanceWindowFromSession();
    unawaited(_loadStateFromRust(syncGateway: widget.isActive));
    unawaited(_probeMaintenanceWindowInBackground());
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
    if (sessionChanged) {
      _maintenanceProbeGeneration++;
      _dismissedPendingNoticesAtCount = null;
      _syncMaintenanceWindowFromSession();
      unawaited(_probeMaintenanceWindowInBackground());
    }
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
        previousBucket: _catalog.selectedBucket,
        onAbortViewTransfers: () =>
            _transfers.abortActiveTransfers(clearLocalDirOwnership: false),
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
    _catalog.removeListener(_handleControllerChanged);
    _transfers.removeListener(_handleControllerChanged);
    _transfers.dispose();
    _catalog.dispose();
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

  void _refreshLocalStateFromRust() {
    _catalog.refreshLocalStateFromRust();
  }

  Future<void> _loadStateFromRust({
    bool syncGateway = true,
    bool showSyncErrorSnackBar = false,
  }) {
    return _catalog
        .loadStateFromRust(
          syncGateway: syncGateway,
          showSyncErrorSnackBar: showSyncErrorSnackBar,
          formatSyncError: (err) => mounted
              ? S3nomiErrorFormatter.format(err, context.l10n, singleLine: true)
              : S3nomiErrorFormatter.cleanMessage(err),
          onSyncError: (cleanErr, {required changed, required showSnackBar}) {
            if (!mounted) return;
            _syncMaintenanceWindowFromSession(notify: true);
            unawaited(_probeMaintenanceWindowInBackground());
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
        )
        .whenComplete(() {
          if (mounted) {
            _syncMaintenanceWindowFromSession(notify: true);
          }
        });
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
    if (_transfers.hasOverlappingDelete(folder)) return;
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

  void _showNewFolderDialog() {
    if (_isReadOnlyOobRecovery) return;
    _focusRegistry.lastTriggerFocusNode = _focusRegistry.newFolderFocusNode;
    unawaited(
      showExplorerNewFolderDialog(
        context: context,
        isCupertino: _isCupertino,
        isFluent: _isFluent,
        currentPrefix: _catalog.currentPrefix,
        returnFocusNode: _focusRegistry.newFolderFocusNode,
        onFolderConfirmed: (fullPath) {
          if (mounted) {
            unawaited(_folderUploads.createNewSyncFolder(context, fullPath));
          }
        },
      ),
    );
  }

  bool _redirectToUnlockIfVaultLocked() {
    if (widget.onRequireUnlock == null || widget.session.isDisposed) {
      return false;
    }
    if (widget.session.hasVaultKey()) {
      return false;
    }
    if (mounted) {
      AppAccessibility.announce(context, context.l10n.errorMissingVaultKey);
    }
    widget.onRequireUnlock!();
    return true;
  }

  void _showUploadDialog() {
    if (_isReadOnlyOobRecovery || _redirectToUnlockIfVaultLocked()) return;
    _focusRegistry.lastTriggerFocusNode = _fabUploadFocusNode;
    final dialogBucket = _catalog.selectedBucket;
    unawaited(
      showDialog(
        context: context,
        builder: (ctx) => UploadDialog(
          session: widget.session,
          bucket: dialogBucket,
          prefix: _catalog.currentPrefix,
          returnFocusNode: _fabUploadFocusNode,
          onUploaded: (newItem) {
            try {
              unawaited(_loadStateFromRust());
              if (mounted) {
                AppAccessibility.announce(
                  context,
                  context.l10n.objectUploadedToBucketAnnouncement(
                    newItem.key,
                    dialogBucket,
                  ),
                );
              }
            } catch (e, st) {
              AppDiagnosticLogger.instance.recordOperationalError(
                e,
                source: 'object_upload_callback',
                stackTrace: st,
              );
              if (mounted) {
                final l10n = context.l10n;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text(
                      l10n.errorAddingObjectSnackbar(
                        S3nomiErrorFormatter.format(e, l10n),
                      ),
                    ),
                    backgroundColor: Colors.red,
                  ),
                );
              }
            }
          },
        ),
      ).whenComplete(() {
        if (mounted) {
          AppAccessibility.restoreFocus(
            _fabUploadFocusNode,
            _explorerFocusNode,
          );
        }
      }),
    );
  }

  void _openUploadPickerMenu() {
    if (_isReadOnlyOobRecovery || _redirectToUnlockIfVaultLocked()) return;
    final l10n = context.l10n;
    _focusRegistry.lastTriggerFocusNode = _fabUploadFocusNode;
    final currentPrefix = _catalog.currentPrefix;
    final selectedBucket = _catalog.selectedBucket;
    final title = l10n.uploadPickerTitle(
      currentPrefix.isEmpty ? selectedBucket : '$selectedBucket/$currentPrefix',
    );
    unawaited(
      showAdaptiveActionMenu(
        context: context,
        isCupertino: _isCupertino,
        isFluent: _isFluent,
        menuKey: AppKeys.sheetUploadPicker,
        title: title,
        message: l10n.uploadPickerMessage,
        cancelLabel: l10n.cancelButton,
        returnFocusNode: _fabUploadFocusNode,
        fallbackFocusNode: _explorerFocusNode,
        canRestoreFocus: () => mounted,
        items: [
          AdaptiveActionMenuItem(
            key: AppKeys.btnPickFiles,
            title: l10n.uploadFilesOptionTitle,
            subtitle: l10n.uploadFilesOptionSubtitle,
            materialIcon: Icons.upload_file,
            cupertinoIcon: cupertino.CupertinoIcons.doc,
            fluentIcon: fluent.FluentIcons.page,
            iconColor: Colors.blueAccent,
            cupertinoIconColor: cupertino.CupertinoColors.activeBlue,
            onSelected: () {
              if (!mounted || _redirectToUnlockIfVaultLocked()) return;
              unawaited(_singleFileTransfers.pickAndUploadFiles(context));
            },
          ),
          AdaptiveActionMenuItem(
            key: AppKeys.btnPickFolder,
            title: l10n.uploadFolderOptionTitle,
            subtitle: l10n.uploadFolderOptionSubtitle,
            materialIcon: Icons.drive_folder_upload,
            cupertinoIcon: cupertino.CupertinoIcons.folder,
            fluentIcon: fluent.FluentIcons.folder,
            iconColor: Colors.amber,
            cupertinoIconColor: cupertino.CupertinoColors.systemYellow,
            onSelected: () {
              if (!mounted || _redirectToUnlockIfVaultLocked()) return;
              unawaited(
                _folderUploads.pickAndUploadFolder(
                  context: context,
                  onPickDirectory: widget.onPickDirectory,
                  directoryUploadPoolRunner: widget.directoryUploadPoolRunner,
                ),
              );
            },
          ),
          AdaptiveActionMenuItem(
            key: AppKeys.btnOpenCustomPayload,
            title: l10n.payloadStudioOptionTitle,
            subtitle: l10n.payloadStudioOptionSubtitle,
            materialIcon: Icons.security,
            cupertinoIcon: cupertino.CupertinoIcons.shield,
            fluentIcon: fluent.FluentIcons.security_group,
            iconColor: Colors.teal,
            cupertinoIconColor: cupertino.CupertinoColors.systemTeal,
            opensSubModal: true,
            onSelected: _showUploadDialog,
          ),
          if (!_isReadOnlyOobRecovery &&
              !widget.session.isDisposed &&
              widget.session.isSharesEligible())
            AdaptiveActionMenuItem(
              key: AppKeys.btnOpenUploadShareOptions,
              title: l10n.uploadShareOptionsMenuTitle,
              subtitle: l10n.uploadShareOptionsMenuSubtitle,
              materialIcon: Icons.share_outlined,
              cupertinoIcon: cupertino.CupertinoIcons.share,
              fluentIcon: fluent.FluentIcons.share,
              iconColor: Colors.teal,
              cupertinoIconColor: cupertino.CupertinoColors.systemTeal,
              opensSubModal: true,
              onSelected: () {
                unawaited(_openUploadWithOptionsFlow());
              },
            ),
        ],
      ),
    );
  }

  Future<void> _openUploadWithOptionsFlow() async {
    if (!mounted ||
        _isReadOnlyOobRecovery ||
        _redirectToUnlockIfVaultLocked() ||
        !widget.session.isSharesEligible()) {
      return;
    }
    final initialBucket = _catalog.selectedBucket;
    final initialBucketGen = _catalog.bucketSwitchGeneration;
    final choice = await showExplorerUploadOptionsDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      session: widget.session,
      returnFocusNode: _fabUploadFocusNode,
      fallbackFocusNode: _explorerFocusNode,
    );
    if (!mounted ||
        choice == null ||
        _isReadOnlyOobRecovery ||
        !_isSameBucketSession(initialBucket, initialBucketGen)) {
      return;
    }
    switch (choice.kind) {
      case ExplorerUploadWithOptionsKind.files:
        await _singleFileTransfers.pickAndUploadFiles(
          context,
          allowLinkSharing: choice.allowLinkSharing,
        );
      case ExplorerUploadWithOptionsKind.folder:
        await _folderUploads.pickAndUploadFolder(
          context: context,
          allowLinkSharing: choice.allowLinkSharing,
          onPickDirectory: widget.onPickDirectory,
          directoryUploadPoolRunner: widget.directoryUploadPoolRunner,
        );
    }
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
    if (_isReadOnlyOobRecovery) return;
    unawaited(
      _loadStateFromRust(syncGateway: true, showSyncErrorSnackBar: true),
    );
    unawaited(_probeMaintenanceWindowInBackground());
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.storageObjectsRefreshedAnnouncement,
      );
    }
  }

  void _handleDeleteShortcut() {
    if (_isReadOnlyOobRecovery || _isEditingText()) return;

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

  Future<void> _downloadFolder(String folder, {bool rawCiphertext = false}) {
    return _folderDownloads.downloadFolder(
      context: context,
      folderPrefix: folder,
      rawCiphertext: rawCiphertext,
      onPickDirectory: widget.onPickDirectory,
      confirmForceRawCiphertext: _confirmForceRawCiphertext,
      confirmOverwrite: ({required conflictCount, required targetBaseDirPath}) {
        if (!mounted) return Future.value(false);
        return confirmOverwriteFilesDialog(
          context: context,
          isCupertino: _isCupertino,
          isFluent: _isFluent,
          conflictCount: conflictCount,
          targetBaseDirPath: targetBaseDirPath,
          returnFocusNode:
              _focusRegistry.lastTriggerFocusNode ?? _explorerFocusNode,
        );
      },
    );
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
      isReadOnly: _isReadOnlyOobRecovery,
      isRawCiphertextOnly: _isRawOnlyOobRecovery,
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
        await _downloadFolder(folder, rawCiphertext: _isRawOnlyOobRecovery);
        if (mounted) {
          AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
        }
      case ExplorerFolderMenuAction.downloadRawCiphertext:
        await _downloadFolder(folder, rawCiphertext: true);
        if (mounted) {
          AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
        }
      case ExplorerFolderMenuAction.delete:
        if (_isReadOnlyOobRecovery) return;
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
    final initialBucket = _catalog.selectedBucket;
    final initialBucketGen = _catalog.bucketSwitchGeneration;
    final sharesEligible =
        !_isReadOnlyOobRecovery &&
        !widget.session.isDisposed &&
        widget.session.isSharesEligible();
    final canShare =
        sharesEligible &&
        !item.key.endsWith('/') &&
        s3IsCommittedDatamap(item.dataMap);
    final selected = await showExplorerFileContextMenu(
      context: menuContext,
      globalPosition: globalPosition,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      isReadOnly: _isReadOnlyOobRecovery,
      isRawCiphertextOnly: _isRawOnlyOobRecovery,
      canShare: canShare,
      isSharePendingCommit: false,
    );
    if (!mounted) return;
    if (selected == null ||
        !_isSameBucketSession(initialBucket, initialBucketGen)) {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      return;
    }
    switch (selected) {
      case ExplorerFileMenuAction.download:
        await _singleFileTransfers.downloadObject(
          context,
          item.key,
          rawCiphertext: _isRawOnlyOobRecovery,
        );
        if (mounted) {
          AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
        }
      case ExplorerFileMenuAction.downloadRawCiphertext:
        await _singleFileTransfers.downloadObject(
          context,
          item.key,
          rawCiphertext: true,
        );
        if (mounted) {
          AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
        }
      case ExplorerFileMenuAction.share:
        if (_isReadOnlyOobRecovery ||
            widget.session.isDisposed ||
            !widget.session.isSharesEligible() ||
            item.key.endsWith('/') ||
            !s3IsCommittedDatamap(item.dataMap)) {
          AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
          return;
        }
        ObjectMetadata shareTargetItem = item;
        if (!isObjectShareable(item)) {
          final leafName = SingleFileTransferService.extractLeafFileName(
            item.key,
          );
          final sizeHint = item.fileLength > BigInt.zero
              ? item.fileLength.toInt()
              : item.sizeBytes.toInt();
          final estQuotaLabel = formatStandaloneQuotaMbLabel(
            estimateStandaloneQuotaCostBytes(sizeHint),
          );
          final confirmed = await showConfirmReuploadForShareDialog(
            context: context,
            fileName: leafName,
            estimatedQuotaLabel: estQuotaLabel,
            session: widget.session,
            isCupertino: _isCupertino,
            isFluent: _isFluent,
            returnFocusNode: returnFocusNode,
            fallbackFocusNode: _explorerFocusNode,
          );
          if (!confirmed ||
              !mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            if (mounted) {
              AppAccessibility.restoreFocus(
                returnFocusNode,
                _explorerFocusNode,
              );
            }
            return;
          }
          final l10n = context.l10n;
          final promoteGroupId = nextTransferGroupId('promote_share');
          bool promoteCancelled = false;
          BuildContext? progressDialogCtx;
          bool promotionFinished = false;
          bool dialogPopped = false;
          void popProgressDialogOnce() {
            if (dialogPopped) return;
            final dCtx = progressDialogCtx;
            if (dCtx == null || !dCtx.mounted) return;
            final route = ModalRoute.of(dCtx);
            if (route != null && !route.isCurrent) return;
            if (Navigator.of(dCtx).canPop()) {
              dialogPopped = true;
              Navigator.of(dCtx).pop();
            }
          }

          unawaited(
            showDialog<void>(
              context: context,
              barrierDismissible: false,
              builder: (dialogCtx) {
                progressDialogCtx = dialogCtx;
                if (promotionFinished) {
                  WidgetsBinding.instance.addPostFrameCallback((_) {
                    popProgressDialogOnce();
                  });
                }
                return PopScope(
                  canPop: false,
                  child: AlertDialog(
                    content: Row(
                      children: [
                        const SizedBox(
                          width: 24,
                          height: 24,
                          child: CircularProgressIndicator(strokeWidth: 2.5),
                        ),
                        const SizedBox(width: 16),
                        Expanded(
                          child: Text(
                            l10n.reuploadForShareProgressTitle(leafName),
                          ),
                        ),
                      ],
                    ),
                    actions: [
                      TextButton(
                        key: AppKeys.btnCancelReuploadForShareProgress,
                        onPressed: () {
                          promoteCancelled = true;
                          S3NomiSession.cancelTransferGroup(
                            transferGroupId: promoteGroupId,
                          );
                          popProgressDialogOnce();
                        },
                        child: Text(l10n.cancelButton),
                      ),
                    ],
                  ),
                );
              },
            ).whenComplete(() => dialogPopped = true),
          );
          try {
            shareTargetItem = await _singleFileTransfers
                .promoteObjectToStandaloneForShare(
                  item,
                  bucket: initialBucket,
                  transferGroupId: promoteGroupId,
                  isCancelled: () => promoteCancelled,
                );
          } catch (e, st) {
            final isCancelled =
                promoteCancelled ||
                S3nomiErrorFormatter.codeOf(e) == S3nomiErrorCode.cancelled;
            if (!isCancelled) {
              AppDiagnosticLogger.instance.recordOperationalError(
                e,
                source: 'share_promote',
                stackTrace: st,
              );
            }
            if (!isCancelled &&
                mounted &&
                _isSameBucketSession(initialBucket, initialBucketGen)) {
              final errL10n = context.l10n;
              _transfers.showDismissibleErrorSnackbar(
                context,
                errL10n.reuploadForShareFailedSnackbar(
                  S3nomiErrorFormatter.format(e, errL10n),
                ),
              );
            }
            if (isCancelled && mounted) {
              AppAccessibility.restoreFocus(
                returnFocusNode,
                _explorerFocusNode,
              );
            }
            return;
          } finally {
            promotionFinished = true;
            popProgressDialogOnce();
          }
          if (promoteCancelled ||
              !mounted ||
              !_isSameBucketSession(initialBucket, initialBucketGen)) {
            return;
          }
        }
        await showAdaptiveShareLinkDialog(
          context: context,
          session: widget.session,
          item: shareTargetItem,
          bucket: initialBucket,
          isCupertino: _isCupertino,
          isFluent: _isFluent,
          returnFocusNode: returnFocusNode,
          fallbackFocusNode: _explorerFocusNode,
        );
      case ExplorerFileMenuAction.inspect:
        AppAccessibility.recordTriggerFocus(returnFocusNode);
        ExplorerFocusRegistry.recordPendingObjectRestore(
          widget.session,
          item.key,
          bucket: initialBucket,
        );
        widget.onInspectDurability(item);
      case ExplorerFileMenuAction.delete:
        if (_isReadOnlyOobRecovery) return;
        await _promptAndDeleteObject(item, returnFocusNode: returnFocusNode);
    }
  }

  Future<void> _promptAndDeleteFolder(
    String folder, {
    FocusNode? returnFocusNode,
  }) async {
    final normalizedPrefix = s3NormalizeFolderPrefix(folder);
    if (normalizedPrefix.isEmpty) return;
    if (_transfers.hasAnyOverlappingFolderTransfer(normalizedPrefix)) {
      if (mounted) {
        AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      }
      return;
    }
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _catalog.bucketSwitchGeneration;
    final confirmed = await confirmDeleteFolderDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      folder: folder,
      returnFocusNode:
          returnFocusNode ??
          _focusRegistry.lastTriggerFocusNode ??
          _explorerFocusNode,
    );
    if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
      return;
    }
    if (confirmed) {
      _focusRegistry.clearFocusedFolderIfEquals(folder);
      await _singleFileTransfers.deleteFolder(context, folder);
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
    if (_transfers.hasAnyActiveObjectTransfer(item.key)) {
      if (mounted) {
        AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
      }
      return;
    }
    final initialBucket = widget.session.currentBucket();
    final initialBucketGen = _catalog.bucketSwitchGeneration;
    final confirmed = await confirmDeleteFileDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      fileKey: item.key,
      returnFocusNode:
          returnFocusNode ??
          _focusRegistry.lastTriggerFocusNode ??
          _explorerFocusNode,
    );
    if (!mounted || !_isSameBucketSession(initialBucket, initialBucketGen)) {
      return;
    }
    if (confirmed) {
      _focusRegistry.clearFocusedObjectIfEquals(item.key);
      await _singleFileTransfers.deleteObject(
        context,
        item.key,
        bucket: initialBucket,
      );
      if (mounted) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    } else {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
    }
  }

  @override
  Widget build(BuildContext context) {
    _transfers.recordRenderedStructure();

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
    final isReadOnlyOob = _isReadOnlyOobRecovery;
    final isRawOnlyOob = _isRawOnlyOobRecovery;
    final currentPrefix = _catalog.currentPrefix;
    final selectedBucket = _catalog.selectedBucket;
    final subfolders = _catalog.subfolders;
    final files = _catalog.files;
    final gatewaySyncError = _catalog.gatewaySyncError;
    final gatewaySyncErrorCode = _catalog.gatewaySyncErrorCode;
    final pendingNoticesCount = widget.session.isDisposed
        ? 0
        : widget.session.pendingAccountNoticesCount();
    final showPendingNoticesBanner =
        pendingNoticesCount > 0 &&
        (_dismissedPendingNoticesAtCount == null ||
            pendingNoticesCount > _dismissedPendingNoticesAtCount!);
    final maintenanceWindow = widget.session.isDisposed
        ? null
        : (_safeCurrentMaintenanceWindow(widget.session) ?? _maintenanceWindow);
    final isSubscriptionLapsed =
        !widget.session.isDisposed &&
        (widget.session.isSubscriptionLapsedNaturalExpiry() ||
            gatewaySyncErrorCode ==
                S3nomiErrorCode.subscriptionLapsedNaturalExpiry);

    final scanningFolders = _transfers.scanningFolders;
    final uploadingFolders = _transfers.uploadingFolders;
    final downloadingFolders = _transfers.downloadingFolders;
    final deletingFolders = _transfers.deletingFolders;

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
      final uploadingKeySet = uploadingFolders.map((u) => u.key).toSet();
      final downloadingKeySet = downloadingFolders.map((d) => d.key).toSet();
      final deletingKeySet = deletingFolders.map((d) => d.key).toSet();
      final normalizedCurrentPrefix = s3NormalizeFolderPrefix(currentPrefix);

      final visibleScanningFolders = scanningFolders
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

      final visibleUploadingFolders = uploadingFolders
          .where(
            (u) => ExplorerCatalogController.isDirectChildFolder(
              u.key,
              normalizedCurrentPrefix,
            ),
          )
          .toList(growable: false);

      final visibleDownloadingFolders = downloadingFolders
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

      final visibleDeletingFolders = deletingFolders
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
                !scanningFolders.contains(f) &&
                !uploadingKeySet.contains(f) &&
                !downloadingKeySet.contains(f) &&
                !deletingKeySet.contains(f),
          )
          .toList(growable: false);

      final directChildDownloadingCount = downloadingFolders
          .where(
            (d) => ExplorerCatalogController.isDirectChildFolder(
              d.key,
              currentPrefix,
            ),
          )
          .length;
      final directChildDeletingCount = deletingFolders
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
                  if (isReadOnlyOob)
                    ExplorerReadOnlyOobBanner(
                      isRawOnly: isRawOnlyOob,
                      isCupertino: isCupertino,
                      isFluent: isFluent,
                      onExitRecovery: _handleExitOfflineRecovery,
                    ),
                  MaintenanceWindowBanner(
                    status: maintenanceWindow,
                    adaptiveStyle: adaptiveStyle,
                    isBackingUpManifest: _isBackingUpMaintenanceManifest,
                    onBackUpManifest: isReadOnlyOob
                        ? null
                        : () =>
                              unawaited(_handleBackUpManifestForMaintenance()),
                  ),
                  if (showPendingNoticesBanner)
                    ExplorerPendingNoticesBanner(
                      pendingCount: pendingNoticesCount,
                      adaptiveStyle: adaptiveStyle,
                      onOpenNotices: () =>
                          unawaited(_handleOpenAccountNotices()),
                      onDismiss: () {
                        setState(() {
                          _dismissedPendingNoticesAtCount = pendingNoticesCount;
                        });
                      },
                    ),
                  if (isSubscriptionLapsed && !isReadOnlyOob)
                    ExplorerLapsedSubscriptionRescueBanner(
                      adaptiveStyle: adaptiveStyle,
                      isRescuing: _isRescuingLapsedSubscription,
                      onRescue: () => unawaited(_handleLapsedManifestRescue()),
                    ),
                  ExplorerHeaderToolbar(
                    selectedBucket: selectedBucket,
                    currentPrefix: currentPrefix,
                    totalFolderCount: totalFolderCount,
                    fileCount: files.length,
                    availableWidth: availableWidth,
                    fastMode: _catalog.fastMode,
                    isReadOnly: isReadOnlyOob,
                    adaptiveStyle: adaptiveStyle,
                    newFolderFocusNode: _focusRegistry.newFolderFocusNode,
                    fastModeFocusNode: _focusRegistry.fastModeFocusNode,
                    refreshButtonFocusNode:
                        _focusRegistry.refreshButtonFocusNode,
                    onNewFolder: _showNewFolderDialog,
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
                  listenable: _transfers.progressListenable,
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
              floatingActionButton: isReadOnlyOob
                  ? null
                  : ExplorerUploadFab(
                      selectedBucket: selectedBucket,
                      focusNode: _fabUploadFocusNode,
                      onPressed: _openUploadPickerMenu,
                      isCupertino: isCupertino,
                      isFluent: isFluent,
                    ),
              body: DropTarget(
                enable: widget.isActive && !isReadOnlyOob,
                onDragEntered: (_) {
                  if (!widget.isActive || _isReadOnlyOobRecovery) return;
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
                  if (_isReadOnlyOobRecovery ||
                      _redirectToUnlockIfVaultLocked()) {
                    return;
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
                    final breadcrumbBar = currentPrefix.isNotEmpty
                        ? ExplorerBreadcrumbBar(
                            currentPrefix: currentPrefix,
                            selectedBucket: selectedBucket,
                            isCupertino: isCupertino,
                            isFluent: isFluent,
                            isReadOnly: isReadOnlyOob,
                            onNavigateUp: _navigateUp,
                            onNavigateToPrefix: _navigateToPrefix,
                            upButtonFocusNode: _focusRegistry.upButtonFocusNode,
                          )
                        : null;
                    return ValueListenableBuilder<bool>(
                      valueListenable: _isDraggingNotifier,
                      child: scrollableExplorerContents,
                      builder: (context, isDragging, contentsChild) {
                        final colorScheme = Theme.of(context).colorScheme;
                        final showDropBanner = isDragging && !isReadOnlyOob;
                        final showTopBar =
                            showDropBanner || breadcrumbBar != null;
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
                              if (showTopBar)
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
                                          if (showDropBanner)
                                            ExplorerDropHoverBanner(
                                              currentPrefix: currentPrefix,
                                            ),
                                          ?breadcrumbBar,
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
