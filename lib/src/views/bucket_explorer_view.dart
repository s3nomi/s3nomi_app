import 'dart:async';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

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
import 'explorer/explorer_breadcrumbs.dart';
import 'explorer/explorer_dialogs.dart';
import 'explorer/transfer_folder_tiles.dart';
import 'secure_code_view.dart';
import 'upload_dialog.dart';
import '../constants/widget_keys.dart';

export '../models/folder_transfer_models.dart';
export '../utils/folder_transfer_workers.dart';
export '../widgets/pulsing_progress_bar.dart';
export 'explorer/explorer_breadcrumbs.dart';
export 'explorer/explorer_dialogs.dart';
export 'explorer/transfer_folder_tiles.dart';

part 'explorer/explorer_transfer_orchestrator.dart';
part 'explorer/explorer_item_tiles_and_menus.dart';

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

final Map<int, String> _pendingRestoreObjectKeyBySession = {};
const int _maxUploadWorkers = 4;

class _StorageExplorerViewState extends State<StorageExplorerView> {
  List<String> _buckets = [];
  List<String> _subfolders = [];
  List<ObjectMetadata> _files = [];
  String _currentPrefix = '';
  late String _selectedBucket;
  bool _isDragging = false;
  bool _fastMode = true;
  // Parallel upload isolates; kept below the HTTP pool's idle size (32).
  Timer? _datamapPollingTimer;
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
  int _bucketSwitchGeneration = 0;
  int _syncGeneration = 0;
  bool _syncInProgress = false;
  bool _hasCompletedInitialSync = false;
  String? _gatewaySyncError;

  final FocusNode _explorerFocusNode = FocusNode(
    debugLabel: 'storage_explorer',
  );
  final FocusNode _fabUploadFocusNode = FocusNode(debugLabel: 'fab_upload');
  final FocusNode _newFolderFocusNode = FocusNode(debugLabel: 'btn_new_folder');
  final FocusNode _upButtonFocusNode = FocusNode(debugLabel: 'btn_navigate_up');
  final FocusNode _refreshButtonFocusNode = FocusNode(
    debugLabel: 'btn_refresh_objects',
  );
  final FocusNode _fastModeFocusNode = FocusNode(
    debugLabel: 'btn_toggle_fast_mode',
  );
  final Map<String, FocusNode> _folderScopeFocusNodes = {};
  final Map<String, FocusNode> _folderTileFocusNodes = {};
  final Map<String, FocusNode> _folderOptionsFocusNodes = {};
  final Map<String, FocusNode> _objectScopeFocusNodes = {};
  final Map<String, FocusNode> _objectTileFocusNodes = {};
  final Map<String, FocusNode> _objectOptionsFocusNodes = {};
  final List<FocusNode> _deferredDisposeFocusNodes = [];
  bool _flushDeferredFocusNodesScheduled = false;
  FocusNode? _lastTriggerFocusNode;
  String? _focusedFolderPrefix;
  String? _focusedObjectKey;

  int get debugCachedFocusNodeCount =>
      _folderScopeFocusNodes.length +
      _folderTileFocusNodes.length +
      _folderOptionsFocusNodes.length +
      _objectScopeFocusNodes.length +
      _objectTileFocusNodes.length +
      _objectOptionsFocusNodes.length;

  AppDesignSystem get _activeDesignSystem =>
      widget.session.activeDesignSystem(osName: defaultTargetPlatform.name);
  bool get _isCupertino => _activeDesignSystem == AppDesignSystem.cupertino;
  bool get _isFluent => _activeDesignSystem == AppDesignSystem.fluent;
  int get _effectiveMaxUploadWorkers =>
      kIsWeb ? getEffectiveWebTransferWorkers() : _maxUploadWorkers;

  bool _doesFolderRowHaveFocus(String folder) {
    return (_folderScopeFocusNodes[folder]?.hasFocus ?? false) ||
        (_folderTileFocusNodes[folder]?.hasFocus ?? false) ||
        (_folderOptionsFocusNodes[folder]?.hasFocus ?? false);
  }

  bool _doesObjectRowHaveFocus(String key) {
    return (_objectScopeFocusNodes[key]?.hasFocus ?? false) ||
        (_objectTileFocusNodes[key]?.hasFocus ?? false) ||
        (_objectOptionsFocusNodes[key]?.hasFocus ?? false);
  }

  FocusNode _getFolderScopeFocusNode(String folder) {
    return _folderScopeFocusNodes.putIfAbsent(folder, () {
      final node = FocusNode(
        debugLabel: 'scope_folder_$folder',
        skipTraversal: true,
      );
      node.addListener(() {
        if (node.hasFocus) {
          _focusedFolderPrefix = folder;
          _focusedObjectKey = null;
        } else if (!_doesFolderRowHaveFocus(folder) &&
            _focusedFolderPrefix == folder) {
          _focusedFolderPrefix = null;
        }
      });
      return node;
    });
  }

  FocusNode _getFolderTileFocusNode(String folder) {
    return _folderTileFocusNodes.putIfAbsent(folder, () {
      final node = FocusNode(debugLabel: 'tile_folder_$folder');
      node.addListener(() {
        if (node.hasFocus) {
          _focusedFolderPrefix = folder;
          _focusedObjectKey = null;
        } else if (!_doesFolderRowHaveFocus(folder) &&
            _focusedFolderPrefix == folder) {
          _focusedFolderPrefix = null;
        }
      });
      return node;
    });
  }

  FocusNode _getFolderOptionsFocusNode(String folder) {
    return _folderOptionsFocusNodes.putIfAbsent(folder, () {
      final node = FocusNode(debugLabel: 'btn_folder_options_$folder');
      node.addListener(() {
        if (node.hasFocus) {
          _focusedFolderPrefix = folder;
          _focusedObjectKey = null;
        } else if (!_doesFolderRowHaveFocus(folder) &&
            _focusedFolderPrefix == folder) {
          _focusedFolderPrefix = null;
        }
      });
      return node;
    });
  }

  FocusNode _getObjectScopeFocusNode(String key) {
    return _objectScopeFocusNodes.putIfAbsent(key, () {
      final node = FocusNode(
        debugLabel: 'scope_object_$key',
        skipTraversal: true,
      );
      node.addListener(() {
        if (node.hasFocus) {
          _focusedObjectKey = key;
          _focusedFolderPrefix = null;
        } else if (!_doesObjectRowHaveFocus(key) && _focusedObjectKey == key) {
          _focusedObjectKey = null;
        }
      });
      return node;
    });
  }

  FocusNode _getObjectTileFocusNode(String key) {
    return _objectTileFocusNodes.putIfAbsent(key, () {
      final node = FocusNode(debugLabel: 'tile_object_$key');
      node.addListener(() {
        if (node.hasFocus) {
          _focusedObjectKey = key;
          _focusedFolderPrefix = null;
        } else if (!_doesObjectRowHaveFocus(key) && _focusedObjectKey == key) {
          _focusedObjectKey = null;
        }
      });
      return node;
    });
  }

  FocusNode _getObjectOptionsFocusNode(String key) {
    return _objectOptionsFocusNodes.putIfAbsent(key, () {
      final node = FocusNode(debugLabel: 'btn_object_options_$key');
      node.addListener(() {
        if (node.hasFocus) {
          _focusedObjectKey = key;
          _focusedFolderPrefix = null;
        } else if (!_doesObjectRowHaveFocus(key) && _focusedObjectKey == key) {
          _focusedObjectKey = null;
        }
      });
      return node;
    });
  }

  void _restorePendingTriggerFocus() {
    if (!widget.isActive) return;
    final sessionId = identityHashCode(widget.session);
    final pendingKey = _pendingRestoreObjectKeyBySession.remove(sessionId);
    FocusNode? target = _lastTriggerFocusNode;
    if (pendingKey != null) {
      target =
          _objectOptionsFocusNodes[pendingKey] ??
          _objectTileFocusNodes[pendingKey] ??
          target;
    }
    _lastTriggerFocusNode = null;
    AppAccessibility.restoreFocus(target, _explorerFocusNode);
  }

  void _disposeMapFocusNodes(Map<String, FocusNode> map) {
    for (final node in map.values) {
      node.dispose();
    }
    map.clear();
  }

  void _flushDeferredDisposeFocusNodes() {
    if (_deferredDisposeFocusNodes.isEmpty) return;
    final toDispose = List<FocusNode>.from(_deferredDisposeFocusNodes);
    _deferredDisposeFocusNodes.clear();
    for (final node in toDispose) {
      node.dispose();
    }
  }

  void _pruneMapFocusNodes(Map<String, FocusNode> map, Set<String> activeKeys) {
    final staleKeys = map.keys.where((k) => !activeKeys.contains(k)).toList();
    for (final key in staleKeys) {
      final node = map.remove(key);
      if (node != null) {
        if (identical(_lastTriggerFocusNode, node)) {
          _lastTriggerFocusNode = null;
        }
        _deferredDisposeFocusNodes.add(node);
      }
    }
  }

  void _pruneStaleFocusNodes(
    Set<String> activeFolders,
    Set<String> activeFileKeys,
  ) {
    _pruneMapFocusNodes(_folderScopeFocusNodes, activeFolders);
    _pruneMapFocusNodes(_folderTileFocusNodes, activeFolders);
    _pruneMapFocusNodes(_folderOptionsFocusNodes, activeFolders);
    _pruneMapFocusNodes(_objectScopeFocusNodes, activeFileKeys);
    _pruneMapFocusNodes(_objectTileFocusNodes, activeFileKeys);
    _pruneMapFocusNodes(_objectOptionsFocusNodes, activeFileKeys);

    if (_focusedFolderPrefix != null &&
        !activeFolders.contains(_focusedFolderPrefix)) {
      _focusedFolderPrefix = null;
    }
    if (_focusedObjectKey != null &&
        !activeFileKeys.contains(_focusedObjectKey)) {
      _focusedObjectKey = null;
    }

    if (_deferredDisposeFocusNodes.isNotEmpty &&
        !_flushDeferredFocusNodesScheduled) {
      _flushDeferredFocusNodesScheduled = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        _flushDeferredFocusNodesScheduled = false;
        _flushDeferredDisposeFocusNodes();
      });
    }
  }

  bool _isSameBucketSession(String bucket, int generation) =>
      mounted &&
      _bucketSwitchGeneration == generation &&
      widget.session.currentBucket() == bucket;

  @override
  void didUpdateWidget(StorageExplorerView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final becameActive = !oldWidget.isActive && widget.isActive;
    if (becameActive) {
      _restorePendingTriggerFocus();
    } else if (oldWidget.isActive && !widget.isActive && _isDragging) {
      _isDragging = false;
    }
    final sessionChanged = !identical(oldWidget.session, widget.session);
    final nextBucket = widget.selectedBucket ?? widget.session.currentBucket();
    if (sessionChanged ||
        (nextBucket.isNotEmpty && nextBucket != _selectedBucket)) {
      _bucketSwitchGeneration++;
      for (final cancel in List<VoidCallback>.from(_activeTransferCancels)) {
        cancel();
      }
      _activeTransferCancels.clear();
      if (!oldWidget.session.isDisposed) {
        oldWidget.session.cancelActiveTransfers();
        oldWidget.session.finishObjectSync(complete: false);
      }
      if (sessionChanged && !widget.session.isDisposed) {
        widget.session.cancelActiveTransfers();
        widget.session.finishObjectSync(complete: false);
      }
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
      _inFlightObjectDownloadKeys.clear();
      _inFlightObjectDeleteKeys.clear();
      TransferWorkerPoolLimiter.notifyWaiters();
      if (nextBucket.isNotEmpty &&
          widget.session.currentBucket() != nextBucket) {
        widget.session.selectBucket(name: nextBucket);
      }
      _selectedBucket = nextBucket;
      _fastMode = widget.session.isFastMode();
      _currentPrefix = '';
      _focusedFolderPrefix = null;
      _focusedObjectKey = null;
      _pruneStaleFocusNodes(const <String>{}, const <String>{});
      _syncGeneration++;
      _syncInProgress = false;
      _hasCompletedInitialSync = false;
      _gatewaySyncError = null;
      unawaited(_loadStateFromRust(syncGateway: widget.isActive));
    } else {
      final latestFastMode = widget.session.isFastMode();
      if (_fastMode != latestFastMode) {
        _fastMode = latestFastMode;
      }
      if (becameActive) {
        unawaited(
          _loadStateFromRust(
            syncGateway: !_hasCompletedInitialSync && !_syncInProgress,
          ),
        );
      }
    }
  }

  @override
  void initState() {
    super.initState();
    if (widget.selectedBucket != null &&
        widget.selectedBucket!.isNotEmpty &&
        widget.session.currentBucket() != widget.selectedBucket!) {
      widget.session.selectBucket(name: widget.selectedBucket!);
    }
    _fastMode = widget.session.isFastMode();
    unawaited(_loadStateFromRust(syncGateway: widget.isActive));
    _datamapPollingTimer = Timer.periodic(const Duration(minutes: 1), (_) {
      if (widget.isActive) {
        unawaited(_pollDatamapsFromGateway());
      }
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !widget.isActive) return;
      final sessionId = identityHashCode(widget.session);
      if (_pendingRestoreObjectKeyBySession.containsKey(sessionId) ||
          _lastTriggerFocusNode != null) {
        _restorePendingTriggerFocus();
      } else if (!_explorerFocusNode.hasFocus) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    });
  }

  @override
  void dispose() {
    _syncGeneration++;
    _syncInProgress = false;
    if (!widget.session.isDisposed) {
      widget.session.finishObjectSync(complete: false);
    }
    _datamapPollingTimer?.cancel();
    for (final cancel in List<VoidCallback>.from(_activeTransferCancels)) {
      cancel();
    }
    _activeTransferCancels.clear();
    if (!widget.session.isDisposed) {
      widget.session.cancelActiveTransfers();
    }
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
    _reservedDownloadTargetDirs.clear();
    _downloadedTargetDirOwners.clear();
    _inFlightObjectDownloadKeys.clear();
    _inFlightObjectDeleteKeys.clear();
    _explorerFocusNode.dispose();
    _fabUploadFocusNode.dispose();
    _newFolderFocusNode.dispose();
    _upButtonFocusNode.dispose();
    _refreshButtonFocusNode.dispose();
    _fastModeFocusNode.dispose();
    _flushDeferredDisposeFocusNodes();
    _disposeMapFocusNodes(_folderScopeFocusNodes);
    _disposeMapFocusNodes(_folderTileFocusNodes);
    _disposeMapFocusNodes(_folderOptionsFocusNodes);
    _disposeMapFocusNodes(_objectScopeFocusNodes);
    _disposeMapFocusNodes(_objectTileFocusNodes);
    _disposeMapFocusNodes(_objectOptionsFocusNodes);
    super.dispose();
  }

  Future<void> _pollDatamapsFromGateway() async {
    try {
      final generation = _syncGeneration;
      final initialBucket = widget.session.currentBucket();
      final pending = await widget.session.fetchPendingDatamaps(
        bucket: initialBucket,
      );
      if (!mounted ||
          generation != _syncGeneration ||
          widget.session.currentBucket() != initialBucket) {
        return;
      }
      final updated = (widget.session.applyDatamapUpdates(
        updates: pending,
        bucket: initialBucket,
      )).toInt();
      if (updated > 0 && mounted) {
        _refreshLocalStateFromRust();
        if (widget.isActive) {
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
      }
    } catch (e) {
      debugPrint('Datamap polling error: $e');
    }
  }

  bool _isDirectChildFolder(String folderKey, String prefix) {
    final cleanKey = s3NormalizeFolderPrefix(folderKey);
    final cleanPrefix = s3NormalizeFolderPrefix(prefix);
    if (cleanKey.isEmpty || cleanKey == cleanPrefix) return false;
    if (!cleanKey.startsWith(cleanPrefix)) return false;
    final rel = cleanKey.substring(cleanPrefix.length);
    final firstSlash = rel.indexOf('/');
    return firstSlash != -1 && firstSlash == rel.length - 1;
  }

  bool _isDirectChildFile(String fileKey, String prefix) {
    final cleanFileKey = fileKey.replaceFirst(RegExp(r'^/+'), '');
    if (cleanFileKey.isEmpty || cleanFileKey.endsWith('/')) return false;
    final cleanPrefix = s3NormalizeFolderPrefix(prefix);
    if (!cleanFileKey.startsWith(cleanPrefix)) return false;
    final rel = cleanFileKey.substring(cleanPrefix.length);
    return rel.isNotEmpty && !rel.contains('/');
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

  void _refreshFromSession() {
    final prevBuckets = _buckets;
    final buckets = widget.session.listBuckets();
    final selected = widget.selectedBucket ?? widget.session.currentBucket();
    final listing = widget.session.listFoldersAndFiles(prefix: _currentPrefix);

    setState(() {
      _buckets = buckets;
      _selectedBucket = selected.isNotEmpty
          ? selected
          : (_buckets.isNotEmpty ? _buckets.first : '');
      _subfolders = listing.subfolders;
      _files = listing.files;
      _pruneStaleFocusNodes(
        _subfolders.toSet(),
        _files.map((f) => f.key).toSet(),
      );
    });
    if (!listEquals(prevBuckets, buckets) && widget.onBucketsUpdated != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          widget.onBucketsUpdated?.call();
        }
      });
    }
  }

  void _refreshLocalStateFromRust() {
    try {
      _refreshFromSession();
    } catch (e) {
      debugPrint('Error loading local state from Rust: $e');
    }
  }

  Future<void> _loadStateFromRust({
    bool syncGateway = true,
    bool showSyncErrorSnackBar = false,
  }) async {
    try {
      _refreshFromSession();
      if (syncGateway) {
        final probeSource = widget.session.objectStreamSource();
        final bool isGatewayConfigured;
        try {
          isGatewayConfigured = probeSource.isConfigured();
        } finally {
          probeSource.dispose();
        }
        if (!isGatewayConfigured) {
          return;
        }
        final generation = ++_syncGeneration;
        if (!widget.session.isDisposed) {
          widget.session.finishObjectSync(complete: false);
        }
        _syncInProgress = true;
        try {
          // A newer sync (e.g. bucket switch or disposal) supersedes this one; a stale
          // stream must not touch the shared session sync state.
          final meta = await widget.session.fetchGatewayMetadata();
          if (!mounted || generation != _syncGeneration) return;
          widget.session.applyGatewaySnapshot(snapshot: meta);
          final syncBucket = widget.session.currentBucket();
          if (syncBucket.trim().isNotEmpty &&
              widget.session.isVaultCanaryEnforcementActive()) {
            await widget.session.verifyBucketVault(
              bucket: syncBucket,
              createCanaryIfEmpty: false,
            );
            if (!mounted ||
                generation != _syncGeneration ||
                widget.session.currentBucket() != syncBucket) {
              return;
            }
          }
          widget.session.beginObjectSync();
          var complete = false;
          final streamSource = widget.session.objectStreamSource();
          try {
            await for (final page in streamGatewayObjects(
              source: streamSource,
            )) {
              if (!mounted ||
                  generation != _syncGeneration ||
                  widget.session.currentBucket() != syncBucket) {
                break;
              }
              widget.session.applyObjectPage(page: page);
              if (mounted) _refreshFromSession();
            }
            complete =
                mounted &&
                generation == _syncGeneration &&
                widget.session.currentBucket() == syncBucket;
          } finally {
            streamSource.dispose();
            if (generation == _syncGeneration) {
              _syncInProgress = false;
              widget.session.finishObjectSync(complete: complete);
              if (mounted) _refreshFromSession();
            }
          }
          if (complete &&
              mounted &&
              generation == _syncGeneration &&
              widget.session.currentBucket() == syncBucket) {
            _hasCompletedInitialSync = true;
            _gatewaySyncError = null;
            final pending = await widget.session.fetchPendingDatamaps(
              bucket: syncBucket,
            );
            if (mounted &&
                generation == _syncGeneration &&
                widget.session.currentBucket() == syncBucket) {
              widget.session.applyDatamapUpdates(
                updates: pending,
                bucket: syncBucket,
              );
            }
          }
        } catch (e) {
          debugPrint('Gateway sync error: $e');
          if (mounted && generation == _syncGeneration) {
            final cleanErr = S3nomiErrorFormatter.format(
              e,
              context.l10n,
              singleLine: true,
            );
            final changed = _gatewaySyncError != cleanErr;
            setState(() {
              _gatewaySyncError = cleanErr;
            });
            if (changed || showSyncErrorSnackBar) {
              AppAccessibility.announce(
                context,
                context.l10n.gatewaySyncFailedMessage(cleanErr),
              );
            }
            if (showSyncErrorSnackBar) {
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
          }
        } finally {
          if (generation == _syncGeneration) {
            _syncInProgress = false;
          }
        }
        if (!mounted) return;
        _refreshFromSession();
      }
    } catch (e) {
      debugPrint('Error loading state from Rust: $e');
    }
  }

  Future<void> _syncRemotePrefixIntoSession(
    String normalizedPrefix,
    String expectedBucket,
  ) async {
    final baseSource = widget.session.objectStreamSource();
    final GatewayListSource source;
    try {
      source = baseSource.withBucket(bucket: expectedBucket);
    } finally {
      baseSource.dispose();
    }
    try {
      final isGatewayConfigured =
          source.bucket().trim().isNotEmpty && source.isConfigured();
      if (!isGatewayConfigured) return;

      await for (final page in streamGatewayObjects(
        source: source,
        prefix: normalizedPrefix,
      )) {
        if (!mounted || widget.session.currentBucket() != expectedBucket) {
          return;
        }
        final existingKeys = widget.session
            .listObjects(bucket: expectedBucket)
            .map((o) => o.key)
            .toSet();
        final missing = page
            .where(
              (item) =>
                  (item.key.startsWith(normalizedPrefix) ||
                      item.key == normalizedPrefix) &&
                  !existingKeys.contains(item.key),
            )
            .toList();
        if (missing.isNotEmpty) {
          widget.session.addObjectsBatch(
            items: missing,
            bucket: expectedBucket,
          );
        }
      }
    } finally {
      source.dispose();
    }
  }

  void _navigateIntoFolder(String folder) {
    if (_hasOverlappingDelete(folder)) return;
    _focusedFolderPrefix = null;
    _focusedObjectKey = null;
    setState(() {
      _currentPrefix = folder;
    });
    _refreshLocalStateFromRust();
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
    if (_currentPrefix.isEmpty) return;
    _focusedFolderPrefix = null;
    _focusedObjectKey = null;
    String stripped = _currentPrefix.endsWith('/')
        ? _currentPrefix.substring(0, _currentPrefix.length - 1)
        : _currentPrefix;
    int lastSlash = stripped.lastIndexOf('/');
    String parentPrefix = lastSlash >= 0
        ? stripped.substring(0, lastSlash + 1)
        : '';
    setState(() {
      _currentPrefix = parentPrefix;
    });
    _refreshLocalStateFromRust();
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
    _focusedFolderPrefix = null;
    _focusedObjectKey = null;
    setState(() {
      _currentPrefix = prefix;
    });
    _refreshLocalStateFromRust();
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
              _restorePendingTriggerFocus();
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
    _lastTriggerFocusNode = _newFolderFocusNode;
    unawaited(
      showExplorerNewFolderDialog(
        context: context,
        isCupertino: _isCupertino,
        isFluent: _isFluent,
        currentPrefix: _currentPrefix,
        returnFocusNode: _newFolderFocusNode,
        onFolderConfirmed: (fullPath) =>
            unawaited(_startSyncFolderUpload(fullPath)),
      ),
    );
  }

  void _updateExplorerState(VoidCallback fn) {
    setState(fn);
  }

  @override
  Widget build(BuildContext context) {
    final screenWidth = MediaQuery.of(context).size.width;
    final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
    final isDesktop = screenMode == AppScreenMode.desktopTablet;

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
              backgroundColor: _isCupertino
                  ? cupertino.CupertinoColors.systemGroupedBackground
                        .resolveFrom(context)
                  : (_isFluent
                        ? fluent.FluentTheme.maybeOf(context)
                              ?.scaffoldBackgroundColor
                        : null),
              floatingActionButton: _buildFabUpload(),
              body: DropTarget(
                enable: widget.isActive,
                onDragEntered: (detail) {
                  if (!widget.isActive) return;
                  setState(() => _isDragging = true);
                },
                onDragExited: (detail) {
                  if (_isDragging) {
                    setState(() => _isDragging = false);
                  }
                },
                onDragDone: (detail) async {
                  if (_isDragging) {
                    setState(() => _isDragging = false);
                  }
                  if (!widget.isActive) return;
                  final initialBucket = widget.session.currentBucket();
                  final initialBucketGen = _bucketSwitchGeneration;
                  final initialPrefix = _currentPrefix;
                  final messenger = ScaffoldMessenger.of(context);
                  int uploadedCount = 0;
                  int partialErrorCount = 0;
                  String? dropError;
                  for (final xfile in detail.files) {
                    if (!_isSameBucketSession(
                      initialBucket,
                      initialBucketGen,
                    )) {
                      break;
                    }
                    Uint8List? macosSecurityBookmark;
                    bool macosBookmarkStarted = false;
                    if (AppleStorageBridge.isMacOSPlatform) {
                      final bm = xfile.extraAppleBookmark;
                      if (bm != null && bm.isNotEmpty) {
                        macosSecurityBookmark = bm;
                      }
                    }
                    try {
                      if (macosSecurityBookmark != null) {
                        try {
                          macosBookmarkStarted = await DesktopDrop.instance
                              .startAccessingSecurityScopedResource(
                                bookmark: macosSecurityBookmark,
                              );
                        } on MissingPluginException {
                          macosBookmarkStarted = false;
                        } catch (e) {
                          debugPrint(
                            'macOS startAccessingSecurityScopedResource warning: $e',
                          );
                        }
                      }

                      if (localDirectoryExistsSync(xfile.path)) {
                        final baseDirName = localDirectoryLeafName(
                          xfile.path,
                          fallback: 'folder',
                        );
                        final result = await _uploadDirectoryRecursive(
                          xfile.path,
                          baseDirName,
                          bucket: initialBucket,
                          prefix: initialPrefix,
                          syncGatewayOnComplete: false,
                        );
                        uploadedCount += result.uploadedCount;
                        partialErrorCount += result.errorCount;
                      } else if (kIsWeb && xfile is DropItemDirectory) {
                        final baseDirName = xfile.name.isNotEmpty
                            ? xfile.name
                            : localDirectoryLeafName(
                                xfile.path,
                                fallback: 'folder',
                              );
                        final dropFiles = <WebUploadFileSliceSource>[];
                        final dropEmptyDirs = <String>[];
                        Future<void> collectDroppedWebDir(
                          DropItemDirectory dirItem,
                          String relPrefix,
                        ) async {
                          if (dirItem.children.isEmpty &&
                              relPrefix.isNotEmpty) {
                            dropEmptyDirs.add('$relPrefix/');
                            return;
                          }
                          for (final child in dirItem.children) {
                            final childName = child.name.isNotEmpty
                                ? child.name
                                : localDirectoryLeafName(
                                    child.path,
                                    fallback: 'item',
                                  );
                            final childRel = relPrefix.isEmpty
                                ? childName
                                : '$relPrefix/$childName';
                            if (child is DropItemDirectory) {
                              await collectDroppedWebDir(child, childRel);
                            } else {
                              final len = await child.length();
                              dropFiles.add(
                                WebUploadFileSliceSource(
                                  relPath: childRel,
                                  sizeBytes: len,
                                  getLength: () async => len,
                                  openRead: child.openRead,
                                ),
                              );
                            }
                          }
                        }

                        await collectDroppedWebDir(xfile, '');
                        if (!_isSameBucketSession(
                          initialBucket,
                          initialBucketGen,
                        )) {
                          break;
                        }
                        final result = await _uploadWebSliceEntriesRecursive(
                          picked: WebPickedDirectoryForUpload(
                            folderName: baseDirName,
                            files: dropFiles,
                            emptyDirs: dropEmptyDirs,
                          ),
                          bucket: initialBucket,
                          prefix: initialPrefix,
                          emitCompletionSnackbars: false,
                        );
                        uploadedCount += result.uploadedCount;
                        partialErrorCount += result.errorCount;
                      } else {
                        final targetKey = '$initialPrefix${xfile.name}';
                        if (localFileExistsSync(xfile.path)) {
                          await _uploadFile(
                            targetKey,
                            xfile.path,
                            isSync: !_fastMode,
                            bucket: initialBucket,
                          );
                        } else if (kIsWeb) {
                          await streamUploadSlicesOnWeb(
                            session: widget.session,
                            getLength: xfile.length,
                            openRead: xfile.openRead,
                            key: targetKey,
                            isSync: !_fastMode,
                            bucket: initialBucket,
                            shouldAbort: () =>
                                !mounted ||
                                !_isSameBucketSession(
                                  initialBucket,
                                  initialBucketGen,
                                ),
                          );
                        } else {
                          final bytes = await xfile.readAsBytes();
                          try {
                            if (!_isSameBucketSession(
                              initialBucket,
                              initialBucketGen,
                            )) {
                              break;
                            }
                            await _uploadBytes(
                              targetKey,
                              bytes,
                              isSync: !_fastMode,
                              bucket: initialBucket,
                            );
                          } finally {
                            bytes.fillRange(0, bytes.length, 0);
                          }
                        }
                        if (!_isSameBucketSession(
                          initialBucket,
                          initialBucketGen,
                        )) {
                          break;
                        }
                        uploadedCount++;
                        _refreshLocalStateFromRust();
                      }
                    } catch (e) {
                      dropError = context.mounted
                          ? S3nomiErrorFormatter.format(e, context.l10n)
                          : S3nomiErrorFormatter.cleanMessage(e);
                      debugPrint('Error reading dropped item: $e');
                    } finally {
                      if (macosBookmarkStarted &&
                          macosSecurityBookmark != null) {
                        try {
                          await DesktopDrop.instance
                              .stopAccessingSecurityScopedResource(
                                bookmark: macosSecurityBookmark,
                              );
                        } catch (_) {}
                      }
                      if (AppleStorageBridge.isMacOSPlatform &&
                          xfile.fromPromise &&
                          xfile.path
                              .replaceAll('\\', '/')
                              .contains('/Drops/')) {
                        if (localDirectoryExistsSync(xfile.path)) {
                          for (final f in listLocalDirectoryFilesSync(
                            xfile.path,
                          )) {
                            scrubAndDeleteLocalTempFileSync(f);
                          }
                          deleteLocalDirectorySync(xfile.path);
                        } else {
                          scrubAndDeleteLocalTempFileSync(xfile.path);
                        }
                      }
                    }
                  }
                  if (!context.mounted ||
                      !_isSameBucketSession(initialBucket, initialBucketGen)) {
                    return;
                  }
                  unawaited(_loadStateFromRust(syncGateway: true));
                  final l10n = context.l10n;
                  if (dropError != null) {
                    debugPrint('Drop upload failed: $dropError');
                    logStderr('Drop upload failed: $dropError');
                    messenger.hideCurrentSnackBar();
                    messenger.showSnackBar(
                      SnackBar(
                        key: AppKeys.snackbarDropError,
                        content: SelectableText(
                          l10n.dropUploadFailedSnackbar(dropError),
                        ),
                        backgroundColor: Colors.red.shade800,
                        duration: const Duration(seconds: 45),
                        action: SnackBarAction(
                          label: l10n.dismissUpper,
                          textColor: Colors.white,
                          onPressed: () => messenger.hideCurrentSnackBar(),
                        ),
                      ),
                    );
                    AppAccessibility.announce(
                      context,
                      l10n.dropUploadFailedSnackbar(dropError),
                    );
                  } else if (uploadedCount > 0) {
                    final targetLabel = initialPrefix.isEmpty
                        ? l10n.rootCrumbLabel
                        : initialPrefix;
                    if (partialErrorCount == 0) {
                      messenger.hideCurrentSnackBar();
                      messenger.showSnackBar(
                        SnackBar(
                          key: AppKeys.snackbarDropSuccess,
                          content: Text(
                            l10n.dropUploadSuccessSnackbar(
                              uploadedCount,
                              targetLabel,
                            ),
                          ),
                          backgroundColor: Colors.green,
                        ),
                      );
                    }
                    AppAccessibility.announce(
                      context,
                      l10n.dropUploadSuccessAnnouncement(
                        uploadedCount,
                        targetLabel,
                      ),
                    );
                  }
                },
                child: AnimatedContainer(
                  duration: const Duration(milliseconds: 200),
                  decoration: BoxDecoration(
                    border: Border.all(
                      color: _isDragging
                          ? Theme.of(context).colorScheme.primary
                          : Colors.transparent,
                      width: _isDragging ? 2.5 : 1.0,
                    ),
                    color: _isDragging
                        ? Theme.of(context).colorScheme.primaryContainer
                              .withAlpha(40)
                        : Colors.transparent,
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      // Sticky Primary Bar: Breadcrumbs & New Folder button
                      Padding(
                        padding: const EdgeInsets.fromLTRB(24, 20, 24, 8),
                        child: Center(
                          child: ConstrainedBox(
                            constraints: BoxConstraints(
                              maxWidth: isDesktop ? 1000 : 700,
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                if (_isDragging)
                                  Container(
                                    padding: const EdgeInsets.symmetric(
                                      vertical: 12,
                                    ),
                                    margin: const EdgeInsets.only(bottom: 12),
                                    decoration: BoxDecoration(
                                      color: Theme.of(context)
                                          .colorScheme
                                          .primaryContainer
                                          .withAlpha(140),
                                      borderRadius: BorderRadius.circular(8),
                                    ),
                                    child: Row(
                                      mainAxisAlignment:
                                          MainAxisAlignment.center,
                                      children: [
                                        Icon(
                                          Icons.file_download,
                                          color: Theme.of(context)
                                              .colorScheme
                                              .primary,
                                        ),
                                        const SizedBox(width: 8),
                                        Text(
                                          context.l10n.dropToUploadBanner(
                                            _currentPrefix.isEmpty
                                                ? context.l10n.rootCrumbLabel
                                                : _currentPrefix,
                                          ),
                                          style: TextStyle(
                                            fontWeight: FontWeight.bold,
                                            color: Theme.of(context)
                                                .colorScheme
                                                .primary,
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                _buildBreadcrumbs(),
                              ],
                            ),
                          ),
                        ),
                      ),

                      // Scrollable Storage Contents (Expands to bottom; drag target fills all empty space)
                      Expanded(
                        child: LayoutBuilder(
                          builder: (context, viewportConstraints) {
                            final maxContentWidth = isDesktop ? 1000.0 : 700.0;
                            final availableWidth =
                                viewportConstraints.maxWidth.isFinite
                                ? (viewportConstraints.maxWidth - 48.0).clamp(
                                    0.0,
                                    double.infinity,
                                  )
                                : maxContentWidth;
                            final extraHorizontal =
                                (availableWidth - maxContentWidth).clamp(
                                  0.0,
                                  double.infinity,
                                );
                            final horizontalPadding =
                                24.0 + extraHorizontal / 2.0;

                            final l10n = context.l10n;
                            final uploadingKeySet = _uploadingFolders
                                .map((u) => u.key)
                                .toSet();
                            final downloadingKeySet = _downloadingFolders
                                .map((d) => d.key)
                                .toSet();
                            final deletingKeySet = _deletingFolders
                                .map((d) => d.key)
                                .toSet();
                            final normalizedCurrentPrefix =
                                s3NormalizeFolderPrefix(_currentPrefix);
                            final visibleScanningFolders = _scanningFolders
                                .where(
                                  (k) => _isDirectChildFolder(
                                    k,
                                    normalizedCurrentPrefix,
                                  ),
                                )
                                .map((k) {
                                  final cleanK = s3NormalizeFolderPrefix(k);
                                  final rel = cleanK.substring(
                                    normalizedCurrentPrefix.length,
                                  );
                                  return rel.endsWith('/')
                                      ? rel.substring(0, rel.length - 1)
                                      : rel;
                                })
                                .toList();
                            final visibleUploadingFolders = _uploadingFolders
                                .where(
                                  (u) => _isDirectChildFolder(
                                    u.key,
                                    normalizedCurrentPrefix,
                                  ),
                                )
                                .toList();
                            final visibleDownloadingFolders =
                                _downloadingFolders
                                    .where(
                                      (d) =>
                                          _isDirectChildFolder(
                                            d.key,
                                            normalizedCurrentPrefix,
                                          ) ||
                                          (normalizedCurrentPrefix.isNotEmpty &&
                                              s3NormalizeFolderPrefix(d.key) ==
                                                  normalizedCurrentPrefix),
                                    )
                                    .toList();
                            final visibleDeletingFolders = _deletingFolders
                                .where(
                                  (d) =>
                                      _isDirectChildFolder(
                                        d.key,
                                        normalizedCurrentPrefix,
                                      ) ||
                                      (normalizedCurrentPrefix.isNotEmpty &&
                                          s3NormalizeFolderPrefix(d.key) ==
                                              normalizedCurrentPrefix),
                                )
                                .toList();
                            final visibleSubfolders = _subfolders
                                .where(
                                  (f) =>
                                      !_scanningFolders.contains(f) &&
                                      !uploadingKeySet.contains(f) &&
                                      !downloadingKeySet.contains(f) &&
                                      !deletingKeySet.contains(f),
                                )
                                .toList();
                            final directChildDownloadingCount =
                                _downloadingFolders
                                    .where(
                                      (d) => _isDirectChildFolder(
                                        d.key,
                                        _currentPrefix,
                                      ),
                                    )
                                    .length;
                            final directChildDeletingCount = _deletingFolders
                                .where(
                                  (d) => _isDirectChildFolder(
                                    d.key,
                                    _currentPrefix,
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
                                hasTransferTiles ||
                                visibleSubfolders.isNotEmpty;
                            final isEmpty =
                                !hasFoldersOrTransferTiles && _files.isEmpty;

                            final subfolderIndexByKey = <String, int>{
                              for (int i = 0; i < visibleSubfolders.length; i++)
                                AppKeys.subfolderItemValue(
                                  visibleSubfolders[i],
                                ): i,
                            };
                            final fileIndexByKey = <String, int>{
                              for (int i = 0; i < _files.length; i++)
                                AppKeys.fileItemValue(_files[i].key): i,
                            };

                            return CustomScrollView(
                              key: AppKeys.viewBucketExplorer,
                              slivers: [
                                SliverPadding(
                                  padding: EdgeInsets.fromLTRB(
                                    horizontalPadding,
                                    8,
                                    horizontalPadding,
                                    (visibleSubfolders.isEmpty &&
                                            _files.isEmpty)
                                        ? 100
                                        : 0,
                                  ),
                                  sliver: SliverToBoxAdapter(
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.stretch,
                                      children: [
                                        Semantics(
                                          header: true,
                                          child: availableWidth < 520
                                              ? Wrap(
                                                  alignment: WrapAlignment
                                                      .spaceBetween,
                                                  crossAxisAlignment:
                                                      WrapCrossAlignment.center,
                                                  spacing: 8,
                                                  runSpacing: 8,
                                                  children: [
                                                    Text(
                                                      _currentPrefix.isEmpty
                                                          ? l10n.rootContentsHeader(
                                                              _selectedBucket,
                                                              totalFolderCount,
                                                              _files.length,
                                                            )
                                                          : l10n.prefixContentsHeader(
                                                              _selectedBucket,
                                                              _currentPrefix,
                                                              totalFolderCount,
                                                              _files.length,
                                                            ),
                                                      style: const TextStyle(
                                                        fontSize: 18,
                                                        fontWeight:
                                                            FontWeight.bold,
                                                      ),
                                                    ),
                                                    ConstrainedBox(
                                                      constraints:
                                                          BoxConstraints(
                                                            maxWidth:
                                                                availableWidth,
                                                          ),
                                                      child: Row(
                                                        mainAxisSize:
                                                            MainAxisSize.min,
                                                        children: [
                                                          Flexible(
                                                            child:
                                                                _buildFastModeToggle(),
                                                          ),
                                                          const SizedBox(
                                                            width: 8,
                                                          ),
                                                          _buildRefreshButton(),
                                                        ],
                                                      ),
                                                    ),
                                                  ],
                                                )
                                              : Row(
                                                  mainAxisAlignment:
                                                      MainAxisAlignment
                                                          .spaceBetween,
                                                  children: [
                                                    Expanded(
                                                      child: Text(
                                                        _currentPrefix.isEmpty
                                                            ? l10n.rootContentsHeader(
                                                                _selectedBucket,
                                                                totalFolderCount,
                                                                _files.length,
                                                              )
                                                            : l10n.prefixContentsHeader(
                                                                _selectedBucket,
                                                                _currentPrefix,
                                                                totalFolderCount,
                                                                _files.length,
                                                              ),
                                                        style: const TextStyle(
                                                          fontSize: 18,
                                                          fontWeight:
                                                              FontWeight.bold,
                                                        ),
                                                      ),
                                                    ),
                                                    ConstrainedBox(
                                                      constraints:
                                                          BoxConstraints(
                                                            maxWidth:
                                                                availableWidth *
                                                                0.65,
                                                          ),
                                                      child: Row(
                                                        mainAxisSize:
                                                            MainAxisSize.min,
                                                        children: [
                                                          Flexible(
                                                            child:
                                                                _buildFastModeToggle(),
                                                          ),
                                                          const SizedBox(
                                                            width: 8,
                                                          ),
                                                          _buildRefreshButton(),
                                                        ],
                                                      ),
                                                    ),
                                                  ],
                                                ),
                                        ),
                                        const Divider(),
                                        if (_gatewaySyncError != null)
                                          Builder(
                                            builder: (errBannerCtx) {
                                              final isDark = _isCupertino
                                                  ? cupertino.CupertinoTheme.of(
                                                          errBannerCtx,
                                                        ).brightness ==
                                                        Brightness.dark
                                                  : (_isFluent
                                                        ? fluent.FluentTheme.maybeOf(
                                                                errBannerCtx,
                                                              )?.brightness ==
                                                              Brightness.dark
                                                        : Theme.of(errBannerCtx)
                                                                  .brightness ==
                                                              Brightness.dark);
                                              final errFg = isDark
                                                  ? Colors.redAccent.shade100
                                                  : Colors.red.shade900;
                                              return Semantics(
                                                liveRegion: true,
                                                label: l10n
                                                    .gatewaySyncFailedMessage(
                                                      _gatewaySyncError!,
                                                    ),
                                                child: Container(
                                                  key: AppKeys
                                                      .bannerGatewaySyncError,
                                                  margin: const EdgeInsets.only(
                                                    bottom: 12,
                                                  ),
                                                  padding:
                                                      const EdgeInsets.symmetric(
                                                        horizontal: 14,
                                                        vertical: 10,
                                                      ),
                                                  decoration: BoxDecoration(
                                                    color: Colors.red.withAlpha(
                                                      28,
                                                    ),
                                                    borderRadius:
                                                        BorderRadius.circular(
                                                          8,
                                                        ),
                                                    border: Border.all(
                                                      color: errFg,
                                                    ),
                                                  ),
                                                  child: Row(
                                                    children: [
                                                      Icon(
                                                        Icons.error_outline,
                                                        color: errFg,
                                                        size: 20,
                                                      ),
                                                      const SizedBox(width: 10),
                                                      Expanded(
                                                        child: Text(
                                                          l10n.gatewaySyncFailedMessage(
                                                            _gatewaySyncError!,
                                                          ),
                                                          key: AppKeys
                                                              .textGatewaySyncError,
                                                          maxLines: 2,
                                                          overflow: TextOverflow
                                                              .ellipsis,
                                                          style: TextStyle(
                                                            color: errFg,
                                                            fontSize: 13,
                                                          ),
                                                        ),
                                                      ),
                                                      TextButton(
                                                        key: AppKeys
                                                            .btnRetryGatewaySync,
                                                        style:
                                                            TextButton.styleFrom(
                                                              minimumSize:
                                                                  const Size(
                                                                    48,
                                                                    48,
                                                                  ),
                                                            ),
                                                        onPressed: () =>
                                                            _loadStateFromRust(
                                                              syncGateway: true,
                                                              showSyncErrorSnackBar:
                                                                  true,
                                                            ),
                                                        child: Text(
                                                          l10n.retryUpper,
                                                        ),
                                                      ),
                                                      IconButton(
                                                        key: AppKeys
                                                            .btnDismissGatewaySyncError,
                                                        constraints:
                                                            const BoxConstraints(
                                                              minWidth: 48,
                                                              minHeight: 48,
                                                            ),
                                                        icon: Icon(
                                                          Icons.close,
                                                          size: 18,
                                                          color: errFg,
                                                        ),
                                                        tooltip: l10n
                                                            .dismissGatewaySyncErrorTooltip,
                                                        onPressed: () {
                                                          setState(() {
                                                            _gatewaySyncError =
                                                                null;
                                                          });
                                                        },
                                                      ),
                                                    ],
                                                  ),
                                                ),
                                              );
                                            },
                                          ),
                                        if (isEmpty)
                                          Padding(
                                            padding: const EdgeInsets.all(32.0),
                                            child: Center(
                                              child: Text(
                                                l10n.emptyFolderMessage,
                                              ),
                                            ),
                                          ),
                                        for (final scanningName
                                            in visibleScanningFolders) ...[
                                          _buildScanningFolderTile(
                                            scanningName,
                                          ),
                                          const SizedBox(height: 6),
                                        ],
                                        for (
                                          int idx = 0;
                                          idx < visibleUploadingFolders.length;
                                          idx++
                                        ) ...[
                                          _buildUploadingFolderTile(
                                            visibleUploadingFolders[idx],
                                            indicatorKey: idx == 0
                                                ? AppKeys.progressSyncUpload
                                                : AppKeys.folderSyncUploadProgress(
                                                    visibleUploadingFolders[idx]
                                                        .key,
                                                  ),
                                          ),
                                          const SizedBox(height: 6),
                                        ],
                                        for (final downloading
                                            in visibleDownloadingFolders) ...[
                                          _buildDownloadingFolderTile(
                                            downloading,
                                          ),
                                          const SizedBox(height: 6),
                                        ],
                                        for (final deleting
                                            in visibleDeletingFolders) ...[
                                          _buildDeletingFolderTile(deleting),
                                          const SizedBox(height: 6),
                                        ],
                                      ],
                                    ),
                                  ),
                                ),
                                if (visibleSubfolders.isNotEmpty)
                                  SliverPadding(
                                    padding: EdgeInsets.fromLTRB(
                                      horizontalPadding,
                                      0,
                                      horizontalPadding,
                                      _files.isEmpty ? 100 : 0,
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
                                        final showDivider =
                                            idx > 0 || hasTransferTiles;
                                        return Column(
                                          key: AppKeys.subfolderItem(folder),
                                          mainAxisSize: MainAxisSize.min,
                                          crossAxisAlignment:
                                              CrossAxisAlignment.stretch,
                                          children: [
                                            if (showDivider)
                                              const Divider(height: 1),
                                            _buildFolderTile(idx, folder),
                                          ],
                                        );
                                      },
                                    ),
                                  ),
                                if (hasFoldersOrTransferTiles &&
                                    _files.isNotEmpty)
                                  SliverPadding(
                                    padding: EdgeInsets.symmetric(
                                      horizontal: horizontalPadding,
                                    ),
                                    sliver: const SliverToBoxAdapter(
                                      child: Divider(height: 8, thickness: 1),
                                    ),
                                  ),
                                if (_files.isNotEmpty)
                                  SliverPadding(
                                    padding: EdgeInsets.fromLTRB(
                                      horizontalPadding,
                                      0,
                                      horizontalPadding,
                                      100,
                                    ),
                                    sliver: SliverList.builder(
                                      itemCount: _files.length,
                                      findChildIndexCallback: (Key key) {
                                        if (key is ValueKey<String>) {
                                          return fileIndexByKey[key.value];
                                        }
                                        return null;
                                      },
                                      itemBuilder: (context, idx) {
                                        final item = _files[idx];
                                        final showDivider = idx > 0;
                                        return Column(
                                          key: AppKeys.fileItem(item.key),
                                          mainAxisSize: MainAxisSize.min,
                                          crossAxisAlignment:
                                              CrossAxisAlignment.stretch,
                                          children: [
                                            if (showDivider)
                                              const Divider(height: 1),
                                            _buildObjectTile(idx),
                                          ],
                                        );
                                      },
                                    ),
                                  ),
                              ],
                            );
                          },
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
