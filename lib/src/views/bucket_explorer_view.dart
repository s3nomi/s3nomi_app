import 'dart:async';
import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/cupertino.dart' as cupertino;
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../l10n/l10n.dart';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/folder_transfer_workers.dart';
import '../utils/platform_io.dart';
import 'explorer/explorer_breadcrumbs.dart';
import 'explorer/explorer_dialogs.dart';
import 'explorer/transfer_folder_tiles.dart';
import 'secure_code_view.dart';
import 'upload_dialog.dart';

export '../models/folder_transfer_models.dart';
export '../utils/folder_transfer_workers.dart';
export '../widgets/pulsing_progress_bar.dart';
export 'explorer/explorer_breadcrumbs.dart';
export 'explorer/explorer_dialogs.dart';
export 'explorer/transfer_folder_tiles.dart';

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
  final Function({String? filePath, String? title, String? bucket})? onOpenCodeVault;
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

class _StorageExplorerViewState extends State<StorageExplorerView> {
  static final Map<int, String> _pendingRestoreObjectKeyBySession = {};

  List<String> _buckets = [];
  List<String> _subfolders = [];
  List<ObjectMetadata> _files = [];
  String _currentPrefix = '';
  late String _selectedBucket;
  bool _isDragging = false;
  bool _fastMode = true;
  // Parallel upload isolates; kept below the HTTP pool's idle size (32).
  static const int _maxUploadWorkers = 4;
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
  int _syncGeneration = 0;
  bool _syncInProgress = false;
  String? _gatewaySyncError;

  final FocusNode _explorerFocusNode = FocusNode(debugLabel: 'storage_explorer');
  final FocusNode _fabUploadFocusNode = FocusNode(debugLabel: 'fab_upload');
  final FocusNode _newFolderFocusNode = FocusNode(debugLabel: 'btn_new_folder');
  final FocusNode _upButtonFocusNode = FocusNode(debugLabel: 'btn_navigate_up');
  final FocusNode _refreshButtonFocusNode = FocusNode(debugLabel: 'btn_refresh_objects');
  final FocusNode _fastModeFocusNode = FocusNode(debugLabel: 'btn_toggle_fast_mode');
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

  FocusNode _getFolderScopeFocusNode(String folder) {
    return _folderScopeFocusNodes.putIfAbsent(folder, () {
      final node = FocusNode(debugLabel: 'scope_folder_$folder');
      node.addListener(() {
        if (node.hasFocus) {
          _focusedFolderPrefix = folder;
          _focusedObjectKey = null;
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
        }
      });
      return node;
    });
  }

  FocusNode _getObjectScopeFocusNode(String key) {
    return _objectScopeFocusNodes.putIfAbsent(key, () {
      final node = FocusNode(debugLabel: 'scope_object_$key');
      node.addListener(() {
        if (node.hasFocus) {
          _focusedObjectKey = key;
          _focusedFolderPrefix = null;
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
      target = _objectOptionsFocusNodes[pendingKey] ??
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

  void _pruneMapFocusNodes(
    Map<String, FocusNode> map,
    Set<String> activeKeys,
  ) {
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

    if (_focusedFolderPrefix != null && !activeFolders.contains(_focusedFolderPrefix)) {
      _focusedFolderPrefix = null;
    }
    if (_focusedObjectKey != null && !activeFileKeys.contains(_focusedObjectKey)) {
      _focusedObjectKey = null;
    }

    if (_deferredDisposeFocusNodes.isNotEmpty && !_flushDeferredFocusNodesScheduled) {
      _flushDeferredFocusNodesScheduled = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        _flushDeferredFocusNodesScheduled = false;
        _flushDeferredDisposeFocusNodes();
      });
    }
  }

  @override
  void didUpdateWidget(StorageExplorerView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final becameActive = !oldWidget.isActive && widget.isActive;
    if (becameActive) {
      _restorePendingTriggerFocus();
    }
    final nextBucket = widget.selectedBucket ?? widget.session.currentBucket();
    if (nextBucket.isNotEmpty && nextBucket != _selectedBucket) {
      widget.session.cancelActiveTransfers();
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
      _reservedDownloadTargetDirs.clear();
      _downloadedTargetDirOwners.clear();
      _inFlightObjectDownloadKeys.clear();
      _inFlightObjectDeleteKeys.clear();
      if (widget.session.currentBucket() != nextBucket) {
        widget.session.selectBucket(name: nextBucket);
      }
      _selectedBucket = nextBucket;
      _currentPrefix = '';
      _focusedFolderPrefix = null;
      _focusedObjectKey = null;
      _pruneStaleFocusNodes(const <String>{}, const <String>{});
      _syncGeneration++;
      _syncInProgress = false;
      _gatewaySyncError = null;
      _loadStateFromRust();
    } else if (becameActive) {
      _loadStateFromRust();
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
    _loadStateFromRust();
    _datamapPollingTimer = Timer.periodic(const Duration(minutes: 1), (_) {
      _pollDatamapsFromGateway();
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
    _datamapPollingTimer?.cancel();
    widget.session.cancelActiveTransfers();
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
      final pending = await widget.session.fetchPendingDatamaps(bucket: initialBucket);
      if (!mounted || generation != _syncGeneration || widget.session.currentBucket() != initialBucket) {
        return;
      }
      final updated = (widget.session.applyDatamapUpdates(
        updates: pending,
        bucket: initialBucket,
      )).toInt();
      if (updated > 0 && mounted) {
        final l10n = context.l10n;
        setState(() {});
        _loadStateFromRust(syncGateway: false);
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: Text(l10n.autonomiConfirmedDatamapsSnackbar(updated)),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 3),
          ),
        );
        AppAccessibility.announce(context, l10n.updatedDatamapsAnnouncement(updated));
      }
    } catch (e) {
      debugPrint('Datamap polling error: $e');
    }
  }

  bool _isDirectChildFolder(String folderKey, String prefix) {
    final cleanKey = folderKey.endsWith('/') ? folderKey : '$folderKey/';
    final cleanPrefix = prefix.isEmpty || prefix.endsWith('/') ? prefix : '$prefix/';
    if (cleanKey == cleanPrefix) return false;
    if (!cleanKey.startsWith(cleanPrefix)) return false;
    final rel = cleanKey.substring(cleanPrefix.length);
    final firstSlash = rel.indexOf('/');
    return firstSlash != -1 && firstSlash == rel.length - 1;
  }

  bool _isDirectChildFile(String fileKey, String prefix) {
    final cleanPrefix = prefix.isEmpty || prefix.endsWith('/') ? prefix : '$prefix/';
    if (!fileKey.startsWith(cleanPrefix)) return false;
    final rel = fileKey.substring(cleanPrefix.length);
    return !rel.contains('/');
  }

  bool _hasOverlappingUpload(String folderPrefix) {
    return _scanningFolders.any((p) => doTransferPrefixesOverlap(p, folderPrefix)) ||
        _activeUploadRootPrefixes.any((p) => doTransferPrefixesOverlap(p, folderPrefix)) ||
        _uploadingFolders.any((u) => doTransferPrefixesOverlap(u.key, folderPrefix));
  }

  bool _hasOverlappingDownload(String folderPrefix) {
    return _inFlightDownloadKeys.any((p) => doTransferPrefixesOverlap(p, folderPrefix)) ||
        _downloadingFolders.any((d) => doTransferPrefixesOverlap(d.key, folderPrefix));
  }

  bool _hasOverlappingDelete(String folderPrefix) {
    return _deletingFolders.any((d) => doTransferPrefixesOverlap(d.key, folderPrefix));
  }

  bool _hasAnyOverlappingFolderTransfer(String folderPrefix) {
    return _hasOverlappingUpload(folderPrefix) ||
        _hasOverlappingDownload(folderPrefix) ||
        _hasOverlappingDelete(folderPrefix);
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

  Future<void> _loadStateFromRust({
    bool syncGateway = true,
    bool showSyncErrorSnackBar = false,
  }) async {
    try {
      _refreshFromSession();
      if (syncGateway) {
        final source = widget.session.objectStreamSource();
        final isGatewayConfigured =
            source.endpoint.trim().isNotEmpty &&
            source.accessKey.trim().isNotEmpty &&
            source.secretKey.trim().isNotEmpty;
        if (!isGatewayConfigured) {
          return;
        }
        final generation = ++_syncGeneration;
        _syncInProgress = true;
        try {
          // A newer sync (e.g. bucket switch or disposal) supersedes this one; a stale
          // stream must not touch the shared session sync state.
          final meta = await widget.session.fetchGatewayMetadata();
          if (!mounted || generation != _syncGeneration) return;
          widget.session.applyGatewaySnapshot(snapshot: meta);
          final syncBucket = widget.session.currentBucket();
          widget.session.beginObjectSync();
          var complete = false;
          try {
            await for (final page in streamGatewayObjects(
              source: widget.session.objectStreamSource(),
            )) {
              if (!mounted ||
                  generation != _syncGeneration ||
                  widget.session.currentBucket() != syncBucket) {
                break;
              }
              widget.session.applyObjectPage(page: page);
              if (mounted) _refreshFromSession();
            }
            complete = mounted &&
                generation == _syncGeneration &&
                widget.session.currentBucket() == syncBucket;
          } finally {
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
            _gatewaySyncError = null;
            final pending = await widget.session.fetchPendingDatamaps(bucket: syncBucket);
            if (mounted &&
                generation == _syncGeneration &&
                widget.session.currentBucket() == syncBucket) {
              widget.session.applyDatamapUpdates(updates: pending, bucket: syncBucket);
            }
          }
        } catch (e) {
          debugPrint('Gateway sync error: $e');
          if (mounted && generation == _syncGeneration) {
            final cleanErr = e
                .toString()
                .replaceAll('AnyhowException(', '')
                .replaceAll(')', '')
                .split('\n')
                .first
                .trim();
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
                  key: const Key('snackbar_gateway_sync_error'),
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
    final source = GatewayListSource(
      endpoint: baseSource.endpoint,
      accessKey: baseSource.accessKey,
      secretKey: baseSource.secretKey,
      bucket: expectedBucket,
    );
    final isGatewayConfigured =
        source.bucket.trim().isNotEmpty &&
        source.endpoint.trim().isNotEmpty &&
        source.accessKey.trim().isNotEmpty &&
        source.secretKey.trim().isNotEmpty;
    if (!isGatewayConfigured) return;

    await for (final page in streamGatewayObjects(source: source)) {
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
        widget.session.addObjectsBatch(items: missing, bucket: expectedBucket);
      }
    }
  }

  void _navigateIntoFolder(String folder) {
    if (_hasOverlappingDelete(folder)) return;
    _focusedFolderPrefix = null;
    _focusedObjectKey = null;
    setState(() {
      _currentPrefix = folder;
    });
    _loadStateFromRust(syncGateway: false);
    if (mounted) {
      AppAccessibility.announce(context, context.l10n.navigatedIntoFolderAnnouncement(folder));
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
    String parentPrefix = lastSlash >= 0 ? stripped.substring(0, lastSlash + 1) : '';
    setState(() {
      _currentPrefix = parentPrefix;
    });
    _loadStateFromRust(syncGateway: false);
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
    _loadStateFromRust(syncGateway: false);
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
    final targetBucket = bucket ?? widget.session.currentBucket();
    if (widget.onOpenCodeVault != null) {
      widget.onOpenCodeVault!(
        filePath: filePath,
        title: title,
        bucket: targetBucket,
      );
      return;
    }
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
        });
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
    showExplorerNewFolderDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      currentPrefix: _currentPrefix,
      returnFocusNode: _newFolderFocusNode,
      onFolderConfirmed: (fullPath) => _startSyncFolderUpload(fullPath),
    );
  }


  Future<void> _startSyncFolderUpload(String fullPath) async {
    final cleanPath = fullPath.endsWith('/') ? fullPath : '$fullPath/';
    if (cleanPath.trim().isEmpty) return;

    final cleanNormalized = cleanPath.replaceAll(RegExp(r'^/+'), '');
    final initialBucket = widget.session.currentBucket();
    final alreadyExistsInBucket = widget.session
        .listObjects(bucket: initialBucket)
        .any((o) => o.key == cleanNormalized || o.key.startsWith(cleanNormalized));

    if (_subfolders.contains(cleanPath) ||
        alreadyExistsInBucket ||
        _hasOverlappingUpload(cleanPath) ||
        _hasOverlappingDownload(cleanPath) ||
        _hasOverlappingDelete(cleanPath)) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(context.l10n.folderAlreadyExistsSnackbar)),
        );
      }
      return;
    }

    final item = UploadingFolderItem(key: cleanPath);
    setState(() {
      _uploadingFolders.add(item);
    });

    try {
      final created = await widget.session.createFolder(
        folderPath: cleanPath,
        bucket: initialBucket,
      );
      if (!mounted || widget.session.currentBucket() != initialBucket) {
        if (mounted) {
          setState(() {
            _uploadingFolders.remove(item);
          });
        }
        return;
      }
      if (!created) {
        setState(() {
          _uploadingFolders.remove(item);
        });
        _loadStateFromRust(syncGateway: false);
        ScaffoldMessenger.maybeOf(context)?.showSnackBar(
          SnackBar(content: Text(context.l10n.folderAlreadyExistsSnackbar)),
        );
        return;
      }

      final meta = widget.session
          .listObjects(bucket: initialBucket)
          .firstWhere(
            (o) => o.key == cleanNormalized || o.key == cleanPath,
            orElse: () => ObjectMetadata(
              key: cleanNormalized,
              sizeBytes: BigInt.zero,
              lastModifiedEpochMs: toPlatformInt64(
                DateTime.now().millisecondsSinceEpoch,
              ),
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.zero,
            ),
          );

      if (mounted) {
        final l10n = context.l10n;
        setState(() {
          item.progress = 1.0;
          item.status = meta.dataMap == 'spooled'
              ? l10n.folderSpooledStatus
              : l10n.datamapConfirmedStatus(meta.dataMap);
          item.resultMeta = meta;
          _uploadingFolders.remove(item);
        });
        _loadStateFromRust();
        if (widget.session.currentBucket() == initialBucket) {
          AppAccessibility.announce(
            context,
            meta.dataMap == 'spooled'
                ? l10n.folderSpooledAnnouncement(cleanPath)
                : l10n.folderCreatedWithDatamapAnnouncement(cleanPath, meta.dataMap),
          );
        }
      }
    } catch (e) {
      if (mounted) {
        final l10n = context.l10n;
        setState(() {
          _uploadingFolders.remove(item);
        });
        _loadStateFromRust(syncGateway: false);
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_folder_create_error'),
            content: Text(l10n.failedToSyncFolderMessage('$e')),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(context, l10n.failedToSyncFolderMessage('$e'));
      }
    }
  }

  Future<bool> _confirmDeleteFolderDialog(String folder) {
    return confirmDeleteFolderDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      folder: folder,
    );
  }

  Future<bool> _confirmDeleteFileDialog(String fileKey) {
    return confirmDeleteFileDialog(
      context: context,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      fileKey: fileKey,
    );
  }

  Future<void> _deleteFolder(String folderPrefix) async {
    final clean = folderPrefix.replaceAll(RegExp(r'^/+'), '');
    if (clean.replaceAll('/', '').trim().isEmpty) return;
    final normalizedPrefix = clean.endsWith('/') ? clean : '$clean/';

    // Prevent deleting a folder when it or any parent/child folder has an
    // active upload, download, or delete in flight.
    if (_hasAnyOverlappingFolderTransfer(normalizedPrefix)) {
      return;
    }

    final initialBucket = widget.session.currentBucket();
    final allObjects = widget.session.listObjects(bucket: initialBucket);
    final keysToDelete = allObjects
        .where((o) => o.key.startsWith(normalizedPrefix) || o.key == normalizedPrefix)
        .map((o) => o.key)
        .toList();

    var totalCount = keysToDelete.isEmpty ? 1 : keysToDelete.length;
    final initialL10n = context.l10n;

    final deleteItem = DeletingFolderItem(
      key: normalizedPrefix,
      totalFiles: totalCount,
      deletedFiles: 0,
      progress: 0.0,
      status: initialL10n.itemsDeletedProgress(0, totalCount, 0),
    );

    setState(() {
      _deletingFolders.add(deleteItem);
    });

    try {
      int totalRemoved = 0;

      if (_syncInProgress) {
        try {
          await _syncRemotePrefixIntoSession(normalizedPrefix, initialBucket);
        } catch (_) {}
        if (!mounted || widget.session.currentBucket() != initialBucket) return;
        final knownKeys = keysToDelete.toSet();
        for (final obj in widget.session.listObjects(bucket: initialBucket)) {
          if ((obj.key.startsWith(normalizedPrefix) ||
                  obj.key == normalizedPrefix) &&
              knownKeys.add(obj.key)) {
            keysToDelete.add(obj.key);
          }
        }
        totalCount = keysToDelete.isEmpty ? 1 : keysToDelete.length;
        deleteItem.totalFiles = totalCount;
        deleteItem.status = context.l10n.itemsDeletedProgress(0, totalCount, 0);
        if (mounted) setState(() {});
      }

      if (keysToDelete.isEmpty) {
        await widget.session.deleteFolderRemote(
          folderPrefix: normalizedPrefix,
          bucket: initialBucket,
        );
        if (!mounted || widget.session.currentBucket() != initialBucket) return;
        final removed = widget.session.removeLocalFolder(
          folderPrefix: normalizedPrefix,
          bucket: initialBucket,
        );
        totalRemoved = removed.toInt();
        deleteItem.deletedFiles = 1;
        deleteItem.progress = 1.0;
        deleteItem.status = context.l10n.itemsDeletedProgress(1, 1, 100);
        if (mounted) setState(() {});
      } else {
        const chunkSize = 16;
        int lastUiUpdateMs = 0;

        for (int i = 0; i < keysToDelete.length; i += chunkSize) {
          if (!mounted || widget.session.currentBucket() != initialBucket) break;
          final end = (i + chunkSize < keysToDelete.length) ? i + chunkSize : keysToDelete.length;
          final chunk = keysToDelete.sublist(i, end);

          final currentKey = chunk.last;
          final shortName = currentKey.substring(currentKey.lastIndexOf('/') + 1);
          deleteItem.currentFileName = shortName.isNotEmpty ? shortName : currentKey;

          await widget.session.deleteRemoteObjects(
            keys: chunk,
            bucket: initialBucket,
          );
          if (!mounted || widget.session.currentBucket() != initialBucket) break;
          final removed = (widget.session.removeLocalObjects(
            keys: chunk,
            bucket: initialBucket,
          )).toInt();
          totalRemoved += removed;

          deleteItem.deletedFiles = end;
          deleteItem.progress = (end / totalCount).clamp(0.0, 1.0);
          final pct = (deleteItem.progress * 100).toInt();
          if (mounted) {
            deleteItem.status = context.l10n.itemsDeletedProgress(end, totalCount, pct);
          }

          final now = DateTime.now().millisecondsSinceEpoch;
          if (now - lastUiUpdateMs >= 80 || end == keysToDelete.length) {
            lastUiUpdateMs = now;
            if (mounted) setState(() {});
          }

          // Yield execution to Flutter event loop so frame is rendered and window events process
          await Future<void>.delayed(const Duration(milliseconds: 10));
        }

        if (mounted && widget.session.currentBucket() == initialBucket) {
          // Clean up any remaining folder marker
          await widget.session.deleteFolderRemote(
            folderPrefix: normalizedPrefix,
            bucket: initialBucket,
          );
          if (mounted && widget.session.currentBucket() == initialBucket) {
            final leftover = widget.session
                .removeLocalFolder(
                  folderPrefix: normalizedPrefix,
                  bucket: initialBucket,
                )
                .toInt();
            totalRemoved += leftover;
          }
        }
      }

      if (mounted) {
        deleteItem.progress = 1.0;
        deleteItem.currentFileName = null;
        setState(() {});
      }

      await Future<void>.delayed(const Duration(milliseconds: 60));

      if (mounted) {
        final l10n = context.l10n;
        setState(() {
          _deletingFolders.remove(deleteItem);
          if (doesKeyFallUnderPrefix(_currentPrefix, normalizedPrefix)) {
            final stripped = normalizedPrefix.substring(0, normalizedPrefix.length - 1);
            final lastSlash = stripped.lastIndexOf('/');
            _currentPrefix = lastSlash >= 0 ? stripped.substring(0, lastSlash + 1) : '';
          }
        });
        _loadStateFromRust();

        if (widget.session.currentBucket() == initialBucket) {
          final itemsCount = totalRemoved > 0 ? totalRemoved : totalCount;
          AppAccessibility.announce(context, l10n.folderAndItemsDeletedAnnouncement(folderPrefix, itemsCount));
          final messenger = ScaffoldMessenger.maybeOf(context);
          messenger?.hideCurrentSnackBar();
          messenger?.showSnackBar(
            SnackBar(
              key: const Key('snackbar_folder_deleted'),
              content: Text(l10n.folderDeletedSnackbar(folderPrefix, itemsCount)),
              backgroundColor: Colors.orange,
            ),
          );
        }
      }
    } catch (e) {
      if (mounted) {
        final l10n = context.l10n;
        setState(() {
          _deletingFolders.remove(deleteItem);
        });
        _loadStateFromRust(syncGateway: false);
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_folder_delete_error'),
            content: Text(l10n.deleteFolderFailedMessage('$e')),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(context, l10n.deleteFolderFailedMessage('$e'));
      }
    }
  }

  void _showUploadDialog() {
    _lastTriggerFocusNode = _fabUploadFocusNode;
    final dialogBucket = _selectedBucket;
    showDialog(
      context: context,
      builder: (ctx) => UploadDialog(
        session: widget.session,
        bucket: dialogBucket,
        prefix: _currentPrefix,
        returnFocusNode: _fabUploadFocusNode,
        onUploaded: (newItem) {
          try {
            _loadStateFromRust();
            if (mounted) {
              AppAccessibility.announce(
                context,
                context.l10n.objectUploadedToBucketAnnouncement(newItem.key, dialogBucket),
              );
            }
          } catch (e) {
            if (mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  content: Text(context.l10n.errorAddingObjectSnackbar('$e')),
                  backgroundColor: Colors.red,
                ),
              );
            }
          }
        },
      ),
    ).whenComplete(() {
      if (mounted) {
        AppAccessibility.restoreFocus(_fabUploadFocusNode, _explorerFocusNode);
      }
    });
  }

  Future<ObjectMetadata> _uploadBytes(
    String targetKey,
    Uint8List rawBytes, {
    bool? isSync,
    String? bucket,
  }) async {
    validateObjectKey(key: targetKey);
    if (isSync != null) {
      return await widget.session.uploadObjectMode(
        key: targetKey,
        rawBytes: rawBytes,
        isSync: isSync,
        bucket: bucket,
      );
    }
    return await widget.session.uploadObject(
      key: targetKey,
      rawBytes: rawBytes,
      bucket: bucket,
    );
  }

  Future<ObjectMetadata> _uploadFile(
    String targetKey,
    String filePath, {
    bool? isSync,
    String? bucket,
  }) async {
    validateObjectKey(key: targetKey);
    if (kIsWeb) {
      final rawBytes = readLocalFileBytesSync(filePath);
      return await _uploadBytes(
        targetKey,
        rawBytes,
        isSync: isSync,
        bucket: bucket,
      );
    }
    if (isSync != null) {
      return await widget.session.uploadFileFromPathMode(
        key: targetKey,
        filePath: filePath,
        isSync: isSync,
        bucket: bucket,
      );
    }
    return await widget.session.uploadFileFromPath(
      key: targetKey,
      filePath: filePath,
      bucket: bucket,
    );
  }

  Future<int> _uploadDirectoryRecursive(
    String dirPath,
    String baseDirName, {
    String? bucket,
  }) async {
    if (!localDirectoryExistsSync(dirPath)) return 0;
    if (!widget.session.hasVaultKey()) {
      throw StateError(
        'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }

    final rootFolderKey = '$_currentPrefix$baseDirName/';
    final initialBucket = bucket ?? widget.session.currentBucket();

    // Prevent concurrent duplicate or overlapping parent/child folder uploads or deletes.
    if (_hasOverlappingUpload(rootFolderKey) ||
        _hasOverlappingDelete(rootFolderKey)) {
      return 0;
    }

    setState(() {
      _scanningFolders.add(rootFolderKey);
      _activeUploadRootPrefixes.add(rootFolderKey);
    });
    if (mounted) {
      AppAccessibility.announce(context, context.l10n.scanningAndIndexingFolderAnnouncement(baseDirName));
    }
    // Yield execution to allow the UI to immediately render the loading circle
    await Future<void>.delayed(const Duration(milliseconds: 60));

    final bool isTestEnv = isFlutterTestEnvironment();

    final scanArgs = DirectoryScanArgs(
      dirPath: dirPath,
      baseDirName: baseDirName,
      currentPrefix: _currentPrefix,
    );

    DirectoryScanResult scanResult;
    try {
      if (isTestEnv || kIsWeb) {
        scanResult = scanDirectoryWorker(scanArgs);
      } else {
        try {
          scanResult = await compute(scanDirectoryWorker, scanArgs);
        } catch (isolateErr, st) {
          debugPrint('Directory scan isolate error: $isolateErr\n$st; running direct scan');
          logStderr('Directory scan isolate error: $isolateErr\n$st; running direct scan');
          scanResult = scanDirectoryWorker(scanArgs);
        }
      }
    } finally {
      if (mounted) {
        setState(() {
          _scanningFolders.remove(rootFolderKey);
        });
      }
    }

    if (!mounted || widget.session.currentBucket() != initialBucket) {
      _activeUploadRootPrefixes.remove(rootFolderKey);
      return 0;
    }

    final fileKeys = scanResult.fileKeys;
    final filePaths = scanResult.filePaths;
    final discoveredFolders = scanResult.discoveredFolders;
    final folderCountMap = scanResult.folderCountMap;

    final emptyFolderKeys = <String>[];
    final nonZeroFolders = <String>[];
    for (final folderKey in discoveredFolders) {
      final totalCount = folderCountMap[folderKey] ?? 0;
      if (totalCount == 0) {
        emptyFolderKeys.add(folderKey);
      } else {
        nonZeroFolders.add(folderKey);
      }
    }

    final newFolderItems = <UploadingFolderItem>[];
    final folderItemMap = <String, UploadingFolderItem>{};

    // Register root folder item
    final rootItem = UploadingFolderItem(
      key: rootFolderKey,
      totalFiles: fileKeys.length,
      completedFiles: 0,
      progress: 0.0,
      status: '0/${fileKeys.length} confirmed',
    );
    newFolderItems.add(rootItem);
    folderItemMap[rootFolderKey] = rootItem;

    for (final folderKey in nonZeroFolders) {
      if (folderKey == rootFolderKey) continue;
      final totalCount = folderCountMap[folderKey] ?? 0;
      final item = UploadingFolderItem(
        key: folderKey,
        totalFiles: totalCount,
        completedFiles: 0,
        progress: 0.0,
        status: '0/$totalCount confirmed',
      );
      folderItemMap[folderKey] = item;
      newFolderItems.add(item);
    }

    // Sort folders alphabetically so parent folders appear before nested subfolders
    newFolderItems.sort((a, b) => a.key.compareTo(b.key));

    // If completely empty directory (0 files anywhere)
    if (fileKeys.isEmpty) {
      final foldersToCreate = <String>{rootFolderKey, ...emptyFolderKeys}.toList()
        ..sort();
      int createdFolders = 0;
      Object? folderCreateError;
      try {
        for (final folderKey in foldersToCreate) {
          if (!mounted || widget.session.currentBucket() != initialBucket) break;
          try {
            await widget.session.createFolder(
              folderPath: folderKey,
              bucket: initialBucket,
            );
            createdFolders++;
          } catch (e) {
            folderCreateError = e;
          }
        }
        _loadStateFromRust(syncGateway: false);
      } finally {
        _activeUploadRootPrefixes.remove(rootFolderKey);
      }
      if (createdFolders == 0 && folderCreateError != null) {
        throw Exception('Folder upload failed: $folderCreateError');
      }
      return createdFolders;
    }

    // Immediately register active folders in UI before file uploads begin
    setState(() {
      _uploadingFolders.addAll(newFolderItems);
    });

    int uploadedCount = 0;
    int spooledCount = 0;
    int errorCount = 0;
    Object? lastError;
    int consecutiveErrors = 0;
    int lastUiUpdateMs = 0;
    int lastRustSyncMs = 0;

    void updateFolderProgress(String fileKey, String datamap) {
      if (datamap == 'spooled') {
        spooledCount++;
      }
      int updateSlash = fileKey.indexOf('/');
      while (updateSlash != -1) {
        final prefix = fileKey.substring(0, updateSlash + 1);
        final item = folderItemMap[prefix];
        if (item != null) {
          item.completedFiles++;
          item.progress = item.totalFiles > 0
              ? (item.completedFiles / item.totalFiles).clamp(0.0, 1.0)
              : 1.0;
          item.latestDatamap = datamap;
          item.status = '${item.completedFiles}/${item.totalFiles} confirmed';

          // If a non-root subfolder completed all its files, remove it from active uploading
          if (item.key != rootFolderKey && item.completedFiles >= item.totalFiles) {
            _uploadingFolders.remove(item);
            folderItemMap.remove(prefix);
          }
        }
        updateSlash = fileKey.indexOf('/', updateSlash + 1);
      }
    }

    void updateFolderStatus(String fileKey, String status) {
      int statusSlash = fileKey.indexOf('/');
      while (statusSlash != -1) {
        final prefix = fileKey.substring(0, statusSlash + 1);
        final item = folderItemMap[prefix];
        if (item != null) {
          item.status = status;
        }
        statusSlash = fileKey.indexOf('/', statusSlash + 1);
      }
    }

    ObjectMetadata parseWorkerSuccessMap(Map msg) {
      final fileKey = msg['key'] as String;
      final datamap = msg['dataMap'] as String? ?? 'spooled';
      final meta = ObjectMetadata(
        key: fileKey,
        sizeBytes: BigInt.from(msg['sizeBytes'] as int),
        lastModifiedEpochMs: toPlatformInt64((msg['lastModifiedEpochMs'] as num).toInt()),
        dataMap: datamap,
        batchOffset: BigInt.from(msg['batchOffset'] as int),
        fileLength: BigInt.from(msg['fileLength'] as int),
      );
      uploadedCount++;
      updateFolderProgress(fileKey, datamap);
      return meta;
    }

    Timer? trailingUiTimer;
    Timer? trailingRustSyncTimer;

    void flushUiUpdate({bool syncRust = false}) {
      trailingUiTimer?.cancel();
      trailingUiTimer = null;
      lastUiUpdateMs = DateTime.now().millisecondsSinceEpoch;
      if (!mounted || widget.session.currentBucket() != initialBucket) return;
      if (syncRust) {
        trailingRustSyncTimer?.cancel();
        trailingRustSyncTimer = null;
        lastRustSyncMs = lastUiUpdateMs;
        _loadStateFromRust(syncGateway: false);
      } else {
        setState(() {});
      }
    }

    void scheduleThrottledUiUpdate({bool includeRustSync = false}) {
      final now = DateTime.now().millisecondsSinceEpoch;
      final uiElapsed = now - lastUiUpdateMs;
      final rustElapsed = now - lastRustSyncMs;

      if (includeRustSync) {
        if (rustElapsed >= 1000) {
          flushUiUpdate(syncRust: true);
          return;
        }
        trailingRustSyncTimer ??= Timer(
          Duration(milliseconds: (1000 - rustElapsed).clamp(1, 1000)),
          () {
            trailingRustSyncTimer = null;
            if (mounted && widget.session.currentBucket() == initialBucket) {
              lastRustSyncMs = DateTime.now().millisecondsSinceEpoch;
              lastUiUpdateMs = lastRustSyncMs;
              trailingUiTimer?.cancel();
              trailingUiTimer = null;
              _loadStateFromRust(syncGateway: false);
            }
          },
        );
      }

      if (uiElapsed >= 100) {
        flushUiUpdate(syncRust: false);
      } else {
        trailingUiTimer ??= Timer(
          Duration(milliseconds: (100 - uiElapsed).clamp(1, 100)),
          () {
            trailingUiTimer = null;
            if (mounted && widget.session.currentBucket() == initialBucket) {
              lastUiUpdateMs = DateTime.now().millisecondsSinceEpoch;
              setState(() {});
            }
          },
        );
      }
    }

    try {
      bool isolateRan = false;
      final poolRunner = widget.directoryUploadPoolRunner ??
          (!isTestEnv ? runDirectoryUploadIsolatePool : null);
      if (poolRunner != null) {
        final cfg = widget.session.getConfig();
        final Uint8List? derivedVaultKey = widget.session.hasVaultKey()
            ? Uint8List.fromList(widget.session.deriveVaultKey())
            : null;
        isolateRan = await poolRunner(
          config: cfg,
          bucket: initialBucket,
          derivedVaultKey: derivedVaultKey,
          filePaths: filePaths,
          fileKeys: fileKeys,
          emptyFolderKeys: emptyFolderKeys,
          isFastMode: _fastMode,
          maxUploadWorkers: _maxUploadWorkers,
          registerCancel: _activeTransferCancels.add,
          unregisterCancel: _activeTransferCancels.remove,
          shouldAbort: () {
            final abort = !mounted || widget.session.currentBucket() != initialBucket;
            if (abort) {
              widget.session.cancelActiveTransfers();
            }
            return abort;
          },
          onMessage: (msg, shutdownAll, decrementAndCheckDone) {
            final type = msg['type'];
            if (type == 'starting') {
              final fileKey = msg['key'] as String;
              final fileName = msg['fileName'] as String;
              final fileSize = msg['fileSize'] as int? ?? 0;
              final sizeStr = fileSize > 0 ? ' (${formatBytes(bytes: BigInt.from(fileSize))})' : '';
              int statusSlash = fileKey.indexOf('/');
              while (statusSlash != -1) {
                final prefix = fileKey.substring(0, statusSlash + 1);
                final item = folderItemMap[prefix];
                if (item != null) {
                  item.currentFileName = '$fileName$sizeStr';
                  item.status = 'Uploading $fileName$sizeStr (${item.completedFiles}/${item.totalFiles})...';
                }
                statusSlash = fileKey.indexOf('/', statusSlash + 1);
              }
              scheduleThrottledUiUpdate(includeRustSync: false);
            } else if (type == 'success') {
              final meta = parseWorkerSuccessMap(msg);
              widget.session.addObjectsBatch(items: [meta], bucket: initialBucket);
              scheduleThrottledUiUpdate(includeRustSync: true);
            } else if (type == 'batch_success') {
              final items = msg['items'];
              if (items is List) {
                final batch = <ObjectMetadata>[];
                for (final item in items) {
                  if (item is Map) {
                    batch.add(parseWorkerSuccessMap(item));
                  }
                }
                if (batch.isNotEmpty) {
                  widget.session.addObjectsBatch(items: batch, bucket: initialBucket);
                }
              }
              scheduleThrottledUiUpdate(includeRustSync: true);
            } else if (type == 'file_error') {
              final fileKey = msg['key'] as String;
              final fileName = msg['fileName'] as String;
              final errStr = msg['error'] as String;
              lastError = errStr;
              errorCount++;
              updateFolderStatus(fileKey, 'Error on $fileName: $errStr');
              scheduleThrottledUiUpdate(includeRustSync: false);
            } else if (type == 'done') {
              if (msg['lastError'] != null) {
                lastError = msg['lastError'];
              }
              final createdEmpty = msg['createdEmptyFolders'];
              if (createdEmpty is List && createdEmpty.isNotEmpty) {
                final existingKeys = widget.session
                    .listObjects(bucket: initialBucket)
                    .map((o) => o.key)
                    .toSet();
                final emptyBatch = <ObjectMetadata>[];
                for (final entry in createdEmpty) {
                  if (entry is Map) {
                    final folderKey = entry['key'] as String;
                    if (existingKeys.add(folderKey)) {
                      emptyBatch.add(
                        ObjectMetadata(
                          key: folderKey,
                          sizeBytes: BigInt.from((entry['sizeBytes'] as int?) ?? 0),
                          lastModifiedEpochMs: toPlatformInt64(((entry['lastModifiedEpochMs'] as num?) ?? 0).toInt()),
                          dataMap: (entry['dataMap'] as String?) ?? 'spooled',
                          batchOffset: BigInt.from((entry['batchOffset'] as int?) ?? 0),
                          fileLength: BigInt.from((entry['fileLength'] as int?) ?? 0),
                        ),
                      );
                    }
                  }
                }
                if (emptyBatch.isNotEmpty) {
                  widget.session.addObjectsBatch(items: emptyBatch, bucket: initialBucket);
                }
              }
              flushUiUpdate(syncRust: true);
              if (decrementAndCheckDone()) {
                shutdownAll();
              }
            } else if (type == 'fatal_error') {
              lastError = msg['error'];
              flushUiUpdate(syncRust: true);
              if (decrementAndCheckDone()) {
                shutdownAll();
              }
            }
          },
        );
      }

      if (!isolateRan) {
        // Fallback for Flutter widget test environments (FakeAsync)
        for (int i = 0; i < fileKeys.length; i++) {
          if (!mounted || widget.session.currentBucket() != initialBucket) break;
          final filePath = filePaths[i];
          final fileKey = fileKeys[i];
          final fileName = fileKey.substring(fileKey.lastIndexOf('/') + 1);
          final int fileSize = localFileLengthSync(filePath);
          final sizeStr = fileSize > 0 ? ' (${formatBytes(bytes: BigInt.from(fileSize))})' : '';

          int statusSlash = fileKey.indexOf('/');
          while (statusSlash != -1) {
            final prefix = fileKey.substring(0, statusSlash + 1);
            final item = folderItemMap[prefix];
            if (item != null) {
              item.currentFileName = '$fileName$sizeStr';
              item.status = 'Uploading $fileName$sizeStr (${item.completedFiles}/${item.totalFiles})...';
            }
            statusSlash = fileKey.indexOf('/', statusSlash + 1);
          }

          await Future<void>.delayed(Duration.zero);
          if (!mounted || widget.session.currentBucket() != initialBucket) break;

          try {
            final meta = await _uploadFile(
              fileKey,
              filePath,
              isSync: !_fastMode,
              bucket: initialBucket,
            );
            if (!mounted || widget.session.currentBucket() != initialBucket) break;
            uploadedCount++;
            consecutiveErrors = 0;

            final datamap = meta.dataMap.isNotEmpty ? meta.dataMap : 'spooled';
            updateFolderProgress(fileKey, datamap);

            final isDirectChild = _isDirectChildFile(fileKey, _currentPrefix);
            final now = DateTime.now().millisecondsSinceEpoch;
            if (isDirectChild || (now - lastUiUpdateMs >= 80) || i == fileKeys.length - 1) {
              lastUiUpdateMs = now;
              if (mounted) {
                setState(() {});
                _loadStateFromRust(syncGateway: false);
              }
            }
          } catch (e) {
            lastError = e;
            errorCount++;
            consecutiveErrors++;
            updateFolderStatus(fileKey, 'Error on $fileName: $e');
            if (mounted) setState(() {});

            if (consecutiveErrors >= 50) {
              break;
            }
          }
        }

        if (mounted && widget.session.currentBucket() == initialBucket) {
          for (final emptyKey in emptyFolderKeys) {
            try {
              await widget.session.createFolder(
                folderPath: emptyKey,
                bucket: initialBucket,
              );
            } catch (e) {
              lastError = e;
              errorCount++;
            }
          }
        }
      }

      if (!mounted || widget.session.currentBucket() != initialBucket) {
        return uploadedCount;
      }

      if (uploadedCount == 0 && lastError != null) {
        throw Exception('Folder upload failed: $lastError');
      }

      final rootItem = _uploadingFolders.firstWhere(
        (u) => u.key == rootFolderKey,
        orElse: () => UploadingFolderItem(key: rootFolderKey),
      );
      if (mounted) {
        final l10n = context.l10n;
        setState(() {
          rootItem.progress = 1.0;
          rootItem.status = (_fastMode || spooledCount > 0)
              ? l10n.uploadedFilesToDiskStatus(uploadedCount)
              : l10n.uploadedFilesIntoFolderStatus(uploadedCount, baseDirName);
        });
      }
      await Future.delayed(const Duration(milliseconds: 150));

      if (mounted && errorCount > 0) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            duration: const Duration(seconds: 45),
            backgroundColor: Colors.amber.shade900,
            content: SelectableText(
              l10n.partialFolderUploadWarningSnackbar(
                uploadedCount,
                fileKeys.length,
                errorCount,
                '$lastError',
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
    } finally {
      trailingUiTimer?.cancel();
      trailingRustSyncTimer?.cancel();
      _activeUploadRootPrefixes.remove(rootFolderKey);
      if (mounted) {
        setState(() {
          for (final item in newFolderItems) {
            _uploadingFolders.remove(item);
          }
        });
        _loadStateFromRust(syncGateway: true);
      }
    }

    return uploadedCount;
  }

  Future<void> _pickFiles() async {
    final initialBucket = widget.session.currentBucket();
    final initialPrefix = _currentPrefix;
    try {
      final files = await FilePicker.pickFiles();
      if (files.isEmpty || !mounted || widget.session.currentBucket() != initialBucket) return;

      int count = 0;
      for (final file in files) {
        if (!mounted || widget.session.currentBucket() != initialBucket) break;
        final targetKey = '$initialPrefix${file.name}';
        if (!kIsWeb && file.path != null && file.path!.isNotEmpty) {
          await _uploadFile(
            targetKey,
            file.path!,
            isSync: !_fastMode,
            bucket: initialBucket,
          );
        } else {
          final bytes = await file.xFile.readAsBytes();
          if (!mounted || widget.session.currentBucket() != initialBucket) break;
          await _uploadBytes(
            targetKey,
            bytes,
            isSync: !_fastMode,
            bucket: initialBucket,
          );
        }
        count++;
        _loadStateFromRust(syncGateway: false);
      }

      _loadStateFromRust(syncGateway: true);
      if (mounted && count > 0) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: Text(l10n.uploadedFilesIntoPrefixSnackbar(count, initialPrefix)),
            backgroundColor: Colors.green,
          ),
        );
        AppAccessibility.announce(context, l10n.uploadedFilesIntoCurrentDirAnnouncement(count));
      }
    } catch (e, st) {
      debugPrint('File picker upload error: $e\n$st');
      logStderr('File picker upload error: $e\n$st');
      if (mounted) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: SelectableText(l10n.filePickerUploadErrorSnackbar('$e')),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
      }
    }
  }

  Future<void> _pickFolder() async {
    final initialBucket = widget.session.currentBucket();
    final initialPrefix = _currentPrefix;
    try {
      final selectedDirectory = widget.onPickDirectory != null
          ? await widget.onPickDirectory!()
          : await FilePicker.getDirectoryPath();
      if (selectedDirectory == null || !mounted || widget.session.currentBucket() != initialBucket) return;

      if (!await localDirectoryExists(selectedDirectory) || !mounted || widget.session.currentBucket() != initialBucket) return;

      final baseDirName = localDirectoryLeafName(selectedDirectory, fallback: 'folder');
      final count = await _uploadDirectoryRecursive(
        selectedDirectory,
        baseDirName,
        bucket: initialBucket,
      );

      _loadStateFromRust();
      if (mounted && count > 0) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: Text(l10n.uploadedFolderIntoPrefixSnackbar(baseDirName, count, initialPrefix)),
            backgroundColor: Colors.green,
          ),
        );
        AppAccessibility.announce(context, l10n.uploadedFolderAnnouncement(baseDirName, count));
      }
    } catch (e, st) {
      debugPrint('Folder picker upload error: $e\n$st');
      logStderr('Folder picker upload error: $e\n$st');
      if (mounted) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: SelectableText(l10n.folderPickerUploadErrorSnackbar('$e')),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
        AppAccessibility.announce(context, l10n.folderPickerUploadErrorSnackbar('$e'));
      }
    }
  }

  void _openUploadPickerMenu() {
    final l10n = context.l10n;
    _lastTriggerFocusNode = _fabUploadFocusNode;
    final title = l10n.uploadPickerTitle(_currentPrefix.isEmpty ? _selectedBucket : '$_selectedBucket/$_currentPrefix');
    bool openingSubDialog = false;

    if (_isCupertino) {
      cupertino
          .showCupertinoModalPopup(
            context: context,
            builder: (ctx) => cupertino.CupertinoActionSheet(
              key: const Key('sheet_upload_picker'),
              title: Text(title, style: const TextStyle(fontFamily: '.SF Pro Text', fontWeight: FontWeight.bold)),
              message: Text(l10n.uploadPickerMessage),
              actions: [
                cupertino.CupertinoActionSheetAction(
                  key: const Key('btn_pick_files'),
                  onPressed: () {
                    Navigator.of(ctx).pop();
                    _pickFiles();
                  },
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      const Icon(cupertino.CupertinoIcons.doc, size: 20, color: cupertino.CupertinoColors.activeBlue),
                      const SizedBox(width: 8),
                      Text(l10n.uploadFilesOptionTitle),
                    ],
                  ),
                ),
                cupertino.CupertinoActionSheetAction(
                  key: const Key('btn_pick_folder'),
                  onPressed: () {
                    Navigator.of(ctx).pop();
                    _pickFolder();
                  },
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      const Icon(cupertino.CupertinoIcons.folder, size: 20, color: cupertino.CupertinoColors.systemYellow),
                      const SizedBox(width: 8),
                      Text(l10n.uploadFolderOptionTitle),
                    ],
                  ),
                ),
                cupertino.CupertinoActionSheetAction(
                  key: const Key('btn_open_custom_payload'),
                  onPressed: () {
                    openingSubDialog = true;
                    Navigator.of(ctx).pop();
                    _showUploadDialog();
                  },
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      const Icon(cupertino.CupertinoIcons.shield, size: 20, color: cupertino.CupertinoColors.systemTeal),
                      const SizedBox(width: 8),
                      Text(l10n.payloadStudioOptionTitle),
                    ],
                  ),
                ),
              ],
              cancelButton: cupertino.CupertinoActionSheetAction(
                isDestructiveAction: true,
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(l10n.cancelButton),
              ),
            ),
          )
          .whenComplete(() {
            if (!openingSubDialog && mounted) {
              AppAccessibility.restoreFocus(_fabUploadFocusNode, _explorerFocusNode);
            }
          });
      return;
    }

    if (_isFluent) {
      fluent
          .showDialog(
            context: context,
            builder: (ctx) => fluent.ContentDialog(
              key: const Key('sheet_upload_picker'),
              title: Text(title, style: const TextStyle(fontFamily: 'Segoe UI', fontWeight: FontWeight.bold)),
              content: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  fluent.ListTile(
                    key: const Key('btn_pick_files'),
                    leading: const Icon(fluent.FluentIcons.page, color: Colors.blueAccent),
                    title: Text(l10n.uploadFilesOptionTitle),
                    subtitle: Text(l10n.uploadFilesOptionSubtitle),
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      _pickFiles();
                    },
                  ),
                  fluent.ListTile(
                    key: const Key('btn_pick_folder'),
                    leading: const Icon(fluent.FluentIcons.folder, color: Colors.amber),
                    title: Text(l10n.uploadFolderOptionTitle),
                    subtitle: Text(l10n.uploadFolderOptionSubtitle),
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      _pickFolder();
                    },
                  ),
                  fluent.ListTile(
                    key: const Key('btn_open_custom_payload'),
                    leading: const Icon(fluent.FluentIcons.security_group, color: Colors.teal),
                    title: Text(l10n.payloadStudioOptionTitle),
                    subtitle: Text(l10n.payloadStudioOptionSubtitle),
                    onPressed: () {
                      openingSubDialog = true;
                      Navigator.of(ctx).pop();
                      _showUploadDialog();
                    },
                  ),
                ],
              ),
              actions: [
                fluent.Button(
                  onPressed: () => Navigator.of(ctx).pop(),
                  child: Text(l10n.cancelButton),
                ),
              ],
            ),
          )
          .whenComplete(() {
            if (!openingSubDialog && mounted) {
              AppAccessibility.restoreFocus(_fabUploadFocusNode, _explorerFocusNode);
            }
          });
      return;
    }

    showModalBottomSheet(
      context: context,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
      builder: (ctx) => SafeArea(
        child: Wrap(
          key: const Key('sheet_upload_picker'),
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
              child: Text(
                title,
                style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
              ),
            ),
            const Divider(),
            ListTile(
              key: const Key('btn_pick_files'),
              leading: const Icon(Icons.upload_file, color: Colors.blueAccent),
              title: Text(l10n.uploadFilesOptionTitle),
              subtitle: Text(l10n.uploadFilesOptionSubtitle),
              onTap: () {
                Navigator.of(ctx).pop();
                _pickFiles();
              },
            ),
            ListTile(
              key: const Key('btn_pick_folder'),
              leading: const Icon(Icons.drive_folder_upload, color: Colors.amber),
              title: Text(l10n.uploadFolderOptionTitle),
              subtitle: Text(l10n.uploadFolderOptionSubtitle),
              onTap: () {
                Navigator.of(ctx).pop();
                _pickFolder();
              },
            ),
            ListTile(
              key: const Key('btn_open_custom_payload'),
              leading: const Icon(Icons.security, color: Colors.teal),
              title: Text(l10n.payloadStudioOptionTitle),
              subtitle: Text(l10n.payloadStudioOptionSubtitle),
              onTap: () {
                openingSubDialog = true;
                Navigator.of(ctx).pop();
                _showUploadDialog();
              },
            ),
          ],
        ),
      ),
    ).whenComplete(() {
      if (!openingSubDialog && mounted) {
        AppAccessibility.restoreFocus(_fabUploadFocusNode, _explorerFocusNode);
      }
    });
  }

  Future<void> _downloadObject(String key) async {
    final cleanKey = key.replaceAll(RegExp(r'^/+'), '');
    if (cleanKey.isEmpty) return;
    if (_inFlightObjectDownloadKeys.contains(cleanKey) ||
        _inFlightObjectDeleteKeys.contains(cleanKey) ||
        _deletingFolders.any((d) => doesKeyFallUnderPrefix(cleanKey, d.key))) {
      return;
    }
    _inFlightObjectDownloadKeys.add(cleanKey);
    final initialBucket = widget.session.currentBucket();
    try {
      final String savedPath;
      if (kIsWeb) {
        final payload = await widget.session.downloadObjectToPayload(
          key: key,
          bucket: initialBucket,
        );
        final Uint8List bytes;
        try {
          bytes = payload.intoBytes();
        } finally {
          payload.dispose();
        }
        final leafName = cleanKey.contains('/')
            ? cleanKey.substring(cleanKey.lastIndexOf('/') + 1)
            : cleanKey;
        if (!triggerBrowserDownload(leafName, bytes)) {
          throw StateError('Browser download failed for $leafName');
        }
        savedPath = 'Downloads/$leafName';
      } else {
        savedPath = await widget.session.downloadObjectToDownloadsFolder(
          key: key,
          bucket: initialBucket,
        );
      }
      if (mounted && widget.session.currentBucket() == initialBucket) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_success'),
            content: Text(l10n.downloadedObjectSnackbar(key, savedPath)),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(context, l10n.downloadedObjectAnnouncement(key, savedPath));
      }
    } catch (e) {
      if (mounted && widget.session.currentBucket() == initialBucket) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_failed'),
            content: Text(l10n.downloadFailedSnackbar('$e')),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(context, l10n.downloadFailedForObjectAnnouncement(key, '$e'));
      }
    } finally {
      _inFlightObjectDownloadKeys.remove(cleanKey);
    }
  }

  Future<void> _downloadFolder(String folderPrefix) async {
    final cleanPrefix = folderPrefix.replaceAll(RegExp(r'^/+'), '');
    final normalizedPrefix = cleanPrefix.endsWith('/') ? cleanPrefix : '$cleanPrefix/';
    final initialBucket = widget.session.currentBucket();

    // Prevent concurrent duplicate or overlapping parent/child folder transfers.
    if (_hasOverlappingDownload(normalizedPrefix) ||
        _hasOverlappingDelete(normalizedPrefix) ||
        _hasOverlappingUpload(normalizedPrefix)) {
      return;
    }
    _inFlightDownloadKeys.add(normalizedPrefix);

    DownloadingFolderItem? downloadItem;
    String? reservedTargetDir;
    VoidCallback? cancelDownload;
    try {
      final selectedDirectory = widget.onPickDirectory != null
          ? await widget.onPickDirectory!()
          : (kIsWeb ? 'Downloads' : await FilePicker.getDirectoryPath());
      if (selectedDirectory == null || !mounted || widget.session.currentBucket() != initialBucket) {
        return;
      }

      final segments = normalizedPrefix.split('/').where((s) => s.trim().isNotEmpty).toList();
      final folderDirName = segments.isNotEmpty ? segments.last.trim() : 'downloaded_folder';

      final ownerKey = '$initialBucket::$normalizedPrefix';
      var targetBaseDirPath =
          folderDirName.isNotEmpty ? '$selectedDirectory/$folderDirName' : selectedDirectory;
      if (folderDirName.isNotEmpty) {
        var counter = 1;
        while (_reservedDownloadTargetDirs.contains(targetBaseDirPath) ||
            (_downloadedTargetDirOwners.containsKey(targetBaseDirPath) &&
                _downloadedTargetDirOwners[targetBaseDirPath] != ownerKey &&
                localDirectoryExistsSync(targetBaseDirPath))) {
          targetBaseDirPath = '$selectedDirectory/$folderDirName ($counter)';
          counter++;
        }
      }
      reservedTargetDir = targetBaseDirPath;
      _reservedDownloadTargetDirs.add(reservedTargetDir);

      var allObjects = widget.session.listObjects(bucket: initialBucket);
      var folderObjects = allObjects.where((o) => o.key.startsWith(normalizedPrefix)).toList();

      bool isSafeRelPath(String rel) {
        final norm = rel.replaceAll('\\', '/');
        return !norm.split('/').any((s) => s == '.' || s == '..');
      }

      var filesToDownload = folderObjects.where((o) {
        final relPath = o.key.substring(normalizedPrefix.length);
        return relPath.isNotEmpty && !relPath.endsWith('/') && isSafeRelPath(relPath);
      }).toList();

      if (_syncInProgress || filesToDownload.isEmpty) {
        try {
          await _syncRemotePrefixIntoSession(normalizedPrefix, initialBucket);
        } catch (_) {}
        if (!mounted || widget.session.currentBucket() != initialBucket) return;
        allObjects = widget.session.listObjects(bucket: initialBucket);
        folderObjects = allObjects.where((o) => o.key.startsWith(normalizedPrefix)).toList();
        filesToDownload = folderObjects.where((o) {
          final relPath = o.key.substring(normalizedPrefix.length);
          return relPath.isNotEmpty && !relPath.endsWith('/') && isSafeRelPath(relPath);
        }).toList();
      }

      // Ask before replacing any files that already exist at the destination.
      final conflicts = filesToDownload.where((o) {
        final relPath = o.key.substring(normalizedPrefix.length).replaceAll('\\', '/');
        return localFileExistsSync('$targetBaseDirPath/$relPath');
      }).toList();
      var overwriteExisting = false;
      if (conflicts.isNotEmpty) {
        if (!mounted) return;
        final confirmed = await confirmOverwriteFilesDialog(
          context: context,
          isCupertino: _isCupertino,
          isFluent: _isFluent,
          conflictCount: conflicts.length,
          targetBaseDirPath: targetBaseDirPath,
          returnFocusNode: _lastTriggerFocusNode ?? _explorerFocusNode,
        );
        if (!confirmed || !mounted || widget.session.currentBucket() != initialBucket) return;
        overwriteExisting = true;
      }

      _downloadedTargetDirOwners[targetBaseDirPath] = ownerKey;
      createLocalDirectorySync(targetBaseDirPath);

      // Pre-create any subdirectories
      for (final obj in folderObjects) {
        final relPath = obj.key.substring(normalizedPrefix.length);
        if (relPath.isNotEmpty && relPath.endsWith('/') && isSafeRelPath(relPath)) {
          createLocalDirectorySync('$targetBaseDirPath/${relPath.replaceAll('\\', '/')}');
        }
      }

      downloadItem = DownloadingFolderItem(
        key: normalizedPrefix,
        totalFiles: filesToDownload.length,
        completedFiles: 0,
        progress: filesToDownload.isEmpty ? 1.0 : 0.0,
        status: filesToDownload.isEmpty
            ? 'Downloaded empty folder (100%)'
            : '0 of ${filesToDownload.length} files downloaded (0%)',
        destinationPath: targetBaseDirPath,
      );

      setState(() {
        _downloadingFolders.add(downloadItem!);
      });

      int downloadedFiles = 0;
      int failedFiles = 0;
      String? lastError;
      int lastUiUpdateMs = 0;
      bool isDownloadCancelled = false;

      cancelDownload = () {
        if (isDownloadCancelled) return;
        isDownloadCancelled = true;
        widget.session.cancelActiveTransfers();
      };
      _activeTransferCancels.add(cancelDownload);

      if (filesToDownload.isNotEmpty) {
        final desiredWorkers = filesToDownload.length.clamp(1, _maxUploadWorkers);
        final acquiredSlots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
          desiredWorkers,
          shouldAbort: () =>
              isDownloadCancelled || !mounted || widget.session.currentBucket() != initialBucket,
        );
        if (acquiredSlots > 0) {
          final workerCount = acquiredSlots.clamp(1, desiredWorkers);
          if (acquiredSlots > workerCount) {
            TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots - workerCount);
          }
          int nextFileIndex = 0;
          final activeDownloadItem = downloadItem;

          Future<void> runDownloadWorker() async {
            try {
              while (!isDownloadCancelled &&
                  mounted &&
                  widget.session.currentBucket() == initialBucket) {
                final i = nextFileIndex++;
                if (i >= filesToDownload.length) break;
                final obj = filesToDownload[i];
                final relPath =
                    obj.key.substring(normalizedPrefix.length).replaceAll('\\', '/');
                final fileName = relPath.substring(relPath.lastIndexOf('/') + 1);
                final targetFilePath = '$targetBaseDirPath/$relPath';

                activeDownloadItem.currentFileName = fileName;
                final currentCount = downloadedFiles + failedFiles;
                final currentPct =
                    ((currentCount / filesToDownload.length) * 100).toInt();
                activeDownloadItem.status =
                    '$currentCount of ${filesToDownload.length} files downloaded ($currentPct%)';

                final now = DateTime.now().millisecondsSinceEpoch;
                if (now - lastUiUpdateMs >= 80) {
                  lastUiUpdateMs = now;
                  if (mounted) setState(() {});
                }

                try {
                  if (kIsWeb) {
                    final payload = await widget.session.downloadObjectToPayload(
                      key: obj.key,
                      bucket: initialBucket,
                    );
                    final Uint8List bytes;
                    try {
                      bytes = payload.intoBytes();
                    } finally {
                      payload.dispose();
                    }
                    if (!triggerBrowserDownload(fileName, bytes)) {
                      throw StateError('Browser download failed for $fileName');
                    }
                    createLocalParentDirectorySync(targetFilePath);
                    writeLocalFileBytesSync(targetFilePath, bytes);
                  } else {
                    createLocalParentDirectorySync(targetFilePath);
                    await widget.session.downloadObjectToPath(
                      key: obj.key,
                      targetPath: targetFilePath,
                      overwrite: overwriteExisting,
                      bucket: initialBucket,
                    );
                  }
                  downloadedFiles++;
                } catch (e) {
                  failedFiles++;
                  lastError = e.toString();
                  debugPrint('Failed to download ${obj.key}: $e');
                }

                activeDownloadItem.completedFiles = downloadedFiles + failedFiles;
                activeDownloadItem.progress =
                    (activeDownloadItem.completedFiles / filesToDownload.length)
                        .clamp(0.0, 1.0);
                final percent = (activeDownloadItem.progress * 100).toInt();
                activeDownloadItem.status =
                    '${activeDownloadItem.completedFiles} of ${filesToDownload.length} files downloaded ($percent%)';

                final afterMs = DateTime.now().millisecondsSinceEpoch;
                if (afterMs - lastUiUpdateMs >= 80 ||
                    activeDownloadItem.completedFiles == filesToDownload.length) {
                  lastUiUpdateMs = afterMs;
                  if (mounted) setState(() {});
                }

                if (i > 0 && i % 5 == 0) {
                  await Future<void>.delayed(Duration.zero);
                }
              }
            } finally {
              TransferWorkerPoolLimiter.releaseWorkerSlots(1);
            }
          }

          await Future.wait(
            List<Future<void>>.generate(workerCount, (_) => runDownloadWorker()),
          );
        }
      }

      if (mounted && widget.session.currentBucket() == initialBucket) {
        downloadItem.progress = 1.0;
        downloadItem.currentFileName = null;
        if (failedFiles == 0) {
          downloadItem.status = downloadedFiles > 0
              ? '$downloadedFiles of $downloadedFiles files downloaded (100%)'
              : 'Downloaded empty folder (100%)';
        } else {
          downloadItem.status = '$downloadedFiles downloaded, $failedFiles failed';
        }
        setState(() {});

        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();

        if (downloadedFiles > 0 && failedFiles == 0) {
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_download_folder_success'),
              content: Text(
                downloadedFiles == 1
                    ? l10n.downloadedFolderSingleFileSnackbar(folderDirName, targetBaseDirPath)
                    : l10n.downloadedFolderMultipleFilesSnackbar(folderDirName, downloadedFiles, targetBaseDirPath),
              ),
              backgroundColor: Colors.teal,
              duration: const Duration(seconds: 4),
            ),
          );
          AppAccessibility.announce(
            context,
            l10n.downloadedFolderSuccessAnnouncement(folderDirName, downloadedFiles, targetBaseDirPath),
          );
        } else if (downloadedFiles > 0 && failedFiles > 0) {
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_download_folder_warning'),
              content: Text(
                l10n.downloadedFolderWarningSnackbar(
                  downloadedFiles,
                  targetBaseDirPath,
                  failedFiles,
                  '$lastError',
                ),
              ),
              backgroundColor: Colors.orange,
              duration: const Duration(seconds: 6),
            ),
          );
          AppAccessibility.announce(
            context,
            l10n.downloadedFolderWarningAnnouncement(downloadedFiles, failedFiles, targetBaseDirPath),
          );
        } else if (downloadedFiles == 0 && failedFiles > 0) {
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_download_folder_failed'),
              content: Text(l10n.failedToDownloadFolderSnackbar(folderDirName, '$lastError')),
              backgroundColor: Colors.red,
              duration: const Duration(seconds: 6),
            ),
          );
          AppAccessibility.announce(
            context,
            l10n.failedToDownloadFolderAnnouncement(folderDirName, '$lastError'),
          );
        } else {
          // 0 files, 0 errors -> e.g. empty directory
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_download_folder_success'),
              content: Text(l10n.downloadedEmptyFolderSnackbar(folderDirName, targetBaseDirPath)),
              backgroundColor: Colors.teal,
              duration: const Duration(seconds: 4),
            ),
          );
          AppAccessibility.announce(
            context,
            l10n.downloadedEmptyFolderAnnouncement(folderDirName, targetBaseDirPath),
          );
        }
      }

      downloadItem.timer = Timer(const Duration(milliseconds: 2500), () {
        if (mounted) {
          setState(() {
            _downloadingFolders.remove(downloadItem);
          });
        }
      });
    } catch (e) {
      if (downloadItem != null && mounted) {
        setState(() {
          _downloadingFolders.remove(downloadItem);
        });
      }
      if (mounted) {
        final l10n = context.l10n;
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_folder_failed'),
            content: Text(l10n.downloadFolderFailedSnackbar('$e')),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(context, l10n.downloadFolderFailedSnackbar('$e'));
      }
    } finally {
      if (cancelDownload != null) {
        _activeTransferCancels.remove(cancelDownload);
      }
      if (reservedTargetDir != null) {
        _reservedDownloadTargetDirs.remove(reservedTargetDir);
      }
      _inFlightDownloadKeys.remove(normalizedPrefix);
    }
  }

  Future<void> _showFolderContextMenu(
    BuildContext context,
    Offset globalPosition,
    String folder, {
    FocusNode? returnFocusNode,
  }) async {
    final triggerNode = returnFocusNode ?? _getFolderOptionsFocusNode(folder);
    _lastTriggerFocusNode = triggerNode;
    final overlay = Overlay.maybeOf(context)?.context.findRenderObject() as RenderBox?;
    final position = overlay != null
        ? RelativeRect.fromRect(
            globalPosition & Size.zero,
            Offset.zero & overlay.size,
          )
        : RelativeRect.fromLTRB(
            globalPosition.dx,
            globalPosition.dy,
            globalPosition.dx,
            globalPosition.dy,
          );

    final openIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.folder_open, size: 20, color: Colors.amber)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.folder_open, size: 18, color: Colors.amber)
            : const Icon(Icons.folder_open, size: 20, color: Colors.amber));
    final downloadFolderIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.cloud_download, size: 20, color: Colors.blueAccent)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.download, size: 18, color: Colors.blueAccent)
            : const Icon(Icons.download_for_offline_outlined, size: 20, color: Colors.blueAccent));
    final deleteFolderIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.trash, size: 20, color: Colors.redAccent)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.delete, size: 18, color: Colors.redAccent)
            : const Icon(Icons.delete_outline, size: 20, color: Colors.redAccent));

    final l10n = context.l10n;
    final selectedValue = await showMenu<String>(
      context: context,
      position: position,
      items: [
        PopupMenuItem<String>(
          key: const Key('menu_item_open_folder'),
          value: 'open',
          child: Row(
            children: [
              openIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.openFolderMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: const Key('menu_item_download_folder'),
          value: 'download',
          child: Row(
            children: [
              downloadFolderIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.downloadFolderMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: const Key('menu_item_delete_folder'),
          value: 'delete',
          child: Row(
            children: [
              deleteFolderIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.deleteFolderMenu)),
            ],
          ),
        ),
      ],
    );

    if (!mounted) return;
    if (selectedValue == null) {
      AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
      return;
    }

    switch (selectedValue) {
      case 'open':
        _navigateIntoFolder(folder);
        break;
      case 'download':
        await _downloadFolder(folder);
        if (mounted) {
          AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
        }
        break;
      case 'delete':
        await _promptAndDeleteFolder(folder, returnFocusNode: triggerNode);
        break;
    }
  }

  Future<void> _showFileContextMenu(
    BuildContext context,
    Offset globalPosition,
    int idx,
    ObjectMetadata item, {
    FocusNode? returnFocusNode,
  }) async {
    final triggerNode = returnFocusNode ?? _getObjectOptionsFocusNode(item.key);
    _lastTriggerFocusNode = triggerNode;
    final overlay = Overlay.maybeOf(context)?.context.findRenderObject() as RenderBox?;
    final position = overlay != null
        ? RelativeRect.fromRect(
            globalPosition & Size.zero,
            Offset.zero & overlay.size,
          )
        : RelativeRect.fromLTRB(
            globalPosition.dx,
            globalPosition.dy,
            globalPosition.dx,
            globalPosition.dy,
          );

    final downloadFileIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.cloud_download, size: 20, color: Colors.blueAccent)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.download, size: 18, color: Colors.blueAccent)
            : const Icon(Icons.download_for_offline_outlined, size: 20, color: Colors.blueAccent));
    final previewFileIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.shield, size: 20, color: Colors.indigoAccent)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.shield, size: 18, color: Colors.indigoAccent)
            : const Icon(Icons.shield_outlined, size: 20, color: Colors.indigoAccent));
    final inspectFileIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.graph_square, size: 20, color: Colors.teal)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.analytics_view, size: 18, color: Colors.teal)
            : const Icon(Icons.analytics_outlined, size: 20, color: Colors.teal));
    final deleteFileIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.trash, size: 20, color: Colors.redAccent)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.delete, size: 18, color: Colors.redAccent)
            : const Icon(Icons.delete_outline, size: 20, color: Colors.redAccent));

    final l10n = context.l10n;
    final selectedValue = await showMenu<String>(
      context: context,
      position: position,
      items: [
        PopupMenuItem<String>(
          key: const Key('menu_item_download_file'),
          value: 'download',
          child: Row(
            children: [
              downloadFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.downloadFileMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: const Key('menu_item_preview_file'),
          value: 'preview',
          child: Row(
            children: [
              previewFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.secureDrmPreviewMenu)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: const Key('menu_item_inspect_file'),
          value: 'inspect',
          child: Row(
            children: [
              inspectFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.inspectCoordinatesMenu, overflow: TextOverflow.ellipsis)),
            ],
          ),
        ),
        PopupMenuItem<String>(
          key: const Key('menu_item_delete_file'),
          value: 'delete',
          child: Row(
            children: [
              deleteFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.deleteObjectMenu)),
            ],
          ),
        ),
      ],
    );

    if (!mounted) return;
    if (selectedValue == null) {
      AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
      return;
    }

    switch (selectedValue) {
      case 'download':
        await _downloadObject(item.key);
        if (mounted) {
          AppAccessibility.restoreFocus(triggerNode, _explorerFocusNode);
        }
        break;
      case 'preview':
        AppAccessibility.recordTriggerFocus(triggerNode);
        _pendingRestoreObjectKeyBySession[identityHashCode(widget.session)] = item.key;
        _previewObjectSecureDrm(item);
        break;
      case 'inspect':
        AppAccessibility.recordTriggerFocus(triggerNode);
        _pendingRestoreObjectKeyBySession[identityHashCode(widget.session)] = item.key;
        widget.onInspectDurability(item);
        break;
      case 'delete':
        await _promptAndDeleteObject(item, returnFocusNode: triggerNode);
        break;
    }
  }

  Future<void> _promptAndDeleteFolder(
    String folder, {
    FocusNode? returnFocusNode,
  }) async {
    final initialBucket = widget.session.currentBucket();
    final confirmed = await _confirmDeleteFolderDialog(folder);
    if (!mounted || widget.session.currentBucket() != initialBucket) return;
    if (confirmed) {
      if (_focusedFolderPrefix == folder) {
        _focusedFolderPrefix = null;
      }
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
    final initialBucket = widget.session.currentBucket();
    final confirmed = await _confirmDeleteFileDialog(item.key);
    if (!mounted || widget.session.currentBucket() != initialBucket) return;
    if (confirmed) {
      if (_focusedObjectKey == item.key) {
        _focusedObjectKey = null;
      }
      await _deleteObject(item.key, bucket: initialBucket);
      if (mounted) {
        AppAccessibility.restoreFocus(_explorerFocusNode);
      }
    } else {
      AppAccessibility.restoreFocus(returnFocusNode, _explorerFocusNode);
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
    _pollDatamapsFromGateway();
    _loadStateFromRust(syncGateway: true, showSyncErrorSnackBar: true);
    if (mounted) {
      AppAccessibility.announce(context, context.l10n.storageObjectsRefreshedAnnouncement);
    }
  }

  void _handleDeleteShortcut() {
    if (_isEditingText()) return;

    String? targetFolder;
    for (final entry in _folderScopeFocusNodes.entries) {
      if (entry.value.hasFocus) {
        targetFolder = entry.key;
        break;
      }
    }
    targetFolder ??= _focusedFolderPrefix;

    String? targetObjectKey;
    for (final entry in _objectScopeFocusNodes.entries) {
      if (entry.value.hasFocus) {
        targetObjectKey = entry.key;
        break;
      }
    }
    targetObjectKey ??= _focusedObjectKey;

    if (targetObjectKey != null) {
      final idx = _files.indexWhere((f) => f.key == targetObjectKey);
      if (idx >= 0) {
        final item = _files[idx];
        _promptAndDeleteObject(
          item,
          returnFocusNode: _objectTileFocusNodes[item.key] ?? _explorerFocusNode,
        );
        return;
      }
    }

    if (targetFolder != null && _subfolders.contains(targetFolder)) {
      _promptAndDeleteFolder(
        targetFolder,
        returnFocusNode: _folderTileFocusNodes[targetFolder] ?? _explorerFocusNode,
      );
    }
  }

  Future<void> _deleteObject(String objectKey, {String? bucket}) async {
    final cleanKey = objectKey.replaceAll(RegExp(r'^/+'), '');
    if (cleanKey.trim().isEmpty) return;
    if (_inFlightObjectDeleteKeys.contains(cleanKey) ||
        _inFlightObjectDownloadKeys.contains(cleanKey) ||
        _deletingFolders.any((d) => doesKeyFallUnderPrefix(cleanKey, d.key)) ||
        _downloadingFolders.any((d) => doesKeyFallUnderPrefix(cleanKey, d.key)) ||
        _inFlightDownloadKeys.any((k) => doesKeyFallUnderPrefix(cleanKey, k))) {
      return;
    }
    _inFlightObjectDeleteKeys.add(cleanKey);
    final targetBucket = bucket ?? widget.session.currentBucket();
    try {
      final deleted = await widget.session.removeObject(
        key: objectKey,
        bucket: targetBucket,
      );
      if (deleted) {
        _loadStateFromRust();
        if (mounted && widget.session.currentBucket() == targetBucket) {
          final l10n = context.l10n;
          AppAccessibility.announce(
            context,
            l10n.objectRemovedFromBucketAnnouncement(objectKey, targetBucket),
          );
          final messenger = ScaffoldMessenger.maybeOf(context);
          messenger?.hideCurrentSnackBar();
          messenger?.showSnackBar(
            SnackBar(
              key: const Key('snackbar_file_deleted'),
              content: Text(l10n.objectRemovedFromBucketSnackbar),
            ),
          );
        }
      } else if (mounted) {
        final l10n = context.l10n;
        _loadStateFromRust(syncGateway: false);
        AppAccessibility.announce(context, l10n.failedToRemoveObjectAnnouncement(objectKey));
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_file_delete_error'),
            content: Text(l10n.failedToRemoveObjectKeySnackbar(objectKey)),
            backgroundColor: Colors.red,
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        final l10n = context.l10n;
        _loadStateFromRust(syncGateway: false);
        AppAccessibility.announce(context, l10n.failedToRemoveObjectError('$e'));
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.clearSnackBars();
        messenger?.showSnackBar(
          SnackBar(
            key: const Key('snackbar_file_delete_error'),
            content: Text(l10n.failedToRemoveObjectError('$e')),
            backgroundColor: Colors.red,
          ),
        );
      }
    } finally {
      _inFlightObjectDeleteKeys.remove(cleanKey);
    }
  }

  IconData _getFileIcon(String key) {
    final lower = key.toLowerCase();
    if (lower.endsWith('.txt') || lower.endsWith('.md') || lower.endsWith('.doc')) {
      return Icons.description_outlined;
    } else if (lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.svg')) {
      return Icons.image_outlined;
    } else if (lower.endsWith('.json') || lower.endsWith('.yaml') || lower.endsWith('.xml') || lower.endsWith('.rs') || lower.endsWith('.dart') || lower.endsWith('.js')) {
      return Icons.data_object_outlined;
    } else if (lower.endsWith('.zip') || lower.endsWith('.tar') || lower.endsWith('.gz')) {
      return Icons.folder_zip_outlined;
    } else {
      return Icons.lock;
    }
  }

  IconData _getCupertinoFileIcon(String key) {
    final lower = key.toLowerCase();
    if (lower.endsWith('.txt') || lower.endsWith('.md') || lower.endsWith('.doc')) {
      return cupertino.CupertinoIcons.doc_text;
    } else if (lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.svg')) {
      return cupertino.CupertinoIcons.photo;
    } else if (lower.endsWith('.json') || lower.endsWith('.yaml') || lower.endsWith('.xml') || lower.endsWith('.rs') || lower.endsWith('.dart') || lower.endsWith('.js')) {
      return cupertino.CupertinoIcons.chevron_left_slash_chevron_right;
    } else if (lower.endsWith('.zip') || lower.endsWith('.tar') || lower.endsWith('.gz')) {
      return cupertino.CupertinoIcons.archivebox;
    } else {
      return cupertino.CupertinoIcons.lock_fill;
    }
  }

  IconData _getFluentFileIcon(String key) {
    final lower = key.toLowerCase();
    if (lower.endsWith('.txt') || lower.endsWith('.md') || lower.endsWith('.doc')) {
      return fluent.FluentIcons.page;
    } else if (lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.svg')) {
      return fluent.FluentIcons.photo2;
    } else if (lower.endsWith('.json') || lower.endsWith('.yaml') || lower.endsWith('.xml') || lower.endsWith('.rs') || lower.endsWith('.dart') || lower.endsWith('.js')) {
      return fluent.FluentIcons.code;
    } else if (lower.endsWith('.zip') || lower.endsWith('.tar') || lower.endsWith('.gz')) {
      return fluent.FluentIcons.archive;
    } else {
      return fluent.FluentIcons.lock;
    }
  }

  Widget _buildBreadcrumbs() {
    return ExplorerBreadcrumbBar(
      currentPrefix: _currentPrefix,
      selectedBucket: _selectedBucket,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      onNavigateUp: _navigateUp,
      onNavigateToPrefix: _navigateToPrefix,
      onNewFolder: _showNewFolderDialog,
      upButtonFocusNode: _upButtonFocusNode,
      newFolderFocusNode: _newFolderFocusNode,
    );
  }

  Widget _buildScanningFolderTile(String folderName) {
    return ScanningFolderTile(
      folderName: folderName,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
    );
  }

  Widget _buildUploadingFolderTile(
    UploadingFolderItem item, {
    Key? indicatorKey,
  }) {
    return UploadingFolderTile(
      item: item,
      currentPrefix: _currentPrefix,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      onTap: () => _navigateIntoFolder(item.key),
      indicatorKey: indicatorKey,
    );
  }

  Widget _buildDownloadingFolderTile(DownloadingFolderItem item) {
    return DownloadingFolderTile(
      item: item,
      currentPrefix: _currentPrefix,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
      onTap: item.key == _currentPrefix ? null : () => _navigateIntoFolder(item.key),
    );
  }

  Widget _buildDeletingFolderTile(DeletingFolderItem item) {
    return DeletingFolderTile(
      item: item,
      currentPrefix: _currentPrefix,
      isCupertino: _isCupertino,
      isFluent: _isFluent,
    );
  }

  Widget _buildFolderTile(int idx, String folder) {
    final l10n = context.l10n;
    final displayName = folder.startsWith(_currentPrefix)
        ? folder.substring(_currentPrefix.length)
        : folder;
    final folderScopeNode = _getFolderScopeFocusNode(folder);
    final folderTileNode = _getFolderTileFocusNode(folder);
    final folderOptionsNode = _getFolderOptionsFocusNode(folder);

    final folderIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.folder_fill, color: cupertino.CupertinoColors.systemYellow, size: 28)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.folder_fill, color: Colors.amber, size: 26)
            : const Icon(Icons.folder, color: Colors.amber, size: 28));

    final chevronIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.chevron_right, size: 16, color: cupertino.CupertinoColors.systemGrey)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.chevron_right, size: 12, color: Colors.grey)
            : const Icon(Icons.chevron_right, color: Colors.grey));

    Widget buildOptionsButton(BuildContext btnContext) {
      if (_isCupertino) {
        return Focus(
          skipTraversal: true,
          child: Tooltip(
            message: l10n.folderOptionsTooltip,
            child: cupertino.CupertinoButton(
              key: Key('btn_folder_options_$idx'),
              focusNode: folderOptionsNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: () {
                final box = btnContext.findRenderObject() as RenderBox?;
                final pos = box != null
                    ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                    : Offset.zero;
                _showFolderContextMenu(
                  btnContext,
                  pos,
                  folder,
                  returnFocusNode: folderOptionsNode,
                );
              },
              child: const Icon(cupertino.CupertinoIcons.ellipsis, color: cupertino.CupertinoColors.systemGrey, size: 20),
            ),
          ),
        );
      } else if (_isFluent) {
        return Focus(
          skipTraversal: true,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: Tooltip(
              message: l10n.folderOptionsTooltip,
              child: fluent.IconButton(
                key: Key('btn_folder_options_$idx'),
                focusNode: folderOptionsNode,
                icon: const Icon(fluent.FluentIcons.more, color: Colors.grey, size: 16),
                onPressed: () {
                  final box = btnContext.findRenderObject() as RenderBox?;
                  final pos = box != null
                      ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                      : Offset.zero;
                  _showFolderContextMenu(
                    btnContext,
                    pos,
                    folder,
                    returnFocusNode: folderOptionsNode,
                  );
                },
              ),
            ),
          ),
        );
      } else {
        return Focus(
          skipTraversal: true,
          child: IconButton(
            key: Key('btn_folder_options_$idx'),
            focusNode: folderOptionsNode,
            icon: const Icon(Icons.more_vert, color: Colors.grey),
            tooltip: l10n.folderOptionsTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: () {
              final box = btnContext.findRenderObject() as RenderBox?;
              final pos = box != null
                  ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                  : Offset.zero;
              _showFolderContextMenu(
                btnContext,
                pos,
                folder,
                returnFocusNode: folderOptionsNode,
              );
            },
          ),
        );
      }
    }

    return Semantics(
      container: true,
      button: true,
      label: l10n.folderTileSemantic(displayName),
      child: Focus(
        focusNode: folderScopeNode,
        skipTraversal: true,
        onFocusChange: (hasFocus) {
          if (hasFocus) {
            _focusedFolderPrefix = folder;
            _focusedObjectKey = null;
          }
        },
        child: GestureDetector(
          key: Key('gesture_folder_$idx'),
          behavior: HitTestBehavior.opaque,
          onSecondaryTapDown: (details) => _showFolderContextMenu(
            context,
            details.globalPosition,
            folder,
            returnFocusNode: folderTileNode,
          ),
          onLongPressStart: (details) => _showFolderContextMenu(
            context,
            details.globalPosition,
            folder,
            returnFocusNode: folderTileNode,
          ),
          child: ListTile(
            key: Key('tile_folder_$idx'),
            focusNode: folderTileNode,
            leading: folderIcon,
            title: Text(
              displayName,
              style: TextStyle(
                fontWeight: FontWeight.bold,
                fontSize: 15,
                fontFamily: _isCupertino ? '.SF Pro Text' : (_isFluent ? 'Segoe UI' : null),
              ),
            ),
            subtitle: Text(
              l10n.folderTileSubtitle(folder),
              style: TextStyle(
                fontSize: 12,
                fontFamily: _isCupertino ? '.SF Pro Text' : (_isFluent ? 'Segoe UI' : null),
              ),
            ),
            onTap: () => _navigateIntoFolder(folder),
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Builder(
                  builder: (btnContext) {
                    return Semantics(
                      button: true,
                      label: l10n.optionsForFolderSemantic(displayName),
                      child: buildOptionsButton(btnContext),
                    );
                  },
                ),
                chevronIcon,
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildObjectTile(int idx) {
    final l10n = context.l10n;
    final item = _files[idx];
    final displayName = item.getDisplayName(prefix: _currentPrefix);
    final kbSize = (item.sizeBytes.toInt() / 1024).toStringAsFixed(2);
    final objectScopeNode = _getObjectScopeFocusNode(item.key);
    final objectTileNode = _getObjectTileFocusNode(item.key);
    final objectOptionsNode = _getObjectOptionsFocusNode(item.key);
    final isDark = Theme.of(context).brightness == Brightness.dark ||
        (_isCupertino &&
            cupertino.CupertinoTheme.of(context).brightness == Brightness.dark) ||
        (_isFluent &&
            fluent.FluentTheme.maybeOf(context)?.brightness ==
                fluent.Brightness.dark);
    final spooledFg = isDark ? Colors.amber.shade300 : const Color(0xFF78350F);
    final spooledBorder = isDark ? Colors.amber.shade400 : Colors.amber.shade700;

    final fileIcon = _isCupertino
        ? Icon(_getCupertinoFileIcon(item.key), color: cupertino.CupertinoColors.activeBlue, size: 26)
        : (_isFluent
            ? Icon(_getFluentFileIcon(item.key), color: Colors.blueAccent, size: 24)
            : Icon(_getFileIcon(item.key), color: Colors.blueAccent));

    final datamapCheckIcon = _isCupertino
        ? const Icon(cupertino.CupertinoIcons.check_mark_circled_solid, size: 16, color: cupertino.CupertinoColors.systemGreen)
        : (_isFluent
            ? const Icon(fluent.FluentIcons.completed_solid, size: 16, color: Colors.green)
            : const Icon(Icons.check_circle, size: 16, color: Colors.green));

    final spooledIcon = _isCupertino
        ? Icon(cupertino.CupertinoIcons.clock, size: 12, color: spooledFg)
        : (_isFluent
            ? Icon(fluent.FluentIcons.clock, size: 12, color: spooledFg)
            : Icon(Icons.hourglass_top, size: 12, color: spooledFg));

    Widget buildOptionsButton(BuildContext btnContext) {
      if (_isCupertino) {
        return Focus(
          skipTraversal: true,
          child: Tooltip(
            message: l10n.optionsTooltip,
            child: cupertino.CupertinoButton(
              key: Key('btn_object_options_$idx'),
              focusNode: objectOptionsNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: () {
                final box = btnContext.findRenderObject() as RenderBox?;
                final pos = box != null
                    ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                    : Offset.zero;
                _showFileContextMenu(
                  btnContext,
                  pos,
                  idx,
                  item,
                  returnFocusNode: objectOptionsNode,
                );
              },
              child: const Icon(cupertino.CupertinoIcons.ellipsis, color: cupertino.CupertinoColors.systemGrey, size: 20),
            ),
          ),
        );
      } else if (_isFluent) {
        return Focus(
          skipTraversal: true,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: Tooltip(
              message: l10n.optionsTooltip,
              child: fluent.IconButton(
                key: Key('btn_object_options_$idx'),
                focusNode: objectOptionsNode,
                icon: const Icon(fluent.FluentIcons.more, color: Colors.grey, size: 16),
                onPressed: () {
                  final box = btnContext.findRenderObject() as RenderBox?;
                  final pos = box != null
                      ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                      : Offset.zero;
                  _showFileContextMenu(
                    btnContext,
                    pos,
                    idx,
                    item,
                    returnFocusNode: objectOptionsNode,
                  );
                },
              ),
            ),
          ),
        );
      } else {
        return Focus(
          skipTraversal: true,
          child: IconButton(
            key: Key('btn_object_options_$idx'),
            focusNode: objectOptionsNode,
            icon: const Icon(Icons.more_vert, color: Colors.grey),
            tooltip: l10n.optionsTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: () {
              final box = btnContext.findRenderObject() as RenderBox?;
              final pos = box != null
                  ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
                  : Offset.zero;
              _showFileContextMenu(
                btnContext,
                pos,
                idx,
                item,
                returnFocusNode: objectOptionsNode,
              );
            },
          ),
        );
      }
    }

    return Semantics(
      container: true,
      label: l10n.objectTileSemantic(displayName, item.key, kbSize),
      child: Focus(
        focusNode: objectScopeNode,
        skipTraversal: true,
        onFocusChange: (hasFocus) {
          if (hasFocus) {
            _focusedObjectKey = item.key;
            _focusedFolderPrefix = null;
          }
        },
        child: GestureDetector(
          key: Key('gesture_object_$idx'),
          behavior: HitTestBehavior.opaque,
          onSecondaryTapDown: (details) => _showFileContextMenu(
            context,
            details.globalPosition,
            idx,
            item,
            returnFocusNode: objectTileNode,
          ),
          onLongPressStart: (details) => _showFileContextMenu(
            context,
            details.globalPosition,
            idx,
            item,
            returnFocusNode: objectTileNode,
          ),
          child: ListTile(
            key: Key('tile_object_$idx'),
            focusNode: objectTileNode,
            onTap: () {
              _focusedObjectKey = item.key;
              _focusedFolderPrefix = null;
              objectTileNode.requestFocus();
            },
            leading: fileIcon,
            title: Text(
              displayName,
              style: TextStyle(
                fontWeight: FontWeight.w600,
                fontFamily: _isCupertino ? '.SF Pro Text' : (_isFluent ? 'Segoe UI' : null),
              ),
            ),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.objectTileSubtitle(kbSize, item.key),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontFamily: _isCupertino ? '.SF Pro Text' : (_isFluent ? 'Segoe UI' : null)),
                ),
                const SizedBox(height: 3),
                if (item.dataMap == 'spooled' || item.dataMap.isEmpty)
                  Wrap(
                    children: [
                      Tooltip(
                        message: l10n.spooledBadgeTooltip,
                        child: Container(
                          key: Key('badge_spooled_$idx'),
                          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                          decoration: BoxDecoration(
                            color: Colors.amber.withAlpha(40),
                            borderRadius: BorderRadius.circular(4),
                            border: Border.all(color: spooledBorder),
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              spooledIcon,
                              const SizedBox(width: 4),
                              Text(
                                l10n.spooledBadgeLabel,
                                style: TextStyle(fontSize: 11, color: spooledFg, fontWeight: FontWeight.w600),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  )
                else if (item.dataMap.startsWith('autonomi://') &&
                    item.dataMap.length > 'autonomi://'.length &&
                    !item.dataMap.startsWith('autonomi://datamap/') &&
                    !item.dataMap.startsWith('autonomi://folder-marker/'))
                  Tooltip(
                    message: l10n.confirmedOnAutonomiTooltip(item.dataMap),
                    child: Padding(
                      padding: const EdgeInsets.only(top: 2.0),
                      child: datamapCheckIcon,
                    ),
                  ),
              ],
            ),
            trailing: Builder(
              builder: (btnContext) {
                return Semantics(
                  button: true,
                  label: l10n.optionsForObjectSemantic(displayName),
                  child: buildOptionsButton(btnContext),
                );
              },
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildFastModeToggle() {
    final l10n = context.l10n;
    final semanticLabel = _fastMode
        ? l10n.fastModeActiveSemantic
        : l10n.syncModeActiveSemantic;
    final tooltipMsg = _fastMode
        ? l10n.fastModeTooltip
        : l10n.syncModeTooltip;

    void toggle() {
      setState(() => _fastMode = !_fastMode);
      widget.session.setFastMode(enabled: _fastMode);
      if (mounted) {
        AppAccessibility.announce(
          context,
          _fastMode
              ? context.l10n.fastModeEnabledAnnouncement
              : context.l10n.syncModeEnabledAnnouncement,
        );
      }
    }

    if (_isCupertino) {
      final isDark = Theme.of(context).brightness == Brightness.dark ||
          cupertino.CupertinoTheme.of(context).brightness == Brightness.dark;
      final cupFastFg = _fastMode
          ? (isDark ? Colors.amber.shade200 : const Color(0xFF78350F))
          : (isDark ? Colors.tealAccent.shade200 : Colors.teal.shade900);
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          label: semanticLabel,
          child: Focus(
            skipTraversal: true,
            child: cupertino.CupertinoButton(
              key: const Key('btn_toggle_fast_mode'),
              focusNode: _fastModeFocusNode,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
              minimumSize: const Size(48, 48),
              color: _fastMode
                  ? cupertino.CupertinoColors.systemYellow.withAlpha(45)
                  : cupertino.CupertinoColors.systemTeal.withAlpha(45),
              borderRadius: BorderRadius.circular(16),
              onPressed: toggle,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(
                    _fastMode ? cupertino.CupertinoIcons.bolt_fill : cupertino.CupertinoIcons.cloud_fill,
                    size: 14,
                    color: cupFastFg,
                  ),
                  const SizedBox(width: 5),
                  Text(
                    _fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: cupFastFg,
                      fontFamily: '.SF Pro Text',
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    } else if (_isFluent) {
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          label: semanticLabel,
          child: Focus(
            skipTraversal: true,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: fluent.Button(
                key: const Key('btn_toggle_fast_mode'),
                focusNode: _fastModeFocusNode,
                onPressed: toggle,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(
                      _fastMode ? fluent.FluentIcons.lightning_bolt : fluent.FluentIcons.cloud,
                      size: 14,
                      color: _fastMode ? Colors.amber.shade800 : Colors.teal,
                    ),
                    const SizedBox(width: 6),
                    Text(
                      _fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                      style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600, fontFamily: 'Segoe UI'),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      );
    } else {
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          label: semanticLabel,
          child: Focus(
            skipTraversal: true,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: FilterChip(
                key: const Key('btn_toggle_fast_mode'),
                focusNode: _fastModeFocusNode,
                materialTapTargetSize: MaterialTapTargetSize.padded,
                selected: _fastMode,
                avatar: Icon(
                  _fastMode ? Icons.bolt : Icons.cloud_done,
                  size: 18,
                  color: _fastMode ? Colors.amber.shade800 : Colors.teal,
                ),
                label: Text(_fastMode ? l10n.fastModeLabel : l10n.syncModeLabel),
                onSelected: (val) {
                  setState(() {
                    _fastMode = val;
                  });
                  widget.session.setFastMode(enabled: _fastMode);
                  if (mounted) {
                    AppAccessibility.announce(
                      context,
                      _fastMode
                          ? context.l10n.fastModeEnabledAnnouncement
                          : context.l10n.syncModeEnabledAnnouncement,
                    );
                  }
                },
              ),
            ),
          ),
        ),
      );
    }
  }

  Widget _buildRefreshButton() {
    final l10n = context.l10n;
    if (_isCupertino) {
      return Semantics(
        button: true,
        label: l10n.refreshObjectsSemantic,
        child: Focus(
          skipTraversal: true,
          child: Tooltip(
            message: l10n.refreshObjectsTooltip,
            child: cupertino.CupertinoButton(
              key: const Key('btn_refresh_objects'),
              focusNode: _refreshButtonFocusNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: _handleRefresh,
              child: const Icon(cupertino.CupertinoIcons.arrow_clockwise, size: 20),
            ),
          ),
        ),
      );
    } else if (_isFluent) {
      return Semantics(
        button: true,
        label: l10n.refreshObjectsSemantic,
        child: Focus(
          skipTraversal: true,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: Tooltip(
              message: l10n.refreshObjectsTooltip,
              child: fluent.IconButton(
                key: const Key('btn_refresh_objects'),
                focusNode: _refreshButtonFocusNode,
                icon: const Icon(fluent.FluentIcons.refresh, size: 16),
                onPressed: _handleRefresh,
              ),
            ),
          ),
        ),
      );
    } else {
      return Semantics(
        button: true,
        label: l10n.refreshObjectsSemantic,
        child: Focus(
          skipTraversal: true,
          child: IconButton(
            key: const Key('btn_refresh_objects'),
            focusNode: _refreshButtonFocusNode,
            icon: const Icon(Icons.refresh),
            tooltip: l10n.refreshObjectsTooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: _handleRefresh,
          ),
        ),
      );
    }
  }

  Widget _buildFabUpload() {
    final l10n = context.l10n;
    if (_isCupertino) {
      return Focus(
        skipTraversal: true,
        child: cupertino.CupertinoButton.filled(
          key: const Key('fab_upload'),
          focusNode: _fabUploadFocusNode,
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
          borderRadius: BorderRadius.circular(24),
          onPressed: _openUploadPickerMenu,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(cupertino.CupertinoIcons.cloud_upload, size: 20, color: cupertino.CupertinoColors.white),
              const SizedBox(width: 8),
              Text(
                l10n.uploadButton,
                style: const TextStyle(fontWeight: FontWeight.w600, color: cupertino.CupertinoColors.white, fontFamily: '.SF Pro Text'),
              ),
            ],
          ),
        ),
      );
    } else if (_isFluent) {
      return Focus(
        skipTraversal: true,
        child: fluent.FilledButton(
          key: const Key('fab_upload'),
          focusNode: _fabUploadFocusNode,
          onPressed: _openUploadPickerMenu,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(fluent.FluentIcons.upload, size: 16, color: Colors.white),
              const SizedBox(width: 8),
              Text(
                l10n.uploadButton,
                style: const TextStyle(fontWeight: FontWeight.w600, color: Colors.white, fontFamily: 'Segoe UI'),
              ),
            ],
          ),
        ),
      );
    } else {
      return Focus(
        skipTraversal: true,
        child: FloatingActionButton.extended(
          key: const Key('fab_upload'),
          focusNode: _fabUploadFocusNode,
          tooltip: l10n.uploadToBucketTooltip(_selectedBucket),
          onPressed: _openUploadPickerMenu,
          icon: const Icon(Icons.file_upload),
          label: Text(l10n.uploadButton),
        ),
      );
    }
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
          const SingleActivator(LogicalKeyboardKey.backspace): const ExplorerNavigateUpIntent(),
          const SingleActivator(LogicalKeyboardKey.arrowUp, alt: true): const ExplorerNavigateUpIntent(),
          const SingleActivator(LogicalKeyboardKey.delete): const ExplorerDeleteFocusedIntent(),
          const SingleActivator(LogicalKeyboardKey.f5): const ExplorerRefreshIntent(),
          const SingleActivator(LogicalKeyboardKey.keyR, control: true): const ExplorerRefreshIntent(),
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
            ExplorerDeleteFocusedIntent: CallbackAction<ExplorerDeleteFocusedIntent>(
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
            key: const Key('focus_storage_explorer'),
            focusNode: _explorerFocusNode,
            autofocus: widget.isActive,
            child: Scaffold(
              key: const Key('view_storage_explorer'),
              backgroundColor: _isCupertino
                  ? cupertino.CupertinoColors.systemGroupedBackground.resolveFrom(context)
                  : (_isFluent
                      ? fluent.FluentTheme.maybeOf(context)?.scaffoldBackgroundColor
                      : null),
              floatingActionButton: _buildFabUpload(),
              body: DropTarget(
        onDragEntered: (detail) => setState(() => _isDragging = true),
                  onDragExited: (detail) => setState(() => _isDragging = false),
                  onDragDone: (detail) async {
                    setState(() => _isDragging = false);
                    final initialBucket = widget.session.currentBucket();
                    final initialPrefix = _currentPrefix;
                    final messenger = ScaffoldMessenger.of(context);
                    int uploadedCount = 0;
                    String? dropError;
                    for (final xfile in detail.files) {
                      if (!mounted || widget.session.currentBucket() != initialBucket) break;
                      try {
                        if (localDirectoryExistsSync(xfile.path)) {
                          final baseDirName = localDirectoryLeafName(xfile.path, fallback: 'folder');
                          final count = await _uploadDirectoryRecursive(
                            xfile.path,
                            baseDirName,
                            bucket: initialBucket,
                          );
                          uploadedCount += count;
                        } else if (xfile is DropItemDirectory) {
                          final baseDirName = xfile.name.isNotEmpty
                              ? xfile.name
                              : localDirectoryLeafName(xfile.path, fallback: 'folder');
                          final stagedDirPath =
                              '/web_drop/${DateTime.now().microsecondsSinceEpoch}_$baseDirName';
                          Future<void> stageDropDir(
                            DropItemDirectory dirItem,
                            String targetDir,
                          ) async {
                            createLocalDirectorySync(targetDir);
                            for (final child in dirItem.children) {
                              final childName = child.name.isNotEmpty
                                  ? child.name
                                  : localDirectoryLeafName(child.path, fallback: 'item');
                              final childPath = '$targetDir/$childName';
                              if (child is DropItemDirectory) {
                                await stageDropDir(child, childPath);
                              } else {
                                final childBytes = await child.readAsBytes();
                                writeLocalFileBytesSync(childPath, childBytes);
                              }
                            }
                          }

                          try {
                            await stageDropDir(xfile, stagedDirPath);
                            if (!mounted || widget.session.currentBucket() != initialBucket) break;
                            final count = await _uploadDirectoryRecursive(
                              stagedDirPath,
                              baseDirName,
                              bucket: initialBucket,
                            );
                            uploadedCount += count;
                          } finally {
                            deleteLocalDirectorySync(stagedDirPath);
                          }
                        } else {
                          final targetKey = '$initialPrefix${xfile.name}';
                          if (localFileExistsSync(xfile.path)) {
                            await _uploadFile(
                              targetKey,
                              xfile.path,
                              isSync: !_fastMode,
                              bucket: initialBucket,
                            );
                          } else {
                            final bytes = await xfile.readAsBytes();
                            if (!mounted || widget.session.currentBucket() != initialBucket) break;
                            await _uploadBytes(
                              targetKey,
                              bytes,
                              isSync: !_fastMode,
                              bucket: initialBucket,
                            );
                          }
                          uploadedCount++;
                          _loadStateFromRust(syncGateway: false);
                        }
                      } catch (e) {
                        dropError = e.toString();
                        debugPrint('Error reading dropped item: $e');
                      }
                    }
                    _loadStateFromRust(syncGateway: true);
                    if (!context.mounted) return;
                    final l10n = context.l10n;
                    messenger.hideCurrentSnackBar();
                    if (dropError != null) {
                      debugPrint('Drop upload failed: $dropError');
                      logStderr('Drop upload failed: $dropError');
                      messenger.showSnackBar(
                        SnackBar(
                          key: const Key('snackbar_drop_error'),
                          content: SelectableText(l10n.dropUploadFailedSnackbar(dropError)),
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
                      final targetLabel = _currentPrefix.isEmpty ? 'root' : _currentPrefix;
                      messenger.showSnackBar(
                        SnackBar(
                          key: const Key('snackbar_drop_success'),
                          content: Text(l10n.dropUploadSuccessSnackbar(uploadedCount, targetLabel)),
                          backgroundColor: Colors.green,
                        ),
                      );
                      AppAccessibility.announce(
                        context,
                        l10n.dropUploadSuccessAnnouncement(uploadedCount, targetLabel),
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
                ? Theme.of(context).colorScheme.primaryContainer.withAlpha(40)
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
                            padding: const EdgeInsets.symmetric(vertical: 12),
                            margin: const EdgeInsets.only(bottom: 12),
                            decoration: BoxDecoration(
                              color: Theme.of(context).colorScheme.primaryContainer.withAlpha(140),
                              borderRadius: BorderRadius.circular(8),
                            ),
                            child: Row(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Icon(Icons.file_download, color: Theme.of(context).colorScheme.primary),
                                const SizedBox(width: 8),
                                Text(
                                  context.l10n.dropToUploadBanner(
                                    _currentPrefix.isEmpty ? context.l10n.rootCrumbLabel : _currentPrefix,
                                  ),
                                  style: TextStyle(
                                    fontWeight: FontWeight.bold,
                                    color: Theme.of(context).colorScheme.primary,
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
                    final availableWidth = viewportConstraints.maxWidth.isFinite
                        ? (viewportConstraints.maxWidth - 48.0).clamp(0.0, double.infinity)
                        : maxContentWidth;
                    final extraHorizontal =
                        (availableWidth - maxContentWidth).clamp(0.0, double.infinity);
                    final horizontalPadding = 24.0 + extraHorizontal / 2.0;

                    final l10n = context.l10n;
                    final uploadingKeySet = _uploadingFolders.map((u) => u.key).toSet();
                    final downloadingKeySet = _downloadingFolders.map((d) => d.key).toSet();
                    final deletingKeySet = _deletingFolders.map((d) => d.key).toSet();
                    final visibleScanningFolders = _scanningFolders
                        .where((k) => _isDirectChildFolder(k, _currentPrefix))
                        .map((k) {
                          final rel = k.substring(_currentPrefix.length);
                          return rel.endsWith('/') ? rel.substring(0, rel.length - 1) : rel;
                        })
                        .toList();
                    final visibleUploadingFolders = _uploadingFolders
                        .where((u) => _isDirectChildFolder(u.key, _currentPrefix))
                        .toList();
                    final visibleDownloadingFolders = _downloadingFolders
                        .where((d) =>
                            _isDirectChildFolder(d.key, _currentPrefix) ||
                            d.key == _currentPrefix)
                        .toList();
                    final visibleDeletingFolders = _deletingFolders
                        .where((d) =>
                            _isDirectChildFolder(d.key, _currentPrefix) ||
                            d.key == _currentPrefix)
                        .toList();
                    final visibleSubfolders = _subfolders
                        .where(
                          (f) =>
                              !uploadingKeySet.contains(f) &&
                              !downloadingKeySet.contains(f) &&
                              !deletingKeySet.contains(f),
                        )
                        .toList();
                    final directChildDownloadingCount = _downloadingFolders
                        .where((d) => _isDirectChildFolder(d.key, _currentPrefix))
                        .length;
                    final directChildDeletingCount = _deletingFolders
                        .where((d) => _isDirectChildFolder(d.key, _currentPrefix))
                        .length;
                    final totalFolderCount = visibleSubfolders.length +
                        visibleUploadingFolders.length +
                        directChildDownloadingCount +
                        directChildDeletingCount;

                    final hasTransferTiles = visibleScanningFolders.isNotEmpty ||
                        visibleUploadingFolders.isNotEmpty ||
                        visibleDownloadingFolders.isNotEmpty ||
                        visibleDeletingFolders.isNotEmpty;
                    final hasFoldersOrTransferTiles =
                        hasTransferTiles || visibleSubfolders.isNotEmpty;
                    final isEmpty = !hasFoldersOrTransferTiles && _files.isEmpty;

                    final subfolderIndexByKey = <String, int>{
                      for (int i = 0; i < visibleSubfolders.length; i++)
                        'subfolder_item_${visibleSubfolders[i]}': i,
                    };
                    final fileIndexByKey = <String, int>{
                      for (int i = 0; i < _files.length; i++)
                        'file_item_${_files[i].key}': i,
                    };

                    return CustomScrollView(
                      key: const Key('view_bucket_explorer'),
                      slivers: [
                        SliverPadding(
                          padding: EdgeInsets.fromLTRB(
                            horizontalPadding,
                            8,
                            horizontalPadding,
                            (visibleSubfolders.isEmpty && _files.isEmpty) ? 100 : 0,
                          ),
                          sliver: SliverToBoxAdapter(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                Semantics(
                                  header: true,
                                  child: Row(
                                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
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
                                            fontWeight: FontWeight.bold,
                                          ),
                                        ),
                                      ),
                                      Row(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          _buildFastModeToggle(),
                                          const SizedBox(width: 8),
                                          _buildRefreshButton(),
                                        ],
                                      ),
                                    ],
                                  ),
                                ),
                                const Divider(),
                                if (_gatewaySyncError != null)
                                  Builder(
                                    builder: (errBannerCtx) {
                                      final isDark =
                                          Theme.of(errBannerCtx).brightness == Brightness.dark;
                                      final errFg = isDark
                                          ? Colors.redAccent.shade100
                                          : Colors.red.shade900;
                                      return Semantics(
                                        liveRegion: true,
                                        label:
                                            l10n.gatewaySyncFailedMessage(_gatewaySyncError!),
                                        child: Container(
                                          key: const Key('banner_gateway_sync_error'),
                                          margin: const EdgeInsets.only(bottom: 12),
                                          padding: const EdgeInsets.symmetric(
                                            horizontal: 14,
                                            vertical: 10,
                                          ),
                                          decoration: BoxDecoration(
                                            color: Colors.red.withAlpha(28),
                                            borderRadius: BorderRadius.circular(8),
                                            border: Border.all(color: errFg),
                                          ),
                                          child: Row(
                                            children: [
                                              Icon(Icons.error_outline, color: errFg, size: 20),
                                              const SizedBox(width: 10),
                                              Expanded(
                                                child: Text(
                                                  l10n.gatewaySyncFailedMessage(
                                                    _gatewaySyncError!,
                                                  ),
                                                  key: const Key('text_gateway_sync_error'),
                                                  maxLines: 2,
                                                  overflow: TextOverflow.ellipsis,
                                                  style: TextStyle(color: errFg, fontSize: 13),
                                                ),
                                              ),
                                              TextButton(
                                                key: const Key('btn_retry_gateway_sync'),
                                                style: TextButton.styleFrom(
                                                  minimumSize: const Size(48, 48),
                                                ),
                                                onPressed: () => _loadStateFromRust(
                                                  syncGateway: true,
                                                  showSyncErrorSnackBar: true,
                                                ),
                                                child: Text(l10n.retryUpper),
                                              ),
                                              IconButton(
                                                key: const Key(
                                                  'btn_dismiss_gateway_sync_error',
                                                ),
                                                constraints: const BoxConstraints(
                                                  minWidth: 48,
                                                  minHeight: 48,
                                                ),
                                                icon: Icon(
                                                  Icons.close,
                                                  size: 18,
                                                  color: errFg,
                                                ),
                                                tooltip: l10n.dismissGatewaySyncErrorTooltip,
                                                onPressed: () {
                                                  setState(() {
                                                    _gatewaySyncError = null;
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
                                      child: Text(l10n.emptyFolderMessage),
                                    ),
                                  ),
                                for (final scanningName in visibleScanningFolders) ...[
                                  _buildScanningFolderTile(scanningName),
                                  const SizedBox(height: 6),
                                ],
                                for (int idx = 0;
                                    idx < visibleUploadingFolders.length;
                                    idx++) ...[
                                  _buildUploadingFolderTile(
                                    visibleUploadingFolders[idx],
                                    indicatorKey: idx == 0
                                        ? const Key('progress_sync_upload')
                                        : Key(
                                            'progress_sync_upload_${visibleUploadingFolders[idx].key}',
                                          ),
                                  ),
                                  const SizedBox(height: 6),
                                ],
                                for (final downloading in visibleDownloadingFolders) ...[
                                  _buildDownloadingFolderTile(downloading),
                                  const SizedBox(height: 6),
                                ],
                                for (final deleting in visibleDeletingFolders) ...[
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
                                final showDivider = idx > 0 || hasTransferTiles;
                                return Column(
                                  key: ValueKey<String>('subfolder_item_$folder'),
                                  mainAxisSize: MainAxisSize.min,
                                  crossAxisAlignment: CrossAxisAlignment.stretch,
                                  children: [
                                    if (showDivider) const Divider(height: 1),
                                    _buildFolderTile(idx, folder),
                                  ],
                                );
                              },
                            ),
                          ),
                        if (hasFoldersOrTransferTiles && _files.isNotEmpty)
                          SliverPadding(
                            padding: EdgeInsets.symmetric(horizontal: horizontalPadding),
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
                                final showDivider = idx > 0 || hasFoldersOrTransferTiles;
                                return Column(
                                  key: ValueKey<String>('file_item_${item.key}'),
                                  mainAxisSize: MainAxisSize.min,
                                  crossAxisAlignment: CrossAxisAlignment.stretch,
                                  children: [
                                    if (showDivider) const Divider(height: 1),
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
