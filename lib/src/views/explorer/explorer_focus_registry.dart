import 'package:material_ui/material_ui.dart';

import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';

/// Identifies one of the three focusable nodes attached to a folder or object
/// row inside [StorageExplorerView].
enum ExplorerFocusSlot {
  folderScope(
    debugPrefix: 'scope_folder_',
    isFolder: true,
    skipTraversal: true,
  ),
  folderTile(debugPrefix: 'tile_folder_', isFolder: true, skipTraversal: false),
  folderOptions(
    debugPrefix: 'btn_folder_options_',
    isFolder: true,
    skipTraversal: false,
  ),
  objectScope(
    debugPrefix: 'scope_object_',
    isFolder: false,
    skipTraversal: true,
  ),
  objectTile(
    debugPrefix: 'tile_object_',
    isFolder: false,
    skipTraversal: false,
  ),
  objectOptions(
    debugPrefix: 'btn_object_options_',
    isFolder: false,
    skipTraversal: false,
  );

  final String debugPrefix;
  final bool isFolder;
  final bool skipTraversal;

  const ExplorerFocusSlot({
    required this.debugPrefix,
    required this.isFolder,
    required this.skipTraversal,
  });
}

/// Manages fixed toolbar/root [FocusNode]s and keyed row [FocusNode] caches for
/// Storage Explorer, including keyboard delete-target resolution, cross-view
/// trigger focus restoration, sync-time pruning, and post-frame disposal.
class ExplorerFocusRegistry {
  static const int defaultMaxCachedRows = 512;
  static const int _maxPendingSessionEntries = 64;
  static final Map<int, ({String? bucket, String key})>
  _pendingRestoreObjectKeyBySession = <int, ({String? bucket, String key})>{};

  final int maxCachedRows;

  ExplorerFocusRegistry({this.maxCachedRows = defaultMaxCachedRows})
    : assert(maxCachedRows > 0);

  /// Records an object key (optionally scoped to [bucket]) whose row should
  /// regain focus when returning to Storage Explorer for [session] (e.g. after
  /// Durability Inspector closes).
  static void recordPendingObjectRestore(
    S3NomiSession session,
    String key, {
    String? bucket,
  }) {
    final sessionId = identityHashCode(session);
    _pendingRestoreObjectKeyBySession.remove(sessionId);
    if (_pendingRestoreObjectKeyBySession.length >= _maxPendingSessionEntries) {
      _pendingRestoreObjectKeyBySession.remove(
        _pendingRestoreObjectKeyBySession.keys.first,
      );
    }
    _pendingRestoreObjectKeyBySession[sessionId] = (bucket: bucket, key: key);
  }

  /// Whether [session] currently has a pending object-row focus target.
  static bool hasPendingObjectRestore(S3NomiSession session) =>
      _pendingRestoreObjectKeyBySession.containsKey(identityHashCode(session));

  /// Clears and returns any pending object-row focus target recorded for [session].
  @visibleForTesting
  static String? takePendingObjectRestore(
    S3NomiSession session, {
    String? expectedBucket,
  }) {
    final entry = _pendingRestoreObjectKeyBySession.remove(
      identityHashCode(session),
    );
    if (entry == null) return null;
    if (entry.bucket != null &&
        entry.bucket!.isNotEmpty &&
        expectedBucket != null &&
        expectedBucket.isNotEmpty &&
        entry.bucket != expectedBucket) {
      return null;
    }
    return entry.key;
  }

  final FocusNode explorerFocusNode = FocusNode(debugLabel: 'storage_explorer');
  final FocusNode fabUploadFocusNode = FocusNode(debugLabel: 'fab_upload');
  final FocusNode newFolderFocusNode = FocusNode(debugLabel: 'btn_new_folder');
  final FocusNode upButtonFocusNode = FocusNode(debugLabel: 'btn_navigate_up');
  final FocusNode refreshButtonFocusNode = FocusNode(
    debugLabel: 'btn_refresh_objects',
  );
  final FocusNode fastModeFocusNode = FocusNode(
    debugLabel: 'btn_toggle_fast_mode',
  );

  final Map<ExplorerFocusSlot, Map<String, FocusNode>> _slotMaps = {
    for (final slot in ExplorerFocusSlot.values) slot: <String, FocusNode>{},
  };
  final Set<({bool isFolder, String id})> _rowLru =
      <({bool isFolder, String id})>{};
  final List<FocusNode> _deferredDisposeNodes = <FocusNode>[];

  bool _flushScheduled = false;
  bool _isDisposed = false;
  FocusNode? lastTriggerFocusNode;
  String? _focusedFolderPrefix;
  String? _focusedObjectKey;

  String? get focusedFolderPrefix => _focusedFolderPrefix;
  String? get focusedObjectKey => _focusedObjectKey;
  bool get isDisposed => _isDisposed;

  /// Number of distinct folder/object rows tracked in the LRU cache.
  @visibleForTesting
  int get cachedRowCount => _rowLru.length;

  /// Total number of cached row [FocusNode]s across all six [ExplorerFocusSlot]s.
  int get cachedNodeCount =>
      _slotMaps.values.fold<int>(0, (sum, slotMap) => sum + slotMap.length);

  /// Number of pruned [FocusNode]s awaiting post-frame disposal.
  @visibleForTesting
  int get pendingDeferredDisposeCount => _deferredDisposeNodes.length;

  /// Returns the existing [FocusNode] for `(slot, id)` if cached, without
  /// allocating a new node.
  FocusNode? peekNode(ExplorerFocusSlot slot, String id) =>
      _slotMaps[slot]![id];

  void _touchRowLru(({bool isFolder, String id}) rowKey) {
    _rowLru.remove(rowKey);
    _rowLru.add(rowKey);
  }

  static List<ExplorerFocusSlot> _slotsForRowKind(bool isFolder) => isFolder
      ? const [
          ExplorerFocusSlot.folderScope,
          ExplorerFocusSlot.folderTile,
          ExplorerFocusSlot.folderOptions,
        ]
      : const [
          ExplorerFocusSlot.objectScope,
          ExplorerFocusSlot.objectTile,
          ExplorerFocusSlot.objectOptions,
        ];

  bool _isRowEvictable(({bool isFolder, String id}) rowKey) {
    if (rowKey.isFolder) {
      if (_focusedFolderPrefix == rowKey.id) return false;
    } else {
      if (_focusedObjectKey == rowKey.id) return false;
      if (_pendingRestoreObjectKeyBySession.values.any(
        (entry) => entry.key == rowKey.id,
      )) {
        return false;
      }
    }
    for (final slot in _slotsForRowKind(rowKey.isFolder)) {
      final node = _slotMaps[slot]![rowKey.id];
      if (node == null) continue;
      if (node.context != null ||
          node.hasFocus ||
          identical(lastTriggerFocusNode, node)) {
        return false;
      }
    }
    return true;
  }

  void _evictRow(({bool isFolder, String id}) rowKey) {
    _rowLru.remove(rowKey);
    for (final slot in _slotsForRowKind(rowKey.isFolder)) {
      final removed = _slotMaps[slot]!.remove(rowKey.id);
      if (removed != null) {
        _deferredDisposeNodes.add(removed);
      }
    }
  }

  void _evictLruRowsIfNeeded({({bool isFolder, String id})? protectedRow}) {
    final excess = _rowLru.length - maxCachedRows;
    if (excess <= 0) return;
    final victims = <({bool isFolder, String id})>[];
    for (final rowKey in _rowLru) {
      if (rowKey == protectedRow) continue;
      if (_isRowEvictable(rowKey)) {
        victims.add(rowKey);
        if (victims.length >= excess) break;
      }
    }
    if (victims.isEmpty) return;
    for (final victim in victims) {
      _evictRow(victim);
    }
    _scheduleDeferredDisposeFlush();
  }

  /// Returns or lazily creates the [FocusNode] for `(slot, id)`.
  FocusNode nodeFor(ExplorerFocusSlot slot, String id) {
    assert(!_isDisposed, 'ExplorerFocusRegistry used after dispose()');
    final currentRow = (isFolder: slot.isFolder, id: id);
    _touchRowLru(currentRow);
    final map = _slotMaps[slot]!;
    final node = map.putIfAbsent(id, () {
      final created = FocusNode(
        debugLabel: '${slot.debugPrefix}$id',
        skipTraversal: slot.skipTraversal,
      );
      created.addListener(() => _handleSlotFocusChange(slot, id, created));
      return created;
    });
    if (_rowLru.length > maxCachedRows) {
      _evictLruRowsIfNeeded(protectedRow: currentRow);
    }
    return node;
  }

  void _handleSlotFocusChange(
    ExplorerFocusSlot slot,
    String id,
    FocusNode node,
  ) {
    if (_isDisposed) return;
    // Ignore late blur notifications from nodes already pruned from the active cache.
    if (!identical(_slotMaps[slot]![id], node)) return;

    if (node.hasFocus) {
      if (slot.isFolder) {
        _focusedFolderPrefix = id;
        _focusedObjectKey = null;
      } else {
        _focusedObjectKey = id;
        _focusedFolderPrefix = null;
      }
    } else if (slot.isFolder) {
      if (!doesFolderRowHaveFocus(id) && _focusedFolderPrefix == id) {
        _focusedFolderPrefix = null;
      }
    } else {
      if (!doesObjectRowHaveFocus(id) && _focusedObjectKey == id) {
        _focusedObjectKey = null;
      }
    }
  }

  /// Whether any of the three focus slots for [folder] currently holds focus.
  bool doesFolderRowHaveFocus(String folder) {
    return (_slotMaps[ExplorerFocusSlot.folderScope]![folder]?.hasFocus ??
            false) ||
        (_slotMaps[ExplorerFocusSlot.folderTile]![folder]?.hasFocus ?? false) ||
        (_slotMaps[ExplorerFocusSlot.folderOptions]![folder]?.hasFocus ??
            false);
  }

  /// Whether any of the three focus slots for object [key] currently holds focus.
  bool doesObjectRowHaveFocus(String key) {
    return (_slotMaps[ExplorerFocusSlot.objectScope]![key]?.hasFocus ??
            false) ||
        (_slotMaps[ExplorerFocusSlot.objectTile]![key]?.hasFocus ?? false) ||
        (_slotMaps[ExplorerFocusSlot.objectOptions]![key]?.hasFocus ?? false);
  }

  /// Explicitly marks object [key] as the active row target (e.g. on tile tap).
  void markObjectFocused(String key) {
    _focusedObjectKey = key;
    _focusedFolderPrefix = null;
  }

  /// Explicitly marks [folder] as the active row target.
  void markFolderFocused(String folder) {
    _focusedFolderPrefix = folder;
    _focusedObjectKey = null;
  }

  /// Clears tracked row focus targets (e.g. on folder navigation or bucket reset).
  void clearFocusedRowSelection() {
    _focusedFolderPrefix = null;
    _focusedObjectKey = null;
  }

  /// Clears [_focusedFolderPrefix] if it matches [folder].
  void clearFocusedFolderIfEquals(String folder) {
    if (_focusedFolderPrefix == folder) {
      _focusedFolderPrefix = null;
    }
  }

  /// Clears [_focusedObjectKey] if it matches [key].
  void clearFocusedObjectIfEquals(String key) {
    if (_focusedObjectKey == key) {
      _focusedObjectKey = null;
    }
  }

  /// Resolves the currently focused object key (checking live scope/tile/options
  /// focus first, then falling back to [_focusedObjectKey]).
  String? resolveFocusedObjectKey() {
    for (final slot in const [
      ExplorerFocusSlot.objectScope,
      ExplorerFocusSlot.objectTile,
      ExplorerFocusSlot.objectOptions,
    ]) {
      for (final entry in _slotMaps[slot]!.entries) {
        if (entry.value.hasFocus) {
          return entry.key;
        }
      }
    }
    return _focusedObjectKey;
  }

  /// Resolves the currently focused folder prefix (checking live scope/tile/options
  /// focus first, then falling back to [_focusedFolderPrefix]).
  String? resolveFocusedFolderPrefix() {
    for (final slot in const [
      ExplorerFocusSlot.folderScope,
      ExplorerFocusSlot.folderTile,
      ExplorerFocusSlot.folderOptions,
    ]) {
      for (final entry in _slotMaps[slot]!.entries) {
        if (entry.value.hasFocus) {
          return entry.key;
        }
      }
    }
    return _focusedFolderPrefix;
  }

  /// Preferred return [FocusNode] after acting on object [key].
  FocusNode returnFocusForObject(String key) =>
      peekNode(ExplorerFocusSlot.objectTile, key) ?? explorerFocusNode;

  /// Preferred return [FocusNode] after acting on [folder].
  FocusNode returnFocusForFolder(String folder) =>
      peekNode(ExplorerFocusSlot.folderTile, folder) ?? explorerFocusNode;

  /// Restores focus to any pending session object row (matching the active
  /// bucket) or [lastTriggerFocusNode], falling back to [explorerFocusNode].
  void restorePendingTriggerFocus({
    required S3NomiSession session,
    required bool isActive,
    String? activeBucket,
  }) {
    if (!isActive || _isDisposed) return;
    final resolvedBucket =
        activeBucket ?? (session.isDisposed ? '' : session.currentBucket());
    final pendingKey = takePendingObjectRestore(
      session,
      expectedBucket: resolvedBucket,
    );
    FocusNode? target = lastTriggerFocusNode;
    if (pendingKey != null) {
      target =
          peekNode(ExplorerFocusSlot.objectOptions, pendingKey) ??
          peekNode(ExplorerFocusSlot.objectTile, pendingKey) ??
          target;
    }
    lastTriggerFocusNode = null;
    AppAccessibility.restoreFocus(target, explorerFocusNode);
  }

  /// Restores initial explorer focus on first frame when active.
  void restoreInitialExplorerFocus({
    required S3NomiSession session,
    required bool isActive,
    String? activeBucket,
  }) {
    if (!isActive || _isDisposed) return;
    if (hasPendingObjectRestore(session) || lastTriggerFocusNode != null) {
      restorePendingTriggerFocus(
        session: session,
        isActive: isActive,
        activeBucket: activeBucket,
      );
    } else if (!explorerFocusNode.hasFocus) {
      AppAccessibility.restoreFocus(explorerFocusNode);
    }
  }

  /// Removes cached row [FocusNode]s whose folder prefix or object key is no
  /// longer in [activeFolders] / [activeFileKeys], deferring `.dispose()` to a
  /// post-frame callback so unmounting widgets detach listeners cleanly.
  void pruneStaleNodes(Set<String> activeFolders, Set<String> activeFileKeys) {
    if (_isDisposed) return;
    for (final slot in ExplorerFocusSlot.values) {
      final allowed = slot.isFolder ? activeFolders : activeFileKeys;
      final map = _slotMaps[slot]!;
      final staleIds = map.keys.where((k) => !allowed.contains(k)).toList();
      for (final id in staleIds) {
        _rowLru.remove((isFolder: slot.isFolder, id: id));
        final removed = map.remove(id);
        if (removed != null) {
          if (identical(lastTriggerFocusNode, removed)) {
            lastTriggerFocusNode = null;
          }
          _deferredDisposeNodes.add(removed);
        }
      }
    }

    if (_focusedFolderPrefix != null &&
        !activeFolders.contains(_focusedFolderPrefix)) {
      _focusedFolderPrefix = null;
    }
    if (_focusedObjectKey != null &&
        !activeFileKeys.contains(_focusedObjectKey)) {
      _focusedObjectKey = null;
    }

    _scheduleDeferredDisposeFlush();
  }

  void _scheduleDeferredDisposeFlush() {
    if (_deferredDisposeNodes.isNotEmpty && !_flushScheduled) {
      _flushScheduled = true;
      try {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          _flushScheduled = false;
          flushDeferredDisposeNodes();
        });
        WidgetsBinding.instance.ensureVisualUpdate();
      } catch (_) {
        // Fallback for pure unit tests running without an initialized WidgetsBinding.
        _flushScheduled = false;
        flushDeferredDisposeNodes();
      }
    }
  }

  /// Immediately disposes all pruned [FocusNode]s queued in [_deferredDisposeNodes].
  @visibleForTesting
  void flushDeferredDisposeNodes() {
    if (_deferredDisposeNodes.isEmpty) return;
    final toDispose = List<FocusNode>.from(_deferredDisposeNodes);
    _deferredDisposeNodes.clear();
    for (final node in toDispose) {
      node.dispose();
    }
  }

  /// Disposes all fixed, cached, and deferred [FocusNode]s.
  void dispose() {
    if (_isDisposed) return;
    _isDisposed = true;
    lastTriggerFocusNode = null;
    _focusedFolderPrefix = null;
    _focusedObjectKey = null;
    _rowLru.clear();
    explorerFocusNode.dispose();
    fabUploadFocusNode.dispose();
    newFolderFocusNode.dispose();
    upButtonFocusNode.dispose();
    refreshButtonFocusNode.dispose();
    fastModeFocusNode.dispose();
    flushDeferredDisposeNodes();
    for (final map in _slotMaps.values) {
      for (final node in map.values) {
        node.dispose();
      }
      map.clear();
    }
  }
}
