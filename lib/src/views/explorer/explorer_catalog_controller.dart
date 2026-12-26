import 'dart:async';

import 'package:flutter/foundation.dart';

import '../../rust/api/client.dart';
import '../../utils/app_persistence.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/multipart_housekeeping.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart';

typedef ExplorerListingPruneCallback = void Function(
  List<String> subfolders,
  List<ObjectMetadata> files,
);

typedef ExplorerSyncErrorFormatter = String Function(Object error);

typedef ExplorerSyncErrorCallback = void Function(
  String formattedError, {
  required bool changed,
  required bool showSnackBar,
});

/// Owns the bucket/prefix catalog, Fast Mode toggle state, paginated gateway
/// synchronization, and periodic Autonomi datamap polling for Storage Explorer.
///
/// Consolidates the session/bucket switch and widget-disposal teardown paths
/// into [resetForSessionOrBucketChange] and [dispose].
class ExplorerCatalogController extends ChangeNotifier {
  static const Duration defaultMidStreamRefreshInterval = Duration(
    milliseconds: 220,
  );

  S3NomiSession _session;
  String? _explicitSelectedBucket;
  final ExplorerListingPruneCallback? _onListingUpdated;
  final VoidCallback? _onBucketsChanged;
  @visibleForTesting
  final Duration midStreamRefreshInterval;
  final DateTime Function() _clock;

  List<String> _buckets = const <String>[];
  String _selectedBucket = '';
  String _currentPrefix = '';
  List<String> _subfolders = const <String>[];
  List<ObjectMetadata> _files = const <ObjectMetadata>[];
  bool _fastMode = true;

  Timer? _datamapPollingTimer;
  bool _datamapPollInProgress = false;
  int _datamapPollGeneration = 0;
  int _debugDatamapPollTickCount = 0;
  int _bucketSwitchGeneration = 0;
  int _syncGeneration = 0;
  bool _syncInProgress = false;
  bool _hasCompletedInitialSync = false;
  String? _gatewaySyncError;
  S3nomiErrorCode? _gatewaySyncErrorCode;

  /// `32.14`: structured partial-catalog diagnostic — `true` when the last
  /// gateway `ListObjectsV2` stream halted at `MAX_ACTIVE_BUCKET_OBJECTS`, so
  /// the explorer shows the listing as truncated and Rust skips unseen-key
  /// pruning instead of deleting valid local objects past the cap.
  bool _activeBucketIngestCapped = false;
  bool _isDisposed = false;

  /// Encoded UTC `(year, month)` (`year * 12 + month`) observed the last time
  /// gateway quota metadata was successfully applied, used to detect calendar
  /// month rollovers in continuously open sessions (`32.9`, `32.11`).
  /// `null` until the first successful `/metrics` apply (constructor and
  /// session/bucket resets deliberately leave it unset so a `syncGateway:
  /// false` init never stamps a baseline that would suppress the first refresh).
  int? _lastObservedUtcMonth;
  bool _quotaMetadataRefreshInFlight = false;
  int _quotaRefreshGeneration = 0;

  static final Expando<int> _sessionContextEpochs = Expando<int>(
    's3nomi_session_context_epoch',
  );
  static final Expando<WeakReference<ExplorerCatalogController>>
  _latestAttachedController = Expando<WeakReference<ExplorerCatalogController>>(
    's3nomi_latest_explorer_catalog_controller',
  );
  static final Expando<List<WeakReference<ExplorerCatalogController>>>
  _attachedControllers =
      Expando<List<WeakReference<ExplorerCatalogController>>>(
        's3nomi_attached_explorer_catalog_controllers',
      );

  /// Monotonically increasing session-context epoch bumped before any
  /// in-place credential or vault-identity mutation on [session].
  static int currentSessionContextEpoch(S3NomiSession session) =>
      _sessionContextEpochs[session] ?? 0;

  /// Pre-mutation isolation barrier invoked before any in-place credential or
  /// vault-identity mutation on [session].
  ///
  /// Bumps the session-context epoch, optionally scrubs Web OOB caches and
  /// cancels active Rust transfers on [session], and immediately invalidates
  /// every live [ExplorerCatalogController] attached to [session] so stale
  /// upload/sync workers abort across async gaps even when the replacement
  /// account uses the identical bucket name.
  static void prepareSessionForCredentialMutation(
    S3NomiSession session, {
    bool cancelRustTransfers = true,
    bool scrubOobCaches = true,
  }) {
    _sessionContextEpochs[session] = currentSessionContextEpoch(session) + 1;
    if (scrubOobCaches) {
      scrubPlatformOobWebCaches();
    }
    final refs = _attachedControllers[session];
    if (refs != null) {
      final live = <WeakReference<ExplorerCatalogController>>[];
      final controllers = <ExplorerCatalogController>[];
      for (final ref in refs) {
        final ctrl = ref.target;
        if (ctrl != null &&
            !ctrl._isDisposed &&
            identical(ctrl._session, session)) {
          live.add(ref);
          controllers.add(ctrl);
        }
      }
      _attachedControllers[session] = live;
      for (final ctrl in controllers) {
        ctrl._invalidateForSessionContextMutation();
      }
    }
    if (!session.isDisposed) {
      if (cancelRustTransfers) {
        try {
          session.cancelActiveTransfers();
        } on NoSuchMethodError {
          // Compatibility for narrow connection-only S3NomiSession fakes in tests.
        }
      }
      try {
        session.finishObjectSync(complete: false, streamCapped: false);
      } on NoSuchMethodError {
        // Compatibility for narrow connection-only S3NomiSession fakes in tests.
      }
    }
  }

  static void _registerController(
    S3NomiSession session,
    ExplorerCatalogController controller,
  ) {
    _latestAttachedController[session] = WeakReference(controller);
    final refs = _attachedControllers[session] ??=
        <WeakReference<ExplorerCatalogController>>[];
    refs.removeWhere((ref) {
      final target = ref.target;
      return target == null ||
          target._isDisposed ||
          identical(target, controller);
    });
    refs.add(WeakReference(controller));
  }

  static void _unregisterController(
    S3NomiSession session,
    ExplorerCatalogController controller,
  ) {
    final refs = _attachedControllers[session];
    if (refs != null) {
      refs.removeWhere((ref) {
        final target = ref.target;
        return target == null ||
            target._isDisposed ||
            identical(target, controller);
      });
    }
    if (identical(_latestAttachedController[session]?.target, controller)) {
      _latestAttachedController[session] = null;
    }
  }

  static bool _isLatestControllerFor(
    S3NomiSession session,
    ExplorerCatalogController controller,
  ) {
    final latest = _latestAttachedController[session]?.target;
    return latest == null || identical(latest, controller);
  }

  /// Maximum remote objects accumulated in memory by a single on-demand
  /// [syncRemotePrefixIntoSession] walk when a bucket's local catalog is
  /// capped at `MAX_ACTIVE_BUCKET_OBJECTS`.
  static const int maxPrefixStreamObjects = 100000;

  int _attachedSessionContextEpoch = 0;

  static String _gatewayIdentity(S3NomiSession session) {
    if (session.isDisposed || !session.isGatewaySessionActive()) return '';
    try {
      final cfg = session.getConfig();
      final ep = cfg.endpoint.trim();
      final ak = cfg.accessKey.trim();
      if (ep.isEmpty || ak.isEmpty || cfg.secretKey.trim().isEmpty) return '';
      return '$ep|${cfg.tenant.trim()}|$ak';
    } catch (_) {
      return '';
    }
  }

  ExplorerCatalogController({
    required this._session,
    String? explicitSelectedBucket,
    this._onListingUpdated,
    this._onBucketsChanged,
    this.midStreamRefreshInterval = defaultMidStreamRefreshInterval,
    @visibleForTesting DateTime Function()? clock,
  }) : _explicitSelectedBucket = explicitSelectedBucket,
       _clock = clock ?? DateTime.now {
    _attachedSessionContextEpoch = currentSessionContextEpoch(_session);
    _registerController(_session, this);
    if (!_session.isDisposed) {
      if (explicitSelectedBucket != null &&
          explicitSelectedBucket.isNotEmpty &&
          _session.currentBucket() != explicitSelectedBucket) {
        _session.selectBucket(name: explicitSelectedBucket);
      }
      _fastMode = _session.isFastMode();
      refreshLocalStateFromRust(notify: false);
    }
  }

  void _invalidateForSessionContextMutation() {
    if (_isDisposed) return;
    _bucketSwitchGeneration++;
    _datamapPollGeneration++;
    _datamapPollInProgress = false;
    _quotaRefreshGeneration++;
    _quotaMetadataRefreshInFlight = false;
    _syncGeneration++;
    _syncInProgress = false;
    _datamapPollingTimer?.cancel();
    _datamapPollingTimer = null;
  }

  S3NomiSession get session => _session;
  String? get explicitSelectedBucket => _explicitSelectedBucket;
  List<String> get buckets => _buckets;
  String get selectedBucket => _selectedBucket;
  String get currentPrefix => _currentPrefix;
  List<String> get subfolders => _subfolders;
  List<ObjectMetadata> get files => _files;
  bool get fastMode => _fastMode;
  int get bucketSwitchGeneration => _bucketSwitchGeneration;
  int get syncGeneration => _syncGeneration;
  bool get syncInProgress => _syncInProgress;
  bool get datamapPollInProgress => _datamapPollInProgress;

  /// Number of non-skipped periodic poll ticks dispatched by
  /// [startDatamapPolling] (test observability).
  @visibleForTesting
  int get debugDatamapPollTickCount => _debugDatamapPollTickCount;
  bool get hasCompletedInitialSync => _hasCompletedInitialSync;
  String? get gatewaySyncError => _gatewaySyncError;
  S3nomiErrorCode? get gatewaySyncErrorCode => _gatewaySyncErrorCode;

  /// `32.14`: `true` while the active bucket's gateway catalog is known to be
  /// only partially ingested (HTTP pagination halted at the ingest cap).
  bool get activeBucketIngestCapped => _activeBucketIngestCapped;
  bool get isDisposed => _isDisposed;

  /// Pure helper checking whether [folderKey] (`"a/b/"`) is an immediate child
  /// folder under [prefix] (`"a/"` or `""`).
  static bool isDirectChildFolder(String folderKey, String prefix) {
    final cleanKey = s3NormalizeFolderPrefix(folderKey);
    final cleanPrefix = s3NormalizeFolderPrefix(prefix);
    if (cleanKey.isEmpty || cleanKey == cleanPrefix) return false;
    if (!cleanKey.startsWith(cleanPrefix)) return false;
    final rel = cleanKey.substring(cleanPrefix.length);
    final firstSlash = rel.indexOf('/');
    return firstSlash != -1 && firstSlash == rel.length - 1;
  }

  /// Pure helper checking whether [fileKey] (`"a/file.txt"`) is an immediate
  /// child file under [prefix] (`"a/"` or `""`).
  static bool isDirectChildFile(String fileKey, String prefix) {
    final cleanFileKey = fileKey.replaceFirst(RegExp(r'^/+'), '');
    if (cleanFileKey.isEmpty || cleanFileKey.endsWith('/')) return false;
    final cleanPrefix = s3NormalizeFolderPrefix(prefix);
    if (!cleanFileKey.startsWith(cleanPrefix)) return false;
    final rel = cleanFileKey.substring(cleanPrefix.length);
    return rel.isNotEmpty && !rel.contains('/');
  }

  /// Pure helper computing the parent S3 folder prefix (`"a/b/"` -> `"a/"`,
  /// `"a/"` -> `""`).
  static String parentPrefixOf(String prefix) {
    if (prefix.isEmpty) return '';
    final stripped = prefix.endsWith('/')
        ? prefix.substring(0, prefix.length - 1)
        : prefix;
    final lastSlash = stripped.lastIndexOf('/');
    return lastSlash >= 0 ? stripped.substring(0, lastSlash + 1) : '';
  }

  /// Whether [bucket] and [generation] still match the active session/bucket
  /// and session-context epoch.
  bool isSameBucketGeneration(String bucket, int generation) =>
      !_isDisposed &&
      _bucketSwitchGeneration == generation &&
      !_session.isDisposed &&
      _attachedSessionContextEpoch == currentSessionContextEpoch(_session) &&
      _session.currentBucket() == bucket;

  /// Pure, non-mutating check (`32.11`) whether the UTC `(year, month)` clock
  /// month is strictly NEWER than the month of the last successfully applied
  /// gateway quota metadata. Directional `>` (never `!=`) so a backward clock
  /// correction cannot re-trigger refreshes, and this helper never burns the
  /// monthly refresh window itself — callers commit `_lastObservedUtcMonth`
  /// ONLY after `fetchGatewayMetadata()` + `applyGatewaySnapshot()` succeed.
  /// A `null` stamp means metadata was never applied through this controller,
  /// so a refresh is required.
  @visibleForTesting
  bool hasUtcMonthRolledOver() {
    final last = _lastObservedUtcMonth;
    final nowUtc = _clock().toUtc();
    final monthKey = nowUtc.year * 12 + nowUtc.month;
    if (last == null) return true;
    return monthKey > last;
  }

  /// Non-blocking `/metrics` quota re-sync (`fetchGatewayMetadata` ->
  /// `applyGatewaySnapshot`) triggered when a background poll observes a UTC
  /// calendar-month rollover (`32.9`). Best-effort: failures keep the cached
  /// quota, and the Rust `QuotaTracker` already reports the rolled-over
  /// monthly counter as `0` in the meantime.
  Future<void> refreshGatewayQuotaMetadataForMonthRollover() async {
    if (_isDisposed ||
        _quotaMetadataRefreshInFlight ||
        _syncInProgress ||
        _session.isDisposed) {
      return;
    }
    final capturedSession = _session;
    final preIdentity = _gatewayIdentity(capturedSession);
    if (preIdentity.isEmpty) return;
    final preSecret = capturedSession.getConfig().secretKey;
    final refreshGen = ++_quotaRefreshGeneration;
    _quotaMetadataRefreshInFlight = true;
    try {
      final meta = await capturedSession.fetchGatewayMetadata();
      if (_isDisposed ||
          refreshGen != _quotaRefreshGeneration ||
          !identical(capturedSession, _session) ||
          _gatewayIdentity(capturedSession) != preIdentity ||
          capturedSession.getConfig().secretKey != preSecret) {
        return;
      }
      capturedSession.applyGatewaySnapshot(snapshot: meta);
      // Commit-after-effect (`32.11`): the UTC month stamp advances ONLY once
      // `/metrics` fetch + snapshot apply succeeded, so a transient midnight
      // fetch error never burns the monthly refresh window.
      final appliedUtc = _clock().toUtc();
      _lastObservedUtcMonth = appliedUtc.year * 12 + appliedUtc.month;
      refreshLocalStateFromRust();
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'explorer.quota_rollover_refresh',
        stackTrace: st,
      );
      debugPrint(
        'Month-rollover quota metadata refresh error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    } finally {
      if (refreshGen == _quotaRefreshGeneration) {
        _quotaMetadataRefreshInFlight = false;
      }
    }
  }

  /// Starts periodic background polling for pending Autonomi datamaps.
  void startDatamapPolling({
    Duration interval = const Duration(minutes: 1),
    required bool Function() isViewActive,
    ValueChanged<int>? onDatamapsConfirmed,
  }) {
    _datamapPollingTimer?.cancel();
    if (_isDisposed) return;
    _datamapPollingTimer = Timer.periodic(interval, (_) {
      if (_isDisposed) return;
      if (!_isDisposed &&
          !_datamapPollInProgress &&
          !_syncInProgress &&
          isViewActive()) {
        _debugDatamapPollTickCount++;
        // UTC calendar-month rollover (`32.9`): re-fetch `/metrics` so the
        // gateway's reset `s3nomi_tenant_monthly_used_bytes` replaces the
        // stale previous-month baseline instead of accumulating onto it.
        if (hasUtcMonthRolledOver()) {
          unawaited(refreshGatewayQuotaMetadataForMonthRollover());
        }
        // Opportunistic stale-multipart housekeeping for long-lived sessions
        // (`32.8`): the shared coordinator's `(endpoint, bucket)`-keyed
        // cooldown/in-flight guard short-circuits until `>= 24h` has elapsed
        // since the last sweep, so this adds no gateway traffic to the normal
        // polling cadence and never disrupts UX on 404/501/offline errors.
        unawaited(
          MultipartHousekeepingCoordinator.instance.maybeSweep(_session),
        );
        unawaited(
          pollDatamapsFromGateway(onDatamapsConfirmed: onDatamapsConfirmed),
        );
      }
    });
  }

  Future<void> _verifyPendingDatamapsOnWebIfNeeded({
    required S3NomiSession session,
    required List<ObjectMetadata> pending,
    required bool Function() isStillCurrent,
  }) async {
    if (!kIsWeb || pending.isEmpty) return;
    for (final item in pending) {
      if (!isStillCurrent()) return;
      if (s3IsCommittedDatamap(item.dataMap)) {
        await verifyCommittedDatamapSpotCheckOnWeb(
          session: session,
          datamapJson: item.dataMap,
          batchOffset: item.batchOffset.toInt(),
          fileLength: item.fileLength.toInt(),
        );
      }
    }
  }

  /// Polls `/_s3nomi/manifest/{bucket}` (or `HEAD` fallbacks) for pending
  /// Autonomi datamaps on the current bucket.
  ///
  /// Skips overlapping invocations while a prior poll is still in flight so
  /// slow sequential `wasm32` `HEAD` sweeps cannot saturate FRB Web Workers.
  Future<int> pollDatamapsFromGateway({
    ValueChanged<int>? onDatamapsConfirmed,
  }) async {
    if (_isDisposed ||
        _datamapPollInProgress ||
        _session.isDisposed ||
        _session.isOobRecoveryOnly()) {
      return 0;
    }
    final capturedSession = _session;
    final initialBucket = capturedSession.currentBucket();
    if (initialBucket.trim().isEmpty) return 0;
    final generation = _syncGeneration;
    final bucketGen = _bucketSwitchGeneration;
    final pollGen = ++_datamapPollGeneration;
    _datamapPollInProgress = true;
    bool isPollCurrent() =>
        !_isDisposed &&
        pollGen == _datamapPollGeneration &&
        identical(capturedSession, _session) &&
        !capturedSession.isDisposed &&
        generation == _syncGeneration &&
        bucketGen == _bucketSwitchGeneration &&
        capturedSession.currentBucket() == initialBucket;
    try {
      final pending = await capturedSession.fetchPendingDatamaps(
        bucket: initialBucket,
      );
      if (!isPollCurrent()) {
        return 0;
      }
      await _verifyPendingDatamapsOnWebIfNeeded(
        session: capturedSession,
        pending: pending,
        isStillCurrent: isPollCurrent,
      );
      if (!isPollCurrent()) {
        return 0;
      }
      final updated = (capturedSession.applyDatamapUpdates(
        updates: pending,
        bucket: initialBucket,
      )).toInt();
      unawaited(AppPersistenceService.instance.persistVaultEpochState());
      if (updated > 0 && !_isDisposed) {
        refreshLocalStateFromRust();
        onDatamapsConfirmed?.call(updated);
      }
      return updated;
    } catch (e, st) {
      debugPrint(
        'Datamap polling error: ${AppDiagnosticLogger.instance.redact('$e')}',
      );
      if (isPollCurrent() &&
          (S3nomiErrorFormatter.isServerFakeCommitDetected(e) ||
              S3nomiErrorFormatter.isServerObjectSwapDetected(e) ||
              S3nomiErrorFormatter.isServerRollbackDetected(e))) {
        final cleanErr = S3nomiErrorFormatter.cleanMessage(e);
        final errCode = S3nomiErrorFormatter.codeOf(e);
        if (_gatewaySyncError != cleanErr || _gatewaySyncErrorCode != errCode) {
          AppDiagnosticLogger.instance.recordOperationalError(
            e,
            source: 'explorer_datamap_poll',
            stackTrace: st,
          );
        }
        _gatewaySyncError = cleanErr;
        _gatewaySyncErrorCode = errCode;
        notifyListeners();
      }
      return 0;
    } finally {
      if (pollGen == _datamapPollGeneration) {
        _datamapPollInProgress = false;
      }
    }
  }

  /// Updates [_explicitSelectedBucket] and synchronizes `fastMode` when parent
  /// widget properties rebuild without switching session or bucket.
  void syncWidgetConfiguration({String? explicitSelectedBucket}) {
    if (_isDisposed) return;
    _explicitSelectedBucket = explicitSelectedBucket;
    if (!_session.isDisposed) {
      final latestFastMode = _session.isFastMode();
      if (_fastMode != latestFastMode) {
        _fastMode = latestFastMode;
        notifyListeners();
      }
    }
  }

  /// Updates Fast Mode in both controller state and the underlying Rust session.
  void setFastMode(bool enabled) {
    if (_isDisposed) return;
    _fastMode = enabled;
    if (!_session.isDisposed) {
      _session.setFastMode(enabled: enabled);
    }
    notifyListeners();
  }

  /// Dismisses any active gateway sync error banner.
  void dismissGatewaySyncError() {
    if (_isDisposed ||
        (_gatewaySyncError == null && _gatewaySyncErrorCode == null)) {
      return;
    }
    _gatewaySyncError = null;
    _gatewaySyncErrorCode = null;
    notifyListeners();
  }

  /// Updates [currentPrefix] and immediately reloads cached folders/files from Rust.
  void navigateToPrefix(String prefix) {
    if (_isDisposed) return;
    _currentPrefix = prefix;
    refreshLocalStateFromRust();
  }

  /// Navigates one level up to the parent prefix and returns the new prefix
  /// (or `null` when already at bucket root).
  String? navigateUp() {
    if (_isDisposed || _currentPrefix.isEmpty) return null;
    final parent = parentPrefixOf(_currentPrefix);
    _currentPrefix = parent;
    refreshLocalStateFromRust();
    return parent;
  }

  /// Mutates [currentPrefix] directly (e.g. when deleting an ancestor prefix
  /// right before calling [loadStateFromRust]).
  void setCurrentPrefixRaw(String prefix) {
    if (_isDisposed) return;
    if (_currentPrefix != prefix) {
      _currentPrefix = prefix;
      notifyListeners();
    }
  }

  /// Synchronously refreshes [buckets], [selectedBucket], [subfolders], and
  /// [files] from the in-memory Rust session catalog.
  void refreshFromSession({bool notify = true}) {
    _refreshFromSessionComparing(prevBuckets: _buckets, notify: notify);
  }

  void _refreshFromSessionComparing({
    required List<String> prevBuckets,
    required bool notify,
  }) {
    if (_isDisposed || _session.isDisposed) return;
    final buckets = List<String>.unmodifiable(_session.listBuckets());
    final selected = _explicitSelectedBucket ?? _session.currentBucket();
    final listing = _session.listFoldersAndFiles(prefix: _currentPrefix);
    // `32.14`: keep the partial-catalog diagnostic in lockstep with the Rust
    // session on EVERY refresh path (sync finally, navigation, datamap polls).
    final bool ingestCapped = _session.isActiveBucketIngestCapped();

    _buckets = buckets;
    _selectedBucket = selected.isNotEmpty
        ? selected
        : (_buckets.isNotEmpty ? _buckets.first : '');
    _subfolders = List<String>.unmodifiable(listing.subfolders);
    _files = List<ObjectMetadata>.unmodifiable(listing.files);
    _activeBucketIngestCapped = ingestCapped;
    _onListingUpdated?.call(_subfolders, _files);

    if (notify && !_isDisposed) {
      notifyListeners();
    }
    if (!listEquals(prevBuckets, _buckets)) {
      _onBucketsChanged?.call();
    }
  }

  /// Safe wrapper around [refreshFromSession] catching unexpected FFI errors.
  void refreshLocalStateFromRust({bool notify = true}) {
    try {
      refreshFromSession(notify: notify);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'explorer.local_state_refresh',
        stackTrace: st,
      );
      debugPrint(
        'Error loading local state from Rust: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    }
  }

  Future<void> _ensureSivVaultKeyWarmIfNeeded(
    S3NomiSession targetSession,
  ) async {
    if (!targetSession.isDisposed &&
        targetSession.getObjectPathEncryptionMode() ==
            ObjectPathEncryptionMode.encryptedSiv &&
        targetSession.hasVaultKey() &&
        !targetSession.hasCachedVaultKey()) {
      await targetSession.warmVaultKey();
    }
  }

  /// Loads cached catalog state and optionally runs a full paginated gateway
  /// sync (`fetchGatewayMetadata` -> `verifyBucketVault` -> `streamGatewayObjects`
  /// -> `fetchPendingDatamaps`).
  Future<void> loadStateFromRust({
    bool syncGateway = true,
    bool showSyncErrorSnackBar = false,
    ExplorerSyncErrorFormatter? formatSyncError,
    ExplorerSyncErrorCallback? onSyncError,
  }) async {
    if (_isDisposed || _session.isDisposed) return;
    try {
      refreshFromSession();
      if (!syncGateway || _session.isOobRecoveryOnly()) return;

      final capturedSession = _session;
      final probeSource = capturedSession.objectStreamSource();
      final bool isGatewayConfigured;
      try {
        isGatewayConfigured = probeSource.isConfigured();
      } finally {
        probeSource.dispose();
      }
      if (!isGatewayConfigured) {
        return;
      }

      final preIdentity = _gatewayIdentity(capturedSession);
      if (preIdentity.isEmpty) {
        return;
      }
      final preSecret = capturedSession.getConfig().secretKey;
      final preContextEpoch = _attachedSessionContextEpoch;
      final generation = ++_syncGeneration;
      if (!capturedSession.isDisposed) {
        capturedSession.finishObjectSync(complete: false, streamCapped: false);
      }
      _syncInProgress = true;
      try {
        final meta = await capturedSession.fetchGatewayMetadata();
        if (_isDisposed ||
            !identical(capturedSession, _session) ||
            capturedSession.isDisposed ||
            generation != _syncGeneration ||
            _attachedSessionContextEpoch != preContextEpoch ||
            currentSessionContextEpoch(capturedSession) != preContextEpoch ||
            _gatewayIdentity(capturedSession) != preIdentity ||
            capturedSession.getConfig().secretKey != preSecret) {
          return;
        }
        capturedSession.applyGatewaySnapshot(snapshot: meta);
        // Full sync re-applied authoritative `/metrics` quota — re-stamp the
        // UTC month so the next background poll does not redundantly re-fetch
        // metadata right after a complete sync (`32.9`).
        final syncUtc = _clock().toUtc();
        _lastObservedUtcMonth = syncUtc.year * 12 + syncUtc.month;
        final syncBucket = capturedSession.currentBucket();
        final bucketGen = _bucketSwitchGeneration;
        if (syncBucket.trim().isNotEmpty &&
            capturedSession.isVaultCanaryEnforcementActive()) {
          await capturedSession.verifyBucketVault(
            bucket: syncBucket,
            createCanaryIfEmpty: false,
          );
          if (_isDisposed ||
              !identical(capturedSession, _session) ||
              capturedSession.isDisposed ||
              generation != _syncGeneration ||
              !isSameBucketGeneration(syncBucket, bucketGen)) {
            return;
          }
        }
        if (syncBucket.trim().isNotEmpty &&
            capturedSession.isGatewaySessionActive() &&
            !capturedSession.isOobRecoveryOnly()) {
          await capturedSession.verifyActiveBucketVaultEpoch(
            bucket: syncBucket,
          );
          if (_isDisposed ||
              !identical(capturedSession, _session) ||
              capturedSession.isDisposed ||
              generation != _syncGeneration ||
              !isSameBucketGeneration(syncBucket, bucketGen)) {
            return;
          }
          unawaited(AppPersistenceService.instance.persistVaultEpochState());
        }
        await _ensureSivVaultKeyWarmIfNeeded(capturedSession);
        if (_isDisposed ||
            !identical(capturedSession, _session) ||
            capturedSession.isDisposed ||
            generation != _syncGeneration ||
            !isSameBucketGeneration(syncBucket, bucketGen)) {
          return;
        }
        capturedSession.beginObjectSync();
        var complete = false;
        var hasRefreshedFirstPage = false;
        DateTime? lastStreamRefreshAt;
        final streamSource = capturedSession.objectStreamSource();
        try {
          await for (final page in streamGatewayObjects(source: streamSource)) {
            if (_isDisposed ||
                !identical(capturedSession, _session) ||
                capturedSession.isDisposed ||
                generation != _syncGeneration ||
                _attachedSessionContextEpoch != preContextEpoch ||
                currentSessionContextEpoch(capturedSession) !=
                    preContextEpoch ||
                capturedSession.currentBucket() != syncBucket) {
              break;
            }
            capturedSession.applyObjectPage(page: page);
            final now = _clock();
            final shouldRefreshMidStream =
                !hasRefreshedFirstPage ||
                lastStreamRefreshAt == null ||
                now.difference(lastStreamRefreshAt) >= midStreamRefreshInterval;
            if (shouldRefreshMidStream &&
                !_isDisposed &&
                identical(capturedSession, _session) &&
                !capturedSession.isDisposed &&
                generation == _syncGeneration &&
                _attachedSessionContextEpoch == preContextEpoch &&
                currentSessionContextEpoch(capturedSession) ==
                    preContextEpoch &&
                capturedSession.currentBucket() == syncBucket) {
              hasRefreshedFirstPage = true;
              lastStreamRefreshAt = now;
              refreshFromSession();
            }
          }
          complete =
              !_isDisposed &&
              identical(capturedSession, _session) &&
              !capturedSession.isDisposed &&
              generation == _syncGeneration &&
              _attachedSessionContextEpoch == preContextEpoch &&
              currentSessionContextEpoch(capturedSession) == preContextEpoch &&
              capturedSession.currentBucket() == syncBucket;
        } finally {
          // `32.14`: read the cap flag BEFORE disposing the source so a
          // pagination halt at `MAX_ACTIVE_BUCKET_OBJECTS` suppresses pruning.
          final bool streamCapped =
              !streamSource.isDisposed && streamSource.isListingCapped();
          streamSource.dispose();
          if (generation == _syncGeneration) {
            _syncInProgress = false;
            if (!capturedSession.isDisposed &&
                _isLatestControllerFor(capturedSession, this)) {
              capturedSession.finishObjectSync(
                complete: complete,
                streamCapped: streamCapped,
              );
            }
            if (!_isDisposed &&
                identical(capturedSession, _session) &&
                !capturedSession.isDisposed &&
                capturedSession.currentBucket() == syncBucket) {
              // `32.14`: `refreshFromSession()` re-reads
              // `isActiveBucketIngestCapped()` into the controller diagnostic.
              refreshFromSession();
            }
          }
        }

        if (complete &&
            !_isDisposed &&
            identical(capturedSession, _session) &&
            !capturedSession.isDisposed &&
            generation == _syncGeneration &&
            capturedSession.currentBucket() == syncBucket) {
          _hasCompletedInitialSync = true;
          if (_gatewaySyncError != null || _gatewaySyncErrorCode != null) {
            _gatewaySyncError = null;
            _gatewaySyncErrorCode = null;
            notifyListeners();
          }
          final pending = await capturedSession.fetchPendingDatamaps(
            bucket: syncBucket,
          );
          bool isSyncStillCurrent() =>
              !_isDisposed &&
              identical(capturedSession, _session) &&
              !capturedSession.isDisposed &&
              generation == _syncGeneration &&
              isSameBucketGeneration(syncBucket, bucketGen);
          if (isSyncStillCurrent()) {
            await _verifyPendingDatamapsOnWebIfNeeded(
              session: capturedSession,
              pending: pending,
              isStillCurrent: isSyncStillCurrent,
            );
          }
          if (isSyncStillCurrent()) {
            capturedSession.applyDatamapUpdates(
              updates: pending,
              bucket: syncBucket,
            );
            // Opportunistic stale-multipart housekeeping after a completed
            // gateway sync (`32.11`): the shared coordinator's
            // `(endpoint, tenant, bucket)` cooldown/in-flight guard
            // short-circuits until >= 24h elapsed since the last SUCCESSFUL
            // sweep, so this adds no gateway traffic to normal sync cadence.
            unawaited(
              MultipartHousekeepingCoordinator.instance.maybeSweep(
                capturedSession,
                bucket: syncBucket,
              ),
            );
          }
        }
      } catch (e, st) {
        debugPrint(
          'Gateway sync error: ${AppDiagnosticLogger.instance.redact('$e')}',
        );
        if (!_isDisposed &&
            identical(capturedSession, _session) &&
            generation == _syncGeneration) {
          final cleanErr = formatSyncError != null
              ? formatSyncError(e)
              : S3nomiErrorFormatter.cleanMessage(e);
          final errCode = S3nomiErrorFormatter.codeOf(e);
          final changed =
              _gatewaySyncError != cleanErr || _gatewaySyncErrorCode != errCode;
          if (changed || showSyncErrorSnackBar) {
            AppDiagnosticLogger.instance.recordOperationalError(
              e,
              source: 'explorer_gateway_sync',
              stackTrace: st,
            );
          }
          _gatewaySyncError = cleanErr;
          _gatewaySyncErrorCode = errCode;
          notifyListeners();
          onSyncError?.call(
            cleanErr,
            changed: changed,
            showSnackBar: showSyncErrorSnackBar,
          );
        }
      } finally {
        if (generation == _syncGeneration) {
          _syncInProgress = false;
        }
      }

      if (!_isDisposed &&
          identical(capturedSession, _session) &&
          generation == _syncGeneration) {
        refreshFromSession();
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'explorer.sync_state_load',
        stackTrace: st,
      );
      debugPrint(
        'Error loading state from Rust: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    }
  }

  /// Streams remote objects under [normalizedPrefix] in [expectedBucket],
  /// merging unseen records into the local session catalog via `O(1)`
  /// `getObjectMetadata` point lookups (never an `O(N)` `listObjects` clone)
  /// AND returning up to [maxPrefixStreamObjects] matched items so folder
  /// downloads/deletes still discover objects past `MAX_ACTIVE_BUCKET_OBJECTS`.
  Future<List<ObjectMetadata>> syncRemotePrefixIntoSession(
    String normalizedPrefix,
    String expectedBucket, {
    bool Function()? shouldContinue,
  }) async {
    if (_isDisposed || _session.isDisposed) return const <ObjectMetadata>[];
    final capturedSession = _session;
    final preContextEpoch = _attachedSessionContextEpoch;
    await _ensureSivVaultKeyWarmIfNeeded(capturedSession);
    if (_isDisposed ||
        !identical(capturedSession, _session) ||
        capturedSession.isDisposed ||
        _attachedSessionContextEpoch != preContextEpoch ||
        currentSessionContextEpoch(capturedSession) != preContextEpoch ||
        (shouldContinue != null && !shouldContinue()) ||
        capturedSession.currentBucket() != expectedBucket) {
      return const <ObjectMetadata>[];
    }
    final baseSource = capturedSession.objectStreamSource();
    final GatewayListSource source;
    try {
      source = baseSource.withBucket(bucket: expectedBucket);
    } finally {
      baseSource.dispose();
    }
    final collected = <ObjectMetadata>[];
    try {
      final isGatewayConfigured =
          source.bucket().trim().isNotEmpty && source.isConfigured();
      if (!isGatewayConfigured || capturedSession.isDisposed) {
        return const <ObjectMetadata>[];
      }

      final seenStreamedKeys = <String>{};
      await for (final page in streamGatewayObjects(
        source: source,
        prefix: normalizedPrefix,
      )) {
        if (_isDisposed ||
            !identical(capturedSession, _session) ||
            capturedSession.isDisposed ||
            _attachedSessionContextEpoch != preContextEpoch ||
            currentSessionContextEpoch(capturedSession) != preContextEpoch ||
            (shouldContinue != null && !shouldContinue()) ||
            capturedSession.currentBucket() != expectedBucket) {
          return const <ObjectMetadata>[];
        }
        final missing = <ObjectMetadata>[];
        for (final item in page) {
          if (!(item.key.startsWith(normalizedPrefix) ||
              item.key == normalizedPrefix)) {
            continue;
          }
          if (!seenStreamedKeys.add(item.key)) continue;
          final existing = capturedSession.getObjectMetadata(
            key: item.key,
            bucket: expectedBucket,
          );
          if (collected.length < maxPrefixStreamObjects) {
            collected.add(existing ?? item);
          }
          if (existing == null) {
            missing.add(item);
          }
        }
        if (missing.isNotEmpty &&
            !capturedSession.isActiveBucketIngestCapped()) {
          // Use `applyObjectPage` rather than `addObjectsBatch` so remote
          // `ListObjectsV2` records preserve any concurrently committed local
          // `autonomi://` datamap and track `"spooled"` items as unverified
          // remote listings.
          capturedSession.applyObjectPage(page: missing);
        }
        if (collected.length >= maxPrefixStreamObjects) {
          break;
        }
      }
      return collected;
    } finally {
      source.dispose();
    }
  }

  void _abortSessionSyncAndTransfers(
    S3NomiSession targetSession, {
    String? previousBucket,
    bool sessionChanged = true,
  }) {
    if (!targetSession.isDisposed) {
      if (sessionChanged) {
        targetSession.cancelActiveTransfers();
      } else if (previousBucket != null && previousBucket.trim().isNotEmpty) {
        targetSession.cancelBucketTransfers(bucket: previousBucket);
      }
      targetSession.finishObjectSync(complete: false, streamCapped: false);
    }
  }

  /// Unified teardown + rebind path when either [newSession] or the active
  /// bucket changes in `StorageExplorerView.didUpdateWidget`.
  void resetForSessionOrBucketChange({
    required S3NomiSession previousSession,
    required S3NomiSession newSession,
    required String? explicitSelectedBucket,
    required String nextBucket,
    String? previousBucket,
    VoidCallback? onAbortViewTransfers,
  }) {
    if (_isDisposed) return;
    final sessionChanged = !identical(previousSession, newSession);
    final resolvedPrevBucket =
        (previousBucket != null && previousBucket.trim().isNotEmpty)
        ? previousBucket
        : (_selectedBucket.isNotEmpty
              ? _selectedBucket
              : (previousSession.isDisposed
                    ? ''
                    : previousSession.currentBucket()));
    _bucketSwitchGeneration++;
    onAbortViewTransfers?.call();
    if (!sessionChanged || _isLatestControllerFor(previousSession, this)) {
      _abortSessionSyncAndTransfers(
        previousSession,
        previousBucket: resolvedPrevBucket,
        sessionChanged: sessionChanged,
      );
    }
    if (sessionChanged) {
      _unregisterController(previousSession, this);
      _registerController(newSession, this);
      _abortSessionSyncAndTransfers(newSession, sessionChanged: true);
    }

    _session = newSession;
    _attachedSessionContextEpoch = currentSessionContextEpoch(newSession);
    _explicitSelectedBucket = explicitSelectedBucket;
    _currentPrefix = '';
    _datamapPollGeneration++;
    _datamapPollInProgress = false;
    _quotaRefreshGeneration++;
    _quotaMetadataRefreshInFlight = false;
    _syncGeneration++;
    _syncInProgress = false;
    _hasCompletedInitialSync = false;
    _gatewaySyncError = null;
    _gatewaySyncErrorCode = null;
    // `32.14`: the new session/bucket has no observed cap state yet.
    _activeBucketIngestCapped = false;
    _quotaRefreshGeneration++;
    _quotaMetadataRefreshInFlight = false;
    // Reset the quota-metadata month stamp (`32.11`): the new session/bucket
    // has never had `/metrics` applied through this controller, so leave it
    // `null` until the next successful sync/refresh commits it.
    _lastObservedUtcMonth = null;

    // Capture previous bucket list BEFORE clearing catalog state so
    // `_onBucketsChanged` fires iff the bucket list genuinely changed (including
    // transitions from non-empty -> empty live sessions, without firing
    // spuriously on same-session bucket switches).
    final prevBuckets = _buckets;
    _buckets = const <String>[];
    _selectedBucket = nextBucket;
    _subfolders = const <String>[];
    _files = const <ObjectMetadata>[];
    _fastMode = true;

    if (!newSession.isDisposed) {
      try {
        if (nextBucket.isNotEmpty && newSession.currentBucket() != nextBucket) {
          newSession.selectBucket(name: nextBucket);
        }
        _fastMode = newSession.isFastMode();
        _refreshFromSessionComparing(prevBuckets: prevBuckets, notify: false);
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'explorer.session_reset_refresh',
          stackTrace: st,
        );
        debugPrint(
          'Error refreshing state during bucket/session reset: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
        );
        _onListingUpdated?.call(_subfolders, _files);
        if (!listEquals(prevBuckets, _buckets)) {
          _onBucketsChanged?.call();
        }
      }
    } else {
      _onListingUpdated?.call(_subfolders, _files);
      if (!listEquals(prevBuckets, _buckets)) {
        _onBucketsChanged?.call();
      }
    }
    notifyListeners();
  }

  @override
  void dispose() {
    if (_isDisposed) return;
    _isDisposed = true;
    _bucketSwitchGeneration++;
    _datamapPollGeneration++;
    _datamapPollInProgress = false;
    _quotaRefreshGeneration++;
    _quotaMetadataRefreshInFlight = false;
    _syncGeneration++;
    _syncInProgress = false;
    _datamapPollingTimer?.cancel();
    _datamapPollingTimer = null;
    final wasLatestController = _isLatestControllerFor(_session, this);
    _unregisterController(_session, this);
    // Widget disposal cancels only this controller instance's timers and
    // generation counters. Never call endpoint-wide `cancelActiveTransfers()`
    // on the shared `S3NomiSession` here, and avoid clearing the session's
    // in-flight sync flag when a replacement controller has already attached
    // (such as during `connectionRevision++` / `explorerRevision++` rebuilds
    // or Material <-> Cupertino <-> Fluent shell switches).
    if (wasLatestController && !_session.isDisposed) {
      _session.finishObjectSync(complete: false, streamCapped: false);
    }
    super.dispose();
  }
}
