import 'dart:async';

import 'package:flutter/foundation.dart';

import '../rust/api/client.dart';

/// Injectable sweep hook used by tests to observe/replace the actual
/// `cleanupStaleMultipartUploads` FFI call (`32.8`).
typedef MultipartSweep = Future<void> Function(
  S3NomiSession session,
  String bucket,
);

/// Shared, process-wide coordinator that deduplicates best-effort stale S3
/// multipart-upload sweeps keyed by `(endpoint, tenant, bucket)`.
///
/// Sweeps are triggered from four call sites (`32.8`, `32.11`):
/// 1. Post-connect (`ConnectionAuthController`, `force: true`),
/// 2. Bucket switch (`ShellNavigationMixin.selectBucketFromShell`),
/// 3. Fallback bucket switch after a shell bucket delete
///    (`ShellNavigationMixin.showShellDeleteBucketDialog`),
/// 4. Opportunistically during long-lived `ExplorerCatalogController`
///    gateway syncs and datamap polling cycles once the cooldown has elapsed.
///
/// Guarantees:
/// - **In-flight guard:** at most one sweep per key runs concurrently;
///   overlapping triggers short-circuit without dispatching.
/// - **Monotonic commit-after-await cooldown (`32.11`):** the cooldown stamp
///   `_lastSweepCompletedAt[key]` is committed ONLY after the sweep future
///   completes WITHOUT throwing, measured with a monotonic millisecond clock
///   (`Stopwatch`-backed by default). A transient offline/wake-from-sleep
///   error never burns the 24h window, and a backward NTP wall-clock
///   correction can never freeze or spuriously re-arm sweeps.
/// - **Bounded registry:** at most `maxTrackedKeys` entries with true LRU
///   (`remove` + re-insert) promotion so long-lived processes cannot grow the
///   map unboundedly across endpoint/tenant churn.
/// - **Never disrupts UX:** all errors (`404 NoSuchBucket`, `501
///   NotImplemented`, offline, disposed session) are swallowed.
class MultipartHousekeepingCoordinator {
  MultipartHousekeepingCoordinator._() {
    _monotonicStopwatch.start();
  }

  /// Process-wide singleton shared by the connection, shell, and explorer
  /// controllers so a bucket swept post-connect is not immediately re-swept
  /// by the first explorer poll tick.
  static final MultipartHousekeepingCoordinator instance =
      MultipartHousekeepingCoordinator._();

  static const Duration defaultCooldown = Duration(hours: 24);
  static const Duration minimumCooldown = Duration(hours: 6);
  static const Duration maximumCooldown = Duration(hours: 24);

  /// Hard ceiling on tracked `(endpoint, tenant, bucket)` cooldown entries.
  static const int maxTrackedKeys = 128;

  /// Monotonic millisecond clock (`Stopwatch`-backed): immune to wall-clock
  /// NTP corrections and suspend/resume jumps (`32.11`).
  final Stopwatch _monotonicStopwatch = Stopwatch();

  /// LRU-ordered `(endpoint, tenant, bucket)` -> monotonic-ms timestamp of
  /// the last SUCCESSFUL sweep completion.
  final Map<String, int> _lastSweepCompletedAt = <String, int>{};
  final Set<String> _inFlightKeys = <String>{};

  /// Test-only replacement for the real `cleanupStaleMultipartUploads` call.
  @visibleForTesting
  MultipartSweep? sweepOverride;

  /// Test-only default monotonic millisecond clock (per-call [maybeSweep]
  /// `clockMs` takes priority).
  @visibleForTesting
  int Function()? clockMsOverride;

  /// Stable `(endpoint, tenant, accessKey, bucket)` registry key. The endpoint
  /// scheme/authority are lowercased and trailing `'/'` stripped, and both
  /// `tenant` and `accessKey` scope the key so distinct credentials or single-
  /// tenant S3 accounts sharing one endpoint never suppress each other's
  /// sweeps (`32.11`). Falls back to the bucket name alone if the session is
  /// already disposed and `getConfig()` throws.
  static String sweepKey(S3NomiSession session, String bucket) {
    try {
      final config = session.getConfig();
      final rawEp = config.endpoint.trim().replaceAll(RegExp(r'/+$'), '');
      final parsed = Uri.tryParse(rawEp);
      final String endpoint;
      if (parsed != null && parsed.hasScheme && parsed.host.isNotEmpty) {
        final portSuffix = parsed.hasPort ? ':${parsed.port}' : '';
        final cleanPath = parsed.path.replaceAll(RegExp(r'/+$'), '');
        endpoint =
            '${parsed.scheme.toLowerCase()}://${parsed.host.toLowerCase()}$portSuffix$cleanPath';
      } else {
        endpoint = rawEp.toLowerCase();
      }
      final tenant = config.tenant.trim();
      final accessKey = config.accessKey.trim();
      return '$endpoint|$tenant|$accessKey|${bucket.trim()}';
    } catch (_) {
      return bucket;
    }
  }

  int _nowMs(int Function()? clockMs) {
    final override = clockMs ?? clockMsOverride;
    if (override != null) return override();
    return _monotonicStopwatch.elapsedMilliseconds;
  }

  /// True-LRU commit: `remove` + re-insert keeps the entry at the MRU end,
  /// evicting the least-recently-committed key when at capacity.
  void _commitCompletedAt(String key, int nowMs) {
    _lastSweepCompletedAt.remove(key);
    while (_lastSweepCompletedAt.length >= maxTrackedKeys) {
      _lastSweepCompletedAt.remove(_lastSweepCompletedAt.keys.first);
    }
    _lastSweepCompletedAt[key] = nowMs;
  }

  /// Runs a best-effort stale-multipart sweep for [bucket] (defaults to the
  /// session's active bucket) unless one is already in flight for the same
  /// `(endpoint, tenant, bucket)` key or the cooldown window has not elapsed
  /// since the last SUCCESSFUL sweep.
  ///
  /// Returns `true` iff a sweep was actually dispatched AND completed
  /// without throwing. Never throws.
  Future<bool> maybeSweep(
    S3NomiSession session, {
    String? bucket,
    bool force = false,
    Duration cooldown = defaultCooldown,
    int Function()? clockMs,
  }) async {
    try {
      if (session.isDisposed) return false;
      final targetBucket = (bucket ?? session.currentBucket()).trim();
      if (targetBucket.isEmpty) return false;

      final nowMs = _nowMs(clockMs);
      final key = sweepKey(session, targetBucket);
      if (_inFlightKeys.contains(key)) return false;

      final effectiveCooldown = cooldown < minimumCooldown
          ? minimumCooldown
          : (cooldown > maximumCooldown ? maximumCooldown : cooldown);
      final lastCompletedMs = _lastSweepCompletedAt[key];
      if (lastCompletedMs != null) {
        // Touch for true-LRU ordering without changing the timestamp.
        _lastSweepCompletedAt.remove(key);
        _lastSweepCompletedAt[key] = lastCompletedMs;
        // Monotonic clock: `nowMs - lastCompletedMs` is never negative, so a
        // backward wall-clock jump can neither freeze nor spuriously re-arm.
        if (!force &&
            nowMs - lastCompletedMs < effectiveCooldown.inMilliseconds) {
          return false;
        }
      }

      // Reserve the key BEFORE awaiting so overlapping triggers short-circuit.
      // A not-yet-active gateway does NOT consume the window — the sweep must
      // still fire once it activates.
      if (session.isDisposed || !session.isGatewaySessionActive()) {
        return false;
      }
      _inFlightKeys.add(key);
      try {
        final sweep = sweepOverride;
        if (sweep != null) {
          await sweep(session, targetBucket);
        } else {
          await session.cleanupStaleMultipartUploads(bucket: targetBucket);
        }
        // Commit-after-effect (`32.11`): ONLY a sweep that completed without
        // throwing arms the cooldown. A transient offline/501 failure leaves
        // the window untouched so the next trigger retries immediately.
        _commitCompletedAt(key, _nowMs(clockMs));
        return true;
      } finally {
        _inFlightKeys.remove(key);
      }
    } catch (_) {
      // Best-effort housekeeping: never disrupt UX on 404/501/offline/dispose.
      return false;
    }
  }

  /// Last SUCCESSFUL sweep completion (monotonic ms) recorded for [key]
  /// (test observability).
  @visibleForTesting
  int? debugLastSweepAt(String key) => _lastSweepCompletedAt[key];

  /// Whether a sweep is currently running for [key] (test observability).
  @visibleForTesting
  bool debugIsInFlight(String key) => _inFlightKeys.contains(key);

  /// Number of cooldown entries currently tracked (test observability).
  @visibleForTesting
  int get debugTrackedKeyCount => _lastSweepCompletedAt.length;

  /// Seeds a completed-sweep stamp through the real LRU commit path
  /// (test observability only).
  @visibleForTesting
  void debugSeedCompletedForTesting(String key, int nowMs) =>
      _commitCompletedAt(key, nowMs);

  /// Clears all cooldown/in-flight bookkeeping and test hooks. Intended for
  /// test isolation only; production code must never call this.
  @visibleForTesting
  void resetForTesting() {
    _lastSweepCompletedAt.clear();
    _inFlightKeys.clear();
    sweepOverride = null;
    clockMsOverride = null;
  }
}
