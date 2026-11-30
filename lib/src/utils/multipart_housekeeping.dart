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
/// multipart-upload sweeps keyed by `(endpoint, bucket)`.
///
/// Sweeps are triggered from three call sites (`32.8`):
/// 1. Post-connect (`ConnectionAuthController`, `force: true`),
/// 2. Bucket switch (`ShellNavigationMixin.selectBucketFromShell`),
/// 3. Opportunistically during long-lived `ExplorerCatalogController`
///    datamap polling/refresh cycles once the cooldown has elapsed.
///
/// Guarantees:
/// - **In-flight guard:** at most one sweep per `(endpoint, bucket)` key runs
///   concurrently; overlapping triggers short-circuit without dispatching.
/// - **Monotonic cooldown:** sweeps for a key are rate-limited to a cooldown
///   window clamped into `[6h, 24h]` (default `24h`); `force: true` bypasses
///   the cooldown but still respects the in-flight guard.
/// - **Never disrupts UX:** all errors (`404 NoSuchBucket`, `501
///   NotImplemented`, offline, disposed session) are swallowed; a failed
///   sweep still consumes the cooldown window so a broken gateway is not
///   hammered on every poll tick.
class MultipartHousekeepingCoordinator {
  MultipartHousekeepingCoordinator._();

  /// Process-wide singleton shared by the connection, shell, and explorer
  /// controllers so a bucket swept post-connect is not immediately re-swept
  /// by the first explorer poll tick.
  static final MultipartHousekeepingCoordinator instance =
      MultipartHousekeepingCoordinator._();

  static const Duration defaultCooldown = Duration(hours: 24);
  static const Duration minimumCooldown = Duration(hours: 6);
  static const Duration maximumCooldown = Duration(hours: 24);

  final Map<String, DateTime> _lastSweepStartedAt = <String, DateTime>{};
  final Set<String> _inFlightKeys = <String>{};

  /// Test-only replacement for the real `cleanupStaleMultipartUploads` call.
  @visibleForTesting
  MultipartSweep? sweepOverride;

  /// Test-only default clock (per-call [maybeSweep] `clock` takes priority).
  @visibleForTesting
  DateTime Function()? clockOverride;

  /// Stable `(endpoint, bucket)` registry key. Falls back to the bucket name
  /// alone if the session is already disposed and `getConfig()` throws.
  static String sweepKey(S3NomiSession session, String bucket) {
    try {
      final endpoint = session.getConfig().endpoint.trim();
      return '$endpoint|$bucket';
    } catch (_) {
      return bucket;
    }
  }

  /// Runs a best-effort stale-multipart sweep for [bucket] (defaults to the
  /// session's active bucket) unless one is already in flight for the same
  /// `(endpoint, bucket)` key or the cooldown window has not elapsed.
  ///
  /// Returns `true` iff a sweep was actually dispatched. Never throws.
  Future<bool> maybeSweep(
    S3NomiSession session, {
    String? bucket,
    bool force = false,
    Duration cooldown = defaultCooldown,
    DateTime Function()? clock,
  }) async {
    try {
      if (session.isDisposed) return false;
      final targetBucket = (bucket ?? session.currentBucket()).trim();
      if (targetBucket.isEmpty) return false;

      final now = (clock ?? clockOverride ?? DateTime.now)();
      final key = sweepKey(session, targetBucket);
      if (_inFlightKeys.contains(key)) return false;

      final effectiveCooldown = cooldown < minimumCooldown
          ? minimumCooldown
          : (cooldown > maximumCooldown ? maximumCooldown : cooldown);
      final lastSweepAt = _lastSweepStartedAt[key];
      if (!force &&
          lastSweepAt != null &&
          now.difference(lastSweepAt) < effectiveCooldown) {
        return false;
      }

      // Reserve the key BEFORE awaiting so overlapping triggers short-circuit,
      // and stamp the window even if the sweep later fails (broken gateways
      // must not be hammered every poll tick). A not-yet-active gateway does
      // NOT consume the window — the sweep must still fire once it activates.
      if (session.isDisposed || !session.isGatewaySessionActive()) {
        return false;
      }
      _inFlightKeys.add(key);
      _lastSweepStartedAt[key] = now;
      try {
        final sweep = sweepOverride;
        if (sweep != null) {
          await sweep(session, targetBucket);
        } else {
          await session.cleanupStaleMultipartUploads(bucket: targetBucket);
        }
        return true;
      } finally {
        _inFlightKeys.remove(key);
      }
    } catch (_) {
      // Best-effort housekeeping: never disrupt UX on 404/501/offline/dispose.
      return false;
    }
  }

  /// Last sweep-start timestamp recorded for [key] (test observability).
  @visibleForTesting
  DateTime? debugLastSweepAt(String key) => _lastSweepStartedAt[key];

  /// Whether a sweep is currently running for [key] (test observability).
  @visibleForTesting
  bool debugIsInFlight(String key) => _inFlightKeys.contains(key);

  /// Clears all cooldown/in-flight bookkeeping and test hooks. Intended for
  /// test isolation only; production code must never call this.
  @visibleForTesting
  void resetForTesting() {
    _lastSweepStartedAt.clear();
    _inFlightKeys.clear();
    sweepOverride = null;
    clockOverride = null;
  }
}
