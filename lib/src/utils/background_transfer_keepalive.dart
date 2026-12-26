import 'dart:async';

import 'package:flutter/foundation.dart';

import 'android_saf_bridge.dart';
import 'apple_storage_bridge.dart';
import 'diagnostic_logger.dart';

typedef BackgroundLeaseBeginCallback = Future<int?> Function({String? reason});
typedef BackgroundLeaseEndCallback = Future<void> Function(int? handleId);
typedef BackgroundExpirationRegisterCallback = VoidCallback Function(
  VoidCallback listener,
);

/// Process-wide reference-counted background execution keepalive coordinator
/// for active mobile transfers (`UIApplication.beginBackgroundTask` on iOS and
/// `TransferForegroundService` on Android).
///
/// Serializes native `begin`/`end` IPC transitions so overlapping transfers
/// share a single native lease and rapid `acquire -> release/dispose` races
/// never leak an in-flight native handle.
class BackgroundTransferKeepalive {
  static final BackgroundTransferKeepalive instance =
      BackgroundTransferKeepalive();

  final BackgroundLeaseBeginCallback? _customBegin;
  final BackgroundLeaseEndCallback? _customEnd;
  final BackgroundExpirationRegisterCallback? _customRegisterExpiration;

  final Set<Object> _leases = <Object>{};
  final Set<VoidCallback> _expirationListeners = <VoidCallback>{};
  Future<void>? _pendingTransition;
  Zone? _pendingZone;
  int? _nativeHandle;
  bool _nativeActive = false;
  VoidCallback? _nativeExpirationUnsubscribe;

  BackgroundTransferKeepalive({
    BackgroundLeaseBeginCallback? beginLease,
    BackgroundLeaseEndCallback? endLease,
    BackgroundExpirationRegisterCallback? registerExpirationListener,
  }) : _customBegin = beginLease,
       _customEnd = endLease,
       _customRegisterExpiration = registerExpirationListener;

  bool get hasActiveLeases => _leases.isNotEmpty;

  bool get _hasNativeLeaseProvider =>
      _customBegin != null ||
      _customEnd != null ||
      AppleStorageBridge.isIOSPlatform ||
      AndroidSafBridge.isAndroidPlatform;

  @visibleForTesting
  int get activeLeaseCount => _leases.length;

  @visibleForTesting
  bool get isNativeLeaseActive => _nativeActive;

  @visibleForTesting
  Future<void> get debugPendingTransitions =>
      _pendingTransition ?? Future<void>.value();

  /// Registers a callback invoked when the OS signals impending background
  /// execution teardown (iOS `onBackgroundTransferExpiring` from the
  /// `UIApplication.beginBackgroundTask` expiration handler, or Android 15+
  /// `Service.onTimeout` for the 6-hour / rolling 24-hour `dataSync`
  /// foreground-service quota). Does not touch platform bindings until a
  /// lease is actually acquired on iOS or Android.
  VoidCallback addExpirationListener(VoidCallback listener) {
    _expirationListeners.add(listener);
    return () => _expirationListeners.remove(listener);
  }

  /// Acquires an idempotent keepalive lease token. Multiple overlapping leases
  /// share a single native OS background task / foreground service.
  Object acquire({String? reason}) {
    final token = Object();
    _leases.add(token);
    if (_leases.length == 1 &&
        (_hasNativeLeaseProvider ||
            _nativeActive ||
            _nativeExpirationUnsubscribe != null ||
            _pendingTransition != null)) {
      unawaited(_enqueueSync(reason));
    }
    return token;
  }

  /// Releases a previously acquired lease token idempotently.
  Future<void> release(Object? token) {
    if (token == null || !_leases.remove(token)) {
      return Future<void>.value();
    }
    if (_leases.isEmpty &&
        (_hasNativeLeaseProvider ||
            _nativeActive ||
            _nativeExpirationUnsubscribe != null ||
            _pendingTransition != null)) {
      return _enqueueSync(null);
    }
    return Future<void>.value();
  }

  /// Runs [action] while holding a keepalive lease, releasing cleanly in
  /// `finally` even when [action] throws or is cancelled.
  Future<T> runWithLease<T>(
    Future<T> Function() action, {
    String? reason,
  }) async {
    final lease = acquire(reason: reason);
    try {
      return await action();
    } finally {
      await release(lease);
    }
  }

  Future<void> _enqueueSync(String? reason) {
    final currentZone = Zone.current;
    final staleSiblingZone =
        _pendingZone != null &&
        !identical(_pendingZone, Zone.root) &&
        !identical(currentZone, Zone.root) &&
        !identical(_pendingZone, currentZone);
    final prev = staleSiblingZone ? null : _pendingTransition;
    final Future<void> next = (prev == null)
        ? _syncNativeLeaseState(reason)
        : prev.then((_) => _syncNativeLeaseState(reason));
    _pendingTransition = next;
    _pendingZone = currentZone;
    unawaited(
      next.whenComplete(() {
        if (identical(_pendingTransition, next)) {
          _pendingTransition = null;
          _pendingZone = null;
        }
      }),
    );
    return next;
  }

  Future<void> _syncNativeLeaseState(String? reason) async {
    try {
      if (_leases.isNotEmpty && !_nativeActive) {
        _registerNativeExpirationIfNeeded();
        final handle = await _beginNative(reason: reason);
        if (handle != null) {
          if (_leases.isNotEmpty) {
            _nativeHandle = handle;
            _nativeActive = true;
          } else {
            await _endNative(handle);
            _unregisterNativeExpirationIfIdle();
          }
        } else {
          _unregisterNativeExpirationIfIdle();
        }
      } else if (_leases.isEmpty) {
        if (_nativeActive) {
          final handle = _nativeHandle;
          _nativeHandle = null;
          _nativeActive = false;
          await _endNative(handle);
        }
        _unregisterNativeExpirationIfIdle();
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'keepalive.transition',
        stackTrace: st,
      );
      debugPrint(
        'BackgroundTransferKeepalive transition error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    }
  }

  void _registerNativeExpirationIfNeeded() {
    if (_nativeExpirationUnsubscribe != null) return;
    final customRegister = _customRegisterExpiration;
    if (customRegister != null) {
      _nativeExpirationUnsubscribe = customRegister(_handleNativeExpiration);
    } else if (AppleStorageBridge.isIOSPlatform) {
      _nativeExpirationUnsubscribe =
          AppleStorageBridge.registerBackgroundExpirationListener(
            _handleNativeExpiration,
          );
    } else if (AndroidSafBridge.isAndroidPlatform) {
      _nativeExpirationUnsubscribe =
          AndroidSafBridge.registerBackgroundExpirationListener(
            _handleNativeExpiration,
          );
    }
  }

  void _unregisterNativeExpirationIfIdle() {
    if (_leases.isNotEmpty) return;
    _nativeExpirationUnsubscribe?.call();
    _nativeExpirationUnsubscribe = null;
  }

  void _handleNativeExpiration() {
    // The OS already tore down the native background task / foreground
    // service (iOS `beginBackgroundTask` expiration handler calls
    // `endBackgroundTask` itself; Android 15+ `Service.onTimeout` clears
    // `activeTokens` and calls `stopSelf(startId)`). Drop the stale native
    // state so a later lease release never re-promotes or double-tracks a
    // dead handle, fire the idempotent native `end` (both native handlers
    // no-op once the OS has reclaimed the task, keeps bookkeeping
    // symmetric), then notify listeners (e.g.
    // `ExplorerTransferController.cancelActiveTransfers`).
    final handle = _nativeHandle;
    _nativeHandle = null;
    _nativeActive = false;
    if (handle != null) {
      unawaited(
        _endNative(handle).catchError((Object e, StackTrace st) {
          AppDiagnosticLogger.instance.recordOperationalError(
            e,
            source: 'keepalive.post_expiration_end',
            stackTrace: st,
          );
          debugPrint(
            'BackgroundTransferKeepalive post-expiration end error: '
            '${AppDiagnosticLogger.instance.redact('$e')}',
          );
        }),
      );
    }
    for (final listener in List<VoidCallback>.from(_expirationListeners)) {
      try {
        listener();
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'keepalive.expiration_listener',
          stackTrace: st,
        );
        debugPrint(
          'BackgroundTransferKeepalive expiration listener error: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
        );
      }
    }
  }

  Future<int?> _beginNative({String? reason}) {
    final custom = _customBegin;
    if (custom != null) return custom(reason: reason);
    if (AppleStorageBridge.isIOSPlatform) {
      return AppleStorageBridge.beginBackgroundTransferTask(name: reason);
    }
    if (AndroidSafBridge.isAndroidPlatform) {
      return AndroidSafBridge.beginBackgroundTransfer(reason: reason);
    }
    return Future<int?>.value(null);
  }

  Future<void> _endNative(int? handleId) {
    final custom = _customEnd;
    if (custom != null) return custom(handleId);
    if (AppleStorageBridge.isIOSPlatform) {
      return AppleStorageBridge.endBackgroundTransferTask(handleId);
    }
    if (AndroidSafBridge.isAndroidPlatform) {
      return AndroidSafBridge.endBackgroundTransfer(handleId);
    }
    return Future<void>.value();
  }
}
