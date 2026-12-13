import 'dart:async';

import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform, kIsWeb, visibleForTesting;
import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;
import 'package:flutter/widgets.dart';

/// Reference-counted screen-capture / app-switcher privacy protection manager
/// for Android (`FLAG_SECURE` via `com.s3nomi.app/storage`) and Apple platforms
/// (`iOS` resign-active privacy blur and `macOS` `NSWindow.SharingType.none` via
/// `com.s3nomi.app/apple_storage`).
abstract final class SecretScreenProtection {
  static const MethodChannel androidChannel = MethodChannel(
    'com.s3nomi.app/storage',
  );
  static const MethodChannel appleChannel = MethodChannel(
    'com.s3nomi.app/apple_storage',
  );
  static const String methodSetSecretScreenProtection =
      'setSecretScreenProtection';

  static int _activeCount = 0;
  static MethodChannel? _engagedChannel;
  static Future<void>? _pendingTransition;
  static Zone? _pendingZone;

  @visibleForTesting
  static int get activeCount => _activeCount;

  @visibleForTesting
  static Future<void> get debugPendingTransitions =>
      _pendingTransition ?? Future<void>.value();

  @visibleForTesting
  static void debugResetForTest() {
    _activeCount = 0;
    _engagedChannel = null;
    _pendingTransition = null;
    _pendingZone = null;
  }

  static MethodChannel? _channelForCurrentPlatform() {
    if (kIsWeb) return null;
    switch (defaultTargetPlatform) {
      case TargetPlatform.android:
        return androidChannel;
      case TargetPlatform.iOS:
      case TargetPlatform.macOS:
        return appleChannel;
      case TargetPlatform.windows:
      case TargetPlatform.linux:
      case TargetPlatform.fuchsia:
        return null;
    }
  }

  /// Acquires one secret-screen protection lease, engaging OS screen
  /// protection when the active reference count transitions `0 -> 1`.
  static Future<void> acquire() {
    _activeCount++;
    if (_activeCount == 1) {
      return _enqueueSync();
    }
    return _pendingTransition ?? Future<void>.value();
  }

  /// Releases one secret-screen protection lease, disengaging OS screen
  /// protection on the same channel when the active count transitions `1 -> 0`.
  static Future<void> release() {
    if (_activeCount <= 0) {
      return _pendingTransition ?? Future<void>.value();
    }
    _activeCount--;
    if (_activeCount == 0) {
      return _enqueueSync();
    }
    return _pendingTransition ?? Future<void>.value();
  }

  static Future<void> _enqueueSync() {
    final currentZone = Zone.current;
    final staleSiblingZone =
        _pendingZone != null &&
        !identical(_pendingZone, Zone.root) &&
        !identical(currentZone, Zone.root) &&
        !identical(_pendingZone, currentZone);
    final prev = staleSiblingZone ? null : _pendingTransition;
    final Future<void> next = (prev == null)
        ? _syncNativeState()
        : prev.then((_) => _syncNativeState());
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

  static Future<void> _syncNativeState() async {
    try {
      final shouldEnable = _activeCount > 0;
      if (shouldEnable && _engagedChannel == null) {
        final channel = _channelForCurrentPlatform();
        if (channel != null) {
          _engagedChannel = channel;
          await _invokeSetSecretScreenProtection(channel, enabled: true);
          if (_activeCount <= 0 && _engagedChannel != null) {
            final activeChannel = _engagedChannel!;
            _engagedChannel = null;
            await _invokeSetSecretScreenProtection(
              activeChannel,
              enabled: false,
            );
          }
        }
      } else if (!shouldEnable && _engagedChannel != null) {
        final activeChannel = _engagedChannel!;
        _engagedChannel = null;
        await _invokeSetSecretScreenProtection(activeChannel, enabled: false);
        if (_activeCount > 0 && _engagedChannel == null) {
          final channel = _channelForCurrentPlatform();
          if (channel != null) {
            _engagedChannel = channel;
            await _invokeSetSecretScreenProtection(channel, enabled: true);
          }
        }
      }
    } catch (_) {
      // Ignore unexpected errors during widget teardown or uninitialized tests.
    }
  }

  static Future<void> _invokeSetSecretScreenProtection(
    MethodChannel channel, {
    required bool enabled,
  }) async {
    try {
      await channel.invokeMethod<bool>(
        methodSetSecretScreenProtection,
        <String, Object>{'enabled': enabled},
      );
    } on MissingPluginException {
      // Headless widget tests and non-mobile desktop targets omit native handlers.
    } on PlatformException {
      // Graceful fallback when native window/activity context is unavailable.
    }
  }
}

/// Declarative lifecycle scope that holds a [SecretScreenProtection] lease
/// while mounted with [enabled] `== true`, releasing automatically when
/// disabled or disposed.
class SecretScreenProtectionScope extends StatefulWidget {
  final bool enabled;
  final Widget child;

  const SecretScreenProtectionScope({
    super.key,
    this.enabled = true,
    required this.child,
  });

  @override
  State<SecretScreenProtectionScope> createState() =>
      _SecretScreenProtectionScopeState();
}

class _SecretScreenProtectionScopeState
    extends State<SecretScreenProtectionScope> {
  bool _acquired = false;

  @override
  void initState() {
    super.initState();
    if (widget.enabled) {
      _acquired = true;
      unawaited(SecretScreenProtection.acquire());
    }
  }

  @override
  void didUpdateWidget(covariant SecretScreenProtectionScope oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.enabled && !_acquired) {
      _acquired = true;
      unawaited(SecretScreenProtection.acquire());
    } else if (!widget.enabled && _acquired) {
      _acquired = false;
      unawaited(SecretScreenProtection.release());
    }
  }

  @override
  void dispose() {
    if (_acquired) {
      _acquired = false;
      unawaited(SecretScreenProtection.release());
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
