import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../rust/api/client.dart'
    show
        desktopKeychainDelete,
        desktopKeychainScrubLegacy,
        isDesktopLegacyKeychainScrubberSupported,
        isDesktopOsKeychainSupported;

/// Platform-agnostic wipe-only legacy OS Keychain / Keystore scrubber contract (`33.1`),
/// decoupled from file-picker and document-stream storage bridges.
///
/// OS Keychain secret storage (`writeSecret` / `readSecret`) is permanently disabled so
/// S3 credentials and vault keys never enter macOS Keychain, iOS Keychain, Android Keystore,
/// Linux `libsecret`, or Windows Credential Manager.
abstract interface class NativeKeychainBridge {
  bool get isSupported;
  bool get isScrubberSupported;
  Future<void> writeSecret({required String account, required String value});
  Future<String?> readSecret({required String account});
  Future<bool> deleteSecret({required String account});
}

/// Android wipe-only legacy Keystore scrubber over `com.s3nomi.app/storage` (`33.1`).
class AndroidKeystoreChannelBridge implements NativeKeychainBridge {
  static const MethodChannel defaultChannel = MethodChannel(
    'com.s3nomi.app/storage',
  );

  final MethodChannel channel;

  const AndroidKeystoreChannelBridge({this.channel = defaultChannel});

  @override
  bool get isSupported => false;

  @override
  bool get isScrubberSupported =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.android;

  @override
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    try {
      await deleteSecret(account: account);
    } catch (_) {}
    throw UnsupportedError('OS Keychain secret storage is disabled (33.1)');
  }

  @override
  Future<String?> readSecret({required String account}) async {
    try {
      await deleteSecret(account: account);
    } catch (_) {}
    return null;
  }

  @override
  Future<bool> deleteSecret({required String account}) async {
    final removed = await channel.invokeMethod<bool>(
      'keystoreDelete',
      <String, Object?>{'account': account},
    );
    return removed ?? false;
  }
}

/// Apple wipe-only legacy `Security.framework` Keychain scrubber over
/// `com.s3nomi.app/apple_storage` for iOS and macOS (`33.1`).
class AppleKeychainChannelBridge implements NativeKeychainBridge {
  static const MethodChannel defaultChannel = MethodChannel(
    'com.s3nomi.app/apple_storage',
  );

  final MethodChannel channel;

  const AppleKeychainChannelBridge({this.channel = defaultChannel});

  @override
  bool get isSupported => false;

  @override
  bool get isScrubberSupported =>
      !kIsWeb &&
      (defaultTargetPlatform == TargetPlatform.iOS ||
          defaultTargetPlatform == TargetPlatform.macOS);

  @override
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    try {
      await deleteSecret(account: account);
    } catch (_) {}
    throw UnsupportedError('OS Keychain secret storage is disabled (33.1)');
  }

  @override
  Future<String?> readSecret({required String account}) async {
    try {
      await deleteSecret(account: account);
    } catch (_) {}
    return null;
  }

  @override
  Future<bool> deleteSecret({required String account}) async {
    final removed = await channel.invokeMethod<bool>(
      'keychainDelete',
      <String, Object?>{'account': account},
    );
    return removed ?? false;
  }
}

/// Desktop wipe-only legacy OS Keychain FFI scrubber (`libsecret` on Linux,
/// `CredDeleteW` on Windows) backed by Rust (`33.1`).
class DesktopRustKeychainBridge implements NativeKeychainBridge {
  const DesktopRustKeychainBridge();

  @override
  bool get isSupported {
    if (kIsWeb) return false;
    if (defaultTargetPlatform != TargetPlatform.linux &&
        defaultTargetPlatform != TargetPlatform.windows) {
      return false;
    }
    try {
      return isDesktopOsKeychainSupported();
    } catch (_) {
      return false;
    }
  }

  @override
  bool get isScrubberSupported {
    if (kIsWeb) return false;
    if (defaultTargetPlatform != TargetPlatform.linux &&
        defaultTargetPlatform != TargetPlatform.windows) {
      return false;
    }
    try {
      return isDesktopLegacyKeychainScrubberSupported();
    } catch (_) {
      return false;
    }
  }

  @override
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    try {
      await deleteSecret(account: account);
    } catch (_) {}
    throw UnsupportedError('OS Keychain secret storage is disabled (33.1)');
  }

  @override
  Future<String?> readSecret({required String account}) async {
    try {
      await deleteSecret(account: account);
    } catch (_) {}
    return null;
  }

  @override
  Future<bool> deleteSecret({required String account}) async {
    return await desktopKeychainDelete(account: account);
  }

  /// Scrubs all legacy `s3nomi` credentials (`s3_credentials_v1` and `vault_derived_key_v1`)
  /// from the desktop OS keychain and returns the deleted count (`0..=2`).
  Future<int> scrubAllLegacy() => desktopKeychainScrubLegacy();
}
