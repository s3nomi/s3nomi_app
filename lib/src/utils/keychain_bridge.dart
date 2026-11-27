import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../rust/api/client.dart'
    show
        desktopKeychainDelete,
        desktopKeychainRead,
        desktopKeychainWrite,
        isDesktopOsKeychainSupported;

/// Platform-agnostic native OS Keychain / Keystore bridge contract, decoupled
/// from file-picker and document-stream storage bridges.
abstract interface class NativeKeychainBridge {
  bool get isSupported;
  Future<void> writeSecret({required String account, required String value});
  Future<String?> readSecret({required String account});
  Future<bool> deleteSecret({required String account});
}

/// Android `AndroidKeyStore` AES-256-GCM secret store bridge over
/// `com.s3nomi.app/storage`.
class AndroidKeystoreChannelBridge implements NativeKeychainBridge {
  static const MethodChannel defaultChannel = MethodChannel(
    'com.s3nomi.app/storage',
  );

  final MethodChannel channel;

  const AndroidKeystoreChannelBridge({this.channel = defaultChannel});

  @override
  bool get isSupported =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.android;

  @override
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    await channel.invokeMethod<bool>('keystoreWrite', <String, Object?>{
      'account': account,
      'value': value,
    });
  }

  @override
  Future<String?> readSecret({required String account}) async {
    return await channel.invokeMethod<String>('keystoreRead', <String, Object?>{
      'account': account,
    });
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

/// Apple `Security.framework` Keychain bridge (`kSecClassGenericPassword`) over
/// `com.s3nomi.app/apple_storage` for iOS and macOS.
class AppleKeychainChannelBridge implements NativeKeychainBridge {
  static const MethodChannel defaultChannel = MethodChannel(
    'com.s3nomi.app/apple_storage',
  );

  final MethodChannel channel;

  const AppleKeychainChannelBridge({this.channel = defaultChannel});

  @override
  bool get isSupported =>
      !kIsWeb &&
      (defaultTargetPlatform == TargetPlatform.iOS ||
          defaultTargetPlatform == TargetPlatform.macOS);

  @override
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    await channel.invokeMethod<bool>('keychainWrite', <String, Object?>{
      'account': account,
      'value': value,
    });
  }

  @override
  Future<String?> readSecret({required String account}) async {
    return await channel.invokeMethod<String>('keychainRead', <String, Object?>{
      'account': account,
    });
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

/// Desktop OS Keychain FFI bridge (`libsecret` on Linux, Credential Locker on
/// Windows) backed by Rust `keyring`.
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
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    await desktopKeychainWrite(account: account, secret: value);
  }

  @override
  Future<String?> readSecret({required String account}) async {
    return await desktopKeychainRead(account: account);
  }

  @override
  Future<bool> deleteSecret({required String account}) async {
    return await desktopKeychainDelete(account: account);
  }
}
