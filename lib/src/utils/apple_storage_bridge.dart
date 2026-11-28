import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../rust/api/client.dart';
import 'keychain_bridge.dart';
import 'platform_io.dart';
import 's3nomi_ffi_validators.dart';
import 'streaming_download_pump.dart';

/// 8 MiB chunk size matching `STREAM_CHUNK_PLAIN_LEN` (`1 << 23`).
const int kAppleStreamChunkBytes = 8 * 1024 * 1024;

class AppleSecurityScopedDirectory {
  final int? handleId;
  final String path;
  final String displayName;
  bool _released = false;

  AppleSecurityScopedDirectory({
    required this.handleId,
    required this.path,
    required this.displayName,
  });

  Future<void> release() async {
    if (_released) return;
    _released = true;
    final id = handleId;
    if (id == null) return;
    try {
      await AppleStorageBridge.channel.invokeMethod<bool>(
        'releaseSecurityScopedDirectory',
        <String, Object?>{'handleId': id},
      );
    } catch (_) {}
  }
}

/// Native iOS & macOS storage, streaming document-export, and security-scoped folder bridge
/// communicating with `ios/Runner/AppDelegate.swift` and `macos/Runner/MainFlutterWindow.swift`.
abstract final class AppleStorageBridge {
  static const MethodChannel channel = MethodChannel(
    'com.s3nomi.app/apple_storage',
  );

  static final Set<VoidCallback> _backgroundExpirationListeners =
      <VoidCallback>{};
  static bool _incomingMethodHandlerRegistered = false;

  static bool get isIOSPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.iOS;

  static bool get isMacOSPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.macOS;

  static bool get isApplePlatform => isIOSPlatform || isMacOSPlatform;

  static void _ensureIncomingMethodCallHandler() {
    if (_incomingMethodHandlerRegistered) return;
    _incomingMethodHandlerRegistered = true;
    channel.setMethodCallHandler(_handleIncomingMethodCall);
  }

  static Future<Object?> _handleIncomingMethodCall(MethodCall call) async {
    if (call.method == 'onBackgroundTransferExpiring') {
      for (final listener in List<VoidCallback>.from(
        _backgroundExpirationListeners,
      )) {
        try {
          listener();
        } catch (e) {
          debugPrint('AppleStorageBridge expiration listener error: $e');
        }
      }
      return true;
    }
    return null;
  }

  /// Registers a callback invoked when iOS signals `onBackgroundTransferExpiring`
  /// via `UIApplication.beginBackgroundTask` expiration handler. Returns an
  /// idempotent unsubscribe callback.
  static VoidCallback registerBackgroundExpirationListener(
    VoidCallback listener,
  ) {
    _backgroundExpirationListeners.add(listener);
    if (isIOSPlatform) {
      _ensureIncomingMethodCallHandler();
    }
    return () => unregisterBackgroundExpirationListener(listener);
  }

  static void unregisterBackgroundExpirationListener(VoidCallback listener) {
    _backgroundExpirationListeners.remove(listener);
  }

  /// Acquires an iOS `UIApplication.beginBackgroundTask` lease so multi-minute
  /// transfers survive brief backgrounding or screen locks. Returns `null` on
  /// non-iOS platforms, headless widget tests, or if the OS denies a task.
  static Future<int?> beginBackgroundTransferTask({String? name}) async {
    if (!isIOSPlatform) return null;
    _ensureIncomingMethodCallHandler();
    try {
      final args = <String, Object?>{};
      if (name != null && name.trim().isNotEmpty) {
        args['name'] = name.trim();
      }
      return await channel.invokeMethod<int>(
        'beginBackgroundTransferTask',
        args,
      );
    } on MissingPluginException {
      return null;
    } on PlatformException catch (e) {
      debugPrint('AppleStorageBridge.beginBackgroundTransferTask error: $e');
      return null;
    }
  }

  /// Ends a previously acquired iOS `UIBackgroundTaskIdentifier` lease.
  static Future<void> endBackgroundTransferTask(int? taskId) async {
    if (!isIOSPlatform || taskId == null) return;
    try {
      await channel.invokeMethod<bool>(
        'endBackgroundTransferTask',
        <String, Object?>{'taskId': taskId},
      );
    } on MissingPluginException {
      // Headless widget tests without a registered mock channel.
    } on PlatformException catch (e) {
      debugPrint('AppleStorageBridge.endBackgroundTransferTask error: $e');
    }
  }

  /// Queries Apple's native writable directory at startup (`Documents/` on iOS exposed to
  /// the Files app via `UIFileSharingEnabled` + `LSSupportsOpeningDocumentsInPlace`;
  /// symlink-resolved `~/Downloads` on sandboxed macOS) and registers it in Rust.
  static Future<String?> initAppleDownloadsDirBridge() async {
    if (!isApplePlatform) return null;
    try {
      final dir = await channel.invokeMethod<String>('getAppDownloadsDir');
      if (dir != null && dir.trim().isNotEmpty) {
        setPlatformDownloadsDirOverride(path: dir.trim());
        return dir.trim();
      }
    } on MissingPluginException {
      // Headless widget tests without a registered mock channel fall back to Rust resolution.
    } on PlatformException catch (e) {
      debugPrint('AppleStorageBridge.initAppleDownloadsDirBridge error: $e');
    } catch (e) {
      debugPrint(
        'AppleStorageBridge.initAppleDownloadsDirBridge unexpected error: $e',
      );
    }
    return null;
  }

  /// Streams an S3 object on iOS in bounded 8 MiB authenticated v3 chunks into an encrypted/0600
  /// staging file and presents `UIDocumentPickerViewController(forExporting:, asCopy: true)` so the
  /// user can save directly to iCloud Drive, On My iPhone, or external storage, zero-fill scrubbing
  /// the temporary staging file afterward.
  ///
  /// Returns `null` when the user cancels the iOS Save-to-Files sheet. Falls back to
  /// `session.downloadObjectToDownloadsFolder` (`Documents/`) if the native channel is unregistered
  /// in a headless widget test.
  static Future<String?> streamDownloadObjectOnIOS({
    required S3NomiSession session,
    required String key,
    required String suggestedFileName,
    String? bucket,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    int? handleId;
    StreamingDownloadSession? dl;
    try {
      dl = await session.beginStreamingDownload(key: key, bucket: bucket);
      final Map<Object?, Object?>? opened;
      try {
        opened = await channel.invokeMapMethod<Object?, Object?>(
          'openExportWriteStream',
          <String, Object?>{'fileName': safeName},
        );
      } on MissingPluginException {
        dl.dispose();
        dl = null;
        return await session.downloadObjectToDownloadsFolder(
          key: key,
          bucket: bucket,
        );
      }

      handleId = opened?['handleId'] as int?;
      if (handleId == null) {
        throw StateError(
          'iOS export bridge did not return a valid write stream handle',
        );
      }

      final activeHandle = handleId;
      await pumpStreamingDownloadToSink(
        session: session,
        download: dl,
        onChunk: (_, bytes) async {
          await channel.invokeMethod<int>(
            'writeExportStreamChunk',
            <String, Object?>{'handleId': activeHandle, 'bytes': bytes},
          );
        },
      );

      final completedHandle = handleId;
      handleId = null;
      final savedName = await channel.invokeMethod<String>(
        'finishAndPresentExportStream',
        <String, Object?>{'handleId': completedHandle},
      );
      if (savedName == null || savedName.trim().isEmpty) {
        return null;
      }
      return savedName.trim();
    } catch (_) {
      if (handleId != null) {
        try {
          await channel.invokeMethod<bool>(
            'abortExportWriteStream',
            <String, Object?>{'handleId': handleId},
          );
        } catch (_) {}
      }
      rethrow;
    } finally {
      dl?.dispose();
    }
  }

  /// Presents an iOS directory picker (`UIDocumentPickerViewController` for `.folder`, `asCopy: false`)
  /// that calls `url.startAccessingSecurityScopedResource()` and keeps the kernel security-scope token
  /// alive until [AppleSecurityScopedDirectory.release] is called.
  static Future<AppleSecurityScopedDirectory?>
  pickSecurityScopedDirectory() async {
    try {
      final res = await channel.invokeMapMethod<Object?, Object?>(
        'pickSecurityScopedDirectory',
      );
      if (res == null) return null;
      final dirPath = (res['path'] as String?)?.trim();
      if (dirPath == null || dirPath.isEmpty) return null;
      final displayName = (res['displayName'] as String?)?.trim();
      return AppleSecurityScopedDirectory(
        handleId: res['handleId'] as int?,
        path: dirPath,
        displayName: (displayName != null && displayName.isNotEmpty)
            ? displayName
            : localDirectoryLeafName(dirPath, fallback: 'folder'),
      );
    } on MissingPluginException {
      final fallback = await FilePicker.getDirectoryPath();
      if (fallback == null || fallback.trim().isEmpty) return null;
      return AppleSecurityScopedDirectory(
        handleId: null,
        path: fallback.trim(),
        displayName: localDirectoryLeafName(
          fallback.trim(),
          fallback: 'folder',
        ),
      );
    }
  }

  /// Scrubs and deletes temporary cleartext copies created by `file_picker_darwin` on iOS
  /// (`NSTemporaryDirectory()/flutter_file_picker/<uuid>/<name>`) and invokes `FilePicker.clearTemporaryFiles()`.
  static Future<void> wipeAndClearIOSPickedFiles(
    Iterable<String?> cachedPaths,
  ) async {
    if (!isIOSPlatform) return;
    for (final p in cachedPaths) {
      if (p != null &&
          p.isNotEmpty &&
          p.replaceAll('\\', '/').contains('/flutter_file_picker/')) {
        scrubAndDeleteLocalTempFileSync(p);
      }
    }
    try {
      await FilePicker.clearTemporaryFiles();
    } catch (_) {}
    try {
      await channel.invokeMethod<bool>('scrubPickerTempFiles');
    } catch (_) {}
  }

  /// Stores a UTF-8 secret in Apple `Security.framework` Keychain (`kSecClassGenericPassword`,
  /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` on iOS).
  static Future<void> keychainWrite({
    required String account,
    required String value,
  }) =>
      const AppleKeychainChannelBridge(channel: channel)
          .writeSecret(account: account, value: value);

  /// Reads a UTF-8 secret from Apple `Security.framework` Keychain (`null` if absent).
  static Future<String?> keychainRead({required String account}) =>
      const AppleKeychainChannelBridge(channel: channel)
          .readSecret(account: account);

  /// Deletes a secret from Apple `Security.framework` Keychain.
  static Future<bool> keychainDelete({required String account}) =>
      const AppleKeychainChannelBridge(channel: channel)
          .deleteSecret(account: account);
}
