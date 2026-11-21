import 'dart:async';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import '../rust/api/client.dart';
import 'platform_io.dart';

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
  static const MethodChannel channel = MethodChannel('com.autonomi.s3nomi/apple_storage');

  static bool get isIOSPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.iOS;

  static bool get isMacOSPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.macOS;

  static bool get isApplePlatform => isIOSPlatform || isMacOSPlatform;

  static String _sanitizeFileName(String raw) {
    final cleaned = raw
        .trim()
        .replaceAll(RegExp(r'[/\\\x00]'), '_')
        .replaceAll(RegExp(r'^\.+$'), '_');
    return cleaned.isEmpty ? 'download.bin' : cleaned;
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
      debugPrint('AppleStorageBridge.initAppleDownloadsDirBridge unexpected error: $e');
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
    final safeName = _sanitizeFileName(suggestedFileName);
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
        throw StateError('iOS export bridge did not return a valid write stream handle');
      }

      while (true) {
        final chunk = await session.readNextStreamingDownloadChunk(download: dl);
        if (chunk == null) break;
        final bytes = Uint8List.fromList(chunk);
        chunk.fillRange(0, chunk.length, 0);
        try {
          await channel.invokeMethod<int>(
            'writeExportStreamChunk',
            <String, Object?>{
              'handleId': handleId,
              'bytes': bytes,
            },
          );
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
      }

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
  static Future<AppleSecurityScopedDirectory?> pickSecurityScopedDirectory() async {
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
        displayName: localDirectoryLeafName(fallback.trim(), fallback: 'folder'),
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
  }) async {
    await channel.invokeMethod<bool>(
      'keychainWrite',
      <String, Object?>{
        'account': account,
        'value': value,
      },
    );
  }

  /// Reads a UTF-8 secret from Apple `Security.framework` Keychain (`null` if absent).
  static Future<String?> keychainRead({required String account}) async {
    return await channel.invokeMethod<String>(
      'keychainRead',
      <String, Object?>{'account': account},
    );
  }

  /// Deletes a secret from Apple `Security.framework` Keychain.
  static Future<bool> keychainDelete({required String account}) async {
    final removed = await channel.invokeMethod<bool>(
      'keychainDelete',
      <String, Object?>{'account': account},
    );
    return removed ?? false;
  }
}
