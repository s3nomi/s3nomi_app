import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../rust/api/client.dart';
import 'diagnostic_logger.dart';
import 'platform_io.dart';
import 's3nomi_error_formatter.dart';
import 's3nomi_ffi_validators.dart';
import 'streaming_download_pump.dart';

/// 8 MiB chunk size matching `STREAM_CHUNK_PLAIN_LEN` (`1 << 23`).
const int kAndroidSafStreamChunkBytes = 8 * 1024 * 1024;

class AndroidSafPickedDocument {
  final String uri;
  final String displayName;

  const AndroidSafPickedDocument({
    required this.uri,
    required this.displayName,
  });
}

class AndroidSafPickedTree {
  final String treeUri;
  final String displayName;

  const AndroidSafPickedTree({
    required this.treeUri,
    required this.displayName,
  });
}

class AndroidSafTreeFileEntry {
  final String uri;
  final String relPath;
  final int sizeBytes;

  const AndroidSafTreeFileEntry({
    required this.uri,
    required this.relPath,
    required this.sizeBytes,
  });
}

class AndroidSafTreeListing {
  final String treeName;
  final List<AndroidSafTreeFileEntry> files;
  final List<String> emptyDirs;

  const AndroidSafTreeListing({
    required this.treeName,
    required this.files,
    required this.emptyDirs,
  });
}

class AndroidSafConflictCheck {
  final bool folderExists;
  final List<String> conflicts;

  const AndroidSafConflictCheck({
    required this.folderExists,
    required this.conflicts,
  });
}

class ApkInstallLaunchOutcome {
  final String status;
  final int? sessionId;

  const ApkInstallLaunchOutcome({required this.status, this.sessionId});
}

class ApkInstallStatusEvent {
  final String status;
  final int? sessionId;
  final String? message;

  const ApkInstallStatusEvent({
    required this.status,
    this.sessionId,
    this.message,
  });
}

typedef ApkInstallStatusListener = void Function(ApkInstallStatusEvent event);

/// Native Android Storage Access Framework (SAF) & app-scoped storage bridge
/// communicating with `com.s3nomi.app.MainActivity`.
abstract final class AndroidSafBridge {
  static const MethodChannel channel = MethodChannel('com.s3nomi.app/storage');

  static final Set<VoidCallback> _backgroundExpirationListeners =
      <VoidCallback>{};
  static final Set<ApkInstallStatusListener> _apkInstallStatusListeners =
      <ApkInstallStatusListener>{};
  static bool _hasActiveChannelBinding = false;

  static bool get isAndroidPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.android;

  /// Idempotently (re-)binds the incoming method-call handler whenever at
  /// least one expiration or APK install status listener is active. There is
  /// deliberately NO one-way "registered" latch skipping re-binding: after an
  /// engine detach/reattach cycle the platform-side handler binding is gone, so
  /// a latch would permanently prevent incoming callback delivery (`32.11`).
  static void _syncIncomingMethodCallHandler() {
    if (_backgroundExpirationListeners.isEmpty &&
        _apkInstallStatusListeners.isEmpty) {
      if (isAndroidPlatform || _hasActiveChannelBinding) {
        _hasActiveChannelBinding = false;
        channel.setMethodCallHandler(null);
      }
    } else if (isAndroidPlatform) {
      _hasActiveChannelBinding = true;
      channel.setMethodCallHandler(_handleIncomingMethodCall);
    }
  }

  static Future<Object?> _handleIncomingMethodCall(MethodCall call) async {
    if (call.method == 'onBackgroundTransferExpiring') {
      for (final listener in List<VoidCallback>.from(
        _backgroundExpirationListeners,
      )) {
        try {
          listener();
        } catch (e, st) {
          AppDiagnosticLogger.instance.recordOperationalError(
            e,
            source: 'android_saf.expiration_listener',
            stackTrace: st,
          );
          debugPrint(
            'AndroidSafBridge expiration listener error: '
            '${AppDiagnosticLogger.instance.redact('$e')}',
          );
        }
      }
      return true;
    }
    if (call.method == 'onApkUpdateInstallStatus') {
      final rawArgs = call.arguments;
      if (rawArgs is Map) {
        final status = (rawArgs['status'] as String?)?.trim() ?? '';
        if (status.isNotEmpty) {
          final sessionId = (rawArgs['sessionId'] as num?)?.toInt();
          final rawMessage = rawArgs['message'] as String?;
          final message = (rawMessage != null && rawMessage.trim().isNotEmpty)
              ? rawMessage.trim()
              : null;
          final event = ApkInstallStatusEvent(
            status: status,
            sessionId: sessionId,
            message: message,
          );
          for (final listener in List<ApkInstallStatusListener>.from(
            _apkInstallStatusListeners,
          )) {
            try {
              listener(event);
            } catch (e, st) {
              AppDiagnosticLogger.instance.recordOperationalError(
                e,
                source: 'android_saf.apk_install_listener',
                stackTrace: st,
              );
              debugPrint(
                'AndroidSafBridge APK install listener error: '
                '${AppDiagnosticLogger.instance.redact('$e')}',
              );
            }
          }
          return true;
        }
      }
      return false;
    }
    return null;
  }

  /// Registers a callback invoked when Android signals
  /// `onBackgroundTransferExpiring` — dispatched by `MainActivity` when
  /// `TransferForegroundService.onTimeout` fires after the Android 15+
  /// (API 35+) 6-hour / rolling 24-hour `dataSync` foreground-service quota is
  /// exhausted. Returns an idempotent unsubscribe callback. Existing incoming
  /// storage-channel handlers are never clobbered: this bridge owns the Dart
  /// side of `com.s3nomi.app/storage` exclusively for incoming callbacks.
  static VoidCallback registerBackgroundExpirationListener(
    VoidCallback listener,
  ) {
    _backgroundExpirationListeners.add(listener);
    if (isAndroidPlatform) {
      _syncIncomingMethodCallHandler();
    }
    return () => unregisterBackgroundExpirationListener(listener);
  }

  static void unregisterBackgroundExpirationListener(VoidCallback listener) {
    _backgroundExpirationListeners.remove(listener);
    _syncIncomingMethodCallHandler();
  }

  /// Registers a callback invoked when Android dispatches post-prompt
  /// `onApkUpdateInstallStatus` events (`installed`, `cancelled`, `failed`)
  /// from `ApkUpdateInstaller`. Coexists cleanly with
  /// `onBackgroundTransferExpiring` on the shared `com.s3nomi.app/storage`
  /// MethodChannel without clobbering either listener set.
  static VoidCallback registerApkInstallStatusListener(
    ApkInstallStatusListener listener,
  ) {
    _apkInstallStatusListeners.add(listener);
    if (isAndroidPlatform) {
      _syncIncomingMethodCallHandler();
    }
    return () => unregisterApkInstallStatusListener(listener);
  }

  static void unregisterApkInstallStatusListener(
    ApkInstallStatusListener listener,
  ) {
    _apkInstallStatusListeners.remove(listener);
    _syncIncomingMethodCallHandler();
  }

  /// Returns Android's app-private `noBackupFilesDir/s3nomi_apk_updates`
  /// directory created with `0700` permissions for verified APK staging.
  static Future<String?> getApkUpdateStagingDir() async {
    if (!isAndroidPlatform) return null;
    try {
      final dir = await channel.invokeMethod<String>('getApkUpdateStagingDir');
      final trimmed = dir?.trim();
      return (trimmed != null && trimmed.isNotEmpty) ? trimmed : null;
    } on MissingPluginException {
      return null;
    }
  }

  /// Returns `true` when Android `PackageManager.canRequestPackageInstalls()`
  /// allows this app to launch in-place sideloaded APK update sessions.
  static Future<bool> canRequestPackageInstalls() async {
    if (!isAndroidPlatform) return false;
    try {
      return await channel.invokeMethod<bool>('canRequestPackageInstalls') ??
          false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Opens Android's app-scoped `ACTION_MANAGE_UNKNOWN_APP_SOURCES` settings
  /// screen and resolves with the updated `canRequestPackageInstalls()` state.
  static Future<bool> openManageUnknownAppSources() async {
    if (!isAndroidPlatform) return false;
    try {
      return await channel.invokeMethod<bool>('openManageUnknownAppSources') ??
          false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Streams a staged `.apk` verified against [expectedSize] and
  /// [expectedSha256Hex] into an Android `PackageInstaller.Session` and
  /// launches the system confirmation prompt. Lets `PlatformException`
  /// propagate so UI callers can format and redact diagnostic details cleanly.
  static Future<ApkInstallLaunchOutcome> installVerifiedStagedApk({
    required String apkPath,
    required int expectedSize,
    required String expectedSha256Hex,
  }) async {
    if (!isAndroidPlatform) {
      throw PlatformException(
        code: 'unsupported_platform',
        message: 'Android APK installer is only available on Android.',
      );
    }
    final res = await channel.invokeMapMethod<Object?, Object?>(
      'installVerifiedStagedApk',
      <String, Object?>{
        'apkPath': apkPath,
        'expectedSize': expectedSize,
        'expectedSha256Hex': expectedSha256Hex,
      },
    );
    if (res == null) {
      throw PlatformException(
        code: 'install_failed',
        message: 'Android APK installer returned an empty response.',
      );
    }
    final status = (res['status'] as String?)?.trim() ?? '';
    final sessionId = (res['sessionId'] as num?)?.toInt();
    return ApkInstallLaunchOutcome(
      status: status.isEmpty ? 'prompt_launched' : status,
      sessionId: sessionId,
    );
  }

  /// Queries Android's app-scoped writable Downloads directory at startup and registers
  /// it in Rust so `getPlatformDownloadsDir()` / `downloadObjectToDownloadsFolder()`
  /// never fall back to read-only `/Downloads` on Android.
  static Future<String?> initAndroidDownloadsDirBridge() async {
    if (!isAndroidPlatform) return null;
    try {
      final dir = await channel.invokeMethod<String>('getAppDownloadsDir');
      if (dir != null && dir.trim().isNotEmpty) {
        setPlatformDownloadsDirOverride(path: dir.trim());
        return dir.trim();
      }
    } on MissingPluginException {
      // Headless widget tests without a registered storage mock channel.
    } on PlatformException catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'android_saf.downloads_dir',
        stackTrace: st,
      );
      debugPrint(
        'AndroidSafBridge.initAndroidDownloadsDirBridge error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'android_saf.downloads_dir',
        stackTrace: st,
      );
      debugPrint(
        'AndroidSafBridge.initAndroidDownloadsDirBridge unexpected error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    }
    return null;
  }

  /// Acquires a reference-counted Android `dataSync` foreground service lease
  /// so active transfers survive screen locks and app switches. Returns `null`
  /// when unavailable (non-Android, headless tests, or OS background restriction).
  static Future<int?> beginBackgroundTransfer({String? reason}) async {
    if (!isAndroidPlatform) return null;
    try {
      final args = <String, Object?>{};
      if (reason != null && reason.trim().isNotEmpty) {
        args['reason'] = reason.trim();
      }
      return await channel.invokeMethod<int>('beginBackgroundTransfer', args);
    } on MissingPluginException {
      return null;
    } on PlatformException catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'android_saf.background_transfer_begin',
        stackTrace: st,
      );
      debugPrint(
        'AndroidSafBridge.beginBackgroundTransfer error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
      return null;
    }
  }

  /// Releases a previously acquired Android foreground service transfer lease.
  static Future<void> endBackgroundTransfer(int? tokenId) async {
    if (!isAndroidPlatform || tokenId == null) return;
    try {
      await channel.invokeMethod<bool>(
        'endBackgroundTransfer',
        <String, Object?>{'tokenId': tokenId},
      );
    } on MissingPluginException {
      // Headless widget tests without a registered storage mock channel.
    } on PlatformException catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'android_saf.background_transfer_end',
        stackTrace: st,
      );
      debugPrint(
        'AndroidSafBridge.endBackgroundTransfer error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    }
  }

  static Future<AndroidSafPickedDocument?> createDocument({
    required String fileName,
    String? mimeType,
  }) async {
    final safeFileName = s3SanitizeBridgeFilename(fileName);
    final res = await channel.invokeMapMethod<Object?, Object?>(
      'createDocument',
      <String, Object?>{'fileName': safeFileName, 'mimeType': mimeType},
    );
    if (res == null) return null;
    final uri = res['uri'] as String?;
    if (uri == null || uri.isEmpty) return null;
    final displayName = (res['displayName'] as String?)?.trim();
    return AndroidSafPickedDocument(
      uri: uri,
      displayName: (displayName != null && displayName.isNotEmpty)
          ? displayName
          : safeFileName,
    );
  }

  static Future<AndroidSafPickedTree?> pickDocumentTree({
    bool write = true,
  }) async {
    final res = await channel.invokeMapMethod<Object?, Object?>(
      'pickDocumentTree',
      <String, Object?>{'write': write},
    );
    if (res == null) return null;
    final treeUri = res['treeUri'] as String?;
    if (treeUri == null || treeUri.isEmpty) return null;
    final displayName = (res['displayName'] as String?)?.trim();
    return AndroidSafPickedTree(
      treeUri: treeUri,
      displayName: (displayName != null && displayName.isNotEmpty)
          ? displayName
          : 'folder',
    );
  }

  static Future<AndroidSafConflictCheck> checkTreeConflicts({
    required String treeUri,
    required String folderDirName,
    required List<String> relPaths,
  }) async {
    final res = await channel.invokeMapMethod<Object?, Object?>(
      'checkTreeConflicts',
      <String, Object?>{
        'treeUri': treeUri,
        'folderDirName': folderDirName,
        'relPaths': relPaths,
      },
    );
    if (res == null) {
      return const AndroidSafConflictCheck(
        folderExists: false,
        conflicts: <String>[],
      );
    }
    final folderExists = res['folderExists'] == true;
    final rawConflicts = res['conflicts'];
    final conflicts = rawConflicts is List
        ? rawConflicts.whereType<String>().toList()
        : const <String>[];
    return AndroidSafConflictCheck(
      folderExists: folderExists,
      conflicts: conflicts,
    );
  }

  static Future<String> ensureTreeSubdirectories({
    required String treeUri,
    required String folderDirName,
    required List<String> subdirs,
  }) async {
    final res = await channel.invokeMapMethod<Object?, Object?>(
      'ensureTreeSubdirectories',
      <String, Object?>{
        'treeUri': treeUri,
        'folderDirName': folderDirName,
        'subdirs': subdirs,
      },
    );
    final displayPath = (res?['displayPath'] as String?)?.trim();
    if (displayPath != null && displayPath.isNotEmpty) {
      return displayPath;
    }
    return folderDirName.isNotEmpty ? folderDirName : 'Downloads';
  }

  static Future<AndroidSafTreeListing> listTreeDocuments(String treeUri) async {
    final res = await channel.invokeMapMethod<Object?, Object?>(
      'listTreeDocuments',
      <String, Object?>{'treeUri': treeUri},
    );
    if (res == null) {
      throw StateError('Failed to enumerate selected Android folder');
    }
    final treeName = ((res['treeName'] as String?)?.trim().isNotEmpty ?? false)
        ? (res['treeName'] as String).trim()
        : 'folder';
    final rawFiles = res['files'];
    final files = <AndroidSafTreeFileEntry>[];
    if (rawFiles is List) {
      for (final item in rawFiles) {
        if (item is Map) {
          final uri = item['uri'] as String?;
          final relPath = item['relPath'] as String?;
          final sizeNum = item['size'] as num?;
          if (uri != null &&
              uri.isNotEmpty &&
              relPath != null &&
              relPath.isNotEmpty) {
            final rawSize = sizeNum?.toInt() ?? 0;
            files.add(
              AndroidSafTreeFileEntry(
                uri: uri,
                relPath: relPath,
                sizeBytes: rawSize < 0 ? 0 : rawSize,
              ),
            );
          }
        }
      }
    }
    final rawEmptyDirs = res['emptyDirs'];
    final emptyDirs = rawEmptyDirs is List
        ? rawEmptyDirs.whereType<String>().toList()
        : const <String>[];
    return AndroidSafTreeListing(
      treeName: treeName,
      files: files,
      emptyDirs: emptyDirs,
    );
  }

  /// Streams a single S3 object on Android via SAF `ACTION_CREATE_DOCUMENT` in bounded
  /// 8 MiB chunks (Out-of-Band Autonomi P2P by default). Returns `null` when the user cancels.
  static Future<String?> streamDownloadObjectOnAndroid({
    required S3NomiSession session,
    required String key,
    required String suggestedFileName,
    String? bucket,
    bool rawCiphertext = false,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    final picked = await createDocument(fileName: safeName);
    if (picked == null) {
      return null;
    }

    int? handleId;
    StreamingDownloadSession? dl;
    try {
      dl = await session.beginStreamingDownloadMode(
        key: key,
        bucket: bucket,
        rawCiphertext: rawCiphertext,
      );
      handleId = await channel.invokeMethod<int>(
        'openDocumentWriteStream',
        <String, Object?>{'uri': picked.uri},
      );
      if (handleId == null) {
        throw StateError(
          'Android document provider did not return a write handle',
        );
      }

      final activeHandle = handleId;
      await pumpStreamingDownloadToSink(
        session: session,
        download: dl,
        onChunk: (_, bytes) async {
          await channel.invokeMethod<int>(
            'writeDocumentStreamChunk',
            <String, Object?>{'handleId': activeHandle, 'bytes': bytes},
          );
        },
      );

      final closedHandle = handleId;
      handleId = null;
      await channel.invokeMethod<bool>(
        'closeDocumentWriteStream',
        <String, Object?>{'handleId': closedHandle},
      );
      return picked.displayName;
    } catch (_) {
      try {
        await channel.invokeMethod<bool>(
          'abortDocumentWriteStream',
          <String, Object?>{
            'handleId': handleId,
            'uri': picked.uri,
            'deleteDocument': true,
          },
        );
      } catch (_) {}
      rethrow;
    } finally {
      dl?.dispose();
    }
  }

  /// Streams a single S3 object into `{treeUri}/{folderDirName}/{relPath}` in bounded 8 MiB frames.
  /// Authenticates Chunk 0 before creating or truncating the destination SAF document.
  static Future<void> streamDownloadObjectToSafTreeFile({
    required S3NomiSession session,
    required String treeUri,
    required String folderDirName,
    required String relPath,
    required String key,
    required bool overwrite,
    String? bucket,
    bool rawCiphertext = false,
  }) async {
    final dl = await session.beginStreamingDownloadMode(
      key: key,
      bucket: bucket,
      rawCiphertext: rawCiphertext,
    );
    int? handleId;
    String? docUri;
    try {
      final opened = await channel.invokeMapMethod<Object?, Object?>(
        'openTreeFileWriteStream',
        <String, Object?>{
          'treeUri': treeUri,
          'folderDirName': folderDirName,
          'relPath': relPath,
          'overwrite': overwrite,
        },
      );
      handleId = opened?['handleId'] as int?;
      docUri = opened?['uri'] as String?;
      if (handleId == null) {
        throw StateError('Failed to open SAF write stream for $relPath');
      }

      final activeHandle = handleId;
      await pumpStreamingDownloadToSink(
        session: session,
        download: dl,
        onChunk: (_, bytes) async {
          await channel.invokeMethod<int>(
            'writeDocumentStreamChunk',
            <String, Object?>{'handleId': activeHandle, 'bytes': bytes},
          );
        },
      );

      final closedHandle = handleId;
      handleId = null;
      await channel.invokeMethod<bool>(
        'closeDocumentWriteStream',
        <String, Object?>{'handleId': closedHandle},
      );
    } catch (_) {
      if (handleId != null || docUri != null) {
        try {
          await channel.invokeMethod<bool>(
            'abortDocumentWriteStream',
            <String, Object?>{
              'handleId': handleId,
              'uri': docUri,
              'deleteDocument': true,
            },
          );
        } catch (_) {}
      }
      rethrow;
    } finally {
      dl.dispose();
    }
  }

  /// Streams a staged local file into an Android SAF `ACTION_CREATE_DOCUMENT` target URI,
  /// scrubbing and deleting [localPath] in `finally` (`44.3`).
  static Future<String?> saveLocalFileViaSafDocument({
    required String localPath,
    required String suggestedFileName,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    try {
      final picked = await createDocument(fileName: safeName);
      if (picked == null) {
        return null;
      }
      int? handleId;
      try {
        handleId = await channel.invokeMethod<int>(
          'openDocumentWriteStream',
          <String, Object?>{'uri': picked.uri},
        );
        if (handleId == null) {
          throw StateError(
            'Android document provider did not return a write handle',
          );
        }
        final activeHandle = handleId;
        await pumpLocalFileChunks(localPath, (chunk) async {
          await channel.invokeMethod<int>(
            'writeDocumentStreamChunk',
            <String, Object?>{'handleId': activeHandle, 'bytes': chunk},
          );
        });
        await channel.invokeMethod<bool>(
          'closeDocumentWriteStream',
          <String, Object?>{'handleId': activeHandle},
        );
        handleId = null;
        return picked.displayName;
      } catch (_) {
        try {
          await channel.invokeMethod<bool>(
            'abortDocumentWriteStream',
            <String, Object?>{
              'handleId': handleId,
              'uri': picked.uri,
              'deleteDocument': true,
            },
          );
        } catch (_) {}
        rethrow;
      }
    } finally {
      scrubAndDeleteLocalTempFileSync(localPath);
    }
  }

  /// Saves an in-memory archive (e.g. `.s3nomi-manifest.v3` or `.ndjson`) via Android SAF
  /// `ACTION_CREATE_DOCUMENT` and zero-fill scrubs [bytes] in `finally` (`34.4`).
  static Future<String?> saveBytesViaSafDocument({
    required String suggestedFileName,
    required Uint8List bytes,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    try {
      final picked = await createDocument(fileName: safeName);
      if (picked == null) {
        return null;
      }
      int? handleId;
      try {
        handleId = await channel.invokeMethod<int>(
          'openDocumentWriteStream',
          <String, Object?>{'uri': picked.uri},
        );
        if (handleId == null) {
          throw StateError(
            'Android document provider did not return a write handle',
          );
        }
        final activeHandle = handleId;
        if (bytes.isEmpty) {
          await channel.invokeMethod<int>(
            'writeDocumentStreamChunk',
            <String, Object?>{'handleId': activeHandle, 'bytes': bytes},
          );
        } else {
          var offset = 0;
          while (offset < bytes.length) {
            final end = (offset + kAndroidSafStreamChunkBytes) < bytes.length
                ? (offset + kAndroidSafStreamChunkBytes)
                : bytes.length;
            final chunk = Uint8List.sublistView(bytes, offset, end);
            await channel.invokeMethod<int>(
              'writeDocumentStreamChunk',
              <String, Object?>{'handleId': activeHandle, 'bytes': chunk},
            );
            offset = end;
          }
        }
        final closed = handleId;
        handleId = null;
        await channel.invokeMethod<bool>(
          'closeDocumentWriteStream',
          <String, Object?>{'handleId': closed},
        );
        return picked.displayName;
      } catch (_) {
        try {
          await channel.invokeMethod<bool>(
            'abortDocumentWriteStream',
            <String, Object?>{
              'handleId': handleId,
              'uri': picked.uri,
              'deleteDocument': true,
            },
          );
        } catch (_) {}
        rethrow;
      }
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  static Future<StreamingUploadSession> _beginSafStreamingUpload({
    required S3NomiSession session,
    required String key,
    required BigInt totalPlaintextBytes,
    required bool isSync,
    required bool standalone,
    String? bucket,
  }) {
    final effectiveSync = isSync || standalone;
    if (standalone) {
      return session.beginStreamingUploadWithOptions(
        key: key,
        totalPlaintextBytes: totalPlaintextBytes,
        isSync: effectiveSync,
        standalone: true,
        bucket: bucket,
      );
    }
    return session.beginStreamingUpload(
      key: key,
      totalPlaintextBytes: totalPlaintextBytes,
      isSync: effectiveSync,
      bucket: bucket,
    );
  }

  /// Streams an Android SAF `content://` document in 8 MiB chunks with 1-chunk EOF lookahead
  /// directly into `beginStreamingUpload` / `beginStreamingUploadWithOptions` ->
  /// `uploadStreamingChunk`, avoiding cleartext `cacheDir` copies and tolerating providers with
  /// unknown/approximate `COLUMN_SIZE`.
  static Future<ObjectMetadata> streamUploadSafDocument({
    required S3NomiSession session,
    required String uri,
    required String key,
    required int reportedSizeBytes,
    required bool isSync,
    bool standalone = false,
    String? bucket,
    bool Function()? shouldAbort,
  }) async {
    validateObjectKey(key: key);
    final handleId = await channel.invokeMethod<int>(
      'openDocumentReadStream',
      <String, Object?>{'uri': uri},
    );
    if (handleId == null) {
      throw StateError('Failed to open Android SAF read stream for $key');
    }

    StreamingUploadSession? upload;
    bool finalized = false;
    Uint8List? currentChunk;
    Uint8List? nextChunk;
    try {
      if (shouldAbort != null && shouldAbort()) {
        throw const TransferCancelledException();
      }

      currentChunk = await channel.invokeMethod<Uint8List>(
        'readDocumentStreamChunk',
        <String, Object?>{
          'handleId': handleId,
          'maxBytes': kAndroidSafStreamChunkBytes,
        },
      );

      if (currentChunk == null || currentChunk.isEmpty) {
        upload = await _beginSafStreamingUpload(
          session: session,
          key: key,
          totalPlaintextBytes: BigInt.zero,
          isSync: isSync,
          standalone: standalone,
          bucket: bucket,
        );
        final meta = await session.uploadStreamingChunk(
          upload: upload,
          plaintextChunk: Uint8List(0),
          isFinal: true,
        );
        finalized = true;
        if (meta == null) {
          throw StateError('Empty SAF streaming upload returned null metadata');
        }
        return meta;
      }

      if (currentChunk.length < kAndroidSafStreamChunkBytes) {
        upload = await _beginSafStreamingUpload(
          session: session,
          key: key,
          totalPlaintextBytes: BigInt.from(currentChunk.length),
          isSync: isSync,
          standalone: standalone,
          bucket: bucket,
        );
        final chunkToSend = currentChunk;
        currentChunk = null;
        try {
          final meta = await session.uploadStreamingChunk(
            upload: upload,
            plaintextChunk: chunkToSend,
            isFinal: true,
          );
          finalized = true;
          if (meta == null) {
            throw StateError(
              'Single-chunk SAF streaming upload returned null metadata',
            );
          }
          return meta;
        } finally {
          chunkToSend.fillRange(0, chunkToSend.length, 0);
        }
      }

      // First chunk filled 8 MiB: peek next chunk to know with certainty if EOF was reached.
      nextChunk = await channel.invokeMethod<Uint8List>(
        'readDocumentStreamChunk',
        <String, Object?>{
          'handleId': handleId,
          'maxBytes': kAndroidSafStreamChunkBytes,
        },
      );

      if (nextChunk == null || nextChunk.isEmpty) {
        upload = await _beginSafStreamingUpload(
          session: session,
          key: key,
          totalPlaintextBytes: BigInt.from(currentChunk.length),
          isSync: isSync,
          standalone: standalone,
          bucket: bucket,
        );
        final chunkToSend = currentChunk;
        currentChunk = null;
        try {
          final meta = await session.uploadStreamingChunk(
            upload: upload,
            plaintextChunk: chunkToSend,
            isFinal: true,
          );
          finalized = true;
          if (meta == null) {
            throw StateError(
              'Exact-chunk SAF streaming upload returned null metadata',
            );
          }
          return meta;
        } finally {
          chunkToSend.fillRange(0, chunkToSend.length, 0);
        }
      }

      final minKnownBytes = currentChunk.length + nextChunk.length;
      final estTotal = reportedSizeBytes > minKnownBytes
          ? reportedSizeBytes
          : minKnownBytes;
      upload = await _beginSafStreamingUpload(
        session: session,
        key: key,
        totalPlaintextBytes: BigInt.from(estTotal),
        isSync: isSync,
        standalone: standalone,
        bucket: bucket,
      );

      while (currentChunk != null) {
        if (shouldAbort != null && shouldAbort()) {
          await session.abortStreamingUpload(upload: upload);
          finalized = true;
          throw const TransferCancelledException();
        }
        final isFinal = nextChunk == null || nextChunk.isEmpty;
        final chunkToSend = currentChunk;
        currentChunk = null;
        final ObjectMetadata? meta;
        try {
          meta = await session.uploadStreamingChunk(
            upload: upload,
            plaintextChunk: chunkToSend,
            isFinal: isFinal,
          );
        } finally {
          chunkToSend.fillRange(0, chunkToSend.length, 0);
        }

        if (isFinal) {
          finalized = true;
          if (meta == null) {
            throw StateError(
              'Final SAF multipart upload chunk returned null metadata',
            );
          }
          return meta;
        }

        currentChunk = nextChunk;
        nextChunk = await channel.invokeMethod<Uint8List>(
          'readDocumentStreamChunk',
          <String, Object?>{
            'handleId': handleId,
            'maxBytes': kAndroidSafStreamChunkBytes,
          },
        );
      }

      throw StateError('SAF streaming upload exited before final chunk');
    } catch (_) {
      if (!finalized && upload != null) {
        try {
          await session.abortStreamingUpload(upload: upload);
        } catch (_) {}
      }
      rethrow;
    } finally {
      currentChunk?.fillRange(0, currentChunk.length, 0);
      nextChunk?.fillRange(0, nextChunk.length, 0);
      upload?.dispose();
      try {
        await channel.invokeMethod<bool>(
          'closeDocumentReadStream',
          <String, Object?>{'handleId': handleId},
        );
      } catch (_) {}
    }
  }

  /// Scrubs and deletes temporary cleartext cache files created by `FilePicker.pickFiles()`
  /// on Android (`cacheDir/file_picker/<uuid>/<name>`) and invokes `FilePicker.clearTemporaryFiles()`.
  static Future<void> wipeAndClearAndroidPickedFiles(
    Iterable<String?> cachedPaths,
  ) async {
    if (!isAndroidPlatform) return;
    for (final p in cachedPaths) {
      if (p != null &&
          p.isNotEmpty &&
          p.replaceAll('\\', '/').contains('/file_picker/')) {
        scrubAndDeleteLocalTempFileSync(p);
      }
    }
    try {
      await FilePicker.clearTemporaryFiles();
    } catch (_) {}
  }

  /// Prompts Android SAF `ACTION_CREATE_DOCUMENT` **before** running
  /// [produceBytes] so user cancellation aborts prior to network/sealing I/O
  /// and leaves zero host-local copies. Zero-fills produced bytes in `finally`
  /// and aborts with `deleteDocument: true` on production or stream failure.
  static Future<({String savedTarget, T meta})?>
  saveProducedBytesViaSafDocument<T>({
    required String suggestedFileName,
    required Future<({Uint8List bytes, T meta})> Function() produceBytes,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    final picked = await createDocument(fileName: safeName);
    if (picked == null) {
      return null;
    }
    int? handleId;
    Uint8List? producedBytes;
    try {
      final produced = await produceBytes();
      producedBytes = produced.bytes;
      handleId = await channel.invokeMethod<int>(
        'openDocumentWriteStream',
        <String, Object?>{'uri': picked.uri},
      );
      if (handleId == null) {
        throw StateError(
          'Android document provider did not return a write handle',
        );
      }
      await channel.invokeMethod<int>(
        'writeDocumentStreamChunk',
        <String, Object?>{'handleId': handleId, 'bytes': producedBytes},
      );
      final closed = handleId;
      handleId = null;
      await channel.invokeMethod<bool>(
        'closeDocumentWriteStream',
        <String, Object?>{'handleId': closed},
      );
      return (savedTarget: picked.displayName, meta: produced.meta);
    } catch (_) {
      try {
        await channel.invokeMethod<bool>(
          'abortDocumentWriteStream',
          <String, Object?>{
            'handleId': handleId,
            'uri': picked.uri,
            'deleteDocument': true,
          },
        );
      } catch (_) {}
      rethrow;
    } finally {
      producedBytes?.fillRange(0, producedBytes.length, 0);
    }
  }

  /// Streams a file produced by [produceLocalPath] into an already-selected
  /// Android SAF [picked] document via `openDocumentWriteStream` ->
  /// `writeDocumentStreamChunk` -> `closeDocumentWriteStream`.
  ///
  /// Invokes `abortDocumentWriteStream` with `deleteDocument: true` if
  /// producing or streaming the file fails, and zero-scrubs + deletes the
  /// produced temporary file in `finally`.
  static Future<String?> streamProducedLocalFileToSafDocument({
    required AndroidSafPickedDocument picked,
    required Future<String> Function() produceLocalPath,
  }) async {
    int? handleId;
    String? localPath;
    try {
      localPath = await produceLocalPath();
      handleId = await channel.invokeMethod<int>(
        'openDocumentWriteStream',
        <String, Object?>{'uri': picked.uri},
      );
      if (handleId == null) {
        throw StateError(
          'Android document provider did not return a write handle',
        );
      }
      final activeHandle = handleId;
      await pumpLocalFileChunks(localPath, (chunk) async {
        await channel.invokeMethod<int>(
          'writeDocumentStreamChunk',
          <String, Object?>{'handleId': activeHandle, 'bytes': chunk},
        );
      });
      final closedHandle = handleId;
      handleId = null;
      await channel.invokeMethod<bool>(
        'closeDocumentWriteStream',
        <String, Object?>{'handleId': closedHandle},
      );
      return picked.displayName;
    } catch (_) {
      try {
        await channel.invokeMethod<bool>(
          'abortDocumentWriteStream',
          <String, Object?>{
            'handleId': handleId,
            'uri': picked.uri,
            'deleteDocument': true,
          },
        );
      } catch (_) {}
      rethrow;
    } finally {
      if (localPath != null && localPath.isNotEmpty) {
        scrubAndDeleteLocalTempFileSync(localPath);
      }
    }
  }
}
