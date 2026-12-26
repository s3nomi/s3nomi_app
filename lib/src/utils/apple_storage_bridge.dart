import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../rust/api/client.dart';
import 'diagnostic_logger.dart';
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

  static bool get isIOSPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.iOS;

  static bool get isMacOSPlatform =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.macOS;

  static bool get isApplePlatform => isIOSPlatform || isMacOSPlatform;

  static void _syncIncomingMethodCallHandler() {
    if (!isIOSPlatform) return;
    if (_backgroundExpirationListeners.isNotEmpty) {
      channel.setMethodCallHandler(_handleIncomingMethodCall);
    } else {
      channel.setMethodCallHandler(null);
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
            source: 'apple_storage.expiration_listener',
            stackTrace: st,
          );
          debugPrint(
            'AppleStorageBridge expiration listener error: '
            '${AppDiagnosticLogger.instance.redact('$e')}',
          );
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
    _syncIncomingMethodCallHandler();
    return () => unregisterBackgroundExpirationListener(listener);
  }

  static void unregisterBackgroundExpirationListener(VoidCallback listener) {
    _backgroundExpirationListeners.remove(listener);
    _syncIncomingMethodCallHandler();
  }

  /// Acquires an iOS `UIApplication.beginBackgroundTask` lease so multi-minute
  /// transfers survive brief backgrounding or screen locks. Returns `null` on
  /// non-iOS platforms, headless widget tests, or if the OS denies a task.
  static Future<int?> beginBackgroundTransferTask({String? name}) async {
    if (!isIOSPlatform) return null;
    _syncIncomingMethodCallHandler();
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
    } on PlatformException catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'apple_storage.background_task_begin',
        stackTrace: st,
      );
      debugPrint(
        'AppleStorageBridge.beginBackgroundTransferTask error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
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
    } on PlatformException catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'apple_storage.background_task_end',
        stackTrace: st,
      );
      debugPrint(
        'AppleStorageBridge.endBackgroundTransferTask error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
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
    } on PlatformException catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'apple_storage.downloads_dir',
        stackTrace: st,
      );
      debugPrint(
        'AppleStorageBridge.initAppleDownloadsDirBridge error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'apple_storage.downloads_dir',
        stackTrace: st,
      );
      debugPrint(
        'AppleStorageBridge.initAppleDownloadsDirBridge unexpected error: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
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
    bool rawCiphertext = false,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    int? handleId;
    StreamingDownloadSession? dl;
    try {
      dl = await session.beginStreamingDownloadMode(
        key: key,
        bucket: bucket,
        rawCiphertext: rawCiphertext,
      );
      final Map<Object?, Object?>? opened;
      try {
        opened = await channel.invokeMapMethod<Object?, Object?>(
          'openExportWriteStream',
          <String, Object?>{'fileName': safeName},
        );
      } on MissingPluginException {
        dl.dispose();
        dl = null;
        return await session.downloadObjectToDownloadsFolderMode(
          key: key,
          bucket: bucket,
          rawCiphertext: rawCiphertext,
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

  /// Exports a bucket recovery manifest (`.s3nomi-manifest.v3` or `.ndjson`) on iOS via
  /// `UIDocumentPickerViewController(forExporting:, asCopy: true)`, falling back to Rust's
  /// off-thread `exportBucketRecoveryManifestToPath` (`AtomicPartFile` `O_NOFOLLOW` `0600`
  /// `sync_all()`) when headless (`MissingPluginException`), and zero-fill scrubbing in-memory
  /// archive bytes in `finally` (`34.4`).
  static Future<({String? savedPath, int exportedEntries})>
  exportRecoveryManifestOnIOS({
    required S3NomiSession session,
    required RecoveryManifestExportFormat format,
    required String suggestedFileName,
    bool Function()? isStillValidSession,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    int? handleId;
    Uint8List? archiveBytes;
    Future<void> abortStreamIfOpen() async {
      final id = handleId;
      handleId = null;
      if (id != null) {
        try {
          await channel.invokeMethod<bool>(
            'abortExportWriteStream',
            <String, Object?>{'handleId': id},
          );
        } catch (_) {}
      }
    }

    if (isStillValidSession != null && !isStillValidSession()) {
      return (savedPath: null, exportedEntries: 0);
    }
    try {
      final Map<Object?, Object?>? opened;
      try {
        opened = await channel.invokeMapMethod<Object?, Object?>(
          'openExportWriteStream',
          <String, Object?>{'fileName': safeName},
        );
      } on MissingPluginException {
        if (isStillValidSession != null && !isStillValidSession()) {
          return (savedPath: null, exportedEntries: 0);
        }
        final dlDir = session.getDownloadsDir().replaceFirst(
          RegExp(r'[/\\]+$'),
          '',
        );
        const compoundExts = <String>[
          '.s3nomi-manifest.v3',
          '.manifest.ndjson',
          '.manifest.json',
        ];
        String stem = safeName;
        String ext = '';
        for (final ce in compoundExts) {
          if (safeName.toLowerCase().endsWith(ce) &&
              safeName.length > ce.length) {
            stem = safeName.substring(0, safeName.length - ce.length);
            ext = safeName.substring(safeName.length - ce.length);
            break;
          }
        }
        if (ext.isEmpty) {
          final dot = safeName.lastIndexOf('.');
          if (dot > 0) {
            stem = safeName.substring(0, dot);
            ext = safeName.substring(dot);
          }
        }
        var candidatePath = '$dlDir/$safeName';
        for (var n = 1; localFileExistsSync(candidatePath); n++) {
          candidatePath = '$dlDir/$stem ($n)$ext';
        }
        if (isStillValidSession != null && !isStillValidSession()) {
          return (savedPath: null, exportedEntries: 0);
        }
        final exported = await session.exportBucketRecoveryManifestToPath(
          targetPath: candidatePath,
          format: format,
          overwrite: false,
        );
        return (
          savedPath: exported.savedPath,
          exportedEntries: exported.exportedEntries.toInt(),
        );
      }
      handleId = opened?['handleId'] as int?;
      if (handleId == null) {
        throw StateError(
          'iOS export bridge did not return a valid write stream handle',
        );
      }
      if (isStillValidSession != null && !isStillValidSession()) {
        await abortStreamIfOpen();
        return (savedPath: null, exportedEntries: 0);
      }
      final bundle = await session.exportBucketRecoveryManifestToBytes(
        format: format,
      );
      archiveBytes = bundle.archiveBytes;
      if (isStillValidSession != null && !isStillValidSession()) {
        await abortStreamIfOpen();
        return (savedPath: null, exportedEntries: 0);
      }
      await channel.invokeMethod<int>(
        'writeExportStreamChunk',
        <String, Object?>{'handleId': handleId, 'bytes': archiveBytes},
      );
      if (isStillValidSession != null && !isStillValidSession()) {
        await abortStreamIfOpen();
        return (savedPath: null, exportedEntries: 0);
      }
      final completed = handleId;
      handleId = null;
      final savedName = await channel.invokeMethod<String>(
        'finishAndPresentExportStream',
        <String, Object?>{'handleId': completed},
      );
      if (savedName == null || savedName.trim().isEmpty) {
        return (savedPath: null, exportedEntries: 0);
      }
      return (
        savedPath: savedName.trim(),
        exportedEntries: bundle.exportedEntries.toInt(),
      );
    } catch (_) {
      await abortStreamIfOpen();
      rethrow;
    } finally {
      if (archiveBytes != null) {
        archiveBytes.fillRange(0, archiveBytes.length, 0);
      }
    }
  }

  /// Streams in-memory [bytes] into the iOS `UIDocumentPickerViewController`
  /// export sheet (`forExporting:asCopy:`) over a `0700` dir + `0600`
  /// `NSFileProtectionComplete` staging file, and zero-fill scrubs [bytes] in
  /// `finally` on success, user cancel, and exception.
  ///
  /// Returns `null` when the user cancels the save sheet. Propagates
  /// [MissingPluginException] when the native channel is unregistered (such as
  /// headless widget tests) so callers can fall back to atomic local saves.
  static Future<String?> exportBytesOnIOS({
    required String suggestedFileName,
    required Uint8List bytes,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    int? handleId;
    try {
      final opened = await channel.invokeMapMethod<Object?, Object?>(
        'openExportWriteStream',
        <String, Object?>{'fileName': safeName},
      );
      handleId = opened?['handleId'] as int?;
      if (handleId == null) {
        throw StateError(
          'iOS export bridge did not return a valid write stream handle',
        );
      }
      final activeHandle = handleId;
      if (bytes.isEmpty) {
        await channel.invokeMethod<int>(
          'writeExportStreamChunk',
          <String, Object?>{'handleId': activeHandle, 'bytes': bytes},
        );
      } else {
        var offset = 0;
        while (offset < bytes.length) {
          final end = (offset + kAppleStreamChunkBytes) < bytes.length
              ? (offset + kAppleStreamChunkBytes)
              : bytes.length;
          final chunk = Uint8List.sublistView(bytes, offset, end);
          await channel.invokeMethod<int>(
            'writeExportStreamChunk',
            <String, Object?>{'handleId': activeHandle, 'bytes': chunk},
          );
          offset = end;
        }
      }
      final completed = handleId;
      handleId = null;
      final savedName = await channel.invokeMethod<String>(
        'finishAndPresentExportStream',
        <String, Object?>{'handleId': completed},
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
      if (bytes.isNotEmpty) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
  }

  /// Streams a staged local file into the iOS `UIDocumentPickerViewController` export sheet
  /// (`forExporting:asCopy:`), scrubbing and deleting [localPath] in `finally` (`44.3`).
  static Future<String?> exportLocalFileOnIOS({
    required String localPath,
    required String suggestedFileName,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    int? handleId;
    try {
      final opened = await channel.invokeMapMethod<Object?, Object?>(
        'openExportWriteStream',
        <String, Object?>{'fileName': safeName},
      );
      handleId = opened?['handleId'] as int?;
      if (handleId == null) {
        throw StateError(
          'iOS export bridge did not return a valid write stream handle',
        );
      }
      final activeHandle = handleId;
      await pumpLocalFileChunks(localPath, (chunk) async {
        await channel.invokeMethod<int>(
          'writeExportStreamChunk',
          <String, Object?>{'handleId': activeHandle, 'bytes': chunk},
        );
      });
      final savedName = await channel.invokeMethod<String>(
        'finishAndPresentExportStream',
        <String, Object?>{'handleId': activeHandle},
      );
      handleId = null;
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
      scrubAndDeleteLocalTempFileSync(localPath);
    }
  }

  /// Exports a lapsed-subscription `.s3nomi-manifest.v3` rescue bundle on iOS
  /// and mounts Read-Only Out-of-Band P2P recovery, routing through
  /// `UIDocumentPickerViewController` when available (zero-fill scrubbing the
  /// intermediate bytes in `finally`) or falling back to Rust `fs_security.rs`
  /// `exportLapsedManifestToPathAndMountOobRecovery` on headless channels (`38.2`).
  static Future<String?> exportLapsedManifestOnIOS({
    required S3NomiSession session,
    required String suggestedFileName,
  }) async {
    final safeName = s3SanitizeBridgeFilename(suggestedFileName);
    int? handleId;
    Uint8List? manifestBytes;
    try {
      final Map<Object?, Object?>? opened;
      try {
        opened = await channel.invokeMapMethod<Object?, Object?>(
          'openExportWriteStream',
          <String, Object?>{'fileName': safeName},
        );
      } on MissingPluginException {
        final dlDir = session.getDownloadsDir().trim().replaceFirst(
          RegExp(r'[/\\]+$'),
          '',
        );
        const compoundExt = '.s3nomi-manifest.v3';
        String stem = safeName;
        String ext = '';
        if (safeName.toLowerCase().endsWith(compoundExt) &&
            safeName.length > compoundExt.length) {
          stem = safeName.substring(0, safeName.length - compoundExt.length);
          ext = safeName.substring(safeName.length - compoundExt.length);
        } else {
          final dot = safeName.lastIndexOf('.');
          if (dot > 0) {
            stem = safeName.substring(0, dot);
            ext = safeName.substring(dot);
          }
        }
        var candidatePath = dlDir.isEmpty ? safeName : '$dlDir/$safeName';
        for (var n = 1; localFileExistsSync(candidatePath); n++) {
          candidatePath = dlDir.isEmpty
              ? '$stem ($n)$ext'
              : '$dlDir/$stem ($n)$ext';
        }
        final exported = await session
            .exportLapsedManifestToPathAndMountOobRecovery(
              targetPath: candidatePath,
              overwrite: false,
            );
        return exported.savedPath;
      }
      handleId = opened?['handleId'] as int?;
      if (handleId == null) {
        throw StateError(
          'iOS export bridge did not return a valid write stream handle',
        );
      }
      manifestBytes = await session.exportLapsedManifestAndMountOobRecovery();
      await channel.invokeMethod<int>(
        'writeExportStreamChunk',
        <String, Object?>{'handleId': handleId, 'bytes': manifestBytes},
      );
      final completed = handleId;
      handleId = null;
      final savedName = await channel.invokeMethod<String>(
        'finishAndPresentExportStream',
        <String, Object?>{'handleId': completed},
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
      if (manifestBytes != null) {
        manifestBytes.fillRange(0, manifestBytes.length, 0);
      }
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
}
