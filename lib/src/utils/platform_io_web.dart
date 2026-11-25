import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';
import 's3nomi_error_formatter.dart';
import 'web_runtime_config.dart';
import 'zip_stream_writer.dart';

/// 8 MiB streaming frame size matching `STREAM_CHUNK_PLAIN_LEN` (`1 << 23`).
const int kWebStreamChunkBytes = 8 * 1024 * 1024;

/// 1 GiB tab-memory safety cap for the `Blob` download fallback on browsers without
/// `showSaveFilePicker` (`FileSystemWritableFileStream` has no tab-memory ceiling).
const int kMaxWebBlobDownloadBytes = 1024 * 1024 * 1024;

/// Streaming-friendly download observer used exclusively by `integration_test/` (`null` in production).
class WebDownloadObserver {
  final void Function(String fileName, int chunkIndex, Uint8List chunkBytes)?
  onDownloadChunk;
  final void Function(String fileName, int totalBytes, String blake3Hex)?
  onDownloadComplete;

  const WebDownloadObserver({this.onDownloadChunk, this.onDownloadComplete});
}

class WebFolderFileEntry {
  final String key;
  final String relPath;
  final int expectedSizeBytes;

  const WebFolderFileEntry({
    required this.key,
    required this.relPath,
    required this.expectedSizeBytes,
  });
}

class WebFolderDownloadResult {
  final String destinationLabel;
  final int downloadedFiles;
  final int failedFiles;
  final String? lastError;
  final S3nomiErrorCode? lastErrorCode;
  final bool usedZipArchive;

  const WebFolderDownloadResult({
    required this.destinationLabel,
    required this.downloadedFiles,
    required this.failedFiles,
    this.lastError,
    this.lastErrorCode,
    required this.usedZipArchive,
  });
}

class WebUploadFileSliceSource {
  final String relPath;
  final int sizeBytes;
  final Future<int> Function() getLength;
  final Stream<List<int>> Function([int? start, int? end]) openRead;

  const WebUploadFileSliceSource({
    required this.relPath,
    required this.sizeBytes,
    required this.getLength,
    required this.openRead,
  });
}

class WebPickedDirectoryForUpload {
  final String folderName;
  final List<WebUploadFileSliceSource> files;
  final List<String> emptyDirs;

  const WebPickedDirectoryForUpload({
    required this.folderName,
    required this.files,
    required this.emptyDirs,
  });
}

WebDownloadObserver? _debugWebDownloadObserver;

/// Registers or clears (`null`) a test-only download observer and bridges it to
/// `globalThis.__s3nomiTestDownloadHook` so both Dart streaming downloads and
/// WASM-direct `trigger_wasm_browser_download` saves are observable in Chrome tests
/// with zero in-memory buffer retention in production.
@visibleForTesting
void setDebugWebDownloadObserver(WebDownloadObserver? observer) {
  _debugWebDownloadObserver = observer;
  if (observer == null) {
    globalContext.delete('__s3nomiTestDownloadHook'.toJS);
  } else {
    globalContext.setProperty(
      '__s3nomiTestDownloadHook'.toJS,
      ((
            JSString targetPath,
            JSNumber chunkIndex,
            JSUint8Array chunkBytes,
            JSBoolean isComplete,
            JSNumber totalBytes,
            JSString blake3Hex,
          ) {
            final active = _debugWebDownloadObserver;
            if (active == null) return;
            final pathStr = targetPath.toDart;
            final copy = Uint8List.fromList(chunkBytes.toDart);
            try {
              active.onDownloadChunk?.call(pathStr, chunkIndex.toDartInt, copy);
            } finally {
              copy.fillRange(0, copy.length, 0);
            }
            if (isComplete.toDart) {
              active.onDownloadComplete?.call(
                pathStr,
                totalBytes.toDartInt,
                blake3Hex.toDart,
              );
            }
          })
          .toJS,
    );
  }
}

/// Resolves bounded concurrent Web transfer workers (`2` on mobile/iPadOS/low-memory Web,
/// `4` on desktop Web), matching the Rust WASM `WorkerPool` cap in `rust/src/api/mod.rs`.
@visibleForTesting
Future<String?> debugVerifyWebFileSystemAccessMocks(
  S3NomiSession session,
) async {
  final prevSavePicker = globalContext.getProperty<JSAny?>(
    'showSaveFilePicker'.toJS,
  );
  final prevDirPicker = globalContext.getProperty<JSAny?>(
    'showDirectoryPicker'.toJS,
  );
  final prevOpenPicker = globalContext.getProperty<JSAny?>(
    'showOpenFilePicker'.toJS,
  );
  final prevAllow = globalContext.getProperty<JSAny?>(
    '__s3nomiAllowPickerInWebDriver'.toJS,
  );

  try {
    globalContext.setProperty('__s3nomiAllowPickerInWebDriver'.toJS, true.toJS);

    // 1. Verify 29.17: showSaveFilePicker AbortError returns null BEFORE fetching Chunk 0
    final domExCtor = globalContext.getProperty<JSFunction>(
      'DOMException'.toJS,
    );
    globalContext.setProperty(
      'showSaveFilePicker'.toJS,
      (([JSAny? _]) {
        return Future<JSObject>.error(
          domExCtor.callAsConstructor<JSObject>(
            'The user aborted a request.'.toJS,
            'AbortError'.toJS,
          ),
        ).toJS;
      }).toJS,
    );
    final cancelResult = await streamDownloadObjectOnWeb(
      session: session,
      key: 'non_existent_key_must_not_be_fetched_on_cancel.bin',
      targetPathOrName: 'cancel_test.bin',
      allowFilePicker: true,
    );
    if (cancelResult != null) {
      return 'Expected null on showSaveFilePicker AbortError, got $cancelResult';
    }

    // 2. Verify 29.3 #4: showDirectoryPicker nested hierarchy, conflict detection & streaming writes
    final writtenFiles = <String, BytesBuilder>{};
    final createdDirs = <String>{};

    JSObject makeFakeDirHandle(String dirPath, String name) {
      final dirObj = JSObject();
      dirObj.setProperty('kind'.toJS, 'directory'.toJS);
      dirObj.setProperty('name'.toJS, name.toJS);
      dirObj.setProperty(
        'getDirectoryHandle'.toJS,
        ((JSString childNameJs, [JSObject? opts]) {
          final childName = childNameJs.toDart;
          final create =
              opts?.getProperty<JSBoolean?>('create'.toJS)?.toDart ?? false;
          final childPath = dirPath.isEmpty ? childName : '$dirPath/$childName';
          if (!createdDirs.contains(childPath)) {
            if (!create) {
              return Future<JSObject>.error(
                domExCtor.callAsConstructor<JSObject>(
                  'Directory not found'.toJS,
                  'NotFoundError'.toJS,
                ),
              ).toJS;
            }
            createdDirs.add(childPath);
          }
          return Future<JSObject>.value(makeFakeDirHandle(childPath, childName))
              .toJS;
        }).toJS,
      );
      dirObj.setProperty(
        'getFileHandle'.toJS,
        ((JSString fileNameJs, [JSObject? opts]) {
          final fName = fileNameJs.toDart;
          final create =
              opts?.getProperty<JSBoolean?>('create'.toJS)?.toDart ?? false;
          final filePath = dirPath.isEmpty ? fName : '$dirPath/$fName';
          if (!writtenFiles.containsKey(filePath) && !create) {
            return Future<JSObject>.error(
              domExCtor.callAsConstructor<JSObject>(
                'File not found'.toJS,
                'NotFoundError'.toJS,
              ),
            ).toJS;
          }
          final fileHandle = JSObject();
          fileHandle.setProperty('kind'.toJS, 'file'.toJS);
          fileHandle.setProperty('name'.toJS, fName.toJS);
          fileHandle.setProperty(
            'createWritable'.toJS,
            (([JSAny? _]) {
              final staging = BytesBuilder(copy: false);
              final writable = JSObject();
              writable.setProperty(
                'write'.toJS,
                ((JSUint8Array chunk) {
                  staging.add(Uint8List.fromList(chunk.toDart));
                  return Future<JSAny?>.value(null).toJS;
                }).toJS,
              );
              writable.setProperty(
                'close'.toJS,
                (() {
                  writtenFiles[filePath] = staging;
                  return Future<JSAny?>.value(null).toJS;
                }).toJS,
              );
              writable.setProperty(
                'abort'.toJS,
                (([JSAny? _]) => Future<JSAny?>.value(null).toJS).toJS,
              );
              return Future<JSObject>.value(writable).toJS;
            }).toJS,
          );
          return Future<JSObject>.value(fileHandle).toJS;
        }).toJS,
      );
      return dirObj;
    }

    // Seed an existing file to verify conflict prompt firing
    createdDirs.add('web_zip_bundle');
    writtenFiles['web_zip_bundle/alpha.txt'] = BytesBuilder()
      ..add('stale'.codeUnits);

    globalContext.setProperty(
      'showDirectoryPicker'.toJS,
      (([JSAny? _]) {
        return Future<JSObject>.value(makeFakeDirHandle('', 'MockWorkspace'))
            .toJS;
      }).toJS,
    );

    int seenConflicts = 0;
    final fsaOutcome = await downloadFolderOnWeb(
      session: session,
      folderDirName: 'web_zip_bundle',
      files: const <WebFolderFileEntry>[
        WebFolderFileEntry(
          key: 'web_zip_bundle/alpha.txt',
          relPath: 'alpha.txt',
          expectedSizeBytes: 24,
        ),
        WebFolderFileEntry(
          key: 'web_zip_bundle/sub/beta.txt',
          relPath: 'sub/beta.txt',
          expectedSizeBytes: 21,
        ),
      ],
      emptySubdirs: const <String>['empty_sub/'],
      maxWorkers: 2,
      confirmOverwrite: (count, _) async {
        seenConflicts = count;
        return true;
      },
      onProgress: (_, _, _) {},
      shouldAbort: () => false,
    );

    if (fsaOutcome == null || fsaOutcome.usedZipArchive) {
      return 'Expected File System Access directory outcome, got $fsaOutcome';
    }
    if (fsaOutcome.failedFiles != 0 || fsaOutcome.downloadedFiles != 2) {
      return 'FSA worker failed (${fsaOutcome.failedFiles} failed, ${fsaOutcome.downloadedFiles} ok): ${fsaOutcome.lastError}';
    }
    if (seenConflicts != 1) {
      return 'Expected 1 conflict for existing alpha.txt, got $seenConflicts';
    }
    if (!createdDirs.contains('web_zip_bundle/empty_sub')) {
      return 'Expected empty subdirectory web_zip_bundle/empty_sub to be created';
    }
    final alphaStr = utf8.decode(
      writtenFiles['web_zip_bundle/alpha.txt']?.toBytes() ?? const <int>[],
    );
    final betaStr = utf8.decode(
      writtenFiles['web_zip_bundle/sub/beta.txt']?.toBytes() ?? const <int>[],
    );
    if (alphaStr != 'Alpha nested file on Web' ||
        betaStr != 'Deep beta file on Web') {
      return 'Decoded FSA file mismatch: alpha="$alphaStr", beta="$betaStr"';
    }

    // 3. Verify 29.23 / 29.66: showOpenFilePicker AbortError -> null & zero-preload Blob.slice file picking
    globalContext.setProperty(
      'showOpenFilePicker'.toJS,
      (([JSAny? _]) {
        return Future<JSArray<JSAny?>>.error(
          domExCtor.callAsConstructor<JSObject>(
            'The user aborted a request.'.toJS,
            'AbortError'.toJS,
          ),
        ).toJS;
      }).toJS,
    );
    final openCancel = await pickFilesForUploadOnWeb(allowMultiple: false);
    if (openCancel != null) {
      return 'Expected null on showOpenFilePicker AbortError, got $openCancel';
    }

    final blobCtor = globalContext.getProperty<JSFunction>('Blob'.toJS);
    final sampleBytes = Uint8List.fromList(
      utf8.encode('Zero-preload Payload Studio Web file'),
    );
    final fakeBlob = blobCtor.callAsConstructor<JSObject>(
      <JSAny?>[sampleBytes.toJS].toJS,
    );
    fakeBlob.setProperty('name'.toJS, 'studio_web.txt'.toJS);
    final fakeHandle = JSObject()
      ..setProperty('kind'.toJS, 'file'.toJS)
      ..setProperty('name'.toJS, 'studio_web.txt'.toJS)
      ..setProperty(
        'getFile'.toJS,
        (() => Future<JSObject>.value(fakeBlob).toJS).toJS,
      );
    globalContext.setProperty(
      'showOpenFilePicker'.toJS,
      (([JSAny? _]) {
        return Future<JSArray<JSAny?>>.value(<JSAny?>[fakeHandle].toJS).toJS;
      }).toJS,
    );
    final pickedWeb = await pickFilesForUploadOnWeb(allowMultiple: false);
    if (pickedWeb == null ||
        pickedWeb.length != 1 ||
        pickedWeb.single.relPath != 'studio_web.txt' ||
        pickedWeb.single.sizeBytes != sampleBytes.length) {
      return 'Unexpected pickFilesForUploadOnWeb metadata: $pickedWeb';
    }
    final slicedOut = BytesBuilder(copy: false);
    await for (final chunk in pickedWeb.single.openRead(0, 12)) {
      slicedOut.add(chunk);
    }
    if (utf8.decode(slicedOut.takeBytes()) != 'Zero-preload') {
      return 'pickFilesForUploadOnWeb Blob.slice returned unexpected bytes';
    }

    return null;
  } finally {
    if (prevSavePicker == null) {
      globalContext.delete('showSaveFilePicker'.toJS);
    } else {
      globalContext.setProperty('showSaveFilePicker'.toJS, prevSavePicker);
    }
    if (prevDirPicker == null) {
      globalContext.delete('showDirectoryPicker'.toJS);
    } else {
      globalContext.setProperty('showDirectoryPicker'.toJS, prevDirPicker);
    }
    if (prevOpenPicker == null) {
      globalContext.delete('showOpenFilePicker'.toJS);
    } else {
      globalContext.setProperty('showOpenFilePicker'.toJS, prevOpenPicker);
    }
    if (prevAllow == null) {
      globalContext.delete('__s3nomiAllowPickerInWebDriver'.toJS);
    } else {
      globalContext.setProperty(
        '__s3nomiAllowPickerInWebDriver'.toJS,
        prevAllow,
      );
    }
  }
}

int getEffectiveWebTransferWorkers() {
  try {
    final nav = globalContext.getProperty<JSObject?>('navigator'.toJS);
    if (nav == null) return 4;
    final ua = nav.getProperty<JSString?>('userAgent'.toJS)?.toDart ?? '';
    final hcRaw = nav.getProperty<JSAny?>('hardwareConcurrency'.toJS);
    final hc = (hcRaw != null && hcRaw.isA<JSNumber>())
        ? (hcRaw as JSNumber).toDartDouble.toInt()
        : null;
    final dmRaw = nav.getProperty<JSAny?>('deviceMemory'.toJS);
    final dm = (dmRaw != null && dmRaw.isA<JSNumber>())
        ? (dmRaw as JSNumber).toDartDouble
        : null;
    final tpRaw = nav.getProperty<JSAny?>('maxTouchPoints'.toJS);
    final tp = (tpRaw != null && tpRaw.isA<JSNumber>())
        ? (tpRaw as JSNumber).toDartDouble.toInt()
        : 0;
    return resolveRecommendedWebWorkerCount(
      userAgent: ua,
      hardwareConcurrency: hc,
      deviceMemoryGb: dm,
      maxTouchPoints: tp,
    );
  } catch (_) {
    return 4;
  }
}

/// Virtual staging filesystem used strictly for explicit `writeLocalFile*` /
/// test staging on Web (never populated by browser downloads).
final Map<String, Uint8List> _webStagedFiles = <String, Uint8List>{};
final Set<String> _webStagedDirectories = <String>{};

String _normalizeWebPath(String path) {
  if (path.trim().isEmpty) return '';
  var norm = path.replaceAll(r'\', '/');
  while (norm.contains('//')) {
    norm = norm.replaceAll('//', '/');
  }
  while (norm.length > 1 && norm.endsWith('/')) {
    norm = norm.substring(0, norm.length - 1);
  }
  return norm;
}

BigInt toPlatformInt64(int value) => BigInt.from(value);

bool isFlutterTestEnvironment() => false;

void logStderr(String message) {}

void registerProcessSignalHandlers(void Function() onShutdown) {}

String _sanitizeDownloadFileName(String pathOrKey) {
  final segs = pathOrKey
      .split(RegExp(r'[/\\]'))
      .where((s) => s.isNotEmpty && s != '.' && s != '..')
      .toList();
  final raw = segs.isNotEmpty ? segs.last : 'download.bin';
  final cleaned = raw.replaceAll(RegExp(r'[\x00-\x1f<>:"|?*]'), '_');
  return cleaned.trim().isEmpty ? 'download.bin' : cleaned;
}

String _sanitizeSegmentName(String segment, {String fallback = 'folder'}) {
  final cleaned = segment
      .replaceAll(RegExp(r'[\x00-\x1f<>:"|?*\\/]'), '_')
      .trim();
  if (cleaned.isEmpty || cleaned == '.' || cleaned == '..') {
    return fallback;
  }
  return cleaned;
}

bool _triggerAnchorDownloadFromParts(String safeName, JSArray<JSAny?> parts) {
  final doc = globalContext.getProperty<JSObject?>('document'.toJS);
  if (doc == null) return false;
  final opts = JSObject();
  opts.setProperty('type'.toJS, 'application/octet-stream'.toJS);
  final blobCtor = globalContext.getProperty<JSFunction?>('Blob'.toJS);
  if (blobCtor == null) return false;
  final blob = blobCtor.callAsConstructor<JSObject>(parts, opts);
  final urlObj = globalContext.getProperty<JSObject?>('URL'.toJS);
  if (urlObj == null) return false;
  final objectUrl = urlObj.callMethod<JSString>('createObjectURL'.toJS, blob);
  try {
    final anchor = doc.callMethod<JSObject>('createElement'.toJS, 'a'.toJS);
    anchor.setProperty('href'.toJS, objectUrl);
    anchor.setProperty('download'.toJS, safeName.toJS);
    final body = doc.getProperty<JSObject?>('body'.toJS);
    if (body != null) {
      body.callMethod<JSAny?>('appendChild'.toJS, anchor);
    }
    anchor.callMethod<JSAny?>('click'.toJS);
    if (body != null) {
      body.callMethod<JSAny?>('removeChild'.toJS, anchor);
    }
  } catch (_) {
    try {
      urlObj.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
    } catch (_) {}
    return false;
  }

  Future<void>.delayed(const Duration(seconds: 30), () {
    try {
      urlObj.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
    } catch (_) {}
  });
  return true;
}

/// Triggers a browser file download via `Blob` + `URL.createObjectURL` + `<a download>`,
/// zeroizes `bytes` immediately, and retains ZERO duplicate in-memory copies in production.
bool triggerBrowserDownload(String fileName, Uint8List bytes) {
  try {
    final safeName = _sanitizeDownloadFileName(fileName);
    final jsBytes = Uint8List.fromList(bytes).toJS;
    final parts = <JSAny?>[jsBytes].toJS;
    if (!_triggerAnchorDownloadFromParts(safeName, parts)) {
      return false;
    }

    final observer = _debugWebDownloadObserver;
    if (observer != null) {
      final p = S3NomiPayload(data: bytes);
      final String digest;
      try {
        digest = p.blake3Digest();
      } finally {
        p.dispose();
      }
      observer.onDownloadChunk?.call(fileName, 0, bytes);
      observer.onDownloadComplete?.call(fileName, bytes.length, digest);
    }
    return true;
  } catch (_) {
    return false;
  } finally {
    bytes.fillRange(0, bytes.length, 0);
  }
}

bool _isAutomatedWebDriver() {
  try {
    final allowOverride = globalContext.getProperty<JSAny?>(
      '__s3nomiAllowPickerInWebDriver'.toJS,
    );
    if (allowOverride != null &&
        allowOverride.isA<JSBoolean>() &&
        (allowOverride as JSBoolean).toDart) {
      return false;
    }
    final nav = globalContext.getProperty<JSObject?>('navigator'.toJS);
    if (nav == null) return false;
    final wd = nav.getProperty<JSAny?>('webdriver'.toJS);
    return wd != null && wd.isA<JSBoolean>() && (wd as JSBoolean).toDart;
  } catch (_) {
    return false;
  }
}

WebPickerFailureKind _classifyJsPickerException(Object error) {
  String? name;
  String msg = error.toString();
  try {
    final jsVal = error.jsify();
    if (jsVal != null && jsVal.isA<JSObject>()) {
      final obj = jsVal as JSObject;
      name = obj.getProperty<JSString?>('name'.toJS)?.toDart;
      final jsMsg = obj.getProperty<JSString?>('message'.toJS)?.toDart;
      if (jsMsg != null && jsMsg.isNotEmpty) {
        msg = jsMsg;
      }
    }
  } catch (_) {}
  return classifyWebPickerFailure(errorName: name, errorMessage: msg);
}

bool _canUseInteractiveFileSystemAccess(String pickerPropertyName) {
  if (_isAutomatedWebDriver()) return false;
  final allowWithObserver = globalContext.getProperty<JSAny?>(
    '__s3nomiAllowPickerInWebDriver'.toJS,
  );
  final observerBypassed =
      allowWithObserver != null &&
      allowWithObserver.isA<JSBoolean>() &&
      (allowWithObserver as JSBoolean).toDart;
  if (_debugWebDownloadObserver != null && !observerBypassed) {
    return false;
  }
  final fn = globalContext.getProperty<JSAny?>(pickerPropertyName.toJS);
  return fn != null && fn.isA<JSFunction>();
}

/// Streams a remote S3 object in authenticated 8 MiB HTTP `Range` (`If-Match`) frames on Web.
///
/// - Prompts `window.showSaveFilePicker()` **immediately** while transient user activation is
///   active (before `beginStreamingDownload` fetches Chunk 0), returning `null` cleanly if the
///   user cancels (`AbortError`) so no false error snackbar is shown and zero bandwidth is wasted.
/// - Falls back seamlessly to a multi-part `Blob` download capped at `kMaxWebBlobDownloadBytes`
///   (`1 GiB`) when `showSaveFilePicker` is unavailable or blocked by browser policy.
Future<String?> streamDownloadObjectOnWeb({
  required S3NomiSession session,
  required String key,
  required String targetPathOrName,
  String? bucket,
  bool allowFilePicker = false,
}) async {
  final safeName = _sanitizeDownloadFileName(targetPathOrName);

  JSObject? pickedFileHandle;
  String effectiveSavedName = safeName;
  if (allowFilePicker &&
      _canUseInteractiveFileSystemAccess('showSaveFilePicker')) {
    if (!session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    final pickerFn = globalContext.getProperty<JSFunction>(
      'showSaveFilePicker'.toJS,
    );
    final opts = JSObject()..setProperty('suggestedName'.toJS, safeName.toJS);
    try {
      final fileHandlePromise =
          pickerFn.callAsFunction(globalContext, opts)! as JSPromise<JSObject>;
      pickedFileHandle = await fileHandlePromise.toDart;
      final pickedName = pickedFileHandle
          .getProperty<JSString?>('name'.toJS)
          ?.toDart;
      if (pickedName != null && pickedName.trim().isNotEmpty) {
        effectiveSavedName = pickedName.trim();
      }
    } catch (pickerErr) {
      final kind = _classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
      pickedFileHandle = null;
    }
  }

  if (pickedFileHandle != null) {
    final writablePromise = pickedFileHandle.callMethod<JSPromise<JSObject>>(
      'createWritable'.toJS,
    );
    final writable = await writablePromise.toDart;
    StreamingDownloadSession? dl;
    int chunkIdx = 0;
    int writtenBytes = 0;
    try {
      dl = await session.beginStreamingDownload(key: key, bucket: bucket);
      while (true) {
        final chunk = await session.readNextStreamingDownloadChunk(
          download: dl,
        );
        if (chunk == null) break;
        try {
          final jsChunk = Uint8List.fromList(chunk).toJS;
          final writePromise = writable.callMethod<JSPromise<JSAny?>>(
            'write'.toJS,
            jsChunk,
          );
          await writePromise.toDart;
          _debugWebDownloadObserver?.onDownloadChunk?.call(
            targetPathOrName,
            chunkIdx,
            chunk,
          );
          writtenBytes += chunk.length;
          chunkIdx++;
        } finally {
          chunk.fillRange(0, chunk.length, 0);
        }
      }
      final closePromise = writable.callMethod<JSPromise<JSAny?>>('close'.toJS);
      await closePromise.toDart;
      _debugWebDownloadObserver?.onDownloadComplete?.call(
        targetPathOrName,
        writtenBytes,
        dl.blake3Hex(),
      );
      return effectiveSavedName;
    } catch (e) {
      try {
        final abortPromise = writable.callMethod<JSPromise<JSAny?>>(
          'abort'.toJS,
        );
        await abortPromise.toDart;
      } catch (_) {}
      try {
        final removeFn = pickedFileHandle.getProperty<JSAny?>('remove'.toJS);
        if (removeFn != null && removeFn.isA<JSFunction>()) {
          final rmPromise = pickedFileHandle.callMethod<JSPromise<JSAny?>>(
            'remove'.toJS,
          );
          await rmPromise.toDart;
        }
      } catch (_) {}
      rethrow;
    } finally {
      dl?.dispose();
    }
  }

  final dl = await session.beginStreamingDownload(key: key, bucket: bucket);
  try {
    final totalPlain = dl.totalPlaintextBytes().toInt();
    if (totalPlain > kMaxWebBlobDownloadBytes) {
      throw S3nomiError(
        code: S3nomiErrorCode.objectTooLargeForBuffer,
        message:
            'Browser Blob download size ($totalPlain bytes) exceeds 1 GiB tab-memory safety limit; '
            'use a Chromium browser supporting File System Access or the native desktop client.',
      );
    }

    final parts = <JSAny?>[].toJS;
    int chunkIdx = 0;
    int totalWritten = 0;
    while (true) {
      final chunk = await session.readNextStreamingDownloadChunk(download: dl);
      if (chunk == null) break;
      try {
        if (chunk.isNotEmpty) {
          final jsChunk = Uint8List.fromList(chunk).toJS;
          parts.add(jsChunk);
        }
        _debugWebDownloadObserver?.onDownloadChunk?.call(
          targetPathOrName,
          chunkIdx,
          chunk,
        );
        totalWritten += chunk.length;
        chunkIdx++;
      } finally {
        chunk.fillRange(0, chunk.length, 0);
      }
    }

    if (!_triggerAnchorDownloadFromParts(safeName, parts)) {
      throw StateError('Browser download failed for $safeName');
    }
    _debugWebDownloadObserver?.onDownloadComplete?.call(
      targetPathOrName,
      totalWritten,
      dl.blake3Hex(),
    );
    return targetPathOrName.contains('/')
        ? targetPathOrName
        : 'Downloads/$safeName';
  } finally {
    dl.dispose();
  }
}

Future<JSObject?> _getSubdirectoryHandle(
  JSObject parentDir,
  String rawSegment, {
  required bool create,
}) async {
  final safeSeg = _sanitizeSegmentName(rawSegment, fallback: 'folder');
  final opts = JSObject()..setProperty('create'.toJS, create.toJS);
  try {
    final p = parentDir.callMethod<JSPromise<JSObject>>(
      'getDirectoryHandle'.toJS,
      safeSeg.toJS,
      opts,
    );
    return await p.toDart;
  } catch (_) {
    if (!create) return null;
    rethrow;
  }
}

Future<bool> _directoryTreeFileExists(
  JSObject baseFolderHandle,
  String relPath,
) async {
  final segs = relPath
      .replaceAll(r'\', '/')
      .split('/')
      .where((s) => s.isNotEmpty && s != '.' && s != '..')
      .toList();
  if (segs.isEmpty) return false;
  JSObject currentDir = baseFolderHandle;
  for (int i = 0; i < segs.length - 1; i++) {
    final nextDir = await _getSubdirectoryHandle(
      currentDir,
      segs[i],
      create: false,
    );
    if (nextDir == null) return false;
    currentDir = nextDir;
  }
  final leaf = _sanitizeDownloadFileName(segs.last);
  final opts = JSObject()..setProperty('create'.toJS, false.toJS);
  try {
    final p = currentDir.callMethod<JSPromise<JSObject>>(
      'getFileHandle'.toJS,
      leaf.toJS,
      opts,
    );
    await p.toDart;
    return true;
  } catch (_) {
    return false;
  }
}

Future<JSObject> _ensureNestedParentDir(
  JSObject baseFolderHandle,
  List<String> dirSegments,
) async {
  JSObject current = baseFolderHandle;
  for (final seg in dirSegments) {
    final next = await _getSubdirectoryHandle(current, seg, create: true);
    current = next!;
  }
  return current;
}

/// Downloads an S3 folder hierarchy on Web without per-file `<a download>` popup storms:
///
/// 1. **Chromium File System Access (`window.showDirectoryPicker`):** Prompts immediately while
///    transient user activation is active, writes nested subdirectories and empty folders into
///    `<pickedDir>/<folderDirName>/...` with conflict detection, and streams 8 MiB authenticated
///    chunks directly to disk (`null` return on user cancel).
/// 2. **Single Streaming `.zip` Fallback (Safari, Mobile Safari, Firefox, or WebDriver):**
///    Streams all files and empty subdirectories into a single `<folderDirName>.zip` archive
///    preserving full nested paths (`showSaveFilePicker` stream if available, or 1 GiB-capped
///    single `Blob` download).
Future<WebFolderDownloadResult?> downloadFolderOnWeb({
  required S3NomiSession session,
  required String folderDirName,
  required List<WebFolderFileEntry> files,
  required List<String> emptySubdirs,
  required int maxWorkers,
  required Future<bool> Function(int conflictCount, String targetPreviewPath)
  confirmOverwrite,
  required void Function(
    String? currentFileName,
    int completedFiles,
    int failedFiles,
  )
  onProgress,
  required bool Function() shouldAbort,
  String? bucket,
}) async {
  final safeFolderName = _sanitizeSegmentName(
    folderDirName,
    fallback: 'downloaded_folder',
  );

  JSObject? pickedRootDirHandle;
  if (_canUseInteractiveFileSystemAccess('showDirectoryPicker')) {
    if (files.isNotEmpty && !session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    final dirPickerFn = globalContext.getProperty<JSFunction>(
      'showDirectoryPicker'.toJS,
    );
    final opts = JSObject()..setProperty('mode'.toJS, 'readwrite'.toJS);
    try {
      final dirPromise =
          dirPickerFn.callAsFunction(globalContext, opts)!
              as JSPromise<JSObject>;
      pickedRootDirHandle = await dirPromise.toDart;
    } catch (pickerErr) {
      final kind = _classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
      pickedRootDirHandle = null;
    }
  }

  if (pickedRootDirHandle != null) {
    final parentName =
        pickedRootDirHandle.getProperty<JSString?>('name'.toJS)?.toDart ??
        'Selected Folder';
    final previewPath = '$parentName/$safeFolderName';
    final existingBaseDir = await _getSubdirectoryHandle(
      pickedRootDirHandle,
      safeFolderName,
      create: false,
    );
    if (existingBaseDir != null && files.isNotEmpty) {
      int conflictCount = 0;
      for (final f in files) {
        if (shouldAbort()) return null;
        if (await _directoryTreeFileExists(existingBaseDir, f.relPath)) {
          conflictCount++;
        }
      }
      if (conflictCount > 0) {
        final confirmed = await confirmOverwrite(conflictCount, previewPath);
        if (!confirmed || shouldAbort()) {
          return null;
        }
      }
    }

    final targetFolderHandle = (await _getSubdirectoryHandle(
      pickedRootDirHandle,
      safeFolderName,
      create: true,
    ))!;

    for (final emptyRel in emptySubdirs) {
      if (shouldAbort()) return null;
      final dirSegs = emptyRel
          .replaceAll(r'\', '/')
          .split('/')
          .where((s) => s.isNotEmpty && s != '.' && s != '..')
          .toList();
      if (dirSegs.isNotEmpty) {
        await _ensureNestedParentDir(targetFolderHandle, dirSegs);
      }
    }

    if (files.isEmpty) {
      return WebFolderDownloadResult(
        destinationLabel: previewPath,
        downloadedFiles: 0,
        failedFiles: 0,
        usedZipArchive: false,
      );
    }

    int downloadedFiles = 0;
    int failedFiles = 0;
    String? lastError;
    S3nomiErrorCode? lastErrorCode;

    final effectiveCap = maxWorkers.clamp(1, getEffectiveWebTransferWorkers());
    final desiredWorkers = files.length.clamp(1, effectiveCap);
    final acquiredSlots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
      desiredWorkers,
      shouldAbort: shouldAbort,
    );
    if (acquiredSlots <= 0 || shouldAbort()) {
      if (acquiredSlots > 0) {
        TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots);
      }
      return null;
    }
    final workerCount = acquiredSlots.clamp(1, desiredWorkers);
    if (acquiredSlots > workerCount) {
      TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots - workerCount);
    }

    int nextIdx = 0;
    Future<void> runFsaWorker() async {
      try {
        while (!shouldAbort()) {
          final idx = nextIdx++;
          if (idx >= files.length) break;
          final entry = files[idx];
          final segs = entry.relPath
              .replaceAll(r'\', '/')
              .split('/')
              .where((s) => s.isNotEmpty && s != '.' && s != '..')
              .toList();
          if (segs.isEmpty) continue;
          final leafName = _sanitizeDownloadFileName(segs.last);
          onProgress(leafName, downloadedFiles, failedFiles);

          JSObject? parentDir;
          JSObject? writable;
          bool existedBefore = false;
          StreamingDownloadSession? dl;
          try {
            parentDir = await _ensureNestedParentDir(
              targetFolderHandle,
              segs.sublist(0, segs.length - 1),
            );
            try {
              final probeOpts = JSObject()
                ..setProperty('create'.toJS, false.toJS);
              await parentDir
                  .callMethod<JSPromise<JSObject>>(
                    'getFileHandle'.toJS,
                    leafName.toJS,
                    probeOpts,
                  )
                  .toDart;
              existedBefore = true;
            } catch (_) {
              existedBefore = false;
            }

            final createOpts = JSObject()
              ..setProperty('create'.toJS, true.toJS);
            final fileHandle = await parentDir
                .callMethod<JSPromise<JSObject>>(
                  'getFileHandle'.toJS,
                  leafName.toJS,
                  createOpts,
                )
                .toDart;
            writable = await fileHandle
                .callMethod<JSPromise<JSObject>>('createWritable'.toJS)
                .toDart;

            dl = await session.beginStreamingDownload(
              key: entry.key,
              bucket: bucket,
            );
            int chunkIdx = 0;
            int written = 0;
            while (true) {
              if (shouldAbort()) {
                throw const TransferCancelledException();
              }
              final chunk = await session.readNextStreamingDownloadChunk(
                download: dl,
              );
              if (chunk == null) break;
              try {
                final jsChunk = Uint8List.fromList(chunk).toJS;
                await writable
                    .callMethod<JSPromise<JSAny?>>('write'.toJS, jsChunk)
                    .toDart;
                _debugWebDownloadObserver?.onDownloadChunk?.call(
                  '$safeFolderName/${entry.relPath}',
                  chunkIdx,
                  chunk,
                );
                written += chunk.length;
                chunkIdx++;
              } finally {
                chunk.fillRange(0, chunk.length, 0);
              }
            }
            await writable.callMethod<JSPromise<JSAny?>>('close'.toJS).toDart;
            writable = null;
            _debugWebDownloadObserver?.onDownloadComplete?.call(
              '$safeFolderName/${entry.relPath}',
              written,
              dl.blake3Hex(),
            );
            downloadedFiles++;
          } catch (e) {
            if (writable != null) {
              try {
                await writable
                    .callMethod<JSPromise<JSAny?>>('abort'.toJS)
                    .toDart;
              } catch (_) {}
            }
            if (!existedBefore && parentDir != null) {
              try {
                await parentDir
                    .callMethod<JSPromise<JSAny?>>(
                      'removeEntry'.toJS,
                      leafName.toJS,
                    )
                    .toDart;
              } catch (_) {}
            }
            if (shouldAbort()) break;
            failedFiles++;
            lastError = S3nomiErrorFormatter.cleanMessage(e);
            lastErrorCode = S3nomiErrorFormatter.codeOf(e);
          } finally {
            dl?.dispose();
          }
          onProgress(leafName, downloadedFiles, failedFiles);
        }
      } finally {
        TransferWorkerPoolLimiter.releaseWorkerSlots(1);
      }
    }

    await Future.wait(
      List<Future<void>>.generate(workerCount, (_) => runFsaWorker()),
    );

    if (shouldAbort()) return null;
    return WebFolderDownloadResult(
      destinationLabel: previewPath,
      downloadedFiles: downloadedFiles,
      failedFiles: failedFiles,
      lastError: lastError,
      lastErrorCode: lastErrorCode,
      usedZipArchive: false,
    );
  }

  // Fallback Mode: Stream a single `<folderDirName>.zip` archive preserving nested paths.
  final zipFileName = '$safeFolderName.zip';
  JSObject? zipSaveHandle;
  String savedZipLabel = 'Downloads/$zipFileName';
  if (_canUseInteractiveFileSystemAccess('showSaveFilePicker')) {
    if (files.isNotEmpty && !session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    final savePickerFn = globalContext.getProperty<JSFunction>(
      'showSaveFilePicker'.toJS,
    );
    final opts = JSObject()
      ..setProperty('suggestedName'.toJS, zipFileName.toJS);
    try {
      final p =
          savePickerFn.callAsFunction(globalContext, opts)!
              as JSPromise<JSObject>;
      zipSaveHandle = await p.toDart;
      final chosenName = zipSaveHandle
          .getProperty<JSString?>('name'.toJS)
          ?.toDart;
      if (chosenName != null && chosenName.trim().isNotEmpty) {
        savedZipLabel = chosenName.trim();
      }
    } catch (pickerErr) {
      final kind = _classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
      zipSaveHandle = null;
    }
  }

  JSObject? zipWritable;
  final zipBlobParts = <JSAny?>[].toJS;
  int zipAccumulatedBytes = 0;
  int zipObserverChunkIdx = 0;

  if (zipSaveHandle != null) {
    zipWritable = await zipSaveHandle
        .callMethod<JSPromise<JSObject>>('createWritable'.toJS)
        .toDart;
  }

  final acquiredSlot = await TransferWorkerPoolLimiter.acquireWorkerSlots(
    1,
    shouldAbort: shouldAbort,
  );
  if (acquiredSlot <= 0 || shouldAbort()) {
    if (acquiredSlot > 0) {
      TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlot);
    }
    if (zipWritable != null) {
      try {
        await zipWritable.callMethod<JSPromise<JSAny?>>('abort'.toJS).toDart;
      } catch (_) {}
    }
    return null;
  }

  int downloadedFiles = 0;
  int failedFiles = 0;
  String? lastError;
  S3nomiErrorCode? lastErrorCode;

  try {
    final zipWriter = ZipStreamWriter(
      onChunk: (Uint8List zipSegment) async {
        if (shouldAbort()) {
          throw const TransferCancelledException();
        }
        if (zipWritable != null) {
          final jsSeg = Uint8List.fromList(zipSegment).toJS;
          await zipWritable
              .callMethod<JSPromise<JSAny?>>('write'.toJS, jsSeg)
              .toDart;
        } else {
          if (zipAccumulatedBytes + zipSegment.length >
              kMaxWebBlobDownloadBytes) {
            throw const S3nomiError(
              code: S3nomiErrorCode.objectTooLargeForBuffer,
              message:
                  'Folder ZIP archive exceeds 1 GiB browser Blob memory safety limit; '
                  'use a Chromium browser supporting File System Access or the native desktop client.',
            );
          }
          zipBlobParts.add(Uint8List.fromList(zipSegment).toJS);
        }
        _debugWebDownloadObserver?.onDownloadChunk?.call(
          zipFileName,
          zipObserverChunkIdx++,
          zipSegment,
        );
        zipAccumulatedBytes += zipSegment.length;
      },
    );

    await zipWriter.addDirectory('$safeFolderName/');
    for (final emptyRel in emptySubdirs) {
      if (shouldAbort()) throw const TransferCancelledException();
      await zipWriter.addDirectory('$safeFolderName/$emptyRel');
    }

    for (final entry in files) {
      if (shouldAbort()) throw const TransferCancelledException();
      final leafName = entry.relPath.contains('/')
          ? entry.relPath.substring(entry.relPath.lastIndexOf('/') + 1)
          : entry.relPath;
      onProgress(leafName, downloadedFiles, failedFiles);

      StreamingDownloadSession? dl;
      try {
        dl = await session.beginStreamingDownload(
          key: entry.key,
          bucket: bucket,
        );
        final expectedPlain = dl.totalPlaintextBytes().toInt();
        if (zipWritable == null &&
            zipAccumulatedBytes + expectedPlain + 256 >
                kMaxWebBlobDownloadBytes) {
          throw const S3nomiError(
            code: S3nomiErrorCode.objectTooLargeForBuffer,
            message:
                'Folder ZIP archive exceeds 1 GiB browser Blob memory safety limit; '
                'use a Chromium browser supporting File System Access or the native desktop client.',
          );
        }
        await zipWriter.writeFileFromChunkReader(
          relativeFilePath: '$safeFolderName/${entry.relPath}',
          expectedUncompressedSize: expectedPlain,
          readNextChunk: () async {
            if (shouldAbort()) {
              throw const TransferCancelledException();
            }
            return await session.readNextStreamingDownloadChunk(download: dl!);
          },
        );
        downloadedFiles++;
      } catch (e) {
        if (shouldAbort()) rethrow;
        failedFiles++;
        lastError = S3nomiErrorFormatter.cleanMessage(e);
        lastErrorCode = S3nomiErrorFormatter.codeOf(e);
      } finally {
        dl?.dispose();
      }
      onProgress(leafName, downloadedFiles, failedFiles);
    }

    if (downloadedFiles > 0 || files.isEmpty) {
      await zipWriter.finish();
      if (zipWritable != null) {
        await zipWritable.callMethod<JSPromise<JSAny?>>('close'.toJS).toDart;
        zipWritable = null;
      } else {
        if (!_triggerAnchorDownloadFromParts(zipFileName, zipBlobParts)) {
          throw StateError('Browser ZIP download failed for $zipFileName');
        }
      }
      _debugWebDownloadObserver?.onDownloadComplete?.call(
        zipFileName,
        zipAccumulatedBytes,
        '',
      );
    } else if (zipWritable != null) {
      try {
        await zipWritable.callMethod<JSPromise<JSAny?>>('abort'.toJS).toDart;
      } catch (_) {}
      zipWritable = null;
    }

    return WebFolderDownloadResult(
      destinationLabel: savedZipLabel,
      downloadedFiles: downloadedFiles,
      failedFiles: failedFiles,
      lastError: lastError,
      lastErrorCode: lastErrorCode,
      usedZipArchive: true,
    );
  } catch (e) {
    if (zipWritable != null) {
      try {
        await zipWritable.callMethod<JSPromise<JSAny?>>('abort'.toJS).toDart;
      } catch (_) {}
    }
    if (shouldAbort()) return null;
    rethrow;
  } finally {
    TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlot);
  }
}

Stream<List<int>> _openJsBlobSliceStream(
  JSObject jsBlobOrFile, [
  int? start,
  int? end,
]) {
  return Stream<List<int>>.fromFuture(() async {
    final fileSize = jsBlobOrFile
        .getProperty<JSNumber>('size'.toJS)
        .toDartDouble
        .toInt();
    final sliceStart = (start ?? 0).clamp(0, fileSize);
    final sliceEnd = (end ?? fileSize).clamp(sliceStart, fileSize);
    if (sliceEnd <= sliceStart) {
      return Uint8List(0);
    }
    final sliced = jsBlobOrFile.callMethod<JSObject>(
      'slice'.toJS,
      sliceStart.toJS,
      sliceEnd.toJS,
    );
    final ab = await sliced
        .callMethod<JSPromise<JSArrayBuffer>>('arrayBuffer'.toJS)
        .toDart;
    return ab.toDart.asUint8List();
  }());
}

Future<void> _enumerateJsDirectoryHandleForUpload(
  JSObject dirHandle,
  String relPrefix,
  List<WebUploadFileSliceSource> outFiles,
  List<String> outEmptyDirs,
) async {
  final iterator = dirHandle.callMethod<JSObject>('entries'.toJS);
  int childCount = 0;
  while (true) {
    final step = await iterator
        .callMethod<JSPromise<JSObject>>('next'.toJS)
        .toDart;
    final done = step.getProperty<JSBoolean?>('done'.toJS)?.toDart ?? true;
    if (done) break;
    final pair = step.getProperty<JSArray<JSAny?>?>('value'.toJS);
    if (pair == null || pair.length < 2) continue;
    final entryName = (pair[0] as JSString).toDart.trim();
    if (entryName.isEmpty || entryName == '.' || entryName == '..') continue;
    final entryHandle = pair[1] as JSObject;
    final kind = entryHandle.getProperty<JSString?>('kind'.toJS)?.toDart ?? '';
    final childRel = relPrefix.isEmpty ? entryName : '$relPrefix/$entryName';
    childCount++;
    if (kind == 'directory') {
      await _enumerateJsDirectoryHandleForUpload(
        entryHandle,
        childRel,
        outFiles,
        outEmptyDirs,
      );
    } else if (kind == 'file') {
      final jsFile = await entryHandle
          .callMethod<JSPromise<JSObject>>('getFile'.toJS)
          .toDart;
      final size = jsFile
          .getProperty<JSNumber>('size'.toJS)
          .toDartDouble
          .toInt();
      outFiles.add(
        WebUploadFileSliceSource(
          relPath: childRel,
          sizeBytes: size,
          getLength: () async => size,
          openRead: ([int? s, int? e]) => _openJsBlobSliceStream(jsFile, s, e),
        ),
      );
    }
  }
  if (childCount == 0 && relPrefix.isNotEmpty) {
    outEmptyDirs.add('$relPrefix/');
  }
}

/// Picks one or more files on Web without preloading file contents into RAM (`FileReader`
/// `withData: true` in `file_picker_web` eagerly buffers `<= 2 GiB` files and leaks unrevoked
/// `blob:` URLs). Uses `window.showOpenFilePicker` when interactively available, falling back
/// seamlessly to `<input type="file">` over lazy `Blob.slice` streams (`29.23`, `29.66`).
Future<List<WebUploadFileSliceSource>?> pickFilesForUploadOnWeb({
  required bool allowMultiple,
}) async {
  if (_canUseInteractiveFileSystemAccess('showOpenFilePicker')) {
    final openPickerFn = globalContext.getProperty<JSFunction>(
      'showOpenFilePicker'.toJS,
    );
    final opts = JSObject()..setProperty('multiple'.toJS, allowMultiple.toJS);
    try {
      final handles =
          await (openPickerFn.callAsFunction(globalContext, opts)!
                  as JSPromise<JSArray<JSAny?>>)
              .toDart;
      final out = <WebUploadFileSliceSource>[];
      for (int i = 0; i < handles.length; i++) {
        final item = handles[i];
        if (item == null || !item.isA<JSObject>()) continue;
        final handle = item as JSObject;
        final jsFile = await handle
            .callMethod<JSPromise<JSObject>>('getFile'.toJS)
            .toDart;
        final rawName =
            jsFile.getProperty<JSString?>('name'.toJS)?.toDart ?? '';
        final fileName = rawName.isNotEmpty ? rawName : 'file_$i';
        final size = jsFile
            .getProperty<JSNumber>('size'.toJS)
            .toDartDouble
            .toInt();
        out.add(
          WebUploadFileSliceSource(
            relPath: fileName,
            sizeBytes: size,
            getLength: () async => size,
            openRead: ([int? s, int? e]) =>
                _openJsBlobSliceStream(jsFile, s, e),
          ),
        );
      }
      return out.isEmpty ? null : out;
    } catch (pickerErr) {
      final kind = _classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
    }
  }

  // Universal fallback for Safari / Mobile Safari / Firefox / WebDriver: `<input type="file">`
  final doc = globalContext.getProperty<JSObject?>('document'.toJS);
  if (doc == null) return null;
  final input = doc.callMethod<JSObject>('createElement'.toJS, 'input'.toJS);
  input.setProperty('type'.toJS, 'file'.toJS);
  input.setProperty('multiple'.toJS, allowMultiple.toJS);
  final style = input.getProperty<JSObject?>('style'.toJS);
  style?.setProperty('display'.toJS, 'none'.toJS);
  final body = doc.getProperty<JSObject?>('body'.toJS);
  body?.callMethod<JSAny?>('appendChild'.toJS, input);

  final completer = Completer<List<WebUploadFileSliceSource>?>();
  late final JSFunction onChangeJs;
  late final JSFunction onCancelJs;
  late final JSFunction onWindowFocusJs;

  void cleanupInput() {
    try {
      input.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'change'.toJS,
        onChangeJs,
      );
    } catch (_) {}
    try {
      input.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'cancel'.toJS,
        onCancelJs,
      );
    } catch (_) {}
    try {
      globalContext.callMethod<JSAny?>(
        'removeEventListener'.toJS,
        'focus'.toJS,
        onWindowFocusJs,
      );
    } catch (_) {}
    try {
      body?.callMethod<JSAny?>('removeChild'.toJS, input);
    } catch (_) {}
  }

  List<WebUploadFileSliceSource>? extractSelectedFiles() {
    final fileList = input.getProperty<JSObject?>('files'.toJS);
    final len =
        fileList?.getProperty<JSNumber?>('length'.toJS)?.toDartDouble.toInt() ??
        0;
    if (fileList == null || len <= 0) {
      return null;
    }
    final limit = allowMultiple ? len : 1;
    final out = <WebUploadFileSliceSource>[];
    for (int i = 0; i < limit; i++) {
      final jsFile = fileList.callMethod<JSObject?>('item'.toJS, i.toJS);
      if (jsFile == null) continue;
      final rawName = jsFile.getProperty<JSString?>('name'.toJS)?.toDart ?? '';
      final fileName = rawName.isNotEmpty ? rawName : 'file_$i';
      final size = jsFile
          .getProperty<JSNumber>('size'.toJS)
          .toDartDouble
          .toInt();
      out.add(
        WebUploadFileSliceSource(
          relPath: fileName,
          sizeBytes: size,
          getLength: () async => size,
          openRead: ([int? s, int? e]) => _openJsBlobSliceStream(jsFile, s, e),
        ),
      );
    }
    return out.isEmpty ? null : out;
  }

  onChangeJs = ((JSAny? _) {
    if (completer.isCompleted) return;
    try {
      completer.complete(extractSelectedFiles());
    } catch (e, st) {
      completer.completeError(e, st);
    } finally {
      cleanupInput();
    }
  }).toJS;

  onCancelJs = ((JSAny? _) {
    if (!completer.isCompleted) {
      cleanupInput();
      completer.complete(null);
    }
  }).toJS;

  onWindowFocusJs = ((JSAny? _) {
    // Older Safari/WebKit versions return focus to `window` slightly before `change`
    // fires or without emitting `cancel`; wait 500ms before treating empty `files` as cancel.
    Future<void>.delayed(const Duration(milliseconds: 500), () {
      if (completer.isCompleted) return;
      try {
        completer.complete(extractSelectedFiles());
      } catch (_) {
        completer.complete(null);
      } finally {
        cleanupInput();
      }
    });
  }).toJS;

  input.callMethod<JSAny?>('addEventListener'.toJS, 'change'.toJS, onChangeJs);
  input.callMethod<JSAny?>('addEventListener'.toJS, 'cancel'.toJS, onCancelJs);
  globalContext.callMethod<JSAny?>(
    'addEventListener'.toJS,
    'focus'.toJS,
    onWindowFocusJs,
  );

  input.callMethod<JSAny?>('click'.toJS);
  return completer.future;
}

/// Picks a directory for recursive streaming upload on Web (`window.showDirectoryPicker`
/// on Chromium, falling back to `<input type="file" webkitdirectory multiple>` on Safari /
/// Mobile Safari / Firefox where `FilePicker.getDirectoryPath()` throws `UnimplementedError`).
Future<WebPickedDirectoryForUpload?> pickDirectoryForUploadOnWeb() async {
  if (_canUseInteractiveFileSystemAccess('showDirectoryPicker')) {
    final dirPickerFn = globalContext.getProperty<JSFunction>(
      'showDirectoryPicker'.toJS,
    );
    final opts = JSObject()..setProperty('mode'.toJS, 'read'.toJS);
    try {
      final dirHandle =
          await (dirPickerFn.callAsFunction(globalContext, opts)!
                  as JSPromise<JSObject>)
              .toDart;
      final rawName =
          dirHandle.getProperty<JSString?>('name'.toJS)?.toDart ?? 'folder';
      final folderName = _sanitizeSegmentName(rawName, fallback: 'folder');
      final files = <WebUploadFileSliceSource>[];
      final emptyDirs = <String>[];
      await _enumerateJsDirectoryHandleForUpload(
        dirHandle,
        '',
        files,
        emptyDirs,
      );
      files.sort((a, b) => a.relPath.compareTo(b.relPath));
      emptyDirs.sort();
      return WebPickedDirectoryForUpload(
        folderName: folderName,
        files: files,
        emptyDirs: emptyDirs,
      );
    } catch (pickerErr) {
      final kind = _classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
    }
  }

  // Fallback for Safari / Mobile Safari / Firefox: `<input type="file" webkitdirectory multiple>`
  final doc = globalContext.getProperty<JSObject?>('document'.toJS);
  if (doc == null) return null;
  final input = doc.callMethod<JSObject>('createElement'.toJS, 'input'.toJS);
  input.setProperty('type'.toJS, 'file'.toJS);
  input.setProperty('multiple'.toJS, true.toJS);
  input.setProperty('webkitdirectory'.toJS, true.toJS);
  input.callMethod<JSAny?>(
    'setAttribute'.toJS,
    'webkitdirectory'.toJS,
    ''.toJS,
  );
  final style = input.getProperty<JSObject?>('style'.toJS);
  style?.setProperty('display'.toJS, 'none'.toJS);
  final body = doc.getProperty<JSObject?>('body'.toJS);
  body?.callMethod<JSAny?>('appendChild'.toJS, input);

  final completer = Completer<WebPickedDirectoryForUpload?>();
  void cleanupInput() {
    try {
      body?.callMethod<JSAny?>('removeChild'.toJS, input);
    } catch (_) {}
  }

  input.callMethod<JSAny?>(
    'addEventListener'.toJS,
    'change'.toJS,
    ((JSAny? _) {
      if (completer.isCompleted) return;
      try {
        final fileList = input.getProperty<JSObject?>('files'.toJS);
        final len =
            fileList
                ?.getProperty<JSNumber?>('length'.toJS)
                ?.toDartDouble
                .toInt() ??
            0;
        if (fileList == null || len <= 0) {
          completer.complete(null);
          return;
        }
        String rootFolderName = 'folder';
        final files = <WebUploadFileSliceSource>[];
        for (int i = 0; i < len; i++) {
          final jsFile = fileList.callMethod<JSObject?>('item'.toJS, i.toJS);
          if (jsFile == null) continue;
          final webkitRel =
              jsFile
                  .getProperty<JSString?>('webkitRelativePath'.toJS)
                  ?.toDart ??
              '';
          final fallbackName =
              jsFile.getProperty<JSString?>('name'.toJS)?.toDart ?? 'file_$i';
          final segs = (webkitRel.isNotEmpty ? webkitRel : fallbackName)
              .replaceAll(r'\', '/')
              .split('/')
              .where((s) => s.isNotEmpty && s != '.' && s != '..')
              .toList();
          if (segs.isEmpty) continue;
          String relInsideFolder;
          if (segs.length >= 2) {
            if (i == 0) {
              rootFolderName = _sanitizeSegmentName(
                segs.first,
                fallback: 'folder',
              );
            }
            relInsideFolder = segs.sublist(1).join('/');
          } else {
            relInsideFolder = segs.first;
          }
          final size = jsFile
              .getProperty<JSNumber>('size'.toJS)
              .toDartDouble
              .toInt();
          files.add(
            WebUploadFileSliceSource(
              relPath: relInsideFolder,
              sizeBytes: size,
              getLength: () async => size,
              openRead: ([int? s, int? e]) =>
                  _openJsBlobSliceStream(jsFile, s, e),
            ),
          );
        }
        files.sort((a, b) => a.relPath.compareTo(b.relPath));
        completer.complete(
          WebPickedDirectoryForUpload(
            folderName: rootFolderName,
            files: files,
            emptyDirs: const <String>[],
          ),
        );
      } catch (e, st) {
        completer.completeError(e, st);
      } finally {
        cleanupInput();
      }
    }).toJS,
  );

  input.callMethod<JSAny?>(
    'addEventListener'.toJS,
    'cancel'.toJS,
    ((JSAny? _) {
      if (!completer.isCompleted) {
        cleanupInput();
        completer.complete(null);
      }
    }).toJS,
  );

  input.callMethod<JSAny?>('click'.toJS);
  return completer.future;
}

/// Streams a browser `Blob` / `File` in 8 MiB `Blob.slice` frames (`openRead(start, end)`)
/// directly through `beginStreamingUpload` -> `uploadStreamingChunk` without materializing
/// multi-GB files into a single Dart `Uint8List`.
Future<ObjectMetadata> streamUploadSlicesOnWeb({
  required S3NomiSession session,
  required Future<int> Function() getLength,
  required Stream<List<int>> Function([int? start, int? end]) openRead,
  required String key,
  required bool isSync,
  String? bucket,
  bool Function()? shouldAbort,
}) async {
  final totalLen = await getLength();
  final upload = await session.beginStreamingUpload(
    key: key,
    totalPlaintextBytes: BigInt.from(totalLen),
    isSync: isSync,
    bucket: bucket,
  );
  bool finalized = false;
  try {
    if (totalLen == 0) {
      final meta = await session.uploadStreamingChunk(
        upload: upload,
        plaintextChunk: Uint8List(0),
        isFinal: true,
      );
      finalized = true;
      if (meta == null) {
        throw StateError('Empty streaming upload did not return metadata');
      }
      return meta;
    }

    int offset = 0;
    while (offset < totalLen) {
      if (shouldAbort != null && shouldAbort()) {
        await session.abortStreamingUpload(upload: upload);
        finalized = true;
        throw const TransferCancelledException();
      }
      final end = (offset + kWebStreamChunkBytes) < totalLen
          ? (offset + kWebStreamChunkBytes)
          : totalLen;
      final isFinal = end >= totalLen;

      final builder = BytesBuilder(copy: false);
      await for (final sub in openRead(offset, end)) {
        builder.add(sub);
      }
      final chunkBytes = builder.takeBytes();
      try {
        final meta = await session.uploadStreamingChunk(
          upload: upload,
          plaintextChunk: chunkBytes,
          isFinal: isFinal,
        );
        if (isFinal) {
          finalized = true;
          if (meta == null) {
            throw StateError(
              'Final streaming upload chunk returned null metadata',
            );
          }
          return meta;
        }
      } finally {
        chunkBytes.fillRange(0, chunkBytes.length, 0);
      }
      offset = end;
    }
    throw StateError('Streaming upload exited unexpectedly before final chunk');
  } catch (_) {
    if (!finalized) {
      try {
        await session.abortStreamingUpload(upload: upload);
      } catch (_) {}
    }
    rethrow;
  } finally {
    upload.dispose();
  }
}

bool localFileExistsSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return false;
  return _webStagedFiles.containsKey(norm);
}

int localFileLengthSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return 0;
  return _webStagedFiles[norm]?.length ?? 0;
}

String readLocalFileStringSync(String path) {
  final bytes = readLocalFileBytesSync(path);
  try {
    return utf8.decode(bytes);
  } finally {
    bytes.fillRange(0, bytes.length, 0);
  }
}

Uint8List readLocalFileBytesSync(String path) {
  final norm = _normalizeWebPath(path);
  final data = _webStagedFiles[norm];
  if (data == null) {
    throw StateError('File does not exist in Web staging store: $path');
  }
  return Uint8List.fromList(data);
}

void writeLocalFileStringSync(String path, String content) {
  final encoded = Uint8List.fromList(utf8.encode(content));
  try {
    writeLocalFileBytesSync(path, encoded);
  } finally {
    encoded.fillRange(0, encoded.length, 0);
  }
}

void writeLocalFileBytesSync(String path, Uint8List bytes) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return;
  createLocalParentDirectorySync(norm);
  final prev = _webStagedFiles[norm];
  final next = Uint8List.fromList(bytes);
  _webStagedFiles[norm] = next;
  if (prev != null &&
      !identical(prev, next) &&
      !_webStagedFiles.values.any((v) => identical(v, prev))) {
    prev.fillRange(0, prev.length, 0);
  }
}

void deleteLocalFileSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return;
  final removed = _webStagedFiles.remove(norm);
  if (removed != null) {
    _webStagedFiles.removeWhere((_, v) => identical(v, removed));
    removed.fillRange(0, removed.length, 0);
  }
}

void scrubAndDeleteLocalTempFileSync(String path) {
  deleteLocalFileSync(path);
}

bool localDirectoryExistsSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return false;
  if (_webStagedDirectories.contains(norm)) return true;
  final prefix = norm == '/' ? '/' : '$norm/';
  return _webStagedFiles.keys.any((k) => k.startsWith(prefix)) ||
      _webStagedDirectories.any((d) => d.startsWith(prefix));
}

Future<bool> localDirectoryExists(String path) async =>
    localDirectoryExistsSync(path);

String localDirectoryLeafName(String path, {String fallback = 'folder'}) {
  final segs = path.split(RegExp(r'[/\\]')).where((s) => s.isNotEmpty).toList();
  return segs.isNotEmpty ? segs.last : fallback;
}

int _webTempDirSeq = 0;

String createLocalTempDirectorySync(String prefix) {
  _webTempDirSeq++;
  final path =
      '/tmp/$prefix${DateTime.now().microsecondsSinceEpoch}_$_webTempDirSeq';
  createLocalDirectorySync(path);
  return path;
}

void createLocalDirectorySync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return;
  _webStagedDirectories.add(norm);
  if (norm.startsWith('/') && norm.length > 1) {
    _webStagedDirectories.add('/');
  }
  int slash = norm.indexOf('/', 1);
  while (slash != -1) {
    final parent = norm.substring(0, slash);
    if (parent.isNotEmpty) {
      _webStagedDirectories.add(parent);
    }
    slash = norm.indexOf('/', slash + 1);
  }
}

void deleteLocalDirectorySync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return;
  _webStagedDirectories.remove(norm);
  final prefix = norm == '/' ? '/' : '$norm/';
  _webStagedDirectories.removeWhere((d) => d.startsWith(prefix));
  final removedBuffers = <Uint8List>[];
  _webStagedFiles.removeWhere((k, v) {
    if (k == norm || k.startsWith(prefix)) {
      removedBuffers.add(v);
      return true;
    }
    return false;
  });
  for (final buf in removedBuffers) {
    _webStagedFiles.removeWhere((_, v) => identical(v, buf));
    buf.fillRange(0, buf.length, 0);
  }
}

void createLocalParentDirectorySync(String filePath) {
  final norm = _normalizeWebPath(filePath);
  if (norm.isEmpty) return;
  final slash = norm.lastIndexOf('/');
  if (slash > 0) {
    createLocalDirectorySync(norm.substring(0, slash));
  } else if (slash == 0) {
    createLocalDirectorySync('/');
  }
}

void createLocalSymlinkSync(String linkPath, String targetPath) {}

void clearLocalSymlinksSync() {}

List<String> listLocalDirectoryFilesSync(String dirPath) {
  final norm = _normalizeWebPath(dirPath);
  if (norm.isEmpty) return const <String>[];
  final prefix = norm == '/' ? '/' : '$norm/';
  final files = _webStagedFiles.keys.where((k) => k.startsWith(prefix)).toList()
    ..sort();
  return files;
}

List<String> listLocalDirectorySubdirsSync(String dirPath) {
  final norm = _normalizeWebPath(dirPath);
  if (norm.isEmpty) return const <String>[];
  final prefix = norm == '/' ? '/' : '$norm/';
  final subdirs =
      _webStagedDirectories
          .where((d) => d != norm && d.startsWith(prefix))
          .toList()
        ..sort();
  return subdirs;
}
