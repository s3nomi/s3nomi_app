import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';
import 'package:flutter/foundation.dart';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';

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

  const WebDownloadObserver({
    this.onDownloadChunk,
    this.onDownloadComplete,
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
      }).toJS,
    );
  }
}

/// Virtual staging filesystem used strictly for explicit `writeLocalFile*` /
/// `DropItemDirectory` staging on Web (never populated by browser downloads).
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
    final nav = globalContext.getProperty<JSObject?>('navigator'.toJS);
    if (nav == null) return false;
    final wd = nav.getProperty<JSAny?>('webdriver'.toJS);
    return wd != null && wd.isA<JSBoolean>() && (wd as JSBoolean).toDart;
  } catch (_) {
    return false;
  }
}

/// Streams a remote S3 object in authenticated 8 MiB HTTP `Range` (`If-Match`) frames on Web.
/// Uses `showSaveFilePicker` -> `FileSystemWritableFileStream` when supported and interactive
/// (zero JS heap accumulation for multi-10-GB files), or falls back to a multi-part `Blob`
/// capped cleanly at `kMaxWebBlobDownloadBytes` (1 GiB).
Future<String> streamDownloadObjectOnWeb({
  required S3NomiSession session,
  required String key,
  required String targetPathOrName,
  String? bucket,
  bool allowFilePicker = false,
}) async {
  final safeName = _sanitizeDownloadFileName(targetPathOrName);
  final dl = await session.beginStreamingDownload(key: key, bucket: bucket);
  try {
    final totalPlain = dl.totalPlaintextBytes().toInt();
    final pickerFn = globalContext.getProperty<JSAny?>('showSaveFilePicker'.toJS);
    final canUsePicker = allowFilePicker &&
        pickerFn != null &&
        pickerFn.isA<JSFunction>() &&
        !_isAutomatedWebDriver() &&
        _debugWebDownloadObserver == null;

    if (canUsePicker) {
      final opts = JSObject();
      opts.setProperty('suggestedName'.toJS, safeName.toJS);
      final fileHandle = (pickerFn as JSFunction)
          .callAsFunction(globalContext, opts)! as JSPromise<JSObject>;
      final handleObj = await fileHandle.toDart;
      final writablePromise =
          handleObj.callMethod<JSPromise<JSObject>>('createWritable'.toJS);
      final writable = await writablePromise.toDart;
      int chunkIdx = 0;
      int writtenBytes = 0;
      try {
        while (true) {
          final chunk =
              await session.readNextStreamingDownloadChunk(download: dl);
          if (chunk == null) break;
          try {
            final jsChunk = Uint8List.fromList(chunk).toJS;
            final writePromise =
                writable.callMethod<JSPromise<JSAny?>>('write'.toJS, jsChunk);
            await writePromise.toDart;
            _debugWebDownloadObserver?.onDownloadChunk
                ?.call(targetPathOrName, chunkIdx, chunk);
            writtenBytes += chunk.length;
            chunkIdx++;
          } finally {
            chunk.fillRange(0, chunk.length, 0);
          }
        }
        final closePromise =
            writable.callMethod<JSPromise<JSAny?>>('close'.toJS);
        await closePromise.toDart;
      } catch (e) {
        try {
          final abortPromise =
              writable.callMethod<JSPromise<JSAny?>>('abort'.toJS);
          await abortPromise.toDart;
        } catch (_) {}
        rethrow;
      }
      _debugWebDownloadObserver?.onDownloadComplete
          ?.call(targetPathOrName, writtenBytes, dl.blake3Hex());
      return safeName;
    }

    if (totalPlain > kMaxWebBlobDownloadBytes) {
      throw StateError(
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
        _debugWebDownloadObserver?.onDownloadChunk
            ?.call(targetPathOrName, chunkIdx, chunk);
        totalWritten += chunk.length;
        chunkIdx++;
      } finally {
        chunk.fillRange(0, chunk.length, 0);
      }
    }

    if (!_triggerAnchorDownloadFromParts(safeName, parts)) {
      throw StateError('Browser download failed for $safeName');
    }
    _debugWebDownloadObserver?.onDownloadComplete
        ?.call(targetPathOrName, totalWritten, dl.blake3Hex());
    return targetPathOrName.contains('/') ? targetPathOrName : 'Downloads/$safeName';
  } finally {
    dl.dispose();
  }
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
        throw StateError('Transfer cancelled');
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
            throw StateError('Final streaming upload chunk returned null metadata');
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
  final segs =
      path.split(RegExp(r'[/\\]')).where((s) => s.isNotEmpty).toList();
  return segs.isNotEmpty ? segs.last : fallback;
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
  final files =
      _webStagedFiles.keys.where((k) => k.startsWith(prefix)).toList()
        ..sort();
  return files;
}

List<String> listLocalDirectorySubdirsSync(String dirPath) {
  final norm = _normalizeWebPath(dirPath);
  if (norm.isEmpty) return const <String>[];
  final prefix = norm == '/' ? '/' : '$norm/';
  final subdirs = _webStagedDirectories
      .where((d) => d != norm && d.startsWith(prefix))
      .toList()
    ..sort();
  return subdirs;
}
