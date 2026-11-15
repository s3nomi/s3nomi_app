import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

final Map<String, Uint8List> _webInMemoryFiles = <String, Uint8List>{};
final Set<String> _webInMemoryDirectories = <String>{};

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

/// Triggers a browser file download via `Blob` + `URL.createObjectURL` +
/// `<a download>` and defers `URL.revokeObjectURL` asynchronously so the
/// browser's download manager can finish reading the Blob stream.
bool triggerBrowserDownload(String fileName, Uint8List bytes) {
  try {
    final doc = globalContext.getProperty<JSObject?>('document'.toJS);
    if (doc == null) return false;
    final safeName = _sanitizeDownloadFileName(fileName);
    final jsBytes = bytes.toJS;
    final parts = <JSAny?>[jsBytes].toJS;
    final opts = JSObject();
    opts.setProperty('type'.toJS, 'application/octet-stream'.toJS);
    final blobCtor = globalContext.getProperty<JSFunction?>('Blob'.toJS);
    if (blobCtor == null) return false;
    final blob = blobCtor.callAsConstructor<JSObject>(parts, opts);
    final urlObj = globalContext.getProperty<JSObject?>('URL'.toJS);
    if (urlObj == null) return false;
    final objectUrl =
        urlObj.callMethod<JSString>('createObjectURL'.toJS, blob);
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

    final hasSubfolderPath =
        fileName.contains('/') || fileName.contains(r'\');
    final explicitNormPath =
        hasSubfolderPath ? _normalizeWebPath(fileName) : '';
    final defaultDownloadsPath = _normalizeWebPath('Downloads/$safeName');
    final wasmDownloadsPath = _normalizeWebPath('/wasm_downloads/$safeName');
    final trackedPaths = <String>{
      if (explicitNormPath.isNotEmpty)
        explicitNormPath
      else ...[
        defaultDownloadsPath,
        wasmDownloadsPath,
      ],
    }..removeWhere((p) => p.isEmpty);
    final trackedBuffers = <String, Uint8List>{};
    for (final normPath in trackedPaths) {
      createLocalParentDirectorySync(normPath);
      final pathCopy = Uint8List.fromList(bytes);
      trackedBuffers[normPath] = pathCopy;
      final prev = _webInMemoryFiles[normPath];
      _webInMemoryFiles[normPath] = pathCopy;
      if (prev != null &&
          !identical(prev, pathCopy) &&
          !_webInMemoryFiles.values.any((v) => identical(v, prev))) {
        prev.fillRange(0, prev.length, 0);
      }
    }

    Future<void>.delayed(const Duration(seconds: 30), () {
      for (final entry in trackedBuffers.entries) {
        final normPath = entry.key;
        final buf = entry.value;
        if (identical(_webInMemoryFiles[normPath], buf)) {
          _webInMemoryFiles.remove(normPath);
        }
        if (!_webInMemoryFiles.values.any((v) => identical(v, buf))) {
          buf.fillRange(0, buf.length, 0);
        }
      }
      try {
        urlObj.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
      } catch (_) {}
    });
    return true;
  } catch (_) {
    return false;
  } finally {
    bytes.fillRange(0, bytes.length, 0);
  }
}

bool localFileExistsSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return false;
  return _webInMemoryFiles.containsKey(norm);
}

int localFileLengthSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return 0;
  return _webInMemoryFiles[norm]?.length ?? 0;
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
  final data = _webInMemoryFiles[norm];
  if (data == null) {
    throw StateError('File does not exist in Web memory store: $path');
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
  final prev = _webInMemoryFiles[norm];
  final next = Uint8List.fromList(bytes);
  _webInMemoryFiles[norm] = next;
  if (prev != null &&
      !identical(prev, next) &&
      !_webInMemoryFiles.values.any((v) => identical(v, prev))) {
    prev.fillRange(0, prev.length, 0);
  }
}

void deleteLocalFileSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return;
  final removed = _webInMemoryFiles.remove(norm);
  if (removed != null) {
    _webInMemoryFiles.removeWhere((_, v) => identical(v, removed));
    removed.fillRange(0, removed.length, 0);
  }
}

bool localDirectoryExistsSync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return false;
  if (_webInMemoryDirectories.contains(norm)) return true;
  final prefix = norm == '/' ? '/' : '$norm/';
  return _webInMemoryFiles.keys.any((k) => k.startsWith(prefix)) ||
      _webInMemoryDirectories.any((d) => d.startsWith(prefix));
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
  _webInMemoryDirectories.add(norm);
  if (norm.startsWith('/') && norm.length > 1) {
    _webInMemoryDirectories.add('/');
  }
  int slash = norm.indexOf('/', 1);
  while (slash != -1) {
    final parent = norm.substring(0, slash);
    if (parent.isNotEmpty) {
      _webInMemoryDirectories.add(parent);
    }
    slash = norm.indexOf('/', slash + 1);
  }
}

void deleteLocalDirectorySync(String path) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return;
  _webInMemoryDirectories.remove(norm);
  final prefix = norm == '/' ? '/' : '$norm/';
  _webInMemoryDirectories.removeWhere((d) => d.startsWith(prefix));
  final removedBuffers = <Uint8List>[];
  _webInMemoryFiles.removeWhere((k, v) {
    if (k == norm || k.startsWith(prefix)) {
      removedBuffers.add(v);
      return true;
    }
    return false;
  });
  for (final buf in removedBuffers) {
    _webInMemoryFiles.removeWhere((_, v) => identical(v, buf));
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
      _webInMemoryFiles.keys.where((k) => k.startsWith(prefix)).toList()
        ..sort();
  return files;
}

List<String> listLocalDirectorySubdirsSync(String dirPath) {
  final norm = _normalizeWebPath(dirPath);
  if (norm.isEmpty) return const <String>[];
  final prefix = norm == '/' ? '/' : '$norm/';
  final subdirs = _webInMemoryDirectories
      .where((d) => d != norm && d.startsWith(prefix))
      .toList()
    ..sort();
  return subdirs;
}
