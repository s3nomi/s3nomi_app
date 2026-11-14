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

    final storedCopy = Uint8List.fromList(bytes);
    bytes.fillRange(0, bytes.length, 0);
    final trackedPaths = <String>{
      _normalizeWebPath('Downloads/$safeName'),
      _normalizeWebPath('/wasm_downloads/$safeName'),
      if (fileName.contains('/') || fileName.contains(r'\'))
        _normalizeWebPath(fileName),
    }..removeWhere((p) => p.isEmpty);
    for (final normPath in trackedPaths) {
      createLocalParentDirectorySync(normPath);
      _webInMemoryFiles[normPath] = storedCopy;
    }

    Future<void>.delayed(const Duration(seconds: 30), () {
      for (final normPath in trackedPaths) {
        if (identical(_webInMemoryFiles[normPath], storedCopy)) {
          _webInMemoryFiles.remove(normPath);
        }
      }
      storedCopy.fillRange(0, storedCopy.length, 0);
      try {
        urlObj.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
      } catch (_) {}
    });
    return true;
  } catch (_) {
    return false;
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
  return utf8.decode(readLocalFileBytesSync(path));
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
  writeLocalFileBytesSync(path, Uint8List.fromList(utf8.encode(content)));
}

void writeLocalFileBytesSync(String path, Uint8List bytes) {
  final norm = _normalizeWebPath(path);
  if (norm.isEmpty) return;
  createLocalParentDirectorySync(norm);
  _webInMemoryFiles[norm] = Uint8List.fromList(bytes);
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
  _webInMemoryFiles.removeWhere((k, _) => k.startsWith(prefix));
}

void createLocalParentDirectorySync(String filePath) {
  final norm = _normalizeWebPath(filePath);
  if (norm.isEmpty) return;
  final slash = norm.lastIndexOf('/');
  if (slash > 0) {
    createLocalDirectorySync(norm.substring(0, slash));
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
      .where((d) => d.startsWith(prefix))
      .toList()
    ..sort();
  return subdirs;
}
