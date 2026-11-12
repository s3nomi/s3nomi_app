import 'dart:convert';
import 'dart:typed_data';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';

final Set<String> webVirtualDirectories = <String>{
  '/tmp',
  '/tmp/no-std-http',
  '/tmp/no-std-http/src',
  '/wasm_downloads',
};

final Map<String, Uint8List> webVirtualFiles = <String, Uint8List>{
  'rust/build.rs': Uint8List.fromList(utf8.encode('// build.rs\n')),
  'rust/src/drm/vault.rs': Uint8List.fromList(utf8.encode('// vault.rs\n')),
  '/tmp/no-std-http/Cargo.toml': Uint8List.fromList(
    utf8.encode('[package]\nname = "no-std-http"\nversion = "0.1.0"\n'),
  ),
  '/tmp/no-std-http/Cargo.lock': Uint8List.fromList(utf8.encode('# Lockfile\n')),
  '/tmp/no-std-http/src/lib.rs': Uint8List.fromList(
    utf8.encode('//! no-std-http core\n'),
  ),
};

String _toHex(Uint8List bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    sb.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

BigInt toPlatformInt64(int value) => BigInt.from(value);

bool isFlutterTestEnvironment() => false;

void logStderr(String message) {}

void registerProcessSignalHandlers(void Function() onShutdown) {}

bool localFileExistsSync(String path) {
  if (path.isEmpty) return false;
  if (webVirtualFiles.containsKey(path)) return true;
  try {
    final p = S3NomiPayload.fromFile(filePath: path);
    webVirtualFiles[path] = p.intoBytes();
    return true;
  } catch (_) {
    return false;
  }
}

int localFileLengthSync(String path) {
  if (path.isEmpty) return 0;
  if (webVirtualFiles.containsKey(path)) {
    return webVirtualFiles[path]!.length;
  }
  try {
    final p = S3NomiPayload.fromFile(filePath: path);
    final bytes = p.intoBytes();
    webVirtualFiles[path] = bytes;
    return bytes.length;
  } catch (_) {
    return 0;
  }
}

String readLocalFileStringSync(String path) {
  return utf8.decode(readLocalFileBytesSync(path));
}

Uint8List readLocalFileBytesSync(String path) {
  try {
    final p = S3NomiPayload.fromFile(filePath: path);
    final bytes = p.intoBytes();
    webVirtualFiles[path] = bytes;
    return bytes;
  } catch (_) {
    if (webVirtualFiles.containsKey(path)) {
      return webVirtualFiles[path]!;
    }
    throw Exception('File does not exist: $path');
  }
}

void writeLocalFileStringSync(String path, String content) {
  writeLocalFileBytesSync(path, Uint8List.fromList(utf8.encode(content)));
}

void writeLocalFileBytesSync(String path, Uint8List bytes) {
  createLocalParentDirectorySync(path);
  webVirtualFiles[path] = bytes;
  try {
    S3NomiPayload.fromFile(filePath: 'wasm-write://$path?hex=${_toHex(bytes)}');
  } catch (_) {}
}

void deleteLocalFileSync(String path) {
  if (path.isEmpty) return;
  webVirtualFiles.remove(path);
  try {
    validateEndpoint(endpoint: 'wasm-ctl://vfs/delete/$path');
  } catch (_) {}
}

bool localDirectoryExistsSync(String path) {
  if (path.isEmpty) return false;
  final clean = path.endsWith('/') && path.length > 1
      ? path.substring(0, path.length - 1)
      : path;
  if (webVirtualDirectories.contains(clean)) return true;
  final prefix = '$clean/';
  return webVirtualFiles.keys.any((k) => k.startsWith(prefix)) ||
      webVirtualDirectories.any((d) => d.startsWith(prefix));
}

Future<bool> localDirectoryExists(String path) async =>
    localDirectoryExistsSync(path);

String localDirectoryLeafName(String path, {String fallback = 'folder'}) {
  final segs =
      path.split(RegExp(r'[/\\]')).where((s) => s.isNotEmpty).toList();
  return segs.isNotEmpty ? segs.last : fallback;
}

void createLocalDirectorySync(String path) {
  if (path.isEmpty) return;
  final clean = path.endsWith('/') && path.length > 1
      ? path.substring(0, path.length - 1)
      : path;
  webVirtualDirectories.add(clean);
}

void deleteLocalDirectorySync(String path) {
  if (path.isEmpty) return;
  final clean = path.endsWith('/') && path.length > 1
      ? path.substring(0, path.length - 1)
      : path;
  webVirtualDirectories.remove(clean);
  final prefix = '$clean/';
  webVirtualDirectories.removeWhere((d) => d.startsWith(prefix));
  final toRemove =
      webVirtualFiles.keys.where((k) => k.startsWith(prefix)).toList();
  for (final k in toRemove) {
    deleteLocalFileSync(k);
  }
}

void createLocalParentDirectorySync(String filePath) {
  final slash = filePath.lastIndexOf('/');
  if (slash > 0) {
    createLocalDirectorySync(filePath.substring(0, slash));
  }
}

void createLocalSymlinkSync(String linkPath, String targetPath) {
  try {
    validateEndpoint(
      endpoint: 'wasm-ctl://vfs/symlink/$linkPath?target=$targetPath',
    );
  } catch (_) {}
}

void clearLocalSymlinksSync() {
  try {
    validateEndpoint(endpoint: 'wasm-ctl://vfs/clear_symlinks');
  } catch (_) {}
}
