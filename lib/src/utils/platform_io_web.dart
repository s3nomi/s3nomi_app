import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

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
  final cleaned = raw.replaceAll(RegExp(r'[\x00-\x1f<>:"|?*]'), '_').trim();
  return cleaned.isEmpty ? 'download.bin' : cleaned;
}

/// Triggers an immediate browser file download via `Blob` + `URL.createObjectURL`
/// + `<a download>` and revokes the object URL immediately so the payload buffer
/// is not retained in memory.
bool triggerBrowserDownload(String fileName, Uint8List bytes) {
  try {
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
    final doc = globalContext.getProperty<JSObject?>('document'.toJS);
    if (doc != null) {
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
    }
    urlObj.callMethod<JSAny?>('revokeObjectURL'.toJS, objectUrl);
    return true;
  } catch (_) {
    return false;
  }
}

bool localFileExistsSync(String path) => false;

int localFileLengthSync(String path) => 0;

String readLocalFileStringSync(String path) {
  throw UnsupportedError(
    'Direct host file system access is not supported in browser environments ($path)',
  );
}

Uint8List readLocalFileBytesSync(String path) {
  throw UnsupportedError(
    'Direct host file system access is not supported in browser environments ($path)',
  );
}

void writeLocalFileStringSync(String path, String content) {
  writeLocalFileBytesSync(path, Uint8List.fromList(utf8.encode(content)));
}

void writeLocalFileBytesSync(String path, Uint8List bytes) {
  triggerBrowserDownload(path, bytes);
}

void deleteLocalFileSync(String path) {}

bool localDirectoryExistsSync(String path) => false;

Future<bool> localDirectoryExists(String path) async => false;

String localDirectoryLeafName(String path, {String fallback = 'folder'}) {
  final segs =
      path.split(RegExp(r'[/\\]')).where((s) => s.isNotEmpty).toList();
  return segs.isNotEmpty ? segs.last : fallback;
}

void createLocalDirectorySync(String path) {}

void deleteLocalDirectorySync(String path) {}

void createLocalParentDirectorySync(String filePath) {}

void createLocalSymlinkSync(String linkPath, String targetPath) {}

void clearLocalSymlinksSync() {}
