import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../../models/web_transfer_models.dart';
import '../../rust/api/client.dart';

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

/// Tracks and bounds Dart `Uint8List` copies accumulated for a Web folder `.zip`
/// `Blob` download fallback, enforcing the active mobile (`200 MiB`) or desktop
/// (`1 GiB`) tab-memory ceiling and zero-filling every retained segment buffer
/// both after `Blob` construction and on error/cancellation.
class WebZipBlobBufferTracker {
  final int Function() resolveBlobCapBytes;
  final List<Uint8List> _chunkCopies = <Uint8List>[];
  int _accumulatedBytes = 0;

  WebZipBlobBufferTracker({required this.resolveBlobCapBytes});

  int get accumulatedBytes => _accumulatedBytes;

  @visibleForTesting
  List<Uint8List> get retainedChunkCopies =>
      List<Uint8List>.unmodifiable(_chunkCopies);

  static String formatBlobCapLabel(int blobCapBytes) =>
      blobCapBytes == kMaxMobileWebBlobDownloadBytes
      ? '200 MiB mobile'
      : '1 GiB';

  void ensureWithinCap({required int incomingBytes}) {
    final blobCap = resolveBlobCapBytes();
    if (incomingBytes < 0 ||
        incomingBytes > blobCap ||
        _accumulatedBytes > blobCap - incomingBytes) {
      final capLabel = formatBlobCapLabel(blobCap);
      throw S3nomiError(
        code: S3nomiErrorCode.objectTooLargeForBuffer,
        message:
            'Folder ZIP archive exceeds $capLabel browser Blob memory safety limit; '
            'use a Chromium browser supporting File System Access or the native desktop/mobile client.',
      );
    }
  }

  /// Validates the active cap, appends a private `Uint8List` copy of [segment],
  /// advances [accumulatedBytes], and returns that copy (or `null` if empty).
  Uint8List? recordSegment(Uint8List segment) {
    ensureWithinCap(incomingBytes: segment.length);
    if (segment.isEmpty) {
      return null;
    }
    final copy = Uint8List.fromList(segment);
    _chunkCopies.add(copy);
    _accumulatedBytes += copy.length;
    return copy;
  }

  /// Zero-fills 100% of retained Dart `Uint8List` segment copies and invokes
  /// [onCleared] (e.g. to clear the companion JS `Blob` parts list).
  void scrubAndClear({void Function()? onCleared}) {
    for (final buf in _chunkCopies) {
      buf.fillRange(0, buf.length, 0);
    }
    _chunkCopies.clear();
    onCleared?.call();
  }
}

Uint8List Function(String path)? _debugReadLocalFileBytesOverride;

@visibleForTesting
void setDebugReadLocalFileBytesOverride(
  Uint8List Function(String path)? override,
) {
  _debugReadLocalFileBytesOverride = override;
}

/// Web counterpart of `platform_io_io.dart`'s streaming chunk pump.
Future<void> pumpLocalFileChunks(
  String path,
  Future<void> Function(Uint8List chunk) onChunk, {
  int chunkBytes = 2 * 1024 * 1024,
}) async {
  final override = _debugReadLocalFileBytesOverride;
  final data = override != null ? override(path) : readLocalFileBytesSync(path);
  try {
    if (data.isEmpty) return;
    if (chunkBytes <= 0) {
      throw RangeError.value(chunkBytes, 'chunkBytes', 'must be positive');
    }
    for (var offset = 0; offset < data.length; offset += chunkBytes) {
      final end = (offset + chunkBytes).clamp(0, data.length);
      final slice = Uint8List.fromList(data.sublist(offset, end));
      try {
        await onChunk(slice);
      } finally {
        slice.fillRange(0, slice.length, 0);
      }
    }
  } finally {
    data.fillRange(0, data.length, 0);
  }
}
