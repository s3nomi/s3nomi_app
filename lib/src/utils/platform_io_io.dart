import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';

import '../rust/api/client.dart';

/// Streaming-friendly download observer used exclusively by `integration_test/` on Web (`null` in production).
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

@visibleForTesting
void setDebugWebDownloadObserver(WebDownloadObserver? observer) {}

@visibleForTesting
Future<String?> debugVerifyWebFileSystemAccessMocks(
  S3NomiSession session,
) async => null;

int getEffectiveWebTransferWorkers() => 4;

int toPlatformInt64(int value) => value;

bool isFlutterTestEnvironment() =>
    Platform.environment.containsKey('FLUTTER_TEST');

void logStderr(String message) {
  try {
    stderr.writeln(message);
  } catch (_) {}
}

StreamSubscription<ProcessSignal>? _sigintSubscription;
StreamSubscription<ProcessSignal>? _sigtermSubscription;
bool _signalShutdownInProgress = false;

void registerProcessSignalHandlers(void Function() onShutdown) {
  unawaited(_sigintSubscription?.cancel());
  unawaited(_sigtermSubscription?.cancel());
  _sigintSubscription = null;
  _sigtermSubscription = null;
  _signalShutdownInProgress = false;

  void handleSignal(ProcessSignal _) {
    if (_signalShutdownInProgress) return;
    _signalShutdownInProgress = true;
    try {
      onShutdown();
    } catch (_) {}
    exit(0);
  }

  try {
    _sigintSubscription = ProcessSignal.sigint.watch().listen(handleSignal);
    if (!Platform.isWindows) {
      _sigtermSubscription = ProcessSignal.sigterm.watch().listen(handleSignal);
    }
  } catch (_) {
    // Signals not supported in headless test runners
  }
}

bool localFileExistsSync(String path) {
  if (path.isEmpty) return false;
  try {
    return File(path).existsSync();
  } catch (_) {
    return false;
  }
}

int localFileLengthSync(String path) {
  if (path.isEmpty) return 0;
  try {
    return File(path).lengthSync();
  } catch (_) {
    return 0;
  }
}

String readLocalFileStringSync(String path) {
  return File(path).readAsStringSync();
}

Uint8List readLocalFileBytesSync(String path) {
  return File(path).readAsBytesSync();
}

void writeLocalFileStringSync(String path, String content) {
  createLocalParentDirectorySync(path);
  File(path).writeAsStringSync(content);
}

void writeLocalFileBytesSync(String path, Uint8List bytes) {
  createLocalParentDirectorySync(path);
  File(path).writeAsBytesSync(bytes);
}

void deleteLocalFileSync(String path) {
  if (path.isEmpty) return;
  try {
    final f = File(path);
    if (f.existsSync()) {
      f.deleteSync();
    }
  } catch (_) {}
}

/// Best-effort zero-fill scrub followed by deletion for temporary cleartext cache copies
/// (such as Android `file_picker` cache files under `cacheDir/file_picker/`).
void scrubAndDeleteLocalTempFileSync(String path) {
  if (path.isEmpty) return;
  try {
    final f = File(path);
    if (!f.existsSync()) return;
    final stat = f.statSync();
    if (stat.type == FileSystemEntityType.file && stat.size > 0) {
      final raf = f.openSync(mode: FileMode.writeOnlyAppend);
      try {
        raf.setPositionSync(0);
        final zeros = Uint8List(stat.size < 65536 ? stat.size : 65536);
        int remaining = stat.size;
        while (remaining > 0) {
          final chunk = remaining < zeros.length ? remaining : zeros.length;
          raf.writeFromSync(zeros, 0, chunk);
          remaining -= chunk;
        }
        raf.flushSync();
      } finally {
        raf.closeSync();
      }
    }
    f.deleteSync();
  } catch (_) {
    try {
      final f = File(path);
      if (f.existsSync()) {
        f.deleteSync();
      }
    } catch (_) {}
  }
}

bool localDirectoryExistsSync(String path) {
  if (path.isEmpty) return false;
  try {
    return Directory(path).existsSync();
  } catch (_) {
    return false;
  }
}

Future<bool> localDirectoryExists(String path) async {
  if (path.isEmpty) return false;
  try {
    return await Directory(path).exists();
  } catch (_) {
    return false;
  }
}

String localDirectoryLeafName(String path, {String fallback = 'folder'}) {
  if (path.isEmpty) return fallback;
  try {
    final segs = Directory(path).uri.pathSegments
        .where((s) => s.isNotEmpty)
        .toList();
    return segs.isNotEmpty ? segs.last : fallback;
  } catch (_) {
    final segs = path
        .split(RegExp(r'[/\\]'))
        .where((s) => s.isNotEmpty)
        .toList();
    return segs.isNotEmpty ? segs.last : fallback;
  }
}

void createLocalDirectorySync(String path) {
  if (path.isEmpty) return;
  final dir = Directory(path);
  if (!dir.existsSync()) {
    dir.createSync(recursive: true);
  }
}

String createLocalTempDirectorySync(String prefix) {
  return Directory.systemTemp.createTempSync(prefix).path;
}

void deleteLocalDirectorySync(String path) {
  if (path.isEmpty) return;
  try {
    final dir = Directory(path);
    if (dir.existsSync()) {
      dir.deleteSync(recursive: true);
    }
  } catch (_) {}
}

void createLocalParentDirectorySync(String filePath) {
  if (filePath.isEmpty) return;
  final parent = File(filePath).parent;
  if (!parent.existsSync()) {
    parent.createSync(recursive: true);
  }
}

void createLocalSymlinkSync(String linkPath, String targetPath) {
  Link(linkPath).createSync(targetPath);
}

void clearLocalSymlinksSync() {}

bool triggerBrowserDownload(String fileName, Uint8List bytes) => false;

Future<String?> streamDownloadObjectOnWeb({
  required S3NomiSession session,
  required String key,
  required String targetPathOrName,
  String? bucket,
  bool allowFilePicker = false,
}) {
  throw UnsupportedError('streamDownloadObjectOnWeb is only used on Web');
}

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
}) {
  throw UnsupportedError('downloadFolderOnWeb is only used on Web');
}

Future<WebPickedDirectoryForUpload?> pickDirectoryForUploadOnWeb() {
  throw UnsupportedError('pickDirectoryForUploadOnWeb is only used on Web');
}

Future<List<WebUploadFileSliceSource>?> pickFilesForUploadOnWeb({
  required bool allowMultiple,
}) {
  throw UnsupportedError('pickFilesForUploadOnWeb is only used on Web');
}

Future<ObjectMetadata> streamUploadSlicesOnWeb({
  required S3NomiSession session,
  required Future<int> Function() getLength,
  required Stream<List<int>> Function([int? start, int? end]) openRead,
  required String key,
  required bool isSync,
  String? bucket,
  bool Function()? shouldAbort,
}) {
  throw UnsupportedError('streamUploadSlicesOnWeb is only used on Web');
}

List<String> listLocalDirectoryFilesSync(String dirPath) {
  if (dirPath.isEmpty) return const <String>[];
  try {
    final dir = Directory(dirPath);
    if (!dir.existsSync()) return const <String>[];
    final files = <String>[];
    for (final entity in dir.listSync(recursive: true, followLinks: false)) {
      if (entity is File) {
        files.add(entity.path);
      }
    }
    files.sort();
    return files;
  } catch (_) {
    return const <String>[];
  }
}

List<String> listLocalDirectorySubdirsSync(String dirPath) {
  if (dirPath.isEmpty) return const <String>[];
  try {
    final dir = Directory(dirPath);
    if (!dir.existsSync()) return const <String>[];
    final dirs = <String>[];
    for (final entity in dir.listSync(recursive: true, followLinks: false)) {
      if (entity is Directory) {
        dirs.add(entity.path);
      }
    }
    dirs.sort();
    return dirs;
  } catch (_) {
    return const <String>[];
  }
}
