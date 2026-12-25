import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/foundation.dart';

import '../models/web_transfer_models.dart';
import '../rust/api/client.dart';

export '../models/web_transfer_models.dart';

@visibleForTesting
void setDebugWebDownloadObserver(WebDownloadObserver? observer) {}

void syncPlatformDocumentLocale({
  required String languageTag,
  required bool isRtl,
}) {}

VoidCallback registerWebUnloadCancelHook(S3NomiSession session) => () {};

void scrubPlatformOobWebCaches() {}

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

bool _matchesVerifiedRegularFile(String path, String expectedCanonicalPath) {
  if (FileSystemEntity.typeSync(path, followLinks: false) !=
      FileSystemEntityType.file) {
    return false;
  }
  try {
    return File(path).resolveSymbolicLinksSync() == expectedCanonicalPath;
  } catch (_) {
    return false;
  }
}

void _unlinkPathWithoutFollowingLinks(String path) {
  final entityType = FileSystemEntity.typeSync(path, followLinks: false);
  if (entityType == FileSystemEntityType.link) {
    Link(path).deleteSync();
  } else if (entityType == FileSystemEntityType.file) {
    File(path).deleteSync();
  }
}

/// Best-effort zero-fill scrub followed by deletion for temporary cleartext cache copies
/// (such as Android `file_picker` cache files under `cacheDir/file_picker/`).
///
/// Inspects the filesystem entry with `followLinks: false` before any open or delete so
/// symbolic links are unlinked without touching or overwriting their target.
void scrubAndDeleteLocalTempFileSync(String path) {
  if (path.isEmpty) return;
  try {
    final entityType = FileSystemEntity.typeSync(path, followLinks: false);
    if (entityType == FileSystemEntityType.notFound ||
        entityType == FileSystemEntityType.directory) {
      return;
    }
    if (entityType == FileSystemEntityType.link) {
      // Never follow or zero-overwrite a symlink target; unlink only the link itself.
      Link(path).deleteSync();
      return;
    }
    if (entityType != FileSystemEntityType.file) {
      return;
    }

    final f = File(path);
    final leafName = _localOobBaseName(path);
    final String expectedCanonicalPath;
    try {
      final canonicalParentDir = f.parent.resolveSymbolicLinksSync();
      expectedCanonicalPath =
          canonicalParentDir.endsWith(Platform.pathSeparator)
          ? '$canonicalParentDir$leafName'
          : '$canonicalParentDir${Platform.pathSeparator}$leafName';
    } catch (_) {
      return;
    }

    // Re-verify immediately before opening for write that the entry is still a
    // regular file (not swapped with a symlink).
    if (!_matchesVerifiedRegularFile(path, expectedCanonicalPath)) {
      _unlinkPathWithoutFollowingLinks(path);
      return;
    }

    final raf = f.openSync(mode: FileMode.writeOnlyAppend);
    try {
      // Re-verify non-link status and canonical identity after opening before
      // writing any zero bytes, and query size from the open descriptor.
      if (!_matchesVerifiedRegularFile(path, expectedCanonicalPath)) {
        return;
      }
      final size = raf.lengthSync();
      if (size > 0) {
        raf.setPositionSync(0);
        final zeros = Uint8List(size < 65536 ? size : 65536);
        int remaining = size;
        while (remaining > 0) {
          final chunk = remaining < zeros.length ? remaining : zeros.length;
          raf.writeFromSync(zeros, 0, chunk);
          remaining -= chunk;
        }
        raf.flushSync();
      }
    } finally {
      raf.closeSync();
    }

    _unlinkPathWithoutFollowingLinks(path);
  } catch (_) {
    try {
      _unlinkPathWithoutFollowingLinks(path);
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

Future<String?> saveBytesInteractiveOnWeb({
  required String suggestedFileName,
  required Uint8List bytes,
}) {
  throw UnsupportedError('saveBytesInteractiveOnWeb is only used on Web');
}

Future<String?> streamDownloadObjectOnWeb({
  required S3NomiSession session,
  required String key,
  required String targetPathOrName,
  String? bucket,
  bool allowFilePicker = false,
  bool rawCiphertext = false,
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
  bool rawCiphertext = false,
  Future<bool> Function()? confirmForceRawCiphertext,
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

int getWebNavigatorMaxTouchPoints() => 0;

Future<CommitVerificationDisposition> verifyCommittedDatamapSpotCheckOnWeb({
  required S3NomiSession session,
  required String datamapJson,
  required int batchOffset,
  required int fileLength,
}) async {
  return CommitVerificationDisposition.spooledPendingCommit;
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

/// Streams [path] in bounded chunks, zero-filling each chunk buffer in `finally`.
Future<void> pumpLocalFileChunks(
  String path,
  Future<void> Function(Uint8List chunk) onChunk, {
  int chunkBytes = 2 * 1024 * 1024,
}) async {
  final raf = await File(path).open(mode: FileMode.read);
  try {
    while (true) {
      final chunk = await raf.read(chunkBytes);
      if (chunk.isEmpty) break;
      try {
        await onChunk(chunk);
      } finally {
        chunk.fillRange(0, chunk.length, 0);
      }
    }
  } finally {
    await raf.close();
  }
}

const int _kMaxLocalOobScanEntriesPerDir = 256;
const int _kMaxLocalOobManifestBytes = 32 * 1024 * 1024;
const int _kMaxLocalOobGuardianKitBytes = 16 * 1024 * 1024;
const int _kMaxLocalOobGuardianShareBytes = 1024 * 1024;
const int _kMaxLocalOobRecoveryKitBytes = 64 * 1024;
const int _kMaxLocalOobSealedProfileBytes = 1024 * 1024;

final RegExp _reSealedManifestV3 = RegExp(
  r'\.s3nomi-manifest(?:\s*\(\d+\))?\.v3(?:\s*\(\d+\))?$',
  caseSensitive: false,
);
final RegExp _rePlainManifestNdjson = RegExp(
  r'\.manifest(?:\s*\(\d+\))?\.ndjson(?:\s*\(\d+\))?$',
  caseSensitive: false,
);
final RegExp _reGuardianKit = RegExp(
  r'\.s3nomi-guardian-kit(?:\s*\(\d+\))?$',
  caseSensitive: false,
);
final RegExp _reGuardianShare = RegExp(
  r'\.s3nomi-guardian(?:\s*\(\d+\))?$',
  caseSensitive: false,
);
final RegExp _reRecoveryKit = RegExp(
  r'\.s3nomi-kit(?:\s*\(\d+\))?$',
  caseSensitive: false,
);
final RegExp _reSealedProfileV3 = RegExp(
  r'\.s3nomi-profile(?:\s*\(\d+\))?\.v3(?:\s*\(\d+\))?$',
  caseSensitive: false,
);

List<String> _defaultLocalOobSearchDirs() {
  final dirs = <String>[];
  void addIfNonEmpty(String? raw) {
    final trimmed = raw?.trim() ?? '';
    if (trimmed.isNotEmpty) {
      dirs.add(trimmed);
    }
  }

  final env = Platform.environment;
  if (Platform.isWindows) {
    final userProfile = env['USERPROFILE']?.trim() ?? '';
    if (userProfile.isNotEmpty) {
      addIfNonEmpty('$userProfile\\Downloads');
    }
  } else {
    addIfNonEmpty(env['XDG_DOWNLOAD_DIR']);
    final home = env['HOME']?.trim() ?? '';
    if (home.isNotEmpty) {
      addIfNonEmpty('$home/Downloads');
    }
  }
  return dirs;
}

bool _hasS3pfMagicBytes(Uint8List header) =>
    header.length >= 4 &&
    header[0] == 0x53 && // 'S'
    header[1] == 0x33 && // '3'
    header[2] == 0x50 && // 'P'
    header[3] == 0x46; // 'F'

bool _isJsonWhitespace(int b) =>
    b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D;

bool _isHexDigit(int b) =>
    (b >= 0x30 && b <= 0x39) ||
    (b >= 0x41 && b <= 0x46) ||
    (b >= 0x61 && b <= 0x66);

int _hexValue(int b) {
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
  return b - 0x61 + 10;
}

/// Pure byte-level RFC 8259 JSON scanner that checks whether [bytes] is a
/// valid top-level JSON object whose top-level `"m"` field equals `"claim"`.
///
/// Never allocates any Dart [String] or [Map] containing kit secrets (`sk`/`vk`).
bool _hasTopLevelJsonClaimModeBytes(Uint8List bytes) {
  final len = bytes.length;
  var i = 0;

  void skipWs() {
    while (i < len && _isJsonWhitespace(bytes[i])) {
      i++;
    }
  }

  // Returns: 1 = matches asciiTarget, 0 = valid string mismatch, -1 = invalid.
  int readStringAndMatchAscii(String? asciiTarget) {
    if (i >= len || bytes[i] != 0x22 /* '"' */ ) return -1;
    i++;
    var matched = asciiTarget != null;
    var matchIdx = 0;
    final targetLen = asciiTarget?.length ?? 0;

    while (i < len) {
      final b = bytes[i++];
      if (b == 0x22 /* '"' */ ) {
        if (matched && matchIdx != targetLen) return 0;
        return matched ? 1 : 0;
      }
      if (b < 0x20) {
        // Unescaped control character.
        return -1;
      }
      if (b == 0x5C /* '\\' */ ) {
        if (i >= len) return -1;
        final esc = bytes[i++];
        if (esc == 0x75 /* 'u' */ ) {
          if (i + 4 > len) return -1;
          var code = 0;
          for (var k = 0; k < 4; k++) {
            final hb = bytes[i + k];
            if (!_isHexDigit(hb)) return -1;
            code = (code << 4) | _hexValue(hb);
          }
          i += 4;
          if (matched) {
            if (matchIdx >= targetLen ||
                code != asciiTarget!.codeUnitAt(matchIdx)) {
              matched = false;
            } else {
              matchIdx++;
            }
          }
        } else if (esc == 0x22 ||
            esc == 0x5C ||
            esc == 0x2F ||
            esc == 0x62 ||
            esc == 0x66 ||
            esc == 0x6E ||
            esc == 0x72 ||
            esc == 0x74) {
          if (matched) {
            final decoded = switch (esc) {
              0x22 => 0x22,
              0x5C => 0x5C,
              0x2F => 0x2F,
              0x62 => 0x08,
              0x66 => 0x0C,
              0x6E => 0x0A,
              0x72 => 0x0D,
              _ => 0x09,
            };
            if (matchIdx >= targetLen ||
                decoded != asciiTarget!.codeUnitAt(matchIdx)) {
              matched = false;
            } else {
              matchIdx++;
            }
          }
        } else {
          return -1;
        }
      } else if (matched) {
        if (matchIdx >= targetLen || b != asciiTarget!.codeUnitAt(matchIdx)) {
          matched = false;
        } else {
          matchIdx++;
        }
      }
    }
    // Unterminated string.
    return -1;
  }

  bool matchLiteral(List<int> lit) {
    if (i + lit.length > len) return false;
    for (var k = 0; k < lit.length; k++) {
      if (bytes[i + k] != lit[k]) return false;
    }
    i += lit.length;
    return true;
  }

  bool skipNumber() {
    if (i < len && bytes[i] == 0x2D /* '-' */ ) i++;
    if (i >= len) return false;
    if (bytes[i] == 0x30 /* '0' */ ) {
      i++;
    } else if (bytes[i] >= 0x31 && bytes[i] <= 0x39) {
      while (i < len && bytes[i] >= 0x30 && bytes[i] <= 0x39) {
        i++;
      }
    } else {
      return false;
    }
    if (i < len && bytes[i] == 0x2E /* '.' */ ) {
      i++;
      if (i >= len || bytes[i] < 0x30 || bytes[i] > 0x39) return false;
      while (i < len && bytes[i] >= 0x30 && bytes[i] <= 0x39) {
        i++;
      }
    }
    if (i < len &&
        (bytes[i] == 0x65 /* 'e' */ || bytes[i] == 0x45 /* 'E' */ )) {
      i++;
      if (i < len &&
          (bytes[i] == 0x2B /* '+' */ || bytes[i] == 0x2D /* '-' */ )) {
        i++;
      }
      if (i >= len || bytes[i] < 0x30 || bytes[i] > 0x39) return false;
      while (i < len && bytes[i] >= 0x30 && bytes[i] <= 0x39) {
        i++;
      }
    }
    return true;
  }

  // Iterative JSON value skipper bounded to depth <= 64.
  bool skipJsonValue() {
    const int kObjKeyOrEnd = 1;
    const int kObjColon = 2;
    const int kObjAfterVal = 3;
    const int kArrValOrEnd = 4;
    const int kArrAfterVal = 5;
    const int kMaxDepth = 64;

    final stack = <int>[];
    var expectValue = true;

    while (true) {
      skipWs();
      if (expectValue) {
        if (i >= len) return false;
        final b = bytes[i];
        if (b == 0x7B /* '{' */ ) {
          if (stack.length >= kMaxDepth) return false;
          i++;
          skipWs();
          if (i < len && bytes[i] == 0x7D /* '}' */ ) {
            i++;
            expectValue = false;
          } else {
            stack.add(kObjKeyOrEnd);
            expectValue = false;
          }
        } else if (b == 0x5B /* '[' */ ) {
          if (stack.length >= kMaxDepth) return false;
          i++;
          skipWs();
          if (i < len && bytes[i] == 0x5D /* ']' */ ) {
            i++;
            expectValue = false;
          } else {
            stack.add(kArrValOrEnd);
            expectValue = true;
          }
        } else if (b == 0x22 /* '"' */ ) {
          if (readStringAndMatchAscii(null) < 0) return false;
          expectValue = false;
        } else if (b == 0x74 /* 't' */ ) {
          if (!matchLiteral(const [0x74, 0x72, 0x75, 0x65])) return false;
          expectValue = false;
        } else if (b == 0x66 /* 'f' */ ) {
          if (!matchLiteral(const [0x66, 0x61, 0x6C, 0x73, 0x65])) {
            return false;
          }
          expectValue = false;
        } else if (b == 0x6E /* 'n' */ ) {
          if (!matchLiteral(const [0x6E, 0x75, 0x6C, 0x6C])) return false;
          expectValue = false;
        } else {
          if (!skipNumber()) return false;
          expectValue = false;
        }
      } else {
        if (stack.isEmpty) return true;
        final top = stack.last;
        if (i >= len) return false;
        if (top == kObjKeyOrEnd) {
          if (readStringAndMatchAscii(null) < 0) return false;
          stack[stack.length - 1] = kObjColon;
        } else if (top == kObjColon) {
          if (bytes[i] != 0x3A /* ':' */ ) return false;
          i++;
          stack[stack.length - 1] = kObjAfterVal;
          expectValue = true;
        } else if (top == kObjAfterVal) {
          final b = bytes[i];
          if (b == 0x2C /* ',' */ ) {
            i++;
            stack[stack.length - 1] = kObjKeyOrEnd;
          } else if (b == 0x7D /* '}' */ ) {
            i++;
            stack.removeLast();
          } else {
            return false;
          }
        } else if (top == kArrAfterVal) {
          final b = bytes[i];
          if (b == 0x2C /* ',' */ ) {
            i++;
            stack[stack.length - 1] = kArrValOrEnd;
            expectValue = true;
          } else if (b == 0x5D /* ']' */ ) {
            i++;
            stack.removeLast();
          } else {
            return false;
          }
        } else {
          return false;
        }
      }
      if (!expectValue && stack.isNotEmpty && stack.last == kArrValOrEnd) {
        stack[stack.length - 1] = kArrAfterVal;
      }
    }
  }

  // Optional UTF-8 BOM.
  if (len >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
    i = 3;
  }
  skipWs();
  if (i >= len || bytes[i] != 0x7B /* '{' */ ) return false;
  i++;
  skipWs();
  if (i < len && bytes[i] == 0x7D /* '}' */ ) return false;

  var foundClaim = false;
  var seenModeKey = false;
  while (true) {
    skipWs();
    final keyMatch = readStringAndMatchAscii('m');
    if (keyMatch < 0) return false;
    skipWs();
    if (i >= len || bytes[i] != 0x3A /* ':' */ ) return false;
    i++;
    skipWs();
    if (keyMatch == 1) {
      if (seenModeKey) return false;
      seenModeKey = true;
      if (i < len && bytes[i] == 0x22 /* '"' */ ) {
        final valMatch = readStringAndMatchAscii('claim');
        if (valMatch < 0) return false;
        foundClaim = valMatch == 1;
      } else {
        foundClaim = false;
        if (!skipJsonValue()) return false;
      }
    } else {
      if (!skipJsonValue()) return false;
    }
    skipWs();
    if (i >= len) return false;
    if (bytes[i] == 0x2C /* ',' */ ) {
      i++;
      continue;
    }
    if (bytes[i] == 0x7D /* '}' */ ) {
      i++;
      skipWs();
      return i == len && foundClaim;
    }
    return false;
  }
}

String _localOobBaseName(String path) {
  final sepIdx = path.lastIndexOf(Platform.pathSeparator);
  final slashIdx = path.lastIndexOf('/');
  final cut = sepIdx > slashIdx ? sepIdx : slashIdx;
  return cut >= 0 ? path.substring(cut + 1) : path;
}

(LocalOobFileKind, int)? _classifyLocalOobFileName(String fileName) {
  if (_reSealedManifestV3.hasMatch(fileName)) {
    return (LocalOobFileKind.sealedManifestV3, _kMaxLocalOobManifestBytes);
  }
  if (_rePlainManifestNdjson.hasMatch(fileName)) {
    return (LocalOobFileKind.plainManifestNdjson, _kMaxLocalOobManifestBytes);
  }
  if (_reGuardianKit.hasMatch(fileName)) {
    return (LocalOobFileKind.guardianKit, _kMaxLocalOobGuardianKitBytes);
  }
  if (_reGuardianShare.hasMatch(fileName)) {
    return (LocalOobFileKind.guardianShare, _kMaxLocalOobGuardianShareBytes);
  }
  if (_reRecoveryKit.hasMatch(fileName)) {
    return (
      LocalOobFileKind.completeRecoveryKit,
      _kMaxLocalOobRecoveryKitBytes,
    );
  }
  if (_reSealedProfileV3.hasMatch(fileName)) {
    return (LocalOobFileKind.sealedProfileV3, _kMaxLocalOobSealedProfileBytes);
  }
  return null;
}

void _considerLocalOobCandidateFile(
  String entityPath,
  Set<String> seenNormalized,
  List<DetectedLocalOobRecoveryFile> results,
) {
  if (entityPath.isEmpty) return;
  final fileName = _localOobBaseName(entityPath);
  if (fileName.isEmpty) return;
  final classified = _classifyLocalOobFileName(fileName);
  if (classified == null) return;
  final (kind, maxBytes) = classified;

  final file = File(entityPath);
  final String canonicalParentDir;
  try {
    canonicalParentDir = file.parent.resolveSymbolicLinksSync();
  } catch (_) {
    return;
  }
  final expectedCanonicalPath =
      canonicalParentDir.endsWith(Platform.pathSeparator)
      ? '$canonicalParentDir$fileName'
      : '$canonicalParentDir${Platform.pathSeparator}$fileName';

  // Pre-open lstat & canonical-path check (rejects symlinks and swaps).
  if (FileSystemEntity.typeSync(entityPath, followLinks: false) !=
      FileSystemEntityType.file) {
    return;
  }
  final String preCanonicalPath;
  try {
    preCanonicalPath = file.resolveSymbolicLinksSync();
  } catch (_) {
    return;
  }
  if (preCanonicalPath != expectedCanonicalPath) return;
  if (!seenNormalized.add(preCanonicalPath)) return;

  RandomAccessFile? raf;
  Uint8List? scratch;
  try {
    raf = file.openSync(mode: FileMode.read);
    // Post-open lstat & canonical-path check before reading from open FD.
    if (FileSystemEntity.typeSync(entityPath, followLinks: false) !=
        FileSystemEntityType.file) {
      return;
    }
    final postCanonicalPath = file.resolveSymbolicLinksSync();
    if (postCanonicalPath != expectedCanonicalPath) return;

    // fstat on the open file descriptor (avoids File.statSync followLinks: true).
    final size = raf.lengthSync();
    if (size <= 0 || size > maxBytes) return;

    if (kind == LocalOobFileKind.completeRecoveryKit) {
      final toRead = size < (_kMaxLocalOobRecoveryKitBytes + 1)
          ? size
          : (_kMaxLocalOobRecoveryKitBytes + 1);
      scratch = raf.readSync(toRead);
      if (scratch.isEmpty || scratch.length > _kMaxLocalOobRecoveryKitBytes) {
        return;
      }
      if (!_hasTopLevelJsonClaimModeBytes(scratch)) {
        return;
      }
    } else if (kind == LocalOobFileKind.sealedProfileV3) {
      scratch = raf.readSync(4);
      if (!_hasS3pfMagicBytes(scratch)) {
        return;
      }
    }

    final modifiedEpochMs = file.lastModifiedSync().millisecondsSinceEpoch;
    // Post-lastModifiedSync lstat check so sort order cannot reflect a swapped symlink.
    if (FileSystemEntity.typeSync(entityPath, followLinks: false) !=
        FileSystemEntityType.file) {
      return;
    }
    results.add(
      DetectedLocalOobRecoveryFile(
        fileName: fileName,
        filePath: entityPath,
        kind: kind,
        sizeBytes: size,
        modifiedEpochMs: modifiedEpochMs,
      ),
    );
  } catch (_) {
    return;
  } finally {
    try {
      raf?.closeSync();
    } catch (_) {}
    if (scratch != null && scratch.isNotEmpty) {
      scratch.fillRange(0, scratch.length, 0);
    }
  }
}

/// Scans local directories non-recursively (skipping symlinks and capping
/// entry count) plus optional [extraFilePaths] for saved Out-of-Band recovery
/// artifacts, including numbered browser/SAF duplicate filenames (`(1)`).
///
/// Under `FLUTTER_TEST`, returns empty when [searchDirs] and [extraFilePaths]
/// are both empty so a developer's personal `~/Downloads` never pollutes tests.
List<DetectedLocalOobRecoveryFile> scanLocalOobRecoveryFiles(
  List<String> searchDirs, {
  List<String> extraFilePaths = const <String>[],
  bool? isFlutterTestOverride,
}) {
  final isTest = isFlutterTestOverride ?? isFlutterTestEnvironment();
  if (isTest && searchDirs.isEmpty && extraFilePaths.isEmpty) {
    return const <DetectedLocalOobRecoveryFile>[];
  }
  final effectiveDirs = searchDirs.isNotEmpty
      ? searchDirs
      : _defaultLocalOobSearchDirs();

  final results = <DetectedLocalOobRecoveryFile>[];
  final seenNormalized = <String>{};

  for (final rawDir in effectiveDirs) {
    final trimmedDir = rawDir.trim();
    if (trimmedDir.isEmpty) continue;
    final dir = Directory(trimmedDir);
    if (FileSystemEntity.typeSync(trimmedDir, followLinks: false) !=
        FileSystemEntityType.directory) {
      continue;
    }
    var scanned = 0;
    try {
      for (final entity in dir.listSync(recursive: false, followLinks: false)) {
        if (++scanned > _kMaxLocalOobScanEntriesPerDir) break;
        _considerLocalOobCandidateFile(entity.path, seenNormalized, results);
      }
    } catch (_) {
      continue;
    }
  }

  for (final rawPath in extraFilePaths) {
    final trimmedPath = rawPath.trim();
    if (trimmedPath.isEmpty) continue;
    try {
      _considerLocalOobCandidateFile(trimmedPath, seenNormalized, results);
    } catch (_) {}
  }

  results.sort((a, b) => b.modifiedEpochMs.compareTo(a.modifiedEpochMs));
  return results;
}

/// Off-UI-thread background variant of [scanLocalOobRecoveryFiles] using
/// [Isolate.run] on native platforms.
Future<List<DetectedLocalOobRecoveryFile>> scanLocalOobRecoveryFilesAsync(
  List<String> searchDirs, {
  List<String> extraFilePaths = const <String>[],
  bool? isFlutterTestOverride,
}) {
  final dirsCopy = List<String>.unmodifiable(searchDirs);
  final extrasCopy = List<String>.unmodifiable(extraFilePaths);
  return Isolate.run(
    () => scanLocalOobRecoveryFiles(
      dirsCopy,
      extraFilePaths: extrasCopy,
      isFlutterTestOverride: isFlutterTestOverride,
    ),
  );
}

/// Resolves the app-private default `.s3nomi-profile.v3` path matching Rust's
/// `resolve_default_sealed_profile_path()` convention on desktop/iOS platforms.
/// Returns `null` on Android so Rust resolves `/data/user/<uid>/<pkg>/files/s3nomi/.s3nomi-profile.v3`.
String? resolveDefaultLocalSealedProfilePath() {
  if (Platform.isAndroid) {
    return null;
  }
  final env = Platform.environment;
  if (Platform.isWindows) {
    final appData = env['APPDATA']?.trim() ?? '';
    if (appData.isNotEmpty) {
      return '$appData\\s3nomi\\.s3nomi-profile.v3';
    }
    final localAppData = env['LOCALAPPDATA']?.trim() ?? '';
    if (localAppData.isNotEmpty) {
      return '$localAppData\\s3nomi\\.s3nomi-profile.v3';
    }
    final userProfile = env['USERPROFILE']?.trim() ?? '';
    if (userProfile.isNotEmpty) {
      return '$userProfile\\s3nomi\\.s3nomi-profile.v3';
    }
    return null;
  }
  final home = env['HOME']?.trim() ?? '';
  if (Platform.isMacOS || Platform.isIOS) {
    if (home.isNotEmpty) {
      return '$home/Library/Application Support/s3nomi/.s3nomi-profile.v3';
    }
    return null;
  }
  final xdgConfig = env['XDG_CONFIG_HOME']?.trim() ?? '';
  if (xdgConfig.isNotEmpty) {
    return '$xdgConfig/s3nomi/.s3nomi-profile.v3';
  }
  if (home.isNotEmpty) {
    return '$home/.config/s3nomi/.s3nomi-profile.v3';
  }
  return null;
}

Future<({String savedTarget, T meta})?> saveProducedBytesInteractiveOnWeb<T>({
  required String suggestedFileName,
  required Future<({Uint8List bytes, T meta})> Function() produceBytes,
}) {
  throw UnsupportedError(
    'saveProducedBytesInteractiveOnWeb is only used on Web',
  );
}
