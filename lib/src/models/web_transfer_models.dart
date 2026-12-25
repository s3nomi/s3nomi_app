import 'dart:typed_data';

import '../rust/api/client.dart';

/// 8 MiB streaming frame size matching `STREAM_CHUNK_PLAIN_LEN` (`1 << 23`).
const int kWebStreamChunkBytes = 8 * 1024 * 1024;

/// 1 GiB tab-memory safety cap for the `Blob` download fallback on desktop browsers without
/// `showSaveFilePicker` (`FileSystemWritableFileStream` has no tab-memory ceiling).
const int kMaxWebBlobDownloadBytes = 1024 * 1024 * 1024;

/// 200 MiB tab-memory safety cap for `Blob` downloads on mobile / low-memory browsers to avoid
/// iOS WebKit tab reloads wiping an unlocked RAM-only session (`44.4`).
const int kMaxMobileWebBlobDownloadBytes = 200 * 1024 * 1024;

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

/// Classification of locally saved Out-of-Band recovery artifacts discovered on device.
enum LocalOobFileKind {
  sealedManifestV3,
  plainManifestNdjson,
  completeRecoveryKit,
  guardianKit,
  guardianShare,
  sealedProfileV3,
}

/// Non-secret metadata describing a locally saved Out-of-Band recovery file.
class DetectedLocalOobRecoveryFile {
  final String fileName;
  final String filePath;
  final LocalOobFileKind kind;
  final int sizeBytes;
  final int modifiedEpochMs;

  const DetectedLocalOobRecoveryFile({
    required this.fileName,
    required this.filePath,
    required this.kind,
    required this.sizeBytes,
    required this.modifiedEpochMs,
  });

  bool get isManifestOrGuardianKit =>
      kind == LocalOobFileKind.sealedManifestV3 ||
      kind == LocalOobFileKind.plainManifestNdjson ||
      kind == LocalOobFileKind.guardianKit;
}
