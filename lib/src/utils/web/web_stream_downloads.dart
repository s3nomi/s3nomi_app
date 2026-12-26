import 'dart:js_interop';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';

import '../../models/folder_transfer_models.dart';
import '../../models/web_transfer_models.dart';
import '../../rust/api/client.dart';
import '../../rust/api/payload.dart';
import '../s3nomi_error_formatter.dart';
import '../s3nomi_ffi_validators.dart';
import '../streaming_download_pump.dart';
import '../web_runtime_config.dart';
import '../zip_stream_writer.dart';
import 'fsa_dom_types.dart';
import 'web_oob_stream_pump.dart';
import 'web_oob_webrtc_client.dart';
import 'web_staging_fs.dart';

WebDownloadObserver? _debugWebDownloadObserver;

WebDownloadObserver? get debugWebDownloadObserver => _debugWebDownloadObserver;

/// Registers or clears (`null`) a test-only download observer and bridges it to
/// `globalThis.__s3nomiTestDownloadHook` so both Dart streaming downloads and
/// WASM-direct `trigger_wasm_browser_download` saves are observable in Chrome tests
/// with zero in-memory buffer retention in production.
@visibleForTesting
void setDebugWebDownloadObserver(WebDownloadObserver? observer) {
  _debugWebDownloadObserver = observer;
  if (observer == null) {
    jsTestDownloadHook = null;
    jsDeleteGlobalProperty(jsGlobalThis, '__s3nomiTestDownloadHook'.toJS);
  } else {
    jsTestDownloadHook =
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
                active.onDownloadChunk?.call(
                  pathStr,
                  chunkIndex.toDartDouble.toInt(),
                  copy,
                );
              } finally {
                copy.fillRange(0, copy.length, 0);
              }
              if (isComplete.toDart) {
                active.onDownloadComplete?.call(
                  pathStr,
                  totalBytes.toDartDouble.toInt(),
                  blake3Hex.toDart,
                );
              }
            })
            .toJS;
  }
}

/// Synchronizes `<html lang="..." dir="...">` on the host Web document so browser
/// screen readers (VoiceOver, NVDA, JAWS, ChromeVox, Orca) select the matching
/// voice/phonetics for ARIA live announcements and semantic elements.
void syncPlatformDocumentLocale({
  required String languageTag,
  required bool isRtl,
}) {
  try {
    final htmlEl = jsDocument?.documentElement;
    if (htmlEl == null) return;
    htmlEl.setAttribute('lang', languageTag);
    htmlEl.setAttribute('dir', isRtl ? 'rtl' : 'ltr');
  } catch (_) {}
}

/// Resolves bounded concurrent Web transfer workers (`2` on mobile/iPadOS/low-memory Web,
/// `4` on desktop Web), matching the Rust WASM `WorkerPool` cap in `rust/src/api/mod.rs`.
int getEffectiveWebTransferWorkers() {
  try {
    final nav = jsNavigator;
    if (nav == null) return 4;
    final ua = nav.userAgent?.toDart ?? '';
    final hcRaw = nav.hardwareConcurrency;
    final hc = (hcRaw != null && hcRaw.isA<JSNumber>())
        ? (hcRaw as JSNumber).toDartDouble.toInt()
        : null;
    final dmRaw = nav.deviceMemory;
    final dm = (dmRaw != null && dmRaw.isA<JSNumber>())
        ? (dmRaw as JSNumber).toDartDouble
        : null;
    final tpRaw = nav.maxTouchPoints;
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

/// Resolves the effective `Blob` download memory ceiling (`200 MiB` on mobile/iPadOS/low-memory
/// browsers, `1 GiB` on desktop browsers) (`44.4`).
int getWebNavigatorMaxTouchPoints() {
  try {
    final nav = jsNavigator;
    if (nav == null) return 0;
    final tpRaw = nav.maxTouchPoints;
    return (tpRaw != null && tpRaw.isA<JSNumber>())
        ? (tpRaw as JSNumber).toDartDouble.toInt()
        : 0;
  } catch (_) {
    return 0;
  }
}

int getEffectiveMaxWebBlobDownloadBytes() {
  try {
    final nav = jsNavigator;
    if (nav == null) return kMaxWebBlobDownloadBytes;
    final ua = nav.userAgent?.toDart ?? '';
    final dmRaw = nav.deviceMemory;
    final dm = (dmRaw != null && dmRaw.isA<JSNumber>())
        ? (dmRaw as JSNumber).toDartDouble
        : null;
    final tpRaw = nav.maxTouchPoints;
    final tp = (tpRaw != null && tpRaw.isA<JSNumber>())
        ? (tpRaw as JSNumber).toDartDouble.toInt()
        : 0;
    return isMobileOrLowMemoryWebEnvironment(
          userAgent: ua,
          deviceMemoryGb: dm,
          maxTouchPoints: tp,
        )
        ? kMaxMobileWebBlobDownloadBytes
        : kMaxWebBlobDownloadBytes;
  } catch (_) {
    return kMaxWebBlobDownloadBytes;
  }
}

void _zeroAndClearBlobChunkCopies(List<Uint8List> copies, List<JSAny?> parts) {
  for (final buf in copies) {
    buf.fillRange(0, buf.length, 0);
  }
  copies.clear();
  parts.clear();
}

bool _triggerAnchorDownloadFromParts(String safeName, JSArray<JSAny?> parts) {
  final doc = jsDocument;
  final urlObj = jsUrlNamespace;
  if (doc == null || urlObj == null) return false;
  final DomBlob blob;
  final String objectUrl;
  try {
    blob = DomBlob(parts, BlobPropertyBag(type: 'application/octet-stream'));
    objectUrl = urlObj.createObjectURL(blob);
  } catch (_) {
    return false;
  }
  try {
    final anchor = doc.createElement('a') as DomHtmlAnchorElement;
    anchor.href = objectUrl;
    anchor.download = safeName;
    final body = doc.body;
    if (body != null) {
      body.appendChild(anchor);
    }
    anchor.click();
    if (body != null) {
      body.removeChild(anchor);
    }
  } catch (_) {
    try {
      urlObj.revokeObjectURL(objectUrl);
    } catch (_) {}
    return false;
  }

  Future<void>.delayed(const Duration(seconds: 60), () {
    try {
      urlObj.revokeObjectURL(objectUrl);
    } catch (_) {}
  });
  return true;
}

/// Triggers a browser file download via `Blob` + `URL.createObjectURL` + `<a download>`,
/// zeroizes `bytes` immediately, and retains ZERO duplicate in-memory copies in production.
bool triggerBrowserDownload(String fileName, Uint8List bytes) {
  try {
    final safeName = s3SanitizeBridgeFilename(fileName);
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

/// Saves an exported in-memory archive (such as `.s3nomi-manifest.v3` or `.ndjson`) on Web via
/// interactive `window.showSaveFilePicker` when available, falling back to `Blob` download, and
/// zero-fill scrubs `bytes` in `finally` (`34.4`). Returns `null` on user cancellation.
Future<String?> saveBytesInteractiveOnWeb({
  required String suggestedFileName,
  required Uint8List bytes,
}) async {
  final safeName = s3SanitizeBridgeFilename(suggestedFileName);
  try {
    if (canUseInteractiveFileSystemAccess(
      jsShowSaveFilePickerProp,
      hasDebugDownloadObserver: _debugWebDownloadObserver != null,
    )) {
      FileSystemFileHandle? picked;
      try {
        picked = await jsShowSaveFilePicker(
          SaveFilePickerOptions(suggestedName: safeName),
        ).toDart;
      } catch (pickerErr) {
        final kind = classifyJsPickerException(pickerErr);
        if (kind == WebPickerFailureKind.userCancelled) {
          return null;
        }
        if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
          rethrow;
        }
        picked = null;
      }
      if (picked != null) {
        final writable = await picked.createWritable().toDart;
        try {
          final jsChunk = Uint8List.fromList(bytes).toJS;
          await writable.write(jsChunk).toDart;
          await writable.close().toDart;
          final pickedName = picked.name?.toDart;
          final effective = (pickedName != null && pickedName.trim().isNotEmpty)
              ? pickedName.trim()
              : safeName;
          _debugWebDownloadObserver?.onDownloadChunk?.call(effective, 0, bytes);
          _debugWebDownloadObserver?.onDownloadComplete?.call(
            effective,
            bytes.length,
            '',
          );
          return effective;
        } catch (_) {
          try {
            await writable.abort().toDart;
          } catch (_) {}
          rethrow;
        }
      }
    }

    if (!triggerBrowserDownload(safeName, bytes)) {
      throw StateError('Browser download failed for $safeName');
    }
    return 'Downloads/$safeName';
  } finally {
    bytes.fillRange(0, bytes.length, 0);
  }
}

/// Streams a remote S3 object in authenticated 8 MiB frames on Web (**Out-of-Band WebRTC Direct**
/// first via `web/pkg-oob/`, falling back strictly to HTTP `Range` + `If-Match` when `"spooled"`
/// or `OutOfBandUdpBlocked`) (`34.4`).
///
/// - Prompts `window.showSaveFilePicker()` **immediately** while transient user activation is
///   active, returning `null` cleanly if the user cancels (`AbortError`).
/// - Falls back seamlessly to a multi-part `Blob` download capped at `kMaxWebBlobDownloadBytes`
///   (`1 GiB`) when `showSaveFilePicker` is unavailable or blocked by browser policy.
Future<String?> streamDownloadObjectOnWeb({
  required S3NomiSession session,
  required String key,
  required String targetPathOrName,
  String? bucket,
  bool allowFilePicker = false,
  bool rawCiphertext = false,
}) async {
  final safeName = s3SanitizeBridgeFilename(targetPathOrName);

  FileSystemFileHandle? pickedFileHandle;
  String effectiveSavedName = safeName;
  if (allowFilePicker &&
      canUseInteractiveFileSystemAccess(
        jsShowSaveFilePickerProp,
        hasDebugDownloadObserver: _debugWebDownloadObserver != null,
      )) {
    if (!rawCiphertext && !session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    try {
      pickedFileHandle = await jsShowSaveFilePicker(
        SaveFilePickerOptions(suggestedName: safeName),
      ).toDart;
      final pickedName = pickedFileHandle.name?.toDart;
      if (pickedName != null && pickedName.trim().isNotEmpty) {
        effectiveSavedName = pickedName.trim();
      }
    } catch (pickerErr) {
      final kind = classifyJsPickerException(pickerErr);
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
    final writable = await pickedFileHandle.createWritable().toDart;
    WebOobPreparedDownload? oobDl;
    StreamingDownloadSession? dl;
    try {
      oobDl = await WebOobPreparedDownload.tryOpen(
        session: session,
        key: key,
        bucket: bucket,
        rawCiphertext: rawCiphertext,
      );
      final int writtenBytes;
      final String blake3Hex;
      if (oobDl != null) {
        writtenBytes = await oobDl.pumpToSink(
          onChunk: (chunkIdx, chunk) async {
            final jsChunk = Uint8List.fromList(chunk).toJS;
            await writable.write(jsChunk).toDart;
            _debugWebDownloadObserver?.onDownloadChunk?.call(
              targetPathOrName,
              chunkIdx,
              chunk,
            );
          },
        );
        blake3Hex = oobDl.blake3Hex();
      } else {
        dl = await session.beginStreamingDownloadMode(
          key: key,
          bucket: bucket,
          rawCiphertext: rawCiphertext,
        );
        writtenBytes = await pumpStreamingDownloadToSink(
          session: session,
          download: dl,
          onChunk: (chunkIdx, chunk) async {
            final jsChunk = Uint8List.fromList(chunk).toJS;
            await writable.write(jsChunk).toDart;
            _debugWebDownloadObserver?.onDownloadChunk?.call(
              targetPathOrName,
              chunkIdx,
              chunk,
            );
          },
        );
        blake3Hex = dl.blake3Hex();
      }
      await writable.close().toDart;
      _debugWebDownloadObserver?.onDownloadComplete?.call(
        targetPathOrName,
        writtenBytes,
        blake3Hex,
      );
      return effectiveSavedName;
    } catch (e) {
      try {
        await writable.abort().toDart;
      } catch (_) {}
      try {
        final removeFn = pickedFileHandle.removeProp;
        if (removeFn != null && removeFn.isA<JSFunction>()) {
          await pickedFileHandle.remove().toDart;
        }
      } catch (_) {}
      rethrow;
    } finally {
      oobDl?.dispose();
      dl?.dispose();
    }
  }

  final oobBlobDl = await WebOobPreparedDownload.tryOpen(
    session: session,
    key: key,
    bucket: bucket,
    rawCiphertext: rawCiphertext,
  );
  if (oobBlobDl != null) {
    final parts = <JSAny?>[];
    final chunkCopies = <Uint8List>[];
    try {
      final totalPlain = oobBlobDl.totalOutputBytes;
      final blobCap = getEffectiveMaxWebBlobDownloadBytes();
      if (totalPlain > blobCap) {
        final capLabel = blobCap == kMaxMobileWebBlobDownloadBytes
            ? '200 MiB mobile'
            : '1 GiB';
        throw S3nomiError(
          code: S3nomiErrorCode.objectTooLargeForBuffer,
          message:
              'Browser Blob download size ($totalPlain bytes) exceeds $capLabel tab-memory safety limit; '
              'use a Chromium browser supporting File System Access or the native desktop/mobile client.',
        );
      }
      final totalWritten = await oobBlobDl.pumpToSink(
        onChunk: (chunkIdx, chunk) {
          if (chunk.isNotEmpty) {
            final copy = Uint8List.fromList(chunk);
            chunkCopies.add(copy);
            parts.add(copy.toJS);
          }
          _debugWebDownloadObserver?.onDownloadChunk?.call(
            targetPathOrName,
            chunkIdx,
            chunk,
          );
        },
      );
      if (!_triggerAnchorDownloadFromParts(safeName, parts.toJS)) {
        throw StateError('Browser download failed for $safeName');
      }
      _zeroAndClearBlobChunkCopies(chunkCopies, parts);
      _debugWebDownloadObserver?.onDownloadComplete?.call(
        targetPathOrName,
        totalWritten,
        oobBlobDl.blake3Hex(),
      );
      return targetPathOrName.contains('/')
          ? targetPathOrName
          : 'Downloads/$safeName';
    } finally {
      _zeroAndClearBlobChunkCopies(chunkCopies, parts);
      oobBlobDl.dispose();
    }
  }

  final dl = await session.beginStreamingDownloadMode(
    key: key,
    bucket: bucket,
    rawCiphertext: rawCiphertext,
  );
  final parts = <JSAny?>[];
  final chunkCopies = <Uint8List>[];
  try {
    final totalPlain = dl.totalPlaintextBytes().toInt();
    final blobCap = getEffectiveMaxWebBlobDownloadBytes();
    if (totalPlain > blobCap) {
      final capLabel = blobCap == kMaxMobileWebBlobDownloadBytes
          ? '200 MiB mobile'
          : '1 GiB';
      throw S3nomiError(
        code: S3nomiErrorCode.objectTooLargeForBuffer,
        message:
            'Browser Blob download size ($totalPlain bytes) exceeds $capLabel tab-memory safety limit; '
            'use a Chromium browser supporting File System Access or the native desktop/mobile client.',
      );
    }

    final totalWritten = await pumpStreamingDownloadToSink(
      session: session,
      download: dl,
      onChunk: (chunkIdx, chunk) {
        if (chunk.isNotEmpty) {
          final copy = Uint8List.fromList(chunk);
          chunkCopies.add(copy);
          parts.add(copy.toJS);
        }
        _debugWebDownloadObserver?.onDownloadChunk?.call(
          targetPathOrName,
          chunkIdx,
          chunk,
        );
      },
    );

    if (!_triggerAnchorDownloadFromParts(safeName, parts.toJS)) {
      throw StateError('Browser download failed for $safeName');
    }
    _zeroAndClearBlobChunkCopies(chunkCopies, parts);
    _debugWebDownloadObserver?.onDownloadComplete?.call(
      targetPathOrName,
      totalWritten,
      dl.blake3Hex(),
    );
    return targetPathOrName.contains('/')
        ? targetPathOrName
        : 'Downloads/$safeName';
  } finally {
    _zeroAndClearBlobChunkCopies(chunkCopies, parts);
    dl.dispose();
  }
}

Future<FileSystemDirectoryHandle?> _getSubdirectoryHandle(
  FileSystemDirectoryHandle parentDir,
  String rawSegment, {
  required bool create,
}) async {
  final safeSeg = s3SanitizeLocalSegment(rawSegment, fallback: 'folder');
  try {
    return await parentDir
        .getDirectoryHandle(
          safeSeg,
          FileSystemGetDirectoryOptions(create: create),
        )
        .toDart;
  } catch (_) {
    if (!create) return null;
    rethrow;
  }
}

List<String> _sanitizeWebRelativeSegments(String rawRelPath) {
  final cleanRel = s3SanitizeDownloadPathForOs(
    relPath: rawRelPath,
    osName: 'windows',
  );
  if (cleanRel.isEmpty) return const [];
  return cleanRel
      .split('/')
      .where((s) => s.isNotEmpty && s != '.' && s != '..')
      .map((s) => s3SanitizeLocalSegment(s, fallback: 'unnamed'))
      .toList();
}

String _deriveHydratePrefixFromFiles(List<WebFolderFileEntry> files) {
  if (files.isEmpty) return '';
  final first = files.first;
  if (first.key.endsWith(first.relPath)) {
    final prefixLen = first.key.length - first.relPath.length;
    if (prefixLen > 0 && prefixLen <= first.key.length) {
      return first.key.substring(0, prefixLen);
    }
    return '';
  }
  final cleanSegCount = _sanitizeWebRelativeSegments(first.relPath).length;
  var end = first.key.length;
  var segsRemaining = cleanSegCount;
  while (segsRemaining > 0 && end > 0) {
    final slash = first.key.lastIndexOf('/', end - 1);
    if (slash < 0) {
      end = 0;
      break;
    }
    end = slash;
    segsRemaining--;
  }
  var prefix = end > 0 ? first.key.substring(0, end + 1) : '';
  if (files.length > 1) {
    for (final f in files.skip(1)) {
      while (prefix.isNotEmpty && !f.key.startsWith(prefix)) {
        final trimAt = prefix.length >= 2
            ? prefix.lastIndexOf('/', prefix.length - 2)
            : -1;
        prefix = trimAt >= 0 ? prefix.substring(0, trimAt + 1) : '';
      }
      if (prefix.isEmpty) break;
    }
  }
  return prefix;
}

Map<String, String> _deduplicateWebEntryRelPaths(
  List<WebFolderFileEntry> files,
) {
  final out = <String, String>{};
  final used = <String>{};
  for (final f in files) {
    final segs = _sanitizeWebRelativeSegments(f.relPath);
    final baseRel = segs.isNotEmpty
        ? segs.join('/')
        : s3SanitizeDownloadFilename(f.key);
    out[f.key] = deduplicateCleanRelativeDownloadPath(
      baseRel,
      used,
      caseInsensitive: true,
    );
  }
  return out;
}

Future<bool> _directoryTreeFileExists(
  FileSystemDirectoryHandle baseFolderHandle,
  String relPath,
) async {
  final segs = _sanitizeWebRelativeSegments(relPath);
  if (segs.isEmpty) return false;
  FileSystemDirectoryHandle currentDir = baseFolderHandle;
  for (int i = 0; i < segs.length - 1; i++) {
    final nextDir = await _getSubdirectoryHandle(
      currentDir,
      segs[i],
      create: false,
    );
    if (nextDir == null) return false;
    currentDir = nextDir;
  }
  final leaf = s3SanitizeBridgeFilename(segs.last);
  try {
    await currentDir
        .getFileHandle(leaf, FileSystemGetFileOptions(create: false))
        .toDart;
    return true;
  } catch (_) {
    return false;
  }
}

Future<FileSystemDirectoryHandle> _ensureNestedParentDir(
  FileSystemDirectoryHandle baseFolderHandle,
  List<String> dirSegments,
) async {
  FileSystemDirectoryHandle current = baseFolderHandle;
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
  bool rawCiphertext = false,
  Future<bool> Function()? confirmForceRawCiphertext,
}) async {
  final safeFolderName = s3SanitizeLocalSegment(
    folderDirName,
    fallback: 'downloaded_folder',
  );

  FileSystemDirectoryHandle? pickedRootDirHandle;
  if (canUseInteractiveFileSystemAccess(
    jsShowDirectoryPickerProp,
    hasDebugDownloadObserver: _debugWebDownloadObserver != null,
  )) {
    if (files.isNotEmpty && !rawCiphertext && !session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    try {
      pickedRootDirHandle = await jsShowDirectoryPicker(
        DirectoryPickerOptions(mode: 'readwrite'),
      ).toDart;
    } catch (pickerErr) {
      final kind = classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
      pickedRootDirHandle = null;
    }
  }

  final cleanRelByKey = _deduplicateWebEntryRelPaths(files);

  if (pickedRootDirHandle != null) {
    final parentName = pickedRootDirHandle.name?.toDart ?? 'Selected Folder';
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
        if (await _directoryTreeFileExists(
          existingBaseDir,
          cleanRelByKey[f.key] ?? f.relPath,
        )) {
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
      final dirSegs = _sanitizeWebRelativeSegments(emptyRel);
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
    String? lastOtherError;
    S3nomiErrorCode? lastOtherErrorCode;
    String? lastBespokeError;

    if (files.isNotEmpty &&
        !session.isDisposed &&
        !session.isOobRecoveryOnly()) {
      final hydratePrefix = _deriveHydratePrefixFromFiles(files);
      if (hydratePrefix.isNotEmpty) {
        try {
          await session.hydratePrefixCoordinates(
            prefix: hydratePrefix,
            bucket: bucket,
          );
        } catch (_) {}
      }
    }

    final effectiveCap = maxWorkers.clamp(1, getEffectiveWebTransferWorkers());
    final bespokeFailedEntries = <WebFolderFileEntry>[];

    Future<bool> runFsaBatchPass(
      List<WebFolderFileEntry> passFiles, {
      required bool passRaw,
      required List<WebFolderFileEntry> collectBespokeFailures,
    }) async {
      if (passFiles.isEmpty) return true;
      final groups = groupWebFolderFilesByAutonomiContainer(
        session: session,
        files: passFiles,
        bucket: bucket,
      );
      final desiredWorkers = groups.length.clamp(1, effectiveCap);
      final acquiredSlots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
        desiredWorkers,
        shouldAbort: shouldAbort,
      );
      if (acquiredSlots <= 0 || shouldAbort()) {
        if (acquiredSlots > 0) {
          TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots);
        }
        return false;
      }
      final workerCount = acquiredSlots.clamp(1, desiredWorkers);
      if (acquiredSlots > workerCount) {
        TransferWorkerPoolLimiter.releaseWorkerSlots(
          acquiredSlots - workerCount,
        );
      }

      int nextGroupIdx = 0;
      Future<void> runFsaWorker() async {
        try {
          while (!shouldAbort()) {
            final groupIdx = nextGroupIdx++;
            if (groupIdx >= groups.length) break;
            final group = groups[groupIdx];
            final lease = await WebOobBatchContainerLease.acquireIfCoBatched(
              session: session,
              group: group,
            );
            try {
              for (final entry in group.entries) {
                if (shouldAbort()) break;
                final dedupedRel = cleanRelByKey[entry.key] ?? entry.relPath;
                final segs = _sanitizeWebRelativeSegments(dedupedRel);
                if (segs.isEmpty) continue;
                final cleanRelJoined = segs.join('/');
                final leafName = s3SanitizeBridgeFilename(segs.last);
                onProgress(leafName, downloadedFiles, failedFiles);

                FileSystemDirectoryHandle? parentDir;
                FileSystemWritableFileStream? writable;
                bool existedBefore = false;
                WebOobPreparedDownload? oobDl;
                StreamingDownloadSession? dl;
                try {
                  oobDl = await WebOobPreparedDownload.tryOpen(
                    session: session,
                    key: entry.key,
                    bucket: bucket,
                    rawCiphertext: passRaw,
                    shouldAbort: shouldAbort,
                  );
                  if (oobDl == null) {
                    dl = await session.beginStreamingDownloadMode(
                      key: entry.key,
                      bucket: bucket,
                      rawCiphertext: passRaw,
                    );
                  }

                  parentDir = await _ensureNestedParentDir(
                    targetFolderHandle,
                    segs.sublist(0, segs.length - 1),
                  );
                  try {
                    await parentDir
                        .getFileHandle(
                          leafName,
                          FileSystemGetFileOptions(create: false),
                        )
                        .toDart;
                    existedBefore = true;
                  } catch (_) {
                    existedBefore = false;
                  }

                  final fileHandle = await parentDir
                      .getFileHandle(
                        leafName,
                        FileSystemGetFileOptions(create: true),
                      )
                      .toDart;
                  final activeWritable = await fileHandle
                      .createWritable()
                      .toDart;
                  writable = activeWritable;

                  final int written;
                  final String blake3Hex;
                  if (oobDl != null) {
                    written = await oobDl.pumpToSink(
                      shouldAbort: shouldAbort,
                      onChunk: (chunkIdx, chunk) async {
                        final jsChunk = Uint8List.fromList(chunk).toJS;
                        await activeWritable.write(jsChunk).toDart;
                        _debugWebDownloadObserver?.onDownloadChunk?.call(
                          '$safeFolderName/$cleanRelJoined',
                          chunkIdx,
                          chunk,
                        );
                      },
                    );
                    blake3Hex = oobDl.blake3Hex();
                  } else {
                    written = await pumpStreamingDownloadToSink(
                      session: session,
                      download: dl!,
                      shouldAbort: shouldAbort,
                      onChunk: (chunkIdx, chunk) async {
                        final jsChunk = Uint8List.fromList(chunk).toJS;
                        await activeWritable.write(jsChunk).toDart;
                        _debugWebDownloadObserver?.onDownloadChunk?.call(
                          '$safeFolderName/$cleanRelJoined',
                          chunkIdx,
                          chunk,
                        );
                      },
                    );
                    blake3Hex = dl.blake3Hex();
                  }
                  await activeWritable.close().toDart;
                  writable = null;
                  _debugWebDownloadObserver?.onDownloadComplete?.call(
                    '$safeFolderName/$cleanRelJoined',
                    written,
                    blake3Hex,
                  );
                  downloadedFiles++;
                } catch (e) {
                  if (writable != null) {
                    try {
                      await writable.abort().toDart;
                    } catch (_) {}
                  }
                  if (!existedBefore && parentDir != null) {
                    try {
                      await parentDir.removeEntry(leafName).toDart;
                    } catch (_) {}
                  }
                  if (shouldAbort()) break;
                  final errCode = S3nomiErrorFormatter.codeOf(e);
                  failedFiles++;
                  if (!passRaw &&
                      errCode == S3nomiErrorCode.nonV3BespokeCiphertext) {
                    collectBespokeFailures.add(entry);
                    lastBespokeError = S3nomiErrorFormatter.cleanMessage(e);
                  } else {
                    lastOtherError = S3nomiErrorFormatter.cleanMessage(e);
                    lastOtherErrorCode = errCode;
                  }
                } finally {
                  oobDl?.dispose();
                  dl?.dispose();
                }
                onProgress(leafName, downloadedFiles, failedFiles);
              }
            } finally {
              lease.close();
            }
          }
        } finally {
          TransferWorkerPoolLimiter.releaseWorkerSlots(1);
        }
      }

      await Future.wait(
        List<Future<void>>.generate(workerCount, (_) => runFsaWorker()),
      );
      return !shouldAbort();
    }

    if (!await runFsaBatchPass(
      files,
      passRaw: rawCiphertext,
      collectBespokeFailures: bespokeFailedEntries,
    )) {
      return null;
    }

    if (!rawCiphertext &&
        bespokeFailedEntries.isNotEmpty &&
        confirmForceRawCiphertext != null &&
        !shouldAbort()) {
      final confirmed = await confirmForceRawCiphertext();
      if (confirmed && !shouldAbort()) {
        failedFiles -= bespokeFailedEntries.length;
        lastBespokeError = null;
        onProgress(null, downloadedFiles, failedFiles);
        if (!await runFsaBatchPass(
          bespokeFailedEntries,
          passRaw: true,
          collectBespokeFailures: <WebFolderFileEntry>[],
        )) {
          return null;
        }
      }
    }

    if (shouldAbort()) return null;
    final resolvedErr = lastOtherError ?? lastBespokeError;
    final resolvedCode =
        lastOtherErrorCode ??
        (lastBespokeError != null
            ? S3nomiErrorCode.nonV3BespokeCiphertext
            : null);
    return WebFolderDownloadResult(
      destinationLabel: previewPath,
      downloadedFiles: downloadedFiles,
      failedFiles: failedFiles,
      lastError: resolvedErr,
      lastErrorCode: resolvedCode,
      usedZipArchive: false,
    );
  }

  // Fallback Mode: Stream a single `<folderDirName>.zip` archive preserving nested paths.
  final zipFileName = '$safeFolderName.zip';
  FileSystemFileHandle? zipSaveHandle;
  String savedZipLabel = 'Downloads/$zipFileName';
  if (canUseInteractiveFileSystemAccess(
    jsShowSaveFilePickerProp,
    hasDebugDownloadObserver: _debugWebDownloadObserver != null,
  )) {
    if (files.isNotEmpty && !rawCiphertext && !session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    try {
      zipSaveHandle = await jsShowSaveFilePicker(
        SaveFilePickerOptions(suggestedName: zipFileName),
      ).toDart;
      final chosenName = zipSaveHandle.name?.toDart;
      if (chosenName != null && chosenName.trim().isNotEmpty) {
        savedZipLabel = chosenName.trim();
      }
    } catch (pickerErr) {
      final kind = classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
      zipSaveHandle = null;
    }
  }

  FileSystemWritableFileStream? zipWritable;
  final zipBlobParts = <JSAny?>[];
  final zipBufferTracker = WebZipBlobBufferTracker(
    resolveBlobCapBytes: getEffectiveMaxWebBlobDownloadBytes,
  );
  int zipAccumulatedBytes = 0;
  int zipObserverChunkIdx = 0;

  if (zipSaveHandle != null) {
    zipWritable = await zipSaveHandle.createWritable().toDart;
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
        await zipWritable.abort().toDart;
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
          final segCopy = Uint8List.fromList(zipSegment);
          try {
            await zipWritable.write(segCopy.toJS).toDart;
          } finally {
            segCopy.fillRange(0, segCopy.length, 0);
          }
        } else {
          final copy = zipBufferTracker.recordSegment(zipSegment);
          if (copy != null) {
            zipBlobParts.add(copy.toJS);
          }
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
      final dirSegs = _sanitizeWebRelativeSegments(emptyRel);
      if (dirSegs.isNotEmpty) {
        await zipWriter.addDirectory('$safeFolderName/${dirSegs.join('/')}');
      }
    }

    if (files.isNotEmpty &&
        !session.isDisposed &&
        !session.isOobRecoveryOnly()) {
      final hydratePrefix = _deriveHydratePrefixFromFiles(files);
      if (hydratePrefix.isNotEmpty) {
        try {
          await session.hydratePrefixCoordinates(
            prefix: hydratePrefix,
            bucket: bucket,
          );
        } catch (_) {}
      }
    }

    final zipGroups = groupWebFolderFilesByAutonomiContainer(
      session: session,
      files: files,
      bucket: bucket,
    );
    bool? zipForceRawBespokeDecision;
    for (final group in zipGroups) {
      if (shouldAbort()) throw const TransferCancelledException();
      final lease = await WebOobBatchContainerLease.acquireIfCoBatched(
        session: session,
        group: group,
      );
      try {
        for (final entry in group.entries) {
          if (shouldAbort()) throw const TransferCancelledException();
          final dedupedRel = cleanRelByKey[entry.key] ?? entry.relPath;
          final entrySegs = _sanitizeWebRelativeSegments(dedupedRel);
          if (entrySegs.isEmpty) continue;
          final cleanEntryRelPath = entrySegs.join('/');
          final leafName = s3SanitizeBridgeFilename(entrySegs.last);
          onProgress(leafName, downloadedFiles, failedFiles);

          WebOobPreparedDownload? oobDl;
          StreamingDownloadSession? dl;
          try {
            var entryRaw = rawCiphertext;
            try {
              oobDl = await WebOobPreparedDownload.tryOpen(
                session: session,
                key: entry.key,
                bucket: bucket,
                rawCiphertext: entryRaw,
                shouldAbort: shouldAbort,
              );
              if (oobDl == null) {
                dl = await session.beginStreamingDownloadMode(
                  key: entry.key,
                  bucket: bucket,
                  rawCiphertext: entryRaw,
                );
              }
            } catch (openErr) {
              if (!entryRaw &&
                  S3nomiErrorFormatter.codeOf(openErr) ==
                      S3nomiErrorCode.nonV3BespokeCiphertext &&
                  confirmForceRawCiphertext != null &&
                  !shouldAbort()) {
                oobDl?.dispose();
                oobDl = null;
                dl?.dispose();
                dl = null;
                zipForceRawBespokeDecision ??=
                    await confirmForceRawCiphertext();
                if (zipForceRawBespokeDecision == true && !shouldAbort()) {
                  entryRaw = true;
                  oobDl = await WebOobPreparedDownload.tryOpen(
                    session: session,
                    key: entry.key,
                    bucket: bucket,
                    rawCiphertext: true,
                    shouldAbort: shouldAbort,
                  );
                  if (oobDl == null) {
                    dl = await session.beginStreamingDownloadMode(
                      key: entry.key,
                      bucket: bucket,
                      rawCiphertext: true,
                    );
                  }
                } else {
                  rethrow;
                }
              } else {
                rethrow;
              }
            }
            final int expectedPlain = oobDl != null
                ? oobDl.totalOutputBytes
                : dl!.totalPlaintextBytes().toInt();
            if (zipWritable == null) {
              zipBufferTracker.ensureWithinCap(
                incomingBytes: expectedPlain + 256,
              );
            }
            await zipWriter.writeFileFromChunkReader(
              relativeFilePath: '$safeFolderName/$cleanEntryRelPath',
              expectedUncompressedSize: expectedPlain,
              readNextChunk: () async {
                if (shouldAbort()) {
                  throw const TransferCancelledException();
                }
                if (oobDl != null) {
                  return await oobDl.readNextChunk(shouldAbort: shouldAbort);
                }
                return await session.readNextStreamingDownloadChunk(
                  download: dl!,
                );
              },
            );
            downloadedFiles++;
          } catch (e) {
            if (shouldAbort()) rethrow;
            failedFiles++;
            lastError = S3nomiErrorFormatter.cleanMessage(e);
            lastErrorCode = S3nomiErrorFormatter.codeOf(e);
          } finally {
            oobDl?.dispose();
            dl?.dispose();
          }
          onProgress(leafName, downloadedFiles, failedFiles);
        }
      } finally {
        lease.close();
      }
    }

    if (downloadedFiles > 0 || files.isEmpty) {
      await zipWriter.finish();
      if (zipWritable != null) {
        await zipWritable.close().toDart;
        zipWritable = null;
      } else {
        if (!_triggerAnchorDownloadFromParts(zipFileName, zipBlobParts.toJS)) {
          throw StateError('Browser ZIP download failed for $zipFileName');
        }
        zipBufferTracker.scrubAndClear(onCleared: zipBlobParts.clear);
      }
      _debugWebDownloadObserver?.onDownloadComplete?.call(
        zipFileName,
        zipAccumulatedBytes,
        '',
      );
    } else if (zipWritable != null) {
      try {
        await zipWritable.abort().toDart;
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
        await zipWritable.abort().toDart;
      } catch (_) {}
    }
    if (shouldAbort()) return null;
    rethrow;
  } finally {
    zipBufferTracker.scrubAndClear(onCleared: zipBlobParts.clear);
    TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlot);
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
      if (shouldAbort != null && shouldAbort()) {
        await session.abortStreamingUpload(upload: upload);
        finalized = true;
        throw const TransferCancelledException();
      }
      final meta = await session.uploadStreamingChunk(
        upload: upload,
        plaintextChunk: Uint8List(0),
        isFinal: true,
      );
      finalized = true;
      if (shouldAbort != null && shouldAbort()) {
        throw const TransferCancelledException();
      }
      if (meta == null) {
        throw StateError('Empty streaming upload did not return metadata');
      }
      if (s3IsCommittedDatamap(meta.dataMap)) {
        await verifyCommittedDatamapSpotCheckOnWeb(
          session: session,
          datamapJson: meta.dataMap,
          batchOffset: meta.batchOffset.toInt(),
          fileLength: meta.fileLength.toInt(),
        );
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
          if (shouldAbort != null && shouldAbort()) {
            throw const TransferCancelledException();
          }
          if (meta == null) {
            throw StateError(
              'Final streaming upload chunk returned null metadata',
            );
          }
          if (s3IsCommittedDatamap(meta.dataMap)) {
            await verifyCommittedDatamapSpotCheckOnWeb(
              session: session,
              datamapJson: meta.dataMap,
              batchOffset: meta.batchOffset.toInt(),
              fileLength: meta.fileLength.toInt(),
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

/// Prompts `window.showSaveFilePicker()` **before** running [produceBytes] so
/// transient browser user activation is preserved across async S3 manifest
/// listing/sealing (`34.4`).
///
/// - Returns `null` immediately on user cancellation without invoking
///   [produceBytes] and without falling back to `<a download>`.
/// - On write/close failure after a file handle was selected, aborts the
///   writable stream and rethrows without falling back to host `Downloads/`.
/// - Falls back to `triggerBrowserDownload` only when File System Access is
///   unavailable or blocked by browser policy.
Future<({String savedTarget, T meta})?> saveProducedBytesInteractiveOnWeb<T>({
  required String suggestedFileName,
  required Future<({Uint8List bytes, T meta})> Function() produceBytes,
}) async {
  final safeName = s3SanitizeBridgeFilename(suggestedFileName);
  FileSystemFileHandle? picked;
  if (canUseInteractiveFileSystemAccess(
    jsShowSaveFilePickerProp,
    hasDebugDownloadObserver: _debugWebDownloadObserver != null,
  )) {
    try {
      picked = await jsShowSaveFilePicker(
        SaveFilePickerOptions(suggestedName: safeName),
      ).toDart;
    } catch (pickerErr) {
      final kind = classifyJsPickerException(pickerErr);
      if (kind == WebPickerFailureKind.userCancelled) {
        return null;
      }
      if (kind != WebPickerFailureKind.unsupportedOrBlocked) {
        rethrow;
      }
      picked = null;
    }
  }

  final produced = await produceBytes();
  try {
    if (picked != null) {
      final writable = await picked.createWritable().toDart;
      try {
        final jsChunk = Uint8List.fromList(produced.bytes).toJS;
        await writable.write(jsChunk).toDart;
        await writable.close().toDart;
        final pickedName = picked.name?.toDart;
        final effective = (pickedName != null && pickedName.trim().isNotEmpty)
            ? pickedName.trim()
            : safeName;
        _debugWebDownloadObserver?.onDownloadChunk?.call(
          effective,
          0,
          produced.bytes,
        );
        _debugWebDownloadObserver?.onDownloadComplete?.call(
          effective,
          produced.bytes.length,
          '',
        );
        return (savedTarget: effective, meta: produced.meta);
      } catch (_) {
        try {
          await writable.abort().toDart;
        } catch (_) {}
        rethrow;
      }
    }

    if (!triggerBrowserDownload(safeName, produced.bytes)) {
      throw StateError('Browser download failed for $safeName');
    }
    return (savedTarget: 'Downloads/$safeName', meta: produced.meta);
  } finally {
    produced.bytes.fillRange(0, produced.bytes.length, 0);
  }
}
