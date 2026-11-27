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

  Future<void>.delayed(const Duration(seconds: 30), () {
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

/// Streams a remote S3 object in authenticated 8 MiB HTTP `Range` (`If-Match`) frames on Web.
///
/// - Prompts `window.showSaveFilePicker()` **immediately** while transient user activation is
///   active (before `beginStreamingDownload` fetches Chunk 0), returning `null` cleanly if the
///   user cancels (`AbortError`) so no false error snackbar is shown and zero bandwidth is wasted.
/// - Falls back seamlessly to a multi-part `Blob` download capped at `kMaxWebBlobDownloadBytes`
///   (`1 GiB`) when `showSaveFilePicker` is unavailable or blocked by browser policy.
Future<String?> streamDownloadObjectOnWeb({
  required S3NomiSession session,
  required String key,
  required String targetPathOrName,
  String? bucket,
  bool allowFilePicker = false,
}) async {
  final safeName = s3SanitizeBridgeFilename(targetPathOrName);

  FileSystemFileHandle? pickedFileHandle;
  String effectiveSavedName = safeName;
  if (allowFilePicker &&
      canUseInteractiveFileSystemAccess(
        jsShowSaveFilePickerProp,
        hasDebugDownloadObserver: _debugWebDownloadObserver != null,
      )) {
    if (!session.hasVaultKey()) {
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
    StreamingDownloadSession? dl;
    try {
      dl = await session.beginStreamingDownload(key: key, bucket: bucket);
      final writtenBytes = await pumpStreamingDownloadToSink(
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
      await writable.close().toDart;
      _debugWebDownloadObserver?.onDownloadComplete?.call(
        targetPathOrName,
        writtenBytes,
        dl.blake3Hex(),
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
      dl?.dispose();
    }
  }

  final dl = await session.beginStreamingDownload(key: key, bucket: bucket);
  try {
    final totalPlain = dl.totalPlaintextBytes().toInt();
    if (totalPlain > kMaxWebBlobDownloadBytes) {
      throw S3nomiError(
        code: S3nomiErrorCode.objectTooLargeForBuffer,
        message:
            'Browser Blob download size ($totalPlain bytes) exceeds 1 GiB tab-memory safety limit; '
            'use a Chromium browser supporting File System Access or the native desktop client.',
      );
    }

    final parts = <JSAny?>[];
    final totalWritten = await pumpStreamingDownloadToSink(
      session: session,
      download: dl,
      onChunk: (chunkIdx, chunk) {
        if (chunk.isNotEmpty) {
          final jsChunk = Uint8List.fromList(chunk).toJS;
          parts.add(jsChunk);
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
    _debugWebDownloadObserver?.onDownloadComplete?.call(
      targetPathOrName,
      totalWritten,
      dl.blake3Hex(),
    );
    return targetPathOrName.contains('/')
        ? targetPathOrName
        : 'Downloads/$safeName';
  } finally {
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

Future<bool> _directoryTreeFileExists(
  FileSystemDirectoryHandle baseFolderHandle,
  String relPath,
) async {
  final segs = relPath
      .replaceAll(r'\', '/')
      .split('/')
      .where((s) => s.isNotEmpty && s != '.' && s != '..')
      .toList();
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
    if (files.isNotEmpty && !session.hasVaultKey()) {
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
        if (await _directoryTreeFileExists(existingBaseDir, f.relPath)) {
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
      final dirSegs = emptyRel
          .replaceAll(r'\', '/')
          .split('/')
          .where((s) => s.isNotEmpty && s != '.' && s != '..')
          .toList();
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
    String? lastError;
    S3nomiErrorCode? lastErrorCode;

    final effectiveCap = maxWorkers.clamp(1, getEffectiveWebTransferWorkers());
    final desiredWorkers = files.length.clamp(1, effectiveCap);
    final acquiredSlots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
      desiredWorkers,
      shouldAbort: shouldAbort,
    );
    if (acquiredSlots <= 0 || shouldAbort()) {
      if (acquiredSlots > 0) {
        TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots);
      }
      return null;
    }
    final workerCount = acquiredSlots.clamp(1, desiredWorkers);
    if (acquiredSlots > workerCount) {
      TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots - workerCount);
    }

    int nextIdx = 0;
    Future<void> runFsaWorker() async {
      try {
        while (!shouldAbort()) {
          final idx = nextIdx++;
          if (idx >= files.length) break;
          final entry = files[idx];
          final segs = entry.relPath
              .replaceAll(r'\', '/')
              .split('/')
              .where((s) => s.isNotEmpty && s != '.' && s != '..')
              .toList();
          if (segs.isEmpty) continue;
          final leafName = s3SanitizeBridgeFilename(segs.last);
          onProgress(leafName, downloadedFiles, failedFiles);

          FileSystemDirectoryHandle? parentDir;
          FileSystemWritableFileStream? writable;
          bool existedBefore = false;
          StreamingDownloadSession? dl;
          try {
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
                .getFileHandle(leafName, FileSystemGetFileOptions(create: true))
                .toDart;
            final activeWritable = await fileHandle.createWritable().toDart;
            writable = activeWritable;

            dl = await session.beginStreamingDownload(
              key: entry.key,
              bucket: bucket,
            );
            final written = await pumpStreamingDownloadToSink(
              session: session,
              download: dl,
              shouldAbort: shouldAbort,
              onChunk: (chunkIdx, chunk) async {
                final jsChunk = Uint8List.fromList(chunk).toJS;
                await activeWritable.write(jsChunk).toDart;
                _debugWebDownloadObserver?.onDownloadChunk?.call(
                  '$safeFolderName/${entry.relPath}',
                  chunkIdx,
                  chunk,
                );
              },
            );
            await activeWritable.close().toDart;
            writable = null;
            _debugWebDownloadObserver?.onDownloadComplete?.call(
              '$safeFolderName/${entry.relPath}',
              written,
              dl.blake3Hex(),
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
            failedFiles++;
            lastError = S3nomiErrorFormatter.cleanMessage(e);
            lastErrorCode = S3nomiErrorFormatter.codeOf(e);
          } finally {
            dl?.dispose();
          }
          onProgress(leafName, downloadedFiles, failedFiles);
        }
      } finally {
        TransferWorkerPoolLimiter.releaseWorkerSlots(1);
      }
    }

    await Future.wait(
      List<Future<void>>.generate(workerCount, (_) => runFsaWorker()),
    );

    if (shouldAbort()) return null;
    return WebFolderDownloadResult(
      destinationLabel: previewPath,
      downloadedFiles: downloadedFiles,
      failedFiles: failedFiles,
      lastError: lastError,
      lastErrorCode: lastErrorCode,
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
    if (files.isNotEmpty && !session.hasVaultKey()) {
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
          final jsSeg = Uint8List.fromList(zipSegment).toJS;
          await zipWritable.write(jsSeg).toDart;
        } else {
          if (zipAccumulatedBytes + zipSegment.length >
              kMaxWebBlobDownloadBytes) {
            throw const S3nomiError(
              code: S3nomiErrorCode.objectTooLargeForBuffer,
              message:
                  'Folder ZIP archive exceeds 1 GiB browser Blob memory safety limit; '
                  'use a Chromium browser supporting File System Access or the native desktop client.',
            );
          }
          zipBlobParts.add(Uint8List.fromList(zipSegment).toJS);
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
      await zipWriter.addDirectory('$safeFolderName/$emptyRel');
    }

    for (final entry in files) {
      if (shouldAbort()) throw const TransferCancelledException();
      final leafName = entry.relPath.contains('/')
          ? entry.relPath.substring(entry.relPath.lastIndexOf('/') + 1)
          : entry.relPath;
      onProgress(leafName, downloadedFiles, failedFiles);

      StreamingDownloadSession? dl;
      try {
        dl = await session.beginStreamingDownload(
          key: entry.key,
          bucket: bucket,
        );
        final expectedPlain = dl.totalPlaintextBytes().toInt();
        if (zipWritable == null &&
            zipAccumulatedBytes + expectedPlain + 256 >
                kMaxWebBlobDownloadBytes) {
          throw const S3nomiError(
            code: S3nomiErrorCode.objectTooLargeForBuffer,
            message:
                'Folder ZIP archive exceeds 1 GiB browser Blob memory safety limit; '
                'use a Chromium browser supporting File System Access or the native desktop client.',
          );
        }
        await zipWriter.writeFileFromChunkReader(
          relativeFilePath: '$safeFolderName/${entry.relPath}',
          expectedUncompressedSize: expectedPlain,
          readNextChunk: () async {
            if (shouldAbort()) {
              throw const TransferCancelledException();
            }
            return await session.readNextStreamingDownloadChunk(download: dl!);
          },
        );
        downloadedFiles++;
      } catch (e) {
        if (shouldAbort()) rethrow;
        failedFiles++;
        lastError = S3nomiErrorFormatter.cleanMessage(e);
        lastErrorCode = S3nomiErrorFormatter.codeOf(e);
      } finally {
        dl?.dispose();
      }
      onProgress(leafName, downloadedFiles, failedFiles);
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
          if (meta == null) {
            throw StateError(
              'Final streaming upload chunk returned null metadata',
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
