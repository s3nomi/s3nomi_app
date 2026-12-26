import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import '../utils/android_saf_bridge.dart';
import '../utils/apple_storage_bridge.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/path_collision_guard.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../utils/s3nomi_ffi_validators.dart';
import '../utils/zip_stream_writer.dart';
import 'explorer_transfer_controller.dart';
import 'worker_batch_runner.dart';

typedef FolderOverwriteConfirmationCallback = Future<bool> Function({
  required int conflictCount,
  required String targetBaseDirPath,
});

typedef FolderForceRawCiphertextConfirmationCallback = Future<bool> Function(
  BuildContext context,
  String folderLabel,
);

class DiscoveredFolderDownloadObjects {
  final String normalizedPrefix, rawFolderDirName;
  final List<ObjectMetadata> filesToDownload;
  final List<String> emptySubdirs;
  const DiscoveredFolderDownloadObjects({
    required this.normalizedPrefix,
    required this.rawFolderDirName,
    required this.filesToDownload,
    required this.emptySubdirs,
  });
}

class FolderDownloadExecutionContext {
  final ExplorerTransferHost host;
  final ExplorerTransferController controller;
  final String bucket;
  final int bucketGen;
  final bool rawCiphertext;
  final Future<DiscoveredFolderDownloadObjects?> Function() discoverObjects;
  final FolderOverwriteConfirmationCallback confirmOverwrite;
  final Future<bool> Function(String folderLabel)? confirmForceRawCiphertext;

  const FolderDownloadExecutionContext({
    required this.host,
    required this.controller,
    required this.bucket,
    required this.bucketGen,
    this.rawCiphertext = false,
    required this.discoverObjects,
    required this.confirmOverwrite,
    this.confirmForceRawCiphertext,
  });

  S3NomiSession get session => host.session;
  bool get isMounted => host.isMounted();
  bool get isSameBucket => host.isSameBucketSession(bucket, bucketGen);
}

class FolderDownloadRunOutcome {
  final DownloadingFolderItem downloadItem;
  final String folderDirName, destinationLabel;
  final int downloadedFiles, failedFiles;
  final Object? lastError;
  final S3nomiErrorCode? lastErrorCode;
  const FolderDownloadRunOutcome({
    required this.downloadItem,
    required this.folderDirName,
    required this.destinationLabel,
    required this.downloadedFiles,
    required this.failedFiles,
    this.lastError,
    this.lastErrorCode,
  });
}

/// Pluggable folder-download destination sink (`PosixDirectoryDownloadSink`,
/// `AndroidSafTreeDownloadSink`, `WebDirectoryOrZipDownloadSink`).
abstract interface class DownloadFolderSink {
  Future<FolderDownloadRunOutcome?> execute(FolderDownloadExecutionContext ctx);
}

void _ensureNoFolderBatchCollisions(
  String normalizedPrefix,
  DiscoveredFolderDownloadObjects discovered, {
  required bool caseInsensitive,
}) {
  PathCollisionGuard.ensureNoBatchKeyedDownloadCollisions(
    <({String key, String relPath, bool isDirectory})>[
      for (final obj in discovered.filesToDownload)
        (
          key: obj.key,
          relPath: obj.key.startsWith(normalizedPrefix)
              ? obj.key.substring(normalizedPrefix.length)
              : obj.key,
          isDirectory: false,
        ),
      for (final dirRel in discovered.emptySubdirs)
        (
          key: dirRel.startsWith(normalizedPrefix)
              ? dirRel
              : '$normalizedPrefix$dirRel',
          relPath: dirRel.startsWith(normalizedPrefix)
              ? dirRel.substring(normalizedPrefix.length)
              : dirRel,
          isDirectory: true,
        ),
    ],
    caseInsensitive: caseInsensitive,
  );
}

Future<FolderDownloadRunOutcome?> _runWorkerSinkDownload({
  required String normalizedPrefix,
  required String folderDirName,
  required String targetBaseDirPath,
  required List<ObjectMetadata> filesToDownload,
  required FolderDownloadExecutionContext ctx,
  required String Function(ObjectMetadata obj) fileNameOf,
  required Future<bool> Function(
    S3NomiSession session,
    ObjectMetadata obj, {
    required bool rawCiphertext,
  })
  downloadSingleFile,
}) async {
  final item = DownloadingFolderItem(
    key: normalizedPrefix,
    totalFiles: filesToDownload.length,
    completedFiles: 0,
    progress: filesToDownload.isEmpty ? 1.0 : 0.0,
    phase: filesToDownload.isEmpty
        ? FolderTransferPhase.completedEmpty
        : FolderTransferPhase.inProgress,
    destinationPath: targetBaseDirPath,
  );
  ctx.controller.mutate(() => ctx.controller.downloadingFolders.add(item));

  final groupId = nextTransferGroupId('folder_dl');
  ({S3NomiSession session, bool ownsSession})? scoped;

  int downloaded = 0, failed = 0;
  final throttleWatch = Stopwatch()..start();
  int? lastUiMs;
  Object? lastOtherError;
  S3nomiErrorCode? lastOtherErrorCode;
  Object? lastBespokeError;
  bool cancelled = false;

  void cancelDownload() {
    if (cancelled) return;
    cancelled = true;
    item.timer?.cancel();
    TransferWorkerPoolLimiter.notifyWaiters();
    final activeScoped = scoped;
    if (activeScoped != null) {
      if (activeScoped.ownsSession && RustLib.instance.initialized) {
        try {
          S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
        } catch (_) {}
      } else if (!ctx.session.isDisposed) {
        ctx.session.cancelActiveTransfers();
      }
    } else {
      if (RustLib.instance.initialized) {
        try {
          S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
        } catch (_) {}
      }
      if (!ctx.session.isDisposed) {
        ctx.session.cancelActiveTransfers();
      }
    }
  }

  ctx.controller.registerCancel(cancelDownload);
  try {
    if (filesToDownload.isNotEmpty) {
      var hydratedFiles = filesToDownload;
      var hydratedCount = BigInt.zero;
      if (!ctx.session.isDisposed && !ctx.session.isOobRecoveryOnly()) {
        try {
          hydratedCount = await ctx.session.hydratePrefixCoordinates(
            prefix: normalizedPrefix,
            bucket: ctx.bucket,
          );
          if (!cancelled && ctx.isSameBucket && hydratedCount > BigInt.zero) {
            hydratedFiles = <ObjectMetadata>[
              for (final f in filesToDownload)
                ctx.session.getObjectMetadata(key: f.key, bucket: ctx.bucket) ??
                    f,
            ];
          }
        } catch (_) {}
      }

      if (!cancelled && ctx.isMounted && ctx.isSameBucket) {
        final activeScoped = deriveScopedSessionOrBorrow(
          ctx.session,
          transferGroupId: groupId,
          bucket: ctx.bucket,
        );
        scoped = activeScoped;
        final opSession = activeScoped.session;
        if (activeScoped.ownsSession &&
            hydratedCount > BigInt.zero &&
            !opSession.isDisposed &&
            !opSession.isOobRecoveryOnly()) {
          try {
            await opSession.hydratePrefixCoordinates(
              prefix: normalizedPrefix,
              bucket: ctx.bucket,
            );
          } catch (_) {}
        }

        Future<void> runBatchPass(
          List<ObjectMetadata> passFiles, {
          required bool passRaw,
          required List<ObjectMetadata> collectBespokeFailures,
        }) async {
          if (passFiles.isEmpty || cancelled || !ctx.isSameBucket) return;
          final groups = groupObjectsByAutonomiContainer(passFiles);
          final desired = groups.length.clamp(1, ctx.host.maxWorkers);
          final slots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
            desired,
            shouldAbort: () => cancelled || !ctx.isSameBucket,
          );
          if (slots <= 0) return;
          final workers = slots.clamp(1, desired);
          if (slots > workers) {
            TransferWorkerPoolLimiter.releaseWorkerSlots(slots - workers);
          }
          int nextGroupIdx = 0;
          int dispatchedCount = 0;

          Future<void> runWorker() async {
            try {
              while (!cancelled && ctx.isSameBucket) {
                final gIdx = nextGroupIdx++;
                if (gIdx >= groups.length) break;
                final group = groups[gIdx];
                for (final obj in group) {
                  if (cancelled || !ctx.isSameBucket) break;
                  final seq = dispatchedCount++;
                  item
                    ..currentFileName = fileNameOf(obj)
                    ..phase = FolderTransferPhase.inProgress;
                  final now = throttleWatch.elapsedMilliseconds;
                  if (lastUiMs == null || now - lastUiMs! >= 80) {
                    lastUiMs = now;
                    if (ctx.isMounted) ctx.controller.mutate(() {});
                  }

                  try {
                    if (!await downloadSingleFile(
                      opSession,
                      obj,
                      rawCiphertext: passRaw,
                    )) {
                      continue;
                    }
                    downloaded++;
                  } catch (e, st) {
                    final errCode = S3nomiErrorFormatter.codeOf(e);
                    failed++;
                    if (!passRaw &&
                        errCode == S3nomiErrorCode.nonV3BespokeCiphertext) {
                      collectBespokeFailures.add(obj);
                      lastBespokeError = e;
                    } else {
                      AppDiagnosticLogger.instance.recordOperationalError(
                        e,
                        source: 'folder_download',
                        stackTrace: st,
                      );
                      lastOtherError = e;
                      lastOtherErrorCode = errCode;
                    }
                    debugPrint(
                      'Failed to download object: '
                      '${AppDiagnosticLogger.instance.redact('$e')}',
                    );
                  }

                  final processed = downloaded + failed;
                  item
                    ..completedFiles = downloaded
                    ..failedFiles = failed
                    ..progress = (processed / filesToDownload.length).clamp(
                      0.0,
                      1.0,
                    )
                    ..phase = FolderTransferPhase.inProgress;
                  final afterMs = throttleWatch.elapsedMilliseconds;
                  if (lastUiMs == null ||
                      afterMs - lastUiMs! >= 80 ||
                      item.processedFiles == filesToDownload.length) {
                    lastUiMs = afterMs;
                    if (ctx.isMounted) ctx.controller.mutate(() {});
                  }
                  if (seq > 0 && seq % 5 == 0) {
                    await Future<void>.delayed(Duration.zero);
                  }
                }
              }
            } finally {
              TransferWorkerPoolLimiter.releaseWorkerSlots(1);
            }
          }

          await Future.wait(
            List<Future<void>>.generate(workers, (_) => runWorker()),
          );
        }

        final bespokeFailedObjects = <ObjectMetadata>[];
        if (!cancelled && ctx.isSameBucket) {
          await runBatchPass(
            hydratedFiles,
            passRaw: ctx.rawCiphertext,
            collectBespokeFailures: bespokeFailedObjects,
          );
        }

        if (!ctx.rawCiphertext &&
            bespokeFailedObjects.isNotEmpty &&
            ctx.confirmForceRawCiphertext != null &&
            !cancelled &&
            ctx.isMounted &&
            ctx.isSameBucket) {
          final confirmed = await ctx.confirmForceRawCiphertext!(
            normalizedPrefix,
          );
          if (confirmed && !cancelled && ctx.isMounted && ctx.isSameBucket) {
            failed -= bespokeFailedObjects.length;
            lastBespokeError = null;
            item
              ..failedFiles = failed
              ..progress = ((downloaded + failed) / filesToDownload.length)
                  .clamp(0.0, 1.0);
            if (ctx.isMounted) ctx.controller.mutate(() {});
            await runBatchPass(
              bespokeFailedObjects,
              passRaw: true,
              collectBespokeFailures: <ObjectMetadata>[],
            );
          }
        }
      }
    }

    if (!ctx.isMounted || cancelled || !ctx.isSameBucket) {
      item.timer?.cancel();
      if (ctx.isMounted) {
        ctx.controller.mutate(
          () => ctx.controller.downloadingFolders.remove(item),
        );
      } else {
        ctx.controller.downloadingFolders.remove(item);
      }
      return null;
    }

    final resolvedError = lastOtherError ?? lastBespokeError;
    final resolvedErrorCode =
        lastOtherErrorCode ??
        (lastBespokeError != null
            ? S3nomiErrorCode.nonV3BespokeCiphertext
            : null);

    return FolderDownloadRunOutcome(
      downloadItem: item,
      folderDirName: folderDirName,
      destinationLabel: targetBaseDirPath,
      downloadedFiles: downloaded,
      failedFiles: failed,
      lastError: resolvedError,
      lastErrorCode: resolvedErrorCode,
    );
  } catch (_) {
    if (ctx.isMounted) {
      ctx.controller.mutate(
        () => ctx.controller.downloadingFolders.remove(item),
      );
    }
    rethrow;
  } finally {
    ctx.controller.unregisterCancel(cancelDownload);
    final activeScoped = scoped;
    if (activeScoped != null &&
        activeScoped.ownsSession &&
        !activeScoped.session.isDisposed) {
      activeScoped.session.dispose();
    }
    if (activeScoped != null &&
        activeScoped.ownsSession &&
        RustLib.instance.initialized) {
      try {
        S3NomiSession.releaseTransferGroup(transferGroupId: groupId);
      } catch (_) {}
    }
  }
}

class PosixDirectoryDownloadSink implements DownloadFolderSink {
  final String normalizedPrefix;
  final Future<String?> Function()? onPickDirectory;
  const PosixDirectoryDownloadSink({
    required this.normalizedPrefix,
    this.onPickDirectory,
  });

  @override
  Future<FolderDownloadRunOutcome?> execute(
    FolderDownloadExecutionContext ctx,
  ) async {
    String? reservedDir;
    AppleSecurityScopedDirectory? iosScopedDir;
    try {
      final String? selectedDir;
      if (onPickDirectory != null) {
        selectedDir = await onPickDirectory!();
      } else if (kIsWeb) {
        selectedDir = 'Downloads';
      } else if (AppleStorageBridge.isIOSPlatform) {
        iosScopedDir = await AppleStorageBridge.pickSecurityScopedDirectory();
        selectedDir = iosScopedDir?.path;
      } else {
        selectedDir = await FilePicker.getDirectoryPath();
      }
      if (!ctx.isMounted || selectedDir == null || !ctx.isSameBucket) {
        return null;
      }

      final caseInsensitiveFs =
          await PathCollisionGuard.resolveDirectoryCaseInsensitive(
            dirPath: selectedDir,
            probeDirectory: RustLib.instance.initialized
                ? (dirPath) async {
                    try {
                      return await S3NomiSession.probeLocalDirectoryCaseInsensitive(
                        dirPath: dirPath,
                      );
                    } catch (_) {
                      return false;
                    }
                  }
                : null,
          );
      if (!ctx.isMounted || !ctx.isSameBucket) {
        return null;
      }
      final cleanPrefixForName = s3SanitizeDownloadPathForOs(
        relPath: normalizedPrefix,
        osName: defaultTargetPlatform.name,
      );
      final dirSegs = cleanPrefixForName
          .split('/')
          .where((s) => s.trim().isNotEmpty)
          .toList();
      final folderDirName = dirSegs.isNotEmpty
          ? dirSegs.last.trim()
          : 'downloaded_folder';
      final ownerKey = '${ctx.bucket}::$normalizedPrefix';
      final targetDir = ctx.controller.reserveDownloadTargetDirectory(
        selectedDirectory: selectedDir,
        folderDirName: folderDirName,
        ownerKey: ownerKey,
      );
      reservedDir = targetDir;

      final discovered = await ctx.discoverObjects();
      if (discovered == null || !ctx.isMounted || !ctx.isSameBucket) {
        return null;
      }

      _ensureNoFolderBatchCollisions(
        normalizedPrefix,
        discovered,
        caseInsensitive: caseInsensitiveFs,
      );

      final relByKey = <String, String>{};
      final usedLocalPaths = <String>{};
      for (final obj in discovered.filesToDownload) {
        final rawRel = obj.key.substring(normalizedPrefix.length);
        var cleanRel = s3SanitizeDownloadPathForOs(
          relPath: rawRel,
          osName: defaultTargetPlatform.name,
        );
        if (cleanRel.isEmpty) {
          cleanRel = s3SanitizeDownloadFilename(obj.key);
        }
        relByKey[obj.key] = deduplicateCleanRelativeDownloadPath(
          cleanRel,
          usedLocalPaths,
          caseInsensitive: caseInsensitiveFs,
        );
      }

      final conflicts = discovered.filesToDownload
          .where((o) => localFileExistsSync('$targetDir/${relByKey[o.key]!}'))
          .length;
      var overwrite = false;
      if (conflicts > 0) {
        if (!ctx.isMounted) return null;
        final ok = await ctx.confirmOverwrite(
          conflictCount: conflicts,
          targetBaseDirPath: targetDir,
        );
        if (!ctx.isMounted || !ok || !ctx.isSameBucket) return null;
        overwrite = true;
      }

      ctx.controller.recordDownloadedTargetDirOwner(targetDir, ownerKey);
      createLocalDirectorySync(targetDir);
      for (final rel in discovered.emptySubdirs) {
        final sub = s3SanitizeDownloadPathForOs(
          relPath: rel,
          osName: defaultTargetPlatform.name,
        );
        if (sub.isNotEmpty) createLocalDirectorySync('$targetDir/$sub');
      }

      return await _runWorkerSinkDownload(
        normalizedPrefix: normalizedPrefix,
        folderDirName: folderDirName,
        targetBaseDirPath: targetDir,
        filesToDownload: discovered.filesToDownload,
        ctx: ctx,
        fileNameOf: (obj) {
          final rel = relByKey[obj.key]!;
          return rel.substring(rel.lastIndexOf('/') + 1);
        },
        downloadSingleFile: (session, obj, {required rawCiphertext}) async {
          final targetFile = '$targetDir/${relByKey[obj.key]!}';
          if (kIsWeb) {
            return await streamDownloadObjectOnWeb(
                  session: session,
                  key: obj.key,
                  targetPathOrName: targetFile,
                  bucket: ctx.bucket,
                  allowFilePicker: false,
                  rawCiphertext: rawCiphertext,
                ) !=
                null;
          }
          createLocalParentDirectorySync(targetFile);
          if (rawCiphertext) {
            await session.downloadObjectToPathMode(
              key: obj.key,
              targetPath: targetFile,
              overwrite: overwrite,
              bucket: ctx.bucket,
              rawCiphertext: true,
            );
          } else {
            await session.downloadObjectToPath(
              key: obj.key,
              targetPath: targetFile,
              overwrite: overwrite,
              bucket: ctx.bucket,
            );
          }
          return true;
        },
      );
    } finally {
      await iosScopedDir?.release();
      if (reservedDir != null) {
        ctx.controller.reservedDownloadTargetDirs.remove(reservedDir);
      }
    }
  }
}

class AndroidSafTreeDownloadSink implements DownloadFolderSink {
  final String normalizedPrefix;
  const AndroidSafTreeDownloadSink({required this.normalizedPrefix});

  @override
  Future<FolderDownloadRunOutcome?> execute(
    FolderDownloadExecutionContext ctx,
  ) async {
    final pickedTree = await AndroidSafBridge.pickDocumentTree(write: true);
    if (!ctx.isMounted || pickedTree == null || !ctx.isSameBucket) return null;
    final discovered = await ctx.discoverObjects();
    if (discovered == null || !ctx.isMounted || !ctx.isSameBucket) return null;

    final caseInsensitiveSaf =
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.android,
        );
    _ensureNoFolderBatchCollisions(
      normalizedPrefix,
      discovered,
      caseInsensitive: caseInsensitiveSaf,
    );

    final folderDirName = s3SanitizeLocalSegment(
      discovered.rawFolderDirName,
      fallback: 'downloaded_folder',
    );
    List<String> sanitizeSafSegs(String rawRel) {
      final escClean = s3SanitizeDownloadPathForOs(
        relPath: rawRel,
        osName: 'android',
      );
      if (escClean.isEmpty) return const [];
      return escClean
          .split('/')
          .map((s) => s.trim())
          .where((s) => s.isNotEmpty && s != '.' && s != '..')
          .toList();
    }

    final relByKey = <String, String>{};
    final usedSafPaths = <String>{};
    for (final o in discovered.filesToDownload) {
      final rawRel = o.key.substring(normalizedPrefix.length);
      final cleanSegs = sanitizeSafSegs(rawRel);
      final cleanRel = cleanSegs.isNotEmpty
          ? cleanSegs.join('/')
          : s3SanitizeDownloadFilename(o.key);
      relByKey[o.key] = deduplicateCleanRelativeDownloadPath(
        cleanRel,
        usedSafPaths,
        caseInsensitive: caseInsensitiveSaf,
      );
    }
    final relPaths = [
      for (final o in discovered.filesToDownload) relByKey[o.key]!,
    ];
    final cleanSubdirs = [
      for (final sub in discovered.emptySubdirs) sanitizeSafSegs(sub).join('/'),
    ].where((s) => s.isNotEmpty).toList();
    var overwrite = false;
    if (relPaths.isNotEmpty) {
      final check = await AndroidSafBridge.checkTreeConflicts(
        treeUri: pickedTree.treeUri,
        folderDirName: folderDirName,
        relPaths: relPaths,
      );
      if (!ctx.isMounted || !ctx.isSameBucket) return null;
      if (check.conflicts.isNotEmpty) {
        final preview = folderDirName.isNotEmpty
            ? '${pickedTree.displayName}/$folderDirName'
            : pickedTree.displayName;
        final ok = await ctx.confirmOverwrite(
          conflictCount: check.conflicts.length,
          targetBaseDirPath: preview,
        );
        if (!ctx.isMounted || !ok || !ctx.isSameBucket) return null;
        overwrite = true;
      }
    }

    final targetDir = await AndroidSafBridge.ensureTreeSubdirectories(
      treeUri: pickedTree.treeUri,
      folderDirName: folderDirName,
      subdirs: cleanSubdirs,
    );
    if (!ctx.isMounted || !ctx.isSameBucket) return null;

    return _runWorkerSinkDownload(
      normalizedPrefix: normalizedPrefix,
      folderDirName: folderDirName,
      targetBaseDirPath: targetDir,
      filesToDownload: discovered.filesToDownload,
      ctx: ctx,
      fileNameOf: (obj) {
        final rel = relByKey[obj.key]!;
        return rel.substring(rel.lastIndexOf('/') + 1);
      },
      downloadSingleFile: (session, obj, {required rawCiphertext}) async {
        await AndroidSafBridge.streamDownloadObjectToSafTreeFile(
          session: session,
          treeUri: pickedTree.treeUri,
          folderDirName: folderDirName,
          relPath: relByKey[obj.key]!,
          key: obj.key,
          overwrite: overwrite,
          bucket: ctx.bucket,
          rawCiphertext: rawCiphertext,
        );
        return true;
      },
    );
  }
}

class WebDirectoryOrZipDownloadSink implements DownloadFolderSink {
  final String normalizedPrefix;
  const WebDirectoryOrZipDownloadSink({required this.normalizedPrefix});

  @override
  Future<FolderDownloadRunOutcome?> execute(
    FolderDownloadExecutionContext ctx,
  ) async {
    DownloadingFolderItem? item;
    bool cancelled = false;
    final groupId = nextTransferGroupId('web_folder_dl');
    ({S3NomiSession session, bool ownsSession})? scoped;

    void cancelDownload() {
      if (cancelled) return;
      cancelled = true;
      item?.timer?.cancel();
      TransferWorkerPoolLimiter.notifyWaiters();
      final activeScoped = scoped;
      if (activeScoped != null) {
        if (activeScoped.ownsSession && RustLib.instance.initialized) {
          try {
            S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
          } catch (_) {}
        } else if (!ctx.session.isDisposed) {
          ctx.session.cancelActiveTransfers();
        }
      } else {
        if (RustLib.instance.initialized) {
          try {
            S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
          } catch (_) {}
        }
        if (!ctx.session.isDisposed) {
          ctx.session.cancelActiveTransfers();
        }
      }
    }

    ctx.controller.registerCancel(cancelDownload);
    try {
      final discovered = await ctx.discoverObjects();
      if (discovered == null ||
          cancelled ||
          !ctx.isMounted ||
          !ctx.isSameBucket) {
        return null;
      }
      final caseInsensitiveWeb =
          PathCollisionGuard.isDefaultCaseInsensitivePlatform(
            isWebOverride: true,
          );
      _ensureNoFolderBatchCollisions(
        normalizedPrefix,
        discovered,
        caseInsensitive: caseInsensitiveWeb,
      );
      if (discovered.filesToDownload.isNotEmpty &&
          !ctx.session.isDisposed &&
          !ctx.session.isOobRecoveryOnly()) {
        try {
          await ctx.session.hydratePrefixCoordinates(
            prefix: normalizedPrefix,
            bucket: ctx.bucket,
          );
        } catch (_) {}
      }
      if (cancelled || !ctx.isMounted || !ctx.isSameBucket) {
        return null;
      }
      final activeScoped = deriveScopedSessionOrBorrow(
        ctx.session,
        transferGroupId: groupId,
        bucket: ctx.bucket,
      );
      scoped = activeScoped;
      final opSession = activeScoped.session;
      final folderDirName = s3SanitizeLocalSegment(
        discovered.rawFolderDirName,
        fallback: 'downloaded_folder',
      );
      final webFiles = <WebFolderFileEntry>[];
      final usedWebPaths = <String>{};
      for (final o in discovered.filesToDownload) {
        final rawRel = o.key.substring(normalizedPrefix.length);
        var cleanRel = s3SanitizeDownloadPathForOs(
          relPath: rawRel,
          osName: 'windows',
        );
        if (cleanRel.isEmpty) {
          cleanRel = s3SanitizeDownloadFilename(o.key);
        }
        final dedupedRel = deduplicateCleanRelativeDownloadPath(
          cleanRel,
          usedWebPaths,
          caseInsensitive: caseInsensitiveWeb,
        );
        webFiles.add(
          WebFolderFileEntry(
            key: o.key,
            relPath: dedupedRel,
            expectedSizeBytes: o.fileLength > BigInt.zero
                ? o.fileLength.toInt()
                : o.sizeBytes.toInt(),
          ),
        );
      }
      final cleanEmptySubdirs = [
        for (final sub in discovered.emptySubdirs)
          s3SanitizeDownloadPathForOs(relPath: sub, osName: 'windows'),
      ].where((s) => s.isNotEmpty).toList();

      final throttleWatch = Stopwatch()..start();
      int? lastUiMs;
      void ensureTile(String destPath) {
        if (item != null) return;
        item = DownloadingFolderItem(
          key: normalizedPrefix,
          totalFiles: webFiles.length,
          completedFiles: 0,
          progress: webFiles.isEmpty ? 1.0 : 0.0,
          phase: webFiles.isEmpty
              ? FolderTransferPhase.completedEmpty
              : FolderTransferPhase.inProgress,
          destinationPath: destPath,
        );
        if (ctx.isMounted) {
          ctx.controller.mutate(
            () => ctx.controller.downloadingFolders.add(item!),
          );
        }
      }

      final outcome = await downloadFolderOnWeb(
        session: opSession,
        folderDirName: folderDirName,
        files: webFiles,
        emptySubdirs: cleanEmptySubdirs,
        maxWorkers: ctx.host.maxWorkers,
        bucket: ctx.bucket,
        rawCiphertext: ctx.rawCiphertext,
        confirmForceRawCiphertext: ctx.confirmForceRawCiphertext == null
            ? null
            : () => ctx.confirmForceRawCiphertext!(normalizedPrefix),
        shouldAbort: () => cancelled || !ctx.isMounted || !ctx.isSameBucket,
        confirmOverwrite: (n, p) =>
            ctx.confirmOverwrite(conflictCount: n, targetBaseDirPath: p),
        onProgress: (fileName, completed, failed) {
          ensureTile('Downloads/$folderDirName');
          final active = item!;
          final processed = completed + failed;
          active
            ..currentFileName = fileName
            ..completedFiles = completed
            ..failedFiles = failed
            ..progress = webFiles.isEmpty
                ? 1.0
                : (processed / webFiles.length).clamp(0.0, 1.0)
            ..phase = webFiles.isEmpty
                ? FolderTransferPhase.completedEmpty
                : FolderTransferPhase.inProgress;
          final now = throttleWatch.elapsedMilliseconds;
          if (lastUiMs == null ||
              now - lastUiMs! >= 80 ||
              active.processedFiles == webFiles.length) {
            lastUiMs = now;
            if (ctx.isMounted) ctx.controller.mutate(() {});
          }
        },
      );

      if (outcome == null || !ctx.isMounted || cancelled || !ctx.isSameBucket) {
        item?.timer?.cancel();
        if (item != null) {
          if (ctx.isMounted) {
            ctx.controller.mutate(
              () => ctx.controller.downloadingFolders.remove(item),
            );
          } else {
            ctx.controller.downloadingFolders.remove(item);
          }
        }
        return null;
      }

      ensureTile(outcome.destinationLabel);
      return FolderDownloadRunOutcome(
        downloadItem: item!,
        folderDirName: folderDirName,
        destinationLabel: outcome.destinationLabel,
        downloadedFiles: outcome.downloadedFiles,
        failedFiles: outcome.failedFiles,
        lastError: outcome.lastError,
        lastErrorCode: outcome.lastErrorCode,
      );
    } catch (_) {
      if (item != null && ctx.isMounted) {
        ctx.controller.mutate(
          () => ctx.controller.downloadingFolders.remove(item),
        );
      }
      rethrow;
    } finally {
      ctx.controller.unregisterCancel(cancelDownload);
      final activeScoped = scoped;
      if (activeScoped != null &&
          activeScoped.ownsSession &&
          !activeScoped.session.isDisposed) {
        activeScoped.session.dispose();
      }
      if (activeScoped != null &&
          activeScoped.ownsSession &&
          RustLib.instance.initialized) {
        try {
          S3NomiSession.releaseTransferGroup(transferGroupId: groupId);
        } catch (_) {}
      }
    }
  }
}

class FolderDownloadCoordinator {
  final ExplorerTransferHost host;
  final ExplorerTransferController controller;
  const FolderDownloadCoordinator({
    required this.host,
    required this.controller,
  });

  Future<DiscoveredFolderDownloadObjects?> _discoverPrefixObjects({
    required String normalizedPrefix,
    required String initialBucket,
    required int initialBucketGen,
  }) async {
    final segs = normalizedPrefix
        .split('/')
        .where((s) => s.trim().isNotEmpty)
        .toList();
    final rawDirName = segs.isNotEmpty ? segs.last.trim() : 'downloaded_folder';

    final session = host.session;
    var discovered = collectCatalogObjectsUnderPrefix(
      session,
      normalizedPrefix: normalizedPrefix,
      bucket: initialBucket,
    );
    var files = discovered.files;

    final isOfflineRecovery =
        !session.isDisposed && session.isOobRecoveryOnly();
    if (!isOfflineRecovery &&
        (host.syncInProgress ||
            files.isEmpty ||
            (!session.isDisposed && session.isActiveBucketIngestCapped()))) {
      List<ObjectMetadata> remoteItems = const <ObjectMetadata>[];
      try {
        if (host.syncAndCollectRemotePrefixObjects != null) {
          remoteItems = await host.syncAndCollectRemotePrefixObjects!(
            normalizedPrefix,
            initialBucket,
          );
        } else {
          await host.syncRemotePrefixIntoSession(
            normalizedPrefix,
            initialBucket,
          );
        }
      } catch (_) {}
      if (!host.isMounted() ||
          !host.isSameBucketSession(initialBucket, initialBucketGen)) {
        return null;
      }
      discovered = collectCatalogObjectsUnderPrefix(
        session,
        normalizedPrefix: normalizedPrefix,
        bucket: initialBucket,
      );
      if (remoteItems.isNotEmpty) {
        discovered = mergeDiscoveredRemotePrefixObjects(
          normalizedPrefix: normalizedPrefix,
          base: discovered,
          remoteItems: remoteItems,
        );
      }
      files = discovered.files;
    }

    final emptySubdirs = discovered.emptySubdirs;

    return DiscoveredFolderDownloadObjects(
      normalizedPrefix: normalizedPrefix,
      rawFolderDirName: rawDirName,
      filesToDownload: files,
      emptySubdirs: emptySubdirs,
    );
  }

  Future<void> downloadFolder({
    required BuildContext context,
    required String folderPrefix,
    required FolderOverwriteConfirmationCallback confirmOverwrite,
    FolderForceRawCiphertextConfirmationCallback? confirmForceRawCiphertext,
    Future<String?> Function()? onPickDirectory,
    DownloadFolderSink? sinkOverride,
    bool rawCiphertext = false,
  }) async {
    final normalizedPrefix = s3NormalizeFolderPrefix(folderPrefix);
    if (normalizedPrefix.isEmpty ||
        controller.hasDownloadBlockedByOtherTransfers(normalizedPrefix)) {
      return;
    }
    final session = host.session;
    final effectiveRaw =
        rawCiphertext ||
        (!session.isDisposed && session.isOobRecoveryRawOnly());
    final initialBucket = session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    controller.inFlightDownloadKeys.add(normalizedPrefix);
    bool shouldPromptForceRaw = false;

    final sink =
        sinkOverride ??
        ((AndroidSafBridge.isAndroidPlatform && onPickDirectory == null)
            ? AndroidSafTreeDownloadSink(normalizedPrefix: normalizedPrefix)
            : ((kIsWeb && onPickDirectory == null)
                  ? WebDirectoryOrZipDownloadSink(
                      normalizedPrefix: normalizedPrefix,
                    )
                  : PosixDirectoryDownloadSink(
                      normalizedPrefix: normalizedPrefix,
                      onPickDirectory: onPickDirectory,
                    )));

    try {
      await controller.runWithBackgroundKeepalive(() async {
        final outcome = await sink.execute(
          FolderDownloadExecutionContext(
            host: host,
            controller: controller,
            bucket: initialBucket,
            bucketGen: initialBucketGen,
            rawCiphertext: effectiveRaw,
            discoverObjects: () => _discoverPrefixObjects(
              normalizedPrefix: normalizedPrefix,
              initialBucket: initialBucket,
              initialBucketGen: initialBucketGen,
            ),
            confirmOverwrite: confirmOverwrite,
            confirmForceRawCiphertext:
                (!effectiveRaw && confirmForceRawCiphertext != null)
                ? (folderLabel) async {
                    if (!context.mounted ||
                        !host.isSameBucketSession(
                          initialBucket,
                          initialBucketGen,
                        )) {
                      return false;
                    }
                    return confirmForceRawCiphertext(context, folderLabel);
                  }
                : null,
          ),
        );
        if (outcome == null ||
            !context.mounted ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        controller.completeFolderDownloadWithFeedback(
          context,
          downloadItem: outcome.downloadItem,
          folderDirName: outcome.folderDirName,
          targetLabel: outcome.destinationLabel,
          downloadedFiles: outcome.downloadedFiles,
          failedFiles: outcome.failedFiles,
          lastError: outcome.lastError,
          lastErrorCode: outcome.lastErrorCode,
          isExplorerMounted: host.isMounted,
        );
      }, reason: 'download_folder');
    } catch (e, st) {
      if (!effectiveRaw &&
          confirmForceRawCiphertext != null &&
          S3nomiErrorFormatter.codeOf(e) ==
              S3nomiErrorCode.nonV3BespokeCiphertext &&
          context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        shouldPromptForceRaw = true;
      } else {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'folder_download',
          stackTrace: st,
        );
        if (context.mounted &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          controller.showFolderDownloadErrorFeedback(context, e);
        }
      }
    } finally {
      if (host.bucketSwitchGeneration == initialBucketGen &&
          !session.isDisposed &&
          session.currentBucket() == initialBucket) {
        controller.inFlightDownloadKeys.remove(normalizedPrefix);
      }
    }

    if (shouldPromptForceRaw &&
        context.mounted &&
        host.isSameBucketSession(initialBucket, initialBucketGen)) {
      final confirmed = await confirmForceRawCiphertext!(
        context,
        normalizedPrefix,
      );
      if (confirmed &&
          context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        await downloadFolder(
          context: context,
          folderPrefix: folderPrefix,
          confirmOverwrite: confirmOverwrite,
          onPickDirectory: onPickDirectory,
          sinkOverride: sinkOverride,
          rawCiphertext: true,
        );
      }
    }
  }
}
