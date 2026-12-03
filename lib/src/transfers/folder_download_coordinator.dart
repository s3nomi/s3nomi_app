import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import '../utils/android_saf_bridge.dart';
import '../utils/apple_storage_bridge.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_ffi_validators.dart';
import 'explorer_transfer_controller.dart';
import 'worker_batch_runner.dart';

typedef FolderOverwriteConfirmationCallback = Future<bool> Function({
  required int conflictCount,
  required String targetBaseDirPath,
});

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
  final Future<DiscoveredFolderDownloadObjects?> Function() discoverObjects;
  final FolderOverwriteConfirmationCallback confirmOverwrite;

  const FolderDownloadExecutionContext({
    required this.host,
    required this.controller,
    required this.bucket,
    required this.bucketGen,
    required this.discoverObjects,
    required this.confirmOverwrite,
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

Future<FolderDownloadRunOutcome?> _runWorkerSinkDownload({
  required String normalizedPrefix,
  required String folderDirName,
  required String targetBaseDirPath,
  required List<ObjectMetadata> filesToDownload,
  required FolderDownloadExecutionContext ctx,
  required String Function(ObjectMetadata obj) fileNameOf,
  required Future<bool> Function(S3NomiSession session, ObjectMetadata obj)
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
  final scoped = deriveScopedSessionOrBorrow(
    ctx.session,
    transferGroupId: groupId,
    bucket: ctx.bucket,
  );
  final opSession = scoped.session;

  int downloaded = 0, failed = 0;
  final throttleWatch = Stopwatch()..start();
  int? lastUiMs;
  Object? lastError;
  bool cancelled = false;

  void cancelDownload() {
    if (cancelled) return;
    cancelled = true;
    item.timer?.cancel();
    TransferWorkerPoolLimiter.notifyWaiters();
    if (scoped.ownsSession && RustLib.instance.initialized) {
      try {
        S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
      } catch (_) {}
    } else if (!ctx.session.isDisposed) {
      ctx.session.cancelActiveTransfers();
    }
  }

  ctx.controller.registerCancel(cancelDownload);
  try {
    if (filesToDownload.isNotEmpty) {
      final desired = filesToDownload.length.clamp(1, ctx.host.maxWorkers);
      final slots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
        desired,
        shouldAbort: () => cancelled || !ctx.isSameBucket,
      );
      if (slots > 0) {
        final workers = slots.clamp(1, desired);
        if (slots > workers) {
          TransferWorkerPoolLimiter.releaseWorkerSlots(slots - workers);
        }
        int nextIdx = 0;

        Future<void> runWorker() async {
          try {
            while (!cancelled && ctx.isSameBucket) {
              final i = nextIdx++;
              if (i >= filesToDownload.length) break;
              final obj = filesToDownload[i];
              item
                ..currentFileName = fileNameOf(obj)
                ..phase = FolderTransferPhase.inProgress;
              final now = throttleWatch.elapsedMilliseconds;
              if (lastUiMs == null || now - lastUiMs! >= 80) {
                lastUiMs = now;
                if (ctx.isMounted) ctx.controller.mutate(() {});
              }

              try {
                if (!await downloadSingleFile(opSession, obj)) continue;
                downloaded++;
              } catch (e) {
                failed++;
                lastError = e;
                debugPrint('Failed to download ${obj.key}: $e');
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
              if (i > 0 && i % 5 == 0) {
                await Future<void>.delayed(Duration.zero);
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

    return FolderDownloadRunOutcome(
      downloadItem: item,
      folderDirName: folderDirName,
      destinationLabel: targetBaseDirPath,
      downloadedFiles: downloaded,
      failedFiles: failed,
      lastError: lastError,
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
    if (scoped.ownsSession && !opSession.isDisposed) {
      opSession.dispose();
    }
    if (scoped.ownsSession && RustLib.instance.initialized) {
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

      final isWin = defaultTargetPlatform == TargetPlatform.windows;
      final segs = normalizedPrefix
          .split('/')
          .where((s) => s.trim().isNotEmpty)
          .toList();
      final rawName = segs.isNotEmpty ? segs.last.trim() : 'downloaded_folder';
      final cleanDir = isWin
          ? sanitizeDownloadPathForOs(
              relPath: rawName,
              osName: defaultTargetPlatform.name,
            )
          : rawName;
      final folderDirName = cleanDir.isNotEmpty
          ? cleanDir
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

      final relByKey = <String, String>{};
      final usedWinLower = <String>{};
      for (final obj in discovered.filesToDownload) {
        final rawRel = obj.key
            .substring(normalizedPrefix.length)
            .replaceAll('\\', '/');
        var cleanRel = isWin
            ? sanitizeDownloadPathForOs(
                relPath: rawRel,
                osName: defaultTargetPlatform.name,
              )
            : rawRel;
        if (cleanRel.isEmpty) cleanRel = 'downloaded_object';
        if (isWin) {
          var cand = cleanRel;
          for (var n = 1; !usedWinLower.add(cand.toLowerCase()); n++) {
            final slash = cleanRel.lastIndexOf('/');
            final dir = slash >= 0 ? cleanRel.substring(0, slash + 1) : '';
            final leaf = slash >= 0 ? cleanRel.substring(slash + 1) : cleanRel;
            final dot = leaf.lastIndexOf('.');
            cand = dot > 0
                ? '$dir${leaf.substring(0, dot)} ($n)${leaf.substring(dot)}'
                : '$dir$leaf ($n)';
          }
          cleanRel = cand;
        }
        relByKey[obj.key] = cleanRel;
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
        final sub = isWin
            ? sanitizeDownloadPathForOs(
                relPath: rel,
                osName: defaultTargetPlatform.name,
              )
            : rel.replaceAll('\\', '/');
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
        downloadSingleFile: (session, obj) async {
          final targetFile = '$targetDir/${relByKey[obj.key]!}';
          if (kIsWeb) {
            return await streamDownloadObjectOnWeb(
                  session: session,
                  key: obj.key,
                  targetPathOrName: targetFile,
                  bucket: ctx.bucket,
                  allowFilePicker: false,
                ) !=
                null;
          }
          createLocalParentDirectorySync(targetFile);
          await session.downloadObjectToPath(
            key: obj.key,
            targetPath: targetFile,
            overwrite: overwrite,
            bucket: ctx.bucket,
          );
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

    final folderDirName = discovered.rawFolderDirName;
    final relPaths = [
      for (final o in discovered.filesToDownload)
        o.key.substring(normalizedPrefix.length).replaceAll('\\', '/'),
    ];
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
      subdirs: discovered.emptySubdirs,
    );
    if (!ctx.isMounted || !ctx.isSameBucket) return null;

    return _runWorkerSinkDownload(
      normalizedPrefix: normalizedPrefix,
      folderDirName: folderDirName,
      targetBaseDirPath: targetDir,
      filesToDownload: discovered.filesToDownload,
      ctx: ctx,
      fileNameOf: (obj) {
        final rel = obj.key
            .substring(normalizedPrefix.length)
            .replaceAll('\\', '/');
        return rel.substring(rel.lastIndexOf('/') + 1);
      },
      downloadSingleFile: (session, obj) async {
        await AndroidSafBridge.streamDownloadObjectToSafTreeFile(
          session: session,
          treeUri: pickedTree.treeUri,
          folderDirName: folderDirName,
          relPath: obj.key
              .substring(normalizedPrefix.length)
              .replaceAll('\\', '/'),
          key: obj.key,
          overwrite: overwrite,
          bucket: ctx.bucket,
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
    final scoped = deriveScopedSessionOrBorrow(
      ctx.session,
      transferGroupId: groupId,
      bucket: ctx.bucket,
    );
    final opSession = scoped.session;

    void cancelDownload() {
      if (cancelled) return;
      cancelled = true;
      item?.timer?.cancel();
      TransferWorkerPoolLimiter.notifyWaiters();
      if (scoped.ownsSession && RustLib.instance.initialized) {
        try {
          S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
        } catch (_) {}
      } else if (!ctx.session.isDisposed) {
        ctx.session.cancelActiveTransfers();
      }
    }

    ctx.controller.registerCancel(cancelDownload);
    try {
      final discovered = await ctx.discoverObjects();
      if (discovered == null || !ctx.isMounted || !ctx.isSameBucket) {
        return null;
      }
      final folderDirName = discovered.rawFolderDirName;
      final webFiles = [
        for (final o in discovered.filesToDownload)
          WebFolderFileEntry(
            key: o.key,
            relPath: o.key
                .substring(normalizedPrefix.length)
                .replaceAll('\\', '/'),
            expectedSizeBytes: o.fileLength > BigInt.zero
                ? o.fileLength.toInt()
                : o.sizeBytes.toInt(),
          ),
      ];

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
        emptySubdirs: discovered.emptySubdirs,
        maxWorkers: ctx.host.maxWorkers,
        bucket: ctx.bucket,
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
      if (scoped.ownsSession && !opSession.isDisposed) {
        opSession.dispose();
      }
      if (scoped.ownsSession && RustLib.instance.initialized) {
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

    if (host.syncInProgress ||
        files.isEmpty ||
        (!session.isDisposed && session.isActiveBucketIngestCapped())) {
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
    Future<String?> Function()? onPickDirectory,
    DownloadFolderSink? sinkOverride,
  }) async {
    final normalizedPrefix = s3NormalizeFolderPrefix(folderPrefix);
    if (normalizedPrefix.isEmpty ||
        controller.hasDownloadBlockedByOtherTransfers(normalizedPrefix)) {
      return;
    }
    final session = host.session;
    final initialBucket = session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    controller.inFlightDownloadKeys.add(normalizedPrefix);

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
            discoverObjects: () => _discoverPrefixObjects(
              normalizedPrefix: normalizedPrefix,
              initialBucket: initialBucket,
              initialBucketGen: initialBucketGen,
            ),
            confirmOverwrite: confirmOverwrite,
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
    } catch (e) {
      if (context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        controller.showFolderDownloadErrorFeedback(context, e);
      }
    } finally {
      if (host.bucketSwitchGeneration == initialBucketGen &&
          !session.isDisposed &&
          session.currentBucket() == initialBucket) {
        controller.inFlightDownloadKeys.remove(normalizedPrefix);
      }
    }
  }
}
