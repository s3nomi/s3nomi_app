import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import '../utils/accessibility.dart';
import '../utils/android_saf_bridge.dart';
import '../utils/app_persistence.dart';
import '../utils/apple_storage_bridge.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/folder_transfer_workers.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../utils/s3nomi_ffi_validators.dart';
import '../views/explorer/explorer_dialogs.dart'
    show showAskUploadShareableDialog;
import 'explorer_transfer_controller.dart';
import 'single_file_transfer_service.dart';

import 'dart:convert' show utf8;

import 'worker_batch_runner.dart';

/// S3 maximum UTF-8 object key wire length in bytes (`44.6`).
const int kMaxS3ObjectKeyBytes = 1024;

/// Computes the exact encrypted `path_siv` wire length for [logicalKey] purely from UTF-8
/// segment lengths (`ceil((12 + segBytes + 16) * 4 / 3)` per segment + `/` separators) (`44.6`).
int estimateSivWireKeyLength(String logicalKey) {
  final trimmed = logicalKey.replaceAll(RegExp(r'^[/\uFEFF]+'), '');
  if (trimmed.isEmpty || s3IsReservedVaultSentinelKey(trimmed)) return 0;
  final trailingSlash = trimmed.endsWith('/');
  final core = trailingSlash
      ? trimmed.substring(0, trimmed.length - 1)
      : trimmed;
  if (core.isEmpty) return 0;
  var total = 0;
  final segs = core.split('/');
  for (var i = 0; i < segs.length; i++) {
    if (segs[i].isEmpty) {
      throw S3nomiError(
        code: S3nomiErrorCode.invalidObjectKey,
        message: 'Object key contains an empty path segment: "$logicalKey"',
      );
    }
    final segBytes = utf8.encode(segs[i]).length;
    final rawLen = 12 + segBytes + 16;
    final b64Len = (rawLen * 4 + 2) ~/ 3;
    if (i > 0) total += 1;
    total += b64Len;
  }
  if (trailingSlash) total += 1;
  return total;
}

/// Validates all [keys] fit within S3's `1024`-byte limit when encrypted with `path_siv` (`44.6`).
/// Returns the first offending key, or `null` if all keys fit.
String? findFirstOversizedSivKey(Iterable<String> keys) {
  for (final k in keys) {
    if (estimateSivWireKeyLength(k) > kMaxS3ObjectKeyBytes) {
      return k;
    }
  }
  return null;
}

bool _resolveSessionEncryptedSivPaths(S3NomiSession session) {
  if (session.isDisposed) return true;
  try {
    return session.getObjectPathEncryptionMode() ==
        ObjectPathEncryptionMode.encryptedSiv;
  } on NoSuchMethodError {
    return true;
  }
}

CommitVerificationDisposition? _tryParseWorkerCommitDisposition(Object? raw) {
  if (raw is! String || raw.isEmpty) return null;
  for (final candidate in CommitVerificationDisposition.values) {
    if (candidate.name == raw) return candidate;
  }
  return null;
}

typedef WebSliceStreamUploader = Future<ObjectMetadata> Function({
  required S3NomiSession session,
  required Future<int> Function() getLength,
  required Stream<List<int>> Function([int? start, int? end]) openRead,
  required String key,
  required bool isSync,
  required String bucket,
  required bool Function() shouldAbort,
});

class PreparedFolderUploadPlan {
  final List<String> fileKeys;
  final List<String> emptyFolderKeys;
  final Map<String, int> folderCountMap;
  const PreparedFolderUploadPlan({
    required this.fileKeys,
    required this.emptyFolderKeys,
    required this.folderCountMap,
  });
}

class FolderUploadExecutionContext {
  final ExplorerTransferHost host;
  final ExplorerTransferController controller;
  final String bucket, cleanPrefix, rootFolderKey;
  final int bucketGen, maxUploadWorkers;
  final bool fastMode;
  final bool allowLinkSharing;
  final Map<String, UploadingFolderItem> folderItemMap;

  const FolderUploadExecutionContext({
    required this.host,
    required this.controller,
    required this.bucket,
    required this.bucketGen,
    required this.cleanPrefix,
    required this.rootFolderKey,
    required this.fastMode,
    this.allowLinkSharing = false,
    required this.maxUploadWorkers,
    required this.folderItemMap,
  });

  S3NomiSession get session => host.session;
  bool get isMounted => host.isMounted();
  bool get isSameBucket => host.isSameBucketSession(bucket, bucketGen);
}

class FolderUploadBatchOutcome {
  final int uploadedCount, spooledCount, errorCount;
  final Object? lastError;
  final bool cancelled;
  const FolderUploadBatchOutcome({
    required this.uploadedCount,
    required this.spooledCount,
    required this.errorCount,
    required this.lastError,
    this.cancelled = false,
  });
}

/// Pluggable folder-upload source adapter (`PosixIsolateUploadSource`,
/// `AndroidSafTreeUploadSource`, `WebSliceTreeUploadSource`).
abstract interface class UploadFolderSource {
  String get baseDirName;
  bool get usesScanningIndicator;
  Duration get rootCompletionDwell;
  bool checkPreconditions();
  Future<PreparedFolderUploadPlan?> scan({
    required String cleanPrefix,
    required String rootFolderKey,
    required bool Function() isActiveBucketSession,
  });
  Future<FolderUploadBatchOutcome> uploadFiles(
    FolderUploadExecutionContext ctx,
  );
}

Future<FolderUploadBatchOutcome> _runConcurrentStreamUploadWorkers<TEntry>({
  required List<TEntry> entries,
  required List<String> emptyFolderKeys,
  required FolderUploadExecutionContext ctx,
  required String Function(TEntry) relPathOf,
  required int Function(TEntry) sizeBytesOf,
  required Future<ObjectMetadata> Function(
    S3NomiSession session,
    TEntry entry,
    String fileKey,
    bool Function() shouldAbort,
  )
  uploadEntry,
}) async {
  // Pre-validate encrypted path_siv wire lengths for Android SAF and Web folder uploads
  // before spawning workers or transferring any chunk (`44.6`).
  if (_resolveSessionEncryptedSivPaths(ctx.session)) {
    final rootPrefix = ctx.rootFolderKey;
    final candidateKeys = <String>[
      for (final e in entries)
        '$rootPrefix${relPathOf(e).replaceAll('\\', '/')}',
      ...emptyFolderKeys,
    ];
    final oversized = findFirstOversizedSivKey(candidateKeys);
    if (oversized != null) {
      final wireLen = estimateSivWireKeyLength(oversized);
      throw S3nomiError(
        code: S3nomiErrorCode.invalidObjectKey,
        message:
            'Encrypted SIV wire key length ($wireLen bytes) exceeds S3 1024-byte limit for "$oversized"; shorten folder or file names before uploading.',
      );
    }
  }
  if (!ctx.session.hasCachedVaultKey() && !isFlutterTestEnvironment()) {
    await ctx.session.warmVaultKey();
  }
  if (!ctx.isMounted || !ctx.isSameBucket) {
    return const FolderUploadBatchOutcome(
      uploadedCount: 0,
      spooledCount: 0,
      errorCount: 0,
      lastError: null,
      cancelled: true,
    );
  }
  if (ctx.session.isVaultCanaryEnforcementActive() &&
      ctx.bucket.trim().isNotEmpty) {
    await ctx.session.verifyBucketVault(
      bucket: ctx.bucket,
      createCanaryIfEmpty: true,
    );
    if (!ctx.isMounted || !ctx.isSameBucket) {
      return const FolderUploadBatchOutcome(
        uploadedCount: 0,
        spooledCount: 0,
        errorCount: 0,
        lastError: null,
        cancelled: true,
      );
    }
  }

  final groupId = nextTransferGroupId('stream_upload');
  final scoped = deriveScopedSessionOrBorrow(
    ctx.session,
    transferGroupId: groupId,
    bucket: ctx.bucket,
  );
  final opSession = scoped.session;

  int uploadedCount = 0, spooledCount = 0, errorCount = 0;
  // `32.12`: monotonic throttles (`Stopwatch`) replace wall-clock
  // `DateTime.now()` so NTP corrections / clock skew can never stall or
  // accelerate the 80ms UI / 220ms catalog refresh windows, and a shared
  // completion counter (`settledEntries`) replaces the dispatch-index
  // `i == entries.length - 1` gate — with 4 concurrent workers the last
  // dispatched entry is NOT necessarily the last to finish.
  final throttleWatch = Stopwatch()..start();
  int? lastUiUpdateMs;
  int? lastCatalogRefreshMs;
  int settledEntries = 0;
  Object? lastError;
  bool isCancelled = false;

  void cancelUpload() {
    if (isCancelled) return;
    isCancelled = true;
    TransferWorkerPoolLimiter.notifyWaiters();
    if (scoped.ownsSession && RustLib.instance.initialized) {
      try {
        S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
      } catch (_) {}
    } else if (!ctx.session.isDisposed) {
      ctx.session.cancelActiveTransfers();
    }
  }

  ctx.controller.registerCancel(cancelUpload);
  try {
    final desired = entries.length.clamp(1, ctx.maxUploadWorkers);
    final slots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
      desired,
      shouldAbort: () => isCancelled || !ctx.isSameBucket,
    );
    if (slots > 0) {
      final workers = slots.clamp(1, desired);
      if (slots > workers) {
        TransferWorkerPoolLimiter.releaseWorkerSlots(slots - workers);
      }
      int targetWorkers = workers;
      int activeWorkers = workers;
      int nextIdx = 0;

      bool isThroughputFloorTimeout(Object err) {
        final msg = err.toString().toLowerCase();
        return msg.contains('requesttimeout') ||
            msg.contains('request timeout') ||
            msg.contains('dropped below') ||
            msg.contains('throughput');
      }

      Future<void> runStreamWorker() async {
        try {
          while (!isCancelled && ctx.isSameBucket) {
            if (activeWorkers > targetWorkers) {
              break;
            }
            final i = nextIdx++;
            if (i >= entries.length) break;
            final entry = entries[i];
            final cleanRel = relPathOf(entry).replaceAll('\\', '/');
            final fileKey = '${ctx.rootFolderKey}$cleanRel';
            final fileName = cleanRel.substring(cleanRel.lastIndexOf('/') + 1);
            final sizeBytes = sizeBytesOf(entry);
            final sizeStr = sizeBytes > 0
                ? ' (${formatBytes(bytes: BigInt.from(sizeBytes))})'
                : '';

            ctx.controller.updateUploadAncestorStarting(
              fileKey: fileKey,
              walkStartIndex: ctx.cleanPrefix.length,
              folderItemMap: ctx.folderItemMap,
              fileNameWithSize: '$fileName$sizeStr',
            );

            bool forceNotify = false;
            int fileAttempts = 0;
            while (true) {
              fileAttempts++;
              try {
                final meta = await uploadEntry(
                  opSession,
                  entry,
                  fileKey,
                  () => isCancelled || !ctx.isMounted || !ctx.isSameBucket,
                );
                if (isCancelled || !ctx.isMounted || !ctx.isSameBucket) {
                  isCancelled = true;
                  break;
                }
                if (scoped.ownsSession && !ctx.session.isDisposed) {
                  ctx.session.addObject(item: meta, bucket: ctx.bucket);
                  if (!opSession.isDisposed) {
                    final disp = opSession
                        .latestCommitVerificationDisposition();
                    if (disp != null) {
                      ctx.session.recordWebCommitVerificationDisposition(
                        disposition: disp,
                      );
                    }
                  }
                }
                uploadedCount++;
                final dm = meta.dataMap.isNotEmpty ? meta.dataMap : 'spooled';
                if (dm == 'spooled') spooledCount++;
                forceNotify = ctx.controller.updateUploadAncestorCompleted(
                  fileKey: fileKey,
                  walkStartIndex: ctx.cleanPrefix.length,
                  rootFolderKey: ctx.rootFolderKey,
                  folderItemMap: ctx.folderItemMap,
                  datamap: dm,
                );
                break;
              } catch (e, st) {
                if (isCancelled || S3nomiErrorFormatter.isCancelled(e)) {
                  isCancelled = true;
                  break;
                }
                final isTimeoutDip = isThroughputFloorTimeout(e);
                if (isTimeoutDip && targetWorkers > 1) {
                  // Step down parallel folder-upload concurrency (`43.1`) so
                  // remaining streams stay above the gateway's 32 KiB/s floor.
                  targetWorkers = (targetWorkers ~/ 2).clamp(1, workers);
                }
                if (isTimeoutDip &&
                    fileAttempts < 2 &&
                    !isCancelled &&
                    ctx.isMounted &&
                    ctx.isSameBucket) {
                  continue;
                }
                AppDiagnosticLogger.instance.recordOperationalError(
                  e,
                  source: 'folder_upload',
                  stackTrace: st,
                );
                lastError = e;
                errorCount++;
                forceNotify = true;
                ctx.controller.updateUploadAncestorFailed(
                  fileKey: fileKey,
                  walkStartIndex: ctx.cleanPrefix.length,
                  rootFolderKey: ctx.rootFolderKey,
                  folderItemMap: ctx.folderItemMap,
                  errorDetail: FolderTransferErrorDetail(
                    fileName: fileName,
                    error: e,
                    errorCode: S3nomiErrorFormatter.codeOf(e),
                  ),
                );
                break;
              }
            }

            settledEntries++;
            final now = throttleWatch.elapsedMilliseconds;
            final allSettled = settledEntries >= entries.length;
            if (forceNotify ||
                lastUiUpdateMs == null ||
                now - lastUiUpdateMs! >= 80 ||
                allSettled) {
              lastUiUpdateMs = now;
              if (ctx.isMounted && ctx.isSameBucket) {
                ctx.controller.mutate(() {});
                // Separate high-frequency transfer progress ticks (80ms `mutate`)
                // from full `refreshLocalState()` catalog rebuilds (`32.5`, `32.12`):
                // the Rust-side catalog rebuild runs at most every 220ms (monotonic
                // `Stopwatch`), plus a guaranteed final flush once EVERY entry has
                // settled across all concurrent workers (completion-counted, not
                // dispatch-index counted).
                if (allSettled ||
                    lastCatalogRefreshMs == null ||
                    now - lastCatalogRefreshMs! >= 220) {
                  lastCatalogRefreshMs = now;
                  ctx.host.refreshLocalState();
                }
              }
            }
          }
        } finally {
          activeWorkers--;
          TransferWorkerPoolLimiter.releaseWorkerSlots(1);
        }
      }

      await Future.wait(
        List<Future<void>>.generate(workers, (_) => runStreamWorker()),
      );
    }

    if (!isCancelled && ctx.isMounted && ctx.isSameBucket) {
      for (final emptyKey in emptyFolderKeys) {
        if (isCancelled || !ctx.isMounted || !ctx.isSameBucket) break;
        try {
          final created = await opSession.createFolder(
            folderPath: emptyKey,
            bucket: ctx.bucket,
          );
          if (isCancelled || !ctx.isMounted || !ctx.isSameBucket) break;
          if (created && scoped.ownsSession && !ctx.session.isDisposed) {
            final cleanEmpty = s3NormalizeFolderPrefix(emptyKey);
            final marker = opSession.getObjectMetadata(
              key: cleanEmpty,
              bucket: ctx.bucket,
            );
            if (marker != null) {
              ctx.session.addObject(item: marker, bucket: ctx.bucket);
            }
          }
        } catch (e, st) {
          if (isCancelled || S3nomiErrorFormatter.isCancelled(e)) {
            isCancelled = true;
            break;
          }
          AppDiagnosticLogger.instance.recordOperationalError(
            e,
            source: 'folder_upload',
            stackTrace: st,
          );
          lastError = e;
          errorCount++;
        }
      }
    }
    // `32.12`: unconditional final catalog refresh after the worker pool AND
    // the `emptyFolderKeys` loop complete — errors (`'file_error'`), early
    // worker exits, or cancellation must never skip the final sync of the
    // Rust-side catalog with what actually landed on the gateway.
    if (ctx.isMounted && ctx.isSameBucket) {
      ctx.host.refreshLocalState();
    }
    return FolderUploadBatchOutcome(
      uploadedCount: uploadedCount,
      spooledCount: spooledCount,
      errorCount: errorCount,
      lastError: lastError,
      cancelled: isCancelled,
    );
  } finally {
    ctx.controller.unregisterCancel(cancelUpload);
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

class PosixIsolateUploadSource implements UploadFolderSource {
  final String dirPath;
  @override
  final String baseDirName;
  final DirectoryUploadPoolRunner? customPoolRunner;
  final SingleFileTransferService singleFileService;
  final bool Function(String path) directoryExistsSync;

  List<String> _filePaths = const [],
      _fileKeys = const [],
      _emptyDirs = const [];

  PosixIsolateUploadSource({
    required this.dirPath,
    required this.baseDirName,
    required this.singleFileService,
    this.customPoolRunner,
    this.directoryExistsSync = localDirectoryExistsSync,
  });

  @override
  bool get usesScanningIndicator => true;
  @override
  Duration get rootCompletionDwell => const Duration(milliseconds: 150);
  @override
  bool checkPreconditions() => directoryExistsSync(dirPath);

  @override
  Future<PreparedFolderUploadPlan?> scan({
    required String cleanPrefix,
    required String rootFolderKey,
    required bool Function() isActiveBucketSession,
  }) async {
    await Future<void>.delayed(const Duration(milliseconds: 60));
    if (!isActiveBucketSession()) return null;
    final scanArgs = DirectoryScanArgs(
      dirPath: dirPath,
      baseDirName: baseDirName,
      currentPrefix: cleanPrefix,
    );
    DirectoryScanResult res;
    if (isFlutterTestEnvironment() || kIsWeb) {
      res = scanDirectoryWorker(scanArgs);
    } else {
      try {
        res = await compute(scanDirectoryWorker, scanArgs);
      } catch (err, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          err,
          source: 'transfer.directory_scan_isolate',
          stackTrace: st,
        );
        final redactedScanErr = AppDiagnosticLogger.instance.redact(
          '$err\n$st',
        );
        debugPrint(
          'Directory scan isolate error: $redactedScanErr; running direct scan',
        );
        logStderr(
          'Directory scan isolate error: $redactedScanErr; running direct scan',
        );
        res = scanDirectoryWorker(scanArgs);
      }
    }
    _filePaths = res.filePaths;
    _fileKeys = res.fileKeys;
    _emptyDirs = [
      for (final f in res.discoveredFolders)
        if (f.startsWith(rootFolderKey) && (res.folderCountMap[f] ?? 0) == 0) f,
    ];
    return PreparedFolderUploadPlan(
      fileKeys: _fileKeys,
      emptyFolderKeys: _emptyDirs,
      folderCountMap: res.folderCountMap,
    );
  }

  @override
  Future<FolderUploadBatchOutcome> uploadFiles(
    FolderUploadExecutionContext ctx,
  ) async {
    if (ctx.session.isVaultCanaryEnforcementActive() &&
        ctx.bucket.trim().isNotEmpty) {
      await ctx.session.verifyBucketVault(
        bucket: ctx.bucket,
        createCanaryIfEmpty: true,
      );
      if (!ctx.isMounted || !ctx.isSameBucket) {
        return const FolderUploadBatchOutcome(
          uploadedCount: 0,
          spooledCount: 0,
          errorCount: 0,
          lastError: null,
          cancelled: true,
        );
      }
    }

    int uploadedCount = 0, spooledCount = 0, errorCount = 0;
    bool anyCancelled = false;
    // `32.12`: monotonic `Stopwatch` throttles (immune to wall-clock jumps)
    // and a shared completion counter (`settledWorkerMsgs` counting each
    // settled `'success'` / `'file_error'` message) replacing the
    // dispatch-index `idx == _fileKeys.length - 1` gate across concurrent
    // worker messages.
    final throttleWatch = Stopwatch()..start();
    int? lastUiMs, lastRustMs, lastCatalogRefreshMs;
    int settledWorkerMsgs = 0;
    Object? lastError;
    final uploadedFileKeys = <String>{};
    Timer? uiTimer, rustTimer;

    void flushUi({bool syncRust = false}) {
      uiTimer?.cancel();
      uiTimer = null;
      final now = throttleWatch.elapsedMilliseconds;
      lastUiMs = now;
      if (!ctx.isMounted || !ctx.isSameBucket) return;
      if (syncRust) {
        rustTimer?.cancel();
        rustTimer = null;
        lastRustMs = now;
        ctx.host.refreshLocalState();
      } else {
        ctx.controller.mutate(() {});
      }
    }

    void scheduleThrottledUi({bool includeRustSync = false}) {
      final now = throttleWatch.elapsedMilliseconds;
      if (includeRustSync) {
        final rustElapsed = lastRustMs == null ? 1000 : now - lastRustMs!;
        if (rustElapsed >= 1000) {
          flushUi(syncRust: true);
          return;
        }
        rustTimer ??= Timer(
          Duration(milliseconds: (1000 - rustElapsed).clamp(1, 1000)),
          () {
            rustTimer = null;
            if (ctx.isMounted && ctx.isSameBucket) flushUi(syncRust: true);
          },
        );
      }
      final uiElapsed = lastUiMs == null ? 100 : now - lastUiMs!;
      if (uiElapsed >= 100) {
        flushUi(syncRust: false);
      } else {
        uiTimer ??= Timer(
          Duration(milliseconds: (100 - uiElapsed).clamp(1, 100)),
          () {
            uiTimer = null;
            if (ctx.isMounted && ctx.isSameBucket) flushUi(syncRust: false);
          },
        );
      }
    }

    ObjectMetadata recordSuccess(Map<dynamic, dynamic> msg) {
      final fileKey = msg['key'] as String;
      final rawDm = msg['dataMap'] as String?;
      final dm = (rawDm != null && rawDm.isNotEmpty) ? rawDm : 'spooled';
      final s3NBind =
          (msg['s3NBind'] as String?) ?? (msg['s3nBind'] as String?);
      final isStandalone = msg['isStandalone'] as bool? ?? false;
      final meta = ObjectMetadata(
        key: fileKey,
        sizeBytes: BigInt.from(msg['sizeBytes'] as int),
        lastModifiedEpochMs: toPlatformInt64(
          (msg['lastModifiedEpochMs'] as num).toInt(),
        ),
        dataMap: dm,
        batchOffset: BigInt.from(msg['batchOffset'] as int),
        fileLength: BigInt.from(msg['fileLength'] as int),
        isStandalone: isStandalone,
        s3NBind: s3NBind,
      );
      if (ctx.isSameBucket && !ctx.session.isDisposed) {
        final disp = _tryParseWorkerCommitDisposition(msg['commitDisposition']);
        if (disp != null) {
          ctx.session.recordWebCommitVerificationDisposition(disposition: disp);
        }
      }
      if (uploadedFileKeys.add(fileKey)) {
        uploadedCount++;
        if (dm == 'spooled') spooledCount++;
        ctx.controller.updateUploadAncestorCompleted(
          fileKey: fileKey,
          walkStartIndex: ctx.cleanPrefix.length,
          rootFolderKey: ctx.rootFolderKey,
          folderItemMap: ctx.folderItemMap,
          datamap: dm,
        );
      }
      return meta;
    }

    void onWorkerMsg(
      Map<dynamic, dynamic> msg, {
      required bool externalWorker,
      void Function()? shutdownAll,
      bool Function()? decrementAndCheckDone,
    }) {
      switch (msg['type']) {
        case 'starting':
          final fileSize = msg['fileSize'] as int? ?? 0;
          final sizeStr = fileSize > 0
              ? ' (${formatBytes(bytes: BigInt.from(fileSize))})'
              : '';
          ctx.controller.updateUploadAncestorStarting(
            fileKey: msg['key'] as String,
            walkStartIndex: ctx.cleanPrefix.length,
            folderItemMap: ctx.folderItemMap,
            fileNameWithSize: '${msg['fileName']}$sizeStr',
          );
          if (externalWorker) scheduleThrottledUi();
        case 'success':
          final meta = recordSuccess(msg);
          if (externalWorker) {
            if (ctx.isSameBucket && !ctx.session.isDisposed) {
              ctx.session.addObjectsBatch(items: [meta], bucket: ctx.bucket);
            }
            scheduleThrottledUi(includeRustSync: true);
          } else {
            settledWorkerMsgs++;
            final allSettled = settledWorkerMsgs >= _fileKeys.length;
            final now = throttleWatch.elapsedMilliseconds;
            if (SingleFileTransferService.isDirectChildKey(
                  meta.key,
                  ctx.host.currentPrefix,
                ) ||
                lastUiMs == null ||
                now - lastUiMs! >= 80 ||
                allSettled) {
              lastUiMs = now;
              if (ctx.isMounted) {
                ctx.controller.mutate(() {});
                // Throttle full catalog rebuilds to >=220ms (monotonic
                // `Stopwatch`) + a completion-counted final flush (`32.12`);
                // direct-child keys (visible in the current listing) refresh
                // immediately.
                if (SingleFileTransferService.isDirectChildKey(
                      meta.key,
                      ctx.host.currentPrefix,
                    ) ||
                    allSettled ||
                    lastCatalogRefreshMs == null ||
                    now - lastCatalogRefreshMs! >= 220) {
                  lastCatalogRefreshMs = now;
                  ctx.host.refreshLocalState();
                }
              }
            }
          }
        case 'batch_success':
          final items = msg['items'];
          if (items is List) {
            final batch = [
              for (final item in items)
                if (item is Map) recordSuccess(item),
            ];
            if (!externalWorker) {
              settledWorkerMsgs += batch.length;
            }
            if (externalWorker &&
                batch.isNotEmpty &&
                ctx.isSameBucket &&
                !ctx.session.isDisposed) {
              ctx.session.addObjectsBatch(items: batch, bucket: ctx.bucket);
            }
          }
          if (externalWorker) {
            scheduleThrottledUi(includeRustSync: true);
          } else if (ctx.isMounted) {
            ctx.controller.mutate(() {});
            ctx.host.refreshLocalState();
          }
        case 'file_error':
          final errStr = msg['error'] as String;
          final errCode = S3nomiErrorFormatter.tryParseCodeName(
            msg['errorCode'] as String?,
          );
          final structuredErr = errCode != null
              ? S3nomiError(code: errCode, message: errStr)
              : errStr;
          lastError = structuredErr;
          errorCount++;
          ctx.controller.updateUploadAncestorFailed(
            fileKey: msg['key'] as String,
            walkStartIndex: ctx.cleanPrefix.length,
            rootFolderKey: ctx.rootFolderKey,
            folderItemMap: ctx.folderItemMap,
            errorDetail: FolderTransferErrorDetail(
              fileName: msg['fileName'] as String,
              error: structuredErr,
              errorCode: errCode,
            ),
          );
          if (externalWorker) {
            scheduleThrottledUi();
          } else if (ctx.isMounted) {
            settledWorkerMsgs++;
            ctx.controller.mutate(() {});
          }
        case 'done':
          if (ctx.isSameBucket && !ctx.session.isDisposed) {
            final disp = _tryParseWorkerCommitDisposition(
              msg['commitDisposition'],
            );
            if (disp != null) {
              ctx.session.recordWebCommitVerificationDisposition(
                disposition: disp,
              );
            }
          }
          if (msg['cancelled'] == true) {
            anyCancelled = true;
          }
          if (msg['lastError'] != null) {
            final s = '${msg['lastError']}';
            final c = S3nomiErrorFormatter.tryParseCodeName(
              msg['lastErrorCode'] as String?,
            );
            lastError = c != null ? S3nomiError(code: c, message: s) : s;
          }
          final createdEmpty = msg['createdEmptyFolders'];
          if (ctx.isSameBucket &&
              !ctx.session.isDisposed &&
              createdEmpty is List &&
              createdEmpty.isNotEmpty) {
            // `32.12`: `O(1)` per-key `getObjectMetadata` point lookups
            // replace the `O(N)` full-bucket `listObjects()` clone used to
            // dedupe empty-folder markers against the current catalog.
            final emptyBatch = <ObjectMetadata>[];
            final queuedEmptyKeys = <String>{};
            for (final e in createdEmpty) {
              if (e is! Map) continue;
              final emptyKey = e['key'] as String;
              if (!queuedEmptyKeys.add(emptyKey)) continue;
              if (ctx.session.getObjectMetadata(
                    key: emptyKey,
                    bucket: ctx.bucket,
                  ) !=
                  null) {
                continue;
              }
              emptyBatch.add(
                ObjectMetadata(
                  key: emptyKey,
                  sizeBytes: BigInt.from((e['sizeBytes'] as int?) ?? 0),
                  lastModifiedEpochMs: toPlatformInt64(
                    ((e['lastModifiedEpochMs'] as num?) ?? 0).toInt(),
                  ),
                  dataMap: (e['dataMap'] as String?) ?? 'spooled',
                  batchOffset: BigInt.from((e['batchOffset'] as int?) ?? 0),
                  fileLength: BigInt.from((e['fileLength'] as int?) ?? 0),
                  isStandalone: e['isStandalone'] as bool? ?? false,
                  s3NBind:
                      (e['s3NBind'] as String?) ?? (e['s3nBind'] as String?),
                ),
              );
            }
            if (emptyBatch.isNotEmpty) {
              ctx.session.addObjectsBatch(
                items: emptyBatch,
                bucket: ctx.bucket,
              );
            }
          }
          if (externalWorker) {
            flushUi(syncRust: true);
            if (decrementAndCheckDone != null && decrementAndCheckDone()) {
              shutdownAll?.call();
            }
          }
        case 'fatal_error':
          final c = S3nomiErrorFormatter.tryParseCodeName(
            msg['errorCode'] as String?,
          );
          final s = S3nomiErrorFormatter.cleanMessage(msg['error'])
              .split('\n')
              .first
              .trim();
          final fatalErr = c != null ? S3nomiError(code: c, message: s) : s;
          lastError = fatalErr;
          errorCount += (msg['remainingCount'] as int?) ?? 1;
          if (c == S3nomiErrorCode.cancelled) {
            anyCancelled = true;
          } else {
            AppDiagnosticLogger.instance.recordOperationalError(
              fatalErr,
              source: 'folder_upload.worker_fatal',
            );
          }
          if (externalWorker) {
            flushUi(syncRust: true);
            if (decrementAndCheckDone != null && decrementAndCheckDone()) {
              shutdownAll?.call();
            }
          }
      }
    }

    try {
      // Pre-validate encrypted path_siv wire lengths against S3's 1024-byte limit before
      // spawning upload workers or sending any part (`44.6`).
      if (_resolveSessionEncryptedSivPaths(ctx.session)) {
        final oversized =
            findFirstOversizedSivKey(_fileKeys) ??
            findFirstOversizedSivKey(_emptyDirs);
        if (oversized != null) {
          final wireLen = estimateSivWireKeyLength(oversized);
          throw S3nomiError(
            code: S3nomiErrorCode.invalidObjectKey,
            message:
                'Encrypted SIV wire key length ($wireLen bytes) exceeds S3 1024-byte limit for "$oversized"; shorten folder or file names before uploading.',
          );
        }
      }
      bool isolateRan = false;
      final sharesEligible =
          !ctx.session.isDisposed &&
          !ctx.session.isOobRecoveryOnly() &&
          ctx.session.isSharesEligible();
      final hasMixedLargeShareable =
          sharesEligible &&
          !ctx.allowLinkSharing &&
          _filePaths.any(
            (p) => isAlreadyLargeForStandaloneSync(localFileLengthSync(p)),
          );
      final useDefaultIsolatePool =
          !ctx.allowLinkSharing &&
          !hasMixedLargeShareable &&
          customPoolRunner == null &&
          !isFlutterTestEnvironment();
      final poolRunner = (ctx.allowLinkSharing || hasMixedLargeShareable)
          ? null
          : (customPoolRunner ??
                (useDefaultIsolatePool
                    ? ({
                        required config,
                        required bucket,
                        required derivedVaultKey,
                        required filePaths,
                        required fileKeys,
                        required emptyFolderKeys,
                        required isFastMode,
                        required maxUploadWorkers,
                        required registerCancel,
                        required unregisterCancel,
                        required shouldAbort,
                        required onMessage,
                      }) => runDirectoryUploadIsolatePool(
                        config: config,
                        bucket: bucket,
                        derivedVaultKey: derivedVaultKey,
                        filePaths: filePaths,
                        fileKeys: fileKeys,
                        emptyFolderKeys: emptyFolderKeys,
                        isFastMode: isFastMode,
                        maxUploadWorkers: maxUploadWorkers,
                        registerCancel: registerCancel,
                        unregisterCancel: unregisterCancel,
                        shouldAbort: shouldAbort,
                        onMessage: onMessage,
                        privacyProxyRead: ctx.session.privacyProxyRead(),
                        allowEnterpriseTlsRoots: ctx.session
                            .allowEnterpriseOsRoots(),
                        encryptedSivPaths: _resolveSessionEncryptedSivPaths(
                          ctx.session,
                        ),
                      )
                    : null));
      if (poolRunner != null) {
        Uint8List? derivedKey;
        if (ctx.session.hasVaultKey()) {
          final raw = ctx.session.hasCachedVaultKey()
              ? ctx.session.deriveVaultKey()
              : await ctx.session.warmVaultKey();
          derivedKey = Uint8List.fromList(raw);
          raw.fillRange(0, raw.length, 0);
        }
        try {
          isolateRan = await poolRunner(
            config: ctx.session.getConfig(),
            bucket: ctx.bucket,
            derivedVaultKey: derivedKey,
            filePaths: _filePaths,
            fileKeys: _fileKeys,
            emptyFolderKeys: _emptyDirs,
            isFastMode: ctx.fastMode,
            maxUploadWorkers: ctx.maxUploadWorkers,
            registerCancel: ctx.controller.registerCancel,
            unregisterCancel: ctx.controller.unregisterCancel,
            shouldAbort: () => !ctx.isSameBucket,
            onMessage: (msg, shutdownAll, dec) => onWorkerMsg(
              msg,
              externalWorker: true,
              shutdownAll: shutdownAll,
              decrementAndCheckDone: dec,
            ),
          );
        } finally {
          derivedKey?.fillRange(0, derivedKey.length, 0);
        }
      }
      if (!isolateRan) {
        final inProcGroupId = nextTransferGroupId('posix_inproc');
        final inProcScoped = deriveScopedSessionOrBorrow(
          ctx.session,
          transferGroupId: inProcGroupId,
          bucket: ctx.bucket,
        );
        try {
          await runUploadWorkerBatchSlice(
            sendMessage: (msg) => onWorkerMsg(msg, externalWorker: false),
            borrowedSession: inProcScoped.session,
            filePaths: _filePaths,
            fileKeys: _fileKeys,
            emptyFolderKeys: _emptyDirs,
            bucket: ctx.bucket,
            isFastMode: ctx.fastMode,
            workerId: 0,
            skipKeys: uploadedFileKeys,
            immediateFlush: true,
            yieldBeforeUpload: true,
            shouldStop: () => !ctx.isMounted || !ctx.isSameBucket,
            readFileSize: localFileLengthSync,
            uploadSingleFile: (_, key, path) {
              final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
                sharesEligible: sharesEligible,
                selectionAllowLinkSharing: ctx.allowLinkSharing,
                plaintextBytes: localFileLengthSync(path),
              );
              return singleFileService.uploadFile(
                key,
                path,
                isSync: fileAllowShare ? true : !ctx.fastMode,
                allowLinkSharing: fileAllowShare,
                bucket: ctx.bucket,
                advanceVaultEpoch: false,
                sessionOverride: inProcScoped.session,
              );
            },
          );
        } finally {
          if (inProcScoped.ownsSession) {
            if (!inProcScoped.session.isDisposed) {
              inProcScoped.session.dispose();
            }
            if (RustLib.instance.initialized) {
              try {
                S3NomiSession.releaseTransferGroup(
                  transferGroupId: inProcGroupId,
                );
              } catch (_) {}
            }
          }
        }
      }
    } finally {
      uiTimer?.cancel();
      rustTimer?.cancel();
      // `32.12`: unconditional final catalog refresh after the pool /
      // borrowed slice finishes — `'file_error'`, fatal errors, or a spent
      // throttle window must never skip the final Rust-catalog sync.
      if (ctx.isMounted && ctx.isSameBucket) {
        flushUi(syncRust: true);
      }
    }
    return FolderUploadBatchOutcome(
      uploadedCount: uploadedCount,
      spooledCount: spooledCount,
      errorCount: errorCount,
      lastError: lastError,
      cancelled: anyCancelled,
    );
  }
}

PreparedFolderUploadPlan _buildRelativeEntriesUploadPlan<TEntry>({
  required List<TEntry> entries,
  required Iterable<String> emptyDirs,
  required String Function(TEntry) relPathOf,
  required String cleanPrefix,
  required String rootFolderKey,
}) {
  final normalizedEmpty =
      emptyDirs
          .map((rel) => s3NormalizeFolderPrefix(rel.replaceAll('\\', '/')))
          .where((s) => s.isNotEmpty)
          .map((s) => '$rootFolderKey$s')
          .toSet()
          .toList()
        ..sort();
  final keys = [
    for (final e in entries)
      '$rootFolderKey${relPathOf(e).replaceAll('\\', '/')}',
  ];
  return PreparedFolderUploadPlan(
    fileKeys: keys,
    emptyFolderKeys: normalizedEmpty,
    folderCountMap: buildFolderFileCountMap(keys, cleanPrefix.length),
  );
}

class AndroidSafTreeUploadSource implements UploadFolderSource {
  final String treeUri;
  @override
  final String baseDirName;
  final Future<AndroidSafTreeListing> Function(String treeUri) listTree;
  List<AndroidSafTreeFileEntry> _files = const [];
  List<String> _emptyDirs = const [];

  AndroidSafTreeUploadSource({
    required this.treeUri,
    required String rawDisplayName,
    this.listTree = AndroidSafBridge.listTreeDocuments,
  }) : baseDirName = rawDisplayName.trim().isNotEmpty
           ? rawDisplayName.trim()
           : 'folder';

  @override
  bool get usesScanningIndicator => true;
  @override
  Duration get rootCompletionDwell => Duration.zero;
  @override
  bool checkPreconditions() => true;

  @override
  Future<PreparedFolderUploadPlan?> scan({
    required String cleanPrefix,
    required String rootFolderKey,
    required bool Function() isActiveBucketSession,
  }) async {
    final listing = await listTree(treeUri);
    if (!isActiveBucketSession()) return null;
    _files = listing.files;
    final plan = _buildRelativeEntriesUploadPlan(
      entries: _files,
      emptyDirs: listing.emptyDirs,
      relPathOf: (e) => e.relPath,
      cleanPrefix: cleanPrefix,
      rootFolderKey: rootFolderKey,
    );
    _emptyDirs = plan.emptyFolderKeys;
    return plan;
  }

  @override
  Future<FolderUploadBatchOutcome> uploadFiles(
    FolderUploadExecutionContext ctx,
  ) => _runConcurrentStreamUploadWorkers<AndroidSafTreeFileEntry>(
    entries: _files,
    emptyFolderKeys: _emptyDirs,
    ctx: ctx,
    relPathOf: (e) => e.relPath,
    sizeBytesOf: (e) => e.sizeBytes,
    uploadEntry: (session, e, key, shouldAbort) {
      final sharesEligible =
          !session.isDisposed &&
          !session.isOobRecoveryOnly() &&
          session.isSharesEligible();
      final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
        sharesEligible: sharesEligible,
        selectionAllowLinkSharing: ctx.allowLinkSharing,
        plaintextBytes: e.sizeBytes,
      );
      return AndroidSafBridge.streamUploadSafDocument(
        session: session,
        uri: e.uri,
        key: key,
        reportedSizeBytes: e.sizeBytes,
        isSync: fileAllowShare || !ctx.fastMode,
        standalone: fileAllowShare,
        bucket: ctx.bucket,
        shouldAbort: shouldAbort,
      );
    },
  );
}

class WebSliceTreeUploadSource implements UploadFolderSource {
  final WebPickedDirectoryForUpload picked;
  @override
  final String baseDirName;
  final WebSliceStreamUploader streamUploader;
  List<String> _emptyDirs = const [];

  WebSliceTreeUploadSource({
    required this.picked,
    this.streamUploader = streamUploadSlicesOnWeb,
  }) : baseDirName = picked.folderName.trim().isNotEmpty
           ? picked.folderName.trim()
           : 'folder';

  @override
  bool get usesScanningIndicator => false;
  @override
  Duration get rootCompletionDwell => Duration.zero;
  @override
  bool checkPreconditions() => true;

  @override
  Future<PreparedFolderUploadPlan?> scan({
    required String cleanPrefix,
    required String rootFolderKey,
    required bool Function() isActiveBucketSession,
  }) async {
    if (!isActiveBucketSession()) return null;
    final plan = _buildRelativeEntriesUploadPlan(
      entries: picked.files,
      emptyDirs: picked.emptyDirs,
      relPathOf: (e) => e.relPath,
      cleanPrefix: cleanPrefix,
      rootFolderKey: rootFolderKey,
    );
    _emptyDirs = plan.emptyFolderKeys;
    return plan;
  }

  @override
  Future<FolderUploadBatchOutcome> uploadFiles(
    FolderUploadExecutionContext ctx,
  ) => _runConcurrentStreamUploadWorkers<WebUploadFileSliceSource>(
    entries: picked.files,
    emptyFolderKeys: _emptyDirs,
    ctx: ctx,
    relPathOf: (e) => e.relPath,
    sizeBytesOf: (e) => e.sizeBytes,
    uploadEntry: (session, e, key, shouldAbort) {
      final sharesEligible =
          !session.isDisposed &&
          !session.isOobRecoveryOnly() &&
          session.isSharesEligible();
      final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
        sharesEligible: sharesEligible,
        selectionAllowLinkSharing: ctx.allowLinkSharing,
        plaintextBytes: e.sizeBytes,
      );
      return fileAllowShare
          ? streamUploadSlicesWithOptions(
              session: session,
              getLength: e.getLength,
              openRead: e.openRead,
              key: key,
              isSync: true,
              standalone: true,
              bucket: ctx.bucket,
              shouldAbort: shouldAbort,
            )
          : streamUploader(
              session: session,
              getLength: e.getLength,
              openRead: e.openRead,
              key: key,
              isSync: !ctx.fastMode,
              bucket: ctx.bucket,
              shouldAbort: shouldAbort,
            );
    },
  );
}

class FolderUploadCoordinator {
  final ExplorerTransferHost host;
  final ExplorerTransferController controller;
  final SingleFileTransferService singleFileService;

  const FolderUploadCoordinator({
    required this.host,
    required this.controller,
    required this.singleFileService,
  });

  Future<void> _advanceAndPersistVaultEpoch(
    S3NomiSession session,
    String bucket,
    int initialBucketGen,
  ) async {
    if (!host.isSameBucketSession(bucket, initialBucketGen) ||
        session.isDisposed ||
        !session.isGatewaySessionActive() ||
        session.isOobRecoveryOnly() ||
        bucket.trim().isEmpty) {
      return;
    }
    await session.advanceActiveBucketVaultEpoch(bucket: bucket);
    unawaited(AppPersistenceService.instance.persistVaultEpochState());
  }

  Future<void> createNewSyncFolder(
    BuildContext context,
    String fullPath,
  ) async {
    final cleanNormalized = s3NormalizeFolderPrefix(fullPath);
    if (cleanNormalized.isEmpty) return;
    final session = host.session;
    final initialBucket = session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    // `32.12`: `O(1)` `getObjectMetadata` point lookup for the exact folder
    // marker plus an `O(S log N)` `listFoldersAndFiles(prefix:)` for direct
    // descendants replace the `O(N)` UI-thread full-bucket `listObjects()`
    // clone. The prefix listing only applies while the session is still on
    // the same bucket it was queried with.
    final exists =
        session.getObjectMetadata(
              key: cleanNormalized,
              bucket: initialBucket,
            ) !=
            null ||
        (initialBucket == session.currentBucket() &&
            (() {
              final listing = session.listFoldersAndFiles(
                prefix: cleanNormalized,
              );
              return listing.subfolders.isNotEmpty || listing.files.isNotEmpty;
            })());

    if (host.subfolders.contains(cleanNormalized) ||
        exists ||
        controller.hasOverlappingUpload(cleanNormalized) ||
        controller.hasOverlappingDownload(cleanNormalized) ||
        controller.hasOverlappingDelete(cleanNormalized)) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(context.l10n.folderAlreadyExistsSnackbar)),
        );
      }
      return;
    }

    final item = UploadingFolderItem(
      key: cleanNormalized,
      phase: FolderTransferPhase.synchronizingAutonomi,
    );
    controller.mutate(() => controller.uploadingFolders.add(item));

    await controller.runWithBackgroundKeepalive(() async {
      try {
        final prevEpochJson = RustLib.instance.initialized
            ? S3NomiSession.exportPersistedVaultEpochStateJson()
            : '';
        final created = await session.createFolder(
          folderPath: cleanNormalized,
          bucket: initialBucket,
        );
        if (!context.mounted ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          if (host.isMounted()) {
            controller.mutate(() => controller.uploadingFolders.remove(item));
          }
          return;
        }
        if (!created) {
          controller.mutate(() => controller.uploadingFolders.remove(item));
          host.refreshLocalState();
          ScaffoldMessenger.maybeOf(context)?.showSnackBar(
            SnackBar(content: Text(context.l10n.folderAlreadyExistsSnackbar)),
          );
          return;
        }
        final nextEpochJson = RustLib.instance.initialized
            ? S3NomiSession.exportPersistedVaultEpochStateJson()
            : '';
        if (RustLib.instance.initialized && nextEpochJson != prevEpochJson) {
          unawaited(AppPersistenceService.instance.persistVaultEpochState());
        } else {
          await _advanceAndPersistVaultEpoch(
            session,
            initialBucket,
            initialBucketGen,
          );
        }

        // `32.12`: `O(1)` `getObjectMetadata` point lookup replaces the
        // `O(N)` full-bucket `listObjects()` clone after folder creation.
        final meta =
            session.getObjectMetadata(
              key: cleanNormalized,
              bucket: initialBucket,
            ) ??
            ObjectMetadata(
              key: cleanNormalized,
              sizeBytes: BigInt.zero,
              lastModifiedEpochMs: toPlatformInt64(
                DateTime.now().millisecondsSinceEpoch,
              ),
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.zero,
            );

        if (context.mounted &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          final l10n = context.l10n;
          controller.mutate(() {
            item
              ..progress = 1.0
              ..resultMeta = meta
              ..latestDatamap = meta.dataMap
              ..phase = meta.dataMap == 'spooled'
                  ? FolderTransferPhase.folderSpooled
                  : FolderTransferPhase.datamapConfirmed;
            controller.uploadingFolders.remove(item);
          });
          unawaited(host.loadStateFromRust(syncGateway: true));
          AppAccessibility.announce(
            context,
            meta.dataMap == 'spooled'
                ? l10n.folderSpooledAnnouncement(cleanNormalized)
                : l10n.folderCreatedWithDatamapAnnouncement(
                    cleanNormalized,
                    meta.dataMap,
                  ),
          );
        }
      } catch (e, st) {
        controller.uploadingFolders.remove(item);
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'folder_create',
          stackTrace: st,
        );
        if (context.mounted &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          final msg = context.l10n.failedToSyncFolderMessage(
            S3nomiErrorFormatter.format(e, context.l10n),
          );
          controller.mutate(() {});
          host.refreshLocalState();
          ScaffoldMessenger.maybeOf(context)
            ?..clearSnackBars()
            ..showSnackBar(
              SnackBar(
                key: AppKeys.snackbarFolderCreateError,
                content: Text(msg),
                backgroundColor: Colors.red,
              ),
            );
          AppAccessibility.announce(context, msg);
        }
      } finally {
        controller.uploadingFolders.remove(item);
      }
    }, reason: 'create_sync_folder');
  }

  Future<({int uploadedCount, int errorCount})> uploadFromSource({
    required BuildContext context,
    required UploadFolderSource source,
    String? bucket,
    String? prefix,
    bool syncGatewayOnComplete = true,
    bool emitCompletionSnackbars = false,
    bool showPartialWarningWhenSilent = false,
    bool? allowLinkSharing,
    int? maxWorkersOverride,
  }) async {
    if (!source.checkPreconditions()) return (uploadedCount: 0, errorCount: 0);
    final session = host.session;
    if (!session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: kMissingVaultKeyMessage,
      );
    }

    final cleanPrefix = s3NormalizeFolderPrefix(
      (prefix ?? host.currentPrefix).replaceAll(r'\', '/'),
    );
    final rootFolderKey = '$cleanPrefix${source.baseDirName}/';
    final initialBucket = bucket ?? session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    if (controller.hasAnyOverlappingFolderTransfer(rootFolderKey)) {
      return (uploadedCount: 0, errorCount: 0);
    }

    controller.mutate(() {
      if (source.usesScanningIndicator) {
        controller.scanningFolders.add(rootFolderKey);
      }
      controller.activeUploadRootPrefixes.add(rootFolderKey);
    });

    final newFolderItems = <UploadingFolderItem>[];
    return controller.runWithBackgroundKeepalive(() async {
      try {
        if (source.usesScanningIndicator && context.mounted) {
          AppAccessibility.announce(
            context,
            context.l10n.scanningAndIndexingFolderAnnouncement(
              source.baseDirName,
            ),
          );
        }
        PreparedFolderUploadPlan? plan;
        try {
          plan = await source.scan(
            cleanPrefix: cleanPrefix,
            rootFolderKey: rootFolderKey,
            isActiveBucketSession: () =>
                host.isMounted() &&
                host.isSameBucketSession(initialBucket, initialBucketGen),
          );
        } finally {
          if (source.usesScanningIndicator &&
              host.bucketSwitchGeneration == initialBucketGen &&
              !session.isDisposed &&
              session.currentBucket() == initialBucket) {
            controller.scanningFolders.remove(rootFolderKey);
            if (host.isMounted()) controller.mutate(() {});
          }
        }
        if (plan == null ||
            !host.isMounted() ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          return (uploadedCount: 0, errorCount: 0);
        }

        if (plan.fileKeys.isEmpty) {
          final folders = <String>{
            rootFolderKey,
            ...plan.emptyFolderKeys,
          }.toList()..sort();
          final emptyRootItem = UploadingFolderItem(
            key: rootFolderKey,
            phase: FolderTransferPhase.synchronizingAutonomi,
            targetFolderName: source.baseDirName,
          );
          if (host.isMounted()) {
            controller.mutate(
              () => controller.uploadingFolders.add(emptyRootItem),
            );
          }
          int created = 0, errors = 0;
          Object? err;
          final emptyGroupId = nextTransferGroupId('empty_folders');
          final emptyScoped = deriveScopedSessionOrBorrow(
            session,
            transferGroupId: emptyGroupId,
            bucket: initialBucket,
          );
          final opSession = emptyScoped.session;
          try {
            try {
              for (final fk in folders) {
                if (!host.isMounted() ||
                    !host.isSameBucketSession(
                      initialBucket,
                      initialBucketGen,
                    )) {
                  break;
                }
                try {
                  if (await opSession.createFolder(
                    folderPath: fk,
                    bucket: initialBucket,
                  )) {
                    if (!host.isMounted() ||
                        !host.isSameBucketSession(
                          initialBucket,
                          initialBucketGen,
                        )) {
                      break;
                    }
                    if (emptyScoped.ownsSession && !session.isDisposed) {
                      final meta = opSession.getObjectMetadata(
                        key: fk,
                        bucket: initialBucket,
                      );
                      if (meta != null) {
                        session.addObject(item: meta, bucket: initialBucket);
                      }
                    }
                    created++;
                  }
                } catch (e, st) {
                  AppDiagnosticLogger.instance.recordOperationalError(
                    e,
                    source: 'folder_upload',
                    stackTrace: st,
                  );
                  err = e;
                  errors++;
                }
              }
            } finally {
              if (emptyScoped.ownsSession) {
                if (!opSession.isDisposed) {
                  opSession.dispose();
                }
                if (RustLib.instance.initialized) {
                  try {
                    S3NomiSession.releaseTransferGroup(
                      transferGroupId: emptyGroupId,
                    );
                  } catch (_) {}
                }
              }
            }
            if (created > 0) {
              await _advanceAndPersistVaultEpoch(
                session,
                initialBucket,
                initialBucketGen,
              );
            }
          } finally {
            if (host.isMounted()) {
              controller.mutate(
                () => controller.uploadingFolders.remove(emptyRootItem),
              );
            }
          }
          if (host.isMounted() &&
              host.isSameBucketSession(initialBucket, initialBucketGen)) {
            if (syncGatewayOnComplete) {
              unawaited(host.loadStateFromRust(syncGateway: true));
            } else {
              host.refreshLocalState();
            }
          }
          if (created == 0 && err != null) {
            S3nomiErrorFormatter.throwPreservingStructuredError(err);
          }
          if (context.mounted &&
              host.isSameBucketSession(initialBucket, initialBucketGen)) {
            if (emitCompletionSnackbars) {
              controller.showFolderUploadCompletedFeedback(
                context,
                baseDirName: source.baseDirName,
                uploadedCount: created,
                errorCount: errors,
                totalCount: folders.length,
                cleanPrefix: cleanPrefix,
                lastError: err,
                showPartialWarning: false,
              );
            } else if (showPartialWarningWhenSilent && errors > 0) {
              controller.showPartialFolderUploadSnackbar(
                context,
                uploadedCount: created,
                totalCount: folders.length,
                errorCount: errors,
                lastError: err,
              );
            }
          }
          return (uploadedCount: created, errorCount: errors);
        }

        final rootItem = UploadingFolderItem(
          key: rootFolderKey,
          totalFiles: plan.fileKeys.length,
          completedFiles: 0,
          progress: 0.0,
          phase: FolderTransferPhase.inProgress,
          targetFolderName: source.baseDirName,
        );
        final folderItemMap = <String, UploadingFolderItem>{
          rootFolderKey: rootItem,
        };
        newFolderItems.add(rootItem);
        for (final e in plan.folderCountMap.entries) {
          if (e.key == rootFolderKey ||
              !e.key.startsWith(rootFolderKey) ||
              e.value <= 0) {
            continue;
          }
          final sub = UploadingFolderItem(
            key: e.key,
            totalFiles: e.value,
            completedFiles: 0,
            progress: 0.0,
            phase: FolderTransferPhase.inProgress,
          );
          folderItemMap[e.key] = sub;
          newFolderItems.add(sub);
        }
        newFolderItems.sort((a, b) => a.key.compareTo(b.key));
        controller.mutate(
          () => controller.uploadingFolders.addAll(newFolderItems),
        );

        try {
          final fastMode = host.fastMode;
          final sharesEligible =
              !session.isDisposed &&
              !session.isOobRecoveryOnly() &&
              session.isSharesEligible();
          final scannedSizes = switch (source) {
            PosixIsolateUploadSource s => [
              for (final p in s._filePaths) localFileLengthSync(p),
            ],
            AndroidSafTreeUploadSource s => [
              for (final f in s._files) f.sizeBytes,
            ],
            WebSliceTreeUploadSource s => [
              for (final f in s.picked.files) f.sizeBytes,
            ],
            _ => const <int>[],
          };
          final savedPref = sharesEligible
              ? await AppPersistenceService.instance
                    .loadShareableUploadPreference()
              : ShareableUploadPreference.ask;
          final decision = resolveUploadShareableDecision(
            sharesEligible: sharesEligible,
            explicitAllowLinkSharing: allowLinkSharing,
            fastMode: fastMode,
            plaintextSizes: scannedSizes,
            savedPreference: savedPref,
          );
          if (!context.mounted ||
              !host.isMounted() ||
              !host.isSameBucketSession(initialBucket, initialBucketGen)) {
            return (uploadedCount: 0, errorCount: 0);
          }
          bool effectiveAllowShare = decision.defaultAllowLinkSharing;
          if (decision.shouldPrompt) {
            final choice = await showAskUploadShareableDialog(
              context: context,
              session: session,
            );
            if (choice == null ||
                !host.isMounted() ||
                !host.isSameBucketSession(initialBucket, initialBucketGen)) {
              return (uploadedCount: 0, errorCount: 0);
            }
            effectiveAllowShare = choice;
          }
          final outcome = await source.uploadFiles(
            FolderUploadExecutionContext(
              host: host,
              controller: controller,
              bucket: initialBucket,
              bucketGen: initialBucketGen,
              cleanPrefix: cleanPrefix,
              rootFolderKey: rootFolderKey,
              fastMode: fastMode,
              allowLinkSharing: effectiveAllowShare,
              maxUploadWorkers: maxWorkersOverride ?? host.maxWorkers,
              folderItemMap: folderItemMap,
            ),
          );

          if (outcome.uploadedCount > 0) {
            await _advanceAndPersistVaultEpoch(
              session,
              initialBucket,
              initialBucketGen,
            );
          }

          if (outcome.cancelled ||
              !host.isMounted() ||
              !host.isSameBucketSession(initialBucket, initialBucketGen)) {
            return (
              uploadedCount: outcome.uploadedCount,
              errorCount: outcome.errorCount,
            );
          }
          if (outcome.uploadedCount == 0 && outcome.lastError != null) {
            S3nomiErrorFormatter.throwPreservingStructuredError(
              outcome.lastError!,
            );
          }

          if (context.mounted) {
            controller.mutate(() {
              rootItem
                ..completedFiles = outcome.uploadedCount
                ..progress = 1.0
                ..errorDetail = null
                ..targetFolderName = source.baseDirName
                ..phase = (fastMode || outcome.spooledCount > 0)
                    ? FolderTransferPhase.completedSpooled
                    : FolderTransferPhase.completedCommitted;
            });
          }
          if (source.rootCompletionDwell > Duration.zero) {
            await Future<void>.delayed(source.rootCompletionDwell);
          }

          if (context.mounted &&
              host.isSameBucketSession(initialBucket, initialBucketGen)) {
            if (emitCompletionSnackbars) {
              controller.showFolderUploadCompletedFeedback(
                context,
                baseDirName: source.baseDirName,
                uploadedCount: outcome.uploadedCount,
                errorCount: outcome.errorCount,
                totalCount: plan.fileKeys.length,
                cleanPrefix: cleanPrefix,
                lastError: outcome.lastError,
              );
            } else if (showPartialWarningWhenSilent && outcome.errorCount > 0) {
              controller.showPartialFolderUploadSnackbar(
                context,
                uploadedCount: outcome.uploadedCount,
                totalCount: plan.fileKeys.length,
                errorCount: outcome.errorCount,
                lastError: outcome.lastError,
              );
            }
          }
          return (
            uploadedCount: outcome.uploadedCount,
            errorCount: outcome.errorCount,
          );
        } finally {
          if (host.isMounted() && newFolderItems.isNotEmpty) {
            controller.mutate(
              () => newFolderItems.forEach(controller.uploadingFolders.remove),
            );
          }
          if (host.isMounted() &&
              host.isSameBucketSession(initialBucket, initialBucketGen)) {
            if (syncGatewayOnComplete) {
              unawaited(host.loadStateFromRust(syncGateway: true));
            } else {
              host.refreshLocalState();
            }
          }
        }
      } finally {
        if (host.bucketSwitchGeneration == initialBucketGen &&
            !session.isDisposed &&
            session.currentBucket() == initialBucket) {
          controller.scanningFolders.remove(rootFolderKey);
          controller.activeUploadRootPrefixes.remove(rootFolderKey);
        }
      }
    }, reason: 'upload_folder');
  }

  Future<void> pickAndUploadFolder({
    required BuildContext context,
    bool? allowLinkSharing,
    Future<String?> Function()? onPickDirectory,
    DirectoryUploadPoolRunner? directoryUploadPoolRunner,
  }) async {
    final initialBucket = host.session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    final initialPrefix = host.currentPrefix;
    AppleSecurityScopedDirectory? iosScopedDir;

    try {
      if (AndroidSafBridge.isAndroidPlatform && onPickDirectory == null) {
        final picked = await AndroidSafBridge.pickDocumentTree(write: false);
        if (picked == null ||
            !context.mounted ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        await uploadFromSource(
          context: context,
          source: AndroidSafTreeUploadSource(
            treeUri: picked.treeUri,
            rawDisplayName: picked.displayName,
          ),
          bucket: initialBucket,
          prefix: initialPrefix,
          syncGatewayOnComplete: true,
          emitCompletionSnackbars: true,
          allowLinkSharing: allowLinkSharing,
          maxWorkersOverride: 4,
        );
        return;
      }

      if (kIsWeb && onPickDirectory == null) {
        final picked = await pickDirectoryForUploadOnWeb();
        if (picked == null ||
            !context.mounted ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        await uploadFromSource(
          context: context,
          source: WebSliceTreeUploadSource(picked: picked),
          bucket: initialBucket,
          prefix: initialPrefix,
          syncGatewayOnComplete: true,
          emitCompletionSnackbars: true,
          allowLinkSharing: allowLinkSharing,
        );
        return;
      }

      final String? selectedDir;
      if (onPickDirectory != null) {
        selectedDir = await onPickDirectory();
      } else if (AppleStorageBridge.isIOSPlatform) {
        iosScopedDir = await AppleStorageBridge.pickSecurityScopedDirectory();
        selectedDir = iosScopedDir?.path;
      } else {
        selectedDir = await FilePicker.getDirectoryPath();
      }
      if (selectedDir == null ||
          !host.isSameBucketSession(initialBucket, initialBucketGen) ||
          !await localDirectoryExists(selectedDir) ||
          !host.isSameBucketSession(initialBucket, initialBucketGen) ||
          !context.mounted) {
        return;
      }

      final baseDirName =
          (iosScopedDir != null && iosScopedDir.displayName.trim().isNotEmpty)
          ? iosScopedDir.displayName.trim()
          : localDirectoryLeafName(selectedDir, fallback: 'folder');
      final res = await uploadFromSource(
        context: context,
        source: PosixIsolateUploadSource(
          dirPath: selectedDir,
          baseDirName: baseDirName,
          singleFileService: singleFileService,
          customPoolRunner: directoryUploadPoolRunner,
        ),
        bucket: initialBucket,
        prefix: initialPrefix,
        syncGatewayOnComplete: false,
        showPartialWarningWhenSilent: true,
        allowLinkSharing: allowLinkSharing,
      );
      if (context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        unawaited(host.loadStateFromRust(syncGateway: true));
        controller.showFolderUploadCompletedFeedback(
          context,
          baseDirName: baseDirName,
          uploadedCount: res.uploadedCount,
          errorCount: res.errorCount,
          totalCount: res.uploadedCount + res.errorCount,
          cleanPrefix: s3NormalizeFolderPrefix(
            initialPrefix.replaceAll(r'\', '/'),
          ),
          lastError: null,
          showPartialWarning: false,
        );
      }
    } catch (e, st) {
      if (!S3nomiErrorFormatter.isCancelled(e)) {
        final redactedErr = AppDiagnosticLogger.instance.redact('$e\n$st');
        debugPrint('Folder picker upload error: $redactedErr');
        logStderr('Folder picker upload error: $redactedErr');
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'folder_upload',
        stackTrace: st,
      );
      if (context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        controller.showFolderPickerUploadError(context, e);
      }
    } finally {
      await iosScopedDir?.release();
    }
  }
}
