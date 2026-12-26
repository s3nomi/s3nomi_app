import 'dart:async';

import 'package:flutter/foundation.dart';

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../utils/s3nomi_ffi_validators.dart';

String normalizeCleanScanDirPath(String dirPath) {
  var clean = dirPath.replaceAll(r'\', '/');
  while (clean.contains('//')) {
    clean = clean.replaceAll('//', '/');
  }
  while (clean.length > 1 && clean.endsWith('/')) {
    clean = clean.substring(0, clean.length - 1);
  }
  return clean;
}

void addDiscoveredAncestorFolders(
  Set<String> discoveredFolders,
  String fileKey,
  int startIndex,
) {
  var slashIdx = fileKey.indexOf('/', startIndex);
  while (slashIdx != -1) {
    discoveredFolders.add(fileKey.substring(0, slashIdx + 1));
    slashIdx = fileKey.indexOf('/', slashIdx + 1);
  }
}

Map<String, int> buildFolderFileCountMap(
  Iterable<String> fileKeys,
  int startIndex,
) {
  final counts = <String, int>{};
  for (final fileKey in fileKeys) {
    var slashIdx = fileKey.indexOf('/', startIndex);
    while (slashIdx != -1) {
      final prefix = fileKey.substring(0, slashIdx + 1);
      counts[prefix] = (counts[prefix] ?? 0) + 1;
      slashIdx = fileKey.indexOf('/', slashIdx + 1);
    }
  }
  return counts;
}

bool isSafeDownloadRelativePath(String relPath) =>
    !relPath.replaceAll('\\', '/').split('/').any((s) => s == '.' || s == '..');

/// Groups committed co-batched [ObjectMetadata] entries sharing the exact same `autonomi://`
/// `dataMap` URI into sequential worker work units sorted ascending by `batchOffset` (`34.4`).
///
/// Ensures a single `TransferWorkerPoolLimiter` worker downloads adjacent files packed inside the
/// same `__batch__` Autonomi container in monotonic `batchOffset` order so straddling `4 MiB`
/// chunks hit the bounded `ChunkCache` once instead of being fetched redundantly across workers.
List<List<ObjectMetadata>> groupObjectsByAutonomiContainer(
  List<ObjectMetadata> files,
) {
  if (files.length <= 1) {
    return <List<ObjectMetadata>>[if (files.isNotEmpty) files];
  }
  final byDatamap = <String, List<ObjectMetadata>>{};
  final seenOrder = <String>[];
  final standalone = <ObjectMetadata>[];

  for (final obj in files) {
    final dm = obj.dataMap.trim();
    if (dm.startsWith('autonomi://') && dm.length > 'autonomi://'.length) {
      final list = byDatamap[dm];
      if (list == null) {
        seenOrder.add(dm);
        byDatamap[dm] = <ObjectMetadata>[obj];
      } else {
        list.add(obj);
      }
    } else {
      standalone.add(obj);
    }
  }

  final groups = <List<ObjectMetadata>>[];
  for (final dm in seenOrder) {
    final list = byDatamap[dm]!;
    if (list.length > 1) {
      list.sort((a, b) => a.batchOffset.compareTo(b.batchOffset));
    }
    groups.add(list);
  }
  for (final single in standalone) {
    groups.add(<ObjectMetadata>[single]);
  }
  return groups;
}

/// `32.12`: recursive prefix walk over the session's sorted catalog index via
/// `O(S log N + F)` `listFoldersAndFiles(prefix:)` seeks, replacing the `O(N)`
/// UI-thread full-bucket `listObjects()` clones in folder download discovery
/// and folder deletion. Only the active bucket's index is consulted, which is
/// exactly the bucket both callers pin with `isSameBucketSession(bucket, gen)`
/// (`session.currentBucket() == bucket`).
///
/// Returns every file [ObjectMetadata] under [normalizedPrefix] (with `key`
/// rewritten to the full catalog key) plus the relative paths of empty
/// subdirectory markers (subfolders whose subtree contains no files).
({List<ObjectMetadata> files, List<String> emptySubdirs})
collectCatalogObjectsUnderPrefix(
  S3NomiSession session, {
  required String normalizedPrefix,
  String? bucket,
}) {
  if (session.isDisposed ||
      (bucket != null && session.currentBucket() != bucket)) {
    return (files: <ObjectMetadata>[], emptySubdirs: <String>[]);
  }
  final files = <ObjectMetadata>[];
  final emptySubdirs = <String>[];
  final seenSubfolders = <String>{};
  final stack = <({String absPrefix, String relPrefix})>[
    (absPrefix: normalizedPrefix, relPrefix: ''),
  ];
  while (stack.isNotEmpty) {
    final frame = stack.removeLast();
    final listing = session.listFoldersAndFiles(prefix: frame.absPrefix);
    for (final file in listing.files) {
      if (file.key.length <= frame.absPrefix.length) continue;
      final rel =
          '${frame.relPrefix}${file.key.substring(frame.absPrefix.length)}';
      if (!isSafeDownloadRelativePath(rel)) continue;
      files.add(file);
    }
    for (final sub in listing.subfolders) {
      if (sub.length <= frame.absPrefix.length) continue;
      final rel = '${frame.relPrefix}${sub.substring(frame.absPrefix.length)}';
      if (!isSafeDownloadRelativePath(rel)) continue;
      if (!seenSubfolders.add(sub)) continue;
      // Preserve the pre-`32.12` semantics: every directory marker under the
      // prefix (empty or not) is reported so sinks recreate the full tree;
      // creating a non-empty directory is a no-op for all sinks. Pushing `sub`
      // directly onto `stack` avoids a duplicate lookahead FFI call per folder.
      emptySubdirs.add(rel);
      stack.add((absPrefix: sub, relPrefix: rel));
    }
  }
  return (files: files, emptySubdirs: emptySubdirs);
}

/// Merges remote objects streamed directly from `ListObjectsV2(prefix:)` into
/// a local [collectCatalogObjectsUnderPrefix] result (`32.14`): when a bucket
/// is capped at `MAX_ACTIVE_BUCKET_OBJECTS`, new remote items past the cap are
/// not retained by `applyObjectPage`, so folder downloads merge the streamed
/// prefix records directly while preferring local catalog entries (which carry
/// confirmed `autonomi://` datamaps).
({List<ObjectMetadata> files, List<String> emptySubdirs})
mergeDiscoveredRemotePrefixObjects({
  required String normalizedPrefix,
  required ({List<ObjectMetadata> files, List<String> emptySubdirs}) base,
  required Iterable<ObjectMetadata> remoteItems,
}) {
  final files = List<ObjectMetadata>.from(base.files);
  final seenFileKeys = files.map((o) => o.key).toSet();
  final emptySubdirs = List<String>.from(base.emptySubdirs);
  final seenSubdirs = emptySubdirs.toSet();

  for (final item in remoteItems) {
    if (!item.key.startsWith(normalizedPrefix) ||
        item.key.length <= normalizedPrefix.length) {
      continue;
    }
    final rel = item.key.substring(normalizedPrefix.length);
    if (!isSafeDownloadRelativePath(rel)) continue;
    if (item.key.endsWith('/')) {
      if (seenSubdirs.add(rel)) {
        emptySubdirs.add(rel);
      }
      continue;
    }
    // Synthesize intermediate directory segments so sinks pre-create nested
    // folders even when no explicit `0`-byte `/` marker exists on S3.
    var slashIdx = rel.indexOf('/');
    while (slashIdx != -1) {
      final dirRel = rel.substring(0, slashIdx + 1);
      if (seenSubdirs.add(dirRel)) {
        emptySubdirs.add(dirRel);
      }
      slashIdx = rel.indexOf('/', slashIdx + 1);
    }
    if (seenFileKeys.add(item.key)) {
      files.add(item);
    }
  }
  return (files: files, emptySubdirs: emptySubdirs);
}

/// `32.12`: full key list for a recursive folder delete — every file under
/// [normalizedPrefix] plus every REAL `0`-byte subfolder marker object inside
/// it (`getObjectMetadata != null`), skipping synthesized virtual common
/// prefixes so `DELETE` batches and `totalFiles` counts are never inflated.
List<String> collectCatalogKeysUnderPrefixForDelete(
  S3NomiSession session, {
  required String normalizedPrefix,
  String? bucket,
}) {
  if (session.isDisposed ||
      (bucket != null && session.currentBucket() != bucket)) {
    return <String>[];
  }
  final keys = <String>[];
  final stack = <String>[normalizedPrefix];
  final seenSubfolders = <String>{};
  while (stack.isNotEmpty) {
    final absPrefix = stack.removeLast();
    final listing = session.listFoldersAndFiles(prefix: absPrefix);
    for (final file in listing.files) {
      if (file.key.length <= absPrefix.length) continue;
      if (!isSafeDownloadRelativePath(file.key.substring(absPrefix.length))) {
        continue;
      }
      keys.add(file.key);
    }
    for (final sub in listing.subfolders) {
      if (sub.length <= absPrefix.length) continue;
      if (!isSafeDownloadRelativePath(sub.substring(absPrefix.length))) {
        continue;
      }
      if (!seenSubfolders.add(sub)) continue;
      if (session.getObjectMetadata(key: sub, bucket: bucket) != null) {
        keys.add(sub);
      }
      stack.add(sub);
    }
  }
  return keys;
}

DirectoryScanResult buildDirectoryScanResult({
  required DirectoryScanArgs args,
  required bool Function(String cleanDirPath) dirExists,
  required void Function(
    String cleanDirPath,
    void Function(String filePath, String cleanRelPath) onFile,
    void Function(String cleanRelPath) onDir,
  )
  enumerate,
}) {
  final cleanPrefix = s3NormalizeFolderPrefix(
    args.currentPrefix.replaceAll(r'\', '/'),
  );
  final rootFolderKey = '$cleanPrefix${args.baseDirName}/';
  final filePaths = <String>[];
  final fileKeys = <String>[];
  final discoveredFolders = <String>{rootFolderKey};

  if (args.dirPath.trim().isEmpty) {
    return DirectoryScanResult(
      filePaths: filePaths,
      fileKeys: fileKeys,
      discoveredFolders: discoveredFolders.toList(),
      folderCountMap: const <String, int>{},
    );
  }
  final cleanDirPath = normalizeCleanScanDirPath(args.dirPath);
  if (!dirExists(cleanDirPath)) {
    return DirectoryScanResult(
      filePaths: filePaths,
      fileKeys: fileKeys,
      discoveredFolders: discoveredFolders.toList(),
      folderCountMap: const <String, int>{},
    );
  }

  enumerate(
    cleanDirPath,
    (filePath, cleanRel) {
      if (cleanRel.isEmpty) return;
      final fileKey = '$cleanPrefix${args.baseDirName}/$cleanRel';
      filePaths.add(filePath);
      fileKeys.add(fileKey);
      addDiscoveredAncestorFolders(
        discoveredFolders,
        fileKey,
        cleanPrefix.length,
      );
    },
    (cleanRel) {
      if (cleanRel.isEmpty) return;
      final suffix = cleanRel.endsWith('/') ? cleanRel : '$cleanRel/';
      discoveredFolders.add('$cleanPrefix${args.baseDirName}/$suffix');
    },
  );

  return DirectoryScanResult(
    filePaths: filePaths,
    fileKeys: fileKeys,
    discoveredFolders: discoveredFolders.toList(),
    folderCountMap: buildFolderFileCountMap(fileKeys, cleanPrefix.length),
  );
}

typedef WorkerSingleFileUploader = Future<ObjectMetadata> Function(
  S3NomiSession session,
  String key,
  String path,
);

const String kMissingVaultKeyMessage =
    'Vault passphrase is required for zero-knowledge encryption/decryption';

int _transferGroupSeq = 0;

String nextTransferGroupId(String prefix) {
  return '${prefix}_${++_transferGroupSeq}_${DateTime.now().microsecondsSinceEpoch}';
}

({S3NomiSession session, bool ownsSession}) deriveScopedSessionOrBorrow(
  S3NomiSession parent, {
  required String transferGroupId,
  String? bucket,
}) {
  if (!RustLib.instance.initialized || parent.isDisposed) {
    return (session: parent, ownsSession: false);
  }
  try {
    final scoped = parent.deriveScopedWorkerSession(
      transferGroupId: transferGroupId,
      bucket: bucket,
    );
    return (session: scoped, ownsSession: true);
  } catch (_) {
    return (session: parent, ownsSession: false);
  }
}

Future<void> runUploadWorkerBatchSlice({
  required void Function(Map<String, dynamic> msg) sendMessage,
  required List<String> filePaths,
  required List<String> fileKeys,
  required List<String> emptyFolderKeys,
  required String bucket,
  required bool isFastMode,
  required int workerId,
  required bool Function() shouldStop,
  required int Function(String path) readFileSize,
  required WorkerSingleFileUploader uploadSingleFile,
  String endpoint = '',
  String tenant = '',
  String accessKey = '',
  String secretKey = '',
  Uint8List? derivedKey,
  String? transferGroupId,
  Future<void> Function()? initRustLib,
  S3NomiSession? borrowedSession,
  Set<String>? skipKeys,
  bool immediateFlush = false,
  bool yieldBeforeUpload = false,
  bool privacyProxyRead = false,
  bool allowEnterpriseTlsRoots = false,
  bool encryptedSivPaths = true,
  String workerLogLabel = 'Directory upload worker',
}) async {
  Timer? flushTimer;
  Uint8List? workerKeyBytes;
  S3NomiSession? ownedSession;
  try {
    final S3NomiSession activeSession;
    if (borrowedSession != null) {
      activeSession = borrowedSession;
    } else {
      if (!RustLib.instance.initialized && initRustLib != null) {
        await initRustLib();
      }
      if (derivedKey != null && derivedKey.length == 32) {
        workerKeyBytes = Uint8List.fromList(derivedKey);
        derivedKey.fillRange(0, derivedKey.length, 0);
      }
      if (workerKeyBytes == null) {
        throw const S3nomiError(
          code: S3nomiErrorCode.missingVaultKey,
          message: kMissingVaultKeyMessage,
        );
      }
      final workerConfig = ConnectionConfig(
        endpoint: endpoint,
        tenant: tenant,
        bucket: bucket,
        accessKey: accessKey,
        secretKey: secretKey,
        passphrase: '',
      );
      final cleanGroupId = transferGroupId?.trim();
      ownedSession = (cleanGroupId != null && cleanGroupId.isNotEmpty)
          ? S3NomiSession.withDerivedKeyScoped(
              config: workerConfig,
              derivedKey: U8Array32(workerKeyBytes),
              transferGroupId: cleanGroupId,
            )
          : S3NomiSession.withDerivedKey(
              config: workerConfig,
              derivedKey: U8Array32(workerKeyBytes),
            );
      workerKeyBytes.fillRange(0, workerKeyBytes.length, 0);
      if (!encryptedSivPaths) {
        ownedSession.setObjectPathEncryptionMode(
          mode: ObjectPathEncryptionMode.cleartext,
        );
      }
      if (filePaths.isNotEmpty && !ownedSession.hasVaultKey()) {
        throw const S3nomiError(
          code: S3nomiErrorCode.missingVaultKey,
          message: kMissingVaultKeyMessage,
        );
      }
      ownedSession.selectBucket(name: bucket);
      ownedSession.setFastMode(enabled: isFastMode);
      if (privacyProxyRead) {
        ownedSession.setPrivacyProxyRead(enabled: true);
      }
      if (allowEnterpriseTlsRoots) {
        ownedSession.setAllowEnterpriseOsRoots(allow: true);
      }
      activeSession = ownedSession;
    }

    int uploadedCount = 0,
        consecutiveErrors = 0,
        emittedErrorCount = 0,
        adaptiveDelayMs = 0;
    int resumeErrorFrom = filePaths.length;
    final throttleWatch = Stopwatch()..start();
    int? lastStartingSentMs;
    int lastFlushMs = throttleWatch.elapsedMilliseconds;
    bool cancelled = false;
    Object? lastError;
    final pendingSuccesses = <Map<String, dynamic>>[];

    void flushSuccesses() {
      flushTimer?.cancel();
      flushTimer = null;
      if (pendingSuccesses.isEmpty) return;
      sendMessage(
        pendingSuccesses.length == 1
            ? pendingSuccesses.first
            : {
                'type': 'batch_success',
                'items': List<Map<String, dynamic>>.from(pendingSuccesses),
              },
      );
      pendingSuccesses.clear();
      lastFlushMs = throttleWatch.elapsedMilliseconds;
    }

    for (int i = 0; i < filePaths.length; i++) {
      if (shouldStop()) {
        cancelled = true;
        resumeErrorFrom = i;
        break;
      }
      final path = filePaths[i], key = fileKeys[i];
      if (skipKeys != null && skipKeys.contains(key)) continue;
      if (adaptiveDelayMs > 0) {
        await Future<void>.delayed(Duration(milliseconds: adaptiveDelayMs));
        if (shouldStop()) {
          cancelled = true;
          resumeErrorFrom = i;
          break;
        }
      }

      final fileName = key.substring(key.lastIndexOf('/') + 1);
      final fileSize = readFileSize(path);
      final startNowMs = throttleWatch.elapsedMilliseconds;
      if (pendingSuccesses.isNotEmpty &&
          (immediateFlush ||
              startNowMs - lastFlushMs >= 60 ||
              fileSize >= 256 * 1024)) {
        flushSuccesses();
      }
      if (immediateFlush ||
          i == 0 ||
          lastStartingSentMs == null ||
          startNowMs - lastStartingSentMs >= 80) {
        lastStartingSentMs = startNowMs;
        sendMessage({
          'type': 'starting',
          'key': key,
          'fileName': fileName,
          'fileSize': fileSize,
          'index': i,
        });
      }
      if (yieldBeforeUpload) {
        await Future<void>.delayed(Duration.zero);
        if (shouldStop()) {
          cancelled = true;
          resumeErrorFrom = i;
          break;
        }
      }

      try {
        final meta = await uploadSingleFile(activeSession, key, path);
        uploadedCount++;
        consecutiveErrors = 0;
        if (adaptiveDelayMs > 0) {
          adaptiveDelayMs = (adaptiveDelayMs * 0.9).toInt();
        }
        pendingSuccesses.add({
          'type': 'success',
          'key': key,
          'fileName': fileName,
          'dataMap': meta.dataMap,
          'sizeBytes': meta.sizeBytes.toInt(),
          'batchOffset': meta.batchOffset.toInt(),
          'fileLength': meta.fileLength.toInt(),
          'lastModifiedEpochMs': meta.lastModifiedEpochMs.toInt(),
          'isStandalone': meta.isStandalone,
          's3NBind': meta.s3NBind,
          'commitDisposition': activeSession
              .latestCommitVerificationDisposition()
              ?.name,
          'index': i,
        });
        final doneNowMs = throttleWatch.elapsedMilliseconds;
        if (immediateFlush ||
            pendingSuccesses.length >= 32 ||
            doneNowMs - lastFlushMs >= 60) {
          flushSuccesses();
        } else if (pendingSuccesses.isNotEmpty && flushTimer == null) {
          final rem = (60 - (doneNowMs - lastFlushMs)).clamp(1, 60);
          flushTimer = Timer(Duration(milliseconds: rem), flushSuccesses);
        }
        if (shouldStop()) {
          cancelled = true;
          resumeErrorFrom = i + 1;
          break;
        }
      } catch (e) {
        flushSuccesses();
        lastError = e;
        consecutiveErrors++;
        emittedErrorCount++;
        if (S3nomiErrorFormatter.isRateLimited(e) && !immediateFlush) {
          adaptiveDelayMs = (adaptiveDelayMs == 0 ? 50 : adaptiveDelayMs * 2)
              .clamp(10, 500);
        }
        sendMessage({
          'type': 'file_error',
          'key': key,
          'fileName': fileName,
          'error': S3nomiErrorFormatter.cleanMessage(e),
          'errorCode': S3nomiErrorFormatter.codeOf(e)?.name,
          'index': i,
        });
        if (S3nomiErrorFormatter.isCancelled(e)) {
          cancelled = true;
          resumeErrorFrom = i + 1;
          break;
        }
        if (consecutiveErrors >= 50) {
          resumeErrorFrom = i + 1;
          break;
        }
      }
    }

    flushSuccesses();
    if (resumeErrorFrom < filePaths.length) {
      final fallbackErr = cancelled
          ? (S3nomiErrorFormatter.isCancelled(lastError)
                ? lastError!
                : const TransferCancelledException())
          : (lastError ?? const TransferCancelledException());
      lastError ??= fallbackErr;
      final errMsg = S3nomiErrorFormatter.cleanMessage(fallbackErr);
      final errCode = S3nomiErrorFormatter.codeOf(fallbackErr)?.name;
      for (int j = resumeErrorFrom; j < filePaths.length; j++) {
        final remKey = fileKeys[j];
        if (skipKeys != null && skipKeys.contains(remKey)) continue;
        final remName = remKey.substring(remKey.lastIndexOf('/') + 1);
        emittedErrorCount++;
        sendMessage({
          'type': 'file_error',
          'key': remKey,
          'fileName': remName,
          'error': errMsg,
          'errorCode': errCode,
          'index': j,
        });
      }
    }

    final createdEmptyFolders = <Map<String, dynamic>>[];
    if (!cancelled && consecutiveErrors < 50) {
      for (final emptyKey in emptyFolderKeys) {
        if (shouldStop()) {
          cancelled = true;
          break;
        }
        final cleanEmpty = s3NormalizeFolderPrefix(emptyKey);
        if (cleanEmpty.isEmpty) continue;
        try {
          if (await activeSession.createFolder(
            folderPath: cleanEmpty,
            bucket: bucket,
          )) {
            final marker = activeSession.getObjectMetadata(
              key: cleanEmpty,
              bucket: bucket,
            );
            if (marker != null) {
              createdEmptyFolders.add({
                'key': marker.key,
                'dataMap': marker.dataMap,
                'sizeBytes': marker.sizeBytes.toInt(),
                'batchOffset': marker.batchOffset.toInt(),
                'fileLength': marker.fileLength.toInt(),
                'lastModifiedEpochMs': marker.lastModifiedEpochMs.toInt(),
                'isStandalone': marker.isStandalone,
                's3NBind': marker.s3NBind,
              });
            }
          }
        } catch (e) {
          lastError = e;
          sendMessage({
            'type': 'file_error',
            'key': cleanEmpty,
            'fileName': cleanEmpty,
            'error': S3nomiErrorFormatter.cleanMessage(e),
            'errorCode': S3nomiErrorFormatter.codeOf(e)?.name,
          });
          if (S3nomiErrorFormatter.isCancelled(e)) {
            cancelled = true;
            break;
          }
        }
      }
    }

    sendMessage({
      'type': 'done',
      'workerId': workerId,
      'uploadedCount': uploadedCount,
      'errorCount': emittedErrorCount,
      'totalCount': filePaths.length,
      'cancelled': cancelled,
      'lastError': lastError != null
          ? S3nomiErrorFormatter.cleanMessage(lastError)
          : null,
      'lastErrorCode': S3nomiErrorFormatter.codeOf(lastError)?.name,
      'createdEmptyFolders': createdEmptyFolders,
      'commitDisposition': !activeSession.isDisposed
          ? activeSession.latestCommitVerificationDisposition()?.name
          : null,
    });
  } catch (e, st) {
    final redactedWorkerErr = AppDiagnosticLogger.instance.redact('$e\n$st');
    debugPrint('$workerLogLabel $workerId fatal error: $redactedWorkerErr');
    final skippedCount = skipKeys == null
        ? 0
        : fileKeys.where(skipKeys.contains).length;
    final remainingCount = (filePaths.length - skippedCount).clamp(
      0,
      filePaths.length,
    );
    sendMessage({
      'type': 'fatal_error',
      'workerId': workerId,
      'error': S3nomiErrorFormatter.cleanMessage(e),
      'errorCode': S3nomiErrorFormatter.codeOf(e)?.name,
      'remainingCount': remainingCount,
    });
  } finally {
    flushTimer?.cancel();
    ownedSession?.dispose();
    workerKeyBytes?.fillRange(0, workerKeyBytes.length, 0);
    derivedKey?.fillRange(0, derivedKey.length, 0);
  }
}

typedef WorkerSliceLauncher = Future<bool> Function({
  required int workerId,
  required List<String> slicePaths,
  required List<String> sliceKeys,
  required List<String> emptyFolderKeys,
  required Uint8List? workerKeyCopy,
  required bool Function() isPoolShutDown,
  required bool Function() isWorkerCompletedOrShutDown,
  required bool Function() shouldStopWorker,
});

Future<bool> runSharedUploadWorkerPool({
  required ConnectionConfig config,
  required Uint8List? derivedVaultKey,
  required List<String> filePaths,
  required List<String> fileKeys,
  required List<String> emptyFolderKeys,
  required int maxUploadWorkers,
  required void Function(void Function() cancel) registerCancel,
  required void Function(void Function() cancel) unregisterCancel,
  required bool Function() shouldAbort,
  required Stream<dynamic> messageStream,
  required void Function() closeMessageChannel,
  required WorkerSliceLauncher launchWorkerSlice,
  required void Function(
    Map<dynamic, dynamic> msg,
    void Function() shutdownAll,
    bool Function() decrementAndCheckDone,
  )
  onMessage,
  void Function(Object err, StackTrace st)? onPoolError,
  String? transferGroupId,
  bool releaseTransferGroupOnExit = true,
}) async {
  final effectiveGroupId =
      (transferGroupId != null && transferGroupId.trim().isNotEmpty)
      ? transferGroupId.trim()
      : null;
  final desiredWorkers = filePaths.isEmpty
      ? 1
      : maxUploadWorkers.clamp(1, filePaths.length);
  final completedWorkers = <int>{};
  int pendingWorkers = 0, heldWorkerSlots = 0;
  bool isShutDown = false, workersRan = false;

  void shutdownAll() {
    if (isShutDown) return;
    isShutDown = true;
    unregisterCancel(shutdownAll);
    if (heldWorkerSlots > 0) {
      TransferWorkerPoolLimiter.releaseWorkerSlots(heldWorkerSlots);
      heldWorkerSlots = 0;
    } else {
      TransferWorkerPoolLimiter.notifyWaiters();
    }
    derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);
    if (pendingWorkers > 0 &&
        RustLib.instance.initialized &&
        effectiveGroupId != null) {
      try {
        S3NomiSession.cancelTransferGroup(transferGroupId: effectiveGroupId);
      } catch (_) {}
    }
    closeMessageChannel();
  }

  registerCancel(shutdownAll);
  try {
    final acquiredSlots = await TransferWorkerPoolLimiter.acquireWorkerSlots(
      desiredWorkers,
      shouldAbort: () => isShutDown || shouldAbort(),
    );
    if (acquiredSlots <= 0 || isShutDown || shouldAbort()) {
      if (acquiredSlots > 0) {
        TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots);
      }
      shutdownAll();
      return false;
    }
    final workerCount = acquiredSlots.clamp(1, desiredWorkers);
    if (acquiredSlots > workerCount) {
      TransferWorkerPoolLimiter.releaseWorkerSlots(acquiredSlots - workerCount);
    }
    heldWorkerSlots = workerCount;

    for (int w = 0; w < workerCount; w++) {
      if (isShutDown || shouldAbort()) {
        shutdownAll();
        break;
      }
      final slicePaths = <String>[], sliceKeys = <String>[];
      for (int i = w; i < filePaths.length; i += workerCount) {
        slicePaths.add(filePaths[i]);
        sliceKeys.add(fileKeys[i]);
      }
      final keyCopy = derivedVaultKey != null
          ? Uint8List.fromList(derivedVaultKey)
          : null;
      final launched = await launchWorkerSlice(
        workerId: w,
        slicePaths: slicePaths,
        sliceKeys: sliceKeys,
        emptyFolderKeys: w == 0 ? emptyFolderKeys : const [],
        workerKeyCopy: keyCopy,
        isPoolShutDown: () => isShutDown,
        isWorkerCompletedOrShutDown: () =>
            isShutDown || completedWorkers.contains(w),
        shouldStopWorker: () => isShutDown || shouldAbort(),
      );
      if (!launched) {
        shutdownAll();
        break;
      }
      pendingWorkers++;
      workersRan = true;
    }
    derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);

    await for (final msg in messageStream) {
      if (shouldAbort()) {
        shutdownAll();
        break;
      }
      if (msg is Map) {
        final msgType = msg['type'], workerId = msg['workerId'];
        if ((msgType == 'done' || msgType == 'fatal_error') &&
            workerId is int &&
            completedWorkers.contains(workerId)) {
          continue;
        }
        onMessage(msg, shutdownAll, () {
          if (workerId is int && !completedWorkers.add(workerId)) {
            return pendingWorkers <= 0;
          }
          if (heldWorkerSlots > 0) {
            heldWorkerSlots--;
            TransferWorkerPoolLimiter.releaseWorkerSlots(1);
          }
          final done = --pendingWorkers <= 0;
          if (done) closeMessageChannel();
          return done;
        });
        if (isShutDown) break;
      }
    }
  } catch (err, st) {
    onPoolError?.call(err, st);
    shutdownAll();
    workersRan = false;
  } finally {
    shutdownAll();
    if (releaseTransferGroupOnExit &&
        effectiveGroupId != null &&
        RustLib.instance.initialized) {
      try {
        S3NomiSession.releaseTransferGroup(transferGroupId: effectiveGroupId);
      } catch (_) {}
    }
  }
  return workersRan;
}
