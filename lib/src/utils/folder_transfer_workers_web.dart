import 'dart:async';

import 'package:flutter/foundation.dart';

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import 'platform_io.dart';
import 's3nomi_error_formatter.dart';

DirectoryScanResult scanDirectoryWorker(DirectoryScanArgs args) {
  var cleanPrefix = args.currentPrefix.replaceAll(r'\', '/');
  while (cleanPrefix.startsWith('/')) {
    cleanPrefix = cleanPrefix.substring(1);
  }
  if (cleanPrefix.isNotEmpty && !cleanPrefix.endsWith('/')) {
    cleanPrefix = '$cleanPrefix/';
  }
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

  var cleanDirPath = args.dirPath.replaceAll(r'\', '/');
  while (cleanDirPath.contains('//')) {
    cleanDirPath = cleanDirPath.replaceAll('//', '/');
  }
  while (cleanDirPath.length > 1 && cleanDirPath.endsWith('/')) {
    cleanDirPath = cleanDirPath.substring(0, cleanDirPath.length - 1);
  }

  if (!localDirectoryExistsSync(cleanDirPath)) {
    return DirectoryScanResult(
      filePaths: filePaths,
      fileKeys: fileKeys,
      discoveredFolders: discoveredFolders.toList(),
      folderCountMap: const <String, int>{},
    );
  }

  try {
    final files = listLocalDirectoryFilesSync(cleanDirPath);
    for (final path in files) {
      if (!path.startsWith(cleanDirPath)) continue;
      final relPath = path.substring(cleanDirPath.length).replaceAll(r'\', '/');
      final cleanRelPath = relPath.startsWith('/')
          ? relPath.substring(1)
          : relPath;
      if (cleanRelPath.isEmpty) continue;

      final fileKey = '$cleanPrefix${args.baseDirName}/$cleanRelPath';
      filePaths.add(path);
      fileKeys.add(fileKey);

      int slashIdx = fileKey.indexOf('/', cleanPrefix.length);
      while (slashIdx != -1) {
        discoveredFolders.add(fileKey.substring(0, slashIdx + 1));
        slashIdx = fileKey.indexOf('/', slashIdx + 1);
      }
    }

    final subdirs = listLocalDirectorySubdirsSync(cleanDirPath);
    for (final subdir in subdirs) {
      if (!subdir.startsWith(cleanDirPath)) continue;
      final relPath = subdir
          .substring(cleanDirPath.length)
          .replaceAll(r'\', '/');
      final cleanRelPath = relPath.startsWith('/')
          ? relPath.substring(1)
          : relPath;
      if (cleanRelPath.isEmpty) continue;
      final folderKey = cleanRelPath.endsWith('/')
          ? '$cleanPrefix${args.baseDirName}/$cleanRelPath'
          : '$cleanPrefix${args.baseDirName}/$cleanRelPath/';
      discoveredFolders.add(folderKey);
    }
  } catch (e) {
    debugPrint('Web directory scan warning: $e');
  }

  final folderCountMap = <String, int>{};
  for (final fileKey in fileKeys) {
    int slashIdx = fileKey.indexOf('/', cleanPrefix.length);
    while (slashIdx != -1) {
      final prefix = fileKey.substring(0, slashIdx + 1);
      folderCountMap[prefix] = (folderCountMap[prefix] ?? 0) + 1;
      slashIdx = fileKey.indexOf('/', slashIdx + 1);
    }
  }

  return DirectoryScanResult(
    filePaths: filePaths,
    fileKeys: fileKeys,
    discoveredFolders: discoveredFolders.toList(),
    folderCountMap: folderCountMap,
  );
}

Future<void> _runUploadWorkerSlice({
  required void Function(Map<String, dynamic> msg) sendMessage,
  required String endpoint,
  required String tenant,
  required String bucket,
  required String accessKey,
  required String secretKey,
  required Uint8List? derivedKey,
  required List<String> filePaths,
  required List<String> fileKeys,
  required List<String> emptyFolderKeys,
  required bool isFastMode,
  required int workerId,
  required bool Function() shouldStop,
}) async {
  Timer? flushTimer;
  Uint8List? workerKeyBytes;
  S3NomiSession? session;
  try {
    if (!RustLib.instance.initialized) {
      await RustLib.init();
    }
    if (derivedKey != null && derivedKey.length == 32) {
      workerKeyBytes = Uint8List.fromList(derivedKey);
      derivedKey.fillRange(0, derivedKey.length, 0);
    }
    if (workerKeyBytes == null) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    final config = ConnectionConfig(
      endpoint: endpoint,
      tenant: tenant,
      bucket: bucket,
      accessKey: accessKey,
      secretKey: secretKey,
      passphrase: '',
    );
    session = S3NomiSession.withDerivedKey(
      config: config,
      derivedKey: U8Array32(workerKeyBytes),
    );
    workerKeyBytes.fillRange(0, workerKeyBytes.length, 0);
    if (filePaths.isNotEmpty && !session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    session.selectBucket(name: bucket);
    session.setFastMode(enabled: isFastMode);

    int uploadedCount = 0;
    int consecutiveErrors = 0;
    int adaptiveDelayMs = 0;
    bool cancelled = false;
    Object? lastError;
    int lastStartingSentMs = 0;
    int lastFlushMs = DateTime.now().millisecondsSinceEpoch;
    final pendingSuccesses = <Map<String, dynamic>>[];

    void flushSuccesses() {
      flushTimer?.cancel();
      flushTimer = null;
      if (pendingSuccesses.isEmpty) return;
      if (pendingSuccesses.length == 1) {
        sendMessage(pendingSuccesses.first);
      } else {
        sendMessage({
          'type': 'batch_success',
          'items': List<Map<String, dynamic>>.from(pendingSuccesses),
        });
      }
      pendingSuccesses.clear();
      lastFlushMs = DateTime.now().millisecondsSinceEpoch;
    }

    void scheduleTrailingFlush() {
      if (pendingSuccesses.isEmpty || flushTimer != null) return;
      final elapsed = DateTime.now().millisecondsSinceEpoch - lastFlushMs;
      final remainingMs = (60 - elapsed).clamp(1, 60);
      flushTimer = Timer(Duration(milliseconds: remainingMs), flushSuccesses);
    }

    for (int i = 0; i < filePaths.length; i++) {
      if (shouldStop()) {
        cancelled = true;
        break;
      }
      if (adaptiveDelayMs > 0) {
        await Future<void>.delayed(Duration(milliseconds: adaptiveDelayMs));
      }

      final path = filePaths[i];
      final key = fileKeys[i];
      final fileName = key.substring(key.lastIndexOf('/') + 1);
      final fileSize = localFileLengthSync(path);

      final startNowMs = DateTime.now().millisecondsSinceEpoch;
      if (pendingSuccesses.isNotEmpty && startNowMs - lastFlushMs >= 60) {
        flushSuccesses();
      }
      if (i == 0 || startNowMs - lastStartingSentMs >= 80) {
        lastStartingSentMs = startNowMs;
        sendMessage({
          'type': 'starting',
          'key': key,
          'fileName': fileName,
          'fileSize': fileSize,
          'index': i,
        });
      }

      try {
        final rawBytes = readLocalFileBytesSync(path);
        final ObjectMetadata meta;
        try {
          meta = await session.uploadObjectMode(
            key: key,
            rawBytes: rawBytes,
            isSync: !isFastMode,
            bucket: bucket,
          );
        } finally {
          rawBytes.fillRange(0, rawBytes.length, 0);
        }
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
          'index': i,
        });

        final doneNowMs = DateTime.now().millisecondsSinceEpoch;
        if (pendingSuccesses.length >= 32 || doneNowMs - lastFlushMs >= 60) {
          flushSuccesses();
        } else {
          scheduleTrailingFlush();
        }
      } catch (e) {
        flushSuccesses();
        lastError = e;
        consecutiveErrors++;
        final errStr = S3nomiErrorFormatter.cleanMessage(e);
        final errCode = S3nomiErrorFormatter.codeOf(e);
        if (S3nomiErrorFormatter.isRateLimited(e)) {
          adaptiveDelayMs = (adaptiveDelayMs == 0 ? 50 : adaptiveDelayMs * 2)
              .clamp(10, 500);
        }

        sendMessage({
          'type': 'file_error',
          'key': key,
          'fileName': fileName,
          'error': errStr,
          'errorCode': errCode?.name,
        });

        if (S3nomiErrorFormatter.isCancelled(e)) {
          cancelled = true;
          break;
        }
        if (consecutiveErrors >= 50) {
          break;
        }
      }
    }

    flushSuccesses();

    final createdEmptyFolders = <Map<String, dynamic>>[];
    if (!cancelled) {
      for (final emptyKey in emptyFolderKeys) {
        if (shouldStop()) break;
        final cleanEmptyKey = emptyKey.endsWith('/') ? emptyKey : '$emptyKey/';
        try {
          if (await session.createFolder(
            folderPath: cleanEmptyKey,
            bucket: bucket,
          )) {
            final matches = session.listObjects().where(
              (o) => o.key == cleanEmptyKey,
            );
            if (matches.isNotEmpty) {
              final meta = matches.first;
              createdEmptyFolders.add({
                'key': meta.key,
                'dataMap': meta.dataMap,
                'sizeBytes': meta.sizeBytes.toInt(),
                'batchOffset': meta.batchOffset.toInt(),
                'fileLength': meta.fileLength.toInt(),
                'lastModifiedEpochMs': meta.lastModifiedEpochMs.toInt(),
              });
            }
          }
        } catch (e) {
          lastError = e;
          final errStr = S3nomiErrorFormatter.cleanMessage(e);
          sendMessage({
            'type': 'file_error',
            'key': cleanEmptyKey,
            'fileName': cleanEmptyKey,
            'error': errStr,
            'errorCode': S3nomiErrorFormatter.codeOf(e)?.name,
          });
          if (S3nomiErrorFormatter.isCancelled(e)) {
            break;
          }
        }
      }
    }

    sendMessage({
      'type': 'done',
      'workerId': workerId,
      'uploadedCount': uploadedCount,
      'totalCount': filePaths.length,
      'lastError': lastError != null
          ? S3nomiErrorFormatter.cleanMessage(lastError)
          : null,
      'lastErrorCode': S3nomiErrorFormatter.codeOf(lastError)?.name,
      'createdEmptyFolders': createdEmptyFolders,
    });
  } catch (e, st) {
    debugPrint('Directory upload web worker $workerId fatal error: $e\n$st');
    sendMessage({
      'type': 'fatal_error',
      'workerId': workerId,
      'error': S3nomiErrorFormatter.cleanMessage(e),
      'errorCode': S3nomiErrorFormatter.codeOf(e)?.name,
    });
  } finally {
    flushTimer?.cancel();
    session?.dispose();
    workerKeyBytes?.fillRange(0, workerKeyBytes.length, 0);
    derivedKey?.fillRange(0, derivedKey.length, 0);
  }
}

void directoryUploadWorkerEntryPoint(DirectoryUploadWorkerArgs args) {
  unawaited(
    _runUploadWorkerSlice(
      sendMessage: (msg) {
        final port = args.sendPort;
        if (port is Sink) {
          port.add(msg);
        } else if (port is void Function(Map<String, dynamic>)) {
          port(msg);
        }
      },
      endpoint: args.endpoint,
      tenant: args.tenant,
      bucket: args.bucket,
      accessKey: args.accessKey,
      secretKey: args.secretKey,
      derivedKey: args.derivedKey,
      filePaths: args.filePaths,
      fileKeys: args.fileKeys,
      emptyFolderKeys: args.emptyFolderKeys,
      isFastMode: args.isFastMode,
      workerId: args.workerId,
      shouldStop: args.shouldStop ?? () => false,
    ),
  );
}

Future<bool> runDirectoryUploadIsolatePool({
  required ConnectionConfig config,
  required String bucket,
  required Uint8List? derivedVaultKey,
  required List<String> filePaths,
  required List<String> fileKeys,
  required List<String> emptyFolderKeys,
  required bool isFastMode,
  required int maxUploadWorkers,
  required void Function(void Function() cancel) registerCancel,
  required void Function(void Function() cancel) unregisterCancel,
  required bool Function() shouldAbort,
  required void Function(
    Map<dynamic, dynamic> msg,
    void Function() shutdownAll,
    bool Function() decrementAndCheckDone,
  )
  onMessage,
}) async {
  final controller = StreamController<Map<dynamic, dynamic>>();
  final desiredWorkers = filePaths.isEmpty
      ? 1
      : maxUploadWorkers.clamp(1, filePaths.length);
  final completedWorkers = <int>{};
  int pendingWorkers = 0;
  int heldWorkerSlots = 0;
  bool isShutDown = false;
  bool workersRan = false;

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
    if (pendingWorkers > 0 && RustLib.instance.initialized) {
      try {
        final cancelSession = S3NomiSession(config: config);
        try {
          cancelSession.cancelActiveTransfers();
        } finally {
          cancelSession.dispose();
        }
      } catch (_) {}
    }
    if (!controller.isClosed) {
      unawaited(controller.close());
    }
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
      final slicePaths = <String>[];
      final sliceKeys = <String>[];
      for (int i = w; i < filePaths.length; i += workerCount) {
        slicePaths.add(filePaths[i]);
        sliceKeys.add(fileKeys[i]);
      }
      final workerKeyCopy = derivedVaultKey != null
          ? Uint8List.fromList(derivedVaultKey)
          : null;
      pendingWorkers++;
      workersRan = true;
      unawaited(
        _runUploadWorkerSlice(
          sendMessage: (msg) {
            if (!controller.isClosed && !isShutDown) {
              controller.add(msg);
            }
          },
          endpoint: config.endpoint,
          tenant: config.tenant,
          bucket: bucket,
          accessKey: config.accessKey,
          secretKey: config.secretKey,
          derivedKey: workerKeyCopy,
          filePaths: slicePaths,
          fileKeys: sliceKeys,
          emptyFolderKeys: w == 0 ? emptyFolderKeys : const [],
          isFastMode: isFastMode,
          workerId: w,
          shouldStop: () => isShutDown || shouldAbort(),
        ),
      );
    }
    derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);

    await for (final msg in controller.stream) {
      if (shouldAbort()) {
        shutdownAll();
        break;
      }
      final msgType = msg['type'];
      final workerId = msg['workerId'];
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
        if (done && !controller.isClosed) {
          unawaited(controller.close());
        }
        return done;
      });
      if (isShutDown) {
        break;
      }
    }
  } catch (err, st) {
    debugPrint('Web upload worker pool error: $err\n$st');
    shutdownAll();
    workersRan = false;
  } finally {
    shutdownAll();
  }

  return workersRan;
}
