import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/foundation.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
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
      folderCountMap: {},
    );
  }

  var cleanDirPath = args.dirPath.replaceAll(r'\', '/');
  while (cleanDirPath.contains('//')) {
    cleanDirPath = cleanDirPath.replaceAll('//', '/');
  }
  while (cleanDirPath.length > 1 && cleanDirPath.endsWith('/')) {
    cleanDirPath = cleanDirPath.substring(0, cleanDirPath.length - 1);
  }

  final dir = Directory(cleanDirPath);
  if (!dir.existsSync()) {
    return DirectoryScanResult(
      filePaths: filePaths,
      fileKeys: fileKeys,
      discoveredFolders: discoveredFolders.toList(),
      folderCountMap: {},
    );
  }

  try {
    final entities = dir.listSync(recursive: true, followLinks: false);

    for (final entity in entities) {
      final normEntityPath = entity.path.replaceAll(r'\', '/');
      final relPath = normEntityPath.startsWith(cleanDirPath)
          ? normEntityPath.substring(cleanDirPath.length)
          : entity.path.substring(args.dirPath.length).replaceAll(r'\', '/');
      final cleanRelPath = relPath.startsWith('/')
          ? relPath.substring(1)
          : relPath;
      if (cleanRelPath.isEmpty) continue;

      if (entity is File) {
        final fileKey = '$cleanPrefix${args.baseDirName}/$cleanRelPath';
        filePaths.add(entity.path);
        fileKeys.add(fileKey);

        int slashIdx = fileKey.indexOf('/', cleanPrefix.length);
        while (slashIdx != -1) {
          discoveredFolders.add(fileKey.substring(0, slashIdx + 1));
          slashIdx = fileKey.indexOf('/', slashIdx + 1);
        }
      } else if (entity is Directory) {
        final folderKey = cleanRelPath.endsWith('/')
            ? '$cleanPrefix${args.baseDirName}/$cleanRelPath'
            : '$cleanPrefix${args.baseDirName}/$cleanRelPath/';
        discoveredFolders.add(folderKey);
      }
    }
  } catch (e) {
    debugPrint('Directory scan warning: $e');
  }

  // O(N) linear-time prefix frequency map across all discovered files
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

Future<void> directoryUploadWorkerEntryPoint(
  DirectoryUploadWorkerArgs args,
) async {
  Timer? flushTimer;
  Uint8List? workerKeyBytes;
  S3NomiSession? session;
  try {
    if (!RustLib.instance.initialized) {
      final String? debugLib = !kReleaseMode ? args.debugNativeLibPath : null;
      if (debugLib != null && debugLib.isNotEmpty) {
        await RustLib.init(externalLibrary: ExternalLibrary.open(debugLib));
      } else {
        await RustLib.init();
      }
    }
    final incomingKey = args.derivedKey;
    if (incomingKey != null && incomingKey.length == 32) {
      workerKeyBytes = Uint8List.fromList(incomingKey);
      incomingKey.fillRange(0, incomingKey.length, 0);
    }
    if (workerKeyBytes == null) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    final config = ConnectionConfig(
      endpoint: args.endpoint,
      tenant: args.tenant,
      bucket: args.bucket,
      accessKey: args.accessKey,
      secretKey: args.secretKey,
      passphrase: '',
    );
    session = S3NomiSession.withDerivedKey(
      config: config,
      derivedKey: U8Array32(workerKeyBytes),
    );
    workerKeyBytes.fillRange(0, workerKeyBytes.length, 0);
    if (args.filePaths.isNotEmpty && !session.hasVaultKey()) {
      throw const S3nomiError(
        code: S3nomiErrorCode.missingVaultKey,
        message: 'Vault passphrase is required for zero-knowledge encryption/decryption',
      );
    }
    session.selectBucket(name: args.bucket);
    session.setFastMode(enabled: args.isFastMode);

    int uploadedCount = 0;
    int consecutiveErrors = 0;
    int adaptiveDelayMs = 0;
    bool cancelled = false;
    final shouldStop = args.shouldStop ?? () => false;
    Object? lastError;
    int lastStartingSentMs = 0;
    int lastFlushMs = DateTime.now().millisecondsSinceEpoch;
    final pendingSuccesses = <Map<String, dynamic>>[];

    void flushSuccesses() {
      flushTimer?.cancel();
      flushTimer = null;
      if (pendingSuccesses.isEmpty) return;
      if (pendingSuccesses.length == 1) {
        args.sendPort.send(pendingSuccesses.first);
      } else {
        args.sendPort.send({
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

    for (int i = 0; i < args.filePaths.length; i++) {
      if (shouldStop()) {
        cancelled = true;
        break;
      }
      if (adaptiveDelayMs > 0) {
        await Future<void>.delayed(Duration(milliseconds: adaptiveDelayMs));
      }

      final path = args.filePaths[i];
      final key = args.fileKeys[i];
      final fileName = key.substring(key.lastIndexOf('/') + 1);
      int fileSize = 0;
      try {
        fileSize = File(path).lengthSync();
      } catch (_) {}

      final startNowMs = DateTime.now().millisecondsSinceEpoch;
      if (pendingSuccesses.isNotEmpty &&
          (startNowMs - lastFlushMs >= 60 || fileSize >= 256 * 1024)) {
        flushSuccesses();
      }
      if (i == 0 || startNowMs - lastStartingSentMs >= 80) {
        lastStartingSentMs = startNowMs;
        args.sendPort.send({
          'type': 'starting',
          'key': key,
          'fileName': fileName,
          'fileSize': fileSize,
          'index': i,
        });
      }

      try {
        final meta = await session.uploadFileFromPathMode(
          key: key,
          filePath: path,
          isSync: !args.isFastMode,
          bucket: args.bucket,
        );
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

        args.sendPort.send({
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

    // Register any empty folder markers after all files have uploaded
    final createdEmptyFolders = <Map<String, dynamic>>[];
    if (!cancelled) {
      for (final emptyKey in args.emptyFolderKeys) {
        if (shouldStop()) break;
        final cleanEmptyKey = emptyKey.endsWith('/') ? emptyKey : '$emptyKey/';
        try {
          if (await session.createFolder(
            folderPath: cleanEmptyKey,
            bucket: args.bucket,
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
          args.sendPort.send({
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

    args.sendPort.send({
      'type': 'done',
      'workerId': args.workerId,
      'uploadedCount': uploadedCount,
      'totalCount': args.filePaths.length,
      'lastError': lastError != null
          ? S3nomiErrorFormatter.cleanMessage(lastError)
          : null,
      'lastErrorCode': S3nomiErrorFormatter.codeOf(lastError)?.name,
      'createdEmptyFolders': createdEmptyFolders,
    });
  } catch (e, st) {
    debugPrint('Directory upload worker ${args.workerId} fatal error: $e\n$st');
    args.sendPort.send({
      'type': 'fatal_error',
      'workerId': args.workerId,
      'error': S3nomiErrorFormatter.cleanMessage(e),
      'errorCode': S3nomiErrorFormatter.codeOf(e)?.name,
    });
  } finally {
    flushTimer?.cancel();
    session?.dispose();
    workerKeyBytes?.fillRange(0, workerKeyBytes.length, 0);
    args.derivedKey?.fillRange(0, args.derivedKey!.length, 0);
  }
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
  final receivePort = ReceivePort();
  final errorPorts = <RawReceivePort>[];
  final desiredWorkers = filePaths.isEmpty
      ? 1
      : maxUploadWorkers.clamp(1, filePaths.length);
  final isolates = <Isolate>[];
  final completedWorkers = <int>{};
  int pendingWorkers = 0;
  int heldWorkerSlots = 0;
  bool isShutDown = false;
  bool isolateRan = false;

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
    receivePort.close();
    for (final port in errorPorts) {
      port.close();
    }
    errorPorts.clear();
    for (final iso in isolates) {
      iso.kill(priority: Isolate.immediate);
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
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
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
      );
      final workerErrorPort = RawReceivePort((dynamic err) {
        if (completedWorkers.contains(w) || isShutDown) return;
        debugPrint('Directory upload background isolate $w error: $err');
        try {
          stderr.writeln('Directory upload background isolate $w error: $err');
        } catch (_) {}
        final dynamic primaryErr = (err is List && err.isNotEmpty)
            ? err.first
            : err;
        final sanitizedErr = S3nomiErrorFormatter.cleanMessage(primaryErr)
            .split('\n')
            .first
            .trim();
        receivePort.sendPort.send({
          'type': 'fatal_error',
          'workerId': w,
          'error': sanitizedErr,
          'errorCode': S3nomiErrorFormatter.codeOf(primaryErr)?.name,
        });
      });
      errorPorts.add(workerErrorPort);

      Isolate? spawnedIsolate;
      try {
        spawnedIsolate = await Isolate.spawn(
          directoryUploadWorkerEntryPoint,
          workerArgs,
          onError: workerErrorPort.sendPort,
        );
      } catch (spawnErr, st) {
        workerKeyCopy?.fillRange(0, workerKeyCopy.length, 0);
        workerArgs.derivedKey?.fillRange(0, workerArgs.derivedKey!.length, 0);
        if (w == 0) {
          rethrow;
        }
        debugPrint(
          'Upload isolate $w spawn failed ($spawnErr); running slice in-process\n$st',
        );
        final fallbackKeyCopy = derivedVaultKey != null
            ? Uint8List.fromList(derivedVaultKey)
            : null;
        final inProcessArgs = DirectoryUploadWorkerArgs(
          sendPort: receivePort.sendPort,
          endpoint: config.endpoint,
          tenant: config.tenant,
          bucket: bucket,
          accessKey: config.accessKey,
          secretKey: config.secretKey,
          derivedKey: fallbackKeyCopy,
          filePaths: slicePaths,
          fileKeys: sliceKeys,
          emptyFolderKeys: const [],
          isFastMode: isFastMode,
          workerId: w,
          shouldStop: () => isShutDown || shouldAbort(),
        );
        fallbackKeyCopy?.fillRange(0, fallbackKeyCopy.length, 0);
        pendingWorkers++;
        isolateRan = true;
        unawaited(directoryUploadWorkerEntryPoint(inProcessArgs));
        continue;
      } finally {
        workerKeyCopy?.fillRange(0, workerKeyCopy.length, 0);
      }
      if (isShutDown || shouldAbort()) {
        try {
          spawnedIsolate.kill(priority: Isolate.immediate);
        } catch (_) {}
        shutdownAll();
        break;
      }
      isolates.add(spawnedIsolate);
      pendingWorkers++;
      isolateRan = true;
    }
    derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);

    await for (final msg in receivePort) {
      if (shouldAbort()) {
        shutdownAll();
        break;
      }
      if (msg is Map) {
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
          return --pendingWorkers <= 0;
        });
        if (isShutDown) {
          break;
        }
      }
    }
  } catch (spawnErr, st) {
    debugPrint(
      'Upload isolate spawn failed: $spawnErr\n$st; falling back to direct upload',
    );
    try {
      stderr.writeln(
        'Upload isolate spawn failed: $spawnErr\n$st; falling back to direct upload',
      );
    } catch (_) {}
    shutdownAll();
    isolateRan = false;
  } finally {
    shutdownAll();
  }

  return isolateRan;
}
