import 'dart:async';
import 'package:flutter/foundation.dart';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';
import '../rust/frb_generated.dart';

DirectoryScanResult scanDirectoryWorker(DirectoryScanArgs args) {
  final rootFolderKey = '${args.currentPrefix}${args.baseDirName}/';
  return DirectoryScanResult(
    filePaths: const <String>[],
    fileKeys: const <String>[],
    discoveredFolders: <String>[rootFolderKey],
    folderCountMap: <String, int>{rootFolderKey: 0},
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
  required bool Function() shouldStop,
}) async {
  Timer? flushTimer;
  Uint8List? workerKeyBytes;
  try {
    if (!RustLib.instance.initialized) {
      await RustLib.init();
    }
    if (derivedKey != null && derivedKey.length == 32) {
      workerKeyBytes = Uint8List.fromList(derivedKey);
      derivedKey.fillRange(0, derivedKey.length, 0);
    }
    if (workerKeyBytes == null) {
      throw StateError(
        'Vault passphrase is required for zero-knowledge encryption/decryption',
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
    final session = S3NomiSession.withDerivedKey(
      config: config,
      derivedKey: U8Array32(workerKeyBytes),
    );
    workerKeyBytes.fillRange(0, workerKeyBytes.length, 0);
    session.selectBucket(name: bucket);
    session.setFastMode(enabled: isFastMode);

    int uploadedCount = 0;
    int consecutiveErrors = 0;
    int adaptiveDelayMs = 0;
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
      if (shouldStop()) break;
      if (adaptiveDelayMs > 0) {
        await Future<void>.delayed(Duration(milliseconds: adaptiveDelayMs));
      }

      final path = filePaths[i];
      final key = fileKeys[i];
      final fileName = key.substring(key.lastIndexOf('/') + 1);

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
          'fileSize': 0,
          'index': i,
        });
      }

      try {
        final meta = await session.uploadFileFromPathMode(
          key: key,
          filePath: path,
          isSync: !isFastMode,
          bucket: bucket,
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
        final errStr = e.toString();
        if (errStr.contains('SlowDown') ||
            errStr.contains('Rate limit') ||
            errStr.contains('503')) {
          adaptiveDelayMs =
              (adaptiveDelayMs == 0 ? 50 : adaptiveDelayMs * 2).clamp(10, 500);
        }

        sendMessage({
          'type': 'file_error',
          'key': key,
          'fileName': fileName,
          'error': errStr,
        });

        if (consecutiveErrors >= 50) {
          break;
        }
      }
    }

    flushSuccesses();

    final createdEmptyFolders = <Map<String, dynamic>>[];
    for (final emptyKey in emptyFolderKeys) {
      if (shouldStop()) break;
      final cleanEmptyKey = emptyKey.endsWith('/') ? emptyKey : '$emptyKey/';
      try {
        if (await session.createFolder(
          folderPath: cleanEmptyKey,
          bucket: bucket,
        )) {
          final matches =
              session.listObjects().where((o) => o.key == cleanEmptyKey);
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
        sendMessage({
          'type': 'file_error',
          'key': cleanEmptyKey,
          'fileName': cleanEmptyKey,
          'error': e.toString(),
        });
      }
    }

    sendMessage({
      'type': 'done',
      'uploadedCount': uploadedCount,
      'totalCount': filePaths.length,
      'lastError': lastError?.toString(),
      'createdEmptyFolders': createdEmptyFolders,
    });
  } catch (e, st) {
    sendMessage({
      'type': 'fatal_error',
      'error': '$e\n$st',
    });
  } finally {
    flushTimer?.cancel();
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
      shouldStop: () => false,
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
  ) onMessage,
}) async {
  final controller = StreamController<Map<dynamic, dynamic>>();
  final desiredWorkers =
      filePaths.isEmpty ? 1 : maxUploadWorkers.clamp(1, filePaths.length);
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
    }
    derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);
    if (pendingWorkers > 0 && RustLib.instance.initialized) {
      try {
        S3NomiSession(config: config).cancelActiveTransfers();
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
          shouldStop: () => isShutDown || shouldAbort(),
        ),
      );
    }

    await for (final msg in controller.stream) {
      if (shouldAbort()) {
        shutdownAll();
        break;
      }
      onMessage(msg, shutdownAll, () {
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
  }

  return workersRan;
}
