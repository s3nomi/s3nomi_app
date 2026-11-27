import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/foundation.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import '../transfers/worker_batch_runner.dart';
import 's3nomi_error_formatter.dart';

DirectoryScanResult scanDirectoryWorker(DirectoryScanArgs args) {
  return buildDirectoryScanResult(
    args: args,
    dirExists: (cleanDirPath) => Directory(cleanDirPath).existsSync(),
    enumerate: (cleanDirPath, onFile, onDir) {
      try {
        for (final entity in Directory(
          cleanDirPath,
        ).listSync(recursive: true, followLinks: false)) {
          final norm = entity.path.replaceAll(r'\', '/');
          final rel = norm.startsWith(cleanDirPath)
              ? norm.substring(cleanDirPath.length)
              : entity.path
                    .substring(args.dirPath.length)
                    .replaceAll(r'\', '/');
          final cleanRel = rel.startsWith('/') ? rel.substring(1) : rel;
          if (entity is File) {
            onFile(entity.path, cleanRel);
          } else if (entity is Directory) {
            onDir(cleanRel);
          }
        }
      } catch (e) {
        debugPrint('Directory scan warning: $e');
      }
    },
  );
}

Future<void> directoryUploadWorkerEntryPoint(DirectoryUploadWorkerArgs args) {
  return runUploadWorkerBatchSlice(
    sendMessage: (msg) => args.sendPort.send(msg),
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
    workerLogLabel: 'Directory upload worker',
    initRustLib: () async {
      final debugLib = !kReleaseMode ? args.debugNativeLibPath : null;
      if (debugLib != null && debugLib.isNotEmpty) {
        await RustLib.init(externalLibrary: ExternalLibrary.open(debugLib));
      } else {
        await RustLib.init();
      }
    },
    readFileSize: (path) {
      try {
        return File(path).lengthSync();
      } catch (_) {
        return 0;
      }
    },
    uploadSingleFile: (session, key, path) => session.uploadFileFromPathMode(
      key: key,
      filePath: path,
      isSync: !args.isFastMode,
      bucket: args.bucket,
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
}) {
  final receivePort = ReceivePort();
  final errorPorts = <RawReceivePort>[];
  final isolates = <Isolate>[];
  var channelClosed = false;

  void closeChannel() {
    if (channelClosed) return;
    channelClosed = true;
    receivePort.close();
    for (final p in errorPorts) {
      p.close();
    }
    errorPorts.clear();
    for (final iso in isolates) {
      iso.kill(priority: Isolate.immediate);
    }
  }

  return runSharedUploadWorkerPool(
    config: config,
    derivedVaultKey: derivedVaultKey,
    filePaths: filePaths,
    fileKeys: fileKeys,
    emptyFolderKeys: emptyFolderKeys,
    maxUploadWorkers: maxUploadWorkers,
    registerCancel: registerCancel,
    unregisterCancel: unregisterCancel,
    shouldAbort: shouldAbort,
    messageStream: receivePort,
    closeMessageChannel: closeChannel,
    onMessage: onMessage,
    onPoolError: (spawnErr, st) {
      final msg =
          'Upload isolate spawn failed: $spawnErr\n$st; falling back to direct upload';
      debugPrint(msg);
      try {
        stderr.writeln(msg);
      } catch (_) {}
    },
    launchWorkerSlice:
        ({
          required workerId,
          required slicePaths,
          required sliceKeys,
          required emptyFolderKeys,
          required workerKeyCopy,
          required isPoolShutDown,
          required isWorkerCompletedOrShutDown,
          required shouldStopWorker,
        }) async {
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
            emptyFolderKeys: emptyFolderKeys,
            isFastMode: isFastMode,
            workerId: workerId,
          );
          final errPort = RawReceivePort((dynamic err) {
            if (isWorkerCompletedOrShutDown() || channelClosed) return;
            final logMsg =
                'Directory upload background isolate $workerId error: $err';
            debugPrint(logMsg);
            try {
              stderr.writeln(logMsg);
            } catch (_) {}
            final primary = (err is List && err.isNotEmpty) ? err.first : err;
            receivePort.sendPort.send({
              'type': 'fatal_error',
              'workerId': workerId,
              'error': S3nomiErrorFormatter.cleanMessage(primary)
                  .split('\n')
                  .first
                  .trim(),
              'errorCode': S3nomiErrorFormatter.codeOf(primary)?.name,
            });
          });
          errorPorts.add(errPort);

          Isolate? spawned;
          try {
            spawned = await Isolate.spawn(
              directoryUploadWorkerEntryPoint,
              workerArgs,
              onError: errPort.sendPort,
            );
          } catch (spawnErr, st) {
            workerKeyCopy?.fillRange(0, workerKeyCopy.length, 0);
            workerArgs.derivedKey?.fillRange(
              0,
              workerArgs.derivedKey!.length,
              0,
            );
            if (workerId == 0) rethrow;
            debugPrint(
              'Upload isolate $workerId spawn failed ($spawnErr); running slice in-process\n$st',
            );
            final fallbackKey = derivedVaultKey != null
                ? Uint8List.fromList(derivedVaultKey)
                : null;
            final inProcessArgs = DirectoryUploadWorkerArgs(
              sendPort: receivePort.sendPort,
              endpoint: config.endpoint,
              tenant: config.tenant,
              bucket: bucket,
              accessKey: config.accessKey,
              secretKey: config.secretKey,
              derivedKey: fallbackKey,
              filePaths: slicePaths,
              fileKeys: sliceKeys,
              emptyFolderKeys: const [],
              isFastMode: isFastMode,
              workerId: workerId,
              shouldStop: () => channelClosed || shouldStopWorker(),
            );
            fallbackKey?.fillRange(0, fallbackKey.length, 0);
            unawaited(directoryUploadWorkerEntryPoint(inProcessArgs));
            return true;
          } finally {
            workerKeyCopy?.fillRange(0, workerKeyCopy.length, 0);
          }
          if (channelClosed || shouldStopWorker()) {
            try {
              spawned.kill(priority: Isolate.immediate);
            } catch (_) {}
            return false;
          }
          isolates.add(spawned);
          return true;
        },
  );
}
