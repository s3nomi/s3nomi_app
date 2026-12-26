import 'dart:async';

import 'package:flutter/foundation.dart';

import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/frb_generated.dart';
import '../transfers/worker_batch_runner.dart';
import 'diagnostic_logger.dart';
import 'platform_io.dart';
import 's3nomi_ffi_validators.dart';

DirectoryScanResult scanDirectoryWorker(DirectoryScanArgs args) {
  return buildDirectoryScanResult(
    args: args,
    dirExists: localDirectoryExistsSync,
    enumerate: (cleanDirPath, onFile, onDir) {
      try {
        for (final path in listLocalDirectoryFilesSync(cleanDirPath)) {
          if (!path.startsWith(cleanDirPath)) continue;
          final rel = path.substring(cleanDirPath.length).replaceAll(r'\', '/');
          onFile(path, rel.startsWith('/') ? rel.substring(1) : rel);
        }
        for (final sub in listLocalDirectorySubdirsSync(cleanDirPath)) {
          if (!sub.startsWith(cleanDirPath)) continue;
          final rel = sub.substring(cleanDirPath.length).replaceAll(r'\', '/');
          onDir(rel.startsWith('/') ? rel.substring(1) : rel);
        }
      } catch (e) {
        debugPrint(
          'Web directory scan warning: ${AppDiagnosticLogger.instance.redact('$e')}',
        );
      }
    },
  );
}

Future<void> _runWebUploadWorkerSlice({
  required void Function(Map<String, dynamic> msg) sendMessage,
  required String endpoint,
  required String tenant,
  required String bucket,
  required String accessKey,
  required String secretKey,
  required Uint8List? derivedKey,
  String? transferGroupId,
  required List<String> filePaths,
  required List<String> fileKeys,
  required List<String> emptyFolderKeys,
  required bool isFastMode,
  required int workerId,
  required bool Function() shouldStop,
  bool privacyProxyRead = false,
  bool allowEnterpriseTlsRoots = false,
  bool encryptedSivPaths = true,
}) {
  return runUploadWorkerBatchSlice(
    sendMessage: sendMessage,
    endpoint: endpoint,
    tenant: tenant,
    bucket: bucket,
    accessKey: accessKey,
    secretKey: secretKey,
    derivedKey: derivedKey,
    transferGroupId: transferGroupId,
    filePaths: filePaths,
    fileKeys: fileKeys,
    emptyFolderKeys: emptyFolderKeys,
    isFastMode: isFastMode,
    workerId: workerId,
    privacyProxyRead: privacyProxyRead,
    allowEnterpriseTlsRoots: allowEnterpriseTlsRoots,
    encryptedSivPaths: encryptedSivPaths,
    shouldStop: shouldStop,
    workerLogLabel: 'Directory upload web worker',
    initRustLib: () => RustLib.init(),
    readFileSize: localFileLengthSync,
    uploadSingleFile: (session, key, path) async {
      final rawBytes = readLocalFileBytesSync(path);
      try {
        final meta = await session.uploadObjectMode(
          key: key,
          rawBytes: rawBytes,
          isSync: !isFastMode,
          bucket: bucket,
        );
        if (s3IsCommittedDatamap(meta.dataMap)) {
          await verifyCommittedDatamapSpotCheckOnWeb(
            session: session,
            datamapJson: meta.dataMap,
            batchOffset: meta.batchOffset.toInt(),
            fileLength: meta.fileLength.toInt(),
          );
        }
        return meta;
      } finally {
        rawBytes.fillRange(0, rawBytes.length, 0);
      }
    },
  );
}

void directoryUploadWorkerEntryPoint(DirectoryUploadWorkerArgs args) {
  unawaited(
    _runWebUploadWorkerSlice(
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
      transferGroupId: args.transferGroupId,
      filePaths: args.filePaths,
      fileKeys: args.fileKeys,
      emptyFolderKeys: args.emptyFolderKeys,
      isFastMode: args.isFastMode,
      workerId: args.workerId,
      privacyProxyRead: args.privacyProxyRead,
      allowEnterpriseTlsRoots: args.allowEnterpriseTlsRoots,
      encryptedSivPaths: args.encryptedSivPaths,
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
  bool privacyProxyRead = false,
  bool allowEnterpriseTlsRoots = false,
  bool encryptedSivPaths = true,
}) {
  final controller = StreamController<Map<dynamic, dynamic>>();
  final groupId = nextTransferGroupId('web_upload_grp');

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
    messageStream: controller.stream,
    closeMessageChannel: () {
      if (!controller.isClosed) unawaited(controller.close());
    },
    onMessage: onMessage,
    transferGroupId: groupId,
    onPoolError: (err, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        err,
        source: 'transfer.web_upload_worker_pool',
        stackTrace: st,
      );
      debugPrint(
        'Web upload worker pool error: '
        '${AppDiagnosticLogger.instance.redact('$err\n$st')}',
      );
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
          unawaited(
            _runWebUploadWorkerSlice(
              sendMessage: (msg) {
                if (!controller.isClosed && !isPoolShutDown()) {
                  controller.add(msg);
                }
              },
              endpoint: config.endpoint,
              tenant: config.tenant,
              bucket: bucket,
              accessKey: config.accessKey,
              secretKey: config.secretKey,
              derivedKey: workerKeyCopy,
              transferGroupId: groupId,
              filePaths: slicePaths,
              fileKeys: sliceKeys,
              emptyFolderKeys: emptyFolderKeys,
              isFastMode: isFastMode,
              workerId: workerId,
              privacyProxyRead: privacyProxyRead,
              allowEnterpriseTlsRoots: allowEnterpriseTlsRoots,
              encryptedSivPaths: encryptedSivPaths,
              shouldStop: () => controller.isClosed || shouldStopWorker(),
            ),
          );
          return true;
        },
  );
}
