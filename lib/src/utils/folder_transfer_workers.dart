import 'dart:async';
import 'dart:io';
import 'package:flutter/foundation.dart';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';
import '../rust/frb_generated.dart';

DirectoryScanResult scanDirectoryWorker(DirectoryScanArgs args) {
  final dir = Directory(args.dirPath);
  final rootFolderKey = '${args.currentPrefix}${args.baseDirName}/';
  final filePaths = <String>[];
  final fileKeys = <String>[];
  final discoveredFolders = <String>{rootFolderKey};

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
      final relPath = entity.path.substring(args.dirPath.length).replaceAll(r'\', '/');
      final cleanRelPath = relPath.startsWith('/') ? relPath.substring(1) : relPath;
      if (cleanRelPath.isEmpty) continue;

      if (entity is File) {
        final fileKey = '${args.currentPrefix}${args.baseDirName}/$cleanRelPath';
        filePaths.add(entity.path);
        fileKeys.add(fileKey);

        int slashIdx = fileKey.indexOf('/');
        while (slashIdx != -1) {
          discoveredFolders.add(fileKey.substring(0, slashIdx + 1));
          slashIdx = fileKey.indexOf('/', slashIdx + 1);
        }
      } else if (entity is Directory) {
        discoveredFolders.add('${args.currentPrefix}${args.baseDirName}/$cleanRelPath/');
      }
    }
  } catch (e) {
    debugPrint('Directory scan warning: $e');
  }

  // O(N) linear-time prefix frequency map across all discovered files
  final folderCountMap = <String, int>{};
  for (final fileKey in fileKeys) {
    int slashIdx = fileKey.indexOf('/');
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

void directoryUploadWorkerEntryPoint(DirectoryUploadWorkerArgs args) async {
  try {
    if (!RustLib.instance.initialized) {
      await RustLib.init();
    }
    Uint8List? workerKeyBytes;
    final incomingKey = args.derivedKey;
    if (incomingKey != null && incomingKey.length == 32) {
      workerKeyBytes = Uint8List.fromList(incomingKey);
      incomingKey.fillRange(0, incomingKey.length, 0);
    } else if (args.passphrase.trim().isNotEmpty) {
      workerKeyBytes = Uint8List.fromList(
        S3NomiPayload.deriveKeyFromPassphrase(passphrase: args.passphrase),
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
    final session = workerKeyBytes != null
        ? S3NomiSession.withDerivedKey(
            config: config,
            derivedKey: U8Array32(workerKeyBytes),
          )
        : S3NomiSession(config: config);
    workerKeyBytes?.fillRange(0, workerKeyBytes.length, 0);
    session.selectBucket(name: args.bucket);
    session.setFastMode(enabled: args.isFastMode);

    int uploadedCount = 0;
    int consecutiveErrors = 0;
    int adaptiveDelayMs = 0;
    Object? lastError;
    int lastStartingSentMs = 0;
    int lastFlushMs = DateTime.now().millisecondsSinceEpoch;
    final pendingSuccesses = <Map<String, dynamic>>[];

    void flushSuccesses() {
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

    for (int i = 0; i < args.filePaths.length; i++) {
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
        }
      } catch (e) {
        flushSuccesses();
        lastError = e;
        consecutiveErrors++;
        final errStr = e.toString();
        if (errStr.contains('SlowDown') || errStr.contains('Rate limit') || errStr.contains('503')) {
          adaptiveDelayMs = (adaptiveDelayMs == 0 ? 50 : adaptiveDelayMs * 2).clamp(10, 500);
        }

        args.sendPort.send({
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

    // Register any empty folder markers after all files have uploaded
    final createdEmptyFolders = <Map<String, dynamic>>[];
    for (final emptyKey in args.emptyFolderKeys) {
      try {
        final cleanEmptyKey = emptyKey.endsWith('/') ? emptyKey : '$emptyKey/';
        if (await session.createFolder(folderPath: cleanEmptyKey)) {
          final matches = session.listObjects().where((o) => o.key == cleanEmptyKey);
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
      } catch (_) {}
    }

    args.sendPort.send({
      'type': 'done',
      'uploadedCount': uploadedCount,
      'totalCount': args.filePaths.length,
      'lastError': lastError?.toString(),
      'createdEmptyFolders': createdEmptyFolders,
    });
  } catch (e, st) {
    args.sendPort.send({
      'type': 'fatal_error',
      'error': '$e\n$st',
    });
  }
}
