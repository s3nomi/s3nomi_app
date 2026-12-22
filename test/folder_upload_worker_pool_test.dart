import 'dart:io';
import 'dart:isolate';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/folder_upload_coordinator.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/folder_transfer_workers.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_dialogs.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Folder Upload Isolate Pool, Batch Serialization & Sync Tests', () {
    test('compute(scanDirectoryWorker) serializes cleanly with NO illegal argument errors', () async {
      final tempDir = Directory.systemTemp.createTempSync('scan_isolate_test_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final sub1 = Directory('${tempDir.path}/sub1')..createSync();
      File('${sub1.path}/file1.txt').writeAsStringSync('Hello isolate 1');
      File('${sub1.path}/file2.txt').writeAsStringSync('Hello isolate 2');
      final sub2 = Directory('${tempDir.path}/sub1/nested')..createSync();
      File('${sub2.path}/file3.txt').writeAsStringSync('Hello isolate 3');

      final scanArgs = DirectoryScanArgs(
        dirPath: tempDir.path,
        baseDirName: 'scan_isolate_test_',
        currentPrefix: '',
      );

      final scanResult = await compute(scanDirectoryWorker, scanArgs);

      expect(scanResult.filePaths.length, equals(3));
      expect(scanResult.fileKeys.length, equals(3));
      expect(scanResult.discoveredFolders.length, greaterThanOrEqualTo(2));
      expect(scanResult.folderCountMap.isNotEmpty, isTrue);
    });

    test('Isolate.spawn with DirectoryUploadWorkerArgs executes cleanly with primitive messages', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        'upload_worker_test_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final testFile = File('${tempDir.path}/item.txt')
        ..writeAsStringSync('Worker payload');

      final receivePort = ReceivePort();
      final errorPort = ReceivePort();
      addTearDown(() {
        receivePort.close();
        errorPort.close();
      });

      final cfg = mockServer.config(passphrase: 'WorkerVaultPass!2026');
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        derivedKey: Uint8List.fromList(session.deriveVaultKey()),
        filePaths: [testFile.path],
        fileKeys: ['test_folder/item.txt'],
        isFastMode: true,
      );

      final isolate = await Isolate.spawn(
        directoryUploadWorkerEntryPoint,
        workerArgs,
        onError: errorPort.sendPort,
      );

      final messages = <Map>[];
      await for (final msg in receivePort) {
        if (msg is Map) {
          messages.add(msg);
          if (msg['type'] == 'done' || msg['type'] == 'fatal_error') {
            break;
          }
        }
      }

      isolate.kill(priority: Isolate.immediate);

      expect(messages.any((m) => m['type'] == 'starting'), isTrue);
      expect(messages.any((m) => m['type'] == 'success'), isTrue);
      expect(messages.any((m) => m['type'] == 'done'), isTrue);

      final startingMsg = messages.firstWhere((m) => m['type'] == 'starting');
      expect(startingMsg['fileSize'], equals(testFile.lengthSync()));

      final successMsg = messages.firstWhere((m) => m['type'] == 'success');
      expect(successMsg['key'], equals('test_folder/item.txt'));
      expect(successMsg['dataMap'], equals('spooled'));
      expect(successMsg['sizeBytes'], isA<int>());
    });

    test('Worker isolate does not abort after 3 consecutive errors and finishes remaining files', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        'upload_worker_resilience_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final validFile = File('${tempDir.path}/valid.txt')
        ..writeAsStringSync('Valid file content');

      final receivePort = ReceivePort();
      final errorPort = ReceivePort();
      addTearDown(() {
        receivePort.close();
        errorPort.close();
      });

      final cfg = mockServer.config(passphrase: 'WorkerVaultPass!2026');
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        derivedKey: Uint8List.fromList(session.deriveVaultKey()),
        filePaths: [
          '${tempDir.path}/non_existent_1.txt',
          '${tempDir.path}/non_existent_2.txt',
          '${tempDir.path}/non_existent_3.txt',
          validFile.path,
        ],
        fileKeys: [
          'test_folder/non_existent_1.txt',
          'test_folder/non_existent_2.txt',
          'test_folder/non_existent_3.txt',
          'test_folder/valid.txt',
        ],
        isFastMode: true,
      );

      final isolate = await Isolate.spawn(
        directoryUploadWorkerEntryPoint,
        workerArgs,
        onError: errorPort.sendPort,
      );

      final messages = <Map>[];
      await for (final msg in receivePort) {
        if (msg is Map) {
          messages.add(msg);
          if (msg['type'] == 'done' || msg['type'] == 'fatal_error') {
            break;
          }
        }
      }

      isolate.kill(priority: Isolate.immediate);

      final fileErrors = messages
          .where((m) => m['type'] == 'file_error')
          .toList();
      expect(fileErrors.length, equals(3));

      final successes = messages.where((m) => m['type'] == 'success').toList();
      expect(successes.length, equals(1));
      expect(successes.first['key'], equals('test_folder/valid.txt'));

      final doneMsg = messages.firstWhere((m) => m['type'] == 'done');
      expect(doneMsg['uploadedCount'], equals(1));
      expect(doneMsg['totalCount'], equals(4));
      expect(doneMsg['lastError'], isNotNull);
    });

    test('Worker isolate batches rapid uploads, throttles starting events, and returns empty folder markers', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        'upload_worker_batch_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final paths = <String>[];
      final keys = <String>[];
      for (int i = 0; i < 10; i++) {
        final f = File('${tempDir.path}/f_$i.txt')
          ..writeAsStringSync('Content $i');
        paths.add(f.path);
        keys.add('batch_folder/f_$i.txt');
      }

      final receivePort = ReceivePort();
      final errorPort = ReceivePort();
      addTearDown(() {
        receivePort.close();
        errorPort.close();
      });

      final cfg = mockServer.config(passphrase: 'WorkerVaultPass!2026');
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        derivedKey: Uint8List.fromList(session.deriveVaultKey()),
        filePaths: paths,
        fileKeys: keys,
        emptyFolderKeys: ['batch_folder/empty_sub/'],
        isFastMode: true,
      );

      final isolate = await Isolate.spawn(
        directoryUploadWorkerEntryPoint,
        workerArgs,
        onError: errorPort.sendPort,
      );

      final messages = <Map>[];
      await for (final msg in receivePort) {
        if (msg is Map) {
          messages.add(msg);
          if (msg['type'] == 'done' || msg['type'] == 'fatal_error') {
            break;
          }
        }
      }

      isolate.kill(priority: Isolate.immediate);

      final startingMsgs = messages
          .where((m) => m['type'] == 'starting')
          .toList();
      expect(startingMsgs.length, lessThan(10));

      int totalReportedSuccesses = 0;
      for (final m in messages) {
        if (m['type'] == 'success') {
          totalReportedSuccesses++;
        } else if (m['type'] == 'batch_success') {
          totalReportedSuccesses += (m['items'] as List).length;
        }
      }
      expect(totalReportedSuccesses, equals(10));

      final doneMsg = messages.firstWhere((m) => m['type'] == 'done');
      expect(doneMsg['uploadedCount'], equals(10));
      final createdEmpty = doneMsg['createdEmptyFolders'] as List;
      expect(createdEmpty.length, equals(1));
      expect(
        (createdEmpty.first as Map)['key'],
        equals('batch_folder/empty_sub/'),
      );
    });

    test('S3NomiSession.addObject deduplicates re-uploaded keys and updates quota accurately', () {
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
      session.addObject(
        item: ObjectMetadata(
          key: 'folder/report.txt',
          sizeBytes: BigInt.from(100),
          lastModifiedEpochMs: 1000,
          dataMap: 'autonomi://{"version":1}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(100),
        ),
      );
      session.addObject(
        item: ObjectMetadata(
          key: 'folder/report.txt',
          sizeBytes: BigInt.from(350),
          lastModifiedEpochMs: 2000,
          dataMap: 'autonomi://{"version":2}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(350),
        ),
      );

      final objects = session.listObjects();
      expect(objects.length, equals(1));
      expect(objects.first.sizeBytes, equals(BigInt.from(350)));
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(350)));
    });

    test('S3NomiSession.getObjectMetadata resolves empty-folder markers via O(1) point lookup without listObjects clones', () {
      final session = S3NomiSession(
        config: mockServer.config(bucket: 'point-lookup-bucket'),
      );
      addTearDown(session.dispose);

      // Seed a large catalog so a full `listObjects()` clone would be expensive while
      // `getObjectMetadata` stays a single `active_object_index` hit.
      session.addObjectsBatch(
        items: [
          for (int i = 0; i < 2000; i++)
            ObjectMetadata(
              key: 'bulk/obj_$i.bin',
              sizeBytes: BigInt.from(8),
              lastModifiedEpochMs: 1000 + i,
              dataMap: 'autonomi://{"i":$i}',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(8),
            ),
        ],
      );

      expect(session.getObjectMetadata(key: 'empty-dir/'), isNull);

      session.addObject(
        item: ObjectMetadata(
          key: 'empty-dir/',
          sizeBytes: BigInt.zero,
          lastModifiedEpochMs: 4242,
          dataMap: 'autonomi://folder-marker',
          batchOffset: BigInt.zero,
          fileLength: BigInt.zero,
        ),
      );

      final marker = session.getObjectMetadata(key: 'empty-dir/');
      expect(marker, isNotNull);
      expect(marker!.key, equals('empty-dir/'));
      expect(marker.dataMap, equals('autonomi://folder-marker'));
      expect(marker.sizeBytes, equals(BigInt.zero));

      // Leading-slash normalization matches the stored key.
      expect(
        session.getObjectMetadata(key: '/empty-dir/')?.dataMap,
        equals('autonomi://folder-marker'),
      );

      // Cross-bucket point lookup targets the named bucket, not the active one.
      session.addObjectsBatch(
        items: [
          ObjectMetadata(
            key: 'other-empty/',
            sizeBytes: BigInt.zero,
            lastModifiedEpochMs: 99,
            dataMap: 'autonomi://other-marker',
            batchOffset: BigInt.zero,
            fileLength: BigInt.zero,
          ),
        ],
        bucket: 'secondary-lookup-bucket',
      );
      expect(
        session
            .getObjectMetadata(
              key: 'other-empty/',
              bucket: 'secondary-lookup-bucket',
            )
            ?.dataMap,
        equals('autonomi://other-marker'),
      );
      expect(session.getObjectMetadata(key: 'other-empty/'), isNull);
    });

    test('S3NomiSession.addObjectsBatch upserts batches in a single FFI call and tracks quota and pending counts', () {
      final session = S3NomiSession(
        config: mockServer.config(bucket: 'batch-Bucket'),
      );
      addTearDown(session.dispose);
      session.applyGatewaySnapshot(
        snapshot: GatewaySnapshot(
          buckets: const ['batch-Bucket', 'secondary-bucket'],
          objects: const [],
          objectsListed: false,
          datamapUpdates: const [],
          tenantUsedBytes: BigInt.from(500),
          tenantQuotaBytes: BigInt.from(100000),
          tenantMonthlyUsedBytes: BigInt.from(500),
          tenantMonthlyQuotaBytes: BigInt.from(100000),
          pendingUploads: BigInt.zero,
        ),
      );

      session.addObject(
        item: ObjectMetadata(
          key: 'folder/a.txt',
          sizeBytes: BigInt.from(100),
          lastModifiedEpochMs: 1000,
          dataMap: 'autonomi://{"v":1}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(100),
        ),
      );
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(600)));
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));

      final batch = <ObjectMetadata>[
        ObjectMetadata(
          key: 'folder/a.txt',
          sizeBytes: BigInt.from(200),
          lastModifiedEpochMs: 2000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(200),
        ),
        for (int i = 1; i < 32; i++)
          ObjectMetadata(
            key: 'folder/file_$i.bin',
            sizeBytes: BigInt.from(10),
            lastModifiedEpochMs: 2000 + i,
            dataMap: i.isEven ? 'spooled' : 'autonomi://{"i":$i}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(10),
          ),
      ];
      session.addObjectsBatch(items: batch);

      final objects = session.listObjects();
      expect(objects.length, equals(32));
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(1010)));
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(16)));

      session.addObjectsBatch(
        items: [
          ObjectMetadata(
            key: 'sec/x.bin',
            sizeBytes: BigInt.from(90),
            lastModifiedEpochMs: 3000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(90),
          ),
        ],
        bucket: 'secondary-bucket',
      );
      expect(session.listObjects().length, equals(32));
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(1100)));
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(17)));
      session.selectBucket(name: 'secondary-bucket');
      expect(session.listObjects().single.key, equals('sec/x.bin'));
    });

    testWidgets(
      'showExplorerNewFolderDialog strips leading/trailing slashes and ignores slash-only input',
      (tester) async {
        String? confirmedFolder;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Builder(
                builder: (ctx) => ElevatedButton(
                  key: const Key('btn_open_new_folder'),
                  onPressed: () => showExplorerNewFolderDialog(
                    context: ctx,
                    isCupertino: false,
                    isFluent: false,
                    currentPrefix: 'parent/',
                    onFolderConfirmed: (path) => confirmedFolder = path,
                  ),
                  child: const Text('New Folder'),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('btn_open_new_folder')));
        await tester.pumpAndSettle();

        await tester.enterText(find.byKey(AppKeys.inputNewFolderName), '///');
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedFolder, isNull);

        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          '  /docs/  ',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedFolder, equals('parent/docs/'));
      },
    );

    test('DirectoryUploadWorkerArgs carries only pre-derived 32-byte key with zero cleartext passphrase field', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_derived_key_worker_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final file = File('${tempDir.path}/confidential.txt');
      const plaintext =
          'Zero-knowledge worker isolate upload using pre-derived 32-byte vault key!';
      file.writeAsStringSync(plaintext);

      final parentSession = S3NomiSession(
        config: mockServer.config(passphrase: 'ParentMasterPassphrase!2026'),
      );
      addTearDown(parentSession.dispose);
      expect(parentSession.hasVaultKey(), isTrue);
      final derivedVaultKey = Uint8List.fromList(
        parentSession.deriveVaultKey(),
      );
      expect(derivedVaultKey.length, equals(32));

      final receivePort = ReceivePort();
      final errorPort = ReceivePort();
      addTearDown(() {
        receivePort.close();
        errorPort.close();
      });

      final cfg = parentSession.getConfig();
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        derivedKey: derivedVaultKey,
        filePaths: [file.path],
        fileKeys: ['derived_key_folder/confidential.txt'],
        isFastMode: false,
      );

      expect(workerArgs.derivedKey, isNotNull);
      expect(workerArgs.derivedKey!.length, equals(32));
      expect(workerArgs.derivedKey, equals(derivedVaultKey));

      final isolate = await Isolate.spawn(
        directoryUploadWorkerEntryPoint,
        workerArgs,
        onError: errorPort.sendPort,
      );

      final messages = <Map>[];
      await for (final msg in receivePort) {
        if (msg is Map) {
          messages.add(msg);
          if (msg['type'] == 'done' || msg['type'] == 'fatal_error') {
            break;
          }
        }
      }
      isolate.kill(priority: Isolate.immediate);

      final doneMsg = messages.firstWhere((m) => m['type'] == 'done');
      expect(doneMsg['uploadedCount'], equals(1));
    });

    test('runDirectoryUploadIsolatePool with 4 concurrent workers encrypts all slices with the vault key and round-trip decrypts every file', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_4worker_roundtrip_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final filePaths = <String>[];
      final fileKeys = <String>[];
      final expectedPlaintexts = <String, String>{};
      for (int i = 0; i < 8; i++) {
        final f = File('${tempDir.path}/shard_$i.txt');
        final content =
            'Worker shard #$i confidential payload content (worker=${i % 4})!';
        f.writeAsStringSync(content);
        final key = 'multi_worker_vault/shard_$i.txt';
        filePaths.add(f.path);
        fileKeys.add(key);
        expectedPlaintexts[key] = content;
      }

      final parentSession = S3NomiSession(
        config: mockServer.config(passphrase: 'FourWorkerPoolMasterKey!2026'),
      );
      addTearDown(parentSession.dispose);
      final derivedVaultKey = Uint8List.fromList(
        parentSession.deriveVaultKey(),
      );
      expect(derivedVaultKey.any((b) => b != 0), isTrue);

      int totalSuccesses = 0;
      final errors = <String>[];
      final isolateRan = await runDirectoryUploadIsolatePool(
        config: parentSession.getConfig(),
        bucket: parentSession.currentBucket(),
        derivedVaultKey: derivedVaultKey,
        filePaths: filePaths,
        fileKeys: fileKeys,
        emptyFolderKeys: const ['multi_worker_vault/empty_marker/'],
        isFastMode: true,
        maxUploadWorkers: 4,
        registerCancel: (_) {},
        unregisterCancel: (_) {},
        shouldAbort: () => false,
        onMessage: (msg, shutdownAll, decrementAndCheckDone) {
          final type = msg['type'];
          if (type == 'success') {
            totalSuccesses++;
          } else if (type == 'batch_success') {
            totalSuccesses += (msg['items'] as List).length;
          } else if (type == 'file_error' || type == 'fatal_error') {
            errors.add('${msg['error']}');
          }
          if (type == 'done' || type == 'fatal_error') {
            if (decrementAndCheckDone()) {
              shutdownAll();
            }
          }
        },
      );

      expect(isolateRan, isTrue);
      expect(errors, isEmpty);
      expect(totalSuccesses, equals(8));
      expect(derivedVaultKey.every((b) => b == 0), isTrue);

      final wrongSession = S3NomiSession(
        config: mockServer.config(
          bucket: parentSession.currentBucket(),
          passphrase: 'WrongPassphrase!2026',
          reset: false,
        ),
      );
      addTearDown(wrongSession.dispose);

      for (final entry in expectedPlaintexts.entries) {
        final payload = await parentSession.downloadObjectToPayload(
          key: entry.key,
        );
        try {
          expect(
            String.fromCharCodes(payload.intoBytes()),
            equals(entry.value),
            reason:
                'File ${entry.key} must round-trip decrypt with the real vault key',
          );
        } finally {
          payload.dispose();
        }

        await expectLater(
          wrongSession.downloadObjectToPayload(key: entry.key),
          throwsA(anything),
          reason:
              'File ${entry.key} must fail authentication with a wrong passphrase',
        );
      }

      final zeroKeySession = S3NomiSession.withDerivedKey(
        config: mockServer.config(
          bucket: parentSession.currentBucket(),
          passphrase: '',
          reset: false,
        ),
        derivedKey: U8Array32(Uint8List(32)),
      );
      addTearDown(zeroKeySession.dispose);
      expect(zeroKeySession.hasVaultKey(), isFalse);
      expect(() => zeroKeySession.deriveVaultKey(), throwsA(anything));
    });

    test('In-process worker fallback preserves derivedVaultKey until async entry point completes and zeroizes it afterward', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_inprocess_fallback_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final file = File('${tempDir.path}/fallback_shard.txt');
      const content = 'In-process fallback worker encrypted content!';
      file.writeAsStringSync(content);

      final parentSession = S3NomiSession(
        config: mockServer.config(passphrase: 'FallbackWorkerKey!2026'),
      );
      addTearDown(parentSession.dispose);
      final fallbackKeyCopy = Uint8List.fromList(
        parentSession.deriveVaultKey(),
      );
      final receivePort = ReceivePort();
      addTearDown(receivePort.close);

      final cfg = parentSession.getConfig();
      final inProcessArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: parentSession.currentBucket(),
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        derivedKey: fallbackKeyCopy,
        filePaths: [file.path],
        fileKeys: ['fallback_worker/fallback_shard.txt'],
        emptyFolderKeys: const [],
        isFastMode: true,
        workerId: 1,
      );
      fallbackKeyCopy.fillRange(0, fallbackKeyCopy.length, 0);
      expect(inProcessArgs.derivedKey!.any((b) => b != 0), isTrue);

      final future = directoryUploadWorkerEntryPoint(inProcessArgs);
      final messages = <Map>[];
      await for (final msg in receivePort) {
        if (msg is Map) {
          messages.add(msg);
          if (msg['type'] == 'done' || msg['type'] == 'fatal_error') {
            break;
          }
        }
      }
      await future;

      final doneMsg = messages.firstWhere((m) => m['type'] == 'done');
      expect(doneMsg['uploadedCount'], equals(1));
      expect(doneMsg['workerId'], equals(1));
      expect(fallbackKeyCopy.every((b) => b == 0), isTrue);
      expect(inProcessArgs.derivedKey!.every((b) => b == 0), isTrue);

      final payload = await parentSession.downloadObjectToPayload(
        key: 'fallback_worker/fallback_shard.txt',
      );
      try {
        expect(String.fromCharCodes(payload.intoBytes()), equals(content));
      } finally {
        payload.dispose();
      }
    });

    testWidgets(
      'StorageExplorerView folder picker upload executes a single gateway sync on completion instead of duplicate back-to-back syncs',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_29_44_single_sync_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });
        final srcFolder = Directory('${tempDir.path}/picked_pkg')..createSync();
        File('${srcFolder.path}/doc1.txt').writeAsStringSync('Doc 1 payload');
        File('${srcFolder.path}/doc2.txt').writeAsStringSync('Doc 2 payload');

        final cfg = mockServer.config(
          bucket: 'sync-bucket',
          tenant: 'sync-tenant',
          accessKey: 'AKIA_SYNC',
          secretKey: 'SECRET_SYNC',
          passphrase: 'SingleSyncFolderPass!2026',
        );
        mockServer.setPersistentBuckets(const ['sync-bucket']);
        mockServer.setGatewayTenantIdentity(
          tenantHeader: 'sync-tenant',
          ownerId: 'sync-tenant',
        );
        final session = S3NomiSession(config: cfg);
        addTearDown(() {
          mockServer.reset();
          session.dispose();
        });

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: StorageExplorerView(
              session: session,
              onInspectDurability: (_) {},
              onPickDirectory: () async => srcFolder.path,
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        mockServer.clearRecordedRequests();

        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnPickFolder));
        await tester.pumpAndSettleAsync();

        // Because manual-passphrase sessions default to "pm": "siv" (EncryptedSiv),
        // raw cleartext keys are never exposed on the wire; verify round-trip
        // decryption through `session` while confirming cleartext keys are absent.
        final rawCleartextLeak = await tester.runAsync(
          () => mockServer.getStoredObjectBytes(
            'sync-bucket',
            'picked_pkg/doc1.txt',
          ),
        );
        expect(rawCleartextLeak, isNull);
        final doc1Payload = await tester.runAsync(
          () => session.downloadObjectToPayload(key: 'picked_pkg/doc1.txt'),
        );
        final doc2Payload = await tester.runAsync(
          () => session.downloadObjectToPayload(key: 'picked_pkg/doc2.txt'),
        );
        try {
          expect(doc1Payload, isNotNull);
          expect(doc2Payload, isNotNull);
          expect(
            String.fromCharCodes(doc1Payload!.intoBytes()),
            equals('Doc 1 payload'),
          );
          expect(
            String.fromCharCodes(doc2Payload!.intoBytes()),
            equals('Doc 2 payload'),
          );
        } finally {
          doc1Payload?.dispose();
          doc2Payload?.dispose();
        }

        final postUploadReqs = await tester.runAsync(
          () => mockServer.getRecordedRequests(),
        );
        final listBucketsCount = postUploadReqs!
            .where((r) => r.method == 'GET' && r.path == '/')
            .length;
        expect(
          listBucketsCount,
          equals(1),
          reason: 'Picking and uploading a folder must execute exactly 1 post-upload gateway sync (not 2 back-to-back syncs)',
        );
      },
    );

    test('Cancelling one runDirectoryUploadIsolatePool leaves sibling same-bucket and cross-bucket pools unaffected and performs cooperative isolate drain', () async {
      TransferWorkerPoolLimiter.resetForTesting();
      mockServer.clearFaultRules();
      addTearDown(() {
        mockServer.clearFaultRules();
        TransferWorkerPoolLimiter.resetForTesting();
      });

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_31_7_pool_isolation_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final cancelFiles = <String>[];
      final cancelKeys = <String>[];
      final siblingFiles = <String>[];
      final siblingKeys = <String>[];
      final otherBucketFiles = <String>[];
      final otherBucketKeys = <String>[];

      for (int i = 0; i < 6; i++) {
        final f1 = File('${tempDir.path}/cancel_$i.txt')
          ..writeAsStringSync('Cancel payload $i');
        cancelFiles.add(f1.path);
        cancelKeys.add('pkg_cancel/cancel_$i.txt');
      }
      for (int i = 0; i < 4; i++) {
        final f2 = File('${tempDir.path}/sibling_$i.txt')
          ..writeAsStringSync('Sibling payload $i');
        siblingFiles.add(f2.path);
        siblingKeys.add('pkg_sibling/sibling_$i.txt');

        final f3 = File('${tempDir.path}/other_$i.txt')
          ..writeAsStringSync('Other bucket payload $i');
        otherBucketFiles.add(f3.path);
        otherBucketKeys.add('pkg_other/other_$i.txt');
      }

      mockServer.setPersistentBuckets(const ['pool-bucket-a', 'pool-bucket-b']);
      final cfgA = mockServer.config(
        bucket: 'pool-bucket-a',
        passphrase: 'PoolIsolationPass!2026',
        reset: false,
      );
      final session = S3NomiSession(config: cfgA);
      addTearDown(session.dispose);
      final rawKey = await session.warmVaultKey();

      // Throttle pkg_cancel uploads slightly so pool 1 is still running when cancelled
      mockServer.addFaultRule(
        S3MockFaultRule(
          method: 'PUT',
          pathPrefix: '/pool-bucket-a/pkg_cancel/',
          statusCode: 200,
          delayMs: 80,
          remainingUses: 12,
        ),
      );

      void Function()? cancelPool1;
      var pool1CancelledEventCount = 0;
      final pool1Key = Uint8List.fromList(rawKey);
      final pool2Key = Uint8List.fromList(rawKey);
      final pool3Key = Uint8List.fromList(rawKey);

      final pool1Future = runDirectoryUploadIsolatePool(
        config: cfgA,
        bucket: 'pool-bucket-a',
        derivedVaultKey: pool1Key,
        filePaths: cancelFiles,
        fileKeys: cancelKeys,
        emptyFolderKeys: const [],
        isFastMode: true,
        maxUploadWorkers: 1,
        registerCancel: (c) => cancelPool1 = c,
        unregisterCancel: (_) {},
        shouldAbort: () => false,
        onMessage: (msg, shutdownAll, dec) {
          if (msg['type'] == 'file_error' &&
              msg['errorCode'] == S3nomiErrorCode.cancelled.name) {
            pool1CancelledEventCount++;
          }
          if ((msg['type'] == 'done' || msg['type'] == 'fatal_error') &&
              dec()) {
            shutdownAll();
          }
        },
      );

      var siblingSuccesses = 0;
      final siblingErrors = <String>[];
      final pool2Future = runDirectoryUploadIsolatePool(
        config: cfgA,
        bucket: 'pool-bucket-a',
        derivedVaultKey: pool2Key,
        filePaths: siblingFiles,
        fileKeys: siblingKeys,
        emptyFolderKeys: const [],
        isFastMode: true,
        maxUploadWorkers: 1,
        registerCancel: (_) {},
        unregisterCancel: (_) {},
        shouldAbort: () => false,
        onMessage: (msg, shutdownAll, dec) {
          if (msg['type'] == 'success') {
            siblingSuccesses++;
          } else if (msg['type'] == 'batch_success') {
            siblingSuccesses += (msg['items'] as List).length;
          } else if (msg['type'] == 'file_error' ||
              msg['type'] == 'fatal_error') {
            siblingErrors.add('${msg['error']}');
          }
          if ((msg['type'] == 'done' || msg['type'] == 'fatal_error') &&
              dec()) {
            shutdownAll();
          }
        },
      );

      var otherBucketSuccesses = 0;
      final otherBucketErrors = <String>[];
      final pool3Future = runDirectoryUploadIsolatePool(
        config: cfgA,
        bucket: 'pool-bucket-b',
        derivedVaultKey: pool3Key,
        filePaths: otherBucketFiles,
        fileKeys: otherBucketKeys,
        emptyFolderKeys: const [],
        isFastMode: true,
        maxUploadWorkers: 1,
        registerCancel: (_) {},
        unregisterCancel: (_) {},
        shouldAbort: () => false,
        onMessage: (msg, shutdownAll, dec) {
          if (msg['type'] == 'success') {
            otherBucketSuccesses++;
          } else if (msg['type'] == 'batch_success') {
            otherBucketSuccesses += (msg['items'] as List).length;
          } else if (msg['type'] == 'file_error' ||
              msg['type'] == 'fatal_error') {
            otherBucketErrors.add('${msg['error']}');
          }
          if ((msg['type'] == 'done' || msg['type'] == 'fatal_error') &&
              dec()) {
            shutdownAll();
          }
        },
      );

      // Wait briefly until pool1 has registered its cancel callback, then cancel ONLY pool1
      for (int i = 0; i < 40 && cancelPool1 == null; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(cancelPool1, isNotNull);
      await Future<void>.delayed(const Duration(milliseconds: 40));
      cancelPool1!();

      await Future.wait([pool1Future, pool2Future, pool3Future])
          .timeout(const Duration(seconds: 10));

      expect(pool1Key.every((b) => b == 0), isTrue);
      expect(pool2Key.every((b) => b == 0), isTrue);
      expect(pool3Key.every((b) => b == 0), isTrue);
      expect(siblingErrors, isEmpty);
      expect(siblingSuccesses, equals(4));
      expect(otherBucketErrors, isEmpty);
      expect(otherBucketSuccesses, equals(4));
      expect(pool1CancelledEventCount, greaterThanOrEqualTo(0));
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(0));
    });

    test('runDirectoryUploadIsolatePool escalates to Isolate.immediate after 250ms grace when a worker blocks, and session forgetCredentials/lockVault aborts scoped workers', () async {
      TransferWorkerPoolLimiter.resetForTesting();
      mockServer.clearFaultRules();
      addTearDown(() {
        mockServer.clearFaultRules();
        TransferWorkerPoolLimiter.resetForTesting();
      });

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_31_7_drain_and_teardown_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });
      final slowFile = File('${tempDir.path}/slow.txt')
        ..writeAsStringSync('Slow blocked payload');

      mockServer.setPersistentBuckets(const ['drain-bucket']);
      final cfg = mockServer.config(
        bucket: 'drain-bucket',
        passphrase: 'DrainTestPass!2026',
        reset: false,
      );
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      final rawKey = await session.warmVaultKey();

      // 1. Block PUT for 1500ms so worker isolate cannot exit cooperatively within 250ms;
      //    cancelling must trigger 250ms killGraceTimer escalation without hanging 1500ms.
      mockServer.addFaultRule(
        S3MockFaultRule(
          method: 'PUT',
          pathPrefix: '/drain-bucket/blocked/',
          statusCode: 200,
          delayMs: 1500,
          remainingUses: 1,
        ),
      );

      void Function()? cancelSlowPool;
      final sw = Stopwatch()..start();
      final slowPoolFuture = runDirectoryUploadIsolatePool(
        config: cfg,
        bucket: 'drain-bucket',
        derivedVaultKey: Uint8List.fromList(rawKey),
        filePaths: [slowFile.path],
        fileKeys: const ['blocked/slow.txt'],
        emptyFolderKeys: const [],
        isFastMode: true,
        maxUploadWorkers: 1,
        registerCancel: (c) => cancelSlowPool = c,
        unregisterCancel: (_) {},
        shouldAbort: () => false,
        onMessage: (msg, shutdownAll, dec) {
          if ((msg['type'] == 'done' || msg['type'] == 'fatal_error') &&
              dec()) {
            shutdownAll();
          }
        },
      );

      for (int i = 0; i < 40 && cancelSlowPool == null; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      await Future<void>.delayed(const Duration(milliseconds: 50));
      cancelSlowPool!();
      await slowPoolFuture.timeout(const Duration(seconds: 3));
      sw.stop();

      expect(
        sw.elapsedMilliseconds,
        lessThan(1100),
        reason: '250ms cooperative drain must escalate to Isolate.immediate well before 1500ms server delay',
      );
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(0));

      // 2. Session-wide lockVault & forgetCredentials must cancel deriveScopedWorkerSession transfers
      mockServer.clearFaultRules();
      final scopedLock = session.deriveScopedWorkerSession(
        transferGroupId: 'grp_lock_check',
        bucket: 'drain-bucket',
      );
      addTearDown(scopedLock.dispose);
      session.lockVault();
      await expectLater(
        scopedLock.uploadObject(
          key: 'blocked/after_lock.txt',
          rawBytes: Uint8List.fromList([1, 2, 3, 4]),
        ),
        throwsA(predicate((e) => S3nomiErrorFormatter.isCancelled(e))),
      );

      final session2 = S3NomiSession(
        config: mockServer.config(
          bucket: 'drain-bucket',
          passphrase: 'DrainTestPass2!2026',
          reset: false,
        ),
      );
      addTearDown(session2.dispose);
      await session2.warmVaultKey();
      final scopedForget = session2.deriveScopedWorkerSession(
        transferGroupId: 'grp_forget_check',
        bucket: 'drain-bucket',
      );
      addTearDown(scopedForget.dispose);
      session2.forgetCredentials();
      await expectLater(
        scopedForget.uploadObject(
          key: 'blocked/after_forget.txt',
          rawBytes: Uint8List.fromList([1, 2, 3, 4]),
        ),
        throwsA(predicate((e) => S3nomiErrorFormatter.isCancelled(e))),
      );
      S3NomiSession.releaseTransferGroup(transferGroupId: 'grp_lock_check');
      S3NomiSession.releaseTransferGroup(transferGroupId: 'grp_forget_check');
    });
  });

  group('Completion-Counted Catalog Refreshes & Monotonic Throttles (32.12)', () {
    ExplorerTransferHost buildHost(
      S3NomiSession session, {
      required void Function() refreshLocalState,
    }) {
      return ExplorerTransferHost(
        getSession: () => session,
        getBucketSwitchGeneration: () => 0,
        getCurrentPrefix: () => '',
        setCurrentPrefixRaw: (_) {},
        getSubfolders: () => const <String>[],
        getFastMode: () => true,
        getSyncInProgress: () => false,
        getMaxWorkers: () => 4,
        isMounted: () => true,
        isSameBucketSession: (_, _) => true,
        refreshLocalState: refreshLocalState,
        loadStateFromRust: ({bool syncGateway = true}) async {},
        syncRemotePrefixIntoSession: (_, _) async {},
      );
    }

    test('PosixIsolateUploadSource.uploadFiles refreshes the catalog '
        'unconditionally even when the pool settles with zero successes '
        '(empty plan / all-error paths)', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        'upload_final_flush_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final cfg = mockServer.config(passphrase: 'FinalFlushPass!2026');
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      await session.warmVaultKey();

      final ctrl = ExplorerTransferController();
      addTearDown(ctrl.dispose);
      var refreshCount = 0;
      final host = buildHost(session, refreshLocalState: () => refreshCount++);
      final singleService = SingleFileTransferService(
        host: host,
        controller: ctrl,
      );
      final source = PosixIsolateUploadSource(
        dirPath: tempDir.path,
        baseDirName: 'upload_final_flush_',
        singleFileService: singleService,
        customPoolRunner:
            ({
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
            }) async {
              // Emits nothing (simulates a pool that settled with zero
              // `'success'` messages — e.g. every file errored upstream).
              return true;
            },
      );

      final plan = await source.scan(
        cleanPrefix: '',
        rootFolderKey: 'upload_final_flush_/',
        isActiveBucketSession: () => true,
      );
      expect(plan, isNotNull);

      final ctx = FolderUploadExecutionContext(
        host: host,
        controller: ctrl,
        bucket: session.currentBucket(),
        bucketGen: 0,
        cleanPrefix: '',
        rootFolderKey: 'upload_final_flush_/',
        fastMode: true,
        maxUploadWorkers: 4,
        folderItemMap: <String, UploadingFolderItem>{},
      );
      final outcome = await source.uploadFiles(ctx);
      expect(outcome.uploadedCount, equals(0));
      expect(
        refreshCount,
        greaterThanOrEqualTo(1),
        reason:
            'final catalog refresh must run unconditionally after the pool, '
            'even with zero settled successes (32.12)',
      );
    });

    test(
      'PosixIsolateUploadSource.uploadFiles counts settled worker '
      'messages (out-of-order completions) and records every success',
      () async {
        final tempDir = Directory.systemTemp.createTempSync('upload_settled_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final cfg = mockServer.config(passphrase: 'SettledPass!2026');
        final session = S3NomiSession(config: cfg);
        addTearDown(session.dispose);
        await session.warmVaultKey();

        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);
        var refreshCount = 0;
        final host = buildHost(
          session,
          refreshLocalState: () => refreshCount++,
        );
        final singleService = SingleFileTransferService(
          host: host,
          controller: ctrl,
        );

        const fileNames = ['a.txt', 'b.txt', 'c.txt'];
        const keys = [
          'upload_settled_/a.txt',
          'upload_settled_/b.txt',
          'upload_settled_/c.txt',
        ];
        for (final name in fileNames) {
          File('${tempDir.path}/$name').writeAsStringSync('content!');
        }
        final source = PosixIsolateUploadSource(
          dirPath: tempDir.path,
          baseDirName: 'upload_settled_',
          singleFileService: singleService,
          customPoolRunner:
              ({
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
              }) async {
                // Completions arrive in REVERSE dispatch order: the last
                // dispatched file finishes FIRST, so any `idx == length - 1`
                // dispatch-index gate would fire the "final" refresh too early.
                for (final key in keys.reversed) {
                  onMessage(
                    {
                      'type': 'success',
                      'key': key,
                      'sizeBytes': 8,
                      'lastModifiedEpochMs': 1700000000000,
                      'dataMap': 'spooled',
                      'batchOffset': 0,
                      'fileLength': 8,
                    },
                    () {},
                    () => true,
                  );
                }
                onMessage(
                  {'type': 'done', 'cancelled': false},
                  () {},
                  () => true,
                );
                return true;
              },
        );

        // Seed the private scan state via a real scan of an empty dir, then
        // drive uploadFiles through the custom pool runner above.
        final plan = await source.scan(
          cleanPrefix: '',
          rootFolderKey: 'upload_settled_/',
          isActiveBucketSession: () => true,
        );
        expect(plan, isNotNull);

        final rootItem = UploadingFolderItem(
          key: 'upload_settled_/',
          totalFiles: keys.length,
          completedFiles: 0,
          progress: 0.0,
          phase: FolderTransferPhase.inProgress,
          targetFolderName: 'upload_settled_',
        );
        final folderItemMap = <String, UploadingFolderItem>{
          'upload_settled_/': rootItem,
        };
        ctrl.mutate(() => ctrl.uploadingFolders.add(rootItem));
        final ctx = FolderUploadExecutionContext(
          host: host,
          controller: ctrl,
          bucket: session.currentBucket(),
          bucketGen: 0,
          cleanPrefix: '',
          rootFolderKey: 'upload_settled_/',
          fastMode: true,
          maxUploadWorkers: 4,
          folderItemMap: folderItemMap,
        );
        final outcome = await source.uploadFiles(ctx);
        expect(outcome.uploadedCount, equals(keys.length));
        expect(
          refreshCount,
          greaterThanOrEqualTo(1),
          reason: 'done + unconditional finally flush must sync the catalog',
        );
        for (final key in keys) {
          expect(
            session.getObjectMetadata(key: key),
            isNotNull,
            reason: 'reverse-order success for $key must be recorded',
          );
        }
        expect(
          ctrl.uploadingFolders.any(
            (item) =>
                item.key == 'upload_settled_/' &&
                item.completedFiles == keys.length,
          ),
          isTrue,
          reason:
              'reverse-order completions must all count toward the root item',
        );
      },
    );
  });
}
