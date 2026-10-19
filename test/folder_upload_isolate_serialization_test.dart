import 'dart:io';
import 'dart:isolate';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

void main() {
  setUpAll(() async {
    await RustLib.init();
  });

  group('Isolate Message Serialization & Worker Tests', () {
    test('compute(_scanDirectoryWorker) serializes cleanly with NO illegal argument errors', () async {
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

      // Note: compute requires top-level function and serializable args
      // We test this directly using Isolate.run and top-level worker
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
      final tempDir = Directory.systemTemp.createTempSync('upload_worker_test_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final testFile = File('${tempDir.path}/item.txt')..writeAsStringSync('Worker payload');

      final receivePort = ReceivePort();
      final errorPort = ReceivePort();
      addTearDown(() {
        receivePort.close();
        errorPort.close();
      });

      final cfg = ConnectionConfig.defaultConfig();
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        passphrase: cfg.passphrase,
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
      final tempDir = Directory.systemTemp.createTempSync('upload_worker_resilience_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final validFile = File('${tempDir.path}/valid.txt')..writeAsStringSync('Valid file content');

      final receivePort = ReceivePort();
      final errorPort = ReceivePort();
      addTearDown(() {
        receivePort.close();
        errorPort.close();
      });

      final cfg = ConnectionConfig.defaultConfig();
      // 3 missing/unreadable files followed by 1 valid file
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        passphrase: cfg.passphrase,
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

      final fileErrors = messages.where((m) => m['type'] == 'file_error').toList();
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
      final tempDir = Directory.systemTemp.createTempSync('upload_worker_batch_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final paths = <String>[];
      final keys = <String>[];
      for (int i = 0; i < 10; i++) {
        final f = File('${tempDir.path}/f_$i.txt')..writeAsStringSync('Content $i');
        paths.add(f.path);
        keys.add('batch_folder/f_$i.txt');
      }

      final receivePort = ReceivePort();
      final errorPort = ReceivePort();
      addTearDown(() {
        receivePort.close();
        errorPort.close();
      });

      final cfg = ConnectionConfig.defaultConfig();
      final workerArgs = DirectoryUploadWorkerArgs(
        sendPort: receivePort.sendPort,
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        passphrase: cfg.passphrase,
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

      final startingMsgs = messages.where((m) => m['type'] == 'starting').toList();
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
      expect((createdEmpty.first as Map)['key'], equals('batch_folder/empty_sub/'));
    });

    testWidgets('UploadDialog encrypts in place using envelope encryption and prevents double encryption', (tester) async {
      ObjectMetadata? uploadedItem;

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: UploadDialog(
              bucket: 'test-bucket',
              onUploaded: (item) => uploadedItem = item,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Tap Encrypt in Rust twice; second tap must be a no-op (no double encryption)
      final encryptBtn = find.byKey(const Key('btn_encrypt'));
      await tester.ensureVisible(encryptBtn);
      await tester.tap(encryptBtn);
      await tester.pumpAndSettle();

      await tester.tap(encryptBtn);
      await tester.pumpAndSettle();

      final submitBtn = find.byKey(const Key('btn_submit_upload'));
      await tester.ensureVisible(submitBtn);
      await tester.tap(submitBtn);
      await tester.pumpAndSettle();

      expect(uploadedItem, isNotNull);
      // 4096-byte padded payload + 12-byte nonce + 16-byte Poly1305 tag = 4124 bytes
      expect(uploadedItem!.sizeBytes.toInt(), equals(4096 + 28));
    });

    test('S3NomiSession.addObject deduplicates re-uploaded keys and updates quota accurately', () {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      session.addObject(
        item: ObjectMetadata(
          key: 'folder/report.txt',
          sizeBytes: BigInt.from(100),
          lastModifiedEpochMs: 1000,
          dataMap: 'autonomi://datamap/v1',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(100),
        ),
      );
      session.addObject(
        item: ObjectMetadata(
          key: 'folder/report.txt',
          sizeBytes: BigInt.from(350),
          lastModifiedEpochMs: 2000,
          dataMap: 'autonomi://datamap/v2',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(350),
        ),
      );

      final objects = session.listObjects();
      expect(objects.length, equals(1));
      expect(objects.first.sizeBytes, equals(BigInt.from(350)));
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(350)));
    });

    testWidgets('showExplorerNewFolderDialog strips leading/trailing slashes and ignores slash-only input', (tester) async {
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

      // Entering only slashes should be ignored and keep dialog open
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), '///');
      await tester.tap(find.byKey(const Key('btn_confirm_create_folder')));
      await tester.pumpAndSettle();
      expect(confirmedFolder, isNull);

      // Entering '/docs/' normalizes to 'parent/docs/'
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), '  /docs/  ');
      await tester.tap(find.byKey(const Key('btn_confirm_create_folder')));
      await tester.pumpAndSettle();
      expect(confirmedFolder, equals('parent/docs/'));
    });
  });
}

