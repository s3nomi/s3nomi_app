import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

// ignore: depend_on_referenced_packages
import 'package:cross_file/cross_file.dart';
// ignore: depend_on_referenced_packages
import 'package:file_picker_platform_interface/file_picker_platform_interface.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/utils/folder_transfer_workers.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_dialogs.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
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
      // 3 missing/unreadable files followed by 1 valid file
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

    testWidgets(
      'UploadDialog encrypts exact UTF-8 bytes without 4KB NUL-padding or truncation and prevents double encryption',
      (tester) async {
        ObjectMetadata? uploadedItem;
        const defaultText =
            'This is plaintext company data that must never be sent in the clear.';
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'DialogTestPass!2026'),
        );
        addTearDown(session.dispose);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Tap Encrypt in Rust twice; second tap must be a no-op (no double encryption)
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedItem, isNotNull);
        // Exact 68-byte UTF-8 payload + 32-byte v3 header + 16-byte Poly1305 tag = 116 bytes (no 4096-byte NUL padding)
        expect(
          uploadedItem!.sizeBytes.toInt(),
          equals(defaultText.length + 48),
        );

        // Verify > 4096 byte text input is not truncated at 4096 bytes
        ObjectMetadata? largeUploadedItem;
        final largeText = 'A' * 6000;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('large_app'),
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('large_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => largeUploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          largeText,
        );
        await tester.pumpAndSettle();

        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(largeUploadedItem, isNotNull);
        expect(largeUploadedItem!.sizeBytes.toInt(), equals(6000 + 48));

        // Verify 70..500B unencrypted ASCII text (with 20+ distinct chars) is NOT falsely marked compliant,
        // and 1..35B plaintext (e.g. 15B -> 59B encrypted envelope) becomes compliant after Encrypt in Rust.
        ObjectMetadata? smallUploadedItem;
        const smallText =
            'tiny_secret_123'; // 15 bytes -> 59-byte encrypted envelope
        const diverseAscii =
            'The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA-99.';
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('small_app'),
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('small_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => smallUploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          diverseAscii,
        );
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);
        expect(find.byKey(AppKeys.entropySuccessBadge), findsNothing);
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNull,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          smallText,
        );
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNull,
        );

        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropySuccessBadge), findsOneWidget);
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNotNull,
        );

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();
        expect(smallUploadedItem, isNotNull);
        expect(
          smallUploadedItem!.sizeBytes.toInt(),
          equals(smallText.length + 48),
        );
      },
    );

    testWidgets(
      'UploadDialog local file loader, random 4KB generator, read-only protection, and validation paths',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_upload_dialog_test_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final localFile = File('${tempDir.path}/local_secret.txt');
        const fileContent =
            'Exact local file content without padding or placeholder overwrite!';
        localFile.writeAsStringSync(fileContent);

        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'DialogTestPass!2026'),
        );
        addTearDown(session.dispose);
        session.setFastMode(enabled: false);
        ObjectMetadata? uploadedItem;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'team/reports',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Default key honors non-empty subfolder prefix
        expect(
          find.text('team/reports/confidential_document.txt'),
          findsOneWidget,
        );

        // 1. Missing local file shows error snackbar
        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          '${tempDir.path}/missing_file.bin',
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .hideCurrentSnackBar();
        await tester.pumpAndSettle();

        // 2. Load valid local file via zero-copy handle
        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          localFile.path,
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // Object key updated with prefix + filename, and content field is read-only to prevent overwrite
        expect(find.text('team/reports/local_secret.txt'), findsOneWidget);
        final contentField = tester.widget<TextField>(
          find.byKey(AppKeys.inputPayloadContent),
        );
        expect(contentField.readOnly, isTrue);
        expect(find.byKey(AppKeys.btnClearExternalPayload), findsOneWidget);

        // Attempting to enter text while readOnly must not overwrite the loaded file
        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          'accidental edit',
        );
        await tester.pumpAndSettle();

        // Encrypt and test invalid object key validation before committing
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputObjectName),
          '../bad_key.txt',
        );
        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarInvalidObjectKey), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // Restore valid key and commit upload
        await tester.enterText(
          find.byKey(AppKeys.inputObjectName),
          'team/reports/local_secret.txt',
        );
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedItem, isNotNull);
        expect(uploadedItem!.key, equals('team/reports/local_secret.txt'));
        expect(
          uploadedItem!.sizeBytes.toInt(),
          equals(fileContent.length + 48),
        );

        // 3. Generate 4KB Binary aligns displayed BLAKE3 hash & size with committed envelope state
        ObjectMetadata? randomUploadedItem;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('random_app'),
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('random_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => randomUploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final genBtn = find.byKey(AppKeys.btnGenerateRandom);
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();

        final hashTextWidget = tester.widget<Text>(
          find.byKey(AppKeys.textBlake3Hash),
        );
        final displayedHash = hashTextWidget.data!
            .replaceFirst('BLAKE3 Hash: ', '')
            .trim();
        expect(displayedHash.length, greaterThanOrEqualTo(24));

        // Clear external payload button switches back to editable text mode
        final clearBtn = find.byKey(AppKeys.btnClearExternalPayload);
        await tester.ensureVisible(clearBtn);
        await tester.tap(clearBtn);
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputPayloadContent))
              .readOnly,
          isFalse,
        );

        // Re-generate 4KB binary and commit directly without clicking Encrypt in Rust
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();
        final secondDisplayedHash = tester
            .widget<Text>(find.byKey(AppKeys.textBlake3Hash))
            .data!
            .replaceFirst('BLAKE3 Hash: ', '')
            .trim();

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(randomUploadedItem, isNotNull);
        expect(randomUploadedItem!.sizeBytes.toInt(), equals(4096 + 48));
        expect(secondDisplayedHash.length, greaterThanOrEqualTo(24));
        expect(randomUploadedItem!.dataMap, startsWith('autonomi://'));
        expect(
          randomUploadedItem!.dataMap,
          isNot(startsWith('autonomi://datamap/')),
        );
      },
    );

    testWidgets(
      'UploadDialog commits payload through S3NomiSession to gateway and surfaces gateway upload errors',
      (tester) async {
        var failPut = true;
        final storedBytes = <String, Uint8List>{};
        late HttpServer server;
        await tester.runAsync(() async {
          server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          server.listen((HttpRequest req) async {
            final key = req.uri.pathSegments.skip(1).join('/');
            if (req.method == 'PUT') {
              final builder = BytesBuilder(copy: false);
              await for (final chunk in req) {
                builder.add(chunk);
              }
              if (failPut) {
                req.response.statusCode = 403;
                req.response.write(
                  '<Error><Code>AccessDenied</Code><Message>Bucket quota exceeded</Message></Error>',
                );
                await req.response.close();
                return;
              }
              final body = builder.takeBytes();
              storedBytes[key] = body;
              req.response.statusCode = 200;
              req.response.headers.set('etag', '"etag-$key"');
              req.response.headers.set(
                'x-amz-meta-datamap',
                'autonomi://{"key":"$key"}',
              );
              req.response.headers.set('x-amz-meta-batch-offset', '128');
              req.response.headers.set(
                'x-amz-meta-file-length',
                '${body.length}',
              );
              await req.response.close();
            } else if (req.method == 'GET') {
              final body = storedBytes[key];
              if (body == null) {
                req.response.statusCode = 404;
                await req.response.close();
                return;
              }
              req.response.statusCode = 200;
              req.response.contentLength = body.length;
              req.response.add(body);
              await req.response.close();
            } else {
              req.response.statusCode = 200;
              await req.response.close();
            }
          });
        });
        addTearDown(() async {
          await tester.runAsync(() => server.close(force: true));
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'test-tenant',
            bucket: 'test-bucket',
            accessKey: 'AKIA_UPLOAD_DIALOG',
            secretKey: 'SECRET_UPLOAD_DIALOG',
            passphrase: 'DialogSessionPassphrase!2026',
          ),
        );
        addTearDown(session.dispose);

        ObjectMetadata? uploadedItem;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        // 1. Gateway 403 error surfaces snackbar_upload_error and does not invoke onUploaded
        expect(uploadedItem, isNull);
        expect(find.byKey(AppKeys.snackbarUploadError), findsOneWidget);
        expect(session.listObjects(), isEmpty);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // 2. Retry succeeds against gateway and records genuine autonomi:// datamap in session
        failPut = false;
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedItem, isNotNull);
        expect(uploadedItem!.key, equals('confidential_document.txt'));
        expect(
          uploadedItem!.dataMap,
          equals('autonomi://{"key":"confidential_document.txt"}'),
        );
        expect(uploadedItem!.batchOffset, equals(BigInt.from(128)));
        expect(session.listObjects().length, equals(1));
        expect(
          session.listObjects().first.dataMap,
          equals('autonomi://{"key":"confidential_document.txt"}'),
        );

        final downloaded = await tester.runAsync(
          () =>
              session.downloadObjectToPayload(key: 'confidential_document.txt'),
        );
        addTearDown(() => downloaded?.dispose());
        expect(
          String.fromCharCodes(downloaded!.intoBytes()),
          equals(
            'This is plaintext company data that must never be sent in the clear.',
          ),
        );
      },
    );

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

      // Seed an existing committed object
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

      // Upsert a batch of 32 items (overwriting folder/a.txt with spooled 200B + 31 new files of 10B each)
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
      // 200 + 31 * 10 = 510 local bytes -> 500 baseline + 510 = 1010 usedBytes
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(1010)));
      // folder/a.txt (spooled) + 15 even i in 1..31 (2,4,...,30) = 16 pending
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(16)));

      // Cross-bucket batch insertion into secondary-bucket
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

        // Entering only slashes should be ignored and keep dialog open
        await tester.enterText(find.byKey(AppKeys.inputNewFolderName), '///');
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedFolder, isNull);

        // Entering '/docs/' normalizes to 'parent/docs/'
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          '  /docs/  ',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedFolder, equals('parent/docs/'));
      },
    );

    testWidgets(
      'UploadDialog rejects encryption and random generation when vault passphrase is empty',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(passphrase: '   '),
        );
        addTearDown(session.dispose);
        ObjectMetadata? uploadedItem;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // 1. Tapping Encrypt in Rust without a passphrase surfaces snackbar_encryption_error
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.snackbarEncryptionError), findsOneWidget);
        expect(
          find.textContaining(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNull,
        );

        // 2. Tapping Generate 4KB Binary without a passphrase also surfaces snackbar_encryption_error
        final genBtn = find.byKey(AppKeys.btnGenerateRandom);
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.snackbarEncryptionError), findsOneWidget);
        expect(
          find.textContaining(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ),
          findsOneWidget,
        );
        expect(uploadedItem, isNull);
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

      final modelsSource = File('lib/src/models/folder_transfer_models.dart')
          .readAsStringSync();
      expect(modelsSource, isNot(contains('final String passphrase')));
      final uploadStudioDir = Directory('lib/src/views/upload_studio');
      expect(uploadStudioDir.existsSync(), isTrue);
      final uploadStudioModuleFiles = uploadStudioDir
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(uploadStudioModuleFiles.length, greaterThanOrEqualTo(3));
      for (final file in [
        File('lib/src/views/upload_dialog.dart'),
        ...uploadStudioModuleFiles,
      ]) {
        final dialogSource = file.readAsStringSync();
        expect(
          dialogSource,
          isNot(contains('final String? passphrase')),
          reason: '${file.path} must not store nullable cleartext passphrase',
        );
        expect(
          dialogSource,
          isNot(contains('final String passphrase')),
          reason: '${file.path} must not store cleartext passphrase',
        );
      }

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
      // Parent buffer is zeroized only after all 4 workers were spawned with their own copies
      expect(derivedVaultKey.every((b) => b == 0), isTrue);

      // Every file across all 4 workers (i % 4 == 0, 1, 2, 3) must decrypt with parentSession's vault key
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

      // Verify S3NomiSession.withDerivedKey and setDerivedKey reject an all-zero 32-byte key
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

      // Launch unawaited on the current isolate (matching folder_transfer_workers_io.dart fallback)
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
      // Entry point zeroizes inProcessArgs.derivedKey in its own finally block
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
      'UploadDialog preserves valid leading/trailing spaces in local file paths and StorageExplorerView refreshes fastMode on session swap',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_spaced_local_path_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final spacedFile = File('${tempDir.path}/ spaced_local.txt ');
        const spacedContent =
            'Local file with valid leading and trailing spaces in filename!';
        spacedFile.writeAsStringSync(spacedContent);

        final sessionA = S3NomiSession(
          config: mockServer.config(passphrase: 'SpacedLocalPass!2026'),
        );
        addTearDown(sessionA.dispose);
        sessionA.setFastMode(enabled: true);

        ObjectMetadata? uploadedSpaced;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'spaced_dir',
                session: sessionA,
                onUploaded: (item) => uploadedSpaced = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          spacedFile.path,
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        expect(find.text('spaced_dir/ spaced_local.txt '), findsOneWidget);
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedSpaced, isNotNull);
        expect(uploadedSpaced!.key, equals('spaced_dir/ spaced_local.txt '));
        expect(
          uploadedSpaced!.sizeBytes.toInt(),
          equals(spacedContent.length + 48),
        );

        // Verify StorageExplorerView.didUpdateWidget detects session swap even when bucket name matches
        final sessionB = S3NomiSession(
          config: mockServer.config(
            passphrase: 'SecondSessionPass!2026',
            reset: false,
          ),
        );
        addTearDown(sessionB.dispose);
        sessionB.setFastMode(enabled: false);

        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('explorer_session_swap_app'),
            home: Scaffold(
              body: StorageExplorerView(
                session: sessionA,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<FilterChip>(find.byKey(AppKeys.btnToggleFastMode))
              .selected,
          isTrue,
        );

        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('explorer_session_swap_app'),
            home: Scaffold(
              body: StorageExplorerView(
                session: sessionB,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<FilterChip>(find.byKey(AppKeys.btnToggleFastMode))
              .selected,
          isFalse,
        );
      },
    );

    testWidgets(
      'UploadDialog one-click Commit Upload encrypts unencrypted high-entropy loaded file on first click, rejects trailing-slash/canary keys, and scales cleanly at 2.0x (29.7, 29.42, 29.43, 29.45)',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_29_7_regression_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        // 1. Write a 4 KiB unencrypted high-entropy binary file (`_isEntropyValid == true`, `_isEncrypted == false`)
        final rawSample = S3NomiPayload.randomBytes(len: BigInt.from(4096));
        final rawHighEntropyBytes = Uint8List.fromList(rawSample.intoBytes());
        // Ensure first 4 bytes are NOT `S3N\x03` so we know it starts unencrypted without a v3 header
        rawHighEntropyBytes[0] = 0xDE;
        rawHighEntropyBytes[1] = 0xAD;
        rawHighEntropyBytes[2] = 0xBE;
        rawHighEntropyBytes[3] = 0xEF;
        final highEntropyFile = File(
          '${tempDir.path}/unencrypted_high_entropy.bin',
        );
        highEntropyFile.writeAsBytesSync(rawHighEntropyBytes, flush: true);

        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'OneClickHighEntropyPass!2026'),
        );
        addTearDown(session.dispose);
        session.setFastMode(enabled: false);

        final uploadedItems = <ObjectMetadata>[];
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'vault/bin',
                session: session,
                onUploaded: uploadedItems.add,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Load the high-entropy unencrypted local file (do NOT click `btn_encrypt`!)
        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          highEntropyFile.path,
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // Entropy is already compliant before clicking Encrypt in Rust, so Commit Upload is enabled
        expect(find.byKey(AppKeys.entropySuccessBadge), findsOneWidget);
        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        expect(tester.widget<ElevatedButton>(submitBtn).onPressed, isNotNull);

        final preEncryptHash = tester
            .widget<Text>(find.byKey(AppKeys.textBlake3Hash))
            .data!;

        // 29.43: Trailing-slash key (`vault/bin/`) and reserved `.s3nomi-vault-canary.v3` must be
        // rejected BEFORE encrypting `_payload` in place or silently uploading a 0-byte folder marker.
        for (final badFileKey in const [
          'vault/bin/',
          '.s3nomi-vault-canary.v3',
          '/.s3nomi-vault-canary.v3',
        ]) {
          await tester.enterText(
            find.byKey(AppKeys.inputObjectName),
            badFileKey,
          );
          await tester.ensureVisible(submitBtn);
          await tester.tap(submitBtn);
          await tester.pumpAndSettle();

          expect(
            find.byKey(AppKeys.snackbarInvalidObjectKey),
            findsOneWidget,
            reason:
                'Expected "$badFileKey" to be rejected as invalid file object key in UploadDialog',
          );
          expect(uploadedItems, isEmpty);
          // `_payload` must remain unmutated (unencrypted) when key validation fails
          expect(
            tester.widget<Text>(find.byKey(AppKeys.textBlake3Hash)).data,
            equals(preEncryptHash),
          );
          ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
              .clearSnackBars();
          await tester.pumpAndSettle();
        }

        // 29.7: Restore valid object key and click Commit Upload ONCE (without clicking Encrypt in Rust).
        // Must await `_performEncryptInPlace()` and upload the 4096 + 48 byte v3 envelope on the first click!
        await tester.enterText(
          find.byKey(AppKeys.inputObjectName),
          'vault/bin/unencrypted_high_entropy.bin',
        );
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(
          uploadedItems.length,
          equals(1),
          reason: 'Single click on btn_submit_upload must await in-place encryption and complete upload',
        );
        expect(
          uploadedItems.single.key,
          equals('vault/bin/unencrypted_high_entropy.bin'),
        );
        expect(
          uploadedItems.single.sizeBytes.toInt(),
          equals(rawHighEntropyBytes.length + 48),
        );

        // Round-trip download & decrypt must yield the exact original 4096 bytes
        final roundTripPayload = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: 'vault/bin/unencrypted_high_entropy.bin',
            bucket: 'test-bucket',
          ),
        );
        try {
          expect(roundTripPayload!.intoBytes(), equals(rawHighEntropyBytes));
        } finally {
          if (roundTripPayload != null && !roundTripPayload.isDisposed) {
            roundTripPayload.dispose();
          }
        }

        // 29.42: Closing/disposing UploadDialog mid-flight while `btn_encrypt` microtask is pending
        // must cleanly dispose `_payload` without throwing `StateError: Trying to use a disposed RustAutoOpaque`.
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('unmount_mid_encrypt_app'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('unmount_mid_encrypt_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        // Immediately unmount UploadDialog before pumping microtasks/frames
        await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        // 29.45: Narrow 375dp mobile viewport at 2.0x WCAG AAA text scaling in both EN and ES
        // must render UploadDialog with zero RenderFlex overflow exceptions.
        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        for (final locale in const [Locale('en'), Locale('es')]) {
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('scale_2x_${locale.languageCode}'),
              locale: locale,
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              builder: (ctx, child) => MediaQuery(
                data: MediaQuery.of(ctx)
                    .copyWith(textScaler: const TextScaler.linear(2.0)),
                child: child!,
              ),
              home: Scaffold(
                body: UploadDialog(
                  bucket: 'test-bucket',
                  session: session,
                  onUploaded: (_) {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'UploadDialog must not overflow at 375dp width under 2.0x text scale (${locale.languageCode})',
          );
        }
      },
    );

    testWidgets(
      'StorageExplorerView folder picker upload executes a single gateway sync on completion instead of duplicate back-to-back syncs (29.44)',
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

        int listBucketsCount = 0;
        final storedObjects = <String, Uint8List>{};
        late HttpServer server;
        await tester.runAsync(() async {
          server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          server.listen((HttpRequest req) async {
            final path = req.uri.path;
            if (req.method == 'GET' && path == '/') {
              listBucketsCount++;
              req.response
                ..statusCode = 200
                ..headers.set('x-s3nomi-tenant-id', 'sync-tenant')
                ..write(
                  '<?xml version="1.0" encoding="UTF-8"?>'
                  '<ListAllMyBucketsResult>'
                  '<Owner><ID>sync-tenant</ID></Owner>'
                  '<Buckets><Bucket><Name>sync-bucket</Name></Bucket></Buckets>'
                  '</ListAllMyBucketsResult>',
                );
              await req.response.close();
              return;
            }
            if (req.method == 'GET' && path == '/metrics') {
              req.response
                ..statusCode = 200
                ..write(
                  's3nomi_spool_max_bytes 10737418240\ns3nomi_spool_used_bytes 0\n',
                );
              await req.response.close();
              return;
            }
            if (req.method == 'GET' &&
                path == '/_s3nomi/manifest/sync-bucket') {
              req.response
                ..statusCode = 200
                ..headers.contentType = ContentType.json
                ..write('[]');
              await req.response.close();
              return;
            }
            if (req.method == 'GET' && path == '/sync-bucket') {
              final contentsXml = storedObjects.entries
                  .map(
                    (e) =>
                        '<Contents><Key>${e.key}</Key><Size>${e.value.length}</Size>'
                        '<LastModified>2026-11-21T00:00:00Z</LastModified>'
                        '<ETag>"etag"</ETag></Contents>',
                  )
                  .join();
              req.response
                ..statusCode = 200
                ..write(
                  '<?xml version="1.0" encoding="UTF-8"?>'
                  '<ListBucketResult><Name>sync-bucket</Name><IsTruncated>false</IsTruncated>'
                  '$contentsXml</ListBucketResult>',
                );
              await req.response.close();
              return;
            }
            final key = req.uri.pathSegments.skip(1).join('/');
            if (req.method == 'PUT') {
              final builder = BytesBuilder(copy: false);
              await for (final chunk in req) {
                builder.add(chunk);
              }
              storedObjects[key] = builder.takeBytes();
              req.response
                ..statusCode = 200
                ..headers.set('etag', '"etag-$key"');
              await req.response.close();
              return;
            }
            req.response.statusCode = 404;
            await req.response.close();
          });
        });
        addTearDown(() async {
          await tester.runAsync(() => server.close(force: true));
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'sync-tenant',
            bucket: 'sync-bucket',
            accessKey: 'AKIA_SYNC',
            secretKey: 'SECRET_SYNC',
            passphrase: 'SingleSyncFolderPass!2026',
          ),
        );
        addTearDown(session.dispose);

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

        // Reset counter after initial mount sync
        listBucketsCount = 0;

        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnPickFolder));
        await tester.pumpAndSettleAsync();

        expect(storedObjects.containsKey('picked_pkg/doc1.txt'), isTrue);
        expect(storedObjects.containsKey('picked_pkg/doc2.txt'), isTrue);
        expect(
          listBucketsCount,
          equals(1),
          reason: 'Picking and uploading a folder must execute exactly 1 post-upload gateway sync (not 2 back-to-back syncs)',
        );
      },
    );

    testWidgets(
      'UploadDialog Browse File button handles cancel, pre-read 64 MiB cap, pathless stream files, keyboard Enter, and mid-pick unmount cleanly (29.23, 29.67)',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_29_23_browse_',
        );
        final prevPicker = FilePickerPlatform.instance;
        final fakePicker = _StubFilePickerPlatform();
        FilePickerPlatform.instance = fakePicker;
        addTearDown(() {
          FilePickerPlatform.instance = prevPicker;
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'BrowseStudioPass!2026'),
        );
        addTearDown(session.dispose);
        session.setFastMode(enabled: false);

        final uploaded = <ObjectMetadata>[];
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'studio/picks',
                session: session,
                onUploaded: uploaded.add,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final browseBtn = find.byKey(AppKeys.btnBrowseLocalFile);
        expect(browseBtn, findsOneWidget);
        final browseSize = tester.getSize(browseBtn);
        expect(browseSize.width, greaterThanOrEqualTo(48.0));
        expect(browseSize.height, greaterThanOrEqualTo(48.0));

        // 1. User cancels file picker (`pickFile` returns null) -> clean no-op without error snackbar
        fakePicker.onPickFile = () async => null;
        await tester.tap(browseBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsNothing);
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsNothing);

        // 2. Oversized file (`64 MiB + 1` reported via lengthSync) must be rejected BEFORE reading any bytes
        final maxCap = S3NomiPayload.maxBufferBytes().toInt();
        expect(maxCap, equals(64 * 1024 * 1024));
        int forbiddenReads = 0;
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'huge_dataset.parquet',
          uri: Uri.parse('content://provider/huge_dataset.parquet'),
          syncLength: maxCap + 1,
          onReadTriggered: () => forbiddenReads++,
        );
        await tester.tap(browseBtn);
        await tester.pumpAndSettle();
        expect(
          forbiddenReads,
          equals(0),
          reason: '64 MiB cap must reject before reading bytes',
        );
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);
        expect(find.textContaining('64 MB'), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // 3. Pathless stream with unknown `length()` (`null`) that streams > 64 MiB must stop at `maxCap + 1`
        int emittedChunks = 0;
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'unbounded_stream.bin',
          uri: Uri.parse('content://provider/unbounded_stream.bin'),
          syncLength: null,
          asyncLength: null,
          streamFactory: () async* {
            final oneMib = Uint8List(1024 * 1024);
            for (int i = 0; i < 80; i++) {
              emittedChunks++;
              yield oneMib;
            }
          },
        );
        await tester.tap(browseBtn);
        await tester.pumpAndSettle();
        expect(
          emittedChunks,
          equals(65),
          reason: 'Bounded stream reader must stop immediately once > 64 MiB is observed',
        );
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // 4. Native filesystem file picked via Browse File + Enter (`onSubmitted`) reload
        final nativePickedBytes = Uint8List.fromList(
          utf8.encode(
            'Native picked Payload Studio contents — verified roundtrip!',
          ),
        );
        final nativePickedFile = File('${tempDir.path}/native_picked.txt')
          ..writeAsBytesSync(nativePickedBytes, flush: true);
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'native_picked.txt',
          uri: Uri.file(nativePickedFile.path),
          syncLength: nativePickedBytes.length,
        );
        await tester.tap(browseBtn);
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputLocalFilePath))
              .controller!
              .text,
          equals(nativePickedFile.path),
        );
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputObjectName))
              .controller!
              .text,
          equals('studio/picks/native_picked.txt'),
        );

        // Press keyboard Enter (`testTextInput.receiveAction(TextInputAction.done)`) inside `input_local_file_path`
        await tester.tap(find.byKey(AppKeys.inputLocalFilePath));
        await tester.pump();
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // 5. Pathless stream-only `PlatformFile` (`path == null`, e.g. virtual cloud provider) loads, encrypts, and uploads
        final streamPickedBytes = Uint8List.fromList(
          utf8.encode('Stream-only picked Payload Studio secret bytes!'),
        );
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'cloud_secret.txt',
          uri: Uri.parse('content://cloud.provider/doc/99'),
          syncLength: streamPickedBytes.length,
          streamFactory: () => Stream<Uint8List>.fromIterable(<Uint8List>[
            Uint8List.sublistView(streamPickedBytes, 0, 15),
            Uint8List.sublistView(streamPickedBytes, 15),
          ]),
        );
        await tester.tap(browseBtn);
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputLocalFilePath))
              .controller!
              .text,
          equals('cloud_secret.txt'),
        );
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputObjectName))
              .controller!
              .text,
          equals('studio/picks/cloud_secret.txt'),
        );

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploaded.length, equals(1));
        expect(uploaded.single.key, equals('studio/picks/cloud_secret.txt'));
        final rtPayload = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: 'studio/picks/cloud_secret.txt',
            bucket: 'test-bucket',
          ),
        );
        try {
          expect(rtPayload!.intoBytes(), equals(streamPickedBytes));
        } finally {
          if (rtPayload != null && !rtPayload.isDisposed) {
            rtPayload.dispose();
          }
        }

        // 6. Unmounting UploadDialog while `FilePicker.pickFile()` is still pending must dispose cleanly
        final pendingPick = Completer<PlatformFile?>();
        fakePicker.onPickFile = () => pendingPick.future;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('unmount_mid_pick_app'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnBrowseLocalFile));
        await tester.pump();
        // Unmount while picker dialog is open, then complete picker
        await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
        pendingPick.complete(
          _StubPlatformFile(
            name: 'late_pick.txt',
            uri: Uri.file(nativePickedFile.path),
            syncLength: nativePickedBytes.length,
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      },
    );
  });
}

class _StubFilePickerPlatform extends FilePickerPlatform {
  Future<PlatformFile?> Function()? onPickFile;

  @override
  Future<PlatformFile?> pickFile({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    final handler = onPickFile;
    if (handler != null) {
      return await handler();
    }
    return null;
  }
}

final class _StubPlatformFile extends PlatformFile {
  @override
  final String name;
  @override
  final Uri uri;
  final int? syncLength;
  final int? asyncLength;
  final Stream<Uint8List> Function()? streamFactory;
  final void Function()? onReadTriggered;

  _StubPlatformFile({
    required this.name,
    required this.uri,
    this.syncLength,
    int? asyncLength,
    this.streamFactory,
    this.onReadTriggered,
  }) : asyncLength = asyncLength ?? syncLength;

  @override
  XFile get xFile => XFile(uri.toString(), name: name);

  @override
  int? lengthSync() => syncLength;

  @override
  Future<int?> length() async => asyncLength;

  @override
  Future<Uint8List> readAsBytes() async {
    onReadTriggered?.call();
    final builder = BytesBuilder(copy: false);
    await for (final chunk in readAsByteStream()) {
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  @override
  Stream<Uint8List> readAsByteStream() {
    onReadTriggered?.call();
    final factory = streamFactory;
    if (factory != null) {
      return factory();
    }
    throw StateError('Unexpected stream read on _StubPlatformFile($name)');
  }
}
