import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';
import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';

/// Lightweight mock S3 server spawned in an independent Isolate.
/// Running in an isolated thread prevents deadlocks with Rust FFI synchronous blocking HTTP calls.
class MockS3TimeoutServer {
  final SendPort commandPort;
  final int port;
  final Isolate isolate;

  MockS3TimeoutServer({
    required this.commandPort,
    required this.port,
    required this.isolate,
  });

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3TimeoutServer> start() async {
    final initPort = ReceivePort();
    final isolate = await Isolate.spawn(_runServerIsolate, initPort.sendPort);
    final initData = await initPort.first as List;
    final port = initData[0] as int;
    final cmdPort = initData[1] as SendPort;
    return MockS3TimeoutServer(
      commandPort: cmdPort,
      port: port,
      isolate: isolate,
    );
  }

  void setMode({required bool timeout}) {
    commandPort.send(timeout ? 'mode_timeout' : 'mode_success');
  }

  Future<void> stop() async {
    commandPort.send('stop');
    isolate.kill(priority: Isolate.immediate);
  }
}

void _runServerIsolate(SendPort sendPort) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final cmdPort = ReceivePort();
  sendPort.send([server.port, cmdPort.sendPort]);

  bool returnTimeout = true;
  int reqCount = 0;
  final spooledSyncKeys = <String>{};

  cmdPort.listen((msg) {
    if (msg == 'stop') {
      server.close(force: true);
    } else if (msg == 'mode_timeout') {
      returnTimeout = true;
      spooledSyncKeys.clear();
    } else if (msg == 'mode_success') {
      returnTimeout = false;
    }
  });

  await for (final request in server) {
    final method = request.method;
    final path = request.uri.path;
    reqCount++;

    // 1. Health check /metrics for S3nomi
    if (path == '/metrics') {
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType.text
        ..write(
          's3nomi_spool_max_bytes 53687091200\n'
          's3nomi_spool_used_bytes 1048576\n'
          's3nomi_pending_uploads ${spooledSyncKeys.length}\n'
          's3nomi_tenant_used_bytes{tenant="driver-tenant"} 1048576\n'
          's3nomi_tenant_quota_bytes{tenant="driver-tenant"} 53687091200\n'
          's3nomi_tenant_monthly_used_bytes{tenant="driver-tenant"} 1048576\n'
          's3nomi_tenant_monthly_quota_bytes{tenant="driver-tenant"} 107374182400\n',
        );
      await request.response.close();
      continue;
    }

    // 2. S3 ListBuckets
    if (method == 'GET' && (path == '/' || path == '')) {
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType('application', 'xml')
        ..write('''<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket>
      <Name>driver-bucket</Name>
      <CreationDate>2026-10-11T00:00:00.000Z</CreationDate>
    </Bucket>
  </Buckets>
</ListAllMyBucketsResult>''');
      await request.response.close();
      continue;
    }

    // 3. S3nomi Bucket Manifest GET /_s3nomi/manifest/driver-bucket
    if (method == 'GET' && path == '/_s3nomi/manifest/driver-bucket') {
      final entries = spooledSyncKeys
          .map(
            (k) => {
              'key': k,
              'size': 128,
              'etag': 'spooled-etag',
              'datamap': returnTimeout ? '' : 'mock-datamap/driver-bucket/$k',
              'datamap_json': returnTimeout ? null : {'chunks': [k]},
              'batch_offset': returnTimeout ? 0 : 64,
              'file_length': 1024,
              'created_at': '2026-10-11 00:00:00',
            },
          )
          .toList();
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType.json
        ..write(jsonEncode(entries));
      await request.response.close();
      continue;
    }

    // 4. S3 ListObjectsV2
    if (method == 'GET' && path.startsWith('/driver-bucket')) {
      final contentsXml = spooledSyncKeys
          .map(
            (k) =>
                '  <Contents><Key>$k</Key><Size>128</Size><ETag>"spooled-etag"</ETag></Contents>',
          )
          .join('\n');
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType('application', 'xml')
        ..write('''<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>driver-bucket</Name>
  <Prefix></Prefix>
  <KeyCount>${spooledSyncKeys.length}</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
$contentsXml
</ListBucketResult>''');
      await request.response.close();
      continue;
    }

    // 4. S3 PUT /driver-bucket/...
    if (method == 'PUT') {
      final isSyncHeader = request.headers.value('x-s3nomi-sync') == 'true';
      final key = path.startsWith('/driver-bucket/')
          ? Uri.decodeComponent(path.substring('/driver-bucket/'.length))
          : '';
      if (isSyncHeader && key.isNotEmpty) {
        spooledSyncKeys.add(key);
      }
      if (returnTimeout) {
        request.response
          ..statusCode = HttpStatus.badRequest
          ..headers.contentType = ContentType('application', 'xml')
          ..headers.add('x-amz-request-id', 'tx-autonomi-timeout-$reqCount')
          ..headers.set(HttpHeaders.connectionHeader, 'close')
          ..write('''<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>RequestTimeout</Code>
  <Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message>
  <Resource>$path</Resource>
  <RequestId>tx-autonomi-timeout-$reqCount</RequestId>
</Error>''');
        await request.response.close();
      } else {
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.add('etag', '"mock-etag-hash-$reqCount"')
          ..headers.add('x-amz-meta-datamap', 'autonomi://mock-datamap/driver-bucket/$reqCount')
          ..headers.add('x-amz-meta-batch-offset', '0')
          ..headers.add('x-amz-meta-file-length', '1024')
          ..headers.set(HttpHeaders.connectionHeader, 'close');
        await request.response.close();
      }
      continue;
    }

    // 5. S3 HEAD /driver-bucket/...
    if (method == 'HEAD') {
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.add('etag', '"mock-etag-head-$reqCount"');
      if (!returnTimeout) {
        request.response
          ..headers.add('x-amz-meta-datamap', 'autonomi://mock-datamap$path')
          ..headers.add('x-amz-meta-batch-offset', '64')
          ..headers.add('x-amz-meta-file-length', '1024');
      }
      await request.response.close();
      continue;
    }

    request.response
      ..statusCode = HttpStatus.ok
      ..write('OK');
    await request.response.close();
  }
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  late MockS3TimeoutServer mockServer;
  late Directory noStdHttpDir;

  setUpAll(() async {
    await RustLib.init();
    mockServer = await MockS3TimeoutServer.start();

    // Check NO_STD_HTTP_DIR environment override or prepare synthetic no-std-http directory
    final envDir = Platform.environment['NO_STD_HTTP_DIR'];
    final candidate = (envDir != null && envDir.isNotEmpty)
        ? Directory(envDir)
        : Directory('${Directory.systemTemp.path}/no-std-http');
    if (envDir != null && envDir.isNotEmpty && candidate.existsSync()) {
      noStdHttpDir = candidate;
    } else {
      noStdHttpDir = Directory('${Directory.systemTemp.path}/no-std-http')..createSync(recursive: true);
      File('${noStdHttpDir.path}/Cargo.toml').writeAsStringSync('[package]\nname = "no-std-http"\nversion = "0.1.0"\n');
      File('${noStdHttpDir.path}/Cargo.lock').writeAsStringSync('# Lockfile\n');
      final srcDir = Directory('${noStdHttpDir.path}/src')..createSync(recursive: true);
      File('${srcDir.path}/lib.rs').writeAsStringSync('//! no-std-http core\n');
    }
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Folder Upload RequestTimeout Driver Tests (no-std-http)', () {
    test('1. Pure-Rust S3 upload of no-std-http catches and surfaces Bad Request RequestTimeout error', () async {
      mockServer.setMode(timeout: true);

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'driver-tenant',
          bucket: 'driver-bucket',
          accessKey: 'AKIA_DRIVER_TEST_KEY',
          secretKey: 'SECRET_DRIVER_TEST_KEY_S3NOMI',
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );

      final testFile = File('${noStdHttpDir.path}/Cargo.toml');
      expect(testFile.existsSync(), isTrue, reason: 'no-std-http/Cargo.toml must exist');

      final rawBytes = testFile.readAsBytesSync();
      expect(rawBytes, isNotEmpty);

      // Verify S3nomi HTTP 400 Bad Request: RequestTimeout is raised
      await expectLater(
        () => session.uploadObject(
          key: 'no-std-http/Cargo.toml',
          rawBytes: rawBytes,
        ),
        throwsA(
          predicate((e) {
            final msg = e.toString();
            return msg.contains('400') &&
                msg.contains('Bad Request') &&
                msg.contains('RequestTimeout') &&
                msg.contains('timed out waiting for decentralized Autonomi commit');
          }),
        ),
      );

      // Verify that after catching the timeout error, the session remains completely stable
      expect(session.currentBucket(), equals('driver-bucket'));
      expect(session.listBuckets(), contains('driver-bucket'));
    });

    testWidgets('2. UI Driver Walkthrough: Dropping no-std-http surfaces timeout error SnackBar without freezing UI', (tester) async {
      mockServer.setMode(timeout: true);

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      // Step 1: Connect to Mock S3 Timeout Endpoint
      expect(find.byKey(const Key('view_connection')), findsOneWidget);
      await tester.enterText(find.byKey(const Key('input_endpoint')), mockServer.endpoint);
      await tester.enterText(find.byKey(const Key('input_tenant')), 'driver-tenant');
      await tester.enterText(find.byKey(const Key('input_bucket')), 'driver-bucket');
      await tester.enterText(find.byKey(const Key('input_access_key')), 'AKIA_DRIVER_TEST_KEY');
      await tester.enterText(find.byKey(const Key('input_secret_key')), 'SECRET_DRIVER_TEST_KEY_S3NOMI');
      await tester.enterText(find.byKey(const Key('input_passphrase')), 'MasterVaultPassphrase!2026');
      await tester.pumpAndSettle();

      final connectBtn = find.byKey(const Key('btn_connect'));
      await tester.ensureVisible(connectBtn);
      await tester.tap(connectBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      // Step 2: Storage Explorer View is active
      expect(find.byKey(const Key('view_storage_explorer')), findsOneWidget);
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // Step 3: Trigger folder drop of no-std-http on DropTarget
      final dropTargetFinder = find.byType(DropTarget);
      expect(dropTargetFinder, findsOneWidget);

      final dropTarget = tester.widget<DropTarget>(dropTargetFinder);
      expect(dropTarget.onDragDone, isNotNull);

      // Simulate dropping the no-std-http directory
      dropTarget.onDragDone!(
        DropDoneDetails(
          files: [DropItemDirectory(noStdHttpDir.path, const [])],
          localPosition: const Offset(200, 200),
          globalPosition: const Offset(200, 200),
        ),
      );

      // Step 4: Advance timer and frames during recursive upload
      // S3nomi returns 400 Bad Request: RequestTimeout for PUT
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 350));
      await tester.pump(const Duration(milliseconds: 500));
      await tester.pumpAndSettle();

      // Step 5: Verify the timeout error was surfaced to the user in a red SnackBar
      final errorSnackBarFinder = find.byKey(const Key('snackbar_drop_error'));
      expect(errorSnackBarFinder, findsOneWidget);
      expect(find.textContaining('Upload failed:'), findsOneWidget);
      expect(find.textContaining('400 Bad Request'), findsOneWidget);
      expect(find.textContaining('RequestTimeout'), findsOneWidget);

      // Step 6: Verify the uploading progress indicator is cleanly removed (no lingering / pulsing tiles)
      expect(find.byKey(const Key('tile_uploading_folder_no-std-http/')), findsNothing);

      // Step 7: Verify zero unhandled exceptions and full UI responsiveness
      expect(tester.takeException(), isNull);

      // Able to tap and interact with other controls (e.g. New Folder button)
      final newFolderBtn = find.byKey(const Key('btn_new_folder'));
      expect(newFolderBtn, findsOneWidget);
      await tester.tap(newFolderBtn);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('input_new_folder_name')), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
    });

    test('3. UI Recovery: Upload succeeds after switching from timeout mode to normal mode', () async {
      mockServer.setMode(timeout: false);

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'driver-tenant',
          bucket: 'driver-bucket',
          accessKey: 'AKIA_DRIVER_TEST_KEY',
          secretKey: 'SECRET_DRIVER_TEST_KEY_S3NOMI',
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );

      final meta = await session.uploadObject(
        key: 'no-std-http/Cargo.toml',
        rawBytes: Uint8List.fromList(utf8.encode('[package]\nname = "no-std-http"\n')),
      );

      expect(meta.key, equals('no-std-http/Cargo.toml'));
      expect(meta.dataMap, startsWith('autonomi://mock-datamap/'));
      expect(session.listObjects().any((o) => o.key == 'no-std-http/Cargo.toml'), isTrue);
    });

    test('4. Sync Mode (x-s3nomi-sync: true) upload downgrades RequestTimeout to spooled and resolves via polling', () async {
      mockServer.setMode(timeout: true);

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'driver-tenant',
          bucket: 'driver-bucket',
          accessKey: 'AKIA_DRIVER_TEST_KEY',
          secretKey: 'SECRET_DRIVER_TEST_KEY_S3NOMI',
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      session.setFastMode(enabled: false);

      final spooledMeta = await session.uploadObject(
        key: 'no-std-http/Cargo.toml',
        rawBytes: Uint8List.fromList(utf8.encode('[package]\nname = "no-std-http"\n')),
      );
      expect(spooledMeta.key, equals('no-std-http/Cargo.toml'));
      expect(spooledMeta.dataMap, equals('spooled'));
      expect(session.listObjects().single.dataMap, equals('spooled'));

      // Simulate background Autonomi batcher finishing commit
      mockServer.setMode(timeout: false);
      final updates = await session.fetchPendingDatamaps();
      expect(updates, isNotEmpty);
      final applied = session.applyDatamapUpdates(updates: updates);
      expect(applied, equals(BigInt.one));
      expect(session.listObjects().single.dataMap, startsWith('autonomi://mock-datamap/'));
    });

    testWidgets(
      '5. UI Driver Walkthrough (Sync Mode): Dropping no-std-http under RequestTimeout spools files and confirms datamaps on refresh',
      (tester) async {
        mockServer.setMode(timeout: true);

        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'driver-tenant',
            bucket: 'driver-bucket',
            accessKey: 'AKIA_DRIVER_TEST_KEY',
            secretKey: 'SECRET_DRIVER_TEST_KEY_S3NOMI',
            passphrase: 'MasterVaultPassphrase!2026',
          ),
        );
        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('nav_explorer')));
        await tester.pumpAndSettle();

        // Switch from Fast Mode to Sync Mode
        expect(session.isFastMode(), isTrue);
        await tester.tap(find.byKey(const Key('btn_toggle_fast_mode')));
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isFalse);
        expect(find.text('Sync Mode'), findsOneWidget);

        // Drop no-std-http directory while mock server returns RequestTimeout
        final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [DropItemDirectory(noStdHttpDir.path, const [])],
            localPosition: const Offset(200, 200),
            globalPosition: const Offset(200, 200),
          ),
        );

        await tester.pump();
        await tester.pump(const Duration(milliseconds: 350));
        await tester.pump(const Duration(milliseconds: 500));
        await tester.pumpAndSettle();

        // Upload succeeds with spooled objects instead of failing
        expect(find.byKey(const Key('snackbar_drop_success')), findsOneWidget);
        expect(find.byKey(const Key('snackbar_drop_error')), findsNothing);
        expect(session.listObjects(), isNotEmpty);
        expect(session.listObjects().every((o) => o.dataMap == 'spooled'), isTrue);

        // Navigate into no-std-http/ and verify On Disk (Spooled) badges are shown
        await tester.tap(find.byKey(const Key('tile_folder_0')));
        await tester.pumpAndSettle();
        expect(find.text('On Disk (Spooled)'), findsWidgets);

        // Switch mock server to committed state and tap refresh button
        mockServer.setMode(timeout: false);
        await tester.tap(find.byKey(const Key('btn_refresh_objects')));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.text('On Disk (Spooled)'), findsNothing);
        expect(
          session.listObjects().every((o) => o.dataMap.startsWith('autonomi://mock-datamap/')),
          isTrue,
        );
      },
    );
  });
}
