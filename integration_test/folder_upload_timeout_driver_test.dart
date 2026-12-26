import 'dart:convert';
import 'dart:typed_data';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';

import 'test_helpers/mock_s3_timeout_server.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

Future<void> _expandAdvancedManualEntry(WidgetTester tester) async {
  if (find.byKey(AppKeys.btnConnect).evaluate().isEmpty) {
    await tester.ensureVisible(
      find.byKey(AppKeys.btnToggleAdvancedManualEntry),
    );
    await tester.tap(find.byKey(AppKeys.btnToggleAdvancedManualEntry));
    await tester.pumpAndSettle();
  }
}

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;

  late MockS3TimeoutServer mockServer;
  late String noStdHttpDirPath;

  setUpAll(() async {
    await RustLib.init();
    mockServer = await MockS3TimeoutServer.start();
    noStdHttpDirPath = MockS3TimeoutServer.prepareNoStdHttpDir();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Folder Upload RequestTimeout Driver Tests (no-std-http)', () {
    test('Pure-Rust S3 upload of no-std-http catches and surfaces Bad Request RequestTimeout error', () async {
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

      final testFilePath = '$noStdHttpDirPath/Cargo.toml';
      expect(
        localFileExistsSync(testFilePath),
        isTrue,
        reason: 'no-std-http/Cargo.toml must exist',
      );

      final rawBytes = readLocalFileBytesSync(testFilePath);
      expect(rawBytes, isNotEmpty);

      // Verify s3nomi HTTP 400 Bad Request: RequestTimeout is raised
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
                msg.contains(
                  'timed out waiting for decentralized Autonomi commit',
                );
          }),
        ),
      );

      // Verify that after catching the timeout error, the session remains completely stable
      expect(session.currentBucket(), equals('driver-bucket'));
      expect(session.listBuckets(), contains('driver-bucket'));
    });

    testWidgets(
      'UI Driver Walkthrough: Dropping no-std-http surfaces timeout error SnackBar without freezing UI',
      (tester) async {
        await binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() async {
          await binding.setSurfaceSize(null);
        });
        mockServer.setMode(timeout: true);

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettle();

        // Step 1: Connect to Mock S3 Timeout Endpoint
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        await _expandAdvancedManualEntry(tester);
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputTenant),
          'driver-tenant',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'driver-bucket',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_DRIVER_TEST_KEY',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_DRIVER_TEST_KEY_S3NOMI',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'MasterVaultPassphrase!2026',
        );
        await tester.pumpAndSettle();

        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        if (find.byKey(AppKeys.inputConfirmPassphrase).evaluate().isNotEmpty) {
          await tester.enterText(
            find.byKey(AppKeys.inputConfirmPassphrase),
            'MasterVaultPassphrase!2026',
          );
          await tester.ensureVisible(connectBtn);
          await tester.tap(connectBtn);
          await tester.pump(const Duration(milliseconds: 300));
          await tester.pumpAndSettle();
        }

        // Step 2: Storage Explorer View is active
        expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // Step 3: Trigger folder drop of no-std-http on DropTarget
        final dropTargetFinder = find.byType(DropTarget);
        expect(dropTargetFinder, findsOneWidget);

        final dropTarget = tester.widget<DropTarget>(dropTargetFinder);
        expect(dropTarget.onDragDone, isNotNull);

        // Simulate dropping the no-std-http directory
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [DropItemDirectory(noStdHttpDirPath, const [])],
            localPosition: const Offset(200, 200),
            globalPosition: const Offset(200, 200),
          ),
        );

        // Step 4: Advance timer and frames during recursive upload
        // s3nomi returns 400 Bad Request: RequestTimeout for PUT
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 350));
        await tester.pump(const Duration(milliseconds: 500));
        await tester.pumpAndSettle();

        // Step 5: Verify the timeout error was surfaced to the user in a red SnackBar
        final errorSnackBarFinder = find.byKey(AppKeys.snackbarDropError);
        expect(errorSnackBarFinder, findsOneWidget);
        expect(find.textContaining('Upload failed:'), findsOneWidget);
        expect(find.textContaining('400 Bad Request'), findsOneWidget);
        expect(find.textContaining('RequestTimeout'), findsOneWidget);

        // Step 6: Verify the uploading progress indicator is cleanly removed (no lingering / pulsing tiles)
        expect(
          find.byKey(AppKeys.uploadingFolderTile('no-std-http/')),
          findsNothing,
        );

        // Step 7: Verify zero unhandled exceptions and full UI responsiveness
        expect(tester.takeException(), isNull);

        // Able to tap and interact with other controls (e.g. New Folder button)
        final newFolderBtn = find.byKey(AppKeys.btnNewFolder);
        expect(newFolderBtn, findsOneWidget);
        await tester.tap(newFolderBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
      },
    );

    test('UI Recovery: Upload succeeds after switching from timeout mode to normal mode', () async {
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
        rawBytes: Uint8List.fromList(
          utf8.encode('[package]\nname = "no-std-http"\n'),
        ),
      );

      expect(meta.key, equals('no-std-http/Cargo.toml'));
      expect(meta.dataMap, startsWith('autonomi://{'));
      expect(meta.dataMap, contains('"chunk_identifiers"'));
      expect(
        session.listObjects().any((o) => o.key == 'no-std-http/Cargo.toml'),
        isTrue,
      );
    });

    test('Sync Mode (x-s3nomi-sync: true) upload downgrades RequestTimeout to spooled and resolves via polling', () async {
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
        rawBytes: Uint8List.fromList(
          utf8.encode('[package]\nname = "no-std-http"\n'),
        ),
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
      expect(session.listObjects().single.dataMap, startsWith('autonomi://{'));
      expect(
        session.listObjects().single.dataMap,
        contains('"chunk_identifiers"'),
      );
    });

    testWidgets(
      'UI Driver Walkthrough (Sync Mode): Dropping no-std-http under RequestTimeout spools files and confirms datamaps on refresh',
      (tester) async {
        await binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() async {
          await binding.setSurfaceSize(null);
        });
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
        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();

        // Switch from Fast Mode to Sync Mode
        expect(session.isFastMode(), isTrue);
        await tester.tap(find.byKey(AppKeys.btnToggleFastMode));
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isFalse);
        expect(find.text('Sync Mode'), findsOneWidget);

        // Drop no-std-http directory while mock server returns RequestTimeout
        final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [DropItemDirectory(noStdHttpDirPath, const [])],
            localPosition: const Offset(200, 200),
            globalPosition: const Offset(200, 200),
          ),
        );

        await tester.pump();
        await tester.pump(const Duration(milliseconds: 350));
        await tester.pump(const Duration(milliseconds: 500));
        await tester.pumpAndSettle();

        // Upload succeeds with spooled objects instead of failing
        expect(find.byKey(AppKeys.snackbarDropSuccess), findsOneWidget);
        expect(find.byKey(AppKeys.snackbarDropError), findsNothing);
        expect(session.listObjects(), isNotEmpty);
        expect(
          session.listObjects().every((o) => o.dataMap == 'spooled'),
          isTrue,
        );

        // Navigate into no-std-http/ and verify On Disk (Spooled) badges are shown
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettle();
        expect(find.text('On Disk (Spooled)'), findsWidgets);

        // Switch mock server to committed state and tap refresh button
        mockServer.setMode(timeout: false);
        await tester.tap(find.byKey(AppKeys.btnRefreshObjects));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.text('On Disk (Spooled)'), findsNothing);
        expect(
          session.listObjects().every(
            (o) =>
                o.dataMap.startsWith('autonomi://{') &&
                o.dataMap.contains('"chunk_identifiers"'),
          ),
          isTrue,
        );
      },
    );
  });
}
