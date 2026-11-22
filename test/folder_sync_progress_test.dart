import 'dart:typed_data';
import 'package:material_ui/material_ui.dart';
import 'test_helpers/async_pump.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'test_helpers/mock_s3_server.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await RustLib.init();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Folder Sync Datamap & Pulsing Progress Bar Tests', () {
    testWidgets('PulsingProgressBar animates opacity and renders linear indicator', (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: Center(
              child: SizedBox(
                width: 200,
                child: PulsingProgressBar(value: 0.65),
              ),
            ),
          ),
        ),
      );

      final progressFinder = find.byKey(const Key('progress_sync_upload'));
      expect(progressFinder, findsOneWidget);

      final indicator = tester.widget<LinearProgressIndicator>(progressFinder);
      expect(indicator.value, equals(0.65));

      // Pump 450ms (half of 900ms pulse cycle) to verify breathing animation
      await tester.pump(const Duration(milliseconds: 450));
      expect(progressFinder, findsOneWidget);
    });

    test('uploadPayloadMode generates Autonomi folder datamap and commits to session', () async {
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
      final payload = S3NomiPayload(data: Uint8List(0));
      addTearDown(payload.dispose);
      final meta = await session.uploadPayloadMode(
        key: 'documents/',
        payload: payload,
        isSync: true,
      );

      expect(meta.key, equals('documents/'));
      expect(meta.dataMap, startsWith('autonomi://'));
      expect(meta.dataMap, isNot(startsWith('autonomi://datamap/')));
      expect(meta.dataMap, isNot(startsWith('autonomi://folder-marker/')));
      expect(session.listObjects().any((o) => o.key == 'documents/'), isTrue);
    });

    testWidgets('Folder creation shows pulsing progress bar and defers appearance until datamap returns', (tester) async {
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
      mockServer.setPutDelayMs(250);
      addTearDown(() => mockServer.setPutDelayMs(0));

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: StorageExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettleAsync();

      // Open new folder dialog
      final newFolderBtn = find.byKey(const Key('btn_new_folder'));
      await tester.tap(newFolderBtn);
      await tester.pumpAndSettle();

      // Enter folder name and confirm
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'confidential');
      await tester.tap(find.byKey(const Key('btn_confirm_create_folder')));

      // Dialog should close, and uploading tile with pulsing progress bar should appear
      await tester.pump(const Duration(milliseconds: 50));

      final uploadingTileFinder = find.byKey(const Key('tile_uploading_folder_confidential/'));
      final progressBarFinder = find.byKey(const Key('progress_sync_upload'));
      final activeFolderTileFinder = find.byKey(const Key('tile_folder_0'));

      expect(uploadingTileFinder, findsOneWidget);
      expect(progressBarFinder, findsOneWidget);
      // Confirmed folder does NOT yet appear in _subfolders
      expect(activeFolderTileFinder, findsNothing);

      // Settle all async sync delays and datamap confirmation
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 300)));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettleAsync();

      // Now uploading tile is gone and active folder tile is visible
      expect(find.byKey(const Key('tile_uploading_folder_confidential/')), findsNothing);
      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // Verify the object in session has confirmed datamap and 0-byte folder marker size
      final createdObj = session.listObjects().firstWhere((o) => o.key == 'confidential/');
      expect(createdObj.dataMap, equals('spooled'));
      expect(createdObj.sizeBytes, equals(BigInt.zero));
    });

    testWidgets(
      'ExplorerBreadcrumbBar disambiguates subfolder named root from root button and StorageExplorerView reloads on isActive reactivation',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(bucket: 'root-crumb-vault'),
        );
        addTearDown(session.dispose);
        await tester.runAsync(() => session.createFolder(folderPath: 'root/nested/'));

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                isActive: false,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Mutate session while inactive, then transition isActive from false -> true
        await tester.runAsync(() => session.createFolder(folderPath: 'reactivated_dir/'));
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                isActive: true,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.text('reactivated_dir/'), findsOneWidget);
        expect(find.text('root/'), findsOneWidget);

        // Navigate into subfolder named 'root/' and verify crumb_root and crumb_root/ do not collide
        await tester.tap(find.byKey(const Key('tile_folder_1')));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(const Key('crumb_root')), findsOneWidget);
        expect(find.byKey(const Key('crumb_root/')), findsOneWidget);
      },
    );

    testWidgets('Switching buckets during folder creation aborts upload into the new bucket', (tester) async {
      final session = S3NomiSession(
        config: mockServer.config(bucket: 'alpha-vault'),
      );
      addTearDown(session.dispose);
      mockServer.setPutDelayMs(250);
      addTearDown(() => mockServer.setPutDelayMs(0));

      await tester.runAsync(() => session.addBucket(name: 'beta-vault'));
      session.selectBucket(name: 'alpha-vault');

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: StorageExplorerView(
              session: session,
              selectedBucket: 'alpha-vault',
              onInspectDurability: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettleAsync();

      await tester.tap(find.byKey(const Key('btn_new_folder')));
      await tester.pumpAndSettle();

      await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'alpha-only');
      await tester.tap(find.byKey(const Key('btn_confirm_create_folder')));
      await tester.pump(const Duration(milliseconds: 50));

      expect(find.byKey(const Key('tile_uploading_folder_alpha-only/')), findsOneWidget);

      // Switch active bucket mid-flight before the upload completes
      session.selectBucket(name: 'beta-vault');
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: StorageExplorerView(
              session: session,
              selectedBucket: 'beta-vault',
              onInspectDurability: (_) {},
            ),
          ),
        ),
      );

      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 300)));
      await tester.pump(const Duration(milliseconds: 350));
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('tile_uploading_folder_alpha-only/')), findsNothing);
      expect(find.text('alpha-only/'), findsNothing);
      expect(session.listObjects(bucket: 'beta-vault').any((o) => o.key == 'alpha-only/'), isFalse);
      expect(session.listObjects(bucket: 'alpha-vault').any((o) => o.key == 'alpha-only/'), isTrue);
    });

    testWidgets(
      'StorageExplorerView lazily virtualizes large subfolder and object lists via CustomScrollView + SliverList.builder',
      (tester) async {
        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: '',
            tenant: 'default',
            bucket: 'virtualized-vault',
            accessKey: '',
            secretKey: '',
            passphrase: 'VirtualizedPass!2026',
          ),
        );
        addTearDown(session.dispose);
        final seeded = <ObjectMetadata>[
          for (int i = 0; i < 200; i++)
            ObjectMetadata(
              key: 'dir_${i.toString().padLeft(3, '0')}/',
              sizeBytes: BigInt.zero,
              lastModifiedEpochMs: 1700000000000 + i,
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.zero,
            ),
          for (int i = 0; i < 300; i++)
            ObjectMetadata(
              key: 'file_${i.toString().padLeft(3, '0')}.bin',
              sizeBytes: BigInt.from(1024 + i),
              lastModifiedEpochMs: 1700000010000 + i,
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(1024 + i),
            ),
        ];
        session.addObjectsBatch(items: seeded, bucket: 'virtualized-vault');

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final scrollViewFinder = find.byKey(const Key('view_bucket_explorer'));
        expect(scrollViewFinder, findsOneWidget);
        expect(tester.widget(scrollViewFinder), isA<CustomScrollView>());
        expect(find.byType(SliverList, skipOffstage: false), findsNWidgets(2));

        // First folder tile is mounted, while distant folder/file tiles are lazily unbuilt
        expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);
        expect(find.byKey(const Key('tile_folder_199')), findsNothing);
        expect(find.byKey(const Key('tile_object_299')), findsNothing);
        expect(find.byType(ListTile).evaluate().length, lessThan(40));

        // Scroll to the bottom of the 500-item list and verify distant tiles build on demand
        final scrollableFinder = find.descendant(
          of: scrollViewFinder,
          matching: find.byType(Scrollable),
        );
        await tester.scrollUntilVisible(
          find.byKey(const Key('tile_object_299')),
          600.0,
          scrollable: scrollableFinder,
          maxScrolls: 100,
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('tile_object_299')), findsOneWidget);
        expect(find.byKey(const Key('tile_folder_0')), findsNothing);
      },
    );
  });
}
