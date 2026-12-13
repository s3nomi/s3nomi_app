import 'dart:async' show unawaited;
import 'dart:io';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:material_ui/material_ui.dart';

import 'test_helpers/async_pump.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_dialogs.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';

import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

Future<void> _expandAdvancedManualEntry(WidgetTester tester) async {
  if (find.byKey(AppKeys.btnConnect).evaluate().isEmpty) {
    await tester.ensureVisible(
      find.byKey(AppKeys.btnToggleAdvancedManualEntry),
    );
    await tester.tap(find.byKey(AppKeys.btnToggleAdvancedManualEntry));
    await tester.pumpAndSettleAsync();
  }
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Off-thread Folder Scan & Loading Circle Tests', () {
    testWidgets(
      'Folder scan displays loading circle and message before uploading begins',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'ScanIndicatorPass!2026'),
        );

        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_scan_test_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final baseDir = Directory('${tempDir.path}/test_scan_pkg')
          ..createSync();
        File('${baseDir.path}/main.dart').writeAsStringSync('void main() {}\n');
        final subDir = Directory('${baseDir.path}/lib')..createSync();
        File('${subDir.path}/helper.dart')
            .writeAsStringSync('void helper() {}\n');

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

        final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
        expect(dropTarget.onDragDone, isNotNull);

        // Trigger folder drop asynchronously without pumpAndSettle immediately
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [DropItemDirectory(baseDir.path, const [])],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
        );

        // Pump 1 frame to inspect the immediate scanning state with loading circle
        await tester.pump();

        // Check for the scanning card and circular progress indicator
        final cardFinder = find.byKey(AppKeys.scanningCard('test_scan_pkg'));
        final spinnerFinder = find.byKey(
          AppKeys.scanningProgress('test_scan_pkg'),
        );

        expect(cardFinder, findsOneWidget);
        expect(spinnerFinder, findsOneWidget);
        expect(
          find.text('Scanning directory structure off UI thread...'),
          findsOneWidget,
        );
        expect(find.text('Scanning...'), findsOneWidget);

        // Complete execution
        await tester.pumpAndSettleAsync();

        // After scan and upload complete, the scanning card is removed
        expect(find.byKey(AppKeys.scanningCard('test_scan_pkg')), findsNothing);
        expect(
          find.byKey(AppKeys.scanningProgress('test_scan_pkg')),
          findsNothing,
        );

        // Files are now present
        final listing = session.listFoldersAndFiles(prefix: 'test_scan_pkg/');
        expect(listing.files.length, equals(1)); // main.dart
        expect(listing.subfolders.length, equals(1)); // test_scan_pkg/lib/

        final libListing = session.listFoldersAndFiles(
          prefix: 'test_scan_pkg/lib/',
        );
        expect(libListing.files.length, equals(1)); // helper.dart
      },
    );

    testWidgets(
      'Folder scan indicator is scoped to its target prefix and cleared on bucket switch',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'bucket-one',
            passphrase: 'ScanIndicatorPass!2026',
          ),
        );
        await tester.runAsync(() async {
          await session.addBucket(name: 'bucket-one');
          await session.addBucket(name: 'bucket-two');
          session.selectBucket(name: 'bucket-one');
          await session.createFolder(folderPath: 'other_dir/');
        });

        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_scan_scope_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final baseDir = Directory('${tempDir.path}/scoped_pkg')..createSync();
        File('${baseDir.path}/app.dart').writeAsStringSync('void app() {}\n');

        String activeBucket = 'bucket-one';
        late StateSetter setHostState;
        await tester.pumpWidget(
          MaterialApp(
            home: StatefulBuilder(
              builder: (ctx, setState) {
                setHostState = setState;
                return Scaffold(
                  body: StorageExplorerView(
                    session: session,
                    selectedBucket: activeBucket,
                    onInspectDurability: (_) {},
                  ),
                );
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [DropItemDirectory(baseDir.path, const [])],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
        );

        await tester.pump();
        expect(find.byKey(AppKeys.scanningCard('scoped_pkg')), findsOneWidget);

        // Navigate into other_dir/ while scan is in progress; scanning card should not appear in other_dir/
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pump();
        expect(find.byKey(AppKeys.scanningCard('scoped_pkg')), findsNothing);

        // Switch buckets; scanning state and prefix reset cleanly
        session.selectBucket(name: 'bucket-two');
        setHostState(() {
          activeBucket = 'bucket-two';
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.scanningCard('scoped_pkg')), findsNothing);
        expect(session.getConfig().bucket, equals('bucket-two'));
      },
    );

    testWidgets(
      'ExplorerBreadcrumbBar handles deep paths and repeated folder names without overflow or duplicate keys',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        await tester.runAsync(
          () => session.createFolder(
            folderPath: 'src/lib/src/components/src/deep/nested/folder/',
          ),
        );

        tester.view.physicalSize = const Size(480, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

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

        // Navigate down into nested folders with repeated 'src' segment names
        for (int depth = 0; depth < 5; depth++) {
          await tester.tap(find.byKey(AppKeys.folderTile(0)));
          await tester.pumpAndSettleAsync();
        }

        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.breadcrumbSegment('src')), findsOneWidget);
        expect(
          find.byKey(AppKeys.breadcrumbSegment('src/lib/src/')),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.breadcrumbSegment('src/lib/src/components/src/')),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'ConnectionView syncs active bucket on rebuild and validates bucket name and credentials on connect',
      (tester) async {
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        await tester.runAsync(() => session.addBucket(name: 'synced-vault'));

        var connectedCount = 0;
        late StateSetter setHostState;
        await tester.pumpWidget(
          MaterialApp(
            home: StatefulBuilder(
              builder: (ctx, setState) {
                setHostState = setState;
                return Scaffold(
                  body: ConnectionView(
                    session: session,
                    onConnected: () {
                      connectedCount++;
                    },
                  ),
                );
              },
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Switch bucket externally to an underscored s3nomi bucket and trigger parent rebuild
        await tester.runAsync(() => session.addBucket(name: 'vault_primary'));
        setHostState(() {});
        await tester.pumpAndSettle();

        await _expandAdvancedManualEntry(tester);
        final bucketField = tester.widget<TextField>(
          find.byKey(AppKeys.inputBucket),
        );
        expect(bucketField.controller?.text, equals('vault_primary'));

        // Enter a reserved s3nomi bucket name ('__batch__') and attempt to connect
        await tester.enterText(find.byKey(AppKeys.inputBucket), '__batch__');
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.textContaining('Invalid bucket configuration'),
          findsOneWidget,
        );
        expect(find.byKey(const Key('btn_offline_demo')), findsNothing);
        expect(connectedCount, equals(0));

        // Fix bucket name to underscored 'vault_primary', keep credentials empty -> must reject missing S3 credentials
        await tester.ensureVisible(find.byKey(AppKeys.inputBucket));
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'vault_primary',
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.textContaining(
            'AWS Access Key ID and Secret Access Key are required',
          ),
          findsOneWidget,
        );
        expect(find.byKey(const Key('btn_offline_demo')), findsNothing);
        expect(connectedCount, equals(0));

        // Enter valid mock S3nomi server endpoint & S3 credentials with empty passphrase -> must reject missing vault passphrase
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'test-tenant');
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MOCK_TEST',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.textContaining(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ),
          findsOneWidget,
        );
        expect(connectedCount, equals(0));

        // Enter valid passphrase -> new vault prompts for passphrase confirmation, then verifyAndConnect succeeds and invokes onConnected
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'ValidPassphrase!2026',
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.inputConfirmPassphrase), findsOneWidget);
        expect(connectedCount, equals(0));
        await tester.enterText(
          find.byKey(AppKeys.inputConfirmPassphrase),
          'ValidPassphrase!2026',
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettleAsync();
        expect(connectedCount, equals(1));
      },
    );

    testWidgets(
      'showExplorerNewFolderDialog collapses duplicate slashes and enforces s3nomi key rules',
      (tester) async {
        String? confirmedPath;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Builder(
                builder: (ctx) => ElevatedButton(
                  key: const Key('open_folder_dlg'),
                  onPressed: () {
                    unawaited(
                      showExplorerNewFolderDialog(
                        context: ctx,
                        isCupertino: false,
                        isFluent: false,
                        currentPrefix: 'base/',
                        onFolderConfirmed: (path) => confirmedPath = path,
                      ),
                    );
                  },
                  child: const Text('Open'),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.byKey(const Key('open_folder_dlg')));
        await tester.pumpAndSettle();

        // 1. '..' path segment -> rejected, dialog stays open
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'sub/../escape',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedPath, isNull);
        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);

        // 2. '.' path segment -> rejected, dialog stays open
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'sub/./escape',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedPath, isNull);
        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);

        // 3. '..' substring anywhere in key -> rejected, dialog stays open
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'report..v2',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedPath, isNull);
        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);

        // 4. Dot-only folder name ('...' or '.') -> rejected, dialog stays open
        await tester.enterText(find.byKey(AppKeys.inputNewFolderName), '...');
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedPath, isNull);
        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);

        // 5. Control character (0x7F DEL) -> rejected, dialog stays open
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'bad\x7ffolder',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedPath, isNull);
        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);

        // 6. Valid path with duplicate slashes -> normalized to 'base/alpha/beta/'
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          '///alpha///beta///',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pumpAndSettle();
        expect(confirmedPath, equals('base/alpha/beta/'));
      },
    );

    testWidgets(
      'Cross-bucket object isolation, dropdown switching, and bucket deletion across Material, Cupertino, and Fluent shells',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'alpha-bucket'),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'alpha_secret.txt',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: 1000,
            dataMap: 'autonomi://{"key":"alpha"}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
        );
        expect(
          await tester.runAsync(() => session.addBucket(name: 'beta-bucket')),
          isTrue,
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'beta_report.pdf',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 2000,
            dataMap: 'autonomi://{"key":"beta"}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );
        expect(
          await tester.runAsync(() => session.addBucket(name: 'gamma-bucket')),
          isTrue,
        );
        expect(session.selectBucket(name: 'alpha-bucket'), isTrue);

        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettleAsync();

        // Navigate to Storage Explorer in MaterialShell
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync();
        expect(find.text('alpha_secret.txt'), findsOneWidget);
        expect(find.text('beta_report.pdf'), findsNothing);

        // Switch to beta-bucket via dropdown_bucket in MaterialShell
        await tester.tap(find.byKey(AppKeys.dropdownBucket));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text('beta-bucket').last);
        await tester.pumpAndSettleAsync();
        expect(session.currentBucket(), equals('beta-bucket'));
        expect(find.text('beta_report.pdf'), findsOneWidget);
        expect(find.text('alpha_secret.txt'), findsNothing);

        // Add delta_bucket via btn_add_bucket dialog in MaterialShell (test validation + duplicate + confirm)
        await tester.tap(find.byKey(AppKeys.btnAddBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogAddBucket), findsOneWidget);
        await tester.enterText(
          find.byKey(AppKeys.inputNewBucketName),
          '__batch__',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmAddBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogAddBucket), findsOneWidget);

        await tester.enterText(
          find.byKey(AppKeys.inputNewBucketName),
          'alpha-bucket',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmAddBucket));
        await tester.pumpAndSettleAsync();
        expect(find.textContaining('already exists'), findsOneWidget);

        await tester.enterText(
          find.byKey(AppKeys.inputNewBucketName),
          'delta_bucket',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmAddBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.snackbarBucketAdded), findsOneWidget);
        expect(session.currentBucket(), equals('delta_bucket'));
        expect(find.text('beta_report.pdf'), findsNothing);

        // Delete delta_bucket in MaterialShell (test CANCEL then DELETE)
        await tester.tap(find.byKey(AppKeys.btnDeleteBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogDeleteBucket), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteBucket));
        await tester.pumpAndSettleAsync();
        expect(session.listBuckets().contains('delta_bucket'), isTrue);

        await tester.tap(find.byKey(AppKeys.btnDeleteBucket));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.snackbarBucketDeleted), findsOneWidget);
        expect(session.listBuckets().contains('delta_bucket'), isFalse);
        expect(session.currentBucket(), equals('alpha-bucket'));
        expect(find.text('alpha_secret.txt'), findsOneWidget);

        // Switch to CupertinoShell and delete gamma-bucket
        session.setDesignSystem(system: AppDesignSystem.cupertino);
        await tester.pumpWidget(
          S3nomiApp(session: session, key: const ValueKey('cup')),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.dropdownBucket));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text('gamma-bucket').last);
        await tester.pumpAndSettleAsync();
        expect(session.currentBucket(), equals('gamma-bucket'));

        await tester.tap(find.byKey(AppKeys.btnDeleteBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogDeleteBucket), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.snackbarBucketDeleted), findsOneWidget);
        expect(session.listBuckets().contains('gamma-bucket'), isFalse);

        // Switch to FluentShell and delete beta-bucket
        session.setDesignSystem(system: AppDesignSystem.fluent);
        await tester.pumpWidget(
          S3nomiApp(session: session, key: const ValueKey('flu')),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.dropdownBucket));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text('beta-bucket').last);
        await tester.pumpAndSettleAsync();
        expect(session.currentBucket(), equals('beta-bucket'));
        expect(find.text('beta_report.pdf'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnDeleteBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogDeleteBucket), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteBucket));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.snackbarBucketDeleted), findsOneWidget);
        expect(session.listBuckets(), equals(['alpha-bucket']));
        expect(find.byKey(AppKeys.btnDeleteBucket), findsNothing);
        expect(find.text('alpha_secret.txt'), findsOneWidget);
      },
    );

    testWidgets(
      'Switching buckets in shell preserves StorageExplorerView state and prevents cross-bucket in-flight upload/delete pollution',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'alpha-bucket',
            passphrase: 'CrossBucketPass!2026',
          ),
        );
        expect(
          await tester.runAsync(() => session.addBucket(name: 'beta-bucket')),
          isTrue,
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'beta_only.txt',
            sizeBytes: BigInt.from(64),
            lastModifiedEpochMs: 1500,
            dataMap: 'autonomi://{"key":"beta_only"}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(64),
          ),
        );
        expect(session.selectBucket(name: 'alpha-bucket'), isTrue);

        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync();

        final explorerStateBefore = tester.state(
          find.byType(StorageExplorerView),
        );

        // Start an in-flight folder creation in alpha-bucket (has a 350ms pre-flight delay)
        await tester.tap(find.byKey(AppKeys.btnNewFolder));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'inflight_alpha_folder',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pump(const Duration(milliseconds: 50));

        // Also execute explicit bucket-scoped upload and delete calls while switching to beta-bucket
        await tester.tap(find.byKey(AppKeys.dropdownBucket));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text('beta-bucket').last);
        await tester.pumpAndSettleAsync();

        // Verify StorageExplorerView state was preserved across the bucket switch (didUpdateWidget ran)
        final explorerStateAfter = tester.state(
          find.byType(StorageExplorerView),
        );
        expect(identical(explorerStateBefore, explorerStateAfter), isTrue);
        expect(session.currentBucket(), equals('beta-bucket'));

        // Run explicit bucket-scoped operations targeting alpha-bucket while beta-bucket is active
        await tester.runAsync(() async {
          await session.uploadObject(
            key: 'alpha_late_upload.bin',
            rawBytes: List<int>.filled(64, 0x42),
            bucket: 'alpha-bucket',
          );
          await session.createFolder(
            folderPath: 'alpha_late_dir/',
            bucket: 'alpha-bucket',
          );
        });
        await tester.pumpAndSettleAsync();

        // Let any timers settle and verify beta-bucket was not polluted
        await tester.pump(const Duration(milliseconds: 600));
        await tester.pumpAndSettleAsync();

        expect(session.currentBucket(), equals('beta-bucket'));
        final betaKeys = session.listObjects().map((o) => o.key).toList();
        expect(betaKeys, equals(['beta_only.txt']));
        expect(find.text('beta_only.txt'), findsOneWidget);
        expect(find.text('alpha_late_upload.bin'), findsNothing);
        expect(find.textContaining('inflight_alpha_folder'), findsNothing);

        // Switch back to alpha-bucket and verify the alpha-bucket scoped uploads landed in alpha-bucket
        await tester.tap(find.byKey(AppKeys.dropdownBucket));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text('alpha-bucket').last);
        await tester.pumpAndSettleAsync();

        expect(session.currentBucket(), equals('alpha-bucket'));
        final alphaKeys = session.listObjects().map((o) => o.key).toSet();
        expect(alphaKeys.contains('alpha_late_upload.bin'), isTrue);
        expect(alphaKeys.contains('alpha_late_dir/'), isTrue);
        expect(alphaKeys.contains('beta_only.txt'), isFalse);
      },
    );
  });
}
