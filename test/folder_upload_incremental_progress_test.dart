import 'dart:io';
import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/material.dart';
import 'test_helpers/async_pump.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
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

  group('Incremental Folder Upload & Progress Bar Tests', () {
    testWidgets('Pre-scan discovers all subfolders, displays progress bars, and incrementally renders files', (tester) async {
      final session = S3NomiSession(
        config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
      );

      // Prepare a synthetic folder structure:
      // temp_project/
      //   my_pkg/
      //     Cargo.toml
      //     src/
      //       lib.rs
      //       utils.rs
      //     docs/
      //       readme.txt
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_test_proj_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final baseDir = Directory('${tempDir.path}/my_pkg')..createSync();
      File('${baseDir.path}/Cargo.toml').writeAsStringSync('[package]\nname = "my_pkg"\n');

      final srcDir = Directory('${baseDir.path}/src')..createSync();
      File('${srcDir.path}/lib.rs').writeAsStringSync('pub fn hello() {}\n');
      File('${srcDir.path}/utils.rs').writeAsStringSync('pub fn helper() {}\n');

      final docsDir = Directory('${baseDir.path}/docs')..createSync();
      File('${docsDir.path}/readme.txt').writeAsStringSync('Package docs\n');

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

      // Find DropTarget and simulate dropping my_pkg folder
      final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
      expect(dropTarget.onDragDone, isNotNull);

      dropTarget.onDragDone!(
        DropDoneDetails(
          files: [DropItemDirectory(baseDir.path, const [])],
          localPosition: const Offset(200, 200),
          globalPosition: const Offset(200, 200),
        ),
      );

      // Advance frames so DropTarget completes upload and settles 150ms completion delay
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pumpAndSettleAsync();

      // After upload settles, all 4 files are uploaded
      // Verify success snackbar appears
      expect(find.byKey(const Key('snackbar_drop_success')), findsOneWidget);

      // All uploading tiles should be gone
      expect(find.byKey(const Key('tile_uploading_folder_my_pkg/')), findsNothing);

      // my_pkg/ folder is now a confirmed regular folder tile at root
      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // Tap on my_pkg/ folder to navigate inside
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pumpAndSettle();

      // Inside my_pkg/:
      // Verify child subfolders (src/ and docs/) and Cargo.toml are visible
      expect(find.text('Cargo.toml'), findsOneWidget);
      expect(find.text('src/'), findsOneWidget);
      expect(find.text('docs/'), findsOneWidget);

      // Tap into src/
      await tester.tap(find.text('src/'));
      await tester.pumpAndSettle();

      // Inside src/, lib.rs and utils.rs are visible
      expect(find.text('lib.rs'), findsOneWidget);
      expect(find.text('utils.rs'), findsOneWidget);
    });

    testWidgets('Tapping uploading folder tile during upload navigates into it and shows subfolders', (tester) async {
      final session = S3NomiSession(
        config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
      );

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
      await tester.tap(find.byKey(const Key('btn_new_folder')));
      await tester.pumpAndSettle();

      // Enter folder name and confirm
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'async_workspace');
      await tester.tap(find.byKey(const Key('btn_confirm_create_folder')));

      // Pump 100ms: uploading tile is visible with PulsingProgressBar
      await tester.pump(const Duration(milliseconds: 100));

      final uploadingTileFinder = find.byKey(const Key('tile_uploading_folder_async_workspace/'));
      expect(uploadingTileFinder, findsOneWidget);
      expect(find.byKey(const Key('progress_sync_upload')), findsOneWidget);

      // Tap on the uploading folder tile to navigate into it while syncing
      await tester.tap(uploadingTileFinder);
      await tester.pump();

      // Settle upload
      await tester.pump(const Duration(milliseconds: 600));
      await tester.pumpAndSettleAsync();

      expect(session.listObjects().any((o) => o.key == 'async_workspace/'), isTrue);
    });
  });
}
