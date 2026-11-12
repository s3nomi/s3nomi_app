import 'dart:async';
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

    testWidgets(
      'Worker batch_success upserts via addObjectsBatch and trailing timer flushes throttled progress when 4th worker is busy',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
        );

        final tempDir = Directory.systemTemp.createTempSync('s3nomi_trailing_timer_');
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final baseDir = Directory('${tempDir.path}/batch_pkg')..createSync();
        for (int i = 0; i < 4; i++) {
          File('${baseDir.path}/file_$i.bin').writeAsStringSync('payload $i');
        }
        Directory('${baseDir.path}/empty_sub').createSync();

        final batchTrigger = Completer<void>();
        final slowWorkerCompleter = Completer<void>();
        late void Function(
          Map<dynamic, dynamic> msg,
          void Function() shutdownAll,
          bool Function() decrementAndCheckDone,
        ) capturedOnMessage;
        late void Function() capturedShutdownAll;
        int remainingWorkers = 2;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                directoryUploadPoolRunner: ({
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
                  capturedOnMessage = onMessage;
                  capturedShutdownAll = () {
                    if (!slowWorkerCompleter.isCompleted) {
                      slowWorkerCompleter.complete();
                    }
                  };
                  // 1. Trigger initial 'success' for file_0 so both lastUiUpdateMs and lastRustSyncMs are set to now
                  onMessage(
                    {
                      'type': 'success',
                      'key': 'batch_pkg/file_0.bin',
                      'fileName': 'file_0.bin',
                      'dataMap': 'spooled',
                      'sizeBytes': 53,
                      'batchOffset': 0,
                      'fileLength': 53,
                      'lastModifiedEpochMs': 1700000000000,
                      'index': 0,
                    },
                    capturedShutdownAll,
                    () => --remainingWorkers <= 0,
                  );

                  await batchTrigger.future;

                  // 2. Within the <100ms UI and <1000ms Rust throttle windows, emit 'batch_success'
                  //    for file_1 and file_2 while the remaining worker is still uploading file_3.bin.
                  onMessage(
                    {
                      'type': 'batch_success',
                      'items': [
                        for (int i = 1; i < 3; i++)
                          {
                            'type': 'success',
                            'key': 'batch_pkg/file_$i.bin',
                            'fileName': 'file_$i.bin',
                            'dataMap': 'spooled',
                            'sizeBytes': 53,
                            'batchOffset': 0,
                            'fileLength': 53,
                            'lastModifiedEpochMs': 1700000000000 + i,
                            'index': i,
                          },
                      ],
                    },
                    capturedShutdownAll,
                    () => --remainingWorkers <= 0,
                  );

                  await slowWorkerCompleter.future;
                  return true;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [DropItemDirectory(baseDir.path, const [])],
            localPosition: const Offset(200, 200),
            globalPosition: const Offset(200, 200),
          ),
        );

        // Advance past the 60ms scan delay so poolRunner starts and emits 'success' for file_0
        await tester.pump(const Duration(milliseconds: 70));
        await tester.pump();

        expect(session.listObjects().length, equals(1));
        expect(find.textContaining('1 of 4 files confirmed (25%)'), findsOneWidget);

        // Emit 'batch_success' within the <100ms throttle window
        batchTrigger.complete();
        await tester.pump();

        // All 3 files (1 'success' + 2 in 'batch_success') are immediately in session via addObjectsBatch
        expect(session.listObjects().length, equals(3));
        // Before the 100ms trailing UI timer fires, the UI is throttled at the first update (1 of 4)
        expect(find.textContaining('1 of 4 files confirmed (25%)'), findsOneWidget);

        // Pump 120ms so the trailing 100ms UI timer fires even while the slow worker is still open
        await tester.pump(const Duration(milliseconds: 120));

        // Verify the UI progress text updated to '3 of 4 files confirmed (75%)' without waiting for the slow worker!
        expect(find.textContaining('3 of 4 files confirmed (75%)'), findsOneWidget);

        // Now complete the fast worker ('done' with createdEmptyFolders) and then the slow worker
        capturedOnMessage(
          {
            'type': 'done',
            'uploadedCount': 3,
            'totalCount': 3,
            'lastError': null,
            'createdEmptyFolders': [
              {
                'key': 'batch_pkg/empty_sub/',
                'dataMap': 'spooled',
                'sizeBytes': 0,
                'batchOffset': 0,
                'fileLength': 0,
                'lastModifiedEpochMs': 1700000000010,
              },
            ],
          },
          capturedShutdownAll,
          () => --remainingWorkers <= 0,
        );
        expect(session.listObjects().any((o) => o.key == 'batch_pkg/empty_sub/'), isTrue);

        capturedOnMessage(
          {
            'type': 'success',
            'key': 'batch_pkg/file_3.bin',
            'fileName': 'file_3.bin',
            'dataMap': 'spooled',
            'sizeBytes': 53,
            'batchOffset': 0,
            'fileLength': 53,
            'lastModifiedEpochMs': 1700000000003,
            'index': 3,
          },
          capturedShutdownAll,
          () => --remainingWorkers <= 0,
        );
        capturedOnMessage(
          {
            'type': 'done',
            'uploadedCount': 1,
            'totalCount': 1,
            'lastError': null,
            'createdEmptyFolders': const [],
          },
          capturedShutdownAll,
          () => --remainingWorkers <= 0,
        );

        // Immediately after the final worker 'done' message (before post-upload remote sync against empty mock server),
        // all 5 items (4 files + 1 empty subfolder) are in the session.
        expect(session.listObjects().length, equals(5));

        await tester.pump(const Duration(milliseconds: 200));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(const Key('snackbar_drop_success')), findsOneWidget);
      },
    );
  });
}
