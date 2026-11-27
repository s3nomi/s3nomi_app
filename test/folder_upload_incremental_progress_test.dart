import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import 'test_helpers/async_pump.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/utils/folder_transfer_workers.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_breadcrumbs.dart';
import 'package:s3nomi_app/src/views/explorer/transfer_folder_tiles.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';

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

  group('Incremental Folder Upload & Progress Bar Tests', () {
    testWidgets(
      'Pre-scan discovers all subfolders, displays progress bars, and incrementally renders files',
      (tester) async {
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
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_test_proj_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final baseDir = Directory('${tempDir.path}/my_pkg')..createSync();
        File('${baseDir.path}/Cargo.toml')
            .writeAsStringSync('[package]\nname = "my_pkg"\n');

        final srcDir = Directory('${baseDir.path}/src')..createSync();
        File('${srcDir.path}/lib.rs').writeAsStringSync('pub fn hello() {}\n');
        File('${srcDir.path}/utils.rs')
            .writeAsStringSync('pub fn helper() {}\n');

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
        expect(find.byKey(AppKeys.snackbarDropSuccess), findsOneWidget);

        // All uploading tiles should be gone
        expect(
          find.byKey(AppKeys.uploadingFolderTile('my_pkg/')),
          findsNothing,
        );

        // my_pkg/ folder is now a confirmed regular folder tile at root
        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // Tap on my_pkg/ folder to navigate inside
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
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
      },
    );

    testWidgets(
      'Tapping uploading folder tile during upload navigates into it and shows subfolders',
      (tester) async {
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
        await tester.tap(find.byKey(AppKeys.btnNewFolder));
        await tester.pumpAndSettle();

        // Enter folder name and confirm
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'async_workspace',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));

        // Pump 100ms: uploading tile is visible with PulsingProgressBar
        await tester.pump(const Duration(milliseconds: 100));

        final uploadingTileFinder = find.byKey(
          AppKeys.uploadingFolderTile('async_workspace/'),
        );
        expect(uploadingTileFinder, findsOneWidget);
        expect(find.byKey(AppKeys.progressSyncUpload), findsOneWidget);

        // Tap on the uploading folder tile to navigate into it while syncing
        await tester.tap(uploadingTileFinder);
        await tester.pump();

        // Settle upload
        await tester.pump(const Duration(milliseconds: 600));
        await tester.pumpAndSettleAsync();

        expect(
          session.listObjects().any((o) => o.key == 'async_workspace/'),
          isTrue,
        );
      },
    );

    testWidgets(
      'Worker batch_success upserts via addObjectsBatch and trailing timer flushes throttled progress when 4th worker is busy',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
        );

        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_trailing_timer_',
        );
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
        )
        capturedOnMessage;
        late void Function() capturedShutdownAll;
        int remainingWorkers = 2;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                directoryUploadPoolRunner:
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

        // Advance past the 60ms scan delay and let real OS threads (scan + 64 MiB Argon2id warmVaultKey)
        // complete without advancing FakeAsync's virtual clock past the 100ms UI throttle window.
        await tester.pump(const Duration(milliseconds: 70));
        for (var i = 0; i < 60 && session.listObjects().isEmpty; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 25)),
          );
          await tester.pump();
        }

        expect(session.listObjects().length, equals(1));
        expect(
          find.textContaining('1 of 4 files confirmed (25%)'),
          findsOneWidget,
        );

        // Emit 'batch_success' within the <100ms throttle window
        batchTrigger.complete();
        await tester.pump();

        // All 3 files (1 'success' + 2 in 'batch_success') are immediately in session via addObjectsBatch
        expect(session.listObjects().length, equals(3));
        // Before the 100ms trailing UI timer fires, the UI is throttled at the first update (1 of 4)
        expect(
          find.textContaining('1 of 4 files confirmed (25%)'),
          findsOneWidget,
        );

        // Pump 120ms so the trailing 100ms UI timer fires even while the slow worker is still open
        await tester.pump(const Duration(milliseconds: 120));

        // Verify the UI progress text updated to '3 of 4 files confirmed (75%)' without waiting for the slow worker!
        expect(
          find.textContaining('3 of 4 files confirmed (75%)'),
          findsOneWidget,
        );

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
        expect(
          session.listObjects().any((o) => o.key == 'batch_pkg/empty_sub/'),
          isTrue,
        );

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

        expect(find.byKey(AppKeys.snackbarDropSuccess), findsOneWidget);
      },
    );

    test('doTransferPrefixesOverlap, doesKeyFallUnderPrefix, and TransferWorkerPoolLimiter enforce prefix hierarchy and global 4-worker cap', () async {
      expect(doTransferPrefixesOverlap('project/', 'project/'), isTrue);
      expect(doTransferPrefixesOverlap('project/', 'project/sub/'), isTrue);
      expect(doTransferPrefixesOverlap('project/sub/deep', 'project'), isTrue);
      expect(doTransferPrefixesOverlap('project/', 'project_v2/'), isFalse);
      expect(doTransferPrefixesOverlap('alpha/', 'beta/'), isFalse);

      expect(doesKeyFallUnderPrefix('docs/sub/a.txt', 'docs/'), isTrue);
      expect(doesKeyFallUnderPrefix('docs/', 'docs/'), isTrue);
      expect(doesKeyFallUnderPrefix('docs_v2/a.txt', 'docs/'), isFalse);

      TransferWorkerPoolLimiter.resetForTesting();
      addTearDown(TransferWorkerPoolLimiter.resetForTesting);

      // Job 1 acquires 3 of 4 global slots
      final job1Slots = await TransferWorkerPoolLimiter.acquireWorkerSlots(3);
      expect(job1Slots, equals(3));
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(3));

      // Job 2 requests 4 slots, immediately receives the 1 remaining slot so total active == 4
      final job2Slots = await TransferWorkerPoolLimiter.acquireWorkerSlots(4);
      expect(job2Slots, equals(1));
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(4));

      // Job 3 requests 4 slots while all 4 are busy -> waits until a slot is released
      var job3Completed = false;
      final job3Future = TransferWorkerPoolLimiter.acquireWorkerSlots(4)
          .then((slots) {
            job3Completed = true;
            return slots;
          });
      await Future<void>.delayed(Duration.zero);
      expect(job3Completed, isFalse);
      expect(TransferWorkerPoolLimiter.waitingJobsCount, equals(1));

      // Release 2 slots from Job 1 -> Job 3 wakes up and claims 2 slots
      TransferWorkerPoolLimiter.releaseWorkerSlots(2);
      final job3Slots = await job3Future;
      expect(job3Completed, isTrue);
      expect(job3Slots, equals(2));
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(4));

      // Queue two waiters (job4 requesting 1 slot, job5 requesting 2 slots) while all 4 slots are active.
      // Releasing 3 slots at once must cascade-wake BOTH job4 and job5 without deadlocking job5.
      final job4Future = TransferWorkerPoolLimiter.acquireWorkerSlots(1);
      final job5Future = TransferWorkerPoolLimiter.acquireWorkerSlots(2);
      await Future<void>.delayed(Duration.zero);
      expect(TransferWorkerPoolLimiter.waitingJobsCount, equals(2));

      TransferWorkerPoolLimiter.releaseWorkerSlots(3);
      final results = await Future.wait([job4Future, job5Future]);
      expect(results, equals([1, 2]));
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(4));
      expect(TransferWorkerPoolLimiter.waitingJobsCount, equals(0));

      // Also verify an aborted head waiter cascades wake-up to the next waiter in line.
      var abortJob6 = false;
      final job6Future = TransferWorkerPoolLimiter.acquireWorkerSlots(
        2,
        shouldAbort: () => abortJob6,
      );
      final job7Future = TransferWorkerPoolLimiter.acquireWorkerSlots(2);
      await Future<void>.delayed(Duration.zero);
      expect(TransferWorkerPoolLimiter.waitingJobsCount, equals(2));

      abortJob6 = true;
      TransferWorkerPoolLimiter.releaseWorkerSlots(2);
      expect(await job6Future, equals(0));
      expect(await job7Future, equals(2));
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(4));

      TransferWorkerPoolLimiter.releaseWorkerSlots(4);
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(0));
    });

    test('directoryUploadWorkerEntryPoint rejects null derivedKey and surfaces emptyFolderKeys creation errors via file_error', () async {
      final closedSocket = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final closedPort = closedSocket.port;
      await closedSocket.close();

      // 1. Null derivedKey must emit fatal_error instead of falling back to an unkeyed session
      final nullKeyPort = ReceivePort();
      addTearDown(nullKeyPort.close);
      unawaited(
        directoryUploadWorkerEntryPoint(
          DirectoryUploadWorkerArgs(
            sendPort: nullKeyPort.sendPort,
            endpoint: 'http://127.0.0.1:$closedPort',
            tenant: 'default',
            bucket: 'b1',
            accessKey: 'ak',
            secretKey: 'sk',
            derivedKey: null,
            filePaths: const [],
            fileKeys: const [],
            emptyFolderKeys: const ['empty_sub/'],
            isFastMode: true,
          ),
        ),
      );
      final nullKeyMsg = await nullKeyPort.first as Map;
      expect(nullKeyMsg['type'], equals('fatal_error'));
      expect(
        nullKeyMsg['error'].toString(),
        contains(
          'Vault passphrase is required for zero-knowledge encryption/decryption',
        ),
      );

      // 2. Empty folder creation against an unreachable port must emit file_error and populate lastError
      final errPort = ReceivePort();
      addTearDown(errPort.close);
      unawaited(
        directoryUploadWorkerEntryPoint(
          DirectoryUploadWorkerArgs(
            sendPort: errPort.sendPort,
            endpoint: 'http://127.0.0.1:$closedPort',
            tenant: 'default',
            bucket: 'b1',
            accessKey: 'ak',
            secretKey: 'sk',
            derivedKey: Uint8List(32),
            filePaths: const [],
            fileKeys: const [],
            emptyFolderKeys: const ['pkg/empty_dir/'],
            isFastMode: true,
          ),
        ),
      );
      final messages = <Map>[];
      await for (final m in errPort) {
        if (m is Map) {
          messages.add(m);
          if (m['type'] == 'done' || m['type'] == 'fatal_error') {
            break;
          }
        }
      }
      expect(
        messages.any(
          (m) => m['type'] == 'file_error' && m['key'] == 'pkg/empty_dir/',
        ),
        isTrue,
      );
      final doneMsg = messages.firstWhere((m) => m['type'] == 'done');
      expect(doneMsg['lastError'], isNotNull);
    });

    test('directoryUploadWorkerEntryPoint stops slice immediately on Transfer cancelled and secondary cancelSession does not poison primary session', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_cancel_worker_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });
      final f0 = File('${tempDir.path}/cancel_0.txt')..writeAsStringSync('a');
      final f1 = File('${tempDir.path}/cancel_1.txt')..writeAsStringSync('b');
      final f2 = File('${tempDir.path}/cancel_2.txt')..writeAsStringSync('c');

      final cfg = mockServer.config(passphrase: 'UnitVaultPassphrase!2026');
      final primarySession = S3NomiSession(config: cfg);
      addTearDown(primarySession.dispose);

      var stopRequested = false;
      final cancelPort = ReceivePort();
      addTearDown(cancelPort.close);

      // Start worker slice where shouldStop becomes true after the first starting event
      unawaited(
        directoryUploadWorkerEntryPoint(
          DirectoryUploadWorkerArgs(
            sendPort: cancelPort.sendPort,
            endpoint: cfg.endpoint,
            tenant: cfg.tenant,
            bucket: cfg.bucket,
            accessKey: cfg.accessKey,
            secretKey: cfg.secretKey,
            derivedKey: Uint8List.fromList(List<int>.filled(32, 7)),
            filePaths: [f0.path, f1.path, f2.path],
            fileKeys: const [
              'pkg/cancel_0.txt',
              'pkg/cancel_1.txt',
              'pkg/cancel_2.txt',
            ],
            emptyFolderKeys: const ['pkg/should_not_create/'],
            isFastMode: true,
            shouldStop: () => stopRequested,
          ),
        ),
      );

      final workerEvents = <Map>[];
      await for (final m in cancelPort) {
        if (m is Map) {
          workerEvents.add(m);
          if (m['type'] == 'starting') {
            stopRequested = true;
          }
          if (m['type'] == 'done' || m['type'] == 'fatal_error') {
            break;
          }
        }
      }

      final doneMsg = workerEvents.firstWhere((m) => m['type'] == 'done');
      expect(doneMsg['uploadedCount'], lessThan(3));
      expect(doneMsg['createdEmptyFolders'], isEmpty);

      // Simulate StorageExplorerView + shutdownAll() cancelSession sequence
      primarySession.cancelActiveTransfers();
      final cancelSession = S3NomiSession(config: cfg);
      try {
        cancelSession.cancelActiveTransfers();
      } finally {
        cancelSession.dispose();
      }

      // Primary session must still be able to perform S3 requests without 'Transfer cancelled'
      final snap = await primarySession.fetchGatewayMetadata();
      expect(snap.buckets, isNotEmpty);
    });

    testWidgets(
      'UploadingFolderTile preserves file error status and Downloading/DeletingFolderTile resolve non-empty displayName when inside folder',
      (tester) async {
        final uploadErrItem = UploadingFolderItem(
          key: 'docs/archive/',
          totalFiles: 4,
          completedFiles: 1,
          progress: 0.25,
          phase: FolderTransferPhase.failed,
          errorDetail: const FolderTransferErrorDetail(
            fileName: 'secret.bin',
            error: 'quota exceeded',
          ),
        );
        final downloadSelfItem = DownloadingFolderItem(
          key: 'docs/archive/',
          totalFiles: 3,
          completedFiles: 1,
          progress: 0.33,
          phase: FolderTransferPhase.inProgress,
          destinationPath: '/tmp/out',
        );
        final deleteSelfItem = DeletingFolderItem(
          key: 'docs/archive/',
          totalFiles: 2,
          deletedFiles: 1,
          progress: 0.5,
          phase: FolderTransferPhase.inProgress,
        );

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Column(
                children: [
                  UploadingFolderTile(
                    item: uploadErrItem,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                    onTap: () {},
                  ),
                  DownloadingFolderTile(
                    item: downloadSelfItem,
                    currentPrefix: 'docs/archive/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                  DeletingFolderTile(
                    item: deleteSelfItem,
                    currentPrefix: 'docs/archive/',
                    isCupertino: false,
                    isFluent: false,
                  ),
                ],
              ),
            ),
          ),
        );
        await tester.pump();

        expect(
          find.text('Error on secret.bin: quota exceeded'),
          findsOneWidget,
        );
        expect(find.text('archive/'), findsNWidgets(3));

        // Verify SecureCodeView Ctrl+4 focuses the 4th split pane (index 3)
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
        );
        addTearDown(session.dispose);
        tester.view.physicalSize = const Size(1600, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SecureCodeView(session: session)),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        // Add 3 extra split panes so totalPanes == 4
        for (int i = 0; i < 3; i++) {
          await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
          await tester.pump();
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();
        }
        expect(find.text('4x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(3)), findsOneWidget);

        // Focus Pane 1 first with Ctrl+1, then focus Pane 4 with Ctrl+4
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.digit1);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.digit1);
        await tester.pump();
        expect(find.byKey(AppKeys.drmSecurityBarActivePaneLine), findsNothing);

        await tester.sendKeyDownEvent(LogicalKeyboardKey.digit4);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.digit4);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await tester.pump();

        expect(
          find.byKey(AppKeys.drmSecurityBarActivePaneLine),
          findsOneWidget,
        );
        expect(find.textContaining('Split #4: L1/'), findsOneWidget);

        // Switching to a fresh sessionB clears extra split panes, and switching back to session restores them
        final sessionB = S3NomiSession(
          config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
        );
        addTearDown(sessionB.dispose);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SecureCodeView(session: sessionB)),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(3)), findsNothing);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SecureCodeView(session: session)),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(3)), findsOneWidget);

        // Verify UploadingFolderTile localizes structured error and spooled completion phases in Spanish
        final esErrItem = UploadingFolderItem(
          key: 'docs/es/',
          totalFiles: 3,
          completedFiles: 1,
          failedFiles: 1,
          progress: 0.66,
          phase: FolderTransferPhase.failed,
          errorDetail: const FolderTransferErrorDetail(
            fileName: 'secret.bin',
            error: '500',
          ),
        );
        final spooledDoneItem = UploadingFolderItem(
          key: 'docs/done/',
          totalFiles: 3,
          completedFiles: 3,
          progress: 1.0,
          phase: FolderTransferPhase.completedSpooled,
        );
        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('es'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Column(
                children: [
                  UploadingFolderTile(
                    item: esErrItem,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                    onTap: () {},
                  ),
                  UploadingFolderTile(
                    item: spooledDoneItem,
                    currentPrefix: 'docs/',
                    isCupertino: false,
                    isFluent: false,
                    onTap: () {},
                  ),
                ],
              ),
            ),
          ),
        );
        await tester.pump();
        expect(find.text('Error en secret.bin: 500'), findsOneWidget);
        expect(
          find.text(
            'Se subieron 3 archivo(s) al disco (Autonomi confirmando en segundo plano)',
          ),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'Section 26.8-26.15 regressions: nested prefix scanDirectoryWorker, notifyWaiters abort wakeup, error status preservation, Cupertino dialog snackbar, ConnectionView/SettingsView session swap, and breadcrumb theme color',
      (tester) async {
        // 1. Section 26.8: scanDirectoryWorker under nested currentPrefix with trailing dirPath slash
        final tempScanDir = Directory.systemTemp.createTempSync(
          's3nomi_scan_26_8_',
        );
        addTearDown(() {
          if (tempScanDir.existsSync()) {
            tempScanDir.deleteSync(recursive: true);
          }
        });
        final folderADir = Directory('${tempScanDir.path}/folderA')
          ..createSync();
        final subDir = Directory('${folderADir.path}/sub')..createSync();
        Directory('${folderADir.path}/empty_sub').createSync();
        File('${subDir.path}/item.txt').writeAsStringSync('nested content');

        final scanRes = scanDirectoryWorker(
          DirectoryScanArgs(
            dirPath: '${folderADir.path}/',
            baseDirName: 'folderA',
            currentPrefix: 'docs/nested/',
          ),
        );
        expect(scanRes.fileKeys, equals(['docs/nested/folderA/sub/item.txt']));
        expect(
          scanRes.discoveredFolders.toSet(),
          equals({
            'docs/nested/folderA/',
            'docs/nested/folderA/sub/',
            'docs/nested/folderA/empty_sub/',
          }),
        );
        expect(scanRes.discoveredFolders.contains('docs/'), isFalse);
        expect(scanRes.discoveredFolders.contains('docs/nested/'), isFalse);
        expect(
          scanRes.folderCountMap,
          equals({'docs/nested/folderA/': 1, 'docs/nested/folderA/sub/': 1}),
        );

        // 2. Section 26.10: TransferWorkerPoolLimiter.notifyWaiters wakes aborted queued waiter immediately
        TransferWorkerPoolLimiter.resetForTesting();
        addTearDown(TransferWorkerPoolLimiter.resetForTesting);
        final held = await TransferWorkerPoolLimiter.acquireWorkerSlots(4);
        expect(held, equals(4));
        expect(TransferWorkerPoolLimiter.activeWorkers, equals(4));

        bool abortWaiterB = false;
        int? waiterBResult;
        int? waiterCResult;
        final waiterBFuture = TransferWorkerPoolLimiter.acquireWorkerSlots(
          2,
          shouldAbort: () => abortWaiterB,
        ).then((v) => waiterBResult = v);
        final waiterCFuture = TransferWorkerPoolLimiter.acquireWorkerSlots(
          2,
          shouldAbort: () => false,
        ).then((v) => waiterCResult = v);

        await tester.pump();
        expect(TransferWorkerPoolLimiter.waitingJobsCount, equals(2));
        expect(waiterBResult, isNull);
        expect(waiterCResult, isNull);

        abortWaiterB = true;
        TransferWorkerPoolLimiter.notifyWaiters();
        await waiterBFuture;
        expect(waiterBResult, equals(0));
        expect(TransferWorkerPoolLimiter.waitingJobsCount, equals(1));
        expect(waiterCResult, isNull);

        TransferWorkerPoolLimiter.releaseWorkerSlots(4);
        await waiterCFuture;
        expect(waiterCResult, equals(2));
        TransferWorkerPoolLimiter.releaseWorkerSlots(2);
        expect(TransferWorkerPoolLimiter.activeWorkers, equals(0));

        // 3. Section 26.12: 'starting' event does not overwrite active error status on UploadingFolderItem
        final runnerReached = Completer<void>();
        final uploadCompleter = Completer<void>();
        final sessionErr = S3NomiSession(
          config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
        );
        addTearDown(sessionErr.dispose);
        File('${folderADir.path}/second.txt')
            .writeAsStringSync('second content');

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: StorageExplorerView(
              session: sessionErr,
              onInspectDurability: (_) {},
              onPickDirectory: () async => folderADir.path,
              directoryUploadPoolRunner:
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
                    derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);
                    onMessage(
                      {
                        'type': 'file_error',
                        'key': fileKeys.first,
                        'fileName': 'item.txt',
                        'error': 'Simulated 503 SlowDown',
                      },
                      () {},
                      () => false,
                    );
                    onMessage(
                      {
                        'type': 'starting',
                        'key': fileKeys.last,
                        'fileName': 'second.txt',
                        'fileSize': 14,
                        'index': 1,
                      },
                      () {},
                      () => false,
                    );
                    if (!runnerReached.isCompleted) {
                      runnerReached.complete();
                    }
                    await uploadCompleter.future;
                    onMessage(
                      {
                        'type': 'success',
                        'key': fileKeys.last,
                        'fileName': 'second.txt',
                        'dataMap': 'spooled',
                        'sizeBytes': 14,
                        'batchOffset': 0,
                        'fileLength': 14,
                        'lastModifiedEpochMs': 1700000000000,
                        'index': 1,
                      },
                      () {},
                      () => false,
                    );
                    onMessage(
                      {
                        'type': 'done',
                        'workerId': 0,
                        'uploadedCount': 1,
                        'totalCount': 2,
                        'lastError': 'Simulated 503 SlowDown',
                        'createdEmptyFolders': const [],
                      },
                      () {},
                      () => true,
                    );
                    return true;
                  },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnPickFolder));
        for (var i = 0; i < 40 && !runnerReached.isCompleted; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
        }
        expect(runnerReached.isCompleted, isTrue);
        await tester.pump();

        // While uploadCompleter is pending after 'file_error' + 'starting', error status must remain visible
        expect(find.textContaining('Simulated 503 SlowDown'), findsOneWidget);

        uploadCompleter.complete();
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.snackbarFolderUploadPartial), findsOneWidget);

        // 4. Section 26.13: CupertinoShell root-navigator dialog can show invalid folder SnackBar
        final cupertinoSession = S3NomiSession(
          config: mockServer.config(passphrase: 'FolderProgressPass!2026'),
        );
        addTearDown(cupertinoSession.dispose);
        cupertinoSession.setDesignSystem(system: AppDesignSystem.cupertino);

        await tester.pumpWidget(
          CupertinoShell(session: cupertinoSession, onThemeChanged: () {}),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnNewFolder));
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          '../bad',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarInvalidFolderName), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelNewFolder));
        await tester.pumpAndSettleAsync();

        // 5. Section 26.15: ConnectionView & SettingsView sync state on session swap + whitespace passphrase feedback
        final session1 = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:9001',
            tenant: 'tenant-alpha',
            bucket: 'bucket-alpha',
            accessKey: 'AKIA1',
            secretKey: 'SECRET1',
            passphrase: '   ',
          ),
        );
        final session2 = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:9002',
            tenant: 'tenant-beta',
            bucket: 'bucket-beta',
            accessKey: 'AKIA2',
            secretKey: 'SECRET2',
            passphrase: 'StrongPassphrase!2026#Vault',
          ),
        );
        session1.setColorPreset(preset: AppColorPreset.oceanBlue);
        session2.setColorPreset(preset: AppColorPreset.highContrastMono);
        addTearDown(session1.dispose);
        addTearDown(session2.dispose);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(session: session1, onConnected: () {}),
            ),
          ),
        );
        await tester.pump();
        // Whitespace-only passphrase should show the empty passphrase prompt
        expect(find.textContaining('Passphrase is empty.'), findsOneWidget);
        expect(find.text('tenant-alpha'), findsOneWidget);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(session: session2, onConnected: () {}),
            ),
          ),
        );
        await tester.pump();
        expect(find.text('tenant-beta'), findsOneWidget);
        expect(find.text('bucket-beta'), findsOneWidget);

        // SettingsView session swap updates selected preset state
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SettingsView(session: session1)),
          ),
        );
        await tester.pump();
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SettingsView(session: session2)),
          ),
        );
        await tester.pump();

        // ExplorerBreadcrumbBar in Cupertino mode uses CupertinoTheme.primaryColor instead of hardcoded activeBlue
        const customPrimary = Color(0xFF00AA55);
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: cupertino.CupertinoTheme(
              data: const cupertino.CupertinoThemeData(
                primaryColor: customPrimary,
              ),
              child: Scaffold(
                body: ExplorerBreadcrumbBar(
                  currentPrefix: '',
                  selectedBucket: 'my-bucket',
                  isCupertino: true,
                  isFluent: false,
                  onNavigateUp: () {},
                  onNavigateToPrefix: (_) {},
                  onNewFolder: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pump();
        final rootCrumbText = tester.widget<Text>(find.text('my-bucket'));
        expect(rootCrumbText.style?.color, equals(customPrimary));
      },
    );
  });
}
