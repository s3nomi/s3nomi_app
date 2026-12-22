import 'dart:convert';
import 'dart:io';

import 'package:flutter/gestures.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

import 'test_helpers/async_pump.dart';

import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';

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

  group('Right-Click Context Menus & Folder Download Tests', () {
    testWidgets(
      'Folder right-click displays Open, Download, and Delete menu options',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        await tester.runAsync(
          () => session.createFolder(folderPath: 'documents/'),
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

        // Find folder tile
        final folderFinder = find.byKey(AppKeys.folderTile(0));
        expect(folderFinder, findsOneWidget);

        // Perform secondary tap (right-click)
        await tester.tap(folderFinder, buttons: kSecondaryMouseButton);
        await tester.pumpAndSettleAsync();

        // Verify folder context menu options are displayed
        expect(find.byKey(AppKeys.menuItemOpenFolder), findsOneWidget);
        expect(find.byKey(AppKeys.menuItemDownloadFolder), findsOneWidget);
        expect(find.byKey(AppKeys.menuItemDeleteFolder), findsOneWidget);
        expect(find.text('Open Folder'), findsOneWidget);
        expect(find.text('Download Folder'), findsOneWidget);
        expect(find.text('Delete Folder'), findsOneWidget);

        // Tapping Open Folder navigates into documents/
        await tester.tap(find.byKey(AppKeys.menuItemOpenFolder));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.btnNavigateUp), findsOneWidget);
        expect(
          find.byKey(AppKeys.breadcrumbSegment('documents')),
          findsOneWidget,
        );
      },
    );

    testWidgets('Folder context menu Delete Folder deletes folder', (
      tester,
    ) async {
      final session = S3NomiSession(config: mockServer.config());
      await tester.runAsync(
        () => session.createFolder(folderPath: 'to_delete/'),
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

      expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

      // Right-click folder
      await tester.tap(
        find.byKey(AppKeys.folderTile(0)),
        buttons: kSecondaryMouseButton,
      );
      await tester.pumpAndSettleAsync();

      // Tap Delete Folder
      await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
      await tester.pumpAndSettleAsync();

      // Confirm dialog appears
      expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsOneWidget);
      await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFolder));
      await tester.pumpAndSettleAsync();

      // Verify folder is gone
      expect(find.byKey(AppKeys.folderTile(0)), findsNothing);
      expect(find.byKey(AppKeys.snackbarFolderDeleted), findsOneWidget);
    });

    testWidgets(
      'Folder deletion confirmation dialog Cancel keeps folder intact',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        await tester.runAsync(
          () => session.createFolder(folderPath: 'keep_folder/'),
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

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // Right-click folder
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();

        // Tap Delete Folder
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettleAsync();

        // Confirm dialog appears
        expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsOneWidget);

        // Tap Cancel
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFolder));
        await tester.pumpAndSettleAsync();

        // Verify dialog dismissed and folder still exists
        expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsNothing);
        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);
        expect(find.byKey(AppKeys.snackbarFolderDeleted), findsNothing);
      },
    );

    testWidgets(
      'Folder deletion displays progress bar, status, and completion feedback without freezing UI',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        await tester.runAsync(
          () => session.createFolder(folderPath: 'big_folder/'),
        );
        for (int i = 0; i < 20; i++) {
          mockServer.seedObject(
            session,
            ObjectMetadata(
              key: 'big_folder/item_$i.dat',
              sizeBytes: BigInt.from(100),
              lastModifiedEpochMs: 1700000000000,
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(100),
            ),
          );
        }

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

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // Right-click folder
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();

        // Tap Delete Folder
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettleAsync();

        // Confirm dialog appears
        expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFolder));
        await tester.pump();

        // Verify the deleting folder tile and progress bar appear
        expect(
          find.byKey(AppKeys.deletingFolderTile('big_folder/')),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.folderDeleteProgressBar('big_folder/')),
          findsOneWidget,
        );

        // UI should remain active and settle without hanging
        await tester.pumpAndSettleAsync();

        // Verify folder is gone and snackbar is displayed
        expect(find.byKey(AppKeys.folderTile(0)), findsNothing);
        expect(
          find.byKey(AppKeys.deletingFolderTile('big_folder/')),
          findsNothing,
        );
        expect(find.byKey(AppKeys.snackbarFolderDeleted), findsOneWidget);
      },
    );

    testWidgets(
      'File right-click displays Download, Inspect Durability, and Delete options',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'report_2026.pdf',
            sizeBytes: BigInt.from(2048),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'autonomi://{"chunks":["test_coord_123"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(2048),
          ),
        );

        ObjectMetadata? inspectedItem;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (item) {
                  inspectedItem = item;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Find object tile
        final fileFinder = find.byKey(AppKeys.fileTile(0));
        expect(fileFinder, findsOneWidget);

        // Perform secondary tap (right-click)
        await tester.tap(fileFinder, buttons: kSecondaryMouseButton);
        await tester.pumpAndSettleAsync();

        // Verify file context menu options are displayed
        expect(find.byKey(AppKeys.menuItemDownloadFile), findsOneWidget);
        expect(find.byKey(AppKeys.menuItemInspectFile), findsOneWidget);
        expect(find.byKey(AppKeys.menuItemDeleteFile), findsOneWidget);
        expect(find.text('Download File'), findsOneWidget);
        expect(find.text('Inspect Coordinates'), findsOneWidget);
        expect(find.text('Delete Object'), findsOneWidget);

        // Tapping Inspect Autonomi Coordinates triggers callback
        await tester.tap(find.byKey(AppKeys.menuItemInspectFile));
        await tester.pumpAndSettleAsync();

        expect(inspectedItem, isNotNull);
        expect(inspectedItem!.key, equals('report_2026.pdf'));
      },
    );

    testWidgets('File context menu Delete Object removes file from bucket', (
      tester,
    ) async {
      final session = S3NomiSession(config: mockServer.config());
      mockServer.seedObject(
        session,
        ObjectMetadata(
          key: 'file_to_delete.txt',
          sizeBytes: BigInt.from(512),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(512),
        ),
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

      expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

      // Right-click file
      await tester.tap(
        find.byKey(AppKeys.fileTile(0)),
        buttons: kSecondaryMouseButton,
      );
      await tester.pumpAndSettleAsync();

      // Tap Delete Object
      await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
      await tester.pumpAndSettleAsync();

      // Verify confirmation dialog appears
      expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);
      await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
      await tester.pumpAndSettleAsync();

      // Verify file is gone and snackbar displayed
      expect(find.byKey(AppKeys.fileTile(0)), findsNothing);
      expect(find.byKey(AppKeys.snackbarFileDeleted), findsOneWidget);
    });

    testWidgets('File deletion confirmation dialog Cancel keeps file intact', (
      tester,
    ) async {
      final session = S3NomiSession(config: mockServer.config());
      mockServer.seedObject(
        session,
        ObjectMetadata(
          key: 'important_file.txt',
          sizeBytes: BigInt.from(512),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(512),
        ),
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

      expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

      // Right-click file
      await tester.tap(
        find.byKey(AppKeys.fileTile(0)),
        buttons: kSecondaryMouseButton,
      );
      await tester.pumpAndSettleAsync();

      // Tap Delete Object
      await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
      await tester.pumpAndSettleAsync();

      // Verify confirmation dialog appears
      expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);

      // Tap Cancel
      await tester.tap(find.byKey(AppKeys.btnCancelDeleteFile));
      await tester.pumpAndSettleAsync();

      // Verify dialog dismissed and file still exists
      expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsNothing);
      expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);
      expect(find.byKey(AppKeys.snackbarFileDeleted), findsNothing);
    });

    testWidgets(
      'Download folder from context menu creates destination directory hierarchy',
      (tester) async {
        final tempDestDir = Directory.systemTemp.createTempSync(
          's3nomi_dl_test_',
        );
        addTearDown(() {
          if (tempDestDir.existsSync()) {
            tempDestDir.deleteSync(recursive: true);
          }
        });

        final session = S3NomiSession(config: mockServer.config());
        await tester.runAsync(
          () => session.createFolder(folderPath: 'assets/'),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => tempDestDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Right-click folder
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();

        // Tap Download Folder
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        // Verify the folder directory was created on disk in the selected directory
        final downloadedFolder = Directory('${tempDestDir.path}/assets');
        expect(downloadedFolder.existsSync(), isTrue);
        expect(
          find.byKey(AppKeys.snackbarDownloadFolderSuccess),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'Folder download displays progress bar, status, and completion percentage',
      (tester) async {
        final tempDestDir = Directory.systemTemp.createTempSync(
          's3nomi_dl_progress_test_',
        );
        addTearDown(() {
          if (tempDestDir.existsSync()) {
            tempDestDir.deleteSync(recursive: true);
          }
        });

        final session = S3NomiSession(config: mockServer.config());
        await tester.runAsync(() async {
          await session.createFolder(folderPath: 'media/');
          await session.uploadObject(
            key: 'media/track1.mp3',
            rawBytes: List<int>.filled(976, 0x41),
          );
          await session.uploadObject(
            key: 'media/track2.mp3',
            rawBytes: List<int>.filled(2000, 0x42),
          );
        });

        // Malicious traversal keys under the same prefix must be ignored during folder download
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'media/../escaped_dir/',
            sizeBytes: BigInt.zero,
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.zero,
          ),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'media/../escaped_file.bin',
            sizeBytes: BigInt.from(64),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(64),
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => tempDestDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Right-click media/ folder
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();

        // Tap Download Folder
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pump();

        // Verify the downloading folder tile appears with progress bar and percent
        expect(
          find.byKey(AppKeys.downloadingFolderTile('media/')),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.folderDownloadProgressBar('media/')),
          findsOneWidget,
        );

        await tester.pumpAndSettleAsync();
        expect(find.text('100%'), findsOneWidget);
        expect(find.textContaining('2 of 2 files downloaded'), findsOneWidget);
        expect(
          Directory('${tempDestDir.path}/escaped_dir').existsSync(),
          isFalse,
        );
      },
    );

    testWidgets('Folder 3-dots options button opens folder context menu', (
      tester,
    ) async {
      final session = S3NomiSession(config: mockServer.config());
      await tester.runAsync(() => session.createFolder(folderPath: 'photos/'));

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

      // Tap the 3-dots button on the folder tile
      await tester.tap(find.byKey(AppKeys.folderOptions(0)));
      await tester.pumpAndSettleAsync();

      expect(find.byKey(AppKeys.menuItemOpenFolder), findsOneWidget);
      expect(find.byKey(AppKeys.menuItemDownloadFolder), findsOneWidget);
      expect(find.byKey(AppKeys.menuItemDeleteFolder), findsOneWidget);
    });

    testWidgets('File 3-dots options button opens file context menu', (
      tester,
    ) async {
      final session = S3NomiSession(config: mockServer.config());
      mockServer.seedObject(
        session,
        ObjectMetadata(
          key: 'data.csv',
          sizeBytes: BigInt.from(128),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(128),
        ),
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

      // Tap the 3-dots button on the object tile
      await tester.tap(find.byKey(AppKeys.fileOptions(0)));
      await tester.pumpAndSettleAsync();

      expect(find.byKey(AppKeys.menuItemDownloadFile), findsOneWidget);
      expect(find.byKey(AppKeys.menuItemInspectFile), findsOneWidget);
      expect(find.byKey(AppKeys.menuItemDeleteFile), findsOneWidget);
    });

    testWidgets(
      'Gateway sync and delete failures surface accessible error banners and snackbars without removing local items',
      (tester) async {
        final closedPort = await tester.runAsync(() async {
          final s = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          final p = s.port;
          await s.close();
          return p;
        });
        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:$closedPort',
            tenant: 'err-tenant',
            bucket: 'err-bucket',
            accessKey: 'AKIA_TEST_KEY',
            secretKey: 'SECRET_TEST_KEY',
            passphrase: 'DeleteTestPass!2026',
          ),
        );
        addTearDown(session.dispose);
        await tester.runAsync(() => session.warmVaultKey());
        session.addObject(
          item: ObjectMetadata(
            key: 'keep_file.txt',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );
        session.addObject(
          item: ObjectMetadata(
            key: 'keep_folder/nested.txt',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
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
        for (int i = 0; i < 30; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
          if (find
              .byKey(AppKeys.bannerGatewaySyncError)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }

        // 1. Initial gateway sync failure surfaces banner_gateway_sync_error while preserving local items
        expect(find.byKey(AppKeys.bannerGatewaySyncError), findsOneWidget);
        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        // 2. Deleting a file when gateway is unreachable surfaces snackbar_file_delete_error and keeps tile_object_0
        await tester.tap(
          find.byKey(AppKeys.fileTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
        for (int i = 0; i < 30; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
          if (find
              .byKey(AppKeys.snackbarFileDeleteError)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }

        expect(find.byKey(AppKeys.snackbarFileDeleteError), findsOneWidget);
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);
        expect(
          session.listObjects().any((o) => o.key == 'keep_file.txt'),
          isTrue,
        );
        ScaffoldMessenger.of(tester.element(find.byType(StorageExplorerView)))
            .clearSnackBars();
        await tester.pumpAndSettleAsync();

        // 3. Deleting a folder when gateway is unreachable surfaces snackbar_folder_delete_error and keeps tile_folder_0
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFolder));
        for (int i = 0; i < 30; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
          if (find
              .byKey(AppKeys.snackbarFolderDeleteError)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }

        expect(find.byKey(AppKeys.snackbarFolderDeleteError), findsOneWidget);
        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);
        expect(
          session.listObjects().any((o) => o.key == 'keep_folder/nested.txt'),
          isTrue,
        );
      },
    );

    test('downloadObjectToPath rejects target file symlinks, dangling symlinks, and parent directory symlinks without modifying host files', () async {
      final session = S3NomiSession(config: mockServer.config());
      session.addObject(
        item: ObjectMetadata(
          key: 'pkg/secret.txt',
          sizeBytes: BigInt.from(64),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(64),
        ),
      );

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_symlink_dl_test_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final outsideDir = Directory('${tempDir.path}/outside_host')
        ..createSync(recursive: true);
      final workDir = Directory('${tempDir.path}/workspace')
        ..createSync(recursive: true);
      final victimFile = File('${outsideDir.path}/host_config.conf')
        ..writeAsStringSync('PROTECTED_HOST_CONTENT_2026');

      final fileSymlink = Link('${workDir.path}/symlink_to_victim.conf')
        ..createSync(victimFile.path);
      final danglingTarget = File('${outsideDir.path}/never_created.conf');
      final danglingSymlink = Link('${workDir.path}/dangling_link.conf')
        ..createSync(danglingTarget.path);
      final parentDirSymlink = Link('${workDir.path}/linked_outside_dir')
        ..createSync(outsideDir.path);

      for (final overwrite in [false, true]) {
        await expectLater(
          () => session.downloadObjectToPath(
            key: 'pkg/secret.txt',
            targetPath: fileSymlink.path,
            overwrite: overwrite,
          ),
          throwsA(predicate((e) => e.toString().contains('symlink'))),
        );
        expect(
          victimFile.readAsStringSync(),
          equals('PROTECTED_HOST_CONTENT_2026'),
        );

        await expectLater(
          () => session.downloadObjectToPath(
            key: 'pkg/secret.txt',
            targetPath: danglingSymlink.path,
            overwrite: overwrite,
          ),
          throwsA(predicate((e) => e.toString().contains('symlink'))),
        );
        expect(danglingTarget.existsSync(), isFalse);

        await expectLater(
          () => session.downloadObjectToPath(
            key: 'pkg/secret.txt',
            targetPath: '${parentDirSymlink.path}/host_config.conf',
            overwrite: overwrite,
          ),
          throwsA(predicate((e) => e.toString().contains('symlink'))),
        );
        await expectLater(
          () => session.downloadObjectToPath(
            key: 'pkg/secret.txt',
            targetPath: '${parentDirSymlink.path}/nested_dir/escaped.conf',
            overwrite: overwrite,
          ),
          throwsA(predicate((e) => e.toString().contains('symlink'))),
        );
        expect(
          victimFile.readAsStringSync(),
          equals('PROTECTED_HOST_CONTENT_2026'),
        );
        expect(
          Directory('${outsideDir.path}/nested_dir').existsSync(),
          isFalse,
        );
      }
    });

    testWidgets(
      'File deletion by key resists concurrent session.objects index shifts and never deletes neighboring files when target is already removed',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        for (final key in ['b_target.txt', 'c_neighbor.txt']) {
          mockServer.seedObject(
            session,
            ObjectMetadata(
              key: key,
              sizeBytes: BigInt.from(128),
              lastModifiedEpochMs: 1700000000000,
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(128),
            ),
          );
        }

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

        // Open delete confirmation dialog for tile_object_0 ('b_target.txt')
        await tester.tap(
          find.byKey(AppKeys.fileTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);

        // Simulate a concurrent object page / upload arriving while the dialog is open,
        // shifting indices in session.objects before confirmation is clicked.
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'a_prepended.txt',
            sizeBytes: BigInt.from(64),
            lastModifiedEpochMs: 1700000000001,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(64),
          ),
        );
        session.removeLocalObjects(keys: const ['b_target.txt']);
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'b_target.txt',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
        );
        // Now session.objects order is: ['c_neighbor.txt', 'a_prepended.txt', 'b_target.txt']
        // (index 0 is now 'c_neighbor.txt' instead of 'b_target.txt'!).

        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.snackbarFileDeleted), findsOneWidget);
        final remainingKeys = session.listObjects().map((o) => o.key).toList();
        expect(
          remainingKeys,
          containsAll(['a_prepended.txt', 'c_neighbor.txt']),
        );
        expect(remainingKeys, isNot(contains('b_target.txt')));

        ScaffoldMessenger.of(tester.element(find.byType(StorageExplorerView)))
            .clearSnackBars();
        await tester.pumpAndSettleAsync();

        // Now open delete confirmation for tile_object_0 ('a_prepended.txt'), but remove
        // 'a_prepended.txt' from session before confirming. Confirming must surface
        // snackbar_file_delete_error and MUST NOT fall back to index 0 ('c_neighbor.txt').
        await tester.tap(
          find.byKey(AppKeys.fileTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);

        session.removeLocalObjects(keys: const ['a_prepended.txt']);
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.snackbarFileDeleteError), findsOneWidget);
        expect(
          session.listObjects().map((o) => o.key).toList(),
          equals(['c_neighbor.txt']),
        );
      },
    );

    test('finishObjectSync(complete: true) preserves objects uploaded or created during an active gateway stream and adjusts quota on prune', () async {
      final session = S3NomiSession(
        config: mockServer.config(bucket: 'stream-sync-race-bucket'),
      );
      session.applyGatewaySnapshot(
        snapshot: GatewaySnapshot(
          buckets: const ['stream-sync-race-bucket'],
          objects: const [],
          objectsListed: false,
          datamapUpdates: const [],
          tenantUsedBytes: BigInt.from(2000),
          tenantQuotaBytes: BigInt.from(100000),
          tenantMonthlyUsedBytes: BigInt.from(2000),
          tenantMonthlyQuotaBytes: BigInt.from(100000),
        ),
      );

      // Pre-sync stale local object that no longer exists on the gateway
      session.addObject(
        item: ObjectMetadata(
          key: 'stale_pre_sync.bin',
          sizeBytes: BigInt.from(300),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(300),
        ),
      );
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(2300)));

      session.beginObjectSync();
      session.applyObjectPage(
        page: [
          ObjectMetadata(
            key: 'remote_page1.txt',
            sizeBytes: BigInt.from(100),
            lastModifiedEpochMs: 1700000000001,
            dataMap: 'autonomi://{"chunks":["p1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(100),
          ),
        ],
      );

      // Complete a single-file upload, a folder-worker addObject, and a createFolder while sync is in flight
      final uploaded = await session.uploadObject(
        key: 'in_flight_upload.bin',
        rawBytes: utf8.encode('uploaded during active stream'),
      );
      session.addObject(
        item: ObjectMetadata(
          key: 'in_flight_dir/worker_item.bin',
          sizeBytes: BigInt.from(400),
          lastModifiedEpochMs: 1700000000002,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(400),
        ),
      );
      expect(
        await session.createFolder(folderPath: 'in_flight_new_folder'),
        isTrue,
      );

      final finalCount = session.finishObjectSync(
        complete: true,
        streamCapped: false,
      );
      expect(finalCount, equals(BigInt.from(4)));

      final keys = session.listObjects().map((o) => o.key).toList()..sort();
      expect(
        keys,
        equals([
          'in_flight_dir/worker_item.bin',
          'in_flight_new_folder/',
          'in_flight_upload.bin',
          'remote_page1.txt',
        ]),
      );
      expect(keys, isNot(contains('stale_pre_sync.bin')));
      expect(
        session.getQuotaInfo().usedBytes,
        equals(BigInt.from(2000) + uploaded.sizeBytes + BigInt.from(400)),
      );
    });

    testWidgets(
      'Folder download and delete discover unpaged remote objects under the folder prefix instead of relying solely on cached session.objects',
      (tester) async {
        final cfg = mockServer.config(bucket: 'unpaged-prefix-bucket');
        final session = S3NomiSession(config: cfg);
        final remoteWriter = S3NomiSession(config: cfg);
        addTearDown(() {
          session.dispose();
          remoteWriter.dispose();
        });

        // Create the folder marker in session so the folder tile is visible in the explorer
        await tester.runAsync(
          () => session.createFolder(folderPath: 'remote_pkg/'),
        );

        final tempDestDir = Directory.systemTemp.createTempSync(
          's3nomi_unpaged_dl_test_',
        );
        addTearDown(() {
          if (tempDestDir.existsSync()) {
            tempDestDir.deleteSync(recursive: true);
          }
        });

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => tempDestDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Wait deterministically for the initial Rust FFI gateway sync to finish
        // before uploading remote-only objects via remoteWriter, so an in-flight
        // initial streamGatewayObjects call cannot ingest other_dir/keep.txt.
        final dynamic explorerState = tester.state(
          find.byType(StorageExplorerView),
        );
        for (
          var attempt = 0;
          attempt < 60 &&
              !((explorerState.debugHasCompletedInitialSync as bool) &&
                  !(explorerState.debugSyncInProgress as bool));
          attempt++
        ) {
          await tester.pumpAndSettleAsync();
        }
        expect(explorerState.debugHasCompletedInitialSync, isTrue);
        expect(explorerState.debugSyncInProgress, isFalse);

        // Now upload files directly to the gateway via remoteWriter so they exist on the
        // remote gateway under remote_pkg/, but are NOT yet cached in session.objects.
        await tester.runAsync(() async {
          await remoteWriter.uploadObject(
            key: 'remote_pkg/unpaged_a.txt',
            rawBytes: utf8.encode('Unpaged payload A'),
          );
          await remoteWriter.uploadObject(
            key: 'remote_pkg/nested/unpaged_b.txt',
            rawBytes: utf8.encode('Unpaged payload B'),
          );
          await remoteWriter.uploadObject(
            key: 'other_dir/keep.txt',
            rawBytes: utf8.encode('Keep untouched'),
          );
        });
        expect(
          session.listObjects().where((o) => o.key != 'remote_pkg/').isEmpty,
          isTrue,
        );

        // 1. Download remote_pkg/ via context menu; _downloadFolder must query the remote
        // prefix and download both unpaged files to disk.
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        final downloadedA = File(
          '${tempDestDir.path}/remote_pkg/unpaged_a.txt',
        );
        final downloadedB = File(
          '${tempDestDir.path}/remote_pkg/nested/unpaged_b.txt',
        );
        for (
          var attempt = 0;
          attempt < 60 &&
              !(downloadedA.existsSync() && downloadedB.existsSync());
          attempt++
        ) {
          await tester.pumpAndSettleAsync();
        }
        expect(downloadedA.existsSync(), isTrue);
        expect(downloadedA.readAsStringSync(), equals('Unpaged payload A'));
        expect(downloadedB.existsSync(), isTrue);
        expect(downloadedB.readAsStringSync(), equals('Unpaged payload B'));
        expect(
          session.listObjects().any((o) => o.key == 'other_dir/keep.txt'),
          isFalse,
        );

        // 2. Evict remote_pkg/nested/unpaged_b.txt from local session.objects so only
        // remote_pkg/unpaged_a.txt is known locally, then delete remote_pkg/.
        // deleteFolderRemote must list the remote prefix and delete unpaged_b.txt on the gateway too.
        session.removeLocalObjects(
          keys: const ['remote_pkg/nested/unpaged_b.txt'],
        );
        expect(
          session.listObjects().any(
            (o) => o.key == 'remote_pkg/nested/unpaged_b.txt',
          ),
          isFalse,
        );

        await tester.runAsync(
          () => session.deleteFolder(folderPrefix: 'remote_pkg/'),
        );

        final remainingRemoteKeys = <String>[];
        await tester.runAsync(() async {
          final remoteSource = remoteWriter.objectStreamSource();
          try {
            await for (final page in streamGatewayObjects(
              source: remoteSource,
            )) {
              for (final obj in page) {
                remainingRemoteKeys.add(obj.key);
              }
            }
          } finally {
            remoteSource.dispose();
          }
        });
        expect(remainingRemoteKeys, equals(['other_dir/keep.txt']));
      },
    );

    testWidgets(
      'Concurrent downloads of same-leaf-name folders from different parent prefixes reserve distinct local target directories before async listing completes',
      (tester) async {
        final cfg = mockServer.config(bucket: 'same-leaf-dl-bucket');
        final session = S3NomiSession(config: cfg);
        final remoteWriter = S3NomiSession(config: cfg);
        addTearDown(() {
          session.dispose();
          remoteWriter.dispose();
        });

        // Create two parent folders in session: team_a/ and team_b/, each containing a child 'reports/'
        await tester.runAsync(() async {
          await session.createFolder(folderPath: 'team_a/reports/');
          await session.createFolder(folderPath: 'team_b/reports/');
          await remoteWriter.uploadObject(
            key: 'team_a/reports/summary.txt',
            rawBytes: utf8.encode('Team A Report'),
          );
          await remoteWriter.uploadObject(
            key: 'team_b/reports/summary.txt',
            rawBytes: utf8.encode('Team B Report'),
          );
        });

        final tempDestDir = Directory.systemTemp.createTempSync(
          's3nomi_same_leaf_dl_',
        );
        addTearDown(() {
          if (tempDestDir.existsSync()) {
            tempDestDir.deleteSync(recursive: true);
          }
        });

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => tempDestDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final dynamic explorerState = tester.state(
          find.byType(StorageExplorerView),
        );
        for (
          var attempt = 0;
          attempt < 60 &&
              !((explorerState.debugHasCompletedInitialSync as bool) &&
                  !(explorerState.debugSyncInProgress as bool));
          attempt++
        ) {
          await tester.pumpAndSettleAsync();
        }
        expect(explorerState.debugHasCompletedInitialSync, isTrue);
        expect(explorerState.debugSyncInProgress, isFalse);

        // Navigate into team_a/ and start downloading team_a/reports/
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        // Navigate up, into team_b/, and download team_b/reports/ into the same tempDestDir
        await tester.tap(find.byKey(AppKeys.btnNavigateUp));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.folderTile(1)));
        await tester.pumpAndSettleAsync();
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        final fileA = File('${tempDestDir.path}/reports/summary.txt');
        final fileB = File('${tempDestDir.path}/reports (1)/summary.txt');
        for (
          var attempt = 0;
          attempt < 60 && !(fileA.existsSync() && fileB.existsSync());
          attempt++
        ) {
          await tester.pumpAndSettleAsync();
        }
        expect(fileA.existsSync(), isTrue);
        expect(fileA.readAsStringSync(), equals('Team A Report'));
        expect(fileB.existsSync(), isTrue);
        expect(fileB.readAsStringSync(), equals('Team B Report'));
      },
    );

    testWidgets(
      'Folder download prompts overwrite confirmation when local destination files already exist and respects Cancel vs Overwrite',
      (tester) async {
        final cfg = mockServer.config(bucket: 'overwrite-confirm-bucket');
        final session = S3NomiSession(config: cfg);

        await tester.runAsync(() async {
          await session.createFolder(folderPath: 'docs/');
          await session.uploadObject(
            key: 'docs/readme.txt',
            rawBytes: utf8.encode('Remote S3 Content v2'),
          );
        });

        final tempDestDir = Directory.systemTemp.createTempSync(
          's3nomi_overwrite_dl_',
        );
        addTearDown(() {
          if (tempDestDir.existsSync()) {
            tempDestDir.deleteSync(recursive: true);
          }
        });

        // Pre-seed a conflicting local file at <tempDestDir>/docs/readme.txt
        final existingDir = Directory('${tempDestDir.path}/docs')
          ..createSync(recursive: true);
        final existingFile = File('${existingDir.path}/readme.txt')
          ..writeAsStringSync('Local Unsaved Edits v1');

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => tempDestDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // 1. Trigger Download Folder and choose Cancel in the overwrite confirmation dialog
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.dialogConfirmOverwrite), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnOverwriteCancel));
        await tester.pumpAndSettleAsync();

        expect(
          existingFile.readAsStringSync(),
          equals('Local Unsaved Edits v1'),
        );

        // 2. Trigger Download Folder again and choose Overwrite in the confirmation dialog
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.dialogConfirmOverwrite), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnOverwriteConfirm));
        await tester.pumpAndSettleAsync();

        expect(existingFile.readAsStringSync(), equals('Remote S3 Content v2'));
      },
    );

    testWidgets(
      'Uploading an empty folder hierarchy creates all nested folder markers on S3 and shows success feedback',
      (tester) async {
        final cfg = mockServer.config(bucket: 'empty-dir-upload-bucket');
        final session = S3NomiSession(config: cfg);

        final tempSrcDir = Directory.systemTemp.createTempSync(
          's3nomi_empty_tree_src_',
        );
        addTearDown(() {
          if (tempSrcDir.existsSync()) {
            tempSrcDir.deleteSync(recursive: true);
          }
        });
        final rootUploadDir = Directory('${tempSrcDir.path}/empty_project')
          ..createSync();
        Directory('${rootUploadDir.path}/nested_a/nested_b')
            .createSync(recursive: true);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => rootUploadDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnPickFolder));
        await tester.pumpAndSettleAsync();

        expect(
          find.textContaining('Uploaded folder "empty_project"'),
          findsOneWidget,
        );
        final keys = session.listObjects().map((o) => o.key).toSet();
        expect(keys, contains('empty_project/'));
        expect(keys, contains('empty_project/nested_a/'));
        expect(keys, contains('empty_project/nested_a/nested_b/'));
      },
    );

    testWidgets(
      'Folder download deduplicates colliding sanitized RLO filenames (invoice_fdp.exe and invoice_\\u202efdp.exe) without clobbering (36.2)',
      (tester) async {
        final cfg = mockServer.config(bucket: 'rlo-dedup-folder-bucket');
        final session = S3NomiSession(config: cfg);

        await tester.runAsync(() async {
          await session.createFolder(folderPath: 'docs/');
          await session.uploadObject(
            key: 'docs/invoice_fdp.exe',
            rawBytes: utf8.encode('Plain clean payload'),
          );
          await session.uploadObject(
            key: 'docs/invoice_\u{202e}fdp.exe',
            rawBytes: utf8.encode('RLO spoofed payload'),
          );
        });

        final tempDestDir = Directory.systemTemp.createTempSync(
          's3nomi_rlo_dedup_',
        );
        addTearDown(() {
          if (tempDestDir.existsSync()) {
            tempDestDir.deleteSync(recursive: true);
          }
        });

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => tempDestDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        final docsDir = Directory('${tempDestDir.path}/docs');
        expect(docsDir.existsSync(), isTrue);
        final fileClean = File('${docsDir.path}/invoice_fdp.exe');
        final fileDedup = File('${docsDir.path}/invoice_fdp (1).exe');
        expect(fileClean.existsSync(), isTrue);
        expect(fileDedup.existsSync(), isTrue);
        expect(fileClean.readAsStringSync(), equals('Plain clean payload'));
        expect(fileDedup.readAsStringSync(), equals('RLO spoofed payload'));
        expect(
          docsDir.listSync().where((e) => e.path.contains('\u202e')).toList(),
          isEmpty,
        );
      },
    );

    testWidgets(
      'EncryptedSiv folder download hydrates prefix coordinates before deriving scoped worker session and decrypts nested files cleanly',
      (tester) async {
        final cfg = mockServer.config(bucket: 'siv-folder-dl-bucket');
        final session = S3NomiSession(config: cfg);
        addTearDown(session.dispose);
        session.setObjectPathEncryptionMode(
          mode: ObjectPathEncryptionMode.encryptedSiv,
        );

        await tester.runAsync(() async {
          await session.initializeBucketVaultCanary();
          await session.uploadObjectWithOptions(
            key: 'vault_pkg/alpha.txt',
            rawBytes: utf8.encode('Encrypted SIV alpha'),
            isSync: true,
            standalone: true,
          );
          await session.uploadObjectWithOptions(
            key: 'vault_pkg/sub/beta.txt',
            rawBytes: utf8.encode('Encrypted SIV beta'),
            isSync: true,
            standalone: true,
          );
        });

        final tempDestDir = Directory.systemTemp.createTempSync(
          's3nomi_siv_folder_dl_',
        );
        addTearDown(() {
          if (tempDestDir.existsSync()) {
            tempDestDir.deleteSync(recursive: true);
          }
        });

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => tempDestDir.path,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await tester.pumpAndSettleAsync();

        final alphaFile = File('${tempDestDir.path}/vault_pkg/alpha.txt');
        final betaFile = File('${tempDestDir.path}/vault_pkg/sub/beta.txt');
        expect(alphaFile.existsSync(), isTrue);
        expect(betaFile.existsSync(), isTrue);
        expect(alphaFile.readAsStringSync(), equals('Encrypted SIV alpha'));
        expect(betaFile.readAsStringSync(), equals('Encrypted SIV beta'));
      },
    );
  });
}
