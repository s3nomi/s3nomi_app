import 'dart:convert';
import 'dart:typed_data';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';

import 'test_helpers/mock_s3_server.dart';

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
  const vmEndpoint = String.fromEnvironment('S3NOMI_VM_ENDPOINT');
  const vmTenant = String.fromEnvironment('S3NOMI_VM_TENANT');
  const vmBucket = String.fromEnvironment('S3NOMI_VM_BUCKET');
  const vmAccessKey = String.fromEnvironment('S3NOMI_VM_ACCESS_KEY');
  const vmSecretKey = String.fromEnvironment('S3NOMI_VM_SECRET_KEY');
  const vmPassphrase = String.fromEnvironment(
    'S3NOMI_VM_PASSPHRASE',
    defaultValue: 'LiveVmDesktopVaultPass!2026',
  );
  final useLiveVm =
      vmEndpoint.isNotEmpty && vmAccessKey.isNotEmpty && vmSecretKey.isNotEmpty;
  MockS3Server? mockServer;

  setUpAll(() async {
    await RustLib.init();
    if (!useLiveVm) {
      mockServer = await MockS3Server.start();
    }
  });

  tearDownAll(() async {
    await mockServer?.stop();
  });

  testWidgets('End-to-End s3nomi Zero-Knowledge Vault Functional Walkthrough', (
    WidgetTester tester,
  ) async {
    await binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() async {
      await binding.setSurfaceSize(null);
    });
    final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
    addTearDown(session.dispose);
    if (!kIsWeb) {
      final tempDownloadsDir = createLocalTempDirectorySync(
        's3nomi_simple_dl_',
      );
      addTearDown(() => deleteLocalDirectorySync(tempDownloadsDir));
      session.setDownloadsDirOverride(path: tempDownloadsDir);
    }
    await tester.pumpWidget(S3nomiApp(session: session));
    await tester.pumpAndSettle();

    // 1. ConnectionView: Enter credentials & master passphrase, verify live UI & connect
    expect(find.textContaining('s3nomi Client'), findsOneWidget);
    expect(find.text('s3nomi Zero-Knowledge Vault'), findsOneWidget);
    expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
    await _expandAdvancedManualEntry(tester);

    if (useLiveVm) {
      // Leave tenant and bucket blank to verify auto-discovery via ListBuckets + x-s3nomi-tenant-* headers
      await tester.enterText(find.byKey(AppKeys.inputEndpoint), vmEndpoint);
      await tester.enterText(find.byKey(AppKeys.inputTenant), '');
      await tester.enterText(find.byKey(AppKeys.inputBucket), '');
      await tester.enterText(find.byKey(AppKeys.inputAccessKey), vmAccessKey);
      await tester.enterText(find.byKey(AppKeys.inputSecretKey), vmSecretKey);
      await tester.enterText(find.byKey(AppKeys.inputPassphrase), vmPassphrase);
    } else {
      final cfg = mockServer!.config();
      await tester.enterText(find.byKey(AppKeys.inputEndpoint), cfg.endpoint);
      await tester.enterText(find.byKey(AppKeys.inputTenant), cfg.tenant);
      await tester.enterText(find.byKey(AppKeys.inputBucket), cfg.bucket);
      await tester.enterText(find.byKey(AppKeys.inputAccessKey), cfg.accessKey);
      await tester.enterText(find.byKey(AppKeys.inputSecretKey), cfg.secretKey);
      await tester.enterText(
        find.byKey(AppKeys.inputPassphrase),
        cfg.passphrase,
      );
    }
    await tester.pumpAndSettle();

    final connectBtn = find.byKey(AppKeys.btnConnect);
    await tester.ensureVisible(connectBtn);
    await tester.tap(connectBtn);
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    if (find.byKey(AppKeys.inputConfirmPassphrase).evaluate().isNotEmpty) {
      final expectedPass = useLiveVm
          ? vmPassphrase
          : mockServer!.config().passphrase;
      await tester.enterText(
        find.byKey(AppKeys.inputConfirmPassphrase),
        expectedPass,
      );
      await tester.ensureVisible(connectBtn);
      await tester.tap(connectBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
    }

    if (useLiveVm) {
      if (vmTenant.isNotEmpty) {
        expect(session.getConfig().tenant, equals(vmTenant));
      }
      if (vmBucket.isNotEmpty) {
        expect(session.currentBucket(), equals(vmBucket));
      }
      final quota = session.getQuotaInfo();
      expect(
        quota.totalBytes,
        greaterThanOrEqualTo(BigInt.from(100 * 1024 * 1024 * 1024)),
      );
      expect(quota.monthlyTotalBytes, greaterThan(BigInt.zero));
    }

    // 2. StorageExplorerView: Create a folder, navigate into it and back up via breadcrumbs
    expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);
    if (useLiveVm) {
      for (final obj in List<ObjectMetadata>.from(session.listObjects())) {
        try {
          await session.removeObject(key: obj.key);
        } catch (_) {}
      }
      final refreshBtn = find.byKey(AppKeys.btnRefreshObjects);
      if (refreshBtn.evaluate().isNotEmpty) {
        await tester.tap(refreshBtn);
        await tester.pumpAndSettle();
      }
    }
    await tester.tap(find.byKey(AppKeys.btnNewFolder));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);
    await tester.enterText(
      find.byKey(AppKeys.inputNewFolderName),
      'enterprise_docs',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(AppKeys.btnConfirmCreateFolder));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();

    expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);
    await tester.tap(find.byKey(AppKeys.folderTile(0)));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.crumbRoot), findsOneWidget);
    expect(
      find.byKey(AppKeys.breadcrumbSegment('enterprise_docs')),
      findsOneWidget,
    );
    await tester.tap(find.byKey(AppKeys.btnNavigateUp));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.crumbRoot), findsNothing);

    // 3. Cryptographic Payload Studio: Slice chunk, encrypt (H >= 7.9), and upload object
    await tester.tap(find.byKey(AppKeys.fabUpload));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(AppKeys.btnOpenCustomPayload));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.dialogUpload), findsOneWidget);
    expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);

    await tester.ensureVisible(find.byKey(AppKeys.btnSliceChunk));
    await tester.tap(find.byKey(AppKeys.btnSliceChunk));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.textSliceChunkInfo), findsOneWidget);

    await tester.ensureVisible(find.byKey(AppKeys.btnEncrypt));
    await tester.tap(find.byKey(AppKeys.btnEncrypt));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.entropySuccessBadge), findsOneWidget);

    await tester.ensureVisible(find.byKey(AppKeys.btnSubmitUpload));
    await tester.tap(find.byKey(AppKeys.btnSubmitUpload));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

    // 4. Download encrypted object to session Downloads directory (or streaming WebDownloadObserver on Chrome) and verify plaintext roundtrip
    final downloadsDir = session.getDownloadsDir();
    final downloadedPath = '$downloadsDir/confidential_document.txt';
    final webDownloadChunks = BytesBuilder(copy: false);
    bool webDownloadDone = false;
    if (kIsWeb) {
      setDebugWebDownloadObserver(
        WebDownloadObserver(
          onDownloadChunk: (name, idx, bytes) {
            if (name.endsWith('confidential_document.txt')) {
              webDownloadChunks.add(Uint8List.fromList(bytes));
            }
          },
          onDownloadComplete: (name, total, hash) {
            if (name.endsWith('confidential_document.txt')) {
              webDownloadDone = true;
            }
          },
        ),
      );
      addTearDown(() => setDebugWebDownloadObserver(null));
    } else {
      deleteLocalFileSync(downloadedPath);
    }
    await tester.tap(find.byKey(AppKeys.fileOptions(0)));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(AppKeys.menuItemDownloadFile));
    for (int i = 0; i < 20; i++) {
      await tester.pump(const Duration(milliseconds: 150));
      if (find.byKey(AppKeys.snackbarDownloadSuccess).evaluate().isNotEmpty) {
        break;
      }
    }
    if (kIsWeb) {
      expect(webDownloadDone, isTrue);
      expect(
        utf8.decode(webDownloadChunks.takeBytes()),
        equals(
          'This is plaintext company data that must never be sent in the clear.',
        ),
      );
      setDebugWebDownloadObserver(null);
    } else {
      expect(localFileExistsSync(downloadedPath), isTrue);
      expect(
        readLocalFileStringSync(downloadedPath),
        equals(
          'This is plaintext company data that must never be sent in the clear.',
        ),
      );
      deleteLocalFileSync(downloadedPath);
    }
    await tester.pumpAndSettle();

    // 5. Inspect Autonomi Decentralized Durability Coordinates
    await tester.tap(find.byKey(AppKeys.fileOptions(0)));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(AppKeys.menuItemInspectFile));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.viewDurabilityInspector), findsOneWidget);
    expect(find.byKey(AppKeys.textCoordDatamap), findsOneWidget);
    await tester.tap(find.byKey(AppKeys.btnBackDurability));
    await tester.pumpAndSettle();

    // 6. Settings & Multi-Design System Shells: Dark Mode, Themes, Cupertino & Fluent UI
    await tester.tap(find.byKey(AppKeys.openSettingsButton));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(AppKeys.themeModeDark));
    await tester.tap(find.byKey(AppKeys.themeModeDark));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(AppKeys.colorPreset('forestEmerald')),
    );
    await tester.tap(find.byKey(AppKeys.colorPreset('forestEmerald')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(AppKeys.designSystemCupertino));
    await tester.tap(find.byKey(AppKeys.designSystemCupertino));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.cupertinoShell), findsOneWidget);

    await tester.tap(find.byKey(AppKeys.openSettingsButton));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(AppKeys.designSystemFluent));
    await tester.tap(find.byKey(AppKeys.designSystemFluent));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.fluentShell), findsOneWidget);

    await tester.tap(find.byKey(AppKeys.openSettingsButton));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(AppKeys.themeModeLight));
    await tester.tap(find.byKey(AppKeys.themeModeLight));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(AppKeys.designSystemMaterial));
    await tester.tap(find.byKey(AppKeys.designSystemMaterial));
    await tester.pumpAndSettle();
    expect(find.byKey(AppKeys.materialShell), findsOneWidget);

    if (useLiveVm) {
      // 8. Live VM Multi-File Directory Drag-and-Drop Upload, Folder Download, and Cleanup
      if (find.byKey(AppKeys.closeSettingsButton).evaluate().isNotEmpty) {
        await tester.tap(find.byKey(AppKeys.closeSettingsButton));
        await tester.pumpAndSettle();
      }
      await tester.tap(find.byKey(AppKeys.navExplorer));
      await tester.pumpAndSettle();

      final tempRoot = createLocalTempDirectorySync('s3nomi_live_drop_');
      final dropDirPath = '$tempRoot/live_drop_bundle';
      final nestedDirPath = '$dropDirPath/nested';
      createLocalDirectorySync(nestedDirPath);
      const alphaContent = 'pub fn verify_live_drop() -> u64 { 42 }\n';
      const betaContent =
          'Nested live VM folder upload & download verification payload.\n';
      writeLocalFileStringSync('$dropDirPath/alpha.rs', alphaContent);
      writeLocalFileStringSync('$nestedDirPath/beta.txt', betaContent);

      final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
      dropTarget.onDragDone!(
        DropDoneDetails(
          files: [DropItemDirectory(dropDirPath, const [])],
          localPosition: const Offset(200, 200),
          globalPosition: const Offset(200, 200),
        ),
      );

      for (int i = 0; i < 40; i++) {
        await tester.pump(const Duration(milliseconds: 200));
        final keys = session.listObjects().map((o) => o.key).toSet();
        if (keys.contains('live_drop_bundle/alpha.rs') &&
            keys.contains('live_drop_bundle/nested/beta.txt')) {
          break;
        }
      }
      await tester.pumpAndSettle();
      ScaffoldMessenger.of(
        tester.element(find.byKey(AppKeys.viewStorageExplorer)),
      ).clearSnackBars();
      await tester.pumpAndSettle();

      final dlFolderPath = '$downloadsDir/live_drop_bundle';
      if (localDirectoryExistsSync(dlFolderPath)) {
        deleteLocalDirectorySync(dlFolderPath);
      }

      // Download the uploaded folder's files via S3NomiSession.downloadObjectToPath and verify decrypted tree on disk
      createLocalDirectorySync('$dlFolderPath/nested');
      await session.downloadObjectToPath(
        key: 'live_drop_bundle/alpha.rs',
        targetPath: '$dlFolderPath/alpha.rs',
        overwrite: true,
      );
      await session.downloadObjectToPath(
        key: 'live_drop_bundle/nested/beta.txt',
        targetPath: '$dlFolderPath/nested/beta.txt',
        overwrite: true,
      );
      expect(
        readLocalFileStringSync('$dlFolderPath/alpha.rs'),
        equals(alphaContent),
      );
      expect(
        readLocalFileStringSync('$dlFolderPath/nested/beta.txt'),
        equals(betaContent),
      );

      if (localDirectoryExistsSync(dlFolderPath)) {
        deleteLocalDirectorySync(dlFolderPath);
      }
      if (localDirectoryExistsSync(tempRoot)) {
        deleteLocalDirectorySync(tempRoot);
      }

      await session.deleteFolder(folderPrefix: 'live_drop_bundle/');
      await session.deleteFolder(folderPrefix: 'enterprise_docs/');
      await session.removeObject(key: 'confidential_document.txt');
      await tester.pumpAndSettle();
    }
  });
}
