import 'dart:convert';
import 'dart:io';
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
import 'package:s3nomi_app/src/views/secure_code_view.dart';
import 'test_helpers/mock_s3_server.dart';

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
  final useLiveVm = vmEndpoint.isNotEmpty && vmAccessKey.isNotEmpty && vmSecretKey.isNotEmpty;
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

  testWidgets('End-to-End S3nomi Zero-Knowledge Vault Functional Walkthrough', (WidgetTester tester) async {
    await binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() async {
      await binding.setSurfaceSize(null);
    });
    final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
    addTearDown(session.dispose);
    if (!kIsWeb) {
      final tempDownloadsDir = createLocalTempDirectorySync('s3nomi_simple_dl_');
      addTearDown(() => deleteLocalDirectorySync(tempDownloadsDir));
      session.setDownloadsDirOverride(path: tempDownloadsDir);
    }
    await tester.pumpWidget(S3nomiApp(session: session));
    await tester.pumpAndSettle();

    // 1. ConnectionView: Enter credentials & master passphrase, verify live UI & connect
    expect(find.textContaining('S3nomi Client'), findsOneWidget);
    expect(find.text('S3nomi Zero-Knowledge Vault'), findsOneWidget);
    expect(find.byKey(const Key('view_connection')), findsOneWidget);

    if (useLiveVm) {
      // Leave tenant and bucket blank to verify auto-discovery via ListBuckets + x-s3nomi-tenant-* headers
      await tester.enterText(find.byKey(const Key('input_endpoint')), vmEndpoint);
      await tester.enterText(find.byKey(const Key('input_tenant')), '');
      await tester.enterText(find.byKey(const Key('input_bucket')), '');
      await tester.enterText(find.byKey(const Key('input_access_key')), vmAccessKey);
      await tester.enterText(find.byKey(const Key('input_secret_key')), vmSecretKey);
      await tester.enterText(find.byKey(const Key('input_passphrase')), vmPassphrase);
    } else {
      final cfg = mockServer!.config();
      await tester.enterText(find.byKey(const Key('input_endpoint')), cfg.endpoint);
      await tester.enterText(find.byKey(const Key('input_tenant')), cfg.tenant);
      await tester.enterText(find.byKey(const Key('input_bucket')), cfg.bucket);
      await tester.enterText(find.byKey(const Key('input_access_key')), cfg.accessKey);
      await tester.enterText(find.byKey(const Key('input_secret_key')), cfg.secretKey);
      await tester.enterText(find.byKey(const Key('input_passphrase')), cfg.passphrase);
    }
    await tester.pumpAndSettle();

    final connectBtn = find.byKey(const Key('btn_connect'));
    await tester.ensureVisible(connectBtn);
    await tester.tap(connectBtn);
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    if (find.byKey(const Key('input_confirm_passphrase')).evaluate().isNotEmpty) {
      final expectedPass = useLiveVm ? vmPassphrase : mockServer!.config().passphrase;
      await tester.enterText(
        find.byKey(const Key('input_confirm_passphrase')),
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
      expect(quota.totalBytes, greaterThanOrEqualTo(BigInt.from(100 * 1024 * 1024 * 1024)));
      expect(quota.monthlyTotalBytes, greaterThan(BigInt.zero));
    }

    // 2. StorageExplorerView: Create a folder, navigate into it and back up via breadcrumbs
    expect(find.byKey(const Key('view_storage_explorer')), findsOneWidget);
    if (useLiveVm) {
      for (final obj in List<ObjectMetadata>.from(session.listObjects())) {
        try {
          await session.removeObject(key: obj.key);
        } catch (_) {}
      }
      final refreshBtn = find.byKey(const Key('btn_refresh_objects'));
      if (refreshBtn.evaluate().isNotEmpty) {
        await tester.tap(refreshBtn);
        await tester.pumpAndSettle();
      }
    }
    await tester.tap(find.byKey(const Key('btn_new_folder')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('input_new_folder_name')), findsOneWidget);
    await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'enterprise_docs');
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('btn_confirm_create_folder')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);
    await tester.tap(find.byKey(const Key('tile_folder_0')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('crumb_enterprise_docs')), findsOneWidget);
    await tester.tap(find.byKey(const Key('btn_navigate_up')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('crumb_root')), findsOneWidget);

    // 3. Cryptographic Payload Studio: Slice chunk, encrypt (H >= 7.9), and upload object
    await tester.tap(find.byKey(const Key('fab_upload')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('btn_open_custom_payload')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('dialog_upload')), findsOneWidget);
    expect(find.byKey(const Key('entropy_warning_badge')), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('btn_slice_chunk')));
    await tester.tap(find.byKey(const Key('btn_slice_chunk')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('text_slice_chunk_info')), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('btn_encrypt')));
    await tester.tap(find.byKey(const Key('btn_encrypt')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('entropy_success_badge')), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('btn_submit_upload')));
    await tester.tap(find.byKey(const Key('btn_submit_upload')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('tile_object_0')), findsOneWidget);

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
    await tester.tap(find.byKey(const Key('btn_object_options_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('menu_item_download_file')));
    for (int i = 0; i < 20; i++) {
      await tester.pump(const Duration(milliseconds: 150));
      if (find.byKey(const Key('snackbar_download_success')).evaluate().isNotEmpty) {
        break;
      }
    }
    if (kIsWeb) {
      expect(webDownloadDone, isTrue);
      expect(
        utf8.decode(webDownloadChunks.takeBytes()),
        equals('This is plaintext company data that must never be sent in the clear.'),
      );
      setDebugWebDownloadObserver(null);
    } else {
      expect(localFileExistsSync(downloadedPath), isTrue);
      expect(
        readLocalFileStringSync(downloadedPath),
        equals('This is plaintext company data that must never be sent in the clear.'),
      );
      deleteLocalFileSync(downloadedPath);
    }
    await tester.pumpAndSettle();

    // 5. Inspect Autonomi Decentralized Durability Coordinates
    await tester.tap(find.byKey(const Key('btn_object_options_0')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('menu_item_inspect_file')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('view_durability_inspector')), findsOneWidget);
    expect(find.byKey(const Key('text_coord_datamap')), findsOneWidget);
    await tester.tap(find.byKey(const Key('btn_back_durability')));
    await tester.pumpAndSettle();

    // 6. DRM Code Vault: Render zero-text code canvas, scroll viewport, and switch source files
    await tester.tap(find.byKey(const Key('nav_code_vault')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    expect(find.byType(SecureCodeView), findsOneWidget);
    expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);
    await tester.drag(find.byKey(const Key('drm_dumb_canvas')), const Offset(0, -140));
    await tester.pumpAndSettle();

    // 7. Settings & Multi-Design System Shells: Dark Mode, Themes, Cupertino & Fluent UI
    await tester.tap(find.byKey(const Key('open_settings_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('theme_mode_dark')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('preset_forestEmerald')));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byKey(const Key('design_system_cupertino')));
    await tester.tap(find.byKey(const Key('design_system_cupertino')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('cupertino_shell')), findsOneWidget);

    await tester.tap(find.byKey(const Key('open_settings_button')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('design_system_fluent')));
    await tester.tap(find.byKey(const Key('design_system_fluent')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('fluent_shell')), findsOneWidget);

    await tester.tap(find.byKey(const Key('open_settings_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('theme_mode_light')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('design_system_material')));
    await tester.tap(find.byKey(const Key('design_system_material')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('material_shell')), findsOneWidget);

    if (useLiveVm) {
      // 8. Live VM Multi-File Directory Drag-and-Drop Upload, Folder Download, and Cleanup
      if (find.byKey(const Key('close_settings_button')).evaluate().isNotEmpty) {
        await tester.tap(find.byKey(const Key('close_settings_button')));
        await tester.pumpAndSettle();
      }
      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();

      final tempRoot = Directory.systemTemp.createTempSync('s3nomi_live_drop_');
      final dropDir = Directory('${tempRoot.path}/live_drop_bundle')..createSync(recursive: true);
      final nestedDir = Directory('${dropDir.path}/nested')..createSync(recursive: true);
      const alphaContent = 'pub fn verify_live_drop() -> u64 { 42 }\n';
      const betaContent = 'Nested live VM folder upload & download verification payload.\n';
      File('${dropDir.path}/alpha.rs').writeAsStringSync(alphaContent);
      File('${nestedDir.path}/beta.txt').writeAsStringSync(betaContent);

      final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
      dropTarget.onDragDone!(
        DropDoneDetails(
          files: [DropItemDirectory(dropDir.path, const [])],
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
        tester.element(find.byKey(const Key('view_storage_explorer'))),
      ).clearSnackBars();
      await tester.pumpAndSettle();

      final dlFolderDir = Directory('$downloadsDir/live_drop_bundle');
      if (dlFolderDir.existsSync()) {
        dlFolderDir.deleteSync(recursive: true);
      }

      // Download the uploaded folder's files via S3NomiSession.downloadObjectToPath and verify decrypted tree on disk
      Directory('${dlFolderDir.path}/nested').createSync(recursive: true);
      await session.downloadObjectToPath(
        key: 'live_drop_bundle/alpha.rs',
        targetPath: '${dlFolderDir.path}/alpha.rs',
        overwrite: true,
      );
      await session.downloadObjectToPath(
        key: 'live_drop_bundle/nested/beta.txt',
        targetPath: '${dlFolderDir.path}/nested/beta.txt',
        overwrite: true,
      );
      expect(File('${dlFolderDir.path}/alpha.rs').readAsStringSync(), equals(alphaContent));
      expect(File('${dlFolderDir.path}/nested/beta.txt').readAsStringSync(), equals(betaContent));

      if (dlFolderDir.existsSync()) {
        dlFolderDir.deleteSync(recursive: true);
      }
      if (tempRoot.existsSync()) {
        tempRoot.deleteSync(recursive: true);
      }

      await session.deleteFolder(folderPrefix: 'live_drop_bundle/');
      await session.deleteFolder(folderPrefix: 'enterprise_docs/');
      await session.removeObject(key: 'confidential_document.txt');
      await tester.pumpAndSettle();
    }
  });
}
