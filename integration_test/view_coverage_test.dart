import 'dart:convert';
import 'dart:typed_data';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';
import 'test_helpers/s3nomi_fixture.dart';

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;
  const vmEndpoint = String.fromEnvironment('S3NOMI_VM_ENDPOINT');
  const vmTenant = String.fromEnvironment('S3NOMI_VM_TENANT');
  const vmBucket = String.fromEnvironment('S3NOMI_VM_BUCKET');
  const vmAccessKey = String.fromEnvironment('S3NOMI_VM_ACCESS_KEY');
  const vmSecretKey = String.fromEnvironment('S3NOMI_VM_SECRET_KEY');
  final useLiveVm = vmEndpoint.isNotEmpty && vmAccessKey.isNotEmpty && vmSecretKey.isNotEmpty;
  S3nomiTestFixture? fixture;

  setUpAll(() async {
    await RustLib.init();
    if (!useLiveVm) {
      final port = await S3nomiTestFixture.findAvailablePort();
      fixture = S3nomiTestFixture(
        port: port,
        tenant: 'driver-tenant',
        bucket: 'driver-bucket',
      );
      await fixture!.start();
    }
  });

  tearDownAll(() async {
    await fixture?.stop();
  });

  group('Flutter Driver View Coverage Tests', () {
    testWidgets('Full Interactive Walkthrough of All Views and Components', (tester) async {
      await binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() async {
        await binding.setSurfaceSize(null);
      });
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);
      if (!kIsWeb) {
        final tempDownloadsDir = createLocalTempDirectorySync('s3nomi_view_cov_dl_');
        addTearDown(() => deleteLocalDirectorySync(tempDownloadsDir));
        session.setDownloadsDirOverride(path: tempDownloadsDir);
      }
      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      final targetEndpoint = useLiveVm ? vmEndpoint : fixture!.credentials.endpoint;
      final targetTenant = useLiveVm ? vmTenant : fixture!.credentials.tenant;
      final targetBucket = useLiveVm ? vmBucket : fixture!.credentials.bucket;
      final targetAccessKey = useLiveVm ? vmAccessKey : fixture!.credentials.accessKey;
      final targetSecretKey = useLiveVm ? vmSecretKey : fixture!.credentials.secretKey;

      // 1. Connection View: exercise live server start button presence and connect with live credentials
      if (!useLiveVm) {
        expect(localDirectoryExistsSync('${fixture!.runDir.path}/s3nomi.db'), isTrue);
      }
      expect(find.byKey(const Key('view_connection')), findsOneWidget);
      expect(
        find.byKey(const Key('btn_start_local_server')),
        ConnectionView.isDevLocalServerLauncherEnabledForCurrentPlatform()
            ? findsOneWidget
            : findsNothing,
      );

      // Enter live server credentials with an invalid secret key first to verify SigV4 auth rejection
      await tester.enterText(find.byKey(const Key('input_endpoint')), targetEndpoint);
      await tester.enterText(find.byKey(const Key('input_tenant')), targetTenant);
      await tester.enterText(find.byKey(const Key('input_bucket')), targetBucket);
      await tester.enterText(find.byKey(const Key('input_access_key')), targetAccessKey);
      await tester.enterText(find.byKey(const Key('input_secret_key')), 'wrong-secret-key');
      await tester.enterText(find.byKey(const Key('input_passphrase')), 'TestPassphrase!2026');
      await tester.pumpAndSettle();

      final connectBtn = find.byKey(const Key('btn_connect'));
      await tester.ensureVisible(connectBtn);
      await tester.tap(connectBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      // ConnectionView must reject wrong S3 credentials during probe even when /metrics is reachable
      expect(find.byKey(const Key('input_confirm_passphrase')), findsNothing);
      expect(find.byKey(const Key('view_connection')), findsOneWidget);
      expect(find.byKey(const Key('status_banner')), findsOneWidget);
      expect(find.textContaining('Connection failed:'), findsOneWidget);

      // Now enter the valid secret key and connect
      await tester.ensureVisible(find.byKey(const Key('input_secret_key')));
      await tester.enterText(find.byKey(const Key('input_secret_key')), targetSecretKey);
      await tester.pumpAndSettle();
      await tester.ensureVisible(connectBtn);
      await tester.tap(connectBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
      if (find.byKey(const Key('input_confirm_passphrase')).evaluate().isNotEmpty) {
        await tester.enterText(
          find.byKey(const Key('input_confirm_passphrase')),
          'TestPassphrase!2026',
        );
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
      }

      // 2. Storage Explorer View: exercise explorer presence
      expect(find.byKey(const Key('view_storage_explorer')), findsOneWidget);
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      if (useLiveVm && find.text('confidential_document.txt').evaluate().isNotEmpty) {
        final preOpts = find.byKey(const Key('btn_object_options_0'));
        await tester.ensureVisible(preOpts);
        await tester.tap(preOpts);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('menu_item_delete_file')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('btn_confirm_delete_file')));
        await tester.pumpAndSettle();
        ScaffoldMessenger.of(
          tester.element(find.byKey(const Key('view_storage_explorer'))),
        ).clearSnackBars();
        await tester.pumpAndSettle();
      }

      // 3. Upload Dialog: exercise Shannon gauge, ChaCha20 encryption, commit upload
      final uploadFab = find.byKey(const Key('fab_upload'));
      await tester.ensureVisible(uploadFab);
      await tester.tap(uploadFab);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      // Open Cryptographic Payload Studio from Upload Picker sheet
      final customPayloadOption = find.byKey(const Key('btn_open_custom_payload'));
      expect(customPayloadOption, findsOneWidget);
      await tester.tap(customPayloadOption);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('dialog_upload')), findsOneWidget);
      expect(find.byKey(const Key('entropy_warning_badge')), findsOneWidget);
      expect(find.text('confidential_document.txt'), findsOneWidget);

      // Slice opaque chunk with ensureVisible for responsive desktop windows
      final sliceBtn = find.byKey(const Key('btn_slice_chunk'));
      await tester.ensureVisible(sliceBtn);
      await tester.tap(sliceBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('text_slice_chunk_info')), findsOneWidget);

      // Encrypt in Rust
      final encryptBtn = find.byKey(const Key('btn_encrypt'));
      await tester.ensureVisible(encryptBtn);
      await tester.tap(encryptBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('entropy_success_badge')), findsOneWidget);

      // Submit upload
      final submitBtn = find.byKey(const Key('btn_submit_upload'));
      await tester.ensureVisible(submitBtn);
      await tester.tap(submitBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
      expect(find.text('confidential_document.txt'), findsOneWidget);

      // 4. Download to Session Downloads Folder via options menu
      final downloadsDir = session.getDownloadsDir();
      final expectedDownloadedPath = '$downloadsDir/confidential_document.txt';
      final webDownloadedBytes = BytesBuilder(copy: false);
      bool webDownloadFinished = false;
      if (kIsWeb) {
        setDebugWebDownloadObserver(
          WebDownloadObserver(
            onDownloadChunk: (name, idx, bytes) {
              if (name.endsWith('confidential_document.txt')) {
                webDownloadedBytes.add(Uint8List.fromList(bytes));
              }
            },
            onDownloadComplete: (name, total, hash) {
              if (name.endsWith('confidential_document.txt')) {
                webDownloadFinished = true;
              }
            },
          ),
        );
        addTearDown(() => setDebugWebDownloadObserver(null));
      } else {
        deleteLocalFileSync(expectedDownloadedPath);
      }

      final optionsBtn = find.byKey(const Key('btn_object_options_0'));
      await tester.ensureVisible(optionsBtn);
      await tester.tap(optionsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_download_file')));
      for (int i = 0; i < 30; i++) {
        await tester.pump(const Duration(milliseconds: 200));
        if (find.byKey(const Key('snackbar_download_success')).evaluate().isNotEmpty) {
          break;
        }
      }
      expect(find.byKey(const Key('snackbar_download_success')), findsOneWidget);

      // Verify the downloaded file physically exists (or streamed on Web) and matches exact unpadded UTF-8 bytes
      if (kIsWeb) {
        expect(webDownloadFinished, isTrue);
        expect(
          utf8.decode(webDownloadedBytes.takeBytes()),
          equals('This is plaintext company data that must never be sent in the clear.'),
        );
        setDebugWebDownloadObserver(null);
      } else {
        expect(localFileExistsSync(expectedDownloadedPath), isTrue);
        expect(
          readLocalFileStringSync(expectedDownloadedPath),
          equals('This is plaintext company data that must never be sent in the clear.'),
        );
        // Clean up after test verification
        deleteLocalFileSync(expectedDownloadedPath);
      }

      await tester.pumpAndSettle();

      // 5. Durability Inspector View: inspect coordinates and navigate back without unmounting explorer
      final explorerBeforeInspect = tester.element(
        find.byKey(const Key('view_bucket_explorer'), skipOffstage: false),
      );
      await tester.tap(optionsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_inspect_file')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('view_durability_inspector')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_datamap')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_offset')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_length')), findsOneWidget);
      expect(
        identical(
          explorerBeforeInspect,
          tester.element(find.byKey(const Key('view_bucket_explorer'), skipOffstage: false)),
        ),
        isTrue,
      );

      await tester.tap(find.byKey(const Key('btn_back_durability')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 5b. Live S3 Object DRM Code Preview: open object in SecureCodeView, zoom, split pane, and return
      await tester.tap(optionsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_preview_file')));
      for (int i = 0; i < 30; i++) {
        await tester.pump(const Duration(milliseconds: 150));
        if (find.byKey(const Key('drm_dumb_canvas')).evaluate().isNotEmpty) {
          break;
        }
      }
      await tester.pumpAndSettle();
      expect(find.byType(SecureCodeView), findsOneWidget);
      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);
      if (find.byKey(const Key('btn_drm_zoom_in')).evaluate().isNotEmpty) {
        await tester.tap(find.byKey(const Key('btn_drm_zoom_in')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('btn_drm_zoom_reset')));
        await tester.pumpAndSettle();
      }
      if (find.byKey(const Key('btn_drm_split_add')).evaluate().isNotEmpty) {
        await tester.tap(find.byKey(const Key('btn_drm_split_add')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('btn_drm_split_remove')));
        await tester.pumpAndSettle();
      }
      await tester.tap(find.byKey(const Key('btn_drm_back')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 6. Multi-Bucket Isolation, Switching & Bucket Deletion via Shell UI (including underscored s3nomi bucket names)
      final addBucketBtn = find.byKey(const Key('btn_add_bucket'));
      expect(addBucketBtn, findsOneWidget);
      await tester.ensureVisible(addBucketBtn);
      await tester.tap(addBucketBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('dialog_add_bucket')), findsOneWidget);
      await tester.enterText(find.byKey(const Key('input_new_bucket_name')), '__batch__');
      await tester.tap(find.byKey(const Key('btn_confirm_add_bucket')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('dialog_add_bucket')), findsOneWidget);

      await tester.enterText(find.byKey(const Key('input_new_bucket_name')), 'secondary_bucket_1');
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('btn_confirm_add_bucket')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('snackbar_bucket_added')), findsOneWidget);
      expect(session.currentBucket(), equals('secondary_bucket_1'));
      expect(find.text('confidential_document.txt'), findsNothing);

      // Switch back to targetBucket and then to secondary_bucket_1 via dropdown_bucket
      final bucketDropdown = find.byKey(const Key('dropdown_bucket'));
      expect(bucketDropdown, findsOneWidget);
      await tester.tap(bucketDropdown);
      await tester.pumpAndSettle();
      await tester.tap(find.text(targetBucket).last);
      await tester.pumpAndSettle();
      expect(session.currentBucket(), equals(targetBucket));
      expect(find.text('confidential_document.txt'), findsOneWidget);

      await tester.tap(bucketDropdown);
      await tester.pumpAndSettle();
      await tester.tap(find.text('secondary_bucket_1').last);
      await tester.pumpAndSettle();
      expect(session.currentBucket(), equals('secondary_bucket_1'));
      expect(find.text('confidential_document.txt'), findsNothing);

      final deleteBucketBtn = find.byKey(const Key('btn_delete_bucket'));
      expect(deleteBucketBtn, findsOneWidget);
      await tester.ensureVisible(deleteBucketBtn);
      await tester.tap(deleteBucketBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('dialog_delete_bucket')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_cancel_delete_bucket')));
      await tester.pumpAndSettle();
      expect(session.listBuckets().contains('secondary_bucket_1'), isTrue);

      await tester.tap(deleteBucketBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('dialog_delete_bucket')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_confirm_delete_bucket')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('snackbar_bucket_deleted')), findsOneWidget);
      expect(session.currentBucket(), equals(targetBucket));
      expect(find.text('confidential_document.txt'), findsOneWidget);

      // 7. Navigation Bar: verify switching between all destinations
      await tester.tap(find.byKey(const Key('nav_code_vault')));
      await tester.pumpAndSettle();
      expect(find.byType(SecureCodeView), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_connection')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      // 8. Settings & Multi-Design System Switching: Exercising All Platform Shells
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(find.byKey(const Key('card_storage_quota')), findsOneWidget);
      expect(find.byKey(const Key('text_quota_stats')), findsOneWidget);
      expect(find.byKey(const Key('text_monthly_quota_stats')), findsOneWidget);

      // Switch to Fluent UI (Windows)
      final fluentOption = find.byKey(const Key('design_system_fluent'));
      await tester.ensureVisible(fluentOption);
      await tester.tap(fluentOption);
      await tester.pumpAndSettle();
      expect(session.getDesignSystem(), equals(AppDesignSystem.fluent));
      expect(find.byKey(const ValueKey('fluent_shell')), findsOneWidget);

      // Actively exercise Fluent UI Shell navigation
      await tester.tap(find.byKey(const Key('nav_connection')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // Open Settings in Fluent UI (exercises right-side drawer)
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(find.byKey(const Key('text_quota_stats')), findsOneWidget);
      expect(find.byKey(const Key('text_monthly_quota_stats')), findsOneWidget);

      // Switch to Cupertino (macOS / iOS) from Fluent UI
      final cupertinoOption = find.byKey(const Key('design_system_cupertino'));
      await tester.ensureVisible(cupertinoOption);
      await tester.tap(cupertinoOption);
      await tester.pumpAndSettle();
      expect(session.getDesignSystem(), equals(AppDesignSystem.cupertino));
      expect(find.byKey(const ValueKey('cupertino_shell')), findsOneWidget);

      // Actively exercise Cupertino Shell navigation
      await tester.tap(find.byKey(const Key('nav_code_vault')));
      await tester.pumpAndSettle();
      expect(find.byType(SecureCodeView), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // Open Settings in Cupertino (exercises right-side drawer)
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(find.byKey(const Key('text_quota_stats')), findsOneWidget);
      expect(find.byKey(const Key('text_monthly_quota_stats')), findsOneWidget);

      // Switch back to Material from Cupertino
      final materialOption = find.byKey(const Key('design_system_material'));
      await tester.ensureVisible(materialOption);
      await tester.tap(materialOption);
      await tester.pumpAndSettle();
      expect(session.getDesignSystem(), equals(AppDesignSystem.material));
      expect(find.byKey(const ValueKey('material_shell')), findsOneWidget);

      // Actively exercise Material Shell navigation and close drawer
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      await tester.tap(find.byKey(const Key('close_settings_button')));
      await tester.pumpAndSettle();

      // 9. Return to Storage Explorer and exercise UI file deletion (menu_item_delete_file)
      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.text('confidential_document.txt'), findsOneWidget);
      final finalOpts = find.byKey(const Key('btn_object_options_0'));
      await tester.ensureVisible(finalOpts);
      await tester.tap(finalOpts);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_delete_file')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('dialog_confirm_delete_file')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_confirm_delete_file')));
      await tester.pumpAndSettle();
      expect(find.text('confidential_document.txt'), findsNothing);
    });
  });
}
