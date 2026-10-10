import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/models/app_state.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import '../test/test_helpers/s3nomi_fixture.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  late S3nomiTestFixture fixture;

  setUpAll(() async {
    await RustLib.init();
    final port = await S3nomiTestFixture.findAvailablePort();
    fixture = S3nomiTestFixture(
      port: port,
      tenant: 'driver-tenant',
      bucket: 'driver-bucket',
    );
    await fixture.start();
  });

  tearDownAll(() async {
    await fixture.stop();
  });

  group('Flutter Driver View Coverage Tests', () {
    testWidgets('Full Interactive Walkthrough of All Views and Components', (tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      // 1. Connection View: exercise live server start button presence and connect with live credentials
      expect(find.byKey(const Key('view_connection')), findsOneWidget);
      expect(find.byKey(const Key('btn_start_local_server')), findsOneWidget);

      // Enter live server credentials from real running fixture
      await tester.enterText(find.byKey(const Key('input_endpoint')), fixture.credentials.endpoint);
      await tester.enterText(find.byKey(const Key('input_tenant')), fixture.credentials.tenant);
      await tester.enterText(find.byKey(const Key('input_bucket')), fixture.credentials.bucket);
      await tester.enterText(find.byKey(const Key('input_access_key')), fixture.credentials.accessKey);
      await tester.enterText(find.byKey(const Key('input_secret_key')), fixture.credentials.secretKey);
      await tester.enterText(find.byKey(const Key('input_passphrase')), 'TestPassphrase!2026');
      await tester.pumpAndSettle();

      final connectBtn = find.byKey(const Key('btn_connect'));
      await tester.ensureVisible(connectBtn);
      await tester.tap(connectBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      // 2. Storage Explorer View: exercise quota, in-place drop target, bucket & folder creation
      expect(find.byKey(const Key('view_storage_explorer')), findsOneWidget);
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);
      expect(find.byKey(const Key('card_storage_quota')), findsOneWidget);

      final newBucketBtn = find.byKey(const Key('btn_new_bucket'));
      await tester.ensureVisible(newBucketBtn);
      await tester.tap(newBucketBtn);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('input_new_bucket_name')), 'integration-vault');
      await tester.tap(find.byKey(const Key('btn_confirm_create_bucket')));
      await tester.pumpAndSettle();
      expect(find.text('integration-vault'), findsAtLeastNWidgets(1));

      // Create folder inside bucket
      final newFolderBtn = find.byKey(const Key('btn_new_folder'));
      await tester.ensureVisible(newFolderBtn);
      await tester.tap(newFolderBtn);
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'documents');
      await tester.tap(find.byKey(const Key('btn_confirm_create_folder')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // Navigate into folder
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('crumb_documents')), findsOneWidget);

      // 3. Upload Dialog: exercise Shannon gauge, ChaCha20 encryption, commit upload inside folder
      final uploadFab = find.byKey(const Key('fab_upload'));
      await tester.ensureVisible(uploadFab);
      await tester.tap(uploadFab);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      // Open Cryptographic Payload Studio from Upload Picker sheet
      final customPayloadOption = find.byKey(const Key('btn_open_custom_payload'));
      if (customPayloadOption.evaluate().isNotEmpty) {
        await tester.tap(customPayloadOption);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
      }

      expect(find.byKey(const Key('dialog_upload')), findsOneWidget);
      expect(find.byKey(const Key('entropy_warning_badge')), findsOneWidget);
      expect(find.text('documents/confidential_document.txt'), findsOneWidget);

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

      // 4. Download to Platform Downloads Folder
      final downloadBtn = find.byKey(const Key('btn_download_object_0'));
      await tester.ensureVisible(downloadBtn);
      await tester.tap(downloadBtn);
      await tester.pump();
      await Future.delayed(const Duration(milliseconds: 600));
      await tester.pump();
      expect(find.byKey(const Key('snackbar_download_success')), findsOneWidget);

      // Verify the downloaded file physically exists on the host file system
      final downloadsDir = getPlatformDownloadsDir();
      final expectedDownloadedFile = File('$downloadsDir/confidential_document.txt');
      expect(expectedDownloadedFile.existsSync(), isTrue);
      // Clean up after test verification
      expectedDownloadedFile.deleteSync();

      await tester.pumpAndSettle();

      // Navigate back up to root bucket
      final upBtn = find.byKey(const Key('btn_navigate_up'));
      await tester.ensureVisible(upBtn);
      await tester.tap(upBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // 5. Durability Inspector View: inspect coordinates and navigate back
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pumpAndSettle();
      final inspectBtn = find.byKey(const Key('btn_inspect_durability_0'));
      await tester.ensureVisible(inspectBtn);
      await tester.tap(inspectBtn);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('view_durability_inspector')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_datamap')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_offset')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_length')), findsOneWidget);

      await tester.tap(find.byKey(const Key('btn_back_durability')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // Return to root
      await tester.tap(find.byKey(const Key('btn_navigate_up')));
      await tester.pumpAndSettle();

      // 6. Bucket Deletion
      final deleteBucketBtn = find.byKey(const Key('btn_delete_bucket'));
      if (deleteBucketBtn.evaluate().isNotEmpty) {
        await tester.ensureVisible(deleteBucketBtn);
        await tester.tap(deleteBucketBtn);
        await tester.pump();
        await Future.delayed(const Duration(milliseconds: 600));
        await tester.pump();
        expect(find.byKey(const Key('snackbar_bucket_deleted')), findsOneWidget);
        await tester.pumpAndSettle();
      }

      // 7. Navigation Bar: verify switching between all destinations
      await tester.tap(find.byKey(const Key('nav_durability')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_durability_inspector')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_connection')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      // 8. Settings & Multi-Design System Switching: Exercising All Platform Shells
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);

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

      // Switch to Cupertino (macOS / iOS) from Fluent UI
      final cupertinoOption = find.byKey(const Key('design_system_cupertino'));
      await tester.ensureVisible(cupertinoOption);
      await tester.tap(cupertinoOption);
      await tester.pumpAndSettle();
      expect(session.getDesignSystem(), equals(AppDesignSystem.cupertino));
      expect(find.byKey(const ValueKey('cupertino_shell')), findsOneWidget);

      // Actively exercise Cupertino Shell navigation
      await tester.tap(find.byKey(const Key('nav_durability')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_durability_inspector')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // Open Settings in Cupertino (exercises right-side drawer)
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);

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
    });
  });
}
