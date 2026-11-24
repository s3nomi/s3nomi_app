import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';
import 'test_helpers/s3nomi_fixture.dart';

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;
  late S3nomiTestFixture fixture;

  setUpAll(() async {
    await RustLib.init();
    final port = await S3nomiTestFixture.findAvailablePort();
    fixture = S3nomiTestFixture(
      port: port,
      tenant: 'shell-tenant',
      bucket: 'shell-bucket',
    );
    await fixture.start();
  });

  tearDownAll(() async {
    await fixture.stop();
  });

  void dismissSnackBars(WidgetTester tester) {
    final explorer = find.byKey(const Key('view_bucket_explorer'));
    if (explorer.evaluate().isNotEmpty) {
      ScaffoldMessenger.maybeOf(tester.element(explorer))?.clearSnackBars();
    }
  }

  group('Platform Shells Comprehensive Driver Coverage Matrix', () {
    testWidgets('Exercise all UI branches across Material, Cupertino, and Fluent shells', (tester) async {
      await binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() async {
        await binding.setSurfaceSize(null);
      });
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      // =======================================================================
      // PHASE 1: MaterialShell UI Branches
      // =======================================================================
      expect(find.byKey(const ValueKey('material_shell')), findsOneWidget);
      expect(find.byKey(const Key('view_connection')), findsOneWidget);
      expect(
        find.byKey(const Key('btn_start_local_server')),
        ConnectionView.isDevLocalServerLauncherEnabledForCurrentPlatform()
            ? findsOneWidget
            : findsNothing,
      );

      // 1. Connection View: Enter credentials and connect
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

      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 2. Material Toolbar: Fast mode toggle & Refresh
      expect(session.isFastMode(), isTrue);
      final fastModeBtn = find.byKey(const Key('btn_toggle_fast_mode'));
      await tester.ensureVisible(fastModeBtn);
      await tester.tap(fastModeBtn);
      await tester.pumpAndSettle();
      expect(session.isFastMode(), isFalse);

      await tester.tap(fastModeBtn);
      await tester.pumpAndSettle();
      expect(session.isFastMode(), isTrue);

      final refreshBtn = find.byKey(const Key('btn_refresh_objects'));
      await tester.ensureVisible(refreshBtn);
      await tester.tap(refreshBtn);
      await tester.pumpAndSettle();

      // 3. Upload an object via custom payload studio
      final uploadFab = find.byKey(const Key('fab_upload'));
      await tester.ensureVisible(uploadFab);
      await tester.tap(uploadFab);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      final customPayloadOption = find.byKey(const Key('btn_open_custom_payload'));
      if (customPayloadOption.evaluate().isNotEmpty) {
        await tester.tap(customPayloadOption);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
      }

      expect(find.byKey(const Key('dialog_upload')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_slice_chunk')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('btn_encrypt')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('btn_submit_upload')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_object_0')), findsOneWidget);

      // 4. Material File Deletion Dialog: Test CANCEL
      final fileOptionsBtn = find.byKey(const Key('btn_object_options_0'));
      await tester.ensureVisible(fileOptionsBtn);
      await tester.tap(fileOptionsBtn);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('menu_item_delete_file')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('dialog_confirm_delete_file')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_cancel_delete_file')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tile_object_0')), findsOneWidget);

      // 5. Material Durability Inspector
      await tester.tap(fileOptionsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_inspect_file')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('view_durability_inspector')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_datamap')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_offset')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_length')), findsOneWidget);

      await tester.tap(find.byKey(const Key('btn_back_durability')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 6. Material Secure Code View (DRM) — S3 Object Preview
      await tester.tap(fileOptionsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_preview_file')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('btn_drm_back')), findsOneWidget);
      expect(find.byKey(const Key('vault_file_dropdown')), findsNothing);
      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);
      expect(find.textContaining('DRM Secure Preview:'), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_drm_back')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 7. Material New Folder Dialog: Create folder 'material_docs'
      final newFolderBtn = find.byKey(const Key('btn_new_folder'));
      await tester.ensureVisible(newFolderBtn);
      await tester.tap(newFolderBtn);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('input_new_folder_name')), findsOneWidget);
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'material_docs');
      await tester.pumpAndSettle();

      final confirmCreateFolderBtn = find.byKey(const Key('btn_confirm_create_folder'));
      await tester.tap(confirmCreateFolderBtn);

      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // 8. Material Folder Traversal: Navigate into folder and back up
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('crumb_material_docs')), findsOneWidget);
      final upNavBtn = find.byKey(const Key('btn_navigate_up'));
      expect(upNavBtn, findsOneWidget);

      await tester.tap(upNavBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('crumb_root')), findsOneWidget);

      // 9. Material Folder Deletion Dialog: Test CANCEL then CONFIRM
      final folderOptionsBtn = find.byKey(const Key('btn_folder_options_0'));
      await tester.ensureVisible(folderOptionsBtn);
      await tester.tap(folderOptionsBtn);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('menu_item_delete_folder')));
      await tester.pumpAndSettle();

      // Confirm dialog appears
      expect(find.byKey(const Key('dialog_confirm_delete_folder')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_cancel_delete_folder')));
      await tester.pumpAndSettle();

      // Folder still exists
      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // Delete folder for real
      await tester.tap(folderOptionsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_delete_folder')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('btn_confirm_delete_folder')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsNothing);
      expect(find.byKey(const Key('snackbar_folder_deleted')), findsOneWidget);
      dismissSnackBars(tester);
      await tester.pumpAndSettle();

      // 10. Material Navigation Rail (Code Vault file switching & viewport scrolling)
      await tester.tap(find.byKey(const Key('nav_code_vault')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
      expect(find.byType(SecureCodeView), findsOneWidget);
      expect(find.byKey(const Key('vault_file_dropdown')), findsOneWidget);
      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);

      await tester.drag(find.byKey(const Key('drm_dumb_canvas')), const Offset(0, -120));
      await tester.pump(const Duration(milliseconds: 200));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('vault_file_dropdown')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('src/main.rs').last);
      await tester.pump(const Duration(milliseconds: 250));
      await tester.pumpAndSettle();
      expect(
        tester.widget<DropdownButton<String>>(find.byKey(const Key('vault_file_dropdown'))).value,
        equals('src/main.rs'),
      );

      await tester.tap(find.byKey(const Key('nav_connection')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 11. Material Settings View & Storage Quota
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(find.byKey(const Key('card_storage_quota')), findsOneWidget);
      expect(find.byKey(const Key('text_quota_stats')), findsOneWidget);

      // Switch to Cupertino Shell
      final cupertinoOption = find.byKey(const Key('design_system_cupertino'));
      await tester.ensureVisible(cupertinoOption);
      await tester.tap(cupertinoOption);
      await tester.pumpAndSettle();

      // =======================================================================
      // PHASE 2: CupertinoShell UI Branches
      // =======================================================================
      expect(session.getDesignSystem(), equals(AppDesignSystem.cupertino));
      expect(find.byKey(const ValueKey('cupertino_shell')), findsOneWidget);

      // Navigate to storage explorer in Cupertino
      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 1. Cupertino Toolbar: Fast mode toggle & Refresh
      expect(session.isFastMode(), isTrue);
      final cupertinoFastModeBtn = find.byKey(const Key('btn_toggle_fast_mode'));
      await tester.ensureVisible(cupertinoFastModeBtn);
      await tester.tap(cupertinoFastModeBtn);
      await tester.pumpAndSettle();
      expect(session.isFastMode(), isFalse);

      await tester.tap(cupertinoFastModeBtn);
      await tester.pumpAndSettle();
      expect(session.isFastMode(), isTrue);

      final cupertinoRefreshBtn = find.byKey(const Key('btn_refresh_objects'));
      await tester.ensureVisible(cupertinoRefreshBtn);
      await tester.tap(cupertinoRefreshBtn);
      await tester.pumpAndSettle();

      // 2. Cupertino New Folder Dialog: Create folder 'cupertino_docs'
      final cupertinoNewFolderBtn = find.byKey(const Key('btn_new_folder'));
      await tester.ensureVisible(cupertinoNewFolderBtn);
      await tester.tap(cupertinoNewFolderBtn);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('input_new_folder_name')), findsOneWidget);
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'cupertino_docs');
      await tester.pumpAndSettle();

      final cupertinoConfirmCreate = find.byKey(const Key('btn_confirm_create_folder'));
      await tester.tap(cupertinoConfirmCreate);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // 3. Cupertino Folder Traversal: Navigate into folder and back up
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('crumb_cupertino_docs')), findsOneWidget);
      final cupertinoUpBtn = find.byKey(const Key('btn_navigate_up'));
      expect(cupertinoUpBtn, findsOneWidget);

      await tester.tap(cupertinoUpBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('crumb_root')), findsOneWidget);

      // 4. Cupertino Folder Deletion Dialog: Test CANCEL then CONFIRM
      final cupertinoFolderOptions = find.byKey(const Key('btn_folder_options_0'));
      await tester.ensureVisible(cupertinoFolderOptions);
      await tester.tap(cupertinoFolderOptions);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('menu_item_delete_folder')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('dialog_confirm_delete_folder')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_cancel_delete_folder')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // Delete folder
      await tester.tap(cupertinoFolderOptions);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_delete_folder')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('btn_confirm_delete_folder')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsNothing);
      dismissSnackBars(tester);
      await tester.pumpAndSettle();

      // 5. Cupertino File Deletion Dialog: Test CANCEL
      final cupertinoFileOptions = find.byKey(const Key('btn_object_options_0'));
      await tester.ensureVisible(cupertinoFileOptions);
      await tester.tap(cupertinoFileOptions);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('menu_item_delete_file')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('dialog_confirm_delete_file')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_cancel_delete_file')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tile_object_0')), findsOneWidget);

      // 6. Cupertino Durability Inspector
      await tester.tap(cupertinoFileOptions);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_inspect_file')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('view_durability_inspector')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_back_durability')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 7. Cupertino Secure Code View (DRM) — S3 Object Preview
      await tester.tap(cupertinoFileOptions);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_preview_file')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('btn_drm_back')), findsOneWidget);
      expect(find.byKey(const Key('vault_file_dropdown')), findsNothing);
      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_drm_back')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 8. Cupertino Navigation Sidebar
      await tester.tap(find.byKey(const Key('nav_code_vault')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
      expect(find.byType(SecureCodeView), findsOneWidget);
      expect(find.byKey(const Key('vault_file_dropdown')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_connection')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 9. Cupertino Settings View & Storage Quota
      final cupertinoSettingsBtn = find.byKey(const Key('open_settings_button'));
      await tester.ensureVisible(cupertinoSettingsBtn);
      await tester.tap(cupertinoSettingsBtn);
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(find.byKey(const Key('card_storage_quota')), findsOneWidget);

      // Switch to Fluent Shell
      final fluentOption = find.byKey(const Key('design_system_fluent'));
      await tester.ensureVisible(fluentOption);
      await tester.tap(fluentOption);
      await tester.pumpAndSettle();

      // =======================================================================
      // PHASE 3: FluentShell UI Branches
      // =======================================================================
      expect(session.getDesignSystem(), equals(AppDesignSystem.fluent));
      expect(find.byKey(const ValueKey('fluent_shell')), findsOneWidget);

      // Navigate to storage explorer in Fluent
      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 1. Fluent Toolbar: Fast mode toggle & Refresh
      expect(session.isFastMode(), isTrue);
      final fluentFastModeBtn = find.byKey(const Key('btn_toggle_fast_mode'));
      await tester.ensureVisible(fluentFastModeBtn);
      await tester.tap(fluentFastModeBtn);
      await tester.pumpAndSettle();
      expect(session.isFastMode(), isFalse);

      await tester.tap(fluentFastModeBtn);
      await tester.pumpAndSettle();
      expect(session.isFastMode(), isTrue);

      final fluentRefreshBtn = find.byKey(const Key('btn_refresh_objects'));
      await tester.ensureVisible(fluentRefreshBtn);
      await tester.tap(fluentRefreshBtn);
      await tester.pumpAndSettle();

      // 2. Fluent New Folder Dialog: Create folder 'fluent_docs'
      final fluentNewFolderBtn = find.byKey(const Key('btn_new_folder'));
      await tester.ensureVisible(fluentNewFolderBtn);
      await tester.tap(fluentNewFolderBtn);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('input_new_folder_name')), findsOneWidget);
      await tester.enterText(find.byKey(const Key('input_new_folder_name')), 'fluent_docs');
      await tester.pumpAndSettle();

      final fluentConfirmCreate = find.byKey(const Key('btn_confirm_create_folder'));
      await tester.tap(fluentConfirmCreate);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // 3. Fluent Folder Traversal: Navigate into folder and back up
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('crumb_fluent_docs')), findsOneWidget);
      final fluentUpBtn = find.byKey(const Key('btn_navigate_up'));
      expect(fluentUpBtn, findsOneWidget);

      await tester.tap(fluentUpBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('crumb_root')), findsOneWidget);

      // 4. Fluent Folder Deletion Dialog: Test CANCEL then CONFIRM
      final fluentFolderOptions = find.byKey(const Key('btn_folder_options_0'));
      await tester.ensureVisible(fluentFolderOptions);
      await tester.tap(fluentFolderOptions);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('menu_item_delete_folder')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('dialog_confirm_delete_folder')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_cancel_delete_folder')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // Delete folder
      await tester.tap(fluentFolderOptions);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_delete_folder')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('btn_confirm_delete_folder')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_folder_0')), findsNothing);
      dismissSnackBars(tester);
      await tester.pumpAndSettle();

      // 5. Fluent File Deletion Dialog: Test CANCEL then CONFIRM
      final fluentFileOptions = find.byKey(const Key('btn_object_options_0'));
      await tester.ensureVisible(fluentFileOptions);
      await tester.tap(fluentFileOptions);
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('menu_item_delete_file')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('dialog_confirm_delete_file')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_cancel_delete_file')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('tile_object_0')), findsOneWidget);

      // Confirm delete file in Fluent
      await tester.tap(fluentFileOptions);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_delete_file')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('btn_confirm_delete_file')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('tile_object_0')), findsNothing);
      expect(find.byKey(const Key('snackbar_file_deleted')), findsOneWidget);
      dismissSnackBars(tester);
      await tester.pumpAndSettle();

      // 6. Fluent Navigation Pane: Code Vault & Connection
      await tester.tap(find.byKey(const Key('nav_code_vault')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();
      expect(find.byType(SecureCodeView), findsOneWidget);
      expect(find.byKey(const Key('vault_file_dropdown')), findsOneWidget);
      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);

      // Back button in Fluent Secure Code View
      expect(find.byKey(const Key('btn_drm_back')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_drm_back')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_connection')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

      // 7. Fluent Settings View & Storage Quota
      final fluentSettingsBtn = find.byKey(const Key('open_settings_button'));
      await tester.ensureVisible(fluentSettingsBtn);
      await tester.tap(fluentSettingsBtn);
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(find.byKey(const Key('card_storage_quota')), findsOneWidget);

      // Switch back to Material Shell
      final materialOption = find.byKey(const Key('design_system_material'));
      await tester.ensureVisible(materialOption);
      await tester.tap(materialOption);
      await tester.pumpAndSettle();

      expect(session.getDesignSystem(), equals(AppDesignSystem.material));
      expect(find.byKey(const ValueKey('material_shell')), findsOneWidget);

      // =======================================================================
      // PHASE 4: AppLocalizations (es / en) Across All Shells
      // =======================================================================
      await tester.pumpWidget(
        S3nomiApp(
          session: session,
          locale: const Locale('es'),
        ),
      );
      await tester.pumpAndSettle();

      // MaterialShell in Spanish
      await tester.tap(find.byKey(const Key('nav_connection')));
      await tester.pumpAndSettle();
      expect(find.text('Bóveda de Conocimiento Cero S3nomi'), findsOneWidget);

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();
      expect(find.text('Nueva Carpeta'), findsOneWidget);
      expect(find.text('Modo Rápido'), findsOneWidget);

      // Open Settings in MaterialShell (Spanish) and switch to CupertinoShell
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Configuración y apariencia'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('design_system_cupertino')));
      await tester.tap(find.byKey(const Key('design_system_cupertino')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('cupertino_shell')), findsOneWidget);

      // Open Settings in CupertinoShell (Spanish) and switch to FluentShell
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Configuración y apariencia'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('design_system_fluent')));
      await tester.tap(find.byKey(const Key('design_system_fluent')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('fluent_shell')), findsOneWidget);

      // Open Settings in FluentShell (Spanish) and switch back to MaterialShell
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Configuración y apariencia'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('design_system_material')));
      await tester.tap(find.byKey(const Key('design_system_material')));
      await tester.pumpAndSettle();

      // Switch back to English and verify Settings title in English
      await tester.pumpWidget(
        S3nomiApp(
          session: session,
          locale: const Locale('en'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
    });
  });
}
