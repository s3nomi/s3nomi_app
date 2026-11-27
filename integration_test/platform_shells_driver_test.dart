import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';

import 'test_helpers/mock_s3_server.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;
  late MockS3Server mockServer;
  late String secondaryVaultFile;

  setUpAll(() async {
    await RustLib.init();
    secondaryVaultFile = isVaultStandaloneFallback()
        ? 'src/lib.rs'
        : 'src/main.rs';
    mockServer = await MockS3Server.start(
      initialPersistentBuckets: const <String>{'shell-bucket'},
    );
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  void dismissSnackBars(WidgetTester tester) {
    final explorer = find.byKey(AppKeys.viewBucketExplorer);
    if (explorer.evaluate().isNotEmpty) {
      ScaffoldMessenger.maybeOf(tester.element(explorer))?.clearSnackBars();
    }
  }

  group('Platform Shells Comprehensive Driver Coverage Matrix', () {
    testWidgets(
      'Exercise all UI branches across Material, Cupertino, and Fluent shells',
      (tester) async {
        await binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() async {
          await binding.setSurfaceSize(null);
        });
        final shellCfg = mockServer.config(
          bucket: 'shell-bucket',
          tenant: 'shell-tenant',
          accessKey: 'AKIA_DRIVER_TEST_KEY',
          secretKey: 'SECRET_DRIVER_TEST_KEY_S3NOMI',
          passphrase: 'TestPassphrase!2026',
        );
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);
        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettle();

        // =======================================================================
        // PHASE 1: MaterialShell UI Branches
        // =======================================================================
        expect(find.byKey(AppKeys.materialShell), findsOneWidget);
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(
          find.byKey(AppKeys.btnStartLocalServer),
          ConnectionView.isDevLocalServerLauncherEnabledForCurrentPlatform()
              ? findsOneWidget
              : findsNothing,
        );

        // 1. Connection View: Enter credentials and connect
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          shellCfg.endpoint,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputTenant),
          shellCfg.tenant,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          shellCfg.bucket,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          shellCfg.accessKey,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          shellCfg.secretKey,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'TestPassphrase!2026',
        );
        await tester.pumpAndSettle();

        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        if (find.byKey(AppKeys.inputConfirmPassphrase).evaluate().isNotEmpty) {
          await tester.enterText(
            find.byKey(AppKeys.inputConfirmPassphrase),
            'TestPassphrase!2026',
          );
          await tester.ensureVisible(connectBtn);
          await tester.tap(connectBtn);
          await tester.pump(const Duration(milliseconds: 300));
          await tester.pumpAndSettle();
        }

        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 2. Material Toolbar: Fast mode toggle & Refresh
        expect(session.isFastMode(), isTrue);
        final fastModeBtn = find.byKey(AppKeys.btnToggleFastMode);
        await tester.ensureVisible(fastModeBtn);
        await tester.tap(fastModeBtn);
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isFalse);

        await tester.tap(fastModeBtn);
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isTrue);

        final refreshBtn = find.byKey(AppKeys.btnRefreshObjects);
        await tester.ensureVisible(refreshBtn);
        await tester.tap(refreshBtn);
        await tester.pumpAndSettle();

        // 3. Upload an object via custom payload studio
        final uploadFab = find.byKey(AppKeys.fabUpload);
        await tester.ensureVisible(uploadFab);
        await tester.tap(uploadFab);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        final customPayloadOption = find.byKey(AppKeys.btnOpenCustomPayload);
        if (customPayloadOption.evaluate().isNotEmpty) {
          await tester.tap(customPayloadOption);
          await tester.pump(const Duration(milliseconds: 300));
          await tester.pumpAndSettle();
        }

        expect(find.byKey(AppKeys.dialogUpload), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnSliceChunk));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.btnEncrypt));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.btnSubmitUpload));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        // 4. Material File Deletion Dialog: Test CANCEL
        final fileOptionsBtn = find.byKey(AppKeys.fileOptions(0));
        await tester.ensureVisible(fileOptionsBtn);
        await tester.tap(fileOptionsBtn);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFile));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        // 5. Material Durability Inspector
        await tester.tap(fileOptionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemInspectFile));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.viewDurabilityInspector), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordDatamap), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordOffset), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordLength), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnBackDurability));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 6. Material Secure Code View (DRM) — S3 Object Preview
        await tester.tap(fileOptionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemPreviewFile));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.btnDrmBack), findsOneWidget);
        expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        expect(find.textContaining('DRM Secure Preview:'), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnDrmBack));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 7. Material New Folder Dialog: Create folder 'material_docs'
        final newFolderBtn = find.byKey(AppKeys.btnNewFolder);
        await tester.ensureVisible(newFolderBtn);
        await tester.tap(newFolderBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'material_docs',
        );
        await tester.pumpAndSettle();

        final confirmCreateFolderBtn = find.byKey(
          AppKeys.btnConfirmCreateFolder,
        );
        await tester.tap(confirmCreateFolderBtn);

        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // 8. Material Folder Traversal: Navigate into folder and back up
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettle();

        expect(
          find.byKey(AppKeys.breadcrumbSegment('material_docs')),
          findsOneWidget,
        );
        final upNavBtn = find.byKey(AppKeys.btnNavigateUp);
        expect(upNavBtn, findsOneWidget);

        await tester.tap(upNavBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.crumbRoot), findsOneWidget);

        // 9. Material Folder Deletion Dialog: Test CANCEL then CONFIRM
        final folderOptionsBtn = find.byKey(AppKeys.folderOptions(0));
        await tester.ensureVisible(folderOptionsBtn);
        await tester.tap(folderOptionsBtn);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettle();

        // Confirm dialog appears
        expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFolder));
        await tester.pumpAndSettle();

        // Folder still exists
        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // Delete folder for real
        await tester.tap(folderOptionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFolder));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsNothing);
        expect(find.byKey(AppKeys.snackbarFolderDeleted), findsOneWidget);
        dismissSnackBars(tester);
        await tester.pumpAndSettle();

        // 10. Material Navigation Rail (Code Vault file switching & viewport scrolling)
        await tester.tap(find.byKey(AppKeys.navCodeVault));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        expect(find.byType(SecureCodeView), findsOneWidget);
        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);

        await tester.drag(
          find.byKey(AppKeys.drmDumbCanvas),
          const Offset(0, -120),
        );
        await tester.pump(const Duration(milliseconds: 200));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.vaultFileDropdown));
        await tester.pumpAndSettle();
        await tester.scrollUntilVisible(
          find.text(secondaryVaultFile),
          300.0,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text(secondaryVaultFile).last);
        await tester.pump(const Duration(milliseconds: 250));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<DropdownButton<String>>(
                find.byKey(AppKeys.vaultFileDropdown),
              )
              .value,
          equals(secondaryVaultFile),
        );

        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 11. Material Settings View & Storage Quota
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
        expect(find.byKey(AppKeys.cardStorageQuota), findsOneWidget);
        expect(find.byKey(AppKeys.textQuotaStats), findsOneWidget);

        // Switch to Cupertino Shell
        final cupertinoOption = find.byKey(AppKeys.designSystemCupertino);
        await tester.ensureVisible(cupertinoOption);
        await tester.tap(cupertinoOption);
        await tester.pumpAndSettle();

        // =======================================================================
        // PHASE 2: CupertinoShell UI Branches
        // =======================================================================
        expect(session.getDesignSystem(), equals(AppDesignSystem.cupertino));
        expect(find.byKey(AppKeys.cupertinoShell), findsOneWidget);

        // Navigate to storage explorer in Cupertino
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 1. Cupertino Toolbar: Fast mode toggle & Refresh
        expect(session.isFastMode(), isTrue);
        final cupertinoFastModeBtn = find.byKey(AppKeys.btnToggleFastMode);
        await tester.ensureVisible(cupertinoFastModeBtn);
        await tester.tap(cupertinoFastModeBtn);
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isFalse);

        await tester.tap(cupertinoFastModeBtn);
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isTrue);

        final cupertinoRefreshBtn = find.byKey(AppKeys.btnRefreshObjects);
        await tester.ensureVisible(cupertinoRefreshBtn);
        await tester.tap(cupertinoRefreshBtn);
        await tester.pumpAndSettle();

        // 2. Cupertino New Folder Dialog: Create folder 'cupertino_docs'
        final cupertinoNewFolderBtn = find.byKey(AppKeys.btnNewFolder);
        await tester.ensureVisible(cupertinoNewFolderBtn);
        await tester.tap(cupertinoNewFolderBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'cupertino_docs',
        );
        await tester.pumpAndSettle();

        final cupertinoConfirmCreate = find.byKey(
          AppKeys.btnConfirmCreateFolder,
        );
        await tester.tap(cupertinoConfirmCreate);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // 3. Cupertino Folder Traversal: Navigate into folder and back up
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettle();

        expect(
          find.byKey(AppKeys.breadcrumbSegment('cupertino_docs')),
          findsOneWidget,
        );
        final cupertinoUpBtn = find.byKey(AppKeys.btnNavigateUp);
        expect(cupertinoUpBtn, findsOneWidget);

        await tester.tap(cupertinoUpBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.crumbRoot), findsOneWidget);

        // 4. Cupertino Folder Deletion Dialog: Test CANCEL then CONFIRM
        final cupertinoFolderOptions = find.byKey(AppKeys.folderOptions(0));
        await tester.ensureVisible(cupertinoFolderOptions);
        await tester.tap(cupertinoFolderOptions);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFolder));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // Delete folder
        await tester.tap(cupertinoFolderOptions);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFolder));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsNothing);
        dismissSnackBars(tester);
        await tester.pumpAndSettle();

        // 5. Cupertino File Deletion Dialog: Test CANCEL
        final cupertinoFileOptions = find.byKey(AppKeys.fileOptions(0));
        await tester.ensureVisible(cupertinoFileOptions);
        await tester.tap(cupertinoFileOptions);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFile));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        // 6. Cupertino Durability Inspector
        await tester.tap(cupertinoFileOptions);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemInspectFile));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.viewDurabilityInspector), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnBackDurability));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 7. Cupertino Secure Code View (DRM) — S3 Object Preview
        await tester.tap(cupertinoFileOptions);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemPreviewFile));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.btnDrmBack), findsOneWidget);
        expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnDrmBack));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 8. Cupertino Navigation Sidebar
        await tester.tap(find.byKey(AppKeys.navCodeVault));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        expect(find.byType(SecureCodeView), findsOneWidget);
        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 9. Cupertino Settings View & Storage Quota
        final cupertinoSettingsBtn = find.byKey(AppKeys.openSettingsButton);
        await tester.ensureVisible(cupertinoSettingsBtn);
        await tester.tap(cupertinoSettingsBtn);
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
        expect(find.byKey(AppKeys.cardStorageQuota), findsOneWidget);

        // Switch to Fluent Shell
        final fluentOption = find.byKey(AppKeys.designSystemFluent);
        await tester.ensureVisible(fluentOption);
        await tester.tap(fluentOption);
        await tester.pumpAndSettle();

        // =======================================================================
        // PHASE 3: FluentShell UI Branches
        // =======================================================================
        expect(session.getDesignSystem(), equals(AppDesignSystem.fluent));
        expect(find.byKey(AppKeys.fluentShell), findsOneWidget);

        // Navigate to storage explorer in Fluent
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 1. Fluent Toolbar: Fast mode toggle & Refresh
        expect(session.isFastMode(), isTrue);
        final fluentFastModeBtn = find.byKey(AppKeys.btnToggleFastMode);
        await tester.ensureVisible(fluentFastModeBtn);
        await tester.tap(fluentFastModeBtn);
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isFalse);

        await tester.tap(fluentFastModeBtn);
        await tester.pumpAndSettle();
        expect(session.isFastMode(), isTrue);

        final fluentRefreshBtn = find.byKey(AppKeys.btnRefreshObjects);
        await tester.ensureVisible(fluentRefreshBtn);
        await tester.tap(fluentRefreshBtn);
        await tester.pumpAndSettle();

        // 2. Fluent New Folder Dialog: Create folder 'fluent_docs'
        final fluentNewFolderBtn = find.byKey(AppKeys.btnNewFolder);
        await tester.ensureVisible(fluentNewFolderBtn);
        await tester.tap(fluentNewFolderBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);
        await tester.enterText(
          find.byKey(AppKeys.inputNewFolderName),
          'fluent_docs',
        );
        await tester.pumpAndSettle();

        final fluentConfirmCreate = find.byKey(AppKeys.btnConfirmCreateFolder);
        await tester.tap(fluentConfirmCreate);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // 3. Fluent Folder Traversal: Navigate into folder and back up
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettle();

        expect(
          find.byKey(AppKeys.breadcrumbSegment('fluent_docs')),
          findsOneWidget,
        );
        final fluentUpBtn = find.byKey(AppKeys.btnNavigateUp);
        expect(fluentUpBtn, findsOneWidget);

        await tester.tap(fluentUpBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.crumbRoot), findsOneWidget);

        // 4. Fluent Folder Deletion Dialog: Test CANCEL then CONFIRM
        final fluentFolderOptions = find.byKey(AppKeys.folderOptions(0));
        await tester.ensureVisible(fluentFolderOptions);
        await tester.tap(fluentFolderOptions);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFolder));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // Delete folder
        await tester.tap(fluentFolderOptions);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFolder));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFolder));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.folderTile(0)), findsNothing);
        dismissSnackBars(tester);
        await tester.pumpAndSettle();

        // 5. Fluent File Deletion Dialog: Test CANCEL then CONFIRM
        final fluentFileOptions = find.byKey(AppKeys.fileOptions(0));
        await tester.ensureVisible(fluentFileOptions);
        await tester.tap(fluentFileOptions);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFile));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        // Confirm delete file in Fluent
        await tester.tap(fluentFileOptions);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.fileTile(0)), findsNothing);
        expect(find.byKey(AppKeys.snackbarFileDeleted), findsOneWidget);
        dismissSnackBars(tester);
        await tester.pumpAndSettle();

        // 6. Fluent Navigation Pane: Code Vault & Connection
        await tester.tap(find.byKey(AppKeys.navCodeVault));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        expect(find.byType(SecureCodeView), findsOneWidget);
        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);

        // Back button in Fluent Secure Code View
        expect(find.byKey(AppKeys.btnDrmBack), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnDrmBack));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 7. Fluent Settings View & Storage Quota
        final fluentSettingsBtn = find.byKey(AppKeys.openSettingsButton);
        await tester.ensureVisible(fluentSettingsBtn);
        await tester.tap(fluentSettingsBtn);
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
        expect(find.byKey(AppKeys.cardStorageQuota), findsOneWidget);

        // Switch back to Material Shell
        final materialOption = find.byKey(AppKeys.designSystemMaterial);
        await tester.ensureVisible(materialOption);
        await tester.tap(materialOption);
        await tester.pumpAndSettle();

        expect(session.getDesignSystem(), equals(AppDesignSystem.material));
        expect(find.byKey(AppKeys.materialShell), findsOneWidget);

        // =======================================================================
        // PHASE 4: AppLocalizations (es / en) Across All Shells
        // =======================================================================
        await tester.pumpWidget(
          S3nomiApp(session: session, locale: const Locale('es')),
        );
        await tester.pumpAndSettle();

        // MaterialShell in Spanish
        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettle();
        expect(find.text('Bóveda de Conocimiento Cero S3nomi'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.text('Nueva Carpeta'), findsOneWidget);
        expect(find.text('Modo Rápido'), findsOneWidget);

        // Open Settings in MaterialShell (Spanish) and switch to CupertinoShell
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Configuración y apariencia'), findsOneWidget);
        await tester.ensureVisible(find.byKey(AppKeys.designSystemCupertino));
        await tester.tap(find.byKey(AppKeys.designSystemCupertino));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.cupertinoShell), findsOneWidget);

        // Open Settings in CupertinoShell (Spanish) and switch to FluentShell
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Configuración y apariencia'), findsOneWidget);
        await tester.ensureVisible(find.byKey(AppKeys.designSystemFluent));
        await tester.tap(find.byKey(AppKeys.designSystemFluent));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.fluentShell), findsOneWidget);

        // Open Settings in FluentShell (Spanish) and switch back to MaterialShell
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Configuración y apariencia'), findsOneWidget);
        await tester.ensureVisible(find.byKey(AppKeys.designSystemMaterial));
        await tester.tap(find.byKey(AppKeys.designSystemMaterial));
        await tester.pumpAndSettle();

        // Switch back to English and verify Settings title in English
        await tester.pumpWidget(
          S3nomiApp(session: session, locale: const Locale('en')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
      },
    );
  });
}
