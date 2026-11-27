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

import 'package:s3nomi_app/src/constants/widget_keys.dart';

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;
  const vmEndpoint = String.fromEnvironment('S3NOMI_VM_ENDPOINT');
  const vmTenant = String.fromEnvironment('S3NOMI_VM_TENANT');
  const vmBucket = String.fromEnvironment('S3NOMI_VM_BUCKET');
  const vmAccessKey = String.fromEnvironment('S3NOMI_VM_ACCESS_KEY');
  const vmSecretKey = String.fromEnvironment('S3NOMI_VM_SECRET_KEY');
  final useLiveVm =
      vmEndpoint.isNotEmpty && vmAccessKey.isNotEmpty && vmSecretKey.isNotEmpty;
  final liveSkip = useLiveVm ? null : S3nomiTestFixture.liveDaemonSkipReason;
  S3nomiTestFixture? fixture;

  setUpAll(() async {
    await RustLib.init();
    if (!useLiveVm && liveSkip == null) {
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
    testWidgets(
      'Full Interactive Walkthrough of All Views and Components',
      skip: liveSkip != null,
      (tester) async {
        await binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() async {
          await binding.setSurfaceSize(null);
        });
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);
        if (!kIsWeb) {
          final tempDownloadsDir = createLocalTempDirectorySync(
            's3nomi_view_cov_dl_',
          );
          addTearDown(() => deleteLocalDirectorySync(tempDownloadsDir));
          session.setDownloadsDirOverride(path: tempDownloadsDir);
        }
        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettle();

        final targetEndpoint = useLiveVm
            ? vmEndpoint
            : fixture!.credentials.endpoint;
        final targetTenant = useLiveVm ? vmTenant : fixture!.credentials.tenant;
        final targetBucket = useLiveVm ? vmBucket : fixture!.credentials.bucket;
        final targetAccessKey = useLiveVm
            ? vmAccessKey
            : fixture!.credentials.accessKey;
        final targetSecretKey = useLiveVm
            ? vmSecretKey
            : fixture!.credentials.secretKey;

        // 1. Connection View: exercise live server start button presence and connect with live credentials
        if (!useLiveVm) {
          expect(
            localDirectoryExistsSync('${fixture!.runDir.path}/s3nomi.db'),
            isTrue,
          );
        }
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(
          find.byKey(AppKeys.btnStartLocalServer),
          ConnectionView.isDevLocalServerLauncherEnabledForCurrentPlatform()
              ? findsOneWidget
              : findsNothing,
        );

        // Enter live server credentials with an invalid secret key first to verify SigV4 auth rejection
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          targetEndpoint,
        );
        await tester.enterText(find.byKey(AppKeys.inputTenant), targetTenant);
        await tester.enterText(find.byKey(AppKeys.inputBucket), targetBucket);
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          targetAccessKey,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'wrong-secret-key',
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

        // ConnectionView must reject wrong S3 credentials during probe even when /metrics is reachable
        expect(find.byKey(AppKeys.inputConfirmPassphrase), findsNothing);
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(find.textContaining('Connection failed:'), findsOneWidget);

        // Now enter the valid secret key and connect
        await tester.ensureVisible(find.byKey(AppKeys.inputSecretKey));
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          targetSecretKey,
        );
        await tester.pumpAndSettle();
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

        // 2. Storage Explorer View: exercise explorer presence
        expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        if (useLiveVm &&
            find.text('confidential_document.txt').evaluate().isNotEmpty) {
          final preOpts = find.byKey(AppKeys.fileOptions(0));
          await tester.ensureVisible(preOpts);
          await tester.tap(preOpts);
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
          await tester.pumpAndSettle();
          ScaffoldMessenger.of(
            tester.element(find.byKey(AppKeys.viewStorageExplorer)),
          ).clearSnackBars();
          await tester.pumpAndSettle();
        }

        // 3. Upload Dialog: exercise Shannon gauge, ChaCha20 encryption, commit upload
        final uploadFab = find.byKey(AppKeys.fabUpload);
        await tester.ensureVisible(uploadFab);
        await tester.tap(uploadFab);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        // Open Cryptographic Payload Studio from Upload Picker sheet
        final customPayloadOption = find.byKey(AppKeys.btnOpenCustomPayload);
        expect(customPayloadOption, findsOneWidget);
        await tester.tap(customPayloadOption);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.dialogUpload), findsOneWidget);
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);
        expect(find.text('confidential_document.txt'), findsOneWidget);

        // Slice opaque chunk with ensureVisible for responsive desktop windows
        final sliceBtn = find.byKey(AppKeys.btnSliceChunk);
        await tester.ensureVisible(sliceBtn);
        await tester.tap(sliceBtn);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.textSliceChunkInfo), findsOneWidget);

        // Encrypt in Rust
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropySuccessBadge), findsOneWidget);

        // Submit upload
        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pumpAndSettle();
        expect(find.text('confidential_document.txt'), findsOneWidget);

        // 4. Download to Session Downloads Folder via options menu
        final downloadsDir = session.getDownloadsDir();
        final expectedDownloadedPath =
            '$downloadsDir/confidential_document.txt';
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

        final optionsBtn = find.byKey(AppKeys.fileOptions(0));
        await tester.ensureVisible(optionsBtn);
        await tester.tap(optionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFile));
        for (int i = 0; i < 30; i++) {
          await tester.pump(const Duration(milliseconds: 200));
          if (find
              .byKey(AppKeys.snackbarDownloadSuccess)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }
        expect(find.byKey(AppKeys.snackbarDownloadSuccess), findsOneWidget);

        // Verify the downloaded file physically exists (or streamed on Web) and matches exact unpadded UTF-8 bytes
        if (kIsWeb) {
          expect(webDownloadFinished, isTrue);
          expect(
            utf8.decode(webDownloadedBytes.takeBytes()),
            equals(
              'This is plaintext company data that must never be sent in the clear.',
            ),
          );
          setDebugWebDownloadObserver(null);
        } else {
          expect(localFileExistsSync(expectedDownloadedPath), isTrue);
          expect(
            readLocalFileStringSync(expectedDownloadedPath),
            equals(
              'This is plaintext company data that must never be sent in the clear.',
            ),
          );
          // Clean up after test verification
          deleteLocalFileSync(expectedDownloadedPath);
        }

        await tester.pumpAndSettle();

        // 5. Durability Inspector View: inspect coordinates and navigate back without unmounting explorer
        final explorerBeforeInspect = tester.element(
          find.byKey(AppKeys.viewBucketExplorer, skipOffstage: false),
        );
        await tester.tap(optionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemInspectFile));
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.viewDurabilityInspector), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordDatamap), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordOffset), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordLength), findsOneWidget);
        expect(
          identical(
            explorerBeforeInspect,
            tester.element(
              find.byKey(AppKeys.viewBucketExplorer, skipOffstage: false),
            ),
          ),
          isTrue,
        );

        await tester.tap(find.byKey(AppKeys.btnBackDurability));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 5b. Live S3 Object DRM Code Preview: open object in SecureCodeView, zoom, split pane, and return
        await tester.tap(optionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemPreviewFile));
        for (int i = 0; i < 30; i++) {
          await tester.pump(const Duration(milliseconds: 150));
          if (find.byKey(AppKeys.drmDumbCanvas).evaluate().isNotEmpty) {
            break;
          }
        }
        await tester.pumpAndSettle();
        expect(find.byType(SecureCodeView), findsOneWidget);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        if (find.byKey(AppKeys.btnDrmZoomIn).evaluate().isNotEmpty) {
          await tester.tap(find.byKey(AppKeys.btnDrmZoomIn));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(AppKeys.btnDrmZoomReset));
          await tester.pumpAndSettle();
        }
        if (find.byKey(AppKeys.btnDrmSplitAdd).evaluate().isNotEmpty) {
          await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(AppKeys.btnDrmSplitRemove));
          await tester.pumpAndSettle();
        }
        await tester.tap(find.byKey(AppKeys.btnDrmBack));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // 6. Multi-Bucket Isolation, Switching & Bucket Deletion via Shell UI (including underscored s3nomi bucket names)
        final addBucketBtn = find.byKey(AppKeys.btnAddBucket);
        expect(addBucketBtn, findsOneWidget);
        await tester.ensureVisible(addBucketBtn);
        await tester.tap(addBucketBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogAddBucket), findsOneWidget);
        await tester.enterText(
          find.byKey(AppKeys.inputNewBucketName),
          '__batch__',
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmAddBucket));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogAddBucket), findsOneWidget);

        await tester.enterText(
          find.byKey(AppKeys.inputNewBucketName),
          'secondary_bucket_1',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnConfirmAddBucket));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarBucketAdded), findsOneWidget);
        expect(session.currentBucket(), equals('secondary_bucket_1'));
        expect(find.text('confidential_document.txt'), findsNothing);

        // Switch back to targetBucket and then to secondary_bucket_1 via dropdown_bucket
        final bucketDropdown = find.byKey(AppKeys.dropdownBucket);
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

        final deleteBucketBtn = find.byKey(AppKeys.btnDeleteBucket);
        expect(deleteBucketBtn, findsOneWidget);
        await tester.ensureVisible(deleteBucketBtn);
        await tester.tap(deleteBucketBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogDeleteBucket), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteBucket));
        await tester.pumpAndSettle();
        expect(session.listBuckets().contains('secondary_bucket_1'), isTrue);

        await tester.tap(deleteBucketBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogDeleteBucket), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteBucket));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarBucketDeleted), findsOneWidget);
        expect(session.currentBucket(), equals(targetBucket));
        expect(find.text('confidential_document.txt'), findsOneWidget);

        // 7. Navigation Bar: verify switching between all destinations
        await tester.tap(find.byKey(AppKeys.navCodeVault));
        await tester.pumpAndSettle();
        expect(find.byType(SecureCodeView), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);

        // 8. Settings & Multi-Design System Switching: Exercising All Platform Shells
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
        expect(find.byKey(AppKeys.cardStorageQuota), findsOneWidget);
        expect(find.byKey(AppKeys.textQuotaStats), findsOneWidget);
        expect(find.byKey(AppKeys.textMonthlyQuotaStats), findsOneWidget);

        // Switch to Fluent UI (Windows)
        final fluentOption = find.byKey(AppKeys.designSystemFluent);
        await tester.ensureVisible(fluentOption);
        await tester.tap(fluentOption);
        await tester.pumpAndSettle();
        expect(session.getDesignSystem(), equals(AppDesignSystem.fluent));
        expect(find.byKey(AppKeys.fluentShell), findsOneWidget);

        // Actively exercise Fluent UI Shell navigation
        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // Open Settings in Fluent UI (exercises right-side drawer)
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
        expect(find.byKey(AppKeys.textQuotaStats), findsOneWidget);
        expect(find.byKey(AppKeys.textMonthlyQuotaStats), findsOneWidget);

        // Switch to Cupertino (macOS / iOS) from Fluent UI
        final cupertinoOption = find.byKey(AppKeys.designSystemCupertino);
        await tester.ensureVisible(cupertinoOption);
        await tester.tap(cupertinoOption);
        await tester.pumpAndSettle();
        expect(session.getDesignSystem(), equals(AppDesignSystem.cupertino));
        expect(find.byKey(AppKeys.cupertinoShell), findsOneWidget);

        // Actively exercise Cupertino Shell navigation
        await tester.tap(find.byKey(AppKeys.navCodeVault));
        await tester.pumpAndSettle();
        expect(find.byType(SecureCodeView), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);

        // Open Settings in Cupertino (exercises right-side drawer)
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
        expect(find.byKey(AppKeys.textQuotaStats), findsOneWidget);
        expect(find.byKey(AppKeys.textMonthlyQuotaStats), findsOneWidget);

        // Switch back to Material from Cupertino
        final materialOption = find.byKey(AppKeys.designSystemMaterial);
        await tester.ensureVisible(materialOption);
        await tester.tap(materialOption);
        await tester.pumpAndSettle();
        expect(session.getDesignSystem(), equals(AppDesignSystem.material));
        expect(find.byKey(AppKeys.materialShell), findsOneWidget);

        // Actively exercise Material Shell navigation and close drawer
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.closeSettingsButton));
        await tester.pumpAndSettle();

        // 9. Return to Storage Explorer and exercise UI file deletion (menu_item_delete_file)
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();
        expect(find.text('confidential_document.txt'), findsOneWidget);
        final finalOpts = find.byKey(AppKeys.fileOptions(0));
        await tester.ensureVisible(finalOpts);
        await tester.tap(finalOpts);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
        await tester.pumpAndSettle();
        expect(find.text('confidential_document.txt'), findsNothing);
      },
    );
  });
}
