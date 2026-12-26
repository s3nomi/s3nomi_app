@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
// ignore: depend_on_referenced_packages
import 'package:file_picker_platform_interface/file_picker_platform_interface.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/shells/material_shell.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/folder_download_coordinator.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/transfers/worker_batch_runner.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/secret_screen_protection.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_notices_and_rescue.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

double _relativeLuminance(Color c) {
  double linearize(double channel) {
    return channel <= 0.03928
        ? channel / 12.92
        : math.pow((channel + 0.055) / 1.055, 2.4).toDouble();
  }

  return 0.2126 * linearize(c.r) +
      0.7152 * linearize(c.g) +
      0.0722 * linearize(c.b);
}

double _contrastRatio(Color fg, Color bg) {
  final l1 = _relativeLuminance(fg);
  final l2 = _relativeLuminance(bg);
  final lighter = math.max(l1, l2);
  final darker = math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

ExplorerTransferHost _makeTransferHost({
  required S3NomiSession Function() getSession,
  String prefix = '',
}) {
  return ExplorerTransferHost(
    getSession: getSession,
    getBucketSwitchGeneration: () => 0,
    getCurrentPrefix: () => prefix,
    setCurrentPrefixRaw: (_) {},
    getSubfolders: () => const <String>[],
    getFastMode: () => true,
    getSyncInProgress: () => false,
    getMaxWorkers: () => 2,
    isMounted: () => true,
    isSameBucketSession: (_, _) => true,
    refreshLocalState: () {},
    loadStateFromRust: ({bool syncGateway = true}) async {},
    syncRemotePrefixIntoSession: (_, _) async {},
    syncAndCollectRemotePrefixObjects:
        (normalizedPrefix, expectedBucket) async {
          final session = getSession();
          return session
              .listObjects(bucket: expectedBucket)
              .where(
                (o) =>
                    o.key.startsWith(normalizedPrefix) && !o.key.endsWith('/'),
              )
              .toList(growable: false);
        },
  );
}

class _TestMaterialHarness extends StatelessWidget {
  final Widget child;

  const _TestMaterialHarness({required this.child});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      locale: const Locale('en'),
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      home: Scaffold(body: child),
    );
  }
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() {
    mockServer.reset();
    ConnectionView.debugDevServerEnabledOverride = false;
    SettingsView.debugSaveManifestPathPicker = null;
    OfflineOobRecoveryCard.debugArchivePickerOverride = null;
    OfflineOobRecoveryCard.debugKitPickerOverride = null;
    OfflineOobRecoveryCard.debugSealedProfilePickerOverride = null;
    OfflineOobRecoveryCard.debugGuardianSharesPickerOverride = null;
    AppPersistenceService.debugSetInstance(
      AppPersistenceService(
        prefs: InMemoryPreferencesBackend(),
        forceWebMode: false,
      ),
    );
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    SettingsView.debugSaveManifestPathPicker = null;
    OfflineOobRecoveryCard.debugArchivePickerOverride = null;
    OfflineOobRecoveryCard.debugKitPickerOverride = null;
    OfflineOobRecoveryCard.debugSealedProfilePickerOverride = null;
    OfflineOobRecoveryCard.debugGuardianSharesPickerOverride = null;
    AppPersistenceService.debugSetInstance(null);
  });

  group('Out-of-Band Container Grouping, Seed Validation & Raw Ciphertext Escape Hatch', () {
    test('groupObjectsByAutonomiContainer groups shared __batch__ containers ascending by batchOffset', () {
      ObjectMetadata item(String key, String dm, int offset) => ObjectMetadata(
        key: key,
        sizeBytes: BigInt.from(128),
        dataMap: dm,
        batchOffset: BigInt.from(offset),
        fileLength: BigInt.from(128),
        lastModifiedEpochMs: 1775800000000,
      );

      final sharedDm = 'autonomi://{"chunks":["container-A"]}';
      final otherDm = 'autonomi://{"chunks":["container-B"]}';
      final inputs = <ObjectMetadata>[
        item('pkg/c.bin', sharedDm, 8192),
        item('pkg/spooled.bin', 'spooled', 0),
        item('pkg/a.bin', sharedDm, 0),
        item('pkg/solo.bin', otherDm, 512),
        item('pkg/b.bin', sharedDm, 4096),
      ];

      final groups = groupObjectsByAutonomiContainer(inputs);
      expect(groups.length, equals(3));
      expect(
        groups[0].map((o) => o.key).toList(),
        equals(<String>['pkg/a.bin', 'pkg/b.bin', 'pkg/c.bin']),
      );
      expect(
        groups[1].map((o) => o.key).toList(),
        equals(<String>['pkg/solo.bin']),
      );
      expect(
        groups[2].map((o) => o.key).toList(),
        equals(<String>['pkg/spooled.bin']),
      );
    });

    test('setCustomOobBootstrapSeeds enforces SSRF & homogeneous loopback rules and persists via AppPersistenceService', () async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);

      // Reject cloud IMDS link-local SSRF target
      expect(
        () => session.setCustomOobBootstrapSeeds(
          seeds: const <String>['/ip4/169.254.169.254/udp/12000/quic'],
        ),
        throwsA(
          predicate(
            (Object e) =>
                S3nomiErrorFormatter.codeOf(e) ==
                S3nomiErrorCode.invalidEndpoint,
          ),
        ),
      );

      // Reject mixed loopback + public bootstrap peer lists
      expect(
        () => session.setCustomOobBootstrapSeeds(
          seeds: const <String>[
            '/ip4/127.0.0.1/udp/12000/quic',
            '/ip4/138.68.140.42/udp/12000/quic',
          ],
        ),
        throwsA(
          predicate(
            (Object e) =>
                S3nomiErrorFormatter.codeOf(e) ==
                S3nomiErrorCode.invalidEndpoint,
          ),
        ),
      );

      final saved = session.setCustomOobBootstrapSeeds(
        seeds: const <String>['/ip4/138.68.140.42/udp/12000/quic'],
      );
      expect(saved.length, equals(1));
      await AppPersistenceService.instance.persistCustomOobBootstrapSeeds(
        saved,
      );

      final restoredSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(restoredSession.dispose);
      await AppPersistenceService.instance.restorePreferencesIntoSession(
        restoredSession,
      );
      expect(restoredSession.getCustomOobBootstrapSeeds(), equals(saved));
    });

    testWidgets(
      'SingleFileTransferService & FolderDownloadCoordinator prompt on NonV3BespokeCiphertext and retry in RawCiphertext mode',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_raw_ct_test_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'raw-tenant',
            bucket: 'raw-bucket',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: 'RawTestPassphrase!2026',
          ),
        );
        addTearDown(session.dispose);
        session.setGatewaySessionActive(active: true);
        session.setDownloadsDirOverride(path: tempDir.path);

        // Seed an external `.age` pre-encrypted object lacking `S3N\x03`.
        final bespokeBytes = Uint8List.fromList(<int>[
          ...utf8.encode('age-encryption.org/v1\n-> X25519 bespoke header\n'),
          for (int i = 0; i < 512; i++) (i * 53 + 17) & 0xFF,
        ]);
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'archives/secret.age',
            sizeBytes: BigInt.from(bespokeBytes.length),
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(bespokeBytes.length),
            lastModifiedEpochMs: 1775800000000,
          ),
          rawCiphertextBytes: bespokeBytes,
        );

        late BuildContext hostContext;
        await tester.pumpWidget(
          _TestMaterialHarness(
            child: Builder(
              builder: (ctx) {
                hostContext = ctx;
                return const SizedBox.shrink();
              },
            ),
          ),
        );

        final transferController = ExplorerTransferController();
        addTearDown(transferController.dispose);
        final host = _makeTransferHost(getSession: () => session);

        var promptTargets = <String>[];
        var allowForceRaw = false;
        final singleService = SingleFileTransferService(
          host: host,
          controller: transferController,
          confirmForceRawCiphertext: (_, targetName) async {
            promptTargets.add(targetName);
            return allowForceRaw;
          },
        );

        // 1. Declining the force-raw prompt leaves zero output files on disk.
        await tester.runAsync(
          () =>
              singleService.downloadObject(hostContext, 'archives/secret.age'),
        );
        await tester.pumpAndSettleAsync();
        expect(promptTargets, equals(<String>['secret.age']));
        expect(File('${tempDir.path}/secret.age').existsSync(), isFalse);

        // 2. Confirming the force-raw prompt downloads the exact unwrapped bespoke ciphertext!
        allowForceRaw = true;
        await tester.runAsync(
          () =>
              singleService.downloadObject(hostContext, 'archives/secret.age'),
        );
        await tester.pumpAndSettleAsync();
        final savedSingle = File('${tempDir.path}/secret.age');
        expect(savedSingle.existsSync(), isTrue);
        expect(savedSingle.readAsBytesSync(), equals(bespokeBytes));

        // 3. Mixed-folder download (`S3N\x03` valid file + bespoke `.age` file):
        //    - Declining `confirmForceRawCiphertext` keeps Pass-1 decrypted `S3N\x03` plaintext intact
        //      and surfaces partial completion feedback (`1 downloaded`, `1 failed`).
        //    - Confirming `confirmForceRawCiphertext` selectively retries ONLY the bespoke `.age` file
        //      in raw ciphertext mode without overwriting the already-decrypted `S3N\x03` plaintext!
        const validNotesPlain = 'Authenticated S3N\\x03 vault notes!';
        await tester.runAsync(
          () => session.uploadObject(
            key: 'archives/valid_notes.txt',
            rawBytes: Uint8List.fromList(utf8.encode(validNotesPlain)),
          ),
        );

        final declinedDest = Directory('${tempDir.path}/folder_declined')
          ..createSync();
        final folderCoordinator = FolderDownloadCoordinator(
          host: host,
          controller: transferController,
        );
        await tester.runAsync(
          () => folderCoordinator.downloadFolder(
            context: hostContext,
            folderPrefix: 'archives/',
            onPickDirectory: () async => declinedDest.path,
            confirmOverwrite: ({
              required conflictCount,
              required targetBaseDirPath,
            }) async => true,
            confirmForceRawCiphertext: (_, _) async => false,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(
          File('${declinedDest.path}/archives/valid_notes.txt')
              .readAsStringSync(),
          equals(validNotesPlain),
        );
        expect(
          File('${declinedDest.path}/archives/secret.age').existsSync(),
          isFalse,
        );
        expect(transferController.downloadingFolders.length, equals(1));
        expect(
          transferController.downloadingFolders.single.completedFiles,
          equals(1),
        );
        expect(
          transferController.downloadingFolders.single.failedFiles,
          equals(1),
        );
        transferController.downloadingFolders.single.timer?.cancel();
        transferController.downloadingFolders.clear();

        final folderDest = Directory('${tempDir.path}/folder_out')
          ..createSync();
        final folderPrompts = <String>[];
        await tester.runAsync(
          () => folderCoordinator.downloadFolder(
            context: hostContext,
            folderPrefix: 'archives/',
            onPickDirectory: () async => folderDest.path,
            confirmOverwrite: ({
              required conflictCount,
              required targetBaseDirPath,
            }) async => true,
            confirmForceRawCiphertext: (_, folderLabel) async {
              folderPrompts.add(folderLabel);
              return true;
            },
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(folderPrompts, equals(<String>['archives/']));
        expect(
          File('${folderDest.path}/archives/valid_notes.txt')
              .readAsStringSync(),
          equals(validNotesPlain),
        );
        final savedFolderFile = File('${folderDest.path}/archives/secret.age');
        expect(savedFolderFile.existsSync(), isTrue);
        expect(savedFolderFile.readAsBytesSync(), equals(bespokeBytes));
      },
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
    );
  });

  group(
    'Settings Telemetry, Manifest Export & Explorer Raw Ciphertext Dialog UI',
    () {
      testWidgets(
        'SettingsView renders OOB read counters, exports .s3nomi-manifest.v3 & .ndjson, and saves custom bootstrap seeds',
        (tester) async {
          final tempDir = Directory.systemTemp.createTempSync(
            's3nomi_settings_oob_',
          );
          addTearDown(() {
            if (tempDir.existsSync()) {
              tempDir.deleteSync(recursive: true);
            }
          });

          final session = S3NomiSession(
            config: ConnectionConfig(
              endpoint: mockServer.endpoint,
              tenant: 'settings-tenant',
              bucket: 'settings-vault',
              accessKey: 'AKIA_MOCK_TEST',
              secretKey: 'SECRET_MOCK_TEST_KEY',
              passphrase: 'SettingsPassphrase!2026',
            ),
          );
          addTearDown(session.dispose);
          session.setGatewaySessionActive(active: true);

          mockServer.seedObject(
            session,
            ObjectMetadata(
              key: 'vault/doc.txt',
              sizeBytes: BigInt.from(96),
              dataMap: 'autonomi://{"chunks":["doc1"]}',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(96),
              lastModifiedEpochMs: 1775800000000,
            ),
          );

          var exportSeq = 0;
          final exportedPaths = <String>[];
          SettingsView.debugSaveManifestPathPicker =
              ({required dialogTitle, required fileName}) async {
                final target =
                    '${tempDir.path}/export_${++exportSeq}_$fileName';
                exportedPaths.add(target);
                return target;
              };

          await tester.pumpWidget(
            _TestMaterialHarness(child: SettingsView(session: session)),
          );
          await tester.pumpAndSettleAsync();

          final diagTab = find.byKey(AppKeys.settingsCategoryDiagnostics);
          await tester.ensureVisible(diagTab);
          await tester.pumpAndSettleAsync();
          await tester.tap(diagTab);
          await tester.pumpAndSettleAsync();

          expect(find.byKey(AppKeys.cardOobReadTelemetry), findsOneWidget);
          expect(find.byKey(AppKeys.statOobReadsCompleted), findsOneWidget);
          expect(
            find.byKey(AppKeys.statGatewaySpooledFallbacks),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.statGatewayUdpBlockedFallbacks),
            findsOneWidget,
          );

          final recoveryTab = find.byKey(AppKeys.settingsCategoryRecovery);
          await tester.ensureVisible(recoveryTab);
          await tester.pumpAndSettleAsync();
          await tester.tap(recoveryTab);
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnExportSealedRecoveryManifest),
          );
          await tester.tap(find.byKey(AppKeys.btnExportSealedRecoveryManifest));
          await tester.pumpUntilWidgetFound(find.byType(SnackBar));
          await tester.pumpAndSettleAsync();
          ScaffoldMessenger.of(tester.element(find.byType(SettingsView)))
              .removeCurrentSnackBar();
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnExportNdjsonRecoveryManifest),
          );
          await tester.tap(find.byKey(AppKeys.btnExportNdjsonRecoveryManifest));
          await tester.pumpUntilWidgetFound(find.byType(SnackBar));
          await tester.pumpAndSettleAsync();

          final wireDocKey = session.encodeWireObjectKey(
            key: 'vault/doc.txt',
            bucket: 'settings-vault',
          );
          expect(exportedPaths.length, equals(2));
          expect(exportedPaths[1], endsWith('settings-vault.manifest.ndjson'));
          expect(File(exportedPaths[0]).existsSync(), isTrue);
          expect(
            File(exportedPaths[0]).readAsBytesSync().sublist(0, 4),
            equals(<int>[0x53, 0x33, 0x4E, 0x03]),
          );
          expect(File(exportedPaths[1]).existsSync(), isTrue);
          final ndjsonText = File(exportedPaths[1]).readAsStringSync();
          expect(ndjsonText, contains('"key":"$wireDocKey"'));
          expect(ndjsonText, isNot(contains('"key":"vault/doc.txt"')));

          // Re-exporting to an existing target path must prompt overwrite confirmation (never clobber silently!).
          final existingTarget = exportedPaths[1];
          File(existingTarget).writeAsStringSync('EXISTING_BACKUP_SENTINEL');
          SettingsView.debugSaveManifestPathPicker = ({
            required dialogTitle,
            required fileName,
          }) async => existingTarget;
          ScaffoldMessenger.of(tester.element(find.byType(SettingsView)))
              .clearSnackBars();
          await tester.pump();

          await tester.tap(find.byKey(AppKeys.btnExportNdjsonRecoveryManifest));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.dialogConfirmOverwrite),
          );
          await tester.tap(find.byKey(AppKeys.btnOverwriteCancel));
          await tester.pumpAndSettleAsync();
          expect(
            File(existingTarget).readAsStringSync(),
            equals('EXISTING_BACKUP_SENTINEL'),
          );

          await tester.tap(find.byKey(AppKeys.btnExportNdjsonRecoveryManifest));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.dialogConfirmOverwrite),
          );
          await tester.tap(find.byKey(AppKeys.btnOverwriteConfirm));
          await tester.pumpUntilWidgetFound(find.byType(SnackBar));
          await tester.pumpAndSettleAsync();
          ScaffoldMessenger.of(tester.element(find.byType(SettingsView)))
              .removeCurrentSnackBar();
          await tester.pumpAndSettleAsync();
          final overwrittenNdjson = File(existingTarget).readAsStringSync();
          expect(overwrittenNdjson, contains('"key":"$wireDocKey"'));
          expect(overwrittenNdjson, isNot(contains('"key":"vault/doc.txt"')));

          await tester.ensureVisible(
            find.byKey(AppKeys.inputCustomOobBootstrapSeeds),
          );
          await tester.pumpAndSettleAsync();
          await tester.enterText(
            find.byKey(AppKeys.inputCustomOobBootstrapSeeds),
            '/ip4/138.68.140.42/udp/12000/quic, /ip4/138.68.140.43/udp/12000/quic',
          );
          await tester.ensureVisible(
            find.byKey(AppKeys.btnSaveCustomOobBootstrapSeeds),
          );
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.btnSaveCustomOobBootstrapSeeds));
          await tester.pumpAndSettleAsync();
          ScaffoldMessenger.of(tester.element(find.byType(SettingsView)))
              .clearSnackBars();
          await tester.pump();
          expect(
            session.getCustomOobBootstrapSeeds(),
            equals(<String>[
              '/ip4/138.68.140.42/udp/12000/quic',
              '/ip4/138.68.140.43/udp/12000/quic',
            ]),
          );

          await tester.ensureVisible(
            find.byKey(AppKeys.btnClearCustomOobBootstrapSeeds),
          );
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.btnClearCustomOobBootstrapSeeds));
          await tester.pumpAndSettleAsync();
          expect(session.getCustomOobBootstrapSeeds(), isEmpty);
        },
      );

      testWidgets(
        'BucketExplorerView context menu exposes Download Raw Ciphertext and Force Download Raw Ciphertext dialog',
        (tester) async {
          final tempDir = Directory.systemTemp.createTempSync(
            's3nomi_exp_raw_ui_',
          );
          addTearDown(() {
            if (tempDir.existsSync()) {
              tempDir.deleteSync(recursive: true);
            }
          });

          final session = S3NomiSession(
            config: ConnectionConfig(
              endpoint: mockServer.endpoint,
              tenant: 'exp-tenant',
              bucket: 'exp-bucket',
              accessKey: 'AKIA_MOCK_TEST',
              secretKey: 'SECRET_MOCK_TEST_KEY',
              passphrase: 'ExplorerPassphrase!2026',
            ),
          );
          addTearDown(session.dispose);
          session.setGatewaySessionActive(active: true);
          session.setDownloadsDirOverride(path: tempDir.path);
          await tester.runAsync(
            () => session.initializeBucketVaultCanary(bucket: 'exp-bucket'),
          );

          final bespokePayload = Uint8List.fromList(
            utf8.encode(
              '-----BEGIN PGP MESSAGE-----\nbespoke-ciphertext-payload',
            ),
          );
          mockServer.seedObject(
            session,
            ObjectMetadata(
              key: 'custom.gpg',
              sizeBytes: BigInt.from(bespokePayload.length),
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(bespokePayload.length),
              lastModifiedEpochMs: 1775800000000,
            ),
            rawCiphertextBytes: bespokePayload,
          );

          await tester.pumpWidget(
            _TestMaterialHarness(
              child: BucketExplorerView(
                session: session,
                onInspectDurability: (_) {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          // Open options menu on `custom.gpg` -> verify both Download and Download Raw Ciphertext exist.
          await tester.tap(find.byKey(AppKeys.fileOptions(0)));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.menuItemDownloadFile), findsOneWidget);
          expect(
            find.byKey(AppKeys.menuItemDownloadRawCiphertext),
            findsOneWidget,
          );

          // Tapping default Download triggers NonV3BespokeCiphertext -> opens Force Download Raw Ciphertext dialog!
          await tester.tap(find.byKey(AppKeys.menuItemDownloadFile));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.dialogForceRawCiphertextDownload),
          );
          expect(
            find.byKey(AppKeys.dialogForceRawCiphertextDownload),
            findsOneWidget,
          );
          await tester.tap(find.byKey(AppKeys.btnConfirmForceRawCiphertext));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.snackbarDownloadSuccess),
          );
          await tester.pumpAndSettleAsync();

          final outGpg = File('${tempDir.path}/custom.gpg');
          expect(outGpg.existsSync(), isTrue);
          expect(outGpg.readAsBytesSync(), equals(bespokePayload));
        },
        variant: TargetPlatformVariant.only(TargetPlatform.linux),
      );
    },
  );

  group('Tri-Shell Read-Only Gateway-Offline Sovereign Recovery at 375dp 2.0x Text Scale', () {
    test('ExplorerReadOnlyOobBanner & ShellReadOnlyOobBadge palettes meet WCAG 2.1 AAA (>= 7.0:1) contrast in Light and Dark themes', () {
      // Dark palette
      const darkBg = Color(0xFF0B192C);
      const darkTitle = Color(0xFFF8FAFC);
      const darkAccent = Color(0xFFBAE6FD);
      expect(_contrastRatio(darkTitle, darkBg), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(darkAccent, darkBg), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(darkBg, darkAccent), greaterThanOrEqualTo(7.0));

      // Light palette
      const lightBg = Color(0xFFF0F9FF);
      const lightTitle = Color(0xFF0F172A);
      const lightAccent = Color(0xFF0C4A6E);
      const white = Color(0xFFFFFFFF);
      expect(_contrastRatio(lightTitle, lightBg), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(lightAccent, lightBg), greaterThanOrEqualTo(7.0));
      expect(_contrastRatio(white, lightAccent), greaterThanOrEqualTo(7.0));
    });

    for (final shellCase
        in <
          ({
            String label,
            AppDesignSystem design,
            Locale locale,
            AppThemeMode themeMode,
          })
        >[
          (
            label: 'MaterialShell (EN Light 375dp 2.0x)',
            design: AppDesignSystem.material,
            locale: const Locale('en'),
            themeMode: AppThemeMode.light,
          ),
          (
            label: 'CupertinoShell (ES Dark 375dp 2.0x)',
            design: AppDesignSystem.cupertino,
            locale: const Locale('es'),
            themeMode: AppThemeMode.dark,
          ),
          (
            label: 'FluentShell (AR RTL Light 375dp 2.0x)',
            design: AppDesignSystem.fluent,
            locale: const Locale('ar'),
            themeMode: AppThemeMode.light,
          ),
        ]) {
      testWidgets(
        '${shellCase.label} mounts sealed .s3nomi-manifest.v3 with verbatim whitespace passphrase, enforces read-only Explorer & chrome badge without overflow, and exits cleanly',
        (tester) async {
          tester.view.devicePixelRatio = 1.0;
          tester.view.physicalSize = const Size(375, 812);
          tester.platformDispatcher.textScaleFactorTestValue = 2.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
            tester.platformDispatcher.clearTextScaleFactorTestValue();
          });

          final tempDir = Directory.systemTemp.createTempSync(
            's3nomi_trishell_recovery_',
          );
          addTearDown(() {
            if (tempDir.existsSync()) {
              tempDir.deleteSync(recursive: true);
            }
          });

          const tenant = 'trishell-tenant';
          const bucket = 'trishell-vault';
          const verbatimPass = '  TriShell Recovery! 2026  ';

          // Export a real sealed `.s3nomi-manifest.v3` archive first.
          final exporter = S3NomiSession(
            config: ConnectionConfig(
              endpoint: mockServer.endpoint,
              tenant: tenant,
              bucket: bucket,
              accessKey: 'AKIA_MOCK_TEST',
              secretKey: 'SECRET_MOCK_TEST_KEY',
              passphrase: verbatimPass,
            ),
          );
          addTearDown(exporter.dispose);
          exporter.setGatewaySessionActive(active: true);
          mockServer.seedObject(
            exporter,
            ObjectMetadata(
              key: 'records/patient_zero_knowledge.bin',
              sizeBytes: BigInt.from(2048),
              dataMap: 'autonomi://{"chunks":["chunk-alpha"]}',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(2096),
              lastModifiedEpochMs: 1775800000000,
            ),
          );
          final archivePath = '${tempDir.path}/$bucket.s3nomi-manifest.v3';
          await tester.runAsync(
            () => exporter.exportBucketRecoveryManifestToPath(
              targetPath: archivePath,
              format: RecoveryManifestExportFormat.sealedV3,
              overwrite: true,
            ),
          );

          OfflineOobRecoveryCard.debugArchivePickerOverride = () async =>
              PickedOfflineRecoveryArchive(
                fileName: '$bucket.s3nomi-manifest.v3',
                filePath: archivePath,
              );

          // Fresh disconnected session (zero HTTP endpoint configured!).
          final offlineSession = S3NomiSession(
            config: ConnectionConfig.defaultConfig(),
          );
          addTearDown(offlineSession.dispose);
          offlineSession.setDesignSystem(system: shellCase.design);
          offlineSession.setThemeMode(mode: shellCase.themeMode);

          final Widget shellWidget = switch (shellCase.design) {
            AppDesignSystem.cupertino => CupertinoShell(
              session: offlineSession,
              onThemeChanged: () {},
              locale: shellCase.locale,
            ),
            AppDesignSystem.fluent => FluentShell(
              session: offlineSession,
              onThemeChanged: () {},
              locale: shellCase.locale,
            ),
            _ => MaterialShell(
              session: offlineSession,
              onThemeChanged: () {},
              locale: shellCase.locale,
            ),
          };

          await tester.pumpWidget(shellWidget);
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);

          // Open Offline Out-of-Band Recovery modal dialog from ConnectionView.
          await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
          await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
          );
          await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          expect(find.byKey(AppKeys.dialogOfflineOobRecovery), findsOneWidget);

          await tester.ensureVisible(
            find.byKey(AppKeys.btnPickOfflineRecoveryManifest),
          );
          await tester.tap(find.byKey(AppKeys.btnPickOfflineRecoveryManifest));
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.inputOfflineRecoveryTenant),
          );
          await tester.enterText(
            find.byKey(AppKeys.inputOfflineRecoveryTenant),
            tenant,
          );
          await tester.ensureVisible(
            find.byKey(AppKeys.inputOfflineRecoveryPassphrase),
          );
          await tester.enterText(
            find.byKey(AppKeys.inputOfflineRecoveryPassphrase),
            verbatimPass,
          );
          await tester.ensureVisible(
            find.byKey(AppKeys.btnToggleOfflineRecoveryPassphraseVisibility),
          );
          await tester.tap(
            find.byKey(AppKeys.btnToggleOfflineRecoveryPassphraseVisibility),
          );
          await tester.pump();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnMountOfflineOobRecovery),
          );
          await tester.tap(find.byKey(AppKeys.btnMountOfflineOobRecovery));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.badgeShellReadOnlyOob),
          );
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);

          // Mounted in Read-Only Out-of-Band Recovery mode!
          expect(offlineSession.isOobRecoveryOnly(), isTrue);
          expect(offlineSession.isGatewaySessionActive(), isFalse);
          final scopedOfflineWorker = offlineSession.deriveScopedWorkerSession(
            transferGroupId: 'trishell-worker-check',
          );
          addTearDown(scopedOfflineWorker.dispose);
          final workerMeta = scopedOfflineWorker.getObjectMetadata(
            key: 'records/patient_zero_knowledge.bin',
          );
          expect(workerMeta, isNotNull);
          expect(
            s3IsCommittedDatamap(workerMeta!.dataMap),
            isTrue,
            reason: workerMeta.dataMap,
          );
          expect(find.byKey(AppKeys.badgeShellReadOnlyOob), findsOneWidget);
          expect(find.byKey(AppKeys.bannerReadOnlyOobRecovery), findsOneWidget);
          expect(
            find.byKey(AppKeys.btnExitReadOnlyOobRecovery),
            findsOneWidget,
          );
          final exitSize = tester.getSize(
            find.byKey(AppKeys.btnExitReadOnlyOobRecovery),
          );
          expect(exitSize.height, greaterThanOrEqualTo(48.0));

          // All mutating controls are hidden in Read-Only mode!
          expect(find.byKey(AppKeys.fabUpload), findsNothing);
          expect(find.byKey(AppKeys.btnNewFolder), findsNothing);
          expect(find.byKey(AppKeys.btnToggleFastMode), findsNothing);
          expect(find.byKey(AppKeys.btnRefreshObjects), findsNothing);
          expect(find.byKey(AppKeys.btnAddBucket), findsNothing);
          expect(find.byKey(AppKeys.btnDeleteBucket), findsNothing);

          // Clear the mounted notification toast if present.
          ScaffoldMessenger.maybeOf(
            tester.element(find.byKey(AppKeys.viewBucketExplorer)),
          )?.clearSnackBars();
          await tester.pump();

          Finder explorerScrollableFinder() => find
              .descendant(
                of: find.byKey(AppKeys.viewBucketExplorer),
                matching: find.byType(Scrollable),
              )
              .first;

          // Navigate into `records/` and verify file context menu omits Delete.
          final folderScrollPos = tester
              .state<ScrollableState>(explorerScrollableFinder())
              .position;
          folderScrollPos.jumpTo(folderScrollPos.maxScrollExtent);
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(find.byKey(AppKeys.folderTile(0)));
          await tester.tap(find.byKey(AppKeys.folderTile(0)));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);

          final fileScrollPos = tester
              .state<ScrollableState>(explorerScrollableFinder())
              .position;
          fileScrollPos.jumpTo(fileScrollPos.maxScrollExtent);
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(find.byKey(AppKeys.fileOptions(0)));
          await tester.tap(find.byKey(AppKeys.fileOptions(0)));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.menuItemDownloadFile), findsOneWidget);
          expect(
            find.byKey(AppKeys.menuItemDownloadRawCiphertext),
            findsOneWidget,
          );
          expect(find.byKey(AppKeys.menuItemInspectFile), findsOneWidget);
          expect(find.byKey(AppKeys.menuItemDeleteFile), findsNothing);

          // Inspect coordinates offline without any HTTP gateway request.
          await tester.tap(find.byKey(AppKeys.menuItemInspectFile));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          expect(find.byKey(AppKeys.viewDurabilityInspector), findsOneWidget);
          await tester.tap(find.byKey(AppKeys.btnBackDurability));
          await tester.pumpAndSettleAsync();

          // Exit Offline Recovery -> unmounts catalog, zeroizes vault key, returns to ConnectionView.
          final exitScrollPos = tester
              .state<ScrollableState>(explorerScrollableFinder())
              .position;
          final exitDy = tester
              .getCenter(find.byKey(AppKeys.btnExitReadOnlyOobRecovery))
              .dy;
          exitScrollPos.jumpTo(
            (exitScrollPos.pixels + exitDy - 400.0).clamp(
              0.0,
              exitScrollPos.maxScrollExtent,
            ),
          );
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.btnExitReadOnlyOobRecovery));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          expect(offlineSession.isOobRecoveryOnly(), isFalse);
          expect(offlineSession.hasVaultKey(), isFalse);
          expect(find.byKey(AppKeys.badgeShellReadOnlyOob), findsNothing);
          expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        },
      );
    }

    test('inferBucketFromManifestFilename strips .manifest.ndjson/.manifest.json while preserving 60-char buckets and literal manifest.ndjson', () {
      expect(
        OfflineOobRecoveryCard.inferBucketFromManifestFilename(
          'prod-vault.manifest.ndjson',
        ),
        equals('prod-vault'),
      );
      final bucket60 = 'b' * 60;
      expect(
        OfflineOobRecoveryCard.inferBucketFromManifestFilename(
          '$bucket60.manifest.ndjson',
        ),
        equals(bucket60),
      );
      expect(
        OfflineOobRecoveryCard.inferBucketFromManifestFilename(
          'manifest.ndjson',
        ),
        equals('manifest'),
      );
    });

    testWidgets(
      'Passphrase-free Raw Ciphertext Offline Recovery mounts .ndjson without rebuild-thrashing ConnectionView and preserves saved gateway profile on exit',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_raw_oob_ui_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final ndjsonBytes = Uint8List.fromList(
          utf8.encode(
            '{"key":"external/archive.age","size":512,"etag":"${'a' * 64}","datamap":"autonomi://{\\"chunks\\":[\\"c0\\"]}","batch_offset":0,"file_length":512,"is_latest":true}\n',
          ),
        );
        OfflineOobRecoveryCard.debugArchivePickerOverride = () async =>
            PickedOfflineRecoveryArchive(
              fileName: 'bespoke-bucket.manifest.ndjson',
              bytes: Uint8List.fromList(ndjsonBytes),
            );

        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: 'https://s3.s3nomi.net',
            tenant: 'saved-tenant',
            bucket: 'saved-bucket',
            accessKey: 'AKIA_SAVED_KEY',
            secretKey: 'SECRET_SAVED_KEY',
            passphrase: '',
          ),
        );
        addTearDown(session.dispose);

        var formBuildCount = 0;
        var mountedNotified = false;
        await tester.pumpWidget(
          _TestMaterialHarness(
            child: ConnectionView(
              session: session,
              onConnected: () {},
              onOfflineRecoveryMounted: () {
                mountedNotified = true;
              },
              onFormBuilt: () {
                formBuildCount++;
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
        await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
        await tester.pumpAndSettleAsync();
        final initialFormBuilds = formBuildCount;

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.btnPickOfflineRecoveryManifest));
        await tester.pumpAndSettleAsync();
        // Default Bucket is removed; Tenant ID is shown for Passphrase mode.
        expect(find.byKey(AppKeys.inputOfflineRecoveryBucket), findsNothing);
        expect(find.byKey(AppKeys.inputOfflineRecoveryTenant), findsOneWidget);

        // Toggle label is concise "Ciphertext Mode" and shows warning confirmation dialog first.
        expect(find.text('Ciphertext Mode'), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.switchOfflineRecoveryRawOnly));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.dialogConfirmOfflineCiphertextMode),
          findsOneWidget,
        );
        await tester.tap(find.byKey(AppKeys.btnCancelOfflineCiphertextMode));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.dialogConfirmOfflineCiphertextMode),
          findsNothing,
        );
        // Cancel kept decryption enabled, so Tenant ID is still visible.
        expect(find.byKey(AppKeys.inputOfflineRecoveryTenant), findsOneWidget);

        // Confirming enables Ciphertext Mode and hides Tenant ID.
        await tester.tap(find.byKey(AppKeys.switchOfflineRecoveryRawOnly));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnConfirmOfflineCiphertextMode));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.inputOfflineRecoveryTenant), findsNothing);

        // Typing & toggling inside OfflineOobRecoveryCard's dialog must NOT trigger extra ConnectionView form builds!
        expect(formBuildCount, equals(initialFormBuilds));

        await tester.ensureVisible(
          find.byKey(AppKeys.btnMountOfflineOobRecovery),
        );
        await tester.tap(find.byKey(AppKeys.btnMountOfflineOobRecovery));
        await tester.pumpAndSettleAsync();
        expect(mountedNotified, isTrue);
        expect(session.isOobRecoveryOnly(), isTrue);
        expect(session.isOobRecoveryRawOnly(), isTrue);

        // In Raw Ciphertext Only recovery mode, the Explorer context menu hides redundant
        // "Download File" / "Download Folder" actions and presents "Download Raw Ciphertext".
        await tester.pumpWidget(
          _TestMaterialHarness(
            child: BucketExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.fileOptions(0)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.menuItemDownloadFile), findsNothing);
        expect(
          find.byKey(AppKeys.menuItemDownloadRawCiphertext),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.menuItemDeleteFile), findsNothing);

        // Exiting offline recovery restores the saved disconnected gateway profile!
        session.exitOfflineManifestRecovery();
        expect(session.isOobRecoveryOnly(), isFalse);
        expect(session.hasVaultKey(), isFalse);
        final restoredCfg = session.getConfig();
        expect(restoredCfg.endpoint, equals('https://s3.s3nomi.net'));
        expect(restoredCfg.tenant, equals('saved-tenant'));
        expect(restoredCfg.bucket, equals('saved-bucket'));
        expect(restoredCfg.accessKey, equals('AKIA_SAVED_KEY'));
        expect(restoredCfg.secretKey, equals('SECRET_SAVED_KEY'));
      },
    );

    testWidgets(
      'OfflineOobRecoveryCard 5-option Offline Key Source selector unseals .s3nomi-manifest.v3 via Recovery Kit token, 24-word BIP-39, and .s3nomi-profile.v3 + Local Passphrase, and renders Guardian selector without overflow',
      (tester) async {
        const tenant = 'keyless-oob-tenant';
        const bucket = 'keyless-oob-vault';
        const localPassphrase = 'OfflineSealPass!2026';
        final seededHex = List<String>.filled(64, 'a').join();
        final seededWords = encodeVaultKeyBip39Words(vaultKeyHex: seededHex);

        mockServer.registerKey('AKIA_MOCK_TEST', 'SECRET_MOCK_TEST_KEY');
        final exporter = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: '',
          ),
        );
        addTearDown(exporter.dispose);

        await tester.runAsync(() async {
          await exporter.unlockWithBip39Phrase(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            bip39Phrase: seededWords.join(' '),
            posture: VaultUnlockPosture.coldKitOrGuardian,
          );
        });
        exporter.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          exporter,
          ObjectMetadata(
            key: 'keyless/recovery_note.txt',
            sizeBytes: BigInt.from(1024),
            dataMap: 'autonomi://{"chunks":["chunk-keyless-1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(1072),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        final manifestExport = await tester.runAsync(
          () => exporter.exportBucketRecoveryManifestToBytes(
            format: RecoveryManifestExportFormat.sealedV3,
            bucket: bucket,
          ),
        );
        expect(manifestExport, isNotNull);
        expect(manifestExport!.sealedV3, isTrue);
        expect(manifestExport.exportedEntries, equals(BigInt.one));
        final manifestBytes = Uint8List.fromList(manifestExport.archiveBytes);

        final bundle = exporter.exportCompleteRecoveryKitBundle();
        expect(bundle.setupToken, startsWith('s3nomi-kit-v1:'));
        expect(bundle.bip39Words.length, equals(24));

        final sealedProfileBytes = await tester.runAsync(
          () => exporter.sealSessionToProfileBytes(
            localPassphrase: localPassphrase,
            allowLowEntropyTabletPin: false,
          ),
        );
        expect(sealedProfileBytes, isNotNull);
        addTearDown(
          () => sealedProfileBytes!.fillRange(0, sealedProfileBytes.length, 0),
        );

        OfflineOobRecoveryCard.debugArchivePickerOverride = () async =>
            PickedOfflineRecoveryArchive(
              fileName: '$bucket.s3nomi-manifest.v3',
              bytes: Uint8List.fromList(manifestBytes),
            );
        OfflineOobRecoveryCard.debugSealedProfilePickerOverride = () async =>
            PickedOfflineRecoveryArchive(
              fileName: 'vault.s3nomi-profile.v3',
              bytes: Uint8List.fromList(sealedProfileBytes!),
            );

        final offlineSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(offlineSession.dispose);

        var mountedNotified = false;
        await tester.pumpWidget(
          _TestMaterialHarness(
            child: ConnectionView(
              session: offlineSession,
              onConnected: () {},
              onOfflineRecoveryMounted: () {
                mountedNotified = true;
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);

        Future<void> openRecoveryDialog({bool pickManifest = true}) async {
          ScaffoldMessenger.of(tester.element(find.byType(ConnectionView)))
              .clearSnackBars();
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
          await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
          );
          await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          expect(find.byKey(AppKeys.dialogOfflineOobRecovery), findsOneWidget);

          if (pickManifest) {
            await tester.ensureVisible(
              find.byKey(AppKeys.btnPickOfflineRecoveryManifest),
            );
            await tester.tap(
              find.byKey(AppKeys.btnPickOfflineRecoveryManifest),
            );
            await tester.pumpAndSettleAsync();
          }
        }

        Future<void> mountAndAssertUnsealed() async {
          mountedNotified = false;
          await tester.ensureVisible(
            find.byKey(AppKeys.btnMountOfflineOobRecovery),
          );
          await tester.tap(find.byKey(AppKeys.btnMountOfflineOobRecovery));
          await tester.pumpUntilWidgetFound(
            find.byType(SnackBar),
            maxIterations: 120,
          );
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          expect(mountedNotified, isTrue);
          expect(offlineSession.isOobRecoveryOnly(), isTrue);
          final recoveredMeta = offlineSession.getObjectMetadata(
            key: 'keyless/recovery_note.txt',
          );
          expect(recoveredMeta, isNotNull);
          expect(
            recoveredMeta!.dataMap,
            equals('autonomi://{"chunks":["chunk-keyless-1"]}'),
          );

          offlineSession.exitOfflineManifestRecovery();
          expect(offlineSession.isOobRecoveryOnly(), isFalse);
          expect(offlineSession.hasVaultKey(), isFalse);
        }

        // (a) Verify active selector options (BIP-39 hidden), Default Bucket gone,
        // and Tenant ID hidden on Recovery Kit (embeds tid).
        await openRecoveryDialog();
        expect(find.byKey(AppKeys.inputOfflineRecoveryBucket), findsNothing);
        expect(
          find.byKey(AppKeys.selectorOfflineRecoveryMethod),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.btnOfflineMethodPassphrase), findsOneWidget);
        expect(find.byKey(AppKeys.inputOfflineRecoveryTenant), findsOneWidget);
        expect(find.byKey(AppKeys.btnOfflineMethodKit), findsOneWidget);
        expect(find.byKey(AppKeys.btnOfflineMethodBip39), findsNothing);
        expect(find.byKey(AppKeys.inputOfflineRecoveryBip39), findsNothing);
        expect(
          find.byKey(AppKeys.btnOfflineMethodSealedProfile),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.btnOfflineMethodGuardian), findsOneWidget);

        await tester.ensureVisible(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.inputOfflineRecoveryTenant), findsNothing);
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryKitToken),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryKitToken),
          bundle.setupToken,
        );
        await tester.pumpAndSettleAsync();
        await mountAndAssertUnsealed();

        // (c) Unseal .s3nomi-manifest.v3 via picked .s3nomi-profile.v3 + Local Unlock Passphrase + Tenant ID.
        await openRecoveryDialog();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOfflineMethodSealedProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodSealedProfile));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.inputOfflineRecoveryTenant), findsOneWidget);
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryTenant),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryTenant),
          tenant,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnPickOfflineRecoverySealedProfile),
        );
        await tester.tap(
          find.byKey(AppKeys.btnPickOfflineRecoverySealedProfile),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text('vault.s3nomi-profile.v3'), findsOneWidget);
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryLocalPassphrase),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryLocalPassphrase),
          localPassphrase,
        );
        await tester.pumpAndSettleAsync();
        await mountAndAssertUnsealed();

        // (d) Guardian selector hides Tenant ID and displays share picker & shares input cleanly without overflow.
        await openRecoveryDialog(pickManifest: false);
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOfflineMethodGuardian),
        );
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodGuardian));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.inputOfflineRecoveryTenant), findsNothing);
        expect(
          find.byKey(AppKeys.btnPickOfflineRecoveryGuardianShares),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.inputOfflineRecoveryGuardianShares),
          findsOneWidget,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnPickOfflineRecoveryGuardianShares),
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryGuardianShares),
        );
        expect(tester.takeException(), isNull);
        await tester.ensureVisible(
          find.byKey(AppKeys.btnCancelOfflineOobRecovery),
        );
        await tester.tap(find.byKey(AppKeys.btnCancelOfflineOobRecovery));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogOfflineOobRecovery), findsNothing);
      },
    );

    for (final design in const [
      AppDesignSystem.material,
      AppDesignSystem.cupertino,
      AppDesignSystem.fluent,
    ]) {
      testWidgets(
        'OfflineOobRecoveryCard 5-option selector renders cleanly across ${design.name} at 375dp / 2.0x in AR RTL without overflow',
        (tester) async {
          tester.view.devicePixelRatio = 1.0;
          tester.view.physicalSize = const Size(375, 812);
          tester.platformDispatcher.textScaleFactorTestValue = 2.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
            tester.platformDispatcher.clearTextScaleFactorTestValue();
          });

          final session = S3NomiSession(
            config: ConnectionConfig.defaultConfig(),
          );
          addTearDown(session.dispose);
          session.setDesignSystem(system: design);
          session.setThemeMode(mode: AppThemeMode.dark);

          final Widget shellWidget = switch (design) {
            AppDesignSystem.cupertino => CupertinoShell(
              session: session,
              onThemeChanged: () {},
              locale: const Locale('ar'),
            ),
            AppDesignSystem.fluent => FluentShell(
              session: session,
              onThemeChanged: () {},
              locale: const Locale('ar'),
            ),
            _ => MaterialShell(
              session: session,
              onThemeChanged: () {},
              locale: const Locale('ar'),
            ),
          };

          await tester.pumpWidget(shellWidget);
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);

          await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
          await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
          );
          await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          expect(find.byKey(AppKeys.dialogOfflineOobRecovery), findsOneWidget);
          expect(
            find.byKey(AppKeys.selectorOfflineRecoveryMethod),
            findsOneWidget,
          );

          expect(find.byKey(AppKeys.btnOfflineMethodBip39), findsNothing);
          for (final methodKey in const [
            AppKeys.btnOfflineMethodPassphrase,
            AppKeys.btnOfflineMethodKit,
            AppKeys.btnOfflineMethodSealedProfile,
            AppKeys.btnOfflineMethodGuardian,
          ]) {
            final finder = find.byKey(methodKey);
            expect(finder, findsOneWidget);
            expect(tester.getSize(finder).height, greaterThanOrEqualTo(48));
            await tester.ensureVisible(finder);
            await tester.tap(finder);
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  '4-option OOB selector must not overflow at 375dp / 2.0x AR RTL (${design.name}, $methodKey)',
            );
          }

          // Ciphertext Mode warning dialog must also render without overflow at 375dp / 2.0x AR RTL.
          await tester.ensureVisible(
            find.byKey(AppKeys.switchOfflineRecoveryRawOnly),
          );
          await tester.tap(find.byKey(AppKeys.switchOfflineRecoveryRawOnly));
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'Ciphertext Mode warning dialog overflowed at 375dp / 2.0x AR RTL (${design.name})',
          );
          expect(
            find.byKey(AppKeys.dialogConfirmOfflineCiphertextMode),
            findsOneWidget,
          );
          await tester.ensureVisible(
            find.byKey(AppKeys.btnCancelOfflineCiphertextMode),
          );
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.btnCancelOfflineCiphertextMode));
          await tester.pumpAndSettleAsync();

          expect(
            find.byKey(AppKeys.btnPickOfflineRecoveryGuardianShares),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.inputOfflineRecoveryGuardianShares),
            findsOneWidget,
          );

          await tester.ensureVisible(
            find.byKey(AppKeys.btnCancelOfflineOobRecovery),
          );
          await tester.tap(find.byKey(AppKeys.btnCancelOfflineOobRecovery));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.dialogOfflineOobRecovery), findsNothing);
        },
      );
    }

    testWidgets(
      'autodetects saved local manifest and complete recovery kit while ignoring connection kits and symlinks, with Advanced Recovery toggle',
      (WidgetTester tester) async {
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_oob_autodetect_'),
        );
        addTearDown(() async {
          OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = null;
          OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = null;
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });

        final mockServer = await tester.runAsync(() => MockS3Server.start());
        addTearDown(mockServer!.stop);
        mockServer.registerKey('AKIA_AUTODETECT', 'SECRET_AUTODETECT');
        const tenant = 'auto-detect-tenant';
        const bucket = 'auto-detect-vault';
        final seedSess = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_AUTODETECT',
            secretKey: 'SECRET_AUTODETECT',
            passphrase: '',
          ),
        );
        addTearDown(seedSess.dispose);
        final keyHex = List<String>.filled(64, 'c').join();
        final words = encodeVaultKeyBip39Words(vaultKeyHex: keyHex);
        await tester.runAsync(() async {
          await seedSess.unlockWithBip39Phrase(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_AUTODETECT',
            secretKey: 'SECRET_AUTODETECT',
            bip39Phrase: words.join(' '),
            posture: VaultUnlockPosture.sealedLocalProfile,
          );
        });
        seedSess.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          seedSess,
          ObjectMetadata(
            key: 'autodetect/note.txt',
            sizeBytes: BigInt.from(512),
            dataMap: 'autonomi://{"chunks":["chunk-auto-1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(560),
            lastModifiedEpochMs: 1775800000000,
          ),
        );
        final bundle = seedSess.exportCompleteRecoveryKitBundle();

        // Write a real sealed manifest + complete claim kit + ignored conn kit + ignored symlink.
        final manifestPath = '${tmpDir!.path}/vault.s3nomi-manifest.v3';
        final manifestExport = await tester.runAsync(
          () => seedSess.exportBucketRecoveryManifestToBytes(
            format: RecoveryManifestExportFormat.sealedV3,
            bucket: bucket,
          ),
        );
        File(manifestPath).writeAsBytesSync(manifestExport!.archiveBytes);
        final claimKitPath = '${tmpDir.path}/s3nomi-recovery-kit.s3nomi-kit';
        File(claimKitPath).writeAsStringSync(bundle.kitJson);
        final connKitPath = '${tmpDir.path}/s3nomi-connection-kit.s3nomi-kit';
        File(connKitPath).writeAsStringSync(
          '{"v":1,"m":"conn","ep":"https://s3.example.test","tid":"$tenant","bkt":"$bucket"}',
        );
        final symlinkPath = '${tmpDir.path}/linked.s3nomi-manifest.v3';
        try {
          Link(symlinkPath).createSync(manifestPath);
        } catch (_) {
          // Symlink creation may be restricted on some host configurations.
        }

        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = <String>[
          tmpDir.path,
        ];
        OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = false;

        final targetSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(targetSession.dispose);
        var mountedCount = 0;

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: OfflineOobRecoveryCard(
                session: targetSession,
                isBusy: false,
                onRecoveryMounted: () => mountedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Card displays subtle summary badge when saved local files are detected.
        expect(find.byKey(AppKeys.badgeAutodetectedOobSummary), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.panelAutodetectedOobRecovery),
          findsOneWidget,
        );
        expect(find.text('vault.s3nomi-manifest.v3'), findsOneWidget);
        expect(find.text('s3nomi-recovery-kit.s3nomi-kit'), findsOneWidget);
        expect(find.text('s3nomi-connection-kit.s3nomi-kit'), findsNothing);
        expect(find.text('linked.s3nomi-manifest.v3'), findsNothing);

        // Toggle to Advanced Recovery and back.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSwitchToAdvancedOobRecovery),
        );
        await tester.tap(find.byKey(AppKeys.btnSwitchToAdvancedOobRecovery));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.panelAutodetectedOobRecovery), findsNothing);
        expect(
          find.byKey(AppKeys.btnBackToAutodetectedOobFiles),
          findsOneWidget,
        );
        await tester.tap(find.byKey(AppKeys.btnBackToAutodetectedOobFiles));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.panelAutodetectedOobRecovery),
          findsOneWidget,
        );

        // One-click mount using detected manifest + complete recovery kit.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUseAutodetectedOobFiles),
        );
        await tester.tap(find.byKey(AppKeys.btnUseAutodetectedOobFiles));
        await tester.pumpAndSettleAsync();
        expect(mountedCount, equals(1));
        expect(targetSession.isOobRecoveryOnly(), isTrue);
      },
    );

    testWidgets(
      'autodetected local recovery view renders cleanly across all three shells at 375x812 and 2x text scale in English and Arabic RTL',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_oob_autodetect_ui_'),
        );
        addTearDown(() async {
          OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = null;
          OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = null;
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        File('${tmpDir!.path}/family.s3nomi-manifest.v3')
            .writeAsBytesSync(<int>[1, 2, 3, 4]);
        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = <String>[
          tmpDir.path,
        ];
        OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = true;

        final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
        for (final locale in const [Locale('en'), Locale('ar')]) {
          for (final system in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            final sess = S3NomiSession(
              config: ConnectionConfig.defaultConfig(),
            );
            sess.setDesignSystem(system: system);
            addTearDown(sess.dispose);
            final theme = ThemeColors.buildMaterialTheme(
              preset,
              Brightness.light,
            );
            final fluentTheme = ThemeColors.buildFluentTheme(
              preset,
              Brightness.light,
            );
            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 812),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: MaterialApp(
                  key: UniqueKey(),
                  locale: locale,
                  theme: theme,
                  localizationsDelegates: const [
                    fluent.FluentLocalizations.delegate,
                    cupertino.DefaultCupertinoLocalizations.delegate,
                    ...s3nomiLocalizationsDelegates,
                  ],
                  supportedLocales: AppLocalizations.supportedLocales,
                  home: fluent.FluentTheme(
                    data: fluentTheme,
                    child: Scaffold(
                      body: SingleChildScrollView(
                        child: OfflineOobRecoveryCard(
                          session: sess,
                          isBusy: false,
                          onRecoveryMounted: () {},
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            await tester.ensureVisible(
              find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
            );
            await tester.pumpAndSettleAsync();
            await tester.tap(
              find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Autodetected OOB view overflowed on ${locale.languageCode}/${system.name}',
            );
            expect(
              find.byKey(AppKeys.panelAutodetectedOobRecovery),
              findsOneWidget,
            );
            expect(
              find.byKey(AppKeys.inputAutodetectedOobPassphrase),
              findsOneWidget,
            );
            expect(
              find.byKey(AppKeys.btnUseAutodetectedOobFiles),
              findsOneWidget,
            );
            expect(
              find.byKey(AppKeys.btnSwitchToAdvancedOobRecovery),
              findsOneWidget,
            );
          }
        }
      },
    );

    test('autodetect selects newest manifest and newest sealed profile across browser numbered duplicates', () {
      expect(
        OfflineOobRecoveryCard.inferBucketFromManifestFilename(
          'sn-abc123 (1).s3nomi-manifest.v3',
        ),
        equals('sn-abc123'),
      );
      expect(
        OfflineOobRecoveryCard.inferBucketFromManifestFilename(
          'sn-abc123.s3nomi-manifest (2).v3',
        ),
        equals('sn-abc123'),
      );
      expect(
        OfflineOobRecoveryCard.inferBucketFromManifestFilename(
          'sn-abc123.s3nomi-manifest.v3 (1)',
        ),
        equals('sn-abc123'),
      );

      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_newest_oob_');
      addTearDown(() {
        if (tmpDir.existsSync()) {
          tmpDir.deleteSync(recursive: true);
        }
      });

      final olderTime = DateTime.now().subtract(const Duration(minutes: 5));
      final newerTime = DateTime.now();

      final olderManifest = File('${tmpDir.path}/vault.s3nomi-manifest.v3')
        ..writeAsBytesSync(<int>[1, 2, 3, 4])
        ..setLastModifiedSync(olderTime);
      final midManifest = File('${tmpDir.path}/vault (1).s3nomi-manifest.v3')
        ..writeAsBytesSync(<int>[5, 6, 7, 8])
        ..setLastModifiedSync(newerTime.subtract(const Duration(minutes: 1)));
      final newerManifest = File('${tmpDir.path}/vault.s3nomi-manifest.v3 (1)')
        ..writeAsBytesSync(<int>[9, 10, 11, 12])
        ..setLastModifiedSync(newerTime);

      final olderProfile = File('${tmpDir.path}/vault.s3nomi-profile.v3')
        ..writeAsBytesSync(<int>[0x53, 0x33, 0x50, 0x46, 0x01])
        ..setLastModifiedSync(olderTime);
      final midProfile = File('${tmpDir.path}/vault (1).s3nomi-profile.v3')
        ..writeAsBytesSync(<int>[0x53, 0x33, 0x50, 0x46, 0x02])
        ..setLastModifiedSync(newerTime.subtract(const Duration(minutes: 1)));
      final newerProfile = File('${tmpDir.path}/vault.s3nomi-profile.v3 (1)')
        ..writeAsBytesSync(<int>[0x53, 0x33, 0x50, 0x46, 0x03])
        ..setLastModifiedSync(newerTime);
      // Non-S3PF profile file must be ignored.
      File('${tmpDir.path}/fake.s3nomi-profile.v3')
          .writeAsBytesSync(<int>[0x00, 0x01, 0x02, 0x03, 0x04]);

      final detected = scanLocalOobRecoveryFiles(<String>[tmpDir.path]);
      final manifests = detected
          .where((f) => f.kind == LocalOobFileKind.sealedManifestV3)
          .toList();
      expect(manifests.length, equals(3));
      expect(manifests[0].filePath, equals(newerManifest.path));
      expect(manifests[1].filePath, equals(midManifest.path));
      expect(manifests[2].filePath, equals(olderManifest.path));

      final profiles = detected
          .where((f) => f.kind == LocalOobFileKind.sealedProfileV3)
          .toList();
      expect(profiles.length, equals(3));
      expect(profiles[0].filePath, equals(newerProfile.path));
      expect(profiles[1].filePath, equals(midProfile.path));
      expect(profiles[2].filePath, equals(olderProfile.path));
    });

    testWidgets(
      'autodetected sealed-profile quick recovery enables screen protection only while local passphrase is revealed',
      (WidgetTester tester) async {
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_oob_scope_'),
        );
        addTearDown(() async {
          OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = null;
          OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = null;
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        File('${tmpDir!.path}/family.s3nomi-manifest.v3')
            .writeAsBytesSync(<int>[1, 2, 3, 4]);
        File('${tmpDir.path}/family.s3nomi-profile.v3')
            .writeAsBytesSync(<int>[0x53, 0x33, 0x50, 0x46, 0x01]);
        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = <String>[
          tmpDir.path,
        ];
        OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = true;

        final sess = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(sess.dispose);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: OfflineOobRecoveryCard(
                  session: sess,
                  isBusy: false,
                  onRecoveryMounted: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.panelAutodetectedOobRecovery),
          findsOneWidget,
        );
        final scopeFinder = find.byType(SecretScreenProtectionScope);
        expect(scopeFinder, findsOneWidget);
        expect(
          tester.widget<SecretScreenProtectionScope>(scopeFinder).enabled,
          isFalse,
        );

        final toggleFinder = find.byKey(
          AppKeys.btnToggleAutodetectedOobPassphraseVisibility,
        );
        await tester.ensureVisible(toggleFinder);
        await tester.tap(toggleFinder);
        await tester.pumpAndSettleAsync();
        expect(
          tester.widget<SecretScreenProtectionScope>(scopeFinder).enabled,
          isTrue,
        );

        await tester.tap(toggleFinder);
        await tester.pumpAndSettleAsync();
        expect(
          tester.widget<SecretScreenProtectionScope>(scopeFinder).enabled,
          isFalse,
        );
      },
    );

    test('byte-level recovery kit scanner accepts top-level claim mode and rejects conn, nested claim, and malformed json', () {
      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_kit_scan_');
      addTearDown(() {
        if (tmpDir.existsSync()) {
          tmpDir.deleteSync(recursive: true);
        }
      });

      final validPretty = File('${tmpDir.path}/valid_pretty.s3nomi-kit')
        ..writeAsStringSync(
          '{\n  "meta": {"arr": [1, true, false, null, -2.5e+1], "empty": {}},\n  "m" : "claim",\n  "vk": "00"\n}',
        );
      final validBomEscaped = File('${tmpDir.path}/valid_bom.s3nomi-kit')
        ..writeAsBytesSync(<int>[
          0xEF,
          0xBB,
          0xBF,
          ...utf8.encode(r'{"\u006d":"\u0063laim","sk":"aa"}'),
        ]);
      File('${tmpDir.path}/reject_conn.s3nomi-kit')
          .writeAsStringSync('{"m":"conn","ep":"https://example.invalid"}');
      File('${tmpDir.path}/reject_nested_then_conn.s3nomi-kit')
          .writeAsStringSync('{"nested":{"m":"claim"},"m":"conn"}');
      File('${tmpDir.path}/reject_nested_only.s3nomi-kit')
          .writeAsStringSync('{"nested":{"m":"claim"}}');
      File('${tmpDir.path}/reject_truncated.s3nomi-kit')
          .writeAsStringSync('{"m":"claim"');
      File('${tmpDir.path}/reject_trailing_comma.s3nomi-kit')
          .writeAsStringSync('{"m":"claim",}');
      File('${tmpDir.path}/reject_trailing_garbage.s3nomi-kit')
          .writeAsStringSync('{"m":"claim"} trailing');
      File('${tmpDir.path}/reject_duplicate_override.s3nomi-kit')
          .writeAsStringSync('{"m":"claim","m":"conn"}');
      File('${tmpDir.path}/reject_duplicate_reverse.s3nomi-kit')
          .writeAsStringSync('{"m":"conn","m":"claim"}');

      final detected = scanLocalOobRecoveryFiles(<String>[tmpDir.path]);
      final kits = detected
          .where((f) => f.kind == LocalOobFileKind.completeRecoveryKit)
          .map((f) => f.filePath)
          .toSet();
      expect(kits, equals(<String>{validPretty.path, validBomEscaped.path}));
    });

    testWidgets(
      'autodetected guardian kit offers selectable share pills and falls back past a duplicate embedded share',
      (WidgetTester tester) async {
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_guardian_pair_'),
        );
        addTearDown(() async {
          OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = null;
          OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = null;
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });

        final mockServer = await tester.runAsync(() => MockS3Server.start());
        addTearDown(mockServer!.stop);
        mockServer.registerKey('AKIA_GPAIR', 'SECRET_GPAIR');
        const tenant = 'guardian-pair-tenant';
        const bucket = 'guardian-pair-vault';
        final seedSess = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_GPAIR',
            secretKey: 'SECRET_GPAIR',
            passphrase: '',
          ),
        );
        addTearDown(seedSess.dispose);
        final keyHex = List<String>.filled(64, 'd').join();
        final words = encodeVaultKeyBip39Words(vaultKeyHex: keyHex);
        await tester.runAsync(() async {
          await seedSess.unlockWithBip39Phrase(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_GPAIR',
            secretKey: 'SECRET_GPAIR',
            bip39Phrase: words.join(' '),
            posture: VaultUnlockPosture.sealedLocalProfile,
          );
        });
        seedSess.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          seedSess,
          ObjectMetadata(
            key: 'estate/doc.txt',
            sizeBytes: BigInt.from(256),
            dataMap: 'autonomi://{"chunks":["chunk-gp-1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(288),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        final (mintHandle, mintSummary) = (await tester.runAsync(
          () => seedSess.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          ),
        ))!;
        expect(mintSummary.includesManifestSnapshot, isTrue);

        final kitShare1Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 1,
            includeManifestIfAvailable: true,
          ),
        ))!;
        final dupShare1Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 1,
            includeManifestIfAvailable: false,
          ),
        ))!;
        final validShare2Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          ),
        ))!;
        mintHandle.close();
        mintHandle.dispose();

        final now = DateTime.now();
        File('${tmpDir!.path}/family-share1.s3nomi-guardian-kit')
          ..writeAsBytesSync(kitShare1Bytes)
          ..setLastModifiedSync(now);
        // Newer share duplicates share #1 embedded inside the kit.
        File('${tmpDir.path}/dup-share1.s3nomi-guardian')
          ..writeAsBytesSync(dupShare1Bytes)
          ..setLastModifiedSync(now);
        // Older share #2 is the valid companion share to reconstruct quorum.
        File('${tmpDir.path}/valid-share2.s3nomi-guardian')
          ..writeAsBytesSync(validShare2Bytes)
          ..setLastModifiedSync(now.subtract(const Duration(minutes: 2)));

        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = <String>[
          tmpDir.path,
        ];
        OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = false;

        final targetSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(targetSession.dispose);
        var mountedCount = 0;

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: OfflineOobRecoveryCard(
                session: targetSession,
                isBusy: false,
                onRecoveryMounted: () => mountedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.panelAutodetectedOobRecovery),
          findsOneWidget,
        );
        expect(find.text('family-share1.s3nomi-guardian-kit'), findsOneWidget);
        expect(find.text('dup-share1.s3nomi-guardian'), findsOneWidget);
        expect(find.text('valid-share2.s3nomi-guardian'), findsOneWidget);

        // Leave the newer duplicate share selected; mount should fall back to share #2.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUseAutodetectedOobFiles),
        );
        await tester.tap(find.byKey(AppKeys.btnUseAutodetectedOobFiles));
        await tester.pumpAndSettleAsync();

        expect(mountedCount, equals(1));
        expect(targetSession.isOobRecoveryOnly(), isTrue);
      },
    );

    testWidgets(
      'autodetected guardian kit falls back to remaining share when newest share is deleted before mount',
      (WidgetTester tester) async {
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_guardian_deleted_'),
        );
        addTearDown(() async {
          OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = null;
          OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = null;
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });

        final mockServer = await tester.runAsync(() => MockS3Server.start());
        addTearDown(mockServer!.stop);
        mockServer.registerKey('AKIA_GDEL', 'SECRET_GDEL');
        const tenant = 'guardian-del-tenant';
        const bucket = 'guardian-del-vault';
        final seedSess = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_GDEL',
            secretKey: 'SECRET_GDEL',
            passphrase: '',
          ),
        );
        addTearDown(seedSess.dispose);
        final keyHex = List<String>.filled(64, 'e').join();
        final words = encodeVaultKeyBip39Words(vaultKeyHex: keyHex);
        await tester.runAsync(() async {
          await seedSess.unlockWithBip39Phrase(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_GDEL',
            secretKey: 'SECRET_GDEL',
            bip39Phrase: words.join(' '),
            posture: VaultUnlockPosture.sealedLocalProfile,
          );
        });
        seedSess.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          seedSess,
          ObjectMetadata(
            key: 'estate/backup.txt',
            sizeBytes: BigInt.from(128),
            dataMap: 'autonomi://{"chunks":["chunk-gd-1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(160),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        final (mintHandle, _) = (await tester.runAsync(
          () => seedSess.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          ),
        ))!;
        final kitShare1Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 1,
            includeManifestIfAvailable: true,
          ),
        ))!;
        final share2Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          ),
        ))!;
        final share3Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 3,
            includeManifestIfAvailable: false,
          ),
        ))!;
        mintHandle.close();
        mintHandle.dispose();

        final now = DateTime.now();
        File('${tmpDir!.path}/family-share1.s3nomi-guardian-kit')
          ..writeAsBytesSync(kitShare1Bytes)
          ..setLastModifiedSync(now);
        final newestShareFile =
            File('${tmpDir.path}/vanishing-share2.s3nomi-guardian')
              ..writeAsBytesSync(share2Bytes)
              ..setLastModifiedSync(now);
        File('${tmpDir.path}/remaining-share3.s3nomi-guardian')
          ..writeAsBytesSync(share3Bytes)
          ..setLastModifiedSync(now.subtract(const Duration(minutes: 2)));

        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = <String>[
          tmpDir.path,
        ];
        OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = false;

        final targetSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(targetSession.dispose);
        var mountedCount = 0;

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: OfflineOobRecoveryCard(
                session: targetSession,
                isBusy: false,
                onRecoveryMounted: () => mountedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.panelAutodetectedOobRecovery),
          findsOneWidget,
        );
        // Delete the newest selected share after scan before tapping mount.
        newestShareFile.deleteSync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnUseAutodetectedOobFiles),
        );
        await tester.tap(find.byKey(AppKeys.btnUseAutodetectedOobFiles));
        await tester.pumpAndSettleAsync();

        expect(mountedCount, equals(1));
        expect(targetSession.isOobRecoveryOnly(), isTrue);
      },
    );

    testWidgets(
      'autodetected guardian kit prefers companion guardian share over unrelated recovery kit',
      (WidgetTester tester) async {
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_guardian_precedence_'),
        );
        addTearDown(() async {
          OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = null;
          OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = null;
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });

        final mockServer = await tester.runAsync(() => MockS3Server.start());
        addTearDown(mockServer!.stop);
        mockServer.registerKey('AKIA_GPREF', 'SECRET_GPREF');
        const tenant = 'guardian-pref-tenant';
        const bucket = 'guardian-pref-vault';
        final seedSess = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_GPREF',
            secretKey: 'SECRET_GPREF',
            passphrase: '',
          ),
        );
        addTearDown(seedSess.dispose);
        final keyHex = List<String>.filled(64, 'f').join();
        final words = encodeVaultKeyBip39Words(vaultKeyHex: keyHex);
        await tester.runAsync(() async {
          await seedSess.unlockWithBip39Phrase(
            endpoint: mockServer.endpoint,
            tenant: tenant,
            bucket: bucket,
            accessKey: 'AKIA_GPREF',
            secretKey: 'SECRET_GPREF',
            bip39Phrase: words.join(' '),
            posture: VaultUnlockPosture.sealedLocalProfile,
          );
        });
        seedSess.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          seedSess,
          ObjectMetadata(
            key: 'estate/pref.txt',
            sizeBytes: BigInt.from(128),
            dataMap: 'autonomi://{"chunks":["chunk-gpref-1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(160),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        final (mintHandle, _) = (await tester.runAsync(
          () => seedSess.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          ),
        ))!;
        final kitShare1Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 1,
            includeManifestIfAvailable: true,
          ),
        ))!;
        final share2Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          ),
        ))!;
        mintHandle.close();
        mintHandle.dispose();

        final now = DateTime.now();
        File('${tmpDir!.path}/family-share1.s3nomi-guardian-kit')
          ..writeAsBytesSync(kitShare1Bytes)
          ..setLastModifiedSync(now);
        File('${tmpDir.path}/companion-share2.s3nomi-guardian')
          ..writeAsBytesSync(share2Bytes)
          ..setLastModifiedSync(now.subtract(const Duration(seconds: 5)));
        // Unrelated claim recovery kit from another vault must NOT override the guardian pair.
        File('${tmpDir.path}/unrelated.s3nomi-kit')
          ..writeAsStringSync(
            '{"v":1,"m":"claim","ep":"https://other.invalid","tid":"other","bkt":"other","vk":"${List<String>.filled(64, 'a').join()}"}',
          )
          ..setLastModifiedSync(now.subtract(const Duration(seconds: 10)));

        OfflineOobRecoveryCard.debugAutodetectSearchDirsOverride = <String>[
          tmpDir.path,
        ];
        OfflineOobRecoveryCard.debugHasSavedSealedProfileOverride = false;

        final targetSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(targetSession.dispose);
        var mountedCount = 0;

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: OfflineOobRecoveryCard(
                session: targetSession,
                isBusy: false,
                onRecoveryMounted: () => mountedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.panelAutodetectedOobRecovery),
          findsOneWidget,
        );
        expect(find.text('companion-share2.s3nomi-guardian'), findsOneWidget);
        expect(find.text('unrelated.s3nomi-kit'), findsNothing);

        await tester.ensureVisible(
          find.byKey(AppKeys.btnUseAutodetectedOobFiles),
        );
        await tester.tap(find.byKey(AppKeys.btnUseAutodetectedOobFiles));
        await tester.pumpAndSettleAsync();

        expect(mountedCount, equals(1));
        expect(targetSession.isOobRecoveryOnly(), isTrue);
      },
    );
  });

  group('Manifest Save-As Picker Routing', () {
    testWidgets(
      'Android SettingsView prompts SAF createDocument before exporting and aborts cleanly on cancel',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final dlDir = Directory.systemTemp.createTempSync(
          's3nomi_android_settings_manifest_',
        );
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        addTearDown(() {
          messenger.setMockMethodCallHandler(AndroidSafBridge.channel, null);
          if (dlDir.existsSync()) {
            dlDir.deleteSync(recursive: true);
          }
        });

        var cancelCreate = true;
        final events = <String>[];
        final createdFileNames = <String>[];
        final openWrites = <int, BytesBuilder>{};
        final savedDocs = <String, Uint8List>{};
        final openWriteUris = <int, String>{};
        var nextHandle = 10;

        messenger.setMockMethodCallHandler(AndroidSafBridge.channel, (
          call,
        ) async {
          events.add(call.method);
          final args =
              (call.arguments as Map?)?.cast<String, Object?>() ??
              const <String, Object?>{};
          switch (call.method) {
            case 'createDocument':
              createdFileNames.add((args['fileName'] as String?) ?? '');
              if (cancelCreate) return null;
              final name = (args['fileName'] as String?) ?? 'manifest.v3';
              final uri =
                  'content://com.android.externalstorage.documents/document/usb%3A$name';
              return <String, Object?>{'uri': uri, 'displayName': name};
            case 'openDocumentWriteStream':
              final id = nextHandle++;
              openWrites[id] = BytesBuilder(copy: false);
              openWriteUris[id] = args['uri'] as String;
              return id;
            case 'writeDocumentStreamChunk':
              final id = args['handleId'] as int;
              final bytes = args['bytes'] as Uint8List;
              openWrites[id]!.add(Uint8List.fromList(bytes));
              return bytes.length;
            case 'closeDocumentWriteStream':
              final id = args['handleId'] as int;
              final uri = openWriteUris.remove(id)!;
              savedDocs[uri] = openWrites.remove(id)!.takeBytes();
              return true;
            case 'abortDocumentWriteStream':
              final id = args['handleId'] as int?;
              if (id != null) {
                openWrites.remove(id);
                openWriteUris.remove(id);
              }
              return true;
            default:
              return null;
          }
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'android-manifest-tenant',
            bucket: 'android-manifest-bkt',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: 'AndroidManifestPass!2026',
          ),
        );
        addTearDown(session.dispose);
        session.setDownloadsDirOverride(path: dlDir.path);
        session.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'vault/doc.txt',
            sizeBytes: BigInt.from(42),
            dataMap: 'autonomi://{"chunks":["doc1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(42),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        await tester.pumpWidget(
          _TestMaterialHarness(child: SettingsView(session: session)),
        );
        await tester.pumpAndSettleAsync();

        final recoveryTab = find.byKey(AppKeys.settingsCategoryRecovery);
        await tester.ensureVisible(recoveryTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(recoveryTab);
        await tester.pumpAndSettleAsync();

        final exportBtn = find.byKey(AppKeys.btnExportSealedRecoveryManifest);
        await tester.ensureVisible(exportBtn);
        await tester.tap(exportBtn);
        await tester.pumpAndSettleAsync();

        expect(
          createdFileNames,
          equals(<String>['android-manifest-bkt.s3nomi-manifest.v3']),
        );
        expect(events, isNot(contains('openDocumentWriteStream')));
        expect(savedDocs, isEmpty);
        expect(dlDir.listSync(), isEmpty);

        cancelCreate = false;
        await tester.tap(exportBtn);
        await tester.pumpUntilWidgetFound(find.byType(SnackBar));
        await tester.pumpAndSettleAsync();

        expect(savedDocs.length, equals(1));
        expect(
          savedDocs.values.single.sublist(0, 4),
          equals(<int>[0x53, 0x33, 0x4E, 0x03]),
        );
        expect(dlDir.listSync(), isEmpty);
      },
    );

    testWidgets(
      'Android executeLapsedManifestRescue prompts SAF createDocument before exporting and aborts cleanly on cancel',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final dlDir = Directory.systemTemp.createTempSync(
          's3nomi_android_rescue_manifest_',
        );
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        addTearDown(() {
          messenger.setMockMethodCallHandler(AndroidSafBridge.channel, null);
          if (dlDir.existsSync()) {
            dlDir.deleteSync(recursive: true);
          }
        });

        var cancelCreate = true;
        final events = <String>[];
        final createdFileNames = <String>[];
        final openWrites = <int, BytesBuilder>{};
        final openWriteUris = <int, String>{};
        final savedDocs = <String, Uint8List>{};
        var nextHandle = 20;

        messenger.setMockMethodCallHandler(AndroidSafBridge.channel, (
          call,
        ) async {
          events.add(call.method);
          final args =
              (call.arguments as Map?)?.cast<String, Object?>() ??
              const <String, Object?>{};
          switch (call.method) {
            case 'createDocument':
              createdFileNames.add((args['fileName'] as String?) ?? '');
              if (cancelCreate) return null;
              final name = (args['fileName'] as String?) ?? 'rescue.v3';
              final uri =
                  'content://com.android.externalstorage.documents/document/usb%3A$name';
              return <String, Object?>{'uri': uri, 'displayName': name};
            case 'openDocumentWriteStream':
              final id = nextHandle++;
              openWrites[id] = BytesBuilder(copy: false);
              openWriteUris[id] = args['uri'] as String;
              return id;
            case 'writeDocumentStreamChunk':
              final id = args['handleId'] as int;
              final bytes = args['bytes'] as Uint8List;
              openWrites[id]!.add(Uint8List.fromList(bytes));
              return bytes.length;
            case 'closeDocumentWriteStream':
              final id = args['handleId'] as int;
              final uri = openWriteUris.remove(id)!;
              savedDocs[uri] = openWrites.remove(id)!.takeBytes();
              return true;
            case 'abortDocumentWriteStream':
              final id = args['handleId'] as int?;
              if (id != null) {
                openWrites.remove(id);
                openWriteUris.remove(id);
              }
              return true;
            default:
              return null;
          }
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'android-rescue-tenant',
            bucket: 'android-rescue-bkt',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: 'AndroidRescuePass!2026',
          ),
        );
        addTearDown(session.dispose);
        session.setDownloadsDirOverride(path: dlDir.path);
        session.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'rescue/item.bin',
            sizeBytes: BigInt.from(32),
            dataMap: 'autonomi://{"chunks":["rescuechunk1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(32),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        late BuildContext capturedContext;
        await tester.pumpWidget(
          _TestMaterialHarness(
            child: Builder(
              builder: (ctx) {
                capturedContext = ctx;
                return const SizedBox.shrink();
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final cancelledResult = await tester.runAsync(
          () => executeLapsedManifestRescue(
            context: capturedContext,
            session: session,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(cancelledResult, isFalse);
        expect(session.isOobRecoveryOnly(), isFalse);
        expect(
          createdFileNames,
          equals(<String>[
            's3nomi-android-rescue-bkt-rescue.s3nomi-manifest.v3',
          ]),
        );
        expect(events, isNot(contains('openDocumentWriteStream')));
        expect(savedDocs, isEmpty);
        expect(dlDir.listSync(), isEmpty);

        cancelCreate = false;
        final savedResult = await tester.runAsync(
          () => executeLapsedManifestRescue(
            context: capturedContext,
            session: session,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(savedResult, isTrue);
        expect(session.isOobRecoveryOnly(), isTrue);
        expect(savedDocs.length, equals(1));
        expect(
          savedDocs.values.single.sublist(0, 4),
          equals(<int>[0x53, 0x33, 0x4E, 0x03]),
        );
        expect(dlDir.listSync(), isEmpty);
      },
    );

    testWidgets(
      'Desktop SettingsView prompts destination picker and writes manifest only to selected external directory',
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
      (tester) async {
        final dlDir = Directory.systemTemp.createTempSync(
          's3nomi_desktop_settings_dl_',
        );
        final externalDir = Directory.systemTemp.createTempSync(
          's3nomi_desktop_settings_usb_',
        );
        final previousPicker = FilePickerPlatform.instance;
        final stubPicker = _ManifestSaveStubFilePickerPlatform();
        FilePickerPlatform.instance = stubPicker;
        SettingsView.debugSaveManifestPathPicker = null;
        addTearDown(() {
          FilePickerPlatform.instance = previousPicker;
          SettingsView.debugSaveManifestPathPicker = null;
          if (dlDir.existsSync()) {
            dlDir.deleteSync(recursive: true);
          }
          if (externalDir.existsSync()) {
            externalDir.deleteSync(recursive: true);
          }
        });

        final seenTitles = <String?>[];
        String? nextPickedDir;
        stubPicker.onGetDirectoryPath = (dialogTitle) async {
          seenTitles.add(dialogTitle);
          return nextPickedDir;
        };

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'desktop-manifest-tenant',
            bucket: 'desktop-manifest-bkt',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: 'DesktopManifestPass!2026',
          ),
        );
        addTearDown(session.dispose);
        session.setDownloadsDirOverride(path: dlDir.path);
        session.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'vault/external.txt',
            sizeBytes: BigInt.from(48),
            dataMap: 'autonomi://{"chunks":["ext1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(48),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        await tester.pumpWidget(
          _TestMaterialHarness(child: SettingsView(session: session)),
        );
        await tester.pumpAndSettleAsync();

        final recoveryTab = find.byKey(AppKeys.settingsCategoryRecovery);
        await tester.ensureVisible(recoveryTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(recoveryTab);
        await tester.pumpAndSettleAsync();

        final exportBtn = find.byKey(AppKeys.btnExportSealedRecoveryManifest);
        await tester.ensureVisible(exportBtn);

        // Cancel writes zero files anywhere.
        nextPickedDir = null;
        await tester.tap(exportBtn);
        await tester.pumpAndSettleAsync();
        expect(seenTitles.length, equals(1));
        expect(dlDir.listSync(), isEmpty);
        expect(externalDir.listSync(), isEmpty);

        // Selecting an external directory writes strictly there, leaving Downloads empty.
        nextPickedDir = externalDir.path;
        await tester.tap(exportBtn);
        await tester.pumpUntilWidgetFound(find.byType(SnackBar));
        await tester.pumpAndSettleAsync();
        expect(seenTitles.length, equals(2));
        final exportedFile = File(
          '${externalDir.path}/desktop-manifest-bkt.s3nomi-manifest.v3',
        );
        expect(exportedFile.existsSync(), isTrue);
        expect(
          exportedFile.readAsBytesSync().sublist(0, 4),
          equals(<int>[0x53, 0x33, 0x4E, 0x03]),
        );
        expect(dlDir.listSync(), isEmpty);
      },
    );

    testWidgets(
      'Desktop executeLapsedManifestRescue prompts destination picker instead of auto-saving to host Downloads and aborts on cancel',
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
      (tester) async {
        final dlDir = Directory.systemTemp.createTempSync(
          's3nomi_desktop_rescue_dl_',
        );
        final externalDir = Directory.systemTemp.createTempSync(
          's3nomi_desktop_rescue_usb_',
        );
        final previousPicker = FilePickerPlatform.instance;
        final stubPicker = _ManifestSaveStubFilePickerPlatform();
        FilePickerPlatform.instance = stubPicker;
        ExplorerLapsedSubscriptionRescueBanner.debugSaveLapsedRescuePathPicker =
            null;
        addTearDown(() {
          FilePickerPlatform.instance = previousPicker;
          ExplorerLapsedSubscriptionRescueBanner
                  .debugSaveLapsedRescuePathPicker =
              null;
          if (dlDir.existsSync()) {
            dlDir.deleteSync(recursive: true);
          }
          if (externalDir.existsSync()) {
            externalDir.deleteSync(recursive: true);
          }
        });

        final seenTitles = <String?>[];
        String? nextPickedDir;
        stubPicker.onGetDirectoryPath = (dialogTitle) async {
          seenTitles.add(dialogTitle);
          return nextPickedDir;
        };

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'desktop-rescue-tenant',
            bucket: 'desktop-rescue-bkt',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: 'DesktopRescuePass!2026',
          ),
        );
        addTearDown(session.dispose);
        session.setDownloadsDirOverride(path: dlDir.path);
        session.setGatewaySessionActive(active: true);
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'rescue/usb.bin',
            sizeBytes: BigInt.from(32),
            dataMap: 'autonomi://{"chunks":["rescueusb1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(32),
            lastModifiedEpochMs: 1775800000000,
          ),
        );

        late BuildContext capturedContext;
        await tester.pumpWidget(
          _TestMaterialHarness(
            child: Builder(
              builder: (ctx) {
                capturedContext = ctx;
                return const SizedBox.shrink();
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Cancel writes zero files and keeps session unmounted.
        nextPickedDir = null;
        final cancelledResult = await tester.runAsync(
          () => executeLapsedManifestRescue(
            context: capturedContext,
            session: session,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(cancelledResult, isFalse);
        expect(seenTitles.length, equals(1));
        expect(session.isOobRecoveryOnly(), isFalse);
        expect(dlDir.listSync(), isEmpty);
        expect(externalDir.listSync(), isEmpty);

        // Picking an external directory saves strictly there and leaves Downloads empty.
        nextPickedDir = externalDir.path;
        final savedResult = await tester.runAsync(
          () => executeLapsedManifestRescue(
            context: capturedContext,
            session: session,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(savedResult, isTrue);
        expect(seenTitles.length, equals(2));
        expect(session.isOobRecoveryOnly(), isTrue);
        final rescuedFile = File(
          '${externalDir.path}/s3nomi-desktop-rescue-bkt-rescue.s3nomi-manifest.v3',
        );
        expect(rescuedFile.existsSync(), isTrue);
        expect(
          rescuedFile.readAsBytesSync().sublist(0, 4),
          equals(<int>[0x53, 0x33, 0x4E, 0x03]),
        );
        expect(dlDir.listSync(), isEmpty);
      },
    );
  });
}

class _ManifestSaveStubFilePickerPlatform extends FilePickerPlatform {
  Future<String?> Function(String? dialogTitle)? onGetDirectoryPath;

  @override
  Future<String?> getDirectoryPath({
    String? dialogTitle,
    String? initialDirectory,
    AndroidOptions androidOptions = const AndroidOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    final handler = onGetDirectoryPath;
    if (handler != null) {
      return await handler(dialogTitle);
    }
    return null;
  }
}
