@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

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
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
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
          expect(workerMeta!.dataMap, startsWith('autonomi://'));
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
        await tester.tap(find.byKey(AppKeys.switchOfflineRecoveryRawOnly));
        await tester.pumpAndSettleAsync();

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

        // (a) Verify all 5 selector options and unseal .s3nomi-manifest.v3 via Recovery Kit setup token.
        await openRecoveryDialog();
        expect(
          find.byKey(AppKeys.selectorOfflineRecoveryMethod),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.btnOfflineMethodPassphrase), findsOneWidget);
        expect(find.byKey(AppKeys.btnOfflineMethodKit), findsOneWidget);
        expect(find.byKey(AppKeys.btnOfflineMethodBip39), findsOneWidget);
        expect(
          find.byKey(AppKeys.btnOfflineMethodSealedProfile),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.btnOfflineMethodGuardian), findsOneWidget);

        await tester.ensureVisible(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryKitToken),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryKitToken),
          bundle.setupToken,
        );
        await tester.pumpAndSettleAsync();
        await mountAndAssertUnsealed();

        // (b) Unseal .s3nomi-manifest.v3 via 24-word BIP-39 phrase + Tenant ID.
        await openRecoveryDialog();
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryTenant),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryTenant),
          tenant,
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnOfflineMethodBip39));
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodBip39));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryBip39),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryBip39),
          bundle.bip39Words.join(' '),
        );
        await tester.pumpAndSettleAsync();
        await mountAndAssertUnsealed();

        // (c) Unseal .s3nomi-manifest.v3 via picked .s3nomi-profile.v3 + Local Unlock Passphrase + Tenant ID.
        await openRecoveryDialog();
        await tester.ensureVisible(
          find.byKey(AppKeys.inputOfflineRecoveryTenant),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryTenant),
          tenant,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOfflineMethodSealedProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodSealedProfile));
        await tester.pumpAndSettleAsync();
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

        // (d) Guardian selector displays share picker & shares input cleanly without overflow.
        await openRecoveryDialog(pickManifest: false);
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOfflineMethodGuardian),
        );
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodGuardian));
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

          for (final methodKey in const [
            AppKeys.btnOfflineMethodPassphrase,
            AppKeys.btnOfflineMethodKit,
            AppKeys.btnOfflineMethodBip39,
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
                  '5-option OOB selector must not overflow at 375dp / 2.0x AR RTL (${design.name}, $methodKey)',
            );
          }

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
  });
}
