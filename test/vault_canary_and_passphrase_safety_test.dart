@Timeout(Duration(minutes: 4))
library;

import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

Future<void> _expandAdvancedManualEntry(WidgetTester tester) async {
  if (find.byKey(AppKeys.btnConnect).evaluate().isEmpty) {
    await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
    await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
    await tester.pumpAndSettleAsync();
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

  setUp(() async {
    AppPersistenceService.debugResetDefaultInstance();
    mockServer.reset();
    await Future<void>.delayed(const Duration(milliseconds: 25));
  });

  tearDown(() {
    AppPersistenceService.debugSetInstance(null);
  });

  group('Vault Canary, Passphrase Confirmation, Visibility Toggles & Split-Key Prevention', () {
    test('FFI: per-bucket v3 vault canary creation, Day-2 mismatch rejection, pre-canary v3 object upgrade, cross-bucket split-key guard, sentinel isolation, and whitespace passphrase rules', () async {
      // 1. 29.33: Multi-space whitespace-only strings must rate Weak / unacceptable
      final spacesStrength = evaluatePassphraseStrength(
        passphrase: '                ',
      );
      expect(spacesStrength.rating, equals(PassphraseRating.weak));
      expect(spacesStrength.score, equals(0));
      expect(spacesStrength.isAcceptable, isFalse);

      // 2. Day-1 probe on uninitialized empty bucket returns uninitializedEmptyVault without writing canary
      final day1Session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'test-tenant',
          bucket: 'vault-day1',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'DayOneMasterPass!2026',
        ),
      );
      addTearDown(day1Session.dispose);

      expect(
        await day1Session.probeBucketVaultStatus(),
        equals(BucketVaultStatus.uninitializedEmptyVault),
      );

      // Initialize canary and connect
      expect(
        await day1Session.initializeBucketVaultCanary(bucket: 'vault-day1'),
        isTrue,
      );
      final day1Status = await day1Session.verifyAndConnect();
      expect(day1Status.isConnected, isTrue);
      expect(
        await day1Session.probeBucketVaultStatus(),
        equals(BucketVaultStatus.verifiedExistingVault),
      );

      // 3. 29.35: Sentinel `.s3nomi-vault-canary.v3` must NEVER appear in user listings or streamGatewayObjects,
      //    and direct uploads/removals targeting it must be rejected!
      final day1Source = day1Session.objectStreamSource();
      final List<List<ObjectMetadata>> streamedPages;
      try {
        streamedPages = await streamGatewayObjects(source: day1Source).toList();
      } finally {
        day1Source.dispose();
      }
      expect(streamedPages, isEmpty);
      expect(day1Session.listObjects(), isEmpty);
      expect(day1Session.listFoldersAndFiles(prefix: '').files, isEmpty);

      await expectLater(
        day1Session.uploadObject(
          key: '.s3nomi-vault-canary.v3',
          rawBytes: utf8.encode('attempt overwrite canary'),
        ),
        throwsA(
          predicate(
            (e) => e.toString().contains(
              'reserved for s3nomi vault key verification',
            ),
          ),
        ),
      );
      await expectLater(
        day1Session.removeObject(key: '.s3nomi-vault-canary.v3'),
        throwsA(
          predicate(
            (e) => e.toString().contains(
              'reserved for s3nomi vault key verification',
            ),
          ),
        ),
      );

      // 4. Day-2 typo in passphrase must be rejected by both probeBucketVaultStatus and verifyAndConnect!
      final day2TypoSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'test-tenant',
          bucket: 'vault-day1',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'DayOneMasterPass!2027', // 1-char typo
        ),
      );
      addTearDown(day2TypoSession.dispose);

      await expectLater(
        day2TypoSession.probeBucketVaultStatus(),
        throwsA(
          predicate((e) => e.toString().contains('Vault passphrase mismatch')),
        ),
      );
      await expectLater(
        day2TypoSession.verifyAndConnect(),
        throwsA(
          predicate((e) => e.toString().contains('Vault passphrase mismatch')),
        ),
      );
      expect(day2TypoSession.isGatewaySessionActive(), isFalse);

      // 5. 29.34: Initialize a second bucket `vault-other-key` under a DIFFERENT passphrase,
      //    then verify `day1Session` switching to `vault-other-key` via `selectBucket` cannot split-key it!
      final secondKeySession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'test-tenant',
          bucket: 'vault-other-key',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'CompletelyDifferentPass!2026',
        ),
      );
      addTearDown(secondKeySession.dispose);
      expect(
        await secondKeySession.initializeBucketVaultCanary(
          bucket: 'vault-other-key',
        ),
        isTrue,
      );
      expect((await secondKeySession.verifyAndConnect()).isConnected, isTrue);

      expect(await day1Session.addBucket(name: 'vault-other-key'), isTrue);
      expect(day1Session.currentBucket(), equals('vault-other-key'));
      await expectLater(
        day1Session.verifyBucketVault(
          bucket: 'vault-other-key',
          createCanaryIfEmpty: false,
        ),
        throwsA(
          predicate((e) => e.toString().contains('Vault passphrase mismatch')),
        ),
      );
      await expectLater(
        day1Session.uploadObject(
          key: 'forbidden_split_key_file.bin',
          rawBytes: utf8.encode('must never be written under wrong key'),
        ),
        throwsA(
          predicate((e) => e.toString().contains('Vault passphrase mismatch')),
        ),
      );

      // 6. Pre-canary bucket (`pre-canary-vault` seeded with an encrypted v3 object and NO canary):
      //    - Wrong passphrase fails Chunk 0 authentication
      //    - Matching passphrase succeeds and upgrades `pre-canary-vault` with `.s3nomi-vault-canary.v3`
      final legacySeedSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'test-tenant',
          bucket: 'pre-canary-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'LegacyBucketPass!2026',
        ),
      );
      addTearDown(legacySeedSession.dispose);
      mockServer.seedObject(
        legacySeedSession,
        ObjectMetadata(
          key: 'legacy_doc.bin',
          sizeBytes: BigInt.from(256),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'autonomi://{"chunks":["legacy1"]}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(256),
        ),
        bucket: 'pre-canary-vault',
        addToSession: false,
      );
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final wrongLegacySession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'test-tenant',
          bucket: 'pre-canary-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'WrongLegacyPass!2026',
        ),
      );
      addTearDown(wrongLegacySession.dispose);
      await expectLater(
        wrongLegacySession.verifyAndConnect(),
        throwsA(
          predicate((e) => e.toString().contains('Vault passphrase mismatch')),
        ),
      );

      final validLegacySession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'test-tenant',
          bucket: 'pre-canary-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'LegacyBucketPass!2026',
        ),
      );
      addTearDown(validLegacySession.dispose);
      expect((await validLegacySession.verifyAndConnect()).isConnected, isTrue);
    });

    testWidgets(
      'UI: >=48dp accessible show/hide toggles, 2.0x text scaling, Day-1 typo blocking, verbatim space passphrase preservation, Day-2 single-entry login & wrong-passphrase rejection, and stale Keychain recovery',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final semanticsHandle = tester.ensureSemantics();

        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(
          prefs: prefs,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(service);

        final session1 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(session1.dispose);

        await tester.pumpWidget(S3nomiApp(session: session1));
        await tester.pumpAndSettleAsync();
        await _expandAdvancedManualEntry(tester);

        // 1. Verify >= 48x48 dp accessible visibility toggles & isObscured semantics on secret key and passphrase
        final secretToggle = find.byKey(AppKeys.btnToggleSecretKeyVisibility);
        final passToggle = find.byKey(AppKeys.btnTogglePassphraseVisibility);
        expect(secretToggle, findsOneWidget);
        expect(passToggle, findsOneWidget);
        expect(tester.getSize(secretToggle).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(secretToggle).height, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(passToggle).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(passToggle).height, greaterThanOrEqualTo(48.0));

        expect(
          tester
              .getSemantics(find.byKey(AppKeys.inputSecretKey))
              .getSemanticsData()
              .flagsCollection
              .isObscured,
          isTrue,
        );
        expect(
          tester
              .getSemantics(find.byKey(AppKeys.inputPassphrase))
              .getSemanticsData()
              .flagsCollection
              .isObscured,
          isTrue,
        );
        expect(
          tester
              .getSemantics(passToggle)
              .getSemanticsData()
              .flagsCollection
              .isButton,
          isTrue,
        );

        await tester.tap(secretToggle);
        await tester.tap(passToggle);
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .getSemantics(find.byKey(AppKeys.inputSecretKey))
              .getSemanticsData()
              .flagsCollection
              .isObscured,
          isFalse,
        );
        expect(
          tester
              .getSemantics(find.byKey(AppKeys.inputPassphrase))
              .getSemanticsData()
              .flagsCollection
              .isObscured,
          isFalse,
        );

        // Hide again
        await tester.tap(secretToggle);
        await tester.tap(passToggle);
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .getSemantics(find.byKey(AppKeys.inputPassphrase))
              .getSemanticsData()
              .flagsCollection
              .isObscured,
          isTrue,
        );

        // 2. Enter credentials with an intentional leading & trailing space in passphrase (29.33)
        const spacedPassphrase = ' SpacedVaultPassphrase!2026 ';
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'test-tenant');
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'ui-canary-vault',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MOCK_TEST',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          spacedPassphrase,
        );
        await tester.pumpAndSettleAsync();

        // First click on uninitialized vault reveals `input_confirm_passphrase` without navigating away
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (
            int i = 0;
            i < 60 &&
                find.byKey(AppKeys.inputConfirmPassphrase).evaluate().isEmpty;
            i++
          ) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        final confirmField = find.byKey(AppKeys.inputConfirmPassphrase);
        final confirmToggle = find.byKey(
          AppKeys.btnToggleConfirmPassphraseVisibility,
        );
        expect(confirmField, findsOneWidget);
        expect(confirmToggle, findsOneWidget);
        expect(tester.getSize(confirmToggle).width, greaterThanOrEqualTo(48.0));
        expect(
          tester.getSize(confirmToggle).height,
          greaterThanOrEqualTo(48.0),
        );

        // Verify zero layout overflow at 2.0x WCAG AAA text magnification with confirmation field visible
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        tester.platformDispatcher.clearTextScaleFactorTestValue();
        await tester.pumpAndSettleAsync();

        // 3. Mismatched confirmation passphrase must block initialization with an error banner!
        await tester.enterText(
          confirmField,
          'SpacedVaultPassphrase!2026',
        ); // missing outer spaces!
        await tester.pumpAndSettleAsync();
        expect(find.text('Passphrases Do Not Match'), findsOneWidget);

        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.textContaining('Passphrases do not match'), findsOneWidget);

        // 4. Exact matching confirmation initializes `.s3nomi-vault-canary.v3` and enters StorageExplorerView!
        await tester.enterText(confirmField, spacedPassphrase);
        await tester.pumpAndSettleAsync();
        expect(find.text('Passphrases Match'), findsOneWidget);

        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0; i < 60 && !session1.isGatewaySessionActive(); i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);

        // Verify 29.33: session1 derived key matches verbatim untrimmed `spacedPassphrase`!
        late U8Array32 expectedVerbatimKey;
        await tester.runAsync(() async {
          expectedVerbatimKey = await S3NomiPayload.deriveKeyFromPassphrase(
            passphrase: spacedPassphrase,
            tenantId: 'test-tenant',
          );
        });
        expect(session1.deriveVaultKey(), equals(expectedVerbatimKey));

        // 5. Day-2 session connecting to existing `ui-canary-vault`:
        //    - Wrong passphrase fails immediately on FIRST click (no confirmation prompt)
        //    - Correct passphrase connects immediately on FIRST click (no confirmation prompt)!
        final sessionDay2 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(sessionDay2.dispose);
        await tester.runAsync(() => service.restoreIntoSession(sessionDay2));

        await tester.pumpWidget(
          S3nomiApp(key: const ValueKey('day2_app'), session: sessionDay2),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();

        expect(
          tester
              .widget<EditableText>(
                find.descendant(
                  of: find.byKey(AppKeys.inputTenant),
                  matching: find.byType(EditableText),
                ),
              )
              .controller
              .text,
          isEmpty,
        );
        expect(
          tester
              .widget<EditableText>(
                find.descendant(
                  of: find.byKey(AppKeys.inputBucket),
                  matching: find.byType(EditableText),
                ),
              )
              .controller
              .text,
          isEmpty,
        );

        await tester.enterText(find.byKey(AppKeys.inputTenant), 'test-tenant');
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'ui-canary-vault',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MOCK_TEST',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'WrongDayTwoPass!2026',
        );
        await tester.pumpAndSettleAsync();

        final connectBtn2 = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn2);
        await tester.tap(connectBtn2);
        await tester.pump();
        await tester.runAsync(() async {
          for (
            int i = 0;
            i < 60 && find.byKey(AppKeys.statusBanner).evaluate().isEmpty;
            i++
          ) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.byKey(AppKeys.inputConfirmPassphrase), findsNothing);
        expect(
          find.textContaining('Vault passphrase mismatch'),
          findsOneWidget,
        );

        // Correct Day-2 passphrase connects in ONE click without showing `input_confirm_passphrase`!
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          spacedPassphrase,
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(connectBtn2);
        await tester.tap(connectBtn2);
        await tester.pump();
        await tester.runAsync(() async {
          for (
            int i = 0;
            i < 60 && !sessionDay2.isGatewaySessionActive();
            i++
          ) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);

        // 6. 29.34 Stale Keychain Vault Key Recovery:
        //    Suppose a stale derived key is imported from OS Keychain that does NOT match `ui-canary-vault`:
        //    Connecting must reject the stale key AND automatically lock/purge it so the user sees Weak Passphrase!
        final staleSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: 'ui-canary-vault',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: '',
          ),
        );
        addTearDown(staleSession.dispose);
        staleSession.importVaultKeyHex(hexKey: 'ab' * 32);
        staleSession.setGatewaySessionActive(active: false);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: staleSession,
                initialTab: ConnectionTab.advanced,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text('Vault Key Ready'), findsOneWidget);

        final staleConnectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(staleConnectBtn);
        await tester.tap(staleConnectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0; i < 60 && staleSession.hasVaultKey(); i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        expect(staleSession.hasVaultKey(), isFalse);
        expect(find.text('Weak Passphrase'), findsOneWidget);
        expect(
          find.textContaining('Vault passphrase mismatch'),
          findsOneWidget,
        );

        semanticsHandle.dispose();
      },
    );

    test('FFI: authoritative x-s3nomi-tenant-id & <Owner><ID> verification, local-server tenant/bucket defaults, and salted vault canary wrong-tenant vs wrong-passphrase diagnostics', () async {
      // 1. Canonical local-server default constants & Rust tenant validator
      expect(defaultLocalServerTenant(), equals('dev-tenant'));
      expect(defaultLocalServerBucket(), equals('dev-bucket'));
      expect(() => validateTenantName(name: 'mytenant'), returnsNormally);
      expect(() => validateTenantName(name: '__batch__'), throwsA(anything));
      expect(() => validateTenantName(name: 'bad tenant'), throwsA(anything));

      // 2. Gateway returns authoritative `x-s3nomi-tenant-id: mytenant`
      mockServer.setGatewayTenantIdentity(
        tenantHeader: 'mytenant',
        ownerId: 'mytenant',
      );
      await Future<void>.delayed(const Duration(milliseconds: 25));

      // Day-1 manual wrong-case `MyTenant` is rejected immediately before initializing any canary!
      final wrongCaseSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'MyTenant',
          bucket: 'tenant-guard-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'TenantBoundMasterPass!2026',
        ),
      );
      addTearDown(wrongCaseSession.dispose);

      await expectLater(
        wrongCaseSession.probeBucketVaultStatus(),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('Tenant ID capitalization mismatch') &&
                e.toString().contains("'MyTenant'") &&
                e.toString().contains("'mytenant'"),
          ),
        ),
      );
      await expectLater(
        wrongCaseSession.verifyAndConnect(),
        throwsA(
          predicate(
            (e) => e.toString().contains('Tenant ID capitalization mismatch'),
          ),
        ),
      );

      // Blank Tenant ID auto-discovers `mytenant`, initializes canary, and uploads encrypted object
      final autoDiscoverSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: '',
          bucket: 'tenant-guard-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'TenantBoundMasterPass!2026',
        ),
      );
      addTearDown(autoDiscoverSession.dispose);

      expect(
        await autoDiscoverSession.probeBucketVaultStatus(),
        equals(BucketVaultStatus.uninitializedEmptyVault),
      );
      expect(autoDiscoverSession.getConfig().tenant, equals('mytenant'));
      expect(
        await autoDiscoverSession.initializeBucketVaultCanary(
          bucket: 'tenant-guard-vault',
        ),
        isTrue,
      );
      expect(
        (await autoDiscoverSession.verifyAndConnect()).isConnected,
        isTrue,
      );
      await autoDiscoverSession.uploadObject(
        key: 'confidential_plan.txt',
        rawBytes: utf8.encode('Day-1 encrypted under canonical mytenant'),
      );

      // 3. Proxy strips `x-s3nomi-tenant-id` header while `<Owner><ID>mytenant</ID></Owner>` remains in XML (29.38)
      mockServer.setGatewayTenantIdentity(
        tenantHeader: null,
        ownerId: 'mytenant',
      );
      await Future<void>.delayed(const Duration(milliseconds: 25));

      final xmlFallbackDay2 = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: '',
          bucket: 'tenant-guard-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'TenantBoundMasterPass!2026',
        ),
      );
      addTearDown(xmlFallbackDay2.dispose);
      expect((await xmlFallbackDay2.verifyAndConnect()).isConnected, isTrue);
      expect(xmlFallbackDay2.getConfig().tenant, equals('mytenant'));
      final decrypted = await xmlFallbackDay2.downloadObjectToPayload(
        key: 'confidential_plan.txt',
      );
      addTearDown(decrypted.dispose);
      expect(
        utf8.decode(decrypted.intoBytes()),
        equals('Day-1 encrypted under canonical mytenant'),
      );

      // 4. Proxy strips BOTH `x-s3nomi-tenant-id` and `<Owner><ID>` (29.37):
      //    salted outer `tenant_tag` vs `key_tag` on `.s3nomi-vault-canary.v3` distinguishes
      //    wrong-tenant (`MyTenant`) from wrong-passphrase (`mytenant` + wrong passphrase)
      //    across both `verifyAndConnect` AND direct `downloadObjectToPayload`!
      mockServer.setGatewayTenantIdentity(tenantHeader: null, ownerId: null);
      await Future<void>.delayed(const Duration(milliseconds: 25));

      final headerlessWrongTenant = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'MyTenant',
          bucket: 'tenant-guard-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'TenantBoundMasterPass!2026',
        ),
      );
      addTearDown(headerlessWrongTenant.dispose);

      await expectLater(
        headerlessWrongTenant.verifyAndConnect(),
        throwsA(
          predicate((e) => e.toString().contains('Vault tenant mismatch')),
        ),
      );
      await expectLater(
        headerlessWrongTenant.downloadObjectToPayload(
          key: 'confidential_plan.txt',
        ),
        throwsA(
          predicate((e) => e.toString().contains('Vault tenant mismatch')),
        ),
      );

      final headerlessWrongPass = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'mytenant',
          bucket: 'tenant-guard-vault',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'WrongMasterPass!9999',
        ),
      );
      addTearDown(headerlessWrongPass.dispose);
      await expectLater(
        headerlessWrongPass.verifyAndConnect(),
        throwsA(
          predicate((e) => e.toString().contains('Vault passphrase mismatch')),
        ),
      );
    });

    testWidgets(
      'UI: ConnectionView rejects invalid/mismatched Tenant ID, auto-populates canonical gateway tenant, and recovers stale Keychain keys on tenant mismatch',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        mockServer.setGatewayTenantIdentity(
          tenantHeader: 'mytenant',
          ownerId: 'mytenant',
        );
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 25)),
        );

        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(
          prefs: prefs,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(service);

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettleAsync();
        await _expandAdvancedManualEntry(tester);

        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'ui-tenant-vault',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MOCK_TEST',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'CanonicalTenantPass!2026',
        );

        // 1. Reserved/malformed Tenant ID (`__batch__`) fails pre-flight validation in ConnectionView
        await tester.enterText(find.byKey(AppKeys.inputTenant), '__batch__');
        await tester.pumpAndSettleAsync();
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettleAsync();
        expect(
          find.textContaining('Invalid tenant configuration'),
          findsOneWidget,
        );

        // 2. Wrong-case Tenant ID (`MyTenant` vs gateway `mytenant`) fails with actionable capitalization error
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'MyTenant');
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0; i < 60; i++) {
            if (find
                .textContaining('Tenant ID capitalization mismatch')
                .evaluate()
                .isNotEmpty) {
              break;
            }
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();
        expect(
          find.textContaining('Tenant ID capitalization mismatch'),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.inputConfirmPassphrase), findsNothing);

        // 3. Clearing Tenant ID (`""`) auto-discovers `mytenant` from `ListBuckets`, populates `input_tenant`,
        //    prompts for new-vault confirmation, and connects!
        await tester.enterText(find.byKey(AppKeys.inputTenant), '');
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (
            int i = 0;
            i < 60 &&
                find.byKey(AppKeys.inputConfirmPassphrase).evaluate().isEmpty;
            i++
          ) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        final tenantField = tester.widget<TextField>(
          find.byKey(AppKeys.inputTenant),
        );
        expect(tenantField.controller?.text, equals('mytenant'));

        await tester.enterText(
          find.byKey(AppKeys.inputConfirmPassphrase),
          'CanonicalTenantPass!2026',
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0; i < 60 && !session.isGatewaySessionActive(); i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);

        // 4. Stale OS Keychain derived key under wrong tenant (`stale-tenant` vs gateway `mytenant`):
        //    clicking Connect unlocks/purges the stale pre-derived key so the user is not trapped on `Vault Key Ready`!
        final staleTenantSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'stale-tenant',
            bucket: 'ui-tenant-vault',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: '',
          ),
        );
        addTearDown(staleTenantSession.dispose);
        staleTenantSession.importVaultKeyHex(hexKey: 'cd' * 32);
        staleTenantSession.setGatewaySessionActive(active: false);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: staleTenantSession,
                initialTab: ConnectionTab.advanced,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text('Vault Key Ready'), findsOneWidget);

        final staleConnectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(staleConnectBtn);
        await tester.tap(staleConnectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0; i < 60 && staleTenantSession.hasVaultKey(); i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        expect(staleTenantSession.hasVaultKey(), isFalse);
        expect(find.text('Weak Passphrase'), findsOneWidget);
        expect(find.textContaining('Tenant ID mismatch'), findsOneWidget);

        // 5. 29.41: Opening SettingsView while `isGatewaySessionActive() == false` (e.g., restored OS Keychain
        //    S3 credentials before clicking Connect) must NOT fire premature ListBuckets / /metrics requests!
        await tester.runAsync(() async {
          mockServer.clearRecordedRequests();
          await mockServer.getRecordedRequests();
        });

        final inactiveSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'restored-tenant',
            bucket: 'restored-bucket',
            accessKey: 'AKIA_RESTORED',
            secretKey: 'SECRET_RESTORED',
            passphrase: '',
          ),
        );
        addTearDown(inactiveSession.dispose);
        inactiveSession.setGatewaySessionActive(active: false);
        expect(inactiveSession.isGatewaySessionActive(), isFalse);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SettingsView(session: inactiveSession)),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 100)),
        );
        final prematureSettingsRequests = await tester.runAsync(
          () => mockServer.getRecordedRequests(),
        );
        expect(
          prematureSettingsRequests,
          isEmpty,
          reason: 'SettingsView must not poll gateway telemetry while session is inactive/locked',
        );
      },
    );

    testWidgets(
      'ConnectionView blocks cleartext non-loopback HTTP before any network I/O, avoids false warning on HTTPS inputs, and validates local server u16 port bounds at 2.0x text scale',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        MockS3Server? lanServer;
        String insecureEndpoint = 'http://192.0.2.55:9120';
        await tester.runAsync(() async {
          try {
            final interfaces = await NetworkInterface.list(
              includeLoopback: false,
              type: InternetAddressType.IPv4,
            );
            for (final iface in interfaces) {
              for (final addr in iface.addresses) {
                if (!addr.isLoopback && !addr.isLinkLocal) {
                  lanServer = await MockS3Server.start(
                    defaultPassphrase: '',
                    bindAddress: addr,
                  );
                  insecureEndpoint = lanServer!.endpoint;
                  break;
                }
              }
              if (lanServer != null) break;
            }
          } catch (_) {
            // Headless sandbox without non-loopback interface falls back to TEST-NET-1 `http://192.0.2.55:9120`.
          }
        });
        addTearDown(() async {
          await tester.runAsync(() async {
            await lanServer?.stop();
          });
        });

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);
        ConnectionView.debugDevServerEnabledOverride = true;
        addTearDown(() {
          ConnectionView.debugDevServerEnabledOverride = null;
        });

        await tester.pumpWidget(
          MediaQuery(
            data: const MediaQueryData(textScaler: TextScaler.linear(2.0)),
            child: S3nomiApp(session: session),
          ),
        );
        await tester.pumpAndSettleAsync();
        await _expandAdvancedManualEntry(tester);

        final epField = find.byKey(AppKeys.inputEndpoint);

        // 1. 29.50: Partial `https://`, HTTPS URL with path, and whitespace must NOT show cleartext-HTTP warning
        for (final nonCleartext in [
          '   ',
          'https://',
          'https://vault.example.com/v1',
          'https://169.254.169.254',
          'http://127.0.0.1:8080',
          'http://[::1]:8080',
          'http://localhost:9120',
        ]) {
          await tester.enterText(epField, nonCleartext);
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.insecureEndpointWarning),
            findsNothing,
            reason:
                'Input "$nonCleartext" must not render cleartext remote HTTP warning',
          );
          expect(tester.takeException(), isNull);
        }

        // 2. Entering a remote cleartext `http://` endpoint renders `insecure_endpoint_warning` cleanly at 2.0x scale
        await tester.enterText(epField, insecureEndpoint);
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'lan-tenant');
        await tester.enterText(find.byKey(AppKeys.inputBucket), 'lan-bucket');
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_LAN_SECRET',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SK_LAN_NEVER_SEND_CLEARTEXT',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'Strong-Vault-Pass!2026',
        );
        await tester.pumpAndSettleAsync();

        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.insecureEndpointWarning), findsOneWidget);
        expect(
          find.textContaining('Remote cleartext HTTP endpoint blocked'),
          findsOneWidget,
        );

        // 3. Clicking Connect rejects pre-flight with ZERO network requests, stays on ConnectionView,
        //    and keeps `session.isGatewaySessionActive() == false`!
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 80)),
        );
        await tester.pumpAndSettleAsync();

        expect(tester.takeException(), isNull);
        final lanRecorded = lanServer != null
            ? await tester.runAsync(() => lanServer!.getRecordedRequests())
            : const <S3MockRecordedRequest>[];
        expect(
          lanRecorded,
          isEmpty,
          reason: 'Zero HTTP requests may be sent over cleartext LAN HTTP',
        );
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.textContaining(
            'Gateway endpoint is not secure (HTTPS or loopback required',
          ),
          findsOneWidget,
        );
        expect(session.isGatewaySessionActive(), isFalse);
        expect(find.textContaining('Devnet Active'), findsNothing);

        // 4. 29.50: Out-of-range port (`http://127.0.0.1:99999`) on `btn_start_local_server`
        //    (explicitly opted into developer sandbox mode via `debugDevServerEnabledOverride`; 29.9)
        //    reports a clean error in `status_banner` instead of an uncaught FRB `u16` RangeError!
        await tester.ensureVisible(epField);
        await tester.pumpAndSettleAsync();
        await tester.enterText(epField, 'http://127.0.0.1:99999');
        await tester.pumpAndSettleAsync();
        final startSrvBtn = find.byKey(AppKeys.btnStartLocalServer);
        await tester.ensureVisible(startSrvBtn);
        await tester.tap(startSrvBtn);
        await tester.pumpAndSettleAsync();

        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(find.textContaining('Invalid port 99999'), findsOneWidget);
      },
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
    );
  });
}
