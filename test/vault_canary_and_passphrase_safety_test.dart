@Timeout(Duration(minutes: 4))
library;

import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/l10n/app_localizations.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await RustLib.init();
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

  group('Section 29.5 & 29.33-29.35: Vault Canary, Passphrase Confirmation, Visibility Toggles & Split-Key Prevention', () {
    test(
      'FFI: per-bucket v3 vault canary creation, Day-2 mismatch rejection, pre-canary v3 object upgrade, cross-bucket split-key guard, sentinel isolation, and whitespace passphrase rules (29.5, 29.33-29.35)',
      () async {
        // 1. 29.33: Multi-space whitespace-only strings must rate Weak / unacceptable
        final spacesStrength = evaluatePassphraseStrength(passphrase: '                ');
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
        expect(await day1Session.initializeBucketVaultCanary(bucket: 'vault-day1'), isTrue);
        final day1Status = await day1Session.verifyAndConnect();
        expect(day1Status.isConnected, isTrue);
        expect(
          await day1Session.probeBucketVaultStatus(),
          equals(BucketVaultStatus.verifiedExistingVault),
        );

        // 3. 29.35: Sentinel `.s3nomi-vault-canary.v3` must NEVER appear in user listings or streamGatewayObjects,
        //    and direct uploads/removals targeting it must be rejected!
        final streamedPages = await streamGatewayObjects(
          source: day1Session.objectStreamSource(),
        ).toList();
        expect(streamedPages, isEmpty);
        expect(day1Session.listObjects(), isEmpty);
        expect(day1Session.listFoldersAndFiles(prefix: '').files, isEmpty);

        await expectLater(
          day1Session.uploadObject(
            key: '.s3nomi-vault-canary.v3',
            rawBytes: utf8.encode('attempt overwrite canary'),
          ),
          throwsA(predicate((e) => e.toString().contains('reserved for S3nomi vault key verification'))),
        );
        await expectLater(
          day1Session.removeObject(key: '.s3nomi-vault-canary.v3'),
          throwsA(predicate((e) => e.toString().contains('reserved for S3nomi vault key verification'))),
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
          throwsA(predicate((e) => e.toString().contains('Vault passphrase mismatch'))),
        );
        await expectLater(
          day2TypoSession.verifyAndConnect(),
          throwsA(predicate((e) => e.toString().contains('Vault passphrase mismatch'))),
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
        expect(await secondKeySession.initializeBucketVaultCanary(bucket: 'vault-other-key'), isTrue);
        expect((await secondKeySession.verifyAndConnect()).isConnected, isTrue);

        expect(await day1Session.addBucket(name: 'vault-other-key'), isTrue);
        expect(day1Session.currentBucket(), equals('vault-other-key'));
        await expectLater(
          day1Session.verifyBucketVault(
            bucket: 'vault-other-key',
            createCanaryIfEmpty: false,
          ),
          throwsA(predicate((e) => e.toString().contains('Vault passphrase mismatch'))),
        );
        await expectLater(
          day1Session.uploadObject(
            key: 'forbidden_split_key_file.bin',
            rawBytes: utf8.encode('must never be written under wrong key'),
          ),
          throwsA(predicate((e) => e.toString().contains('Vault passphrase mismatch'))),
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
          throwsA(predicate((e) => e.toString().contains('Vault passphrase mismatch'))),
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
      },
    );

    testWidgets(
      'UI: >=48dp accessible show/hide toggles, 2.0x text scaling, Day-1 typo blocking, verbatim space passphrase preservation, Day-2 single-entry login & wrong-passphrase rejection, and stale Keychain recovery',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final semanticsHandle = tester.ensureSemantics();

        final prefs = InMemoryPreferencesBackend();
        final keychain = InMemoryKeychainBackend(isSupported: true);
        final service = AppPersistenceService(
          prefs: prefs,
          keychain: keychain,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(service);

        final session1 = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session1.dispose);

        await tester.pumpWidget(S3nomiApp(session: session1));
        await tester.pumpAndSettleAsync();

        // 1. Verify >= 48x48 dp accessible visibility toggles & isObscured semantics on secret key and passphrase
        final secretToggle = find.byKey(const Key('btn_toggle_secret_key_visibility'));
        final passToggle = find.byKey(const Key('btn_toggle_passphrase_visibility'));
        expect(secretToggle, findsOneWidget);
        expect(passToggle, findsOneWidget);
        expect(tester.getSize(secretToggle).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(secretToggle).height, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(passToggle).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(passToggle).height, greaterThanOrEqualTo(48.0));

        expect(
          tester.getSemantics(find.byKey(const Key('input_secret_key'))).getSemanticsData().flagsCollection.isObscured,
          isTrue,
        );
        expect(
          tester.getSemantics(find.byKey(const Key('input_passphrase'))).getSemanticsData().flagsCollection.isObscured,
          isTrue,
        );
        expect(
          tester.getSemantics(passToggle).getSemanticsData().flagsCollection.isButton,
          isTrue,
        );

        await tester.tap(secretToggle);
        await tester.tap(passToggle);
        await tester.pumpAndSettleAsync();
        expect(
          tester.getSemantics(find.byKey(const Key('input_secret_key'))).getSemanticsData().flagsCollection.isObscured,
          isFalse,
        );
        expect(
          tester.getSemantics(find.byKey(const Key('input_passphrase'))).getSemanticsData().flagsCollection.isObscured,
          isFalse,
        );

        // Hide again
        await tester.tap(secretToggle);
        await tester.tap(passToggle);
        await tester.pumpAndSettleAsync();
        expect(
          tester.getSemantics(find.byKey(const Key('input_passphrase'))).getSemanticsData().flagsCollection.isObscured,
          isTrue,
        );

        // 2. Enter credentials with an intentional leading & trailing space in passphrase (29.33)
        const spacedPassphrase = ' SpacedVaultPassphrase!2026 ';
        await tester.enterText(find.byKey(const Key('input_endpoint')), mockServer.endpoint);
        await tester.enterText(find.byKey(const Key('input_tenant')), 'test-tenant');
        await tester.enterText(find.byKey(const Key('input_bucket')), 'ui-canary-vault');
        await tester.enterText(find.byKey(const Key('input_access_key')), 'AKIA_MOCK_TEST');
        await tester.enterText(find.byKey(const Key('input_secret_key')), 'SECRET_MOCK_TEST_KEY');
        await tester.enterText(find.byKey(const Key('input_passphrase')), spacedPassphrase);
        await tester.pumpAndSettleAsync();

        // First click on uninitialized vault reveals `input_confirm_passphrase` without navigating away
        final connectBtn = find.byKey(const Key('btn_connect'));
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0;
              i < 60 && find.byKey(const Key('input_confirm_passphrase')).evaluate().isEmpty;
              i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(const Key('view_connection')), findsOneWidget);
        final confirmField = find.byKey(const Key('input_confirm_passphrase'));
        final confirmToggle = find.byKey(const Key('btn_toggle_confirm_passphrase_visibility'));
        expect(confirmField, findsOneWidget);
        expect(confirmToggle, findsOneWidget);
        expect(tester.getSize(confirmToggle).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(confirmToggle).height, greaterThanOrEqualTo(48.0));

        // Verify zero layout overflow at 2.0x WCAG AAA text magnification with confirmation field visible
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        tester.platformDispatcher.clearTextScaleFactorTestValue();
        await tester.pumpAndSettleAsync();

        // 3. Mismatched confirmation passphrase must block initialization with an error banner!
        await tester.enterText(confirmField, 'SpacedVaultPassphrase!2026'); // missing outer spaces!
        await tester.pumpAndSettleAsync();
        expect(find.text('Passphrases Do Not Match'), findsOneWidget);

        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(const Key('view_connection')), findsOneWidget);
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
        expect(find.byKey(const Key('view_storage_explorer')), findsOneWidget);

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
        final sessionDay2 = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(sessionDay2.dispose);
        await tester.runAsync(() => service.restoreIntoSession(sessionDay2));

        await tester.pumpWidget(
          S3nomiApp(key: const ValueKey('day2_app'), session: sessionDay2),
        );
        await tester.pumpAndSettleAsync();

        await tester.enterText(find.byKey(const Key('input_access_key')), 'AKIA_MOCK_TEST');
        await tester.enterText(find.byKey(const Key('input_secret_key')), 'SECRET_MOCK_TEST_KEY');
        await tester.enterText(find.byKey(const Key('input_passphrase')), 'WrongDayTwoPass!2026');
        await tester.pumpAndSettleAsync();

        final connectBtn2 = find.byKey(const Key('btn_connect'));
        await tester.ensureVisible(connectBtn2);
        await tester.tap(connectBtn2);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0;
              i < 60 && find.byKey(const Key('status_banner')).evaluate().isEmpty;
              i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(const Key('view_connection')), findsOneWidget);
        expect(find.byKey(const Key('input_confirm_passphrase')), findsNothing);
        expect(find.textContaining('Vault passphrase mismatch'), findsOneWidget);

        // Correct Day-2 passphrase connects in ONE click without showing `input_confirm_passphrase`!
        await tester.enterText(find.byKey(const Key('input_passphrase')), spacedPassphrase);
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(connectBtn2);
        await tester.tap(connectBtn2);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0; i < 60 && !sessionDay2.isGatewaySessionActive(); i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(const Key('view_storage_explorer')), findsOneWidget);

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
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: staleSession,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text('Vault Key Ready'), findsOneWidget);

        final staleConnectBtn = find.byKey(const Key('btn_connect'));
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
        expect(find.textContaining('Vault passphrase mismatch'), findsOneWidget);

        semanticsHandle.dispose();
      },
    );
  });
}
