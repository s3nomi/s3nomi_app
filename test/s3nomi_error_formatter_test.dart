import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/utils/folder_transfer_workers_io.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';
import 'package:s3nomi_app/src/utils/zip_stream_writer.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';

import 'support/s3_mock_engine.dart';
import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('S3nomiError FFI & S3nomiErrorFormatter Structured Error Tests', () {
    test('Rust FFI throws structured S3nomiError with exact S3nomiErrorCode and clean toString()', () async {
      void expectSyncCode(void Function() fn, S3nomiErrorCode expectedCode) {
        Object? caught;
        try {
          fn();
        } catch (e) {
          caught = e;
        }
        expect(caught, isA<S3nomiError>());
        final err = caught! as S3nomiError;
        expect(err.code, equals(expectedCode));
        expect(err.message, isNotEmpty);
        expect(err.toString(), equals(err.message));
        expect(err.toString(), isNot(contains('AnyhowException')));
      }

      expectSyncCode(
        () => validateEndpoint(endpoint: 'not-a-valid-url'),
        S3nomiErrorCode.invalidEndpoint,
      );
      expectSyncCode(
        () => validateBucketName(name: 'bad/bucket'),
        S3nomiErrorCode.invalidBucketName,
      );
      expectSyncCode(
        () => validateTenantName(name: 'bad/tenant'),
        S3nomiErrorCode.invalidTenantName,
      );
      expectSyncCode(
        () => validateObjectKey(key: '../escape.txt'),
        S3nomiErrorCode.invalidObjectKey,
      );

      final insecureSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://203.0.113.10:8080',
          tenant: 'tenant-err-test',
          bucket: 'test-bucket',
          accessKey: 'ak',
          secretKey: 'sk',
          passphrase: 'StrongVaultPassphrase!2026',
        ),
      );
      addTearDown(insecureSession.dispose);

      Object? insecureErr;
      try {
        await insecureSession.verifyAndConnect();
      } catch (e) {
        insecureErr = e;
      }
      expect(insecureErr, isA<S3nomiError>());
      expect(
        (insecureErr! as S3nomiError).code,
        equals(S3nomiErrorCode.insecureEndpoint),
      );

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'tenant-err-test',
          bucket: 'test-bucket',
          accessKey: 'ak',
          secretKey: 'sk',
          passphrase: '',
        ),
      );
      addTearDown(session.dispose);

      expectSyncCode(session.deriveVaultKey, S3nomiErrorCode.missingVaultKey);

      Object? canaryRemoveErr;
      try {
        await session.removeObject(key: '.s3nomi-vault-canary.v3');
      } catch (e) {
        canaryRemoveErr = e;
      }
      expect(canaryRemoveErr, isA<S3nomiError>());
      expect(
        (canaryRemoveErr! as S3nomiError).code,
        equals(S3nomiErrorCode.invalidObjectKey),
      );

      Object? traversalErr;
      try {
        await session.downloadObjectToPath(
          key: 'report.txt',
          targetPath: '../escape.txt',
          overwrite: false,
        );
      } catch (e) {
        traversalErr = e;
      }
      expect(traversalErr, isA<S3nomiError>());
      expect(
        (traversalErr! as S3nomiError).code,
        equals(S3nomiErrorCode.filesystemSecurity),
      );
    });

    test('All 51 S3nomiErrorCode variants localize cleanly across all 6 supported languages without wrapper leakage', () {
      expect(S3nomiErrorCode.values.length, equals(51));
      final locales = <String, AppLocalizations>{
        'en': AppLocalizationsEn(),
        'es': AppLocalizationsEs(),
        'ar': AppLocalizationsAr(),
        'zh': AppLocalizationsZh(),
        'ru': AppLocalizationsRu(),
        'hi': AppLocalizationsHi(),
      };
      final en = locales['en']!;

      final summariesByLang = <String, Set<String>>{
        for (final code in locales.keys) code: <String>{},
      };
      for (final code in S3nomiErrorCode.values) {
        final enMsg = S3nomiErrorFormatter.localizedSummary(code, en);
        expect(enMsg.trim(), isNotEmpty, reason: 'EN summary empty for $code');
        summariesByLang['en']!.add(enMsg);

        final emptyDetailErr = S3nomiError(code: code, message: '');
        expect(S3nomiErrorFormatter.format(emptyDetailErr, en), equals(enMsg));

        final withDetailErr = S3nomiError(
          code: code,
          message: 'detail for ${code.name}',
        );
        final formattedEn = S3nomiErrorFormatter.format(withDetailErr, en);
        if (code == S3nomiErrorCode.clockSkewed) {
          // `32.12`: clockSkewed leads with the localized NTP guidance in `en`
          // too whenever the detail is distinct raw wire text.
          expect(formattedEn, startsWith(enMsg));
          expect(formattedEn, contains('detail for ${code.name}'));
        } else if (code == S3nomiErrorCode.tlsPostQuantumDowngraded) {
          expect(
            formattedEn,
            equals(en.errorTlsPostQuantumDowngraded('detail for ${code.name}')),
          );
        } else if (code == S3nomiErrorCode.serverObjectSwapDetected) {
          expect(
            formattedEn,
            equals(en.errorServerObjectSwapDetected('detail for ${code.name}')),
          );
        } else if (code == S3nomiErrorCode.serverFakeCommitDetected) {
          expect(
            formattedEn,
            equals(en.errorServerFakeCommitDetected('detail for ${code.name}')),
          );
        } else if (code == S3nomiErrorCode.serverRollbackDetected) {
          expect(
            formattedEn,
            equals(en.errorServerRollbackDetected('detail for ${code.name}')),
          );
        } else if (code == S3nomiErrorCode.subscriptionLapsedNaturalExpiry) {
          expect(
            formattedEn,
            equals(
              en.errorSubscriptionLapsedNaturalExpiry(
                'detail for ${code.name}',
              ),
            ),
          );
        } else {
          expect(formattedEn, equals('detail for ${code.name}'));
        }

        for (final entry in locales.entries) {
          if (entry.key == 'en') continue;
          final langCode = entry.key;
          final l10n = entry.value;
          final msg = S3nomiErrorFormatter.localizedSummary(code, l10n);
          expect(
            msg.trim(),
            isNotEmpty,
            reason: '$langCode summary empty for $code',
          );
          summariesByLang[langCode]!.add(msg);
          expect(
            S3nomiErrorFormatter.format(emptyDetailErr, l10n),
            equals(msg),
          );

          final formatted = S3nomiErrorFormatter.format(withDetailErr, l10n);
          if (code == S3nomiErrorCode.cancelled) {
            expect(formatted, equals(l10n.errorCancelled));
          } else if (code == S3nomiErrorCode.tlsPostQuantumDowngraded) {
            expect(
              formatted,
              equals(
                l10n.errorTlsPostQuantumDowngraded('detail for ${code.name}'),
              ),
            );
          } else if (code == S3nomiErrorCode.serverObjectSwapDetected) {
            expect(
              formatted,
              equals(
                l10n.errorServerObjectSwapDetected('detail for ${code.name}'),
              ),
            );
          } else if (code == S3nomiErrorCode.serverFakeCommitDetected) {
            expect(
              formatted,
              equals(
                l10n.errorServerFakeCommitDetected('detail for ${code.name}'),
              ),
            );
          } else if (code == S3nomiErrorCode.serverRollbackDetected) {
            expect(
              formatted,
              equals(
                l10n.errorServerRollbackDetected('detail for ${code.name}'),
              ),
            );
          } else if (code == S3nomiErrorCode.subscriptionLapsedNaturalExpiry) {
            expect(
              formatted,
              equals(
                l10n.errorSubscriptionLapsedNaturalExpiry(
                  'detail for ${code.name}',
                ),
              ),
            );
          } else {
            expect(formatted, startsWith(msg));
            expect(formatted, contains('detail for ${code.name}'));
          }
          expect(formatted, isNot(contains('AnyhowException')));
          expect(formatted, isNot(contains('S3nomiError')));
        }

        // Round-trip isolate SendPort code serialization
        expect(S3nomiErrorFormatter.tryParseCodeName(code.name), equals(code));
      }

      for (final entry in summariesByLang.entries) {
        expect(
          entry.value.length,
          equals(S3nomiErrorCode.values.length),
          reason: 'Duplicate error summaries in ${entry.key}',
        );
      }
      expect(S3nomiErrorFormatter.tryParseCodeName(null), isNull);
      expect(S3nomiErrorFormatter.tryParseCodeName('nonExistentCode'), isNull);
    });

    test('Typed predicates match strictly on S3nomiErrorCode and reject English-substring false positives', () {
      // Positive matches
      expect(
        S3nomiErrorFormatter.isCancelled(
          const S3nomiError(code: S3nomiErrorCode.cancelled, message: ''),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isCancelled(const TransferCancelledException()),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isRateLimited(
          const S3nomiError(code: S3nomiErrorCode.rateLimited, message: ''),
        ),
        isTrue,
      );
      for (final mismatchCode in const [
        S3nomiErrorCode.vaultPassphraseMismatch,
        S3nomiErrorCode.vaultTenantMismatch,
        S3nomiErrorCode.tenantIdMismatch,
        S3nomiErrorCode.tenantIdCaseMismatch,
      ]) {
        expect(
          S3nomiErrorFormatter.isStaleVaultOrTenantMismatch(
            S3nomiError(code: mismatchCode, message: ''),
          ),
          isTrue,
        );
      }

      // Negative false-positive guards (decoy English substrings with unrelated error codes!)
      const decoyCancel = S3nomiError(
        code: S3nomiErrorCode.internal,
        message: 'Transfer cancelled text inside an unrelated error',
      );
      const decoyRateLimit = S3nomiError(
        code: S3nomiErrorCode.streamInterrupted,
        message: 'Connection to 127.0.0.1:15030 SlowDown Rate limit text',
      );
      const decoyVaultMismatch = S3nomiError(
        code: S3nomiErrorCode.streamInterrupted,
        message: 'Vault passphrase mismatch Vault tenant mismatch Tenant ID mismatch',
      );
      expect(S3nomiErrorFormatter.isCancelled(decoyCancel), isFalse);
      expect(S3nomiErrorFormatter.isRateLimited(decoyRateLimit), isFalse);
      expect(
        S3nomiErrorFormatter.isStaleVaultOrTenantMismatch(decoyVaultMismatch),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isStaleVaultOrTenantMismatch(
          const S3nomiError(code: S3nomiErrorCode.authFailed, message: '403'),
        ),
        isFalse,
      );

      // `34.2`: Out-of-Band & non-v3 bespoke ciphertext predicates
      expect(
        S3nomiErrorFormatter.isOutOfBandNotCommitted(
          const S3nomiError(
            code: S3nomiErrorCode.outOfBandNotCommitted,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isOutOfBandUdpBlocked(
          const S3nomiError(
            code: S3nomiErrorCode.outOfBandUdpBlocked,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isOutOfBandP2pFailed(
          const S3nomiError(
            code: S3nomiErrorCode.outOfBandP2PFailed,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isOutOfBandP2pFailed(
          Exception('[s3nomi:outOfBandP2PFailed] chunk missing'),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isOutOfBandCoordinateInvalid(
          const S3nomiError(
            code: S3nomiErrorCode.outOfBandCoordinateInvalid,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isNonV3BespokeCiphertext(
          const S3nomiError(
            code: S3nomiErrorCode.nonV3BespokeCiphertext,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isNonV3BespokeCiphertext(
          Exception('[s3nomi:nonV3BespokeCiphertext] missing S3N\\x03 magic'),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isOutOfBandUdpBlocked(
          Exception('[s3nomi:outOfBandUdpBlocked] all QUIC seeds unreachable'),
        ),
        isTrue,
      );
      const decoyOob = S3nomiError(
        code: S3nomiErrorCode.internal,
        message: 'OutOfBandUdpBlocked NonV3BespokeCiphertext decoy text',
      );
      expect(S3nomiErrorFormatter.isOutOfBandNotCommitted(decoyOob), isFalse);
      expect(S3nomiErrorFormatter.isOutOfBandUdpBlocked(decoyOob), isFalse);
      expect(S3nomiErrorFormatter.isOutOfBandP2pFailed(decoyOob), isFalse);
      expect(
        S3nomiErrorFormatter.isOutOfBandCoordinateInvalid(decoyOob),
        isFalse,
      );
      expect(S3nomiErrorFormatter.isNonV3BespokeCiphertext(decoyOob), isFalse);

      // `39.2`: Compromise-proof self-updater error predicates
      expect(
        S3nomiErrorFormatter.isUpdateRollbackRejected(
          const S3nomiError(
            code: S3nomiErrorCode.updateRollbackRejected,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isUpdateSignatureInvalid(
          Exception('[s3nomi:updateSignatureInvalid] ML-DSA-65 mismatch'),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isUpdateWitnessMismatch(
          const S3nomiError(
            code: S3nomiErrorCode.updateWitnessMismatch,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isUpdateArchiveTampered(
          const S3nomiError(
            code: S3nomiErrorCode.updateArchiveTampered,
            message: '',
          ),
        ),
        isTrue,
      );
      const decoyUpdater = S3nomiError(
        code: S3nomiErrorCode.internal,
        message: 'updateRollbackRejected updateSignatureInvalid updateWitnessMismatch updateArchiveTampered',
      );
      expect(
        S3nomiErrorFormatter.isUpdateRollbackRejected(decoyUpdater),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isUpdateSignatureInvalid(decoyUpdater),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isUpdateWitnessMismatch(decoyUpdater),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isUpdateArchiveTampered(decoyUpdater),
        isFalse,
      );

      // `40.1`: Guardian Shamir recovery error predicates
      expect(
        S3nomiErrorFormatter.isGuardianShareCorrupt(
          const S3nomiError(
            code: S3nomiErrorCode.guardianShareCorrupt,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isGuardianSetMismatch(
          Exception('[s3nomi:guardianSetMismatch] set_id mismatch'),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isGuardianDuplicateShare(
          const S3nomiError(
            code: S3nomiErrorCode.guardianDuplicateShare,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isGuardianInsufficientShares(
          const S3nomiError(
            code: S3nomiErrorCode.guardianInsufficientShares,
            message: '',
          ),
        ),
        isTrue,
      );
      const decoyGuardian = S3nomiError(
        code: S3nomiErrorCode.internal,
        message: 'guardianShareCorrupt guardianSetMismatch guardianDuplicateShare guardianInsufficientShares',
      );
      expect(
        S3nomiErrorFormatter.isGuardianShareCorrupt(decoyGuardian),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isGuardianSetMismatch(decoyGuardian),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isGuardianDuplicateShare(decoyGuardian),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isGuardianInsufficientShares(decoyGuardian),
        isFalse,
      );

      // `33.1`: Local vault posture, epoch downgrade, conn-kit split-brain & backup gate predicates
      expect(
        S3nomiErrorFormatter.isProfileSecurityEpochDowngrade(
          const S3nomiError(
            code: S3nomiErrorCode.profileSecurityEpochDowngrade,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isConnKitCanaryAlreadyExists(
          Exception('[s3nomi:connKitCanaryAlreadyExists] canary exists'),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isRecoveryKitBackupRequired(
          const S3nomiError(
            code: S3nomiErrorCode.recoveryKitBackupRequired,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isWeakLocalProfilePassphrase(
          const S3nomiError(
            code: S3nomiErrorCode.weakLocalProfilePassphrase,
            message: '',
          ),
        ),
        isTrue,
      );
      const decoy33 = S3nomiError(
        code: S3nomiErrorCode.internal,
        message: 'profileSecurityEpochDowngrade connKitCanaryAlreadyExists recoveryKitBackupRequired weakLocalProfilePassphrase',
      );
      expect(
        S3nomiErrorFormatter.isProfileSecurityEpochDowngrade(decoy33),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isConnKitCanaryAlreadyExists(decoy33),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isRecoveryKitBackupRequired(decoy33),
        isFalse,
      );
      expect(
        S3nomiErrorFormatter.isWeakLocalProfilePassphrase(decoy33),
        isFalse,
      );

      // `33.2`: SLOT4-SAS4-PIN4 X-Wing pairing error predicates
      expect(
        S3nomiErrorFormatter.isPairingCodeInvalid(
          const S3nomiError(
            code: S3nomiErrorCode.pairingCodeInvalid,
            message: '',
          ),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isPairingSasMismatch(
          Exception('[s3nomi:pairingSasMismatch] honeypot seal rejected'),
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isPairingSlotExpired(
          const S3nomiError(
            code: S3nomiErrorCode.pairingSlotExpired,
            message: '',
          ),
        ),
        isTrue,
      );
      const decoy33_2 = S3nomiError(
        code: S3nomiErrorCode.internal,
        message: 'pairingCodeInvalid pairingSasMismatch pairingSlotExpired',
      );
      expect(S3nomiErrorFormatter.isPairingCodeInvalid(decoy33_2), isFalse);
      expect(S3nomiErrorFormatter.isPairingSasMismatch(decoy33_2), isFalse);
      expect(S3nomiErrorFormatter.isPairingSlotExpired(decoy33_2), isFalse);
    });

    test('clockSkewed (RequestTimeTooSkewed) formats with actionable NTP guidance and never collapses into authFailed (`32.10`)', () {
      const skewed = S3nomiError(
        code: S3nomiErrorCode.clockSkewed,
        message: 'ListObjectsV2 returned status 403 Forbidden: <Error><Code>RequestTimeTooSkewed</Code></Error>',
      );
      expect(
        S3nomiErrorFormatter.codeOf(skewed),
        equals(S3nomiErrorCode.clockSkewed),
      );
      expect(
        S3nomiErrorFormatter.codeOf(skewed),
        isNot(equals(S3nomiErrorCode.authFailed)),
      );

      // StreamSink wire-tag round-trip preserves clockSkewed (not authFailed).
      expect(
        S3nomiErrorFormatter.codeOf(
          Exception('[s3nomi:clockSkewed] RequestTimeTooSkewed'),
        ),
        equals(S3nomiErrorCode.clockSkewed),
      );
      expect(
        S3nomiErrorFormatter.tryParseCodeName('clockSkewed'),
        equals(S3nomiErrorCode.clockSkewed),
      );

      final en = AppLocalizationsEn();
      final es = AppLocalizationsEs();
      expect(
        S3nomiErrorFormatter.localizedSummary(S3nomiErrorCode.clockSkewed, en),
        contains('15 minutes'),
      );
      expect(
        S3nomiErrorFormatter.localizedSummary(S3nomiErrorCode.clockSkewed, en),
        contains('NTP'),
      );
      expect(
        S3nomiErrorFormatter.localizedSummary(S3nomiErrorCode.clockSkewed, en),
        isNot(equals(en.errorAuthFailed)),
      );
      expect(
        S3nomiErrorFormatter.localizedSummary(S3nomiErrorCode.clockSkewed, es),
        isNot(equals(es.errorAuthFailed)),
      );
      expect(
        S3nomiErrorFormatter.format(
          const S3nomiError(code: S3nomiErrorCode.clockSkewed, message: ''),
          es,
        ),
        equals(es.errorClockSkewed),
      );

      // `32.12`: raw wire status text must NEVER be the whole user-facing
      // message in `en` — the localized NTP/valid-credentials guidance leads,
      // with the raw diagnostic retained in parentheses.
      final enFormatted = S3nomiErrorFormatter.format(skewed, en);
      expect(enFormatted, startsWith(en.errorClockSkewed));
      expect(enFormatted, contains('RequestTimeTooSkewed'));
      expect(enFormatted, isNot(equals(skewed.message)));
      final esFormatted = S3nomiErrorFormatter.format(skewed, es);
      expect(esFormatted, startsWith(es.errorClockSkewed));
      expect(esFormatted, contains('RequestTimeTooSkewed'));
      // Non-raw, already-actionable details still pass through verbatim in `en`.
      expect(
        S3nomiErrorFormatter.format(
          const S3nomiError(
            code: S3nomiErrorCode.internal,
            message: 'local cache write failed',
          ),
          en,
        ),
        equals('local cache write failed'),
      );
    });

    testWidgets(
      'Spanish ConnectionView evicts stale pre-derived vault key via S3nomiErrorCode without English string matching and writes zero OS Keychain secrets',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 1200);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final prefs = InMemoryPreferencesBackend();
        final persistence = AppPersistenceService(
          prefs: prefs,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(persistence);
        addTearDown(() => AppPersistenceService.debugSetInstance(null));

        // 1. Initialize `.s3nomi-vault-canary.v3` on MockS3Server with original key 0x11.
        final baseCfg = mockServer.config(
          bucket: 'spanish-keychain-vault',
          passphrase: '',
        );
        final initSession = S3NomiSession.withDerivedKey(
          config: baseCfg,
          derivedKey: U8Array32(Uint8List.fromList(List<int>.filled(32, 0x11))),
        );
        addTearDown(initSession.dispose);
        await tester.runAsync(
          () => initSession.initializeBucketVaultCanary(
            bucket: 'spanish-keychain-vault',
          ),
        );

        // 2. Seed a session with a stale pre-derived key (0x33 != 0x11) and verify
        //    persistConnectionSuccess scrubs legacy keychain without writing secrets.
        final session = S3NomiSession.withDerivedKey(
          config: baseCfg,
          derivedKey: U8Array32(Uint8List.fromList(List<int>.filled(32, 0x33))),
        );
        addTearDown(session.dispose);

        await tester.runAsync(
          () => persistence.persistConnectionSuccess(session: session),
        );
        expect(session.hasCachedVaultKey(), isTrue);

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('es'),
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                initialTab: ConnectionTab.advanced,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final connectBtn = find.descendant(
          of: find.byKey(AppKeys.btnConnect),
          matching: find.byType(ElevatedButton),
        );
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettleAsync();

        // Stale pre-derived key must be evicted via S3nomiErrorCode.vaultPassphraseMismatch,
        // and the Spanish localized summary must be rendered in the status banner!
        expect(session.hasCachedVaultKey(), isFalse);
        expect(
          find.textContaining(
            AppLocalizationsEs().errorVaultPassphraseMismatch,
          ),
          findsOneWidget,
        );
      },
    );

    test('streamGatewayObjects preserves structured S3nomiErrorCode over FRB StreamSink without wire-tag leakage', () async {
      final source = GatewayListSource(
        endpoint: 'http://203.0.113.10:8080',
        accessKey: 'ak',
        secretKey: 'sk',
        bucket: 'stream-err-bucket',
      );

      Object? streamErr;
      try {
        await for (final _ in streamGatewayObjects(source: source)) {
          // Expect immediate stream error on remote cleartext HTTP endpoint.
        }
      } catch (e) {
        streamErr = e;
      }

      expect(streamErr, isNotNull);
      expect(
        S3nomiErrorFormatter.codeOf(streamErr),
        equals(S3nomiErrorCode.insecureEndpoint),
      );
      final cleaned = S3nomiErrorFormatter.cleanMessage(streamErr);
      expect(cleaned, isNotEmpty);
      expect(cleaned, isNot(contains('[s3nomi:')));
      expect(cleaned, isNot(contains('AnyhowException')));

      final es = AppLocalizationsEs();
      final formattedEs = S3nomiErrorFormatter.format(streamErr, es);
      expect(formattedEs, startsWith(es.errorInsecureEndpoint));
      expect(formattedEs, isNot(contains('[s3nomi:')));
      expect(formattedEs, isNot(contains('AnyhowException')));
    });

    test('Upload worker fatal_error preserves S3nomiErrorCode and strips raw stack traces, and nested wrappers unwrap cleanly', () async {
      final port = ReceivePort();
      addTearDown(port.close);

      await directoryUploadWorkerEntryPoint(
        DirectoryUploadWorkerArgs(
          sendPort: port.sendPort,
          endpoint: mockServer.endpoint,
          tenant: 'worker-err-tenant',
          bucket: 'worker-err-bucket',
          accessKey: 'ak',
          secretKey: 'sk',
          derivedKey: null,
          filePaths: const ['a.txt'],
          fileKeys: const ['folder/a.txt'],
          emptyFolderKeys: const [],
          isFastMode: false,
          workerId: 0,
        ),
      );

      final msg = await port.first as Map<dynamic, dynamic>;
      expect(msg['type'], equals('fatal_error'));
      expect(msg['errorCode'], equals(S3nomiErrorCode.missingVaultKey.name));
      final errText = '${msg['error']}';
      expect(errText, isNot(contains('\n')));
      expect(errText, isNot(contains('#0')));
      expect(errText, isNot(contains('Bad state:')));

      final parsedCode = S3nomiErrorFormatter.tryParseCodeName(
        msg['errorCode'] as String?,
      );
      expect(parsedCode, equals(S3nomiErrorCode.missingVaultKey));
      final es = AppLocalizationsEs();
      final localizedFatal = S3nomiErrorFormatter.format(
        S3nomiError(code: parsedCode!, message: errText),
        es,
      );
      expect(localizedFatal, startsWith(es.errorMissingVaultKey));

      // Nested wrapper unwrapping & balanced inner-parentheses preservation
      const nestedWrapped =
          'Exception: Bad state: AnyhowException([s3nomi:rateLimited] Gateway error (HTTP 503): SlowDown (upstream))';
      expect(
        S3nomiErrorFormatter.codeOf(nestedWrapped),
        equals(S3nomiErrorCode.rateLimited),
      );
      expect(
        S3nomiErrorFormatter.cleanMessage(nestedWrapped),
        equals('Gateway error (HTTP 503): SlowDown (upstream)'),
      );
      expect(
        S3nomiErrorFormatter.format(nestedWrapped, es),
        equals(
          '${es.errorRateLimited} (Gateway error (HTTP 503): SlowDown (upstream))',
        ),
      );

      // Unknown bracket tags must NOT spoof S3nomiErrorCode or strip user text
      const bogusTag = '[s3nomi:notARealCode] literal message';
      expect(S3nomiErrorFormatter.codeOf(bogusTag), isNull);
      expect(S3nomiErrorFormatter.cleanMessage(bogusTag), equals(bogusTag));

      // throwPreservingStructuredError preserves S3nomiError + S3nomiErrorCode
      Object? rethrown;
      try {
        S3nomiErrorFormatter.throwPreservingStructuredError(
          const S3nomiError(
            code: S3nomiErrorCode.authFailed,
            message: 'AccessDenied',
          ),
        );
      } catch (e) {
        rethrown = e;
      }
      expect(rethrown, isA<S3nomiError>());
      expect(
        (rethrown as S3nomiError).code,
        equals(S3nomiErrorCode.authFailed),
      );

      // Explicit errorCode override (used by WebFolderDownloadResult.lastErrorCode)
      expect(
        S3nomiErrorFormatter.format(
          'Decryption failure on chunk 0',
          es,
          errorCode: S3nomiErrorCode.aeadDecryptionFailed,
        ),
        equals(
          '${es.errorAeadDecryptionFailed} (Decryption failure on chunk 0)',
        ),
      );

      // Verify wire tags for 35.1 share-link error codes round-trip cleanly
      expect(
        S3nomiErrorFormatter.codeOf(
          '[s3nomi:shareRequiresStandaloneCommit] Object shared an Autonomi batch',
        ),
        equals(S3nomiErrorCode.shareRequiresStandaloneCommit),
      );
      expect(
        S3nomiErrorFormatter.codeOf(
          '[s3nomi:shareLinkExpiredOrRevoked] HTTP 410 Gone',
        ),
        equals(S3nomiErrorCode.shareLinkExpiredOrRevoked),
      );
      expect(
        S3nomiErrorFormatter.codeOf(
          '[s3nomi:shareCapsuleInvalid] Poly1305 tag mismatch',
        ),
        equals(S3nomiErrorCode.shareCapsuleInvalid),
      );
    });

    test('S3MockEngine enforces standalone metadata headers and object-blind capability share lifecycle', () async {
      final prevHttpOverrides = HttpOverrides.current;
      HttpOverrides.global = null;
      addTearDown(() {
        HttpOverrides.global = prevHttpOverrides;
      });

      final defaultMeta = ObjectMetadata(
        key: 'default.bin',
        sizeBytes: BigInt.from(32),
        lastModifiedEpochMs: 1000,
        dataMap: 'spooled',
        batchOffset: BigInt.zero,
        fileLength: BigInt.from(32),
      );
      expect(defaultMeta.isStandalone, isFalse);

      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'share-bkt'},
        verifySigV4: true,
        sharesEligible: true,
      )..defaultPutBatchOffset = 128;
      final server = await S3MockHttpServer.bind(engine: engine);
      addTearDown(server.close);

      final httpClient = HttpClient();
      addTearDown(() => httpClient.close(force: true));

      var invocationSeq = 0;
      Future<({int status, Map<String, String> headers, Uint8List body})>
      sendRaw({
        required String method,
        required String pathAndQuery,
        List<int> body = const <int>[],
        Map<String, String> extraHeaders = const <String, String>{},
        bool signSigV4 = true,
      }) async {
        final uri = Uri.parse('${server.endpoint}$pathAndQuery');
        final methodUpper = method.toUpperCase();
        final req = await httpClient.openUrl(methodUpper, uri);
        final bodyBytes = Uint8List.fromList(body);
        final lowerHeaders = <String, String>{
          'host': '${server.address.address}:${server.port}',
          for (final e in extraHeaders.entries) e.key.toLowerCase(): e.value,
        };
        if (signSigV4) {
          const ak = 'AKIA_MOCK_TEST';
          const sk = 'SECRET_MOCK_TEST_KEY';
          final nowMs =
              engine.mockNowMsOverride ??
              DateTime.now().toUtc().millisecondsSinceEpoch;
          final now = DateTime.fromMillisecondsSinceEpoch(nowMs, isUtc: true);
          String two(int n) => n.toString().padLeft(2, '0');
          final dateStamp =
              '${now.year.toString().padLeft(4, '0')}${two(now.month)}${two(now.day)}';
          final amzDate =
              '${dateStamp}T${two(now.hour)}${two(now.minute)}${two(now.second)}Z';
          const region = 'us-east-1';
          const service = 's3';
          final payloadHash = sha256.convert(bodyBytes).toString();
          lowerHeaders['x-amz-date'] = amzDate;
          lowerHeaders['x-amz-content-sha256'] = payloadHash;
          if ((methodUpper == 'PUT' ||
                  methodUpper == 'POST' ||
                  methodUpper == 'DELETE' ||
                  methodUpper == 'PATCH') &&
              !lowerHeaders.containsKey('amz-sdk-invocation-id')) {
            lowerHeaders['amz-sdk-invocation-id'] =
                'fmt-$nowMs-${++invocationSeq}';
          }
          final sortedNames = lowerHeaders.keys.toList()..sort();
          final signedHeaders = sortedNames.join(';');
          final canonicalHeaders = sortedNames
              .map((k) => '$k:${lowerHeaders[k]!.trim()}\n')
              .join();
          final canonicalQuery = S3MockEngine.canonicalizeQuery(uri.query);
          final canonicalReq =
              '$methodUpper\n${uri.path}\n$canonicalQuery\n'
              '$canonicalHeaders\n$signedHeaders\n$payloadHash';
          final stringToSign =
              'AWS4-HMAC-SHA256\n$amzDate\n$dateStamp/$region/$service/aws4_request\n'
              '${sha256.convert(utf8.encode(canonicalReq))}';
          final kDate = Hmac(
            sha256,
            utf8.encode('AWS4$sk'),
          ).convert(utf8.encode(dateStamp)).bytes;
          final kRegion = Hmac(
            sha256,
            kDate,
          ).convert(utf8.encode(region)).bytes;
          final kService = Hmac(
            sha256,
            kRegion,
          ).convert(utf8.encode(service)).bytes;
          final kSigning = Hmac(
            sha256,
            kService,
          ).convert(utf8.encode('aws4_request')).bytes;
          final sig = Hmac(
            sha256,
            kSigning,
          ).convert(utf8.encode(stringToSign)).toString();
          lowerHeaders['authorization'] =
              'AWS4-HMAC-SHA256 Credential=$ak/$dateStamp/$region/$service/aws4_request, '
              'SignedHeaders=$signedHeaders, Signature=$sig';
        }
        for (final entry in lowerHeaders.entries) {
          if (entry.key == 'host') continue;
          req.headers.set(entry.key, entry.value);
        }
        if (bodyBytes.isNotEmpty) {
          req.contentLength = bodyBytes.length;
          req.add(bodyBytes);
        }
        final resp = await req.close();
        final respBuilder = BytesBuilder(copy: false);
        await for (final chunk in resp) {
          respBuilder.add(chunk);
        }
        final respHeaders = <String, String>{};
        resp.headers.forEach((name, values) {
          respHeaders[name.toLowerCase()] = values.join(', ');
        });
        return (
          status: resp.statusCode,
          headers: respHeaders,
          body: respBuilder.takeBytes(),
        );
      }

      // 1. Standalone PUT forces batch_offset=0, sync commit, and x-amz-meta-standalone: true.
      Uint8List makeCipherBytes(int len, int seed) {
        final out = Uint8List(len);
        var state = seed & 0xFFFFFFFF;
        for (var i = 0; i < len; i++) {
          state = ((state * 1664525) + 1013904223) & 0xFFFFFFFF;
          out[i] = (state >>> 24) & 0xFF;
        }
        return out;
      }

      final putStandalone = await sendRaw(
        method: 'PUT',
        pathAndQuery: '/share-bkt/standalone.bin',
        body: makeCipherBytes(256, 0x42421234),
        extraHeaders: const <String, String>{
          'x-s3nomi-standalone': 'true',
          'x-s3nomi-sync': 'true',
        },
      );
      expect(putStandalone.status, equals(200));
      expect(putStandalone.headers['x-amz-meta-standalone'], equals('true'));
      expect(putStandalone.headers['x-amz-meta-batch-offset'], equals('0'));
      expect(
        putStandalone.headers['access-control-expose-headers']!.toLowerCase(),
        contains('x-amz-meta-standalone'),
      );

      // Private sync PUT without x-s3nomi-standalone keeps defaultPutBatchOffset (128) and standalone=false.
      final putBatched = await sendRaw(
        method: 'PUT',
        pathAndQuery: '/share-bkt/batched.bin',
        body: makeCipherBytes(256, 0x24245678),
        extraHeaders: const <String, String>{'x-s3nomi-sync': 'true'},
      );
      expect(putBatched.status, equals(200));
      expect(putBatched.headers['x-amz-meta-standalone'], equals('false'));
      expect(putBatched.headers['x-amz-meta-batch-offset'], equals('128'));

      // Spooled object seeded directly
      engine.handleControlCommand('seed', <String, Object?>{
        'bucket': 'share-bkt',
        'key': 'spooled.bin',
        'size': 32,
        'dataMap': 'spooled',
        'standalone': true,
      });

      final headStandalone = await sendRaw(
        method: 'HEAD',
        pathAndQuery: '/share-bkt/standalone.bin',
      );
      expect(headStandalone.status, equals(200));
      expect(headStandalone.headers['x-amz-meta-standalone'], equals('true'));

      final manifestResp = await sendRaw(
        method: 'GET',
        pathAndQuery: '/_s3nomi/manifest/share-bkt',
      );
      expect(manifestResp.status, equals(200));
      final manifestItems = (jsonDecode(utf8.decode(manifestResp.body)) as List)
          .cast<Map<String, dynamic>>();
      final standaloneEntry = manifestItems.firstWhere(
        (e) => e['key'] == 'standalone.bin',
      );
      final batchedEntry = manifestItems.firstWhere(
        (e) => e['key'] == 'batched.bin',
      );
      expect(standaloneEntry['standalone'], isTrue);
      expect(batchedEntry['standalone'], isFalse);

      // 2. Build canonical base64url_nopad S3S\x01 64-byte sealed capsule fixture.
      final capsuleBytes = Uint8List(64)
        ..[0] =
            0x53 // S
        ..[1] =
            0x33 // 3
        ..[2] =
            0x53 // S
        ..[3] = 0x01;
      for (var i = 4; i < capsuleBytes.length; i++) {
        capsuleBytes[i] = (i * 17) & 0xFF;
      }
      final capsuleB64 = base64UrlEncode(capsuleBytes).replaceAll('=', '');

      ({
        Uint8List idToken,
        String idTokenB64,
        String shareId,
        String revokeTokenB64,
        String revokeVerifierB64,
      })
      makeCapSlot(int seed) {
        final idToken = Uint8List.fromList(
          List<int>.generate(24, (i) => ((i + 1) * 19 + seed * 31) & 0xFF),
        );
        final revokeToken = Uint8List.fromList(
          List<int>.generate(32, (i) => ((i + 1) * 23 + seed * 41) & 0xFF),
        );
        return (
          idToken: idToken,
          idTokenB64: base64UrlEncode(idToken).replaceAll('=', ''),
          shareId: S3MockEngine.deriveShareIdFromToken(idToken),
          revokeTokenB64: base64UrlEncode(revokeToken).replaceAll('=', ''),
          revokeVerifierB64: S3MockEngine.deriveShareRevokeVerifierB64(
            revokeToken,
          ),
        );
      }

      final slotBurn = makeCapSlot(1);
      final slotRevoke = makeCapSlot(2);
      final slotWrong = makeCapSlot(3);

      // Unauthenticated POST /_s3nomi/shares must fail with 403 under verifySigV4.
      final unauthPost = await sendRaw(
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        signSigV4: false,
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotBurn.idTokenB64,
            'revoke_verifier_b64': slotBurn.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 600,
          }),
        ),
      );
      expect(unauthPost.status, equals(403));

      // Strict blind-only schema rejects smuggled bucket/key/revoke_token fields with 400.
      for (final forbidden in <String, Object?>{
        'bucket': 'share-bkt',
        'key': 'standalone.bin',
        'revoke_token': slotBurn.revokeTokenB64,
        'revoke_token_b64': slotBurn.revokeTokenB64,
      }.entries) {
        final rejected = await sendRaw(
          method: 'POST',
          pathAndQuery: '/_s3nomi/shares',
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'capsule_id_token_b64': slotBurn.idTokenB64,
              'revoke_verifier_b64': slotBurn.revokeVerifierB64,
              'capsule_b64': capsuleB64,
              'ttl_secs': 600,
              forbidden.key: forbidden.value,
            }),
          ),
        );
        expect(
          rejected.status,
          equals(400),
          reason: 'Expected 400 for forbidden field ${forbidden.key}',
        );
      }

      // Legacy GET /_s3nomi/shares?bucket=... collection listing is disabled (405).
      final legacyListResp = await sendRaw(
        method: 'GET',
        pathAndQuery: '/_s3nomi/shares?bucket=share-bkt',
      );
      expect(legacyListResp.status, equals(405));

      // Valid object-blind share with max_opens: 1.
      final createResp = await sendRaw(
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotBurn.idTokenB64,
            'revoke_verifier_b64': slotBurn.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 600,
            'max_opens': 1,
          }),
        ),
      );
      expect(createResp.status, equals(201));
      final createJson = jsonDecode(utf8.decode(createResp.body)) as Map;
      final shareId = '${createJson['share_id']}';
      expect(shareId, equals(slotBurn.shareId));
      expect(createJson.containsKey('bucket'), isFalse);
      expect(createJson.containsKey('key'), isFalse);

      // Non-burning HEAD leaves remaining opens at 1.
      final headResp = await sendRaw(
        method: 'HEAD',
        pathAndQuery: '/_s3nomi/shares/$shareId',
        signSigV4: false,
      );
      expect(headResp.status, equals(200));
      expect(headResp.headers['x-s3nomi-share-remaining-opens'], equals('1'));

      // Unauthenticated GET /_s3nomi/shares/{share_id} succeeds WITHOUT SigV4!
      final pubOpen1 = await sendRaw(
        method: 'GET',
        pathAndQuery: '/_s3nomi/shares/$shareId',
        signSigV4: false,
      );
      expect(pubOpen1.status, equals(200));
      expect(pubOpen1.body, equals(capsuleBytes));

      // Second open exceeds max_opens == 1 -> 410 Gone.
      final pubOpen2 = await sendRaw(
        method: 'GET',
        pathAndQuery: '/_s3nomi/shares/$shareId',
        signSigV4: false,
      );
      expect(pubOpen2.status, equals(410));

      // Mint a second blind share, verify capability /status anti-oracle, no server-side object
      // delete cascade, and capability-authenticated DELETE with X-S3nomi-Share-Revoke-Token.
      final createResp2 = await sendRaw(
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotRevoke.idTokenB64,
            'revoke_verifier_b64': slotRevoke.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 600,
          }),
        ),
      );
      expect(createResp2.status, equals(201));
      final shareId2 =
          '${(jsonDecode(utf8.decode(createResp2.body)) as Map)['share_id']}';
      expect(shareId2, equals(slotRevoke.shareId));

      final statusResp = await sendRaw(
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares/status',
        signSigV4: false,
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'probes': <Map<String, String>>[
              <String, String>{
                'share_id': shareId2,
                'revoke_token_b64': slotRevoke.revokeTokenB64,
              },
              <String, String>{
                'share_id': shareId2,
                'revoke_token_b64': slotWrong.revokeTokenB64,
              },
            ],
          }),
        ),
      );
      expect(statusResp.status, equals(200));
      final statusItems =
          ((jsonDecode(utf8.decode(statusResp.body)) as Map)['results'] as List)
              .cast<Map<String, dynamic>>();
      expect(statusItems[0]['status'], equals('active'));
      expect(statusItems[1]['status'], equals('not_found'));

      // Server is object-blind: deleting the S3 object does not delete the share server-side.
      final delObj = await sendRaw(
        method: 'DELETE',
        pathAndQuery: '/share-bkt/standalone.bin',
      );
      expect(delObj.status, equals(204));
      final headAfterObjDel = await sendRaw(
        method: 'HEAD',
        pathAndQuery: '/_s3nomi/shares/$shareId2',
        signSigV4: false,
      );
      expect(headAfterObjDel.status, equals(200));

      // Wrong revoke token fails without removing the share; valid revoke token returns 204.
      final badRevoke = await sendRaw(
        method: 'DELETE',
        pathAndQuery: '/_s3nomi/shares/$shareId2',
        signSigV4: false,
        extraHeaders: <String, String>{
          'x-s3nomi-share-revoke-token': slotWrong.revokeTokenB64,
        },
      );
      expect(badRevoke.status, equals(404));

      final goodRevoke = await sendRaw(
        method: 'DELETE',
        pathAndQuery: '/_s3nomi/shares/$shareId2',
        signSigV4: false,
        extraHeaders: <String, String>{
          'x-s3nomi-share-revoke-token': slotRevoke.revokeTokenB64,
        },
      );
      expect(goodRevoke.status, equals(204));

      final pubAfterDel = await sendRaw(
        method: 'GET',
        pathAndQuery: '/_s3nomi/shares/$shareId2',
        signSigV4: false,
      );
      expect(pubAfterDel.status, equals(404));
    });

    test('FFI wire XML errors, diagnostics & download filename sanitizers block ANSI OSC-52/CSI/C1, bidi RLO, zero-width secret evasion, and >16 KiB bloat (36.2)', () async {
      final cfg = mockServer.config(
        bucket: 'sanitized-err-bkt',
        passphrase: '',
      );
      final session = S3NomiSession.withDerivedKey(
        config: cfg,
        derivedKey: U8Array32(Uint8List.fromList(List<int>.filled(32, 0x42))),
      );
      addTearDown(session.dispose);
      await session.verifyAndConnect();

      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_36_2_dart_');
      addTearDown(() {
        if (tmpDir.existsSync()) {
          tmpDir.deleteSync(recursive: true);
        }
      });
      session.setDownloadsDirOverride(path: tmpDir.path);

      const rloKey = 'docs/invoice_\u{202e}fdp.exe';
      const cleanKey = 'docs/report.pdf';
      final cleanBytes = Uint8List.fromList(
        utf8.encode('Mock decrypted s3nomi object'),
      );
      final rloBytes = Uint8List.fromList(
        utf8.encode('Confidential RLO-keyed payload'),
      );
      await session.uploadObject(key: cleanKey, rawBytes: cleanBytes);
      await session.uploadObject(key: rloKey, rawBytes: rloBytes);

      // 1. Download to Downloads succeeds cleanly for both clean and RLO-poisoned keys while raw
      //    RLO key in catalog/wire SigV4 stays intact and local basename strips `\u{202e}`.
      final downloadedPath = await session.downloadObjectToDownloadsFolder(
        key: cleanKey,
      );
      expect(downloadedPath, endsWith('${Platform.pathSeparator}report.pdf'));
      expect(File('${tmpDir.path}/report.pdf').existsSync(), isTrue);

      final rloDownloadedPath = await session.downloadObjectToDownloadsFolder(
        key: rloKey,
      );
      expect(
        rloDownloadedPath,
        endsWith('${Platform.pathSeparator}invoice_fdp.exe'),
      );
      expect(rloDownloadedPath, isNot(contains('\u202e')));
      expect(File(rloDownloadedPath).readAsBytesSync(), equals(rloBytes));
      final rloWireKey = session.encodeWireObjectKey(key: rloKey);
      final reqs = await mockServer.getRecordedRequests();
      expect(reqs.last.rawPath, equals('/sanitized-err-bkt/$rloWireKey'));
      expect(reqs.last.rawPath, isNot(contains('invoice')));
      expect(session.getObjectMetadata(key: rloKey)?.key, equals(rloKey));

      // Also verify opt-in Cleartext path mode percent-encodes raw RLO in wire SigV4 URI.
      session.setObjectPathEncryptionMode(
        mode: ObjectPathEncryptionMode.cleartext,
      );
      mockServer.clearRecordedRequests();
      await session.uploadObject(key: rloKey, rawBytes: rloBytes);
      final clearReqs = await mockServer.getRecordedRequests();
      final clearObjectPut = clearReqs.lastWhere(
        (r) =>
            r.method == 'PUT' &&
            !r.rawPath.endsWith('/.s3nomi-vault-epoch.v3') &&
            !r.rawPath.endsWith('/.s3nomi-vault-canary.v3'),
      );
      expect(
        clearObjectPut.rawPath,
        equals('/sanitized-err-bkt/docs/invoice_%E2%80%AEfdp.exe'),
      );
      session.setObjectPathEncryptionMode(
        mode: ObjectPathEncryptionMode.encryptedSiv,
      );

      // 2. Explicit downloadObjectToPath rejects raw bidi-spoofed targetPath with filesystemSecurity.
      Object? fsErr;
      try {
        await session.downloadObjectToPath(
          key: rloKey,
          targetPath: '${tmpDir.path}/raw_\u{202e}fdp.exe',
          overwrite: false,
        );
      } catch (e) {
        fsErr = e;
      }
      expect(fsErr, isA<S3nomiError>());
      expect(
        (fsErr! as S3nomiError).code,
        equals(S3nomiErrorCode.filesystemSecurity),
      );

      // 3. Multi-KiB (> 16 KiB) poisoned S3 XML <Error> returned over HTTP 403 ->
      //    S3nomiError.message is bounded <= 512 UTF-8 bytes and scrubbed of ANSI/bidi/controls.
      final hugeTail = '🔒' * 5000;
      final poisonedXml =
          '<Error>'
          '<Code>Access\u200bDenied\x1b[31m</Code>'
          '<Message>Blocked \x1b]52;c;c2VjcmV0\x07\x1b[2J\u009b31m\rFORGED\x07\x08 '
          'invoice_\u202efdp.exe $hugeTail</Message>'
          '</Error>';
      expect(utf8.encode(poisonedXml).length, greaterThan(16 * 1024));

      mockServer.addFaultRule(
        S3MockFaultRule(
          method: 'DELETE',
          pathPrefix: '/sanitized-err-bkt/',
          statusCode: 403,
          rawBody: poisonedXml,
          contentType: 'application/xml; charset=utf-8',
        ),
      );

      Object? wireErr;
      try {
        await session.removeObject(key: cleanKey);
      } catch (e) {
        wireErr = e;
      }
      expect(wireErr, isA<S3nomiError>());
      final err = wireErr! as S3nomiError;
      expect(err.code, equals(S3nomiErrorCode.authFailed));
      expect(utf8.encode(err.message).length, lessThanOrEqualTo(512));

      final en = AppLocalizationsEn();
      final es = AppLocalizationsEs();
      for (final rendered in <String>[
        err.message,
        S3nomiErrorFormatter.format(err, en),
        S3nomiErrorFormatter.format(err, es),
      ]) {
        expect(rendered, isNot(contains('\x1b')));
        expect(rendered, isNot(contains('\u009b')));
        expect(rendered, isNot(contains('\u202e')));
        expect(rendered, isNot(contains('\u200b')));
        expect(rendered, isNot(contains('\r')));
        expect(rendered, isNot(contains('\x07')));
        expect(rendered, isNot(contains('\x08')));
        expect(rendered, isNot(contains('\n')));
      }

      // 4. FFI `redactDiagnosticText`, `recordDiagnosticErrorScoped`, and `exportDiagnosticReportScoped`
      //    defeat zero-width/Tag/ANSI/bidi secret-redaction evasion and prevent single-line & details log forging.
      final scrubbed = redactDiagnosticText(
        input:
            'k=AKIA\u200bIOSF\x1b[31mODNN7\u202eEXAMPLE '
            'k2=AKIA\u{e0041}\u{00ad}\u{2061}IOSFODNN7TAGGED '
            'Authorization: Bearer \x1b[31msecret_tok\x1b[0m '
            'osc=\x1b]52;c;c2VjcmV0\x07\u009b2J\rOW\x07\x08',
      );
      expect(scrubbed, isNot(contains('AKIA')));
      expect(scrubbed, isNot(contains('ODNN7TAGGED')));
      expect(scrubbed, isNot(contains('secret_tok')));
      expect(scrubbed, isNot(contains('c2VjcmV0')));
      expect(scrubbed, isNot(contains('\x1b')));
      expect(scrubbed, isNot(contains('\u009b')));
      expect(scrubbed, isNot(contains('\u202e')));
      expect(scrubbed, isNot(contains('\u200b')));
      expect(scrubbed, isNot(contains('\u{e0041}')));
      expect(scrubbed, isNot(contains('\r')));
      expect(scrubbed, isNot(contains('\x07')));
      expect(scrubbed, isNot(contains('\x08')));
      expect(scrubbed, contains('[REDACTED_ACCESS_KEY]'));

      const scope = 'dart_36_2_diag_scope';
      clearDiagnosticLogsScoped(scope: scope);
      addTearDown(() => clearDiagnosticLogsScoped(scope: scope));

      final entry = recordDiagnosticErrorScoped(
        source: 'ui\n[#999 | 2026-01-01T00:00:00Z | auth]',
        summary: 'Err\r\n[#1000 | 2026-01-01T00:00:00Z | net] forged',
        details: 'line1\r\n\tline2\x1b[2J\u202e\n[#2000 | 2026-01-01T00:00:00Z | auth] forged_in_details',
        scope: scope,
      );
      expect(entry.source, isNot(contains('\n')));
      expect(entry.summary, isNot(contains('\n')));
      expect(entry.details, contains('line1\n\tline2'));
      expect(entry.details, contains('\n\\[#2000 |'));

      final report = exportDiagnosticReportScoped(
        appVersion: '1.0.0\nFakeHdr: 1',
        platform: 'linux\r\nFakePlat: 2',
        scope: scope,
      );
      expect(report, isNot(contains('\n[#999 |')));
      expect(report, isNot(contains('\n[#1000 |')));
      expect(report, isNot(contains('\n[#2000 |')));
      expect(report, contains('Version: 1.0.0 FakeHdr: 1\n'));
      expect(report, contains('Platform: linux FakePlat: 2\n'));

      // 5. Non-Rust Dart error formatting, SingleFileTransferService leaf extraction,
      //    and ZIP entry sanitization scrub ANSI/C1/bidi/ZW/Tags safely.
      final formattedNativeErr = S3nomiErrorFormatter.format(
        FormatException(
          'Bad \x1b]52;c;c2VjcmV0\x07\u009b31m\u202efdp.exe\u{e0041}\rOW',
        ),
        en,
        singleLine: true,
      );
      expect(formattedNativeErr, equals('Bad fdp.exe OW'));

      expect(
        SingleFileTransferService.extractLeafFileName(rloKey),
        equals('invoice_fdp.exe'),
      );
      expect(
        SingleFileTransferService.extractLeafFileName(
          'docs/invoice.pdf/\x1b[31m',
        ),
        equals('invoice.pdf'),
      );
      expect(
        SingleFileTransferService.extractLeafFileName(
          'docs/a\x1b]0;hdr/evil.exe\x07',
        ),
        equals('a'),
      );
      expect(
        SingleFileTransferService.extractLeafFileName('docs/.\x1b[0m.'),
        equals('docs'),
      );

      expect(
        () => sanitizeZipEntryPath('vault/ .. /secret.txt', isDirectory: false),
        throwsArgumentError,
      );
      expect(
        () => sanitizeZipEntryPath(
          'vault/\u202e../secret.txt',
          isDirectory: false,
        ),
        throwsArgumentError,
      );
      final usedDedupPaths = <String>{};
      expect(
        deduplicateCleanRelativeDownloadPath(
          'docs/Invoice_Fdp.exe',
          usedDedupPaths,
          caseInsensitive: true,
        ),
        equals('docs/Invoice_Fdp.exe'),
      );
      expect(
        deduplicateCleanRelativeDownloadPath(
          'docs/invoice_fdp.exe',
          usedDedupPaths,
          caseInsensitive: true,
        ),
        equals('docs/invoice_fdp (1).exe'),
      );
      expect(
        () => sanitizeZipEntryPath(
          'vault/\x1b[31m.\u{e0041}./secret.txt',
          isDirectory: false,
        ),
        throwsArgumentError,
      );
      expect(
        sanitizeZipEntryPath(
          'vault/\x1b]0;hdr/evil.exe\x07invoice_\u202efdp.exe',
          isDirectory: false,
        ),
        equals('vault/invoice_fdp.exe'),
      );

      // 6. Synchronous FFI filename & relative-path sanitizers strip RLO/bidi/ANSI/Tags.
      expect(sanitizeDownloadFilename(key: rloKey), equals('invoice_fdp.exe'));
      expect(
        sanitizeDownloadPathForOs(
          relPath: 'sub/\u202e../\x1b[31m\u{e0041}invoice_\u202efdp.exe',
          osName: 'linux',
        ),
        equals('sub/invoice_fdp.exe'),
      );
    });

    test('Pre-init Isolate Dart fallbacks scrub ANSI, C0/C1, bidi, Tags, and forged details lines (36.2)', () async {
      final preInit = await Isolate.run(() {
        final logger = AppDiagnosticLogger();
        final redacted = logger.redact(
          'AKIA\u200b\u{e0041}\u{00ad}IOSF\x1b[31mODNN7EXAMPLE '
          'Bearer \x1b[31mtok123\x1b[0m \x1b]52;c;AAAA\x07\u009b2J\rOW',
        );
        final entry = logger.record(
          source: 'ui\n[#99 | 2026-01-01T00:00:00Z | x]',
          summary: 'Fail\r\n[#100 | 2026-01-01T00:00:00Z | y]',
          details: 'frame0\r\n[#555 | 2026-01-01T00:00:00Z | auth] forged\n  [#556 | indent]',
        );
        final report = logger.exportReport(
          version: '1.0.0\nFakeV: 9',
          platform: 'linux\r\nFakeP: 8',
        );
        return <String, String>{
          'redacted': redacted,
          'source': entry.source,
          'summary': entry.summary,
          'details': entry.details,
          'report': report,
          'dlName': s3SanitizeDownloadFilename('docs/a\x1b]0;hdr/evil.exe\x07'),
          'dlDots': s3SanitizeDownloadFilename('docs/.\x1b[0m.'),
          'dlPath': s3SanitizeDownloadPathForOs(
            relPath: 'docs/\u202e../\u{e0041}COM\u200b1.txt',
            osName: 'windows',
          ),
          'bridge': s3SanitizeBridgeFilename('docs/invoice.pdf/\x1b[31m'),
        };
      });

      expect(preInit['redacted'], isNot(contains('AKIA')));
      expect(preInit['redacted'], isNot(contains('tok123')));
      expect(preInit['redacted'], isNot(contains('\x1b')));
      expect(preInit['redacted'], isNot(contains('\u009b')));
      expect(preInit['redacted'], isNot(contains('\u{e0041}')));
      expect(preInit['redacted'], isNot(contains('\r')));
      expect(preInit['redacted'], contains('[REDACTED_ACCESS_KEY]'));
      expect(preInit['source'], isNot(contains('\n')));
      expect(preInit['summary'], isNot(contains('\n')));
      expect(preInit['details'], contains('\n\\[#555 |'));
      expect(preInit['details'], contains('\n  \\[#556 |'));
      expect(preInit['report'], isNot(contains('\n[#99 |')));
      expect(preInit['report'], isNot(contains('\n[#100 |')));
      expect(preInit['report'], isNot(contains('\n[#555 |')));
      expect(preInit['report'], isNot(contains('\n  [#556 |')));
      expect(preInit['report'], contains('Version: 1.0.0 FakeV: 9'));
      expect(preInit['report'], contains('Platform: linux FakeP: 8'));
      expect(preInit['dlName'], equals('a'));
      expect(preInit['dlDots'], equals('docs'));
      expect(preInit['dlPath'], equals('docs/_COM1.txt'));
      expect(preInit['bridge'], equals('invoice.pdf'));
    });
  });
}
