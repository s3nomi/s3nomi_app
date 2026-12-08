import 'dart:isolate';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/folder_transfer_workers_io.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';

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

    test('All 28 S3nomiErrorCode variants localize cleanly across all 6 supported languages without wrapper leakage', () {
      expect(S3nomiErrorCode.values.length, equals(28));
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
      'Spanish ConnectionView evicts stale OS Keychain vault key via S3nomiErrorCode without English string matching',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 1200);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final prefs = InMemoryPreferencesBackend();
        final keychain = InMemoryKeychainBackend(isSupported: true);
        final persistence = AppPersistenceService(
          prefs: prefs,
          keychain: keychain,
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

        // 2. Seed a session + OS Keychain with a stale pre-derived key (0x33 != 0x11).
        final session = S3NomiSession.withDerivedKey(
          config: baseCfg,
          derivedKey: U8Array32(Uint8List.fromList(List<int>.filled(32, 0x33))),
        );
        addTearDown(session.dispose);

        await tester.runAsync(
          () => persistence.persistConnectionSuccess(
            session: session,
            rememberCredentials: true,
            rememberVaultKey: true,
          ),
        );
        expect(
          await tester.runAsync(
            () => keychain.readSecret(
              AppPersistenceService.keychainAccountVaultDerivedKey,
            ),
          ),
          isNotNull,
        );
        expect(session.hasCachedVaultKey(), isTrue);

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('es'),
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            home: Scaffold(
              body: ConnectionView(session: session, onConnected: () {}),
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

        // Stale OS Keychain vault key must be evicted via S3nomiErrorCode.vaultPassphraseMismatch,
        // and the Spanish localized summary must be rendered in the status banner!
        expect(
          await tester.runAsync(
            () => keychain.readSecret(
              AppPersistenceService.keychainAccountVaultDerivedKey,
            ),
          ),
          isNull,
        );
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
    });
  });
}
