import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/apple_storage_bridge.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

Future<void> _expandAdvancedManualEntry(WidgetTester tester) async {
  if (find.byKey(AppKeys.btnConnect).evaluate().isEmpty) {
    await tester.ensureVisible(
      find.byKey(AppKeys.connectionTabAdvanced),
    );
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

  tearDown(() {
    AppPersistenceService.debugSetInstance(null);
  });

  group('Connection Profile, Wipe-Only Legacy Keychain Scrubber, Postures & Epoch Persistence', () {
    test('SharedPreferences persists non-sensitive preferences & posture, rejects tampered values, scrubs legacy keychain, and never writes secrets', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{
        AppPersistenceService.prefKeyRememberCredentials: true,
        AppPersistenceService.prefKeyRememberVaultKey: true,
      });
      final keychain = InMemoryKeychainBackend(
        initialLegacySecrets: <String, String>{
          AppPersistenceService.keychainAccountS3Credentials:
              '{"accessKey":"LEGACY_AK","secretKey":"LEGACY_SK"}',
          AppPersistenceService.keychainAccountVaultDerivedKey:
              '{"derivedKeyHex":"${'a' * 64}"}',
        },
      );
      final service = AppPersistenceService(
        prefs: SharedPreferencesBackend(),
        keychain: keychain,
        forceWebMode: false,
      );

      expect(service.isOsKeychainSupported(), isFalse);
      expect(service.isLegacyKeychainScrubberSupported(), isTrue);

      final s1 = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'tenant-alpha',
          bucket: 'vault_primary',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'Correct-Horse-Battery-Staple!2026',
        ),
      );
      addTearDown(s1.dispose);

      final firstStartSnap = await service.loadSnapshot();
      expect(
        firstStartSnap.languagePreference,
        equals(AppLanguagePreference.system),
      );
      expect(firstStartSnap.rememberCredentials, isFalse);
      expect(firstStartSnap.rememberVaultKey, isFalse);
      expect(
        firstStartSnap.vaultUnlockPosture,
        equals(VaultUnlockPosture.ephemeralRamOnly),
      );

      s1.setDesignSystem(system: AppDesignSystem.fluent);
      s1.setThemeMode(mode: AppThemeMode.dark);
      s1.setColorPreset(preset: AppColorPreset.forestEmerald);
      s1.setScreenLayoutPreference(
        pref: AppScreenLayoutPreference.desktopTablet,
      );
      s1.setLanguagePreference(preference: AppLanguagePreference.ar);
      s1.setFastMode(enabled: false);
      s1.setUnlockPosture(posture: VaultUnlockPosture.coldKitOrGuardian);

      final status = await s1.verifyAndConnect();
      expect(status.isConnected, isTrue);
      expect(s1.isGatewaySessionActive(), isTrue);

      await service.persistConnectionSuccess(
        session: s1,
        rememberCredentials: true,
        rememberVaultKey: true,
      );

      // Verify zero secrets ever touch SharedPreferences and legacy keychain was scrubbed!
      final rawPrefs = await SharedPreferences.getInstance();
      for (final key in rawPrefs.getKeys()) {
        final val = '${rawPrefs.get(key)}';
        expect(val, isNot(contains('AKIA_MOCK_TEST')));
        expect(val, isNot(contains('SECRET_MOCK_TEST_KEY')));
        expect(val, isNot(contains('Correct-Horse-Battery-Staple')));
      }
      expect(keychain.debugSecrets, isEmpty);
      expect(
        rawPrefs.getBool(AppPersistenceService.prefKeyRememberCredentials),
        isFalse,
      );
      expect(
        rawPrefs.getBool(AppPersistenceService.prefKeyRememberVaultKey),
        isFalse,
      );

      // Simulate cold application restart into a brand-new S3NomiSession
      final s2 = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(s2.dispose);
      final restored = await service.restoreIntoSession(s2);
      expect(restored.rememberCredentials, isFalse);
      expect(restored.rememberVaultKey, isFalse);
      expect(
        restored.vaultUnlockPosture,
        equals(VaultUnlockPosture.coldKitOrGuardian),
      );
      expect(s2.getDesignSystem(), equals(AppDesignSystem.fluent));
      expect(s2.getThemeMode(), equals(AppThemeMode.dark));
      expect(s2.getColorPreset(), equals(AppColorPreset.forestEmerald));
      expect(
        s2.getScreenLayoutPreference(),
        equals(AppScreenLayoutPreference.desktopTablet),
      );
      expect(s2.getLanguagePreference(), equals(AppLanguagePreference.ar));
      expect(s2.isFastMode(), isFalse);
      expect(
        s2.getUnlockPosture(),
        equals(VaultUnlockPosture.coldKitOrGuardian),
      );

      final cfg2 = s2.getConfig();
      expect(cfg2.endpoint, equals(mockServer.endpoint));
      expect(cfg2.tenant, equals('tenant-alpha'));
      expect(cfg2.bucket, equals('vault_primary'));
      // Zero OS Keychain secret hydration on restart:
      expect(cfg2.accessKey, isEmpty);
      expect(cfg2.secretKey, isEmpty);
      expect(cfg2.passphrase, isEmpty);
      expect(s2.hasVaultKey(), isFalse);
      expect(s2.isGatewaySessionActive(), isFalse);

      // Tamper SharedPreferences with SSRF metadata IP, reserved tenant, and traversal bucket -> rejected safely
      await rawPrefs.setString(
        AppPersistenceService.prefKeyEndpoint,
        'http://169.254.169.254',
      );
      await rawPrefs.setString(
        AppPersistenceService.prefKeyTenant,
        '__system__',
      );
      await rawPrefs.setString(
        AppPersistenceService.prefKeyBucket,
        '../escape',
      );
      await rawPrefs.setString(
        AppPersistenceService.prefKeyLanguage,
        'klingon-invalid',
      );

      final s3 = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(s3.dispose);
      await service.restoreIntoSession(s3);
      expect(s3.getLanguagePreference(), equals(AppLanguagePreference.system));
      expect(
        s3.getConfig().endpoint,
        equals(ConnectionConfig.defaultConfig().endpoint),
      );
      expect(s3.getConfig().tenant, isEmpty);
      expect(s3.getConfig().bucket, isEmpty);
      expect(s3.hasVaultKey(), isFalse);

      // Tamper SharedPreferences with cleartext non-loopback HTTP endpoint -> falls back to loopback default
      await rawPrefs.setString(
        AppPersistenceService.prefKeyEndpoint,
        'http://192.168.1.50:9120',
      );
      final s4 = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(s4.dispose);
      await service.restoreIntoSession(s4);
      expect(
        s4.getConfig().endpoint,
        equals(ConnectionConfig.defaultConfig().endpoint),
      );
      expect(s4.getConfig().accessKey, isEmpty);
      expect(s4.getConfig().secretKey, isEmpty);
    });

    test('Web mode forbids OS keychain secrets by default and enforces explicit opt-in S3PFv3 ciphertext for Posture 2', () async {
      final prefs = InMemoryPreferencesBackend();
      final keychain = InMemoryKeychainBackend(isSupported: true);
      final webService = AppPersistenceService(
        prefs: prefs,
        keychain: keychain,
        forceWebMode: true,
      );

      expect(webService.isOsKeychainSupported(), isFalse);
      expect(webService.isLegacyKeychainScrubberSupported(), isFalse);
      expect(webService.isWebEnvironment, isTrue);

      final s1 = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'web-tenant',
          bucket: 'web-bucket',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'WebVaultPassphrase!2026',
        ),
      );
      addTearDown(s1.dispose);
      s1.setThemeMode(mode: AppThemeMode.dark);
      await s1.verifyAndConnect();

      await webService.persistConnectionSuccess(
        session: s1,
        rememberCredentials: true,
        rememberVaultKey: true,
      );

      // Non-sensitive preferences ARE saved on Web, but ZERO secrets touch prefs or keychain!
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyEndpoint],
        equals(mockServer.endpoint),
      );
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyTenant],
        equals('web-tenant'),
      );
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyBucket],
        equals('web-bucket'),
      );
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyThemeMode],
        equals('dark'),
      );
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyRememberCredentials],
        isFalse,
      );
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyRememberVaultKey],
        isFalse,
      );
      expect(
        prefs.debugEntries.containsKey(
          AppPersistenceService.prefKeyWebOptInSealedProfileB64,
        ),
        isFalse,
      );
      expect(keychain.debugSecrets, isEmpty);

      // Explicit opt-in consent is required before saving S3PFv3 profile ciphertext on Web.
      final sealed = await s1.sealSessionToProfileBytes(
        localPassphrase: 'Strong Web Local Passphrase! 2026',
        allowLowEntropyTabletPin: false,
      );
      addTearDown(() => sealed.fillRange(0, sealed.length, 0));

      await expectLater(
        () => webService.saveWebOptInSealedProfileBytes(sealed),
        throwsStateError,
      );

      await webService.setWebSealedProfileConsent(true);
      await expectLater(
        () => webService.saveWebOptInSealedProfileBytes(
          Uint8List.fromList(utf8.encode('cleartext-json-not-sealed')),
        ),
        throwsArgumentError,
      );

      await webService.saveWebOptInSealedProfileBytes(sealed);
      expect(await webService.hasWebOptInSealedProfile(), isTrue);
      final loaded = await webService.loadWebOptInSealedProfileBytes();
      expect(loaded, isNotNull);
      expect(loaded, equals(sealed));
      loaded!.fillRange(0, loaded.length, 0);

      // wipeSealedLocalProfile scrubs both Web ciphertext and consent flag.
      expect(await webService.wipeSealedLocalProfile(), isTrue);
      expect(await webService.hasWebOptInSealedProfile(), isFalse);
      expect(
        prefs.debugEntries.containsKey(
          AppPersistenceService.prefKeyWebOptInSealedProfileB64,
        ),
        isFalse,
      );
      expect(
        prefs.debugEntries[AppPersistenceService
            .prefKeyWebSealedProfileConsent],
        isFalse,
      );
    });

    test('Native Apple Keychain & Android Keystore MethodChannel bridges are wipe-only scrubbers', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final appleStore = <String, String>{'s3_credentials_v1': '{"ak":"1"}'};
      final androidStore = <String, String>{
        'vault_derived_key_v1': '{"k":"hex"}',
      };
      final appleCalls = <String>[];
      final androidCalls = <String>[];

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AppleStorageBridge.channel, (
            MethodCall call,
          ) async {
            appleCalls.add(call.method);
            final args = (call.arguments as Map?) ?? const {};
            if (call.method == 'keychainDelete') {
              return appleStore.remove(args['account'] as String) != null;
            }
            return null;
          });
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AndroidSafBridge.channel, (
            MethodCall call,
          ) async {
            androidCalls.add(call.method);
            final args = (call.arguments as Map?) ?? const {};
            if (call.method == 'keystoreDelete') {
              return androidStore.remove(args['account'] as String) != null;
            }
            return null;
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AppleStorageBridge.channel, null);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AndroidSafBridge.channel, null);
      });

      await expectLater(
        () => AppleStorageBridge.keychainWrite(
          account: 's3_credentials_v1',
          value: '{"ak":"1"}',
        ),
        throwsUnsupportedError,
      );
      expect(appleStore, isEmpty);
      appleStore['s3_credentials_v1'] = 'stale';
      expect(
        await AppleStorageBridge.keychainRead(account: 's3_credentials_v1'),
        isNull,
      );
      expect(appleStore, isEmpty);
      expect(
        await AppleStorageBridge.keychainDelete(account: 's3_credentials_v1'),
        isFalse,
      );
      expect(appleCalls, everyElement(equals('keychainDelete')));

      await expectLater(
        () => AndroidSafBridge.keystoreWrite(
          account: 'vault_derived_key_v1',
          value: '{"k":"hex"}',
        ),
        throwsUnsupportedError,
      );
      expect(androidStore, isEmpty);
      androidStore['vault_derived_key_v1'] = 'stale';
      expect(
        await AndroidSafBridge.keystoreRead(account: 'vault_derived_key_v1'),
        isNull,
      );
      expect(androidStore, isEmpty);
      expect(
        await AndroidSafBridge.keystoreDelete(account: 'vault_derived_key_v1'),
        isFalse,
      );
      expect(androidCalls, everyElement(equals('keystoreDelete')));
    });

    testWidgets(
      'E2E UI: Startup post-first-frame scrub wipes legacy keychain, Zero OS Keychain card renders, Lock Vault from Settings, and Forget Credentials clears RAM',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final prefs = InMemoryPreferencesBackend();
        final keychain = InMemoryKeychainBackend(
          initialLegacySecrets: <String, String>{
            AppPersistenceService.keychainAccountS3Credentials:
                '{"endpoint":"${mockServer.endpoint}","accessKey":"AKIA_OLD","secretKey":"SK_OLD"}',
            AppPersistenceService.keychainAccountVaultDerivedKey:
                '{"endpoint":"${mockServer.endpoint}","tenant":"test-tenant","derivedKeyHex":"${'a' * 64}"}',
          },
        );
        final service = AppPersistenceService(
          prefs: prefs,
          keychain: keychain,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(service);

        final session1 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(session1.dispose);

        await tester.pumpWidget(S3nomiApp(session: session1));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
          // Simulate main() post-first-frame scrub invocation
          await service.scrubLegacyKeychainSecrets();
        });
        await tester.pumpAndSettleAsync();

        // Legacy keychain entries wiped without importing secrets into session1!
        expect(keychain.debugSecrets, isEmpty);
        expect(session1.getConfig().accessKey, isEmpty);
        expect(session1.getConfig().secretKey, isEmpty);
        expect(session1.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.noticeKeychainUnavailable), findsOneWidget);
        expect(find.byKey(AppKeys.switchRememberCredentials), findsNothing);
        expect(find.byKey(AppKeys.switchRememberVaultKey), findsNothing);

        // 29.30: Devnet Active badge must NOT appear before connecting
        expect(find.textContaining('Devnet Active'), findsNothing);

        await _expandAdvancedManualEntry(tester);
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'test-tenant');
        await tester.enterText(find.byKey(AppKeys.inputBucket), 'test-bucket');
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MOCK_TEST',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'WRONG_SECRET',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'VaultMasterPass!2026',
        );
        await tester.pumpAndSettleAsync();

        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.runAsync(() async {
          await tester.tap(connectBtn);
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.textContaining('Devnet Active'), findsNothing);

        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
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
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();

        final confirmInput = find.byKey(AppKeys.inputConfirmPassphrase);
        expect(confirmInput, findsOneWidget);
        await tester.enterText(confirmInput, 'VaultMasterPass!2026');
        await tester.pumpAndSettleAsync();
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
        expect(find.textContaining('Devnet Active'), findsOneWidget);
        expect(keychain.debugSecrets, isEmpty);

        // Open Settings, switch theme to Dark & toggle default upload durability mode, verify persisted
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.themeModeDark));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.settingsCategoryStorage));
        await tester.tap(find.byKey(AppKeys.settingsCategoryStorage));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.settingsFastModeToggle));
        await tester.tap(find.byKey(AppKeys.settingsFastModeToggle));
        await tester.pumpAndSettleAsync();
        expect(
          prefs.debugEntries[AppPersistenceService.prefKeyThemeMode],
          equals('dark'),
        );
        expect(
          prefs.debugEntries[AppPersistenceService.prefKeyFastMode],
          isFalse,
        );

        // Click "Lock Vault" inside Settings -> zeroizes vault key in RAM and returns to ConnectionView!
        await tester.ensureVisible(find.byKey(AppKeys.settingsCategorySecurity));
        await tester.tap(find.byKey(AppKeys.settingsCategorySecurity));
        await tester.pumpAndSettleAsync();
        final settingsLockBtn = find.byKey(AppKeys.btnSettingsLockVault);
        await tester.ensureVisible(settingsLockBtn);
        expect(
          tester.getSize(settingsLockBtn).height,
          greaterThanOrEqualTo(48.0),
        );
        await tester.tap(settingsLockBtn);
        await tester.pumpAndSettleAsync();

        expect(session1.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.textContaining('Devnet Active'), findsNothing);
        expect(find.text('Weak Passphrase'), findsOneWidget);

        // Click "Forget Credentials" on ConnectionView -> wipes S3 keys in memory and TextEditingControllers!
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        final forgetBtn = find.byKey(AppKeys.btnForgetCredentials);
        await tester.ensureVisible(forgetBtn);
        expect(tester.getSize(forgetBtn).height, greaterThanOrEqualTo(48.0));
        await tester.tap(forgetBtn);
        await tester.pumpAndSettleAsync();

        expect(keychain.debugSecrets, isEmpty);
        expect(session1.getConfig().accessKey, isEmpty);
        expect(session1.getConfig().secretKey, isEmpty);
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputAccessKey))
              .controller
              ?.text,
          isEmpty,
        );
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputSecretKey))
              .controller
              ?.text,
          isEmpty,
        );

        // Restart into a brand-new session: non-sensitive prefs restored, zero secret keys restored.
        final session2 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(session2.dispose);
        await tester.runAsync(() => service.restoreIntoSession(session2));
        expect(session2.getThemeMode(), equals(AppThemeMode.dark));
        expect(session2.isFastMode(), isFalse);
        expect(session2.getConfig().accessKey, isEmpty);
        expect(session2.getConfig().secretKey, isEmpty);
        expect(session2.hasVaultKey(), isFalse);
      },
    );

    test('restorePreferencesIntoSession is non-blocking, scrubLegacyKeychainSecrets enforces bounded timeout & error fallback, and SECURITY_EPOCH detects downgrades', () async {
      final prefs = InMemoryPreferencesBackend();
      await prefs.setString(
        AppPersistenceService.prefKeyEndpoint,
        mockServer.endpoint,
      );
      await prefs.setString(
        AppPersistenceService.prefKeyTenant,
        'stalled-tenant',
      );
      await prefs.setString(
        AppPersistenceService.prefKeyBucket,
        'stalled-bucket',
      );
      await prefs.setString(
        AppPersistenceService.prefKeyThemeMode,
        AppThemeMode.dark.name,
      );
      await prefs.setString(
        AppPersistenceService.prefKeyDesignSystem,
        AppDesignSystem.cupertino.name,
      );
      await prefs.setString(
        AppPersistenceService.prefKeyLanguage,
        AppLanguagePreference.es.name,
      );
      await prefs.setString(
        AppPersistenceService.prefKeyVaultUnlockPosture,
        VaultUnlockPosture.sealedLocalProfile.name,
      );
      await prefs.setBool(
        AppPersistenceService.prefKeyRememberCredentials,
        true,
      );
      await prefs.setBool(AppPersistenceService.prefKeyRememberVaultKey, true);

      final stalledKeychain = _StalledOrFailingKeychainBackend(
        stallForever: true,
      );
      final stalledService = AppPersistenceService(
        prefs: prefs,
        keychain: stalledKeychain,
        forceWebMode: false,
      );

      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);

      // Phase 1: fast non-sensitive prefs restore MUST NOT invoke Keychain reads/deletes at all
      // and MUST NOT prematurely bump maxSeenSecurityEpoch before a profile is sealed/unlocked.
      final snap = await stalledService.restorePreferencesIntoSession(session);
      expect(stalledKeychain.readCalls, equals(0));
      expect(stalledKeychain.deleteCalls, equals(0));
      expect(snap.maxSeenSecurityEpoch, isNull);
      expect(await stalledService.getPersistedMinAllowedUnlockEpoch(), isNull);
      expect(
        await stalledService.getEffectiveMinSecurityEpoch(),
        equals(getCompiledSecurityEpoch()),
      );
      expect(snap.rememberCredentials, isFalse);
      expect(snap.rememberVaultKey, isFalse);
      expect(
        snap.vaultUnlockPosture,
        equals(VaultUnlockPosture.sealedLocalProfile),
      );
      expect(
        session.getUnlockPosture(),
        equals(VaultUnlockPosture.sealedLocalProfile),
      );
      expect(session.getThemeMode(), equals(AppThemeMode.dark));
      expect(session.getDesignSystem(), equals(AppDesignSystem.cupertino));
      expect(session.getLanguagePreference(), equals(AppLanguagePreference.es));
      expect(session.getConfig().accessKey, isEmpty);
      expect(session.getConfig().secretKey, isEmpty);

      // Phase 2: stalled D-Bus keychain scrubber hits bounded timeout cleanly without hanging or throwing.
      final timedOutCount = await stalledService.scrubLegacyKeychainSecrets(
        timeout: const Duration(milliseconds: 60),
      );
      expect(timedOutCount, equals(0));
      expect(stalledKeychain.deleteCalls, equals(1));
      expect(stalledService.isScrubbingLegacyKeychain, isFalse);
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyRememberCredentials],
        isFalse,
      );
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyRememberVaultKey],
        isFalse,
      );

      // Error path: scrubber throwing PlatformException degrades cleanly without crashing.
      final failingKeychain = _StalledOrFailingKeychainBackend(
        throwError: PlatformException(code: 'DBUS_ERR', message: 'locked'),
      );
      final failingService = AppPersistenceService(
        prefs: prefs,
        keychain: failingKeychain,
        forceWebMode: false,
      );
      final errCount = await failingService.scrubLegacyKeychainSecrets(
        timeout: const Duration(seconds: 1),
      );
      expect(errCount, equals(0));
      expect(failingService.isScrubbingLegacyKeychain, isFalse);

      // Success path: delayed scrubber wipes both legacy accounts and clears progress notifier.
      final delayedCompleter = Completer<bool>();
      final deletedAccounts = <String>[];
      final delayedKeychain = _ControllableScrubKeychainBackend(
        onDelete: (account) {
          deletedAccounts.add(account);
          if (account == AppPersistenceService.keychainAccountS3Credentials) {
            return delayedCompleter.future;
          }
          return Future<bool>.value(true);
        },
      );
      final delayedService = AppPersistenceService(
        prefs: prefs,
        keychain: delayedKeychain,
        forceWebMode: false,
      );
      final scrubFuture = delayedService.scrubLegacyKeychainSecrets(
        timeout: const Duration(seconds: 2),
      );
      await Future<void>.delayed(Duration.zero);
      expect(delayedService.isScrubbingLegacyKeychain, isTrue);
      delayedCompleter.complete(true);
      final wiped = await scrubFuture;
      expect(wiped, equals(2));
      expect(delayedService.isScrubbingLegacyKeychain, isFalse);
      expect(
        deletedAccounts,
        equals(<String>[
          AppPersistenceService.keychainAccountS3Credentials,
          AppPersistenceService.keychainAccountVaultDerivedKey,
        ]),
      );

      // Monotonic SECURITY_EPOCH: persisted epoch <= compiledEpoch is NOT bumped on startup
      // so unmigrated profiles can still unlock and migrate first; persisted > compiled detects downgrade.
      final compiledEpoch = getCompiledSecurityEpoch();
      await prefs.setString(
        AppPersistenceService.prefKeyMaxSeenSecurityEpoch,
        '1',
      );
      final preUpgradeSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(preUpgradeSession.dispose);
      final preUpgradeSnap = await delayedService.restorePreferencesIntoSession(
        preUpgradeSession,
      );
      expect(preUpgradeSnap.securityEpochDowngradeDetected, isFalse);
      expect(preUpgradeSnap.maxSeenSecurityEpoch, equals(1));
      expect(
        await delayedService.getPersistedMinAllowedUnlockEpoch(),
        equals(1),
      );
      expect(
        await delayedService.getEffectiveMinSecurityEpoch(),
        equals(compiledEpoch),
      );

      final futureEpoch = compiledEpoch + 5;
      await prefs.setString(
        AppPersistenceService.prefKeyMaxSeenSecurityEpoch,
        futureEpoch.toString(),
      );
      await prefs.setBool(
        AppPersistenceService.prefKeySecurityEpochDowngradeDetected,
        false,
      );
      final downgradeSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(downgradeSession.dispose);
      final downgradeSnap = await delayedService.restorePreferencesIntoSession(
        downgradeSession,
      );
      expect(downgradeSnap.securityEpochDowngradeDetected, isTrue);
      expect(downgradeSnap.maxSeenSecurityEpoch, equals(futureEpoch));
      expect(
        await delayedService.getPersistedMinAllowedUnlockEpoch(),
        equals(futureEpoch),
      );
      expect(
        await delayedService.getEffectiveMinSecurityEpoch(),
        equals(futureEpoch),
      );
    });
  });
}

class _StalledOrFailingKeychainBackend implements KeychainBackend {
  final bool stallForever;
  final Object? throwError;
  int readCalls = 0;
  int deleteCalls = 0;

  _StalledOrFailingKeychainBackend({
    this.stallForever = false,
    this.throwError,
  });

  @override
  bool get isSupported => false;

  @override
  bool get isScrubberSupported => true;

  @override
  Future<String?> readSecret(String account) async {
    readCalls++;
    return null;
  }

  @override
  Future<void> writeSecret(String account, String value) async {
    throw UnsupportedError('OS Keychain secret storage is disabled (33.1)');
  }

  @override
  Future<bool> deleteSecret(String account) {
    deleteCalls++;
    if (throwError != null) {
      return Future<bool>.error(throwError!);
    }
    if (stallForever) {
      return Completer<bool>().future;
    }
    return Future<bool>.value(false);
  }
}

class _ControllableScrubKeychainBackend implements KeychainBackend {
  final Future<bool> Function(String account) onDelete;

  _ControllableScrubKeychainBackend({required this.onDelete});

  @override
  bool get isSupported => false;

  @override
  bool get isScrubberSupported => true;

  @override
  Future<String?> readSecret(String account) async => null;

  @override
  Future<void> writeSecret(String account, String value) async {
    throw UnsupportedError('OS Keychain secret storage is disabled (33.1)');
  }

  @override
  Future<bool> deleteSecret(String account) => onDelete(account);
}
