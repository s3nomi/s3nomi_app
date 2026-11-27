import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/apple_storage_bridge.dart';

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

  tearDown(() {
    AppPersistenceService.debugSetInstance(null);
  });

  group('Connection Profile, OS Keychain & UI Preference Persistence', () {
    test('SharedPreferences persists non-sensitive preferences, rejects tampered values, and never stores secrets', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final keychain = InMemoryKeychainBackend(isSupported: true);
      final service = AppPersistenceService(
        prefs: SharedPreferencesBackend(),
        keychain: keychain,
        forceWebMode: false,
      );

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

      s1.setDesignSystem(system: AppDesignSystem.fluent);
      s1.setThemeMode(mode: AppThemeMode.dark);
      s1.setColorPreset(preset: AppColorPreset.forestEmerald);
      s1.setScreenLayoutPreference(
        pref: AppScreenLayoutPreference.desktopTablet,
      );
      s1.setLanguagePreference(preference: AppLanguagePreference.ar);
      s1.setFastMode(enabled: false);

      final status = await s1.verifyAndConnect();
      expect(status.isConnected, isTrue);
      expect(s1.isGatewaySessionActive(), isTrue);

      await service.persistConnectionSuccess(
        session: s1,
        rememberCredentials: true,
        rememberVaultKey: true,
      );

      // Verify zero secrets ever touch SharedPreferences
      final rawPrefs = await SharedPreferences.getInstance();
      for (final key in rawPrefs.getKeys()) {
        final val = '${rawPrefs.get(key)}';
        expect(val, isNot(contains('AKIA_MOCK_TEST')));
        expect(val, isNot(contains('SECRET_MOCK_TEST_KEY')));
        expect(val, isNot(contains('Correct-Horse-Battery-Staple')));
      }
      // Verify OS Keychain stores S3 credentials and derived 256-bit key (never cleartext passphrase!)
      expect(
        keychain.debugSecrets.containsKey(
          AppPersistenceService.keychainAccountS3Credentials,
        ),
        isTrue,
      );
      expect(
        keychain.debugSecrets.containsKey(
          AppPersistenceService.keychainAccountVaultDerivedKey,
        ),
        isTrue,
      );
      expect(
        keychain.debugSecrets[AppPersistenceService
            .keychainAccountVaultDerivedKey],
        isNot(contains('Correct-Horse-Battery-Staple')),
      );

      // Simulate cold application restart into a brand-new S3NomiSession
      final s2 = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(s2.dispose);
      final restored = await service.restoreIntoSession(s2);
      expect(restored.rememberCredentials, isTrue);
      expect(restored.rememberVaultKey, isTrue);
      expect(s2.getDesignSystem(), equals(AppDesignSystem.fluent));
      expect(s2.getThemeMode(), equals(AppThemeMode.dark));
      expect(s2.getColorPreset(), equals(AppColorPreset.forestEmerald));
      expect(
        s2.getScreenLayoutPreference(),
        equals(AppScreenLayoutPreference.desktopTablet),
      );
      expect(s2.getLanguagePreference(), equals(AppLanguagePreference.ar));
      expect(s2.isFastMode(), isFalse);

      final cfg2 = s2.getConfig();
      expect(cfg2.endpoint, equals(mockServer.endpoint));
      expect(cfg2.tenant, equals('tenant-alpha'));
      expect(cfg2.bucket, equals('vault_primary'));
      expect(cfg2.accessKey, equals('AKIA_MOCK_TEST'));
      expect(cfg2.secretKey, equals('SECRET_MOCK_TEST_KEY'));
      expect(cfg2.passphrase, isEmpty);
      expect(s2.hasVaultKey(), isTrue);
      expect(s2.deriveVaultKey(), equals(s1.deriveVaultKey()));
      // 29.30: Restored session must NOT report active gateway status before verifyAndConnect()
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
      // Cross-endpoint/cross-tenant vault key must NOT be imported when endpoint/tenant changed!
      expect(s3.hasVaultKey(), isFalse);

      // 29.49: Tamper SharedPreferences & Keychain with cleartext non-loopback HTTP endpoint ->
      // rejected on restore (falls back to loopback default and scrubs insecure keychain secrets)
      await rawPrefs.setString(
        AppPersistenceService.prefKeyEndpoint,
        'http://192.168.1.50:9120',
      );
      await keychain.writeSecret(
        AppPersistenceService.keychainAccountS3Credentials,
        '{"endpoint":"http://192.168.1.50:9120","accessKey":"AKIA_LEAK","secretKey":"SK_LEAK"}',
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
      expect(
        keychain.debugSecrets.containsKey(
          AppPersistenceService.keychainAccountS3Credentials,
        ),
        isFalse,
      );
    });

    test('Web mode strictly forbids secret persistence even when remember flags are passed', () async {
      final prefs = InMemoryPreferencesBackend();
      final keychain = InMemoryKeychainBackend(isSupported: true);
      final webService = AppPersistenceService(
        prefs: prefs,
        keychain: keychain,
        forceWebMode: true,
      );

      expect(webService.isOsKeychainSupported(), isFalse);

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
      expect(keychain.debugSecrets, isEmpty);
    });

    test('Native Apple Keychain & Android Keystore MethodChannel bridges roundtrip secrets cleanly', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final appleStore = <String, String>{};
      final androidStore = <String, String>{};

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AppleStorageBridge.channel, (
            MethodCall call,
          ) async {
            final args = (call.arguments as Map?) ?? const {};
            switch (call.method) {
              case 'keychainWrite':
                appleStore[args['account'] as String] = args['value'] as String;
                return true;
              case 'keychainRead':
                return appleStore[args['account'] as String];
              case 'keychainDelete':
                return appleStore.remove(args['account'] as String) != null;
              default:
                return null;
            }
          });
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AndroidSafBridge.channel, (
            MethodCall call,
          ) async {
            final args = (call.arguments as Map?) ?? const {};
            switch (call.method) {
              case 'keystoreWrite':
                androidStore[args['account'] as String] =
                    args['value'] as String;
                return true;
              case 'keystoreRead':
                return androidStore[args['account'] as String];
              case 'keystoreDelete':
                return androidStore.remove(args['account'] as String) != null;
              default:
                return null;
            }
          });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AppleStorageBridge.channel, null);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AndroidSafBridge.channel, null);
      });

      await AppleStorageBridge.keychainWrite(
        account: 's3_credentials_v1',
        value: '{"ak":"1"}',
      );
      expect(
        await AppleStorageBridge.keychainRead(account: 's3_credentials_v1'),
        equals('{"ak":"1"}'),
      );
      expect(
        await AppleStorageBridge.keychainDelete(account: 's3_credentials_v1'),
        isTrue,
      );
      expect(
        await AppleStorageBridge.keychainRead(account: 's3_credentials_v1'),
        isNull,
      );

      await AndroidSafBridge.keystoreWrite(
        account: 'vault_derived_key_v1',
        value: '{"k":"hex"}',
      );
      expect(
        await AndroidSafBridge.keystoreRead(account: 'vault_derived_key_v1'),
        equals('{"k":"hex"}'),
      );
      expect(
        await AndroidSafBridge.keystoreDelete(account: 'vault_derived_key_v1'),
        isTrue,
      );
      expect(
        await AndroidSafBridge.keystoreRead(account: 'vault_derived_key_v1'),
        isNull,
      );
    });

    testWidgets(
      'E2E UI: Opt-in Keychain save, restart with Vault Key Ready badge, Lock Vault from Settings, Forget Credentials, and inactive gateway badge and sync guard',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final prefs = InMemoryPreferencesBackend();
        final keychain = InMemoryKeychainBackend(isSupported: true);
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
        });
        await tester.pumpAndSettleAsync();

        // 29.30: Devnet Active badge must NOT appear before connecting
        expect(find.textContaining('Devnet Active'), findsNothing);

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

        // Failed connection must NOT activate the Devnet Active badge (29.30)
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.runAsync(() async {
          await tester.tap(connectBtn);
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.textContaining('Devnet Active'), findsNothing);

        // Fix secret key, enable both opt-in OS Keychain switches, and connect
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.switchRememberCredentials),
        );
        await tester.tap(find.byKey(AppKeys.switchRememberCredentials));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.switchRememberVaultKey));
        await tester.tap(find.byKey(AppKeys.switchRememberVaultKey));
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
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();

        // Day-1 new vault confirmation step (29.5)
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
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);
        expect(find.textContaining('Devnet Active'), findsOneWidget);

        // Open Settings, switch theme to Dark & toggle default upload durability mode, verify persisted
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.themeModeDark));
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

        // Close Settings and verify BucketExplorerView synced _fastMode = false (29.31)
        final closeSettingsBtn = find.byKey(AppKeys.closeSettingsButton);
        await tester.ensureVisible(closeSettingsBtn);
        await tester.tap(closeSettingsBtn);
        await tester.pumpAndSettleAsync();
        expect(session1.isFastMode(), isFalse);

        // Simulate app restart with a brand-new S3NomiSession restored from persistence
        final session2 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(session2.dispose);
        await tester.runAsync(() => service.restoreIntoSession(session2));

        await tester.pumpWidget(
          S3nomiApp(key: const ValueKey('restarted_app'), session: session2),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        // Starts on ConnectionView with Devnet badge OFF (29.30) and green "Vault Key Ready" badge (29.31)!
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.textContaining('Devnet Active'), findsNothing);
        expect(find.text('Vault Key Ready'), findsOneWidget);

        // Reconnect in one click WITHOUT re-typing the passphrase!
        final connectBtn2 = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn2);
        await tester.tap(connectBtn2);
        await tester.pump();
        await tester.runAsync(() async {
          for (int i = 0; i < 60 && !session2.isGatewaySessionActive(); i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.viewStorageExplorer), findsOneWidget);
        expect(find.textContaining('Devnet Active'), findsOneWidget);

        // Click "Lock Vault" inside Settings -> zeroizes vault key, wipes keychain vault key, returns to ConnectionView!
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettleAsync();
        final settingsLockBtn = find.byKey(AppKeys.btnSettingsLockVault);
        await tester.ensureVisible(settingsLockBtn);
        expect(
          tester.getSize(settingsLockBtn).height,
          greaterThanOrEqualTo(48.0),
        );
        await tester.tap(settingsLockBtn);
        await tester.pumpAndSettleAsync();

        expect(session2.hasVaultKey(), isFalse);
        expect(
          keychain.debugSecrets.containsKey(
            AppPersistenceService.keychainAccountVaultDerivedKey,
          ),
          isFalse,
        );
        expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
        expect(find.textContaining('Devnet Active'), findsNothing);
        expect(find.text('Weak Passphrase'), findsOneWidget);

        // Click "Forget Credentials" on ConnectionView -> wipes S3 keys in memory, keychain, and TextEditingControllers!
        final forgetBtn = find.byKey(AppKeys.btnForgetCredentials);
        await tester.ensureVisible(forgetBtn);
        expect(tester.getSize(forgetBtn).height, greaterThanOrEqualTo(48.0));
        await tester.tap(forgetBtn);
        await tester.pumpAndSettleAsync();

        expect(keychain.debugSecrets, isEmpty);
        expect(session2.getConfig().accessKey, isEmpty);
        expect(session2.getConfig().secretKey, isEmpty);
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
      },
    );
  });
}
