import 'dart:async';
import 'dart:convert';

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

    test('restorePreferencesIntoSession is non-blocking with stalled keychain, and hydrateKeychainSecretsIntoSession respects timeout and error fallback', () async {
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

      // Phase 1: fast non-sensitive prefs restore MUST NOT invoke Keychain reads at all.
      final snap = await stalledService.restorePreferencesIntoSession(session);
      expect(stalledKeychain.readCalls, equals(0));
      expect(snap.rememberCredentials, isTrue);
      expect(snap.rememberVaultKey, isTrue);
      expect(session.getThemeMode(), equals(AppThemeMode.dark));
      expect(session.getDesignSystem(), equals(AppDesignSystem.cupertino));
      expect(session.getLanguagePreference(), equals(AppLanguagePreference.es));
      expect(session.getConfig().endpoint, equals(mockServer.endpoint));
      expect(session.getConfig().tenant, equals('stalled-tenant'));
      expect(session.getConfig().bucket, equals('stalled-bucket'));
      expect(session.getConfig().accessKey, isEmpty);
      expect(session.getConfig().secretKey, isEmpty);

      // Phase 2: stalled D-Bus keychain hits bounded timeout cleanly without hanging or throwing.
      final timedOutResult = await stalledService
          .hydrateKeychainSecretsIntoSession(
            session,
            snapshot: snap,
            timeout: const Duration(milliseconds: 60),
          );
      expect(stalledKeychain.readCalls, equals(1));
      expect(timedOutResult.timedOut, isTrue);
      expect(timedOutResult.hadError, isFalse);
      expect(timedOutResult.hasCredentials, isFalse);
      expect(stalledService.isHydratingKeychain, isFalse);
      expect(session.getConfig().accessKey, isEmpty);
      expect(session.hasVaultKey(), isFalse);

      // Error path: keychain throwing PlatformException degrades cleanly without crashing.
      final failingKeychain = _StalledOrFailingKeychainBackend(
        throwError: PlatformException(code: 'DBUS_ERR', message: 'locked'),
      );
      final failingService = AppPersistenceService(
        prefs: prefs,
        keychain: failingKeychain,
        forceWebMode: false,
      );
      final errorResult = await failingService
          .hydrateKeychainSecretsIntoSession(
            session,
            snapshot: snap,
            timeout: const Duration(seconds: 1),
          );
      expect(errorResult.hadError, isTrue);
      expect(errorResult.timedOut, isFalse);
      expect(failingService.isHydratingKeychain, isFalse);

      // Success path: delayed keychain hydrates credentials & vault key after first frame.
      final delayedCompleter = Completer<String?>();
      final delayedKeychain = _ControllableKeychainBackend(
        onRead: (account) {
          if (account == AppPersistenceService.keychainAccountS3Credentials) {
            return delayedCompleter.future;
          }
          return Future<String?>.value(
            jsonEncode(<String, String>{
              'endpoint': mockServer.endpoint,
              'tenant': 'stalled-tenant',
              'derivedKeyHex': List<String>.filled(64, 'a').join(),
            }),
          );
        },
      );
      final delayedService = AppPersistenceService(
        prefs: prefs,
        keychain: delayedKeychain,
        forceWebMode: false,
      );
      final hydrationFuture = delayedService.hydrateKeychainSecretsIntoSession(
        session,
        snapshot: snap,
        timeout: const Duration(seconds: 2),
      );
      expect(delayedService.isHydratingKeychain, isTrue);
      delayedCompleter.complete(
        jsonEncode(<String, String>{
          'endpoint': mockServer.endpoint,
          'accessKey': 'AKIA_HYDRATED',
          'secretKey': 'SK_HYDRATED',
        }),
      );
      final okResult = await hydrationFuture;
      expect(okResult.timedOut, isFalse);
      expect(okResult.hadError, isFalse);
      expect(okResult.hasCredentials, isTrue);
      expect(okResult.importedVaultKey, isTrue);
      expect(delayedService.isHydratingKeychain, isFalse);
      expect(session.getConfig().accessKey, equals('AKIA_HYDRATED'));
      expect(session.getConfig().secretKey, equals('SK_HYDRATED'));
      expect(session.hasVaultKey(), isTrue);
    });

    test('In-flight hydration cannot resurrect credentials/vault after forgetAllCredentials, lockVault, or setRememberToggles opt-out, and preserves partial credentials when vault-key lookup times out or fails', () async {
      final prefs = InMemoryPreferencesBackend();
      await prefs.setString(
        AppPersistenceService.prefKeyEndpoint,
        mockServer.endpoint,
      );
      await prefs.setString(AppPersistenceService.prefKeyTenant, 'race-tenant');
      await prefs.setString(AppPersistenceService.prefKeyBucket, 'race-bucket');
      await prefs.setBool(
        AppPersistenceService.prefKeyRememberCredentials,
        true,
      );
      await prefs.setBool(AppPersistenceService.prefKeyRememberVaultKey, true);

      // 1. forgetAllCredentials while hydration is in flight -> zero resurrection.
      final credsCompleter1 = Completer<String?>();
      final svc1 = AppPersistenceService(
        prefs: prefs,
        keychain: _ControllableKeychainBackend(
          onRead: (account) {
            if (account == AppPersistenceService.keychainAccountS3Credentials) {
              return credsCompleter1.future;
            }
            return Future<String?>.value(
              jsonEncode(<String, String>{
                'endpoint': mockServer.endpoint,
                'tenant': 'race-tenant',
                'derivedKeyHex': List<String>.filled(64, 'c').join(),
              }),
            );
          },
        ),
        forceWebMode: false,
      );
      final sForget = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(sForget.dispose);
      final snapForget = await svc1.restorePreferencesIntoSession(sForget);
      final fForget = svc1.hydrateKeychainSecretsIntoSession(
        sForget,
        snapshot: snapForget,
        timeout: const Duration(seconds: 2),
      );
      expect(svc1.isHydratingKeychain, isTrue);

      await svc1.forgetAllCredentials(sForget);

      credsCompleter1.complete(
        jsonEncode(<String, String>{
          'endpoint': mockServer.endpoint,
          'accessKey': 'AKIA_STALE',
          'secretKey': 'SK_STALE',
        }),
      );
      final resForget = await fForget;
      expect(resForget.invalidatedCredentials, isTrue);
      expect(resForget.invalidatedVaultKey, isTrue);
      expect(resForget.hasCredentials, isFalse);
      expect(resForget.importedVaultKey, isFalse);
      expect(resForget.snapshot.rememberCredentials, isFalse);
      expect(resForget.snapshot.rememberVaultKey, isFalse);
      expect(sForget.getConfig().accessKey, isEmpty);
      expect(sForget.getConfig().secretKey, isEmpty);
      expect(sForget.hasVaultKey(), isFalse);

      // 2. lockVault while hydration is in flight -> vault key stays locked.
      await prefs.setBool(
        AppPersistenceService.prefKeyRememberCredentials,
        true,
      );
      await prefs.setBool(AppPersistenceService.prefKeyRememberVaultKey, true);
      final vaultCompleter2 = Completer<String?>();
      final svc2 = AppPersistenceService(
        prefs: prefs,
        keychain: _ControllableKeychainBackend(
          onRead: (account) {
            if (account == AppPersistenceService.keychainAccountS3Credentials) {
              return Future<String?>.value(
                jsonEncode(<String, String>{
                  'endpoint': mockServer.endpoint,
                  'accessKey': 'AKIA_LOCK_TEST',
                  'secretKey': 'SK_LOCK_TEST',
                }),
              );
            }
            return vaultCompleter2.future;
          },
        ),
        forceWebMode: false,
      );
      final sLock = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(sLock.dispose);
      final snapLock = await svc2.restorePreferencesIntoSession(sLock);
      final fLock = svc2.hydrateKeychainSecretsIntoSession(
        sLock,
        snapshot: snapLock,
        timeout: const Duration(seconds: 2),
      );
      await Future<void>.delayed(Duration.zero);
      await svc2.lockVault(sLock);

      vaultCompleter2.complete(
        jsonEncode(<String, String>{
          'endpoint': mockServer.endpoint,
          'tenant': 'race-tenant',
          'derivedKeyHex': List<String>.filled(64, 'd').join(),
        }),
      );
      final resLock = await fLock;
      expect(resLock.invalidatedVaultKey, isTrue);
      expect(resLock.importedVaultKey, isFalse);
      expect(resLock.vaultKeyHex, isNull);
      expect(resLock.snapshot.rememberVaultKey, isFalse);
      expect(sLock.hasVaultKey(), isFalse);

      // 3. setRememberToggles(false) while hydration is in flight -> opted-out secrets not applied.
      await prefs.setBool(
        AppPersistenceService.prefKeyRememberCredentials,
        true,
      );
      await prefs.setBool(AppPersistenceService.prefKeyRememberVaultKey, true);
      final credsCompleter3 = Completer<String?>();
      final svc3 = AppPersistenceService(
        prefs: prefs,
        keychain: _ControllableKeychainBackend(
          onRead: (_) => credsCompleter3.future,
        ),
        forceWebMode: false,
      );
      final sOptOut = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(sOptOut.dispose);
      final snapOptOut = await svc3.restorePreferencesIntoSession(sOptOut);
      final fOptOut = svc3.hydrateKeychainSecretsIntoSession(
        sOptOut,
        snapshot: snapOptOut,
        timeout: const Duration(seconds: 2),
      );
      await svc3.setRememberToggles(
        rememberCredentials: false,
        rememberVaultKey: false,
      );
      credsCompleter3.complete(
        jsonEncode(<String, String>{
          'endpoint': mockServer.endpoint,
          'accessKey': 'AKIA_OPTOUT',
          'secretKey': 'SK_OPTOUT',
        }),
      );
      final resOptOut = await fOptOut;
      expect(resOptOut.invalidatedCredentials, isTrue);
      expect(resOptOut.hasCredentials, isFalse);
      expect(sOptOut.getConfig().accessKey, isEmpty);
      expect(sOptOut.getConfig().secretKey, isEmpty);
      expect(sOptOut.hasVaultKey(), isFalse);

      // 4. FAIL-3: s3_credentials_v1 succeeds, vault_derived_key_v1 times out -> partial creds still applied!
      await prefs.setBool(
        AppPersistenceService.prefKeyRememberCredentials,
        true,
      );
      await prefs.setBool(AppPersistenceService.prefKeyRememberVaultKey, true);
      final partialTimeoutSvc = AppPersistenceService(
        prefs: prefs,
        keychain: _ControllableKeychainBackend(
          onRead: (account) {
            if (account == AppPersistenceService.keychainAccountS3Credentials) {
              return Future<String?>.value(
                jsonEncode(<String, String>{
                  'endpoint': mockServer.endpoint,
                  'accessKey': 'AKIA_PARTIAL_OK',
                  'secretKey': 'SK_PARTIAL_OK',
                }),
              );
            }
            return Completer<String?>().future;
          },
        ),
        forceWebMode: false,
      );
      final sPartial = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(sPartial.dispose);
      final snapPartial = await partialTimeoutSvc.restorePreferencesIntoSession(
        sPartial,
      );
      final resPartial = await partialTimeoutSvc
          .hydrateKeychainSecretsIntoSession(
            sPartial,
            snapshot: snapPartial,
            timeout: const Duration(milliseconds: 60),
          );
      expect(resPartial.timedOut, isTrue);
      expect(resPartial.hadError, isFalse);
      expect(resPartial.hasCredentials, isTrue);
      expect(resPartial.importedVaultKey, isFalse);
      expect(sPartial.getConfig().accessKey, equals('AKIA_PARTIAL_OK'));
      expect(sPartial.getConfig().secretKey, equals('SK_PARTIAL_OK'));
      expect(sPartial.hasVaultKey(), isFalse);

      // 5. FAIL-3 error variant: vault_derived_key_v1 throws -> partial creds still applied with hadError == true.
      final partialErrorSvc = AppPersistenceService(
        prefs: prefs,
        keychain: _ControllableKeychainBackend(
          onRead: (account) {
            if (account == AppPersistenceService.keychainAccountS3Credentials) {
              return Future<String?>.value(
                jsonEncode(<String, String>{
                  'endpoint': mockServer.endpoint,
                  'accessKey': 'AKIA_PARTIAL_ERR',
                  'secretKey': 'SK_PARTIAL_ERR',
                }),
              );
            }
            return Future<String?>.error(
              PlatformException(code: 'DBUS_ERR', message: 'vault read failed'),
            );
          },
        ),
        forceWebMode: false,
      );
      final sPartialErr = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(sPartialErr.dispose);
      final snapPartialErr = await partialErrorSvc
          .restorePreferencesIntoSession(sPartialErr);
      final resPartialErr = await partialErrorSvc
          .hydrateKeychainSecretsIntoSession(
            sPartialErr,
            snapshot: snapPartialErr,
            timeout: const Duration(seconds: 1),
          );
      expect(resPartialErr.hadError, isTrue);
      expect(resPartialErr.timedOut, isFalse);
      expect(resPartialErr.hasCredentials, isTrue);
      expect(resPartialErr.importedVaultKey, isFalse);
      expect(sPartialErr.getConfig().accessKey, equals('AKIA_PARTIAL_ERR'));
      expect(sPartialErr.getConfig().secretKey, equals('SK_PARTIAL_ERR'));
      expect(sPartialErr.hasVaultKey(), isFalse);
    });
  });
}

class _StalledOrFailingKeychainBackend implements KeychainBackend {
  final bool stallForever;
  final Object? throwError;
  int readCalls = 0;

  _StalledOrFailingKeychainBackend({
    this.stallForever = false,
    this.throwError,
  });

  @override
  bool get isSupported => true;

  @override
  Future<String?> readSecret(String account) {
    readCalls++;
    if (throwError != null) {
      return Future<String?>.error(throwError!);
    }
    if (stallForever) {
      return Completer<String?>().future;
    }
    return Future<String?>.value(null);
  }

  @override
  Future<void> writeSecret(String account, String value) async {}

  @override
  Future<bool> deleteSecret(String account) async => false;
}

class _ControllableKeychainBackend implements KeychainBackend {
  final Future<String?> Function(String account) onRead;

  _ControllableKeychainBackend({required this.onRead});

  @override
  bool get isSupported => true;

  @override
  Future<String?> readSecret(String account) => onRead(account);

  @override
  Future<void> writeSecret(String account, String value) async {}

  @override
  Future<bool> deleteSecret(String account) async => false;
}
