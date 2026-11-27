import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../l10n/app_language.dart';
import '../rust/api/client.dart';
import 'keychain_bridge.dart';

/// Abstract key-value store for **non-sensitive** UI & connection profile preferences.
///
/// Secrets (`access_key`, `secret_key`, `passphrase`, `derived_key`) MUST NEVER be
/// passed to [PreferencesBackend].
abstract interface class PreferencesBackend {
  Future<String?> getString(String key);
  Future<void> setString(String key, String value);
  Future<bool?> getBool(String key);
  Future<void> setBool(String key, bool value);
  Future<void> remove(String key);
}

/// In-memory [PreferencesBackend] used for isolated tests or when `SharedPreferences`
/// platform channels are unregistered in legacy widget tests.
class InMemoryPreferencesBackend implements PreferencesBackend {
  final Map<String, Object> _entries = <String, Object>{};

  @visibleForTesting
  Map<String, Object> get debugEntries =>
      Map<String, Object>.unmodifiable(_entries);

  @override
  Future<String?> getString(String key) async {
    final v = _entries[key];
    return v is String ? v : null;
  }

  @override
  Future<void> setString(String key, String value) async {
    _entries[key] = value;
  }

  @override
  Future<bool?> getBool(String key) async {
    final v = _entries[key];
    return v is bool ? v : null;
  }

  @override
  Future<void> setBool(String key, bool value) async {
    _entries[key] = value;
  }

  @override
  Future<void> remove(String key) async {
    _entries.remove(key);
  }
}

/// Production [PreferencesBackend] backed by `SharedPreferences`, gracefully degrading
/// to an in-memory map if invoked inside an unmocked headless widget test.
class SharedPreferencesBackend implements PreferencesBackend {
  final InMemoryPreferencesBackend _fallback = InMemoryPreferencesBackend();
  SharedPreferences? _cachedPrefs;
  bool _useFallback = false;

  Future<SharedPreferences?> _resolvePrefs() async {
    if (_useFallback) return null;
    if (_cachedPrefs != null) return _cachedPrefs;
    try {
      _cachedPrefs = await SharedPreferences.getInstance();
      return _cachedPrefs;
    } on MissingPluginException {
      _useFallback = true;
      return null;
    } on PlatformException {
      _useFallback = true;
      return null;
    }
  }

  @override
  Future<String?> getString(String key) async {
    final prefs = await _resolvePrefs();
    if (prefs == null) return _fallback.getString(key);
    return prefs.getString(key);
  }

  @override
  Future<void> setString(String key, String value) async {
    final prefs = await _resolvePrefs();
    if (prefs == null) {
      await _fallback.setString(key, value);
      return;
    }
    await prefs.setString(key, value);
  }

  @override
  Future<bool?> getBool(String key) async {
    final prefs = await _resolvePrefs();
    if (prefs == null) return _fallback.getBool(key);
    return prefs.getBool(key);
  }

  @override
  Future<void> setBool(String key, bool value) async {
    final prefs = await _resolvePrefs();
    if (prefs == null) {
      await _fallback.setBool(key, value);
      return;
    }
    await prefs.setBool(key, value);
  }

  @override
  Future<void> remove(String key) async {
    final prefs = await _resolvePrefs();
    if (prefs == null) {
      await _fallback.remove(key);
      return;
    }
    await prefs.remove(key);
  }
}

/// Abstract OS keychain backend for opt-in secret storage (`Keychain` on macOS/iOS,
/// `AndroidKeyStore` on Android, `libsecret` on Linux, `Credential Locker` on Windows;
/// strictly unsupported on Web so secrets never touch `localStorage`).
abstract interface class KeychainBackend {
  bool get isSupported;
  Future<void> writeSecret(String account, String value);
  Future<String?> readSecret(String account);
  Future<bool> deleteSecret(String account);
}

/// Test-only in-memory [KeychainBackend] for deterministic unit & widget tests.
class InMemoryKeychainBackend implements KeychainBackend {
  @override
  final bool isSupported;
  final Map<String, String> _secrets = <String, String>{};

  InMemoryKeychainBackend({this.isSupported = true});

  @visibleForTesting
  Map<String, String> get debugSecrets =>
      Map<String, String>.unmodifiable(_secrets);

  @override
  Future<void> writeSecret(String account, String value) async {
    if (!isSupported) {
      throw UnsupportedError('Keychain backend is marked unsupported');
    }
    _secrets[account] = value;
  }

  @override
  Future<String?> readSecret(String account) async {
    if (!isSupported) return null;
    return _secrets[account];
  }

  @override
  Future<bool> deleteSecret(String account) async {
    if (!isSupported) return false;
    return _secrets.remove(account) != null;
  }
}

/// Production OS Keychain dispatcher across macOS, iOS, Android, Linux, Windows, and Web.
class PlatformOsKeychainBackend implements KeychainBackend {
  final NativeKeychainBridge androidBridge;
  final NativeKeychainBridge appleBridge;
  final NativeKeychainBridge desktopBridge;

  const PlatformOsKeychainBackend({
    this.androidBridge = const AndroidKeystoreChannelBridge(),
    this.appleBridge = const AppleKeychainChannelBridge(),
    this.desktopBridge = const DesktopRustKeychainBridge(),
  });

  @override
  bool get isSupported {
    if (kIsWeb) return false;
    switch (defaultTargetPlatform) {
      case TargetPlatform.android:
        return androidBridge.isSupported;
      case TargetPlatform.iOS:
      case TargetPlatform.macOS:
        return appleBridge.isSupported;
      case TargetPlatform.linux:
      case TargetPlatform.windows:
        try {
          return desktopBridge.isSupported;
        } catch (_) {
          return false;
        }
      case TargetPlatform.fuchsia:
        return false;
    }
  }

  @override
  Future<void> writeSecret(String account, String value) async {
    if (kIsWeb) {
      throw UnsupportedError(
        'Secrets must never be persisted to browser storage on Web',
      );
    }
    switch (defaultTargetPlatform) {
      case TargetPlatform.android:
        await androidBridge.writeSecret(account: account, value: value);
      case TargetPlatform.iOS:
      case TargetPlatform.macOS:
        await appleBridge.writeSecret(account: account, value: value);
      case TargetPlatform.linux:
      case TargetPlatform.windows:
        await desktopBridge.writeSecret(account: account, value: value);
      case TargetPlatform.fuchsia:
        throw UnsupportedError('OS Keychain unsupported on Fuchsia');
    }
  }

  @override
  Future<String?> readSecret(String account) async {
    if (kIsWeb) return null;
    try {
      switch (defaultTargetPlatform) {
        case TargetPlatform.android:
          return await androidBridge.readSecret(account: account);
        case TargetPlatform.iOS:
        case TargetPlatform.macOS:
          return await appleBridge.readSecret(account: account);
        case TargetPlatform.linux:
        case TargetPlatform.windows:
          return await desktopBridge.readSecret(account: account);
        case TargetPlatform.fuchsia:
          return null;
      }
    } on MissingPluginException {
      return null;
    } catch (e) {
      debugPrint('PlatformOsKeychainBackend.readSecret error ($account): $e');
      return null;
    }
  }

  @override
  Future<bool> deleteSecret(String account) async {
    if (kIsWeb) return false;
    try {
      switch (defaultTargetPlatform) {
        case TargetPlatform.android:
          return await androidBridge.deleteSecret(account: account);
        case TargetPlatform.iOS:
        case TargetPlatform.macOS:
          return await appleBridge.deleteSecret(account: account);
        case TargetPlatform.linux:
        case TargetPlatform.windows:
          return await desktopBridge.deleteSecret(account: account);
        case TargetPlatform.fuchsia:
          return false;
      }
    } on MissingPluginException {
      return false;
    } catch (e) {
      debugPrint('PlatformOsKeychainBackend.deleteSecret error ($account): $e');
      return false;
    }
  }
}

class PersistedPreferenceSnapshot {
  final String endpoint;
  final String tenant;
  final String bucket;
  final AppDesignSystem designSystem;
  final AppThemeMode themeMode;
  final AppColorPreset colorPreset;
  final AppScreenLayoutPreference screenLayoutPref;
  final AppLanguagePreference languagePreference;
  final bool fastMode;
  final bool rememberCredentials;
  final bool rememberVaultKey;

  const PersistedPreferenceSnapshot({
    required this.endpoint,
    required this.tenant,
    required this.bucket,
    required this.designSystem,
    required this.themeMode,
    required this.colorPreset,
    required this.screenLayoutPref,
    this.languagePreference = AppLanguagePreference.system,
    required this.fastMode,
    required this.rememberCredentials,
    required this.rememberVaultKey,
  });
}

/// Manages persistence of non-sensitive connection/UI preferences (`SharedPreferences`)
/// and explicit opt-in OS Keychain secrets (`29.4`).
class AppPersistenceService {
  static const String prefKeyEndpoint = 's3nomi.pref.endpoint';
  static const String prefKeyTenant = 's3nomi.pref.tenant';
  static const String prefKeyBucket = 's3nomi.pref.bucket';
  static const String prefKeyDesignSystem = 's3nomi.pref.design_system';
  static const String prefKeyThemeMode = 's3nomi.pref.theme_mode';
  static const String prefKeyColorPreset = 's3nomi.pref.color_preset';
  static const String prefKeyScreenLayout = 's3nomi.pref.screen_layout';
  static const String prefKeyLanguage = 's3nomi.pref.language';
  static const String prefKeyFastMode = 's3nomi.pref.fast_mode';
  static const String prefKeyRememberCredentials =
      's3nomi.pref.remember_credentials';
  static const String prefKeyRememberVaultKey =
      's3nomi.pref.remember_vault_key';

  static const String keychainAccountS3Credentials = 's3_credentials_v1';
  static const String keychainAccountVaultDerivedKey = 'vault_derived_key_v1';

  static AppPersistenceService _defaultInstance = AppPersistenceService();
  static AppPersistenceService? _debugOverride;

  static AppPersistenceService get instance =>
      _debugOverride ?? _defaultInstance;

  @visibleForTesting
  static void debugSetInstance(AppPersistenceService? custom) {
    _debugOverride = custom;
  }

  @visibleForTesting
  static void debugResetDefaultInstance() {
    _defaultInstance = AppPersistenceService();
  }

  final PreferencesBackend _prefs;
  final KeychainBackend _keychain;
  final bool _forceWebMode;

  AppPersistenceService({
    PreferencesBackend? prefs,
    KeychainBackend? keychain,
    bool? forceWebMode,
  }) : _prefs = prefs ?? SharedPreferencesBackend(),
       _keychain = keychain ?? const PlatformOsKeychainBackend(),
       _forceWebMode = forceWebMode ?? kIsWeb;

  bool isOsKeychainSupported() {
    if (_forceWebMode) return false;
    return _keychain.isSupported;
  }

  static String _normalizeEndpointKey(String endpoint) {
    return endpoint.trim().replaceAll(RegExp(r'/+$'), '');
  }

  static String _sanitizePersistedEndpoint(String? raw) {
    final fallback = ConnectionConfig.defaultConfig().endpoint;
    if (raw == null || raw.trim().isEmpty) return fallback;
    final candidate = raw.trim();
    try {
      validateEndpoint(endpoint: candidate);
      if (!isEndpointSecure(endpoint: candidate)) {
        return fallback;
      }
      return candidate;
    } catch (_) {
      return fallback;
    }
  }

  static String _sanitizePersistedTenant(String? raw) {
    if (raw == null) return '';
    final candidate = raw.trim();
    if (candidate.isEmpty) return '';
    try {
      validateTenantName(name: candidate);
      return candidate;
    } catch (_) {
      return '';
    }
  }

  static String _sanitizePersistedBucket(String? raw) {
    if (raw == null) return '';
    final candidate = raw.trim();
    if (candidate.isEmpty) return '';
    try {
      validateBucketName(name: candidate);
      return candidate;
    } catch (_) {
      return '';
    }
  }

  static T _parseEnumByName<T extends Enum>(
    List<T> values,
    String? raw,
    T fallback,
  ) {
    if (raw == null || raw.isEmpty) return fallback;
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return fallback;
  }

  Future<PersistedPreferenceSnapshot> loadSnapshot() async {
    final endpoint = _sanitizePersistedEndpoint(
      await _prefs.getString(prefKeyEndpoint),
    );
    final tenant = _sanitizePersistedTenant(
      await _prefs.getString(prefKeyTenant),
    );
    final bucket = _sanitizePersistedBucket(
      await _prefs.getString(prefKeyBucket),
    );
    final designSystem = _parseEnumByName(
      AppDesignSystem.values,
      await _prefs.getString(prefKeyDesignSystem),
      AppDesignSystem.auto,
    );
    final themeMode = _parseEnumByName(
      AppThemeMode.values,
      await _prefs.getString(prefKeyThemeMode),
      AppThemeMode.system,
    );
    final colorPreset = _parseEnumByName(
      AppColorPreset.values,
      await _prefs.getString(prefKeyColorPreset),
      AppColorPreset.oceanBlue,
    );
    final screenLayoutPref = _parseEnumByName(
      AppScreenLayoutPreference.values,
      await _prefs.getString(prefKeyScreenLayout),
      AppScreenLayoutPreference.auto,
    );
    final languagePreference = _parseEnumByName(
      AppLanguagePreference.values,
      await _prefs.getString(prefKeyLanguage),
      AppLanguagePreference.system,
    );
    final fastMode = await _prefs.getBool(prefKeyFastMode) ?? true;

    final keychainSupported = isOsKeychainSupported();
    final rememberCreds =
        keychainSupported &&
        (await _prefs.getBool(prefKeyRememberCredentials) ?? false);
    final rememberVault =
        keychainSupported &&
        rememberCreds &&
        (await _prefs.getBool(prefKeyRememberVaultKey) ?? false);

    return PersistedPreferenceSnapshot(
      endpoint: endpoint,
      tenant: tenant,
      bucket: bucket,
      designSystem: designSystem,
      themeMode: themeMode,
      colorPreset: colorPreset,
      screenLayoutPref: screenLayoutPref,
      languagePreference: languagePreference,
      fastMode: fastMode,
      rememberCredentials: rememberCreds,
      rememberVaultKey: rememberVault,
    );
  }

  /// Restores non-sensitive preferences and (on native OS Keychains when opted in)
  /// saved S3 credentials + tenant-bound 256-bit vault key into [session] on startup.
  Future<PersistedPreferenceSnapshot> restoreIntoSession(
    S3NomiSession session,
  ) async {
    final snap = await loadSnapshot();
    session.setDesignSystem(system: snap.designSystem);
    session.setThemeMode(mode: snap.themeMode);
    session.setColorPreset(preset: snap.colorPreset);
    session.setScreenLayoutPreference(pref: snap.screenLayoutPref);
    session.setLanguagePreference(preference: snap.languagePreference);
    session.setFastMode(enabled: snap.fastMode);

    var restoredAccessKey = '';
    var restoredSecretKey = '';

    if (isOsKeychainSupported() && snap.rememberCredentials) {
      final rawCreds = await _keychain.readSecret(keychainAccountS3Credentials);
      if (rawCreds != null && rawCreds.isNotEmpty) {
        try {
          final decoded = jsonDecode(rawCreds);
          if (decoded is Map) {
            final savedEndpoint = _normalizeEndpointKey(
              '${decoded['endpoint'] ?? ''}',
            );
            final ak = '${decoded['accessKey'] ?? ''}'.trim();
            final sk = '${decoded['secretKey'] ?? ''}'.trim();
            if (isEndpointSecure(endpoint: savedEndpoint) &&
                savedEndpoint == _normalizeEndpointKey(snap.endpoint) &&
                ak.isNotEmpty &&
                sk.isNotEmpty) {
              restoredAccessKey = ak;
              restoredSecretKey = sk;
            } else if (!isEndpointSecure(endpoint: savedEndpoint)) {
              await _keychain.deleteSecret(keychainAccountS3Credentials);
              await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
            }
          }
        } catch (_) {
          await _keychain.deleteSecret(keychainAccountS3Credentials);
        }
      }
    }

    session.updateConfig(
      config: ConnectionConfig(
        endpoint: snap.endpoint,
        tenant: snap.tenant,
        bucket: snap.bucket,
        accessKey: restoredAccessKey,
        secretKey: restoredSecretKey,
        passphrase: '',
      ),
    );

    if (isOsKeychainSupported() &&
        snap.rememberVaultKey &&
        restoredAccessKey.isNotEmpty &&
        restoredSecretKey.isNotEmpty &&
        snap.tenant.isNotEmpty) {
      final rawVault = await _keychain.readSecret(
        keychainAccountVaultDerivedKey,
      );
      if (rawVault != null && rawVault.isNotEmpty) {
        try {
          final decoded = jsonDecode(rawVault);
          if (decoded is Map) {
            final savedEndpoint = _normalizeEndpointKey(
              '${decoded['endpoint'] ?? ''}',
            );
            final savedTenant = '${decoded['tenant'] ?? ''}'.trim();
            final keyHex = '${decoded['derivedKeyHex'] ?? ''}'.trim();
            if (savedEndpoint == _normalizeEndpointKey(snap.endpoint) &&
                savedTenant == snap.tenant &&
                keyHex.length == 64) {
              session.importVaultKeyHex(hexKey: keyHex);
            } else {
              await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
            }
          }
        } catch (_) {
          await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
        }
      }
    }

    // Restored profile remains unverified/inactive until the user clicks Connect (`29.30`).
    session.setGatewaySessionActive(active: false);
    return snap;
  }

  Future<void> persistUiPreferencesFromSession(S3NomiSession session) async {
    await _prefs.setString(prefKeyDesignSystem, session.getDesignSystem().name);
    await _prefs.setString(prefKeyThemeMode, session.getThemeMode().name);
    await _prefs.setString(prefKeyColorPreset, session.getColorPreset().name);
    await _prefs.setString(
      prefKeyScreenLayout,
      session.getScreenLayoutPreference().name,
    );
    await _prefs.setString(
      prefKeyLanguage,
      session.getLanguagePreference().name,
    );
    await _prefs.setBool(prefKeyFastMode, session.isFastMode());
  }

  Future<void> persistActiveBucket(String bucketName) async {
    final clean = _sanitizePersistedBucket(bucketName);
    await _prefs.setString(prefKeyBucket, clean);
  }

  Future<void> setRememberToggles({
    required bool rememberCredentials,
    required bool rememberVaultKey,
  }) async {
    final keychainOk = isOsKeychainSupported();
    final effCreds = keychainOk && rememberCredentials;
    final effVault = effCreds && rememberVaultKey;
    await _prefs.setBool(prefKeyRememberCredentials, effCreds);
    await _prefs.setBool(prefKeyRememberVaultKey, effVault);
    if (!effCreds) {
      if (keychainOk) {
        await _keychain.deleteSecret(keychainAccountS3Credentials);
        await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
      }
    } else if (!effVault && keychainOk) {
      await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
    }
  }

  /// Persists non-sensitive connection profile + UI preferences on successful gateway
  /// authentication, and writes/prunes OS Keychain secrets strictly per user opt-in.
  Future<void> persistConnectionSuccess({
    required S3NomiSession session,
    required bool rememberCredentials,
    required bool rememberVaultKey,
  }) async {
    final cfg = session.getConfig();
    final activeBucket = session.currentBucket().trim().isNotEmpty
        ? session.currentBucket().trim()
        : cfg.bucket.trim();

    await _prefs.setString(
      prefKeyEndpoint,
      _sanitizePersistedEndpoint(cfg.endpoint),
    );
    await _prefs.setString(prefKeyTenant, _sanitizePersistedTenant(cfg.tenant));
    await _prefs.setString(
      prefKeyBucket,
      _sanitizePersistedBucket(activeBucket),
    );
    await persistUiPreferencesFromSession(session);

    final keychainOk = isOsKeychainSupported();
    final effCreds = keychainOk && rememberCredentials;
    final effVault = effCreds && rememberVaultKey;
    await _prefs.setBool(prefKeyRememberCredentials, effCreds);
    await _prefs.setBool(prefKeyRememberVaultKey, effVault);

    if (!keychainOk) return;

    if (effCreds &&
        isEndpointSecure(endpoint: cfg.endpoint) &&
        cfg.accessKey.trim().isNotEmpty &&
        cfg.secretKey.trim().isNotEmpty) {
      final credsJson = jsonEncode(<String, String>{
        'endpoint': _normalizeEndpointKey(cfg.endpoint),
        'accessKey': cfg.accessKey.trim(),
        'secretKey': cfg.secretKey.trim(),
      });
      try {
        await _keychain.writeSecret(keychainAccountS3Credentials, credsJson);
      } catch (e) {
        debugPrint('Failed writing S3 credentials to OS Keychain: $e');
      }
    } else {
      await _keychain.deleteSecret(keychainAccountS3Credentials);
      await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
      return;
    }

    if (effVault && cfg.tenant.trim().isNotEmpty) {
      final keyHex = session.exportCachedVaultKeyHex();
      if (keyHex != null && keyHex.length == 64) {
        final vaultJson = jsonEncode(<String, String>{
          'endpoint': _normalizeEndpointKey(cfg.endpoint),
          'tenant': cfg.tenant.trim(),
          'derivedKeyHex': keyHex,
        });
        try {
          await _keychain.writeSecret(
            keychainAccountVaultDerivedKey,
            vaultJson,
          );
        } catch (e) {
          debugPrint('Failed writing derived vault key to OS Keychain: $e');
        }
      }
    } else {
      await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
    }
  }

  /// Locks the vault immediately (`session.lockVault()`) and removes any persisted
  /// derived vault key from the OS Keychain so the master passphrase is required again.
  Future<void> lockVault(S3NomiSession session) async {
    session.lockVault();
    await _prefs.setBool(prefKeyRememberVaultKey, false);
    if (isOsKeychainSupported()) {
      await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
    }
  }

  /// Zeroizes all S3 credentials + vault key in memory (`session.forgetCredentials()`)
  /// and deletes all saved secrets from the OS Keychain.
  Future<void> forgetAllCredentials(S3NomiSession session) async {
    session.forgetCredentials();
    await _prefs.setBool(prefKeyRememberCredentials, false);
    await _prefs.setBool(prefKeyRememberVaultKey, false);
    if (isOsKeychainSupported()) {
      await _keychain.deleteSecret(keychainAccountS3Credentials);
      await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
    }
  }
}
