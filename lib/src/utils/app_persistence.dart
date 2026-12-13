import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../l10n/app_language.dart';
import '../rust/api/client.dart';
import 'keychain_bridge.dart';
import 'platform_io.dart';
import 's3nomi_ffi_validators.dart' show isRustFfiReady;

/// Abstract key-value store for **non-sensitive** UI & connection profile preferences
/// (plus explicit opt-in AEAD-sealed `.s3nomi-profile.v3` ciphertext on Web).
///
/// Cleartext secrets (`access_key`, `secret_key`, `passphrase`, `derived_key`) MUST NEVER
/// be passed to [PreferencesBackend].
abstract interface class PreferencesBackend {
  Future<String?> getString(String key);
  Future<void> setString(String key, String value);
  Future<bool?> getBool(String key);
  Future<void> setBool(String key, bool value);
  Future<void> remove(String key);
}

/// In-memory [PreferencesBackend] used for isolated tests or when `SharedPreferences`
/// platform channels are unregistered in headless widget tests.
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

/// Abstract wipe-only legacy OS Keychain backend (`33.1`).
///
/// Secret storage (`isSupported`) is disabled across all platforms; [deleteSecret]
/// scrubs any legacy pre-`33.1` entries when [isScrubberSupported] is `true`.
abstract interface class KeychainBackend {
  bool get isSupported;
  bool get isScrubberSupported;
  Future<void> writeSecret(String account, String value);
  Future<String?> readSecret(String account);
  Future<bool> deleteSecret(String account);
}

/// Test-only in-memory [KeychainBackend] for deterministic unit & widget tests (`33.1`).
class InMemoryKeychainBackend implements KeychainBackend {
  @override
  final bool isSupported;
  @override
  final bool isScrubberSupported;
  final Map<String, String> _secrets = <String, String>{};

  InMemoryKeychainBackend({
    this.isSupported = false,
    bool? isScrubberSupported,
    Map<String, String>? initialLegacySecrets,
  }) : isScrubberSupported = isScrubberSupported ?? true {
    if (initialLegacySecrets != null && initialLegacySecrets.isNotEmpty) {
      _secrets.addAll(initialLegacySecrets);
    }
  }

  @visibleForTesting
  Map<String, String> get debugSecrets =>
      Map<String, String>.unmodifiable(_secrets);

  @override
  Future<void> writeSecret(String account, String value) async {
    if (!isSupported) {
      throw UnsupportedError('OS Keychain secret storage is disabled (33.1)');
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
    if (!isSupported && !isScrubberSupported) return false;
    return _secrets.remove(account) != null;
  }
}

/// Production wipe-only OS Keychain scrubber across macOS, iOS, Android, Linux, Windows, and Web (`33.1`).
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
  bool get isSupported => false;

  @override
  bool get isScrubberSupported {
    if (kIsWeb) return false;
    switch (defaultTargetPlatform) {
      case TargetPlatform.android:
        return androidBridge.isScrubberSupported;
      case TargetPlatform.iOS:
      case TargetPlatform.macOS:
        return appleBridge.isScrubberSupported;
      case TargetPlatform.linux:
      case TargetPlatform.windows:
        try {
          return desktopBridge.isScrubberSupported;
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
  final bool allowEnterpriseOsRoots;
  final bool privacyProxyRead;
  final bool rememberCredentials;
  final bool rememberVaultKey;
  final VaultUnlockPosture vaultUnlockPosture;
  final int? maxSeenSecurityEpoch;
  final bool securityEpochDowngradeDetected;
  final bool webSealedProfileConsent;
  final bool hasWebSealedProfile;
  final String? vaultEpochStateJson;
  final BigInt? persistedUpdaterMaxSeenSeq;
  final ObjectPathEncryptionMode? objectPathEncryptionMode;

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
    this.allowEnterpriseOsRoots = false,
    this.privacyProxyRead = false,
    this.rememberCredentials = false,
    this.rememberVaultKey = false,
    this.vaultUnlockPosture = VaultUnlockPosture.ephemeralRamOnly,
    this.maxSeenSecurityEpoch,
    this.securityEpochDowngradeDetected = false,
    this.webSealedProfileConsent = false,
    this.hasWebSealedProfile = false,
    this.vaultEpochStateJson,
    this.persistedUpdaterMaxSeenSeq,
    this.objectPathEncryptionMode,
  });
}

/// Manages persistence of non-sensitive connection/UI preferences (`SharedPreferences`),
/// local vault unlock posture, monotonic `SECURITY_EPOCH` anti-downgrade floors,
/// explicit opt-in Web `.s3nomi-profile.v3` AEAD blobs, and wipe-only scrubbing of
/// legacy pre-`33.1` OS Keychain entries.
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
  static const String prefKeyAllowEnterpriseOsRoots =
      's3nomi.ui.allow_enterprise_os_roots';
  static const String prefKeyPrivacyProxyRead = 's3nomi.ui.privacy_proxy_read';
  static const String prefKeyRememberCredentials =
      's3nomi.pref.remember_credentials';
  static const String prefKeyRememberVaultKey =
      's3nomi.pref.remember_vault_key';
  static const String prefKeyVaultUnlockPosture =
      's3nomi.pref.vault_unlock_posture';
  static const String prefKeyMaxSeenSecurityEpoch =
      's3nomi.pref.max_seen_security_epoch';
  static const String prefKeySecurityEpochDowngradeDetected =
      's3nomi.pref.security_epoch_downgrade_detected';
  static const String prefKeyWebOptInSealedProfileB64 =
      's3nomi.web.opt_in_sealed_profile_b64';
  static const String prefKeyWebSealedProfileConsent =
      's3nomi.web.sealed_profile_consent';
  static const String prefKeyCustomOobBootstrapSeeds =
      's3nomi.pref.custom_oob_bootstrap_seeds';
  static const String prefKeyVaultEpochState = 's3nomi_vault_epoch_state_v1';
  static const String prefKeyUpdaterMaxSeenSeq =
      's3nomi_updater_max_seen_seq_v1';
  static const String prefKeyObjectPathEncryptionMode =
      's3nomi.pref.object_path_encryption_mode';

  static const String keychainAccountS3Credentials = 's3_credentials_v1';
  static const String keychainAccountVaultDerivedKey = 'vault_derived_key_v1';
  static const Duration defaultKeychainHydrationTimeout = Duration(seconds: 4);
  static const List<int> sealedProfileMagic = <int>[
    0x53,
    0x33,
    0x50,
    0x46,
    0x03,
  ];
  static const int _minSealedProfileEnvelopeBytes = 58;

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
  final ValueNotifier<bool> _isScrubbingLegacyKeychainNotifier =
      ValueNotifier<bool>(false);
  int _activeScrubCount = 0;
  Future<void>? _pendingLegacyPrefsWrite;
  Future<void>? _pendingVaultEpochWrite;
  Future<void>? _pendingUpdaterSeqWrite;
  Future<void>? _pendingSecurityEpochWrite;

  ValueListenable<bool> get isScrubbingLegacyKeychainListenable =>
      _isScrubbingLegacyKeychainNotifier;
  bool get isScrubbingLegacyKeychain =>
      _isScrubbingLegacyKeychainNotifier.value;

  /// Legacy alias kept so existing UI progress banners bind uniformly while
  /// scrubbing pre-`33.1` OS Keychain entries (`33.1`).
  ValueListenable<bool> get isHydratingKeychainListenable =>
      _isScrubbingLegacyKeychainNotifier;
  bool get isHydratingKeychain => _isScrubbingLegacyKeychainNotifier.value;

  bool get isWebEnvironment => _forceWebMode || kIsWeb;

  Future<void> _enqueueVaultEpochWrite(Future<void> Function() writeFn) {
    final prior = _pendingVaultEpochWrite;
    late final Future<void> next;
    Future<void> runWrite() async {
      if (prior != null) {
        try {
          await prior;
        } catch (_) {}
      }
      try {
        await writeFn();
      } finally {
        if (identical(_pendingVaultEpochWrite, next)) {
          _pendingVaultEpochWrite = null;
        }
      }
    }

    next = runWrite();
    _pendingVaultEpochWrite = next;
    return next;
  }

  Future<void> _enqueueUpdaterSeqWrite(Future<void> Function() writeFn) {
    final prior = _pendingUpdaterSeqWrite;
    late final Future<void> next;
    Future<void> runWrite() async {
      if (prior != null) {
        try {
          await prior;
        } catch (_) {}
      }
      try {
        await writeFn();
      } finally {
        if (identical(_pendingUpdaterSeqWrite, next)) {
          _pendingUpdaterSeqWrite = null;
        }
      }
    }

    next = runWrite();
    _pendingUpdaterSeqWrite = next;
    return next;
  }

  Future<void> _enqueueLegacyPrefsWrite(Future<void> Function() writeFn) {
    final prior = _pendingLegacyPrefsWrite;
    late final Future<void> next;
    Future<void> runWrite() async {
      if (prior != null) {
        try {
          await prior;
        } catch (_) {}
      }
      try {
        await writeFn();
      } finally {
        if (identical(_pendingLegacyPrefsWrite, next)) {
          _pendingLegacyPrefsWrite = null;
        }
      }
    }

    next = runWrite();
    _pendingLegacyPrefsWrite = next;
    return next;
  }

  Future<void> _enqueueSecurityEpochWrite(Future<void> Function() writeFn) {
    final prior = _pendingSecurityEpochWrite;
    late final Future<void> next;
    Future<void> runWrite() async {
      if (prior != null) {
        try {
          await prior;
        } catch (_) {}
      }
      try {
        await writeFn();
      } finally {
        if (identical(_pendingSecurityEpochWrite, next)) {
          _pendingSecurityEpochWrite = null;
        }
      }
    }

    next = runWrite();
    _pendingSecurityEpochWrite = next;
    return next;
  }

  AppPersistenceService({
    PreferencesBackend? prefs,
    KeychainBackend? keychain,
    bool? forceWebMode,
  }) : _prefs = prefs ?? SharedPreferencesBackend(),
       _keychain = keychain ?? const PlatformOsKeychainBackend(),
       _forceWebMode = forceWebMode ?? kIsWeb;

  /// OS Keychain secret storage is permanently disabled in `33.1`.
  bool isOsKeychainSupported() => false;

  /// Returns `true` when the platform provides a wipe-only scrubber for legacy
  /// pre-`33.1` OS Keychain / Keystore entries.
  bool isLegacyKeychainScrubberSupported() =>
      !_forceWebMode && _keychain.isScrubberSupported;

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

  static bool _hasValidSealedProfileHeader(Uint8List bytes) {
    if (bytes.length < _minSealedProfileEnvelopeBytes) {
      return false;
    }
    for (var i = 0; i < sealedProfileMagic.length; i++) {
      if (bytes[i] != sealedProfileMagic[i]) {
        return false;
      }
    }
    return true;
  }

  Future<void> _awaitPendingPreferenceWrites() async {
    for (final pending in <Future<void>?>[
      _pendingLegacyPrefsWrite,
      _pendingVaultEpochWrite,
      _pendingUpdaterSeqWrite,
      _pendingSecurityEpochWrite,
    ]) {
      if (pending != null) {
        try {
          await pending;
        } catch (_) {}
      }
    }
  }

  Future<PersistedPreferenceSnapshot> loadSnapshot() async {
    await _awaitPendingPreferenceWrites();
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
    final allowEnterpriseOsRoots =
        await _prefs.getBool(prefKeyAllowEnterpriseOsRoots) ?? false;
    final privacyProxyRead =
        await _prefs.getBool(prefKeyPrivacyProxyRead) ?? false;
    final vaultUnlockPosture = _parseEnumByName(
      VaultUnlockPosture.values,
      await _prefs.getString(prefKeyVaultUnlockPosture),
      VaultUnlockPosture.ephemeralRamOnly,
    );
    final rawSecurityEpoch = await _prefs.getString(
      prefKeyMaxSeenSecurityEpoch,
    );
    final parsedSecurityEpoch = rawSecurityEpoch == null
        ? null
        : int.tryParse(rawSecurityEpoch.trim());
    final maxSeenSecurityEpoch =
        (parsedSecurityEpoch != null && parsedSecurityEpoch > 0)
        ? parsedSecurityEpoch
        : null;
    final securityEpochDowngradeDetected =
        await _prefs.getBool(prefKeySecurityEpochDowngradeDetected) ?? false;
    final webSealedProfileConsent =
        await _prefs.getBool(prefKeyWebSealedProfileConsent) ?? false;
    final hasWebSealedProfile = await hasWebOptInSealedProfile();

    final vaultEpochStateJson = await _prefs.getString(prefKeyVaultEpochState);
    final rawUpdaterSeq = await _prefs.getString(prefKeyUpdaterMaxSeenSeq);
    final parsedUpdaterSeq = rawUpdaterSeq == null
        ? null
        : BigInt.tryParse(rawUpdaterSeq.trim());
    final persistedUpdaterMaxSeenSeq =
        (parsedUpdaterSeq != null && parsedUpdaterSeq >= BigInt.zero)
        ? parsedUpdaterSeq
        : null;
    final rawPathMode = await _prefs.getString(prefKeyObjectPathEncryptionMode);
    final ObjectPathEncryptionMode? objectPathEncryptionMode =
        switch (rawPathMode?.trim()) {
          'siv' => ObjectPathEncryptionMode.encryptedSiv,
          'cleartext' => ObjectPathEncryptionMode.cleartext,
          _ => null,
        };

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
      allowEnterpriseOsRoots: allowEnterpriseOsRoots,
      privacyProxyRead: privacyProxyRead,
      rememberCredentials: false,
      rememberVaultKey: false,
      vaultUnlockPosture: vaultUnlockPosture,
      maxSeenSecurityEpoch: maxSeenSecurityEpoch,
      securityEpochDowngradeDetected: securityEpochDowngradeDetected,
      webSealedProfileConsent: webSealedProfileConsent,
      hasWebSealedProfile: hasWebSealedProfile,
      vaultEpochStateJson: vaultEpochStateJson,
      persistedUpdaterMaxSeenSeq: persistedUpdaterMaxSeenSeq,
      objectPathEncryptionMode: objectPathEncryptionMode,
    );
  }

  /// Applies a non-sensitive [PersistedPreferenceSnapshot] into [session]
  /// synchronously without touching OS Keychain / D-Bus.
  void applyPreferencesSnapshotToSession(
    S3NomiSession session,
    PersistedPreferenceSnapshot snap,
  ) {
    if (session.isDisposed) return;
    session.setDesignSystem(system: snap.designSystem);
    session.setThemeMode(mode: snap.themeMode);
    session.setColorPreset(preset: snap.colorPreset);
    session.setScreenLayoutPreference(pref: snap.screenLayoutPref);
    session.setLanguagePreference(preference: snap.languagePreference);
    session.setFastMode(enabled: snap.fastMode);
    session.setAllowEnterpriseOsRoots(allow: snap.allowEnterpriseOsRoots);
    session.setPrivacyProxyRead(enabled: snap.privacyProxyRead);
    try {
      session.setUnlockPosture(posture: snap.vaultUnlockPosture);
    } on NoSuchMethodError {
      // Minimal test session mocks may not implement 33.1 posture methods.
    }
    session.updateConfig(
      config: ConnectionConfig(
        endpoint: snap.endpoint,
        tenant: snap.tenant,
        bucket: snap.bucket,
        accessKey: '',
        secretKey: '',
        passphrase: '',
      ),
    );
    // Restored profile remains unverified/inactive until the user unlocks or connects (`29.30`).
    session.setGatewaySessionActive(active: false);
    if (snap.objectPathEncryptionMode != null) {
      try {
        session.setObjectPathEncryptionMode(
          mode: snap.objectPathEncryptionMode!,
        );
      } on NoSuchMethodError {
        // Minimal test session mocks may not implement 33.2 path mode methods.
      }
    }
  }

  /// Restores non-sensitive UI, vault posture, anti-downgrade epoch, and connection
  /// profile preferences from `SharedPreferences` into [session] (`31.11`, `33.1`).
  Future<PersistedPreferenceSnapshot> restorePreferencesIntoSession(
    S3NomiSession session,
  ) async {
    var snap = await loadSnapshot();
    applyPreferencesSnapshotToSession(session, snap);
    final rawSeeds = await _prefs.getString(prefKeyCustomOobBootstrapSeeds);
    if (rawSeeds != null && rawSeeds.trim().isNotEmpty && !session.isDisposed) {
      final parsed = rawSeeds
          .split('\n')
          .map((s) => s.trim())
          .where((s) => s.isNotEmpty)
          .toList(growable: false);
      if (parsed.isNotEmpty) {
        try {
          session.setCustomOobBootstrapSeeds(seeds: parsed);
        } catch (_) {}
      }
    }
    final rawEpochState = snap.vaultEpochStateJson;
    if (rawEpochState != null &&
        rawEpochState.trim().isNotEmpty &&
        !session.isDisposed &&
        isRustFfiReady) {
      try {
        S3NomiSession.restorePersistedVaultEpochStateJson(
          rawJson: rawEpochState,
        );
      } catch (e) {
        debugPrint(
          'AppPersistenceService.restorePreferencesIntoSession vault epoch restore warning: $e',
        );
      }
    }
    final persistedSeq = snap.persistedUpdaterMaxSeenSeq;
    if (persistedSeq != null &&
        persistedSeq > BigInt.zero &&
        !session.isDisposed &&
        isRustFfiReady) {
      try {
        restorePersistedUpdaterMaxSeq(seq: persistedSeq);
      } catch (e) {
        debugPrint(
          'AppPersistenceService.restorePreferencesIntoSession updater max seq restore warning: $e',
        );
      }
    }

    if (!session.isDisposed && isRustFfiReady) {
      final compiledEpoch = getCompiledSecurityEpoch();
      final persistedEpoch = snap.maxSeenSecurityEpoch ?? 0;
      if (persistedEpoch > compiledEpoch) {
        await setSecurityEpochDowngradeDetected(true);
        snap = await loadSnapshot();
      }
    }
    return snap;
  }

  /// Monotonically updates and returns the persisted `.s3nomi-profile.v3`
  /// `SECURITY_EPOCH` floor (`max(persisted, compiledEpoch)`).
  Future<int> updateMaxSeenSecurityEpoch({int? epochOverride}) {
    final int? candidate;
    if (epochOverride != null) {
      candidate = epochOverride;
    } else if (isRustFfiReady) {
      candidate = getCompiledSecurityEpoch();
    } else {
      candidate = null;
    }
    if (candidate == null || candidate <= 0) {
      return Future<int>.value(0);
    }
    final int targetEpoch = candidate;
    late final Future<int> op;
    op =
        _enqueueSecurityEpochWrite(() async {
          final existingRaw = await _prefs.getString(
            prefKeyMaxSeenSecurityEpoch,
          );
          final existing = existingRaw == null
              ? null
              : int.tryParse(existingRaw.trim());
          final monotonic = (existing != null && existing > targetEpoch)
              ? existing
              : targetEpoch;
          await _prefs.setString(
            prefKeyMaxSeenSecurityEpoch,
            monotonic.toString(),
          );
        }).then((_) async {
          final raw = await _prefs.getString(prefKeyMaxSeenSecurityEpoch);
          return int.tryParse((raw ?? '').trim()) ?? targetEpoch;
        });
    return op;
  }

  /// Returns the persisted `minAllowedSecurityEpoch` floor for unsealing
  /// `.s3nomi-profile.v3` without prematurely bumping to
  /// `COMPILED_SECURITY_EPOCH` before transparent epoch migration completes.
  Future<int?> getPersistedMinAllowedUnlockEpoch() async {
    await _awaitPendingPreferenceWrites();
    final raw = await _prefs.getString(prefKeyMaxSeenSecurityEpoch);
    final persisted = raw == null ? 0 : (int.tryParse(raw.trim()) ?? 0);
    return persisted > 0 ? persisted : null;
  }

  /// Returns the effective `minSecurityEpoch` floor for sealing
  /// `.s3nomi-profile.v3` (`max(persistedMaxEpoch, compiledEpoch)`).
  Future<int?> getEffectiveMinSecurityEpoch() async {
    final persisted = await getPersistedMinAllowedUnlockEpoch() ?? 0;
    final compiled = isRustFfiReady ? getCompiledSecurityEpoch() : 0;
    final effective = math.max(persisted, compiled);
    return effective > 0 ? effective : null;
  }

  Future<void> setSecurityEpochDowngradeDetected(bool detected) {
    return _enqueueSecurityEpochWrite(() async {
      await _prefs.setBool(prefKeySecurityEpochDowngradeDetected, detected);
    });
  }

  Future<void> persistVaultUnlockPosture(VaultUnlockPosture posture) async {
    await _prefs.setString(prefKeyVaultUnlockPosture, posture.name);
  }

  /// Persists the user's explicit non-secret [ObjectPathEncryptionMode] choice (`'siv'` vs `'cleartext'`) (`33.2`).
  Future<void> persistObjectPathEncryptionMode(
    ObjectPathEncryptionMode mode,
  ) async {
    await _prefs.setString(
      prefKeyObjectPathEncryptionMode,
      mode == ObjectPathEncryptionMode.encryptedSiv ? 'siv' : 'cleartext',
    );
  }

  Future<void> setWebSealedProfileConsent(bool consented) async {
    await _prefs.setBool(prefKeyWebSealedProfileConsent, consented);
    if (!consented) {
      await _prefs.remove(prefKeyWebOptInSealedProfileB64);
    }
  }

  /// Stores strictly AEAD-sealed `.s3nomi-profile.v3` (`S3PF\x03`) ciphertext on Web
  /// when the user has explicitly opted in (`33.1`). Never accepts cleartext payloads.
  Future<void> saveWebOptInSealedProfileBytes(Uint8List profileBytes) async {
    final consented =
        await _prefs.getBool(prefKeyWebSealedProfileConsent) ?? false;
    if (!consented) {
      throw StateError(
        'Explicit user opt-in consent is required before saving a sealed profile in browser storage',
      );
    }
    if (!_hasValidSealedProfileHeader(profileBytes)) {
      throw ArgumentError(
        'Refusing to store non-S3PFv3 or truncated profile payload in browser storage',
      );
    }
    await _prefs.setString(
      prefKeyWebOptInSealedProfileB64,
      base64Encode(profileBytes),
    );
  }

  Future<Uint8List?> loadWebOptInSealedProfileBytes() async {
    final consented =
        await _prefs.getBool(prefKeyWebSealedProfileConsent) ?? false;
    if (!consented) return null;
    final raw = await _prefs.getString(prefKeyWebOptInSealedProfileB64);
    if (raw == null || raw.trim().isEmpty) return null;
    try {
      final decoded = Uint8List.fromList(base64Decode(raw.trim()));
      if (!_hasValidSealedProfileHeader(decoded)) {
        decoded.fillRange(0, decoded.length, 0);
        return null;
      }
      return decoded;
    } catch (_) {
      return null;
    }
  }

  Future<bool> hasWebOptInSealedProfile() async {
    final bytes = await loadWebOptInSealedProfileBytes();
    if (bytes == null) return false;
    bytes.fillRange(0, bytes.length, 0);
    return true;
  }

  /// Deletes any Web opt-in sealed profile ciphertext and native `.s3nomi-profile.v3`
  /// file on disk (`33.1`).
  Future<bool> wipeSealedLocalProfile({String? customPath}) async {
    final hadWeb = await hasWebOptInSealedProfile();
    await _prefs.remove(prefKeyWebOptInSealedProfileB64);
    await _prefs.setBool(prefKeyWebSealedProfileConsent, false);
    var deletedNative = false;
    if (!isWebEnvironment && isRustFfiReady) {
      try {
        deletedNative = await deleteNativeSealedProfile(customPath: customPath);
      } catch (e) {
        debugPrint(
          'AppPersistenceService.wipeSealedLocalProfile native delete warning: $e',
        );
      }
    }
    return hadWeb || deletedNative;
  }

  /// Monotonically persists the highest verified release `monotonic_seq` floor
  /// (`exportPersistedUpdaterMaxSeq()` or [seqOverride]) to `SharedPreferences` (`39.2`).
  Future<void> persistUpdaterMaxSeenSeq({BigInt? seqOverride}) {
    final BigInt candidateSeq;
    if (seqOverride != null) {
      candidateSeq = seqOverride;
    } else {
      if (!isRustFfiReady) {
        return Future<void>.value();
      }
      try {
        candidateSeq = exportPersistedUpdaterMaxSeq();
      } catch (e) {
        debugPrint(
          'AppPersistenceService.persistUpdaterMaxSeenSeq export warning: $e',
        );
        return Future<void>.value();
      }
    }
    if (candidateSeq <= BigInt.zero) {
      return Future<void>.value();
    }
    return _enqueueUpdaterSeqWrite(() async {
      final existingRaw = await _prefs.getString(prefKeyUpdaterMaxSeenSeq);
      final existingSeq = existingRaw == null
          ? null
          : BigInt.tryParse(existingRaw.trim());
      final monotonicSeq = (existingSeq != null && existingSeq > candidateSeq)
          ? existingSeq
          : candidateSeq;
      await _prefs.setString(prefKeyUpdaterMaxSeenSeq, monotonicSeq.toString());
    });
  }

  /// Snapshots the monotonic `.s3nomi-vault-epoch.v3` vector clocks and
  /// `client_instance_id` synchronously before awaiting persistence (`38.1`).
  Future<void> persistVaultEpochState() {
    if (!isRustFfiReady) {
      return Future<void>.value();
    }
    final String raw;
    try {
      raw = S3NomiSession.exportPersistedVaultEpochStateJson();
    } catch (e) {
      debugPrint(
        'AppPersistenceService.persistVaultEpochState export warning: $e',
      );
      return Future<void>.value();
    }
    if (raw.trim().isEmpty) {
      return Future<void>.value();
    }
    return _enqueueVaultEpochWrite(
      () => _prefs.setString(prefKeyVaultEpochState, raw),
    );
  }

  /// Persists validated non-sensitive custom Autonomi bootstrap multiaddrs (`34.4`).
  Future<void> persistCustomOobBootstrapSeeds(List<String> seeds) async {
    final cleaned = seeds
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList(growable: false);
    if (cleaned.isEmpty) {
      await _prefs.remove(prefKeyCustomOobBootstrapSeeds);
    } else {
      await _prefs.setString(
        prefKeyCustomOobBootstrapSeeds,
        cleaned.join('\n'),
      );
    }
  }

  /// Non-blocking wipe-only scrubber removing legacy pre-`33.1` secrets
  /// (`s3_credentials_v1` and `vault_derived_key_v1`) from the OS Keychain / Keystore
  /// and resetting legacy remember-toggle preferences (`33.1`).
  ///
  /// Never reads or imports any secrets into [S3NomiSession].
  Future<int> scrubLegacyKeychainSecrets({
    Duration timeout = defaultKeychainHydrationTimeout,
  }) async {
    final scrubberSupported = isLegacyKeychainScrubberSupported();
    if (scrubberSupported) {
      _activeScrubCount++;
      _isScrubbingLegacyKeychainNotifier.value = true;
    }
    var scrubbed = 0;
    try {
      await _enqueueLegacyPrefsWrite(() async {
        await _prefs.setBool(prefKeyRememberCredentials, false);
        await _prefs.setBool(prefKeyRememberVaultKey, false);
      });
      if (!scrubberSupported) {
        return 0;
      }

      final sw = Stopwatch()..start();

      Future<bool> deleteBounded(String account) async {
        final remaining = timeout - sw.elapsed;
        if (remaining <= Duration.zero) {
          return false;
        }
        try {
          return await _keychain.deleteSecret(account).timeout(remaining);
        } catch (e) {
          debugPrint(
            'AppPersistenceService.scrubLegacyKeychainSecrets($account) error: $e',
          );
          return false;
        }
      }

      if (await deleteBounded(keychainAccountS3Credentials)) {
        scrubbed++;
      }
      if (await deleteBounded(keychainAccountVaultDerivedKey)) {
        scrubbed++;
      }
    } finally {
      if (scrubberSupported) {
        if (_activeScrubCount > 0) {
          _activeScrubCount--;
        }
        _isScrubbingLegacyKeychainNotifier.value = _activeScrubCount > 0;
      }
    }
    return scrubbed;
  }

  /// Restores non-sensitive preferences into [session] and scrubs any legacy
  /// OS Keychain entries without ever importing secrets into [session] (`33.1`).
  Future<PersistedPreferenceSnapshot> restoreIntoSession(
    S3NomiSession session, {
    Duration keychainTimeout = defaultKeychainHydrationTimeout,
  }) async {
    final snap = await restorePreferencesIntoSession(session);
    await scrubLegacyKeychainSecrets(timeout: keychainTimeout);
    return snap;
  }

  Future<void> persistUiPreferencesFromSession(S3NomiSession session) async {
    if (session.isDisposed) return;
    final designSystemName = session.getDesignSystem().name;
    final themeModeName = session.getThemeMode().name;
    final colorPresetName = session.getColorPreset().name;
    final screenLayoutName = session.getScreenLayoutPreference().name;
    final languageName = session.getLanguagePreference().name;
    final fastMode = session.isFastMode();
    final allowEnterpriseOsRoots = session.allowEnterpriseOsRoots();
    final privacyProxyRead = session.privacyProxyRead();

    await _prefs.setString(prefKeyDesignSystem, designSystemName);
    await _prefs.setString(prefKeyThemeMode, themeModeName);
    await _prefs.setString(prefKeyColorPreset, colorPresetName);
    await _prefs.setString(prefKeyScreenLayout, screenLayoutName);
    await _prefs.setString(prefKeyLanguage, languageName);
    await _prefs.setBool(prefKeyFastMode, fastMode);
    await _prefs.setBool(prefKeyAllowEnterpriseOsRoots, allowEnterpriseOsRoots);
    await _prefs.setBool(prefKeyPrivacyProxyRead, privacyProxyRead);
  }

  Future<void> persistActiveBucket(String bucketName) async {
    final clean = _sanitizePersistedBucket(bucketName);
    await _prefs.setString(prefKeyBucket, clean);
  }

  /// Legacy toggle setter retained strictly to scrub any stale OS Keychain entries
  /// and force `rememberCredentials`/`rememberVaultKey` preferences to `false` (`33.1`).
  Future<void> setRememberToggles({
    required bool rememberCredentials,
    required bool rememberVaultKey,
  }) async {
    await scrubLegacyKeychainSecrets();
  }

  /// Persists non-sensitive connection profile, active [VaultUnlockPosture],
  /// monotonic `SECURITY_EPOCH`, and UI preferences on successful gateway
  /// authentication while scrubbing any legacy OS Keychain entries (`33.1`).
  Future<void> persistConnectionSuccess({
    required S3NomiSession session,
    bool rememberCredentials = false,
    bool rememberVaultKey = false,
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
    var posture = VaultUnlockPosture.ephemeralRamOnly;
    try {
      posture = session.getUnlockPosture();
    } on NoSuchMethodError {
      // Minimal test session mocks may not implement 33.1 posture methods.
    }
    await persistVaultUnlockPosture(posture);
    await persistUiPreferencesFromSession(session);
    await persistVaultEpochState();
    await updateMaxSeenSecurityEpoch();
    await scrubLegacyKeychainSecrets();
  }

  /// Locks the vault immediately (`session.lockVault()`) and scrubs legacy OS
  /// Keychain vault entries (`33.1`).
  Future<void> lockVault(S3NomiSession session) async {
    session.lockVault();
    scrubPlatformOobWebCaches();
    await _enqueueLegacyPrefsWrite(() async {
      await _prefs.setBool(prefKeyRememberVaultKey, false);
    });
    if (isLegacyKeychainScrubberSupported()) {
      try {
        await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
      } catch (e) {
        debugPrint('AppPersistenceService.lockVault scrub warning: $e');
      }
    }
  }

  /// Zeroizes all S3 credentials + vault key in memory (`session.forgetCredentials()`)
  /// and scrubs all legacy secrets from the OS Keychain (`33.1`).
  Future<void> forgetAllCredentials(S3NomiSession session) async {
    session.forgetCredentials();
    scrubPlatformOobWebCaches();
    await scrubLegacyKeychainSecrets();
  }
}
