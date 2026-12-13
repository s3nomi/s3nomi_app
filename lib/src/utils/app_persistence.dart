import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../l10n/app_language.dart';
import '../rust/api/client.dart';
import 'keychain_bridge.dart';
import 'platform_io.dart';
import 's3nomi_ffi_validators.dart' show isRustFfiReady;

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
  final bool allowEnterpriseOsRoots;
  final bool privacyProxyRead;
  final bool rememberCredentials;
  final bool rememberVaultKey;
  final String? vaultEpochStateJson;
  final BigInt? persistedUpdaterMaxSeenSeq;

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
    required this.rememberCredentials,
    required this.rememberVaultKey,
    this.vaultEpochStateJson,
    this.persistedUpdaterMaxSeenSeq,
  });
}

class KeychainHydrationResult {
  final PersistedPreferenceSnapshot snapshot;
  final String accessKey;
  final String secretKey;
  final String? vaultKeyHex;
  final bool importedVaultKey;
  final bool timedOut;
  final bool hadError;
  final bool invalidatedCredentials;
  final bool invalidatedVaultKey;

  const KeychainHydrationResult({
    required this.snapshot,
    this.accessKey = '',
    this.secretKey = '',
    this.vaultKeyHex,
    this.importedVaultKey = false,
    this.timedOut = false,
    this.hadError = false,
    this.invalidatedCredentials = false,
    this.invalidatedVaultKey = false,
  });

  bool get hasCredentials => accessKey.isNotEmpty && secretKey.isNotEmpty;
}

class KeychainHydrationEvent {
  final S3NomiSession session;
  final KeychainHydrationResult result;
  final int generation;
  final int hydrationSequence;
  final int startCredentialsInvalidationEpoch;
  final int startVaultKeyInvalidationEpoch;

  const KeychainHydrationEvent({
    required this.session,
    required this.result,
    required this.generation,
    this.hydrationSequence = 0,
    this.startCredentialsInvalidationEpoch = 0,
    this.startVaultKeyInvalidationEpoch = 0,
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
  static const String prefKeyAllowEnterpriseOsRoots =
      's3nomi.ui.allow_enterprise_os_roots';
  static const String prefKeyPrivacyProxyRead = 's3nomi.ui.privacy_proxy_read';
  static const String prefKeyRememberCredentials =
      's3nomi.pref.remember_credentials';
  static const String prefKeyRememberVaultKey =
      's3nomi.pref.remember_vault_key';
  static const String prefKeyCustomOobBootstrapSeeds =
      's3nomi.pref.custom_oob_bootstrap_seeds';
  static const String prefKeyVaultEpochState = 's3nomi_vault_epoch_state_v1';
  static const String prefKeyUpdaterMaxSeenSeq =
      's3nomi_updater_max_seen_seq_v1';

  static const String keychainAccountS3Credentials = 's3_credentials_v1';
  static const String keychainAccountVaultDerivedKey = 'vault_derived_key_v1';
  static const Duration defaultKeychainHydrationTimeout = Duration(seconds: 4);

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
  final ValueNotifier<bool> _isHydratingKeychainNotifier = ValueNotifier<bool>(
    false,
  );
  final ValueNotifier<KeychainHydrationEvent?> _hydrationEventNotifier =
      ValueNotifier<KeychainHydrationEvent?>(null);
  int _activeHydrationCount = 0;
  int _hydrationGeneration = 0;
  int _nextHydrationSequence = 0;
  int _credentialsInvalidationEpoch = 0;
  int _vaultKeyInvalidationEpoch = 0;
  final Expando<int> _sessionCredentialsInvalidationEpochs = Expando<int>(
    's3nomiCredentialsInvalidationEpoch',
  );
  final Expando<int> _sessionVaultKeyInvalidationEpochs = Expando<int>(
    's3nomiVaultKeyInvalidationEpoch',
  );
  Future<void>? _pendingRememberPrefsWrite;
  Future<void>? _pendingVaultEpochWrite;
  Future<void>? _pendingUpdaterSeqWrite;
  bool? _knownRememberCredentials;
  bool? _knownRememberVaultKey;
  int _rememberPrefsEpoch = 0;

  ValueListenable<bool> get isHydratingKeychainListenable =>
      _isHydratingKeychainNotifier;
  bool get isHydratingKeychain => _isHydratingKeychainNotifier.value;
  ValueListenable<KeychainHydrationEvent?> get hydrationEventListenable =>
      _hydrationEventNotifier;
  int get currentHydrationSequence => _nextHydrationSequence;
  int get credentialsInvalidationEpoch => _credentialsInvalidationEpoch;
  int get vaultKeyInvalidationEpoch => _vaultKeyInvalidationEpoch;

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

  Future<void> _enqueueRememberPrefsWrite(Future<void> Function() writeFn) {
    final prior = _pendingRememberPrefsWrite;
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
        if (identical(_pendingRememberPrefsWrite, next)) {
          _pendingRememberPrefsWrite = null;
        }
      }
    }

    next = runWrite();
    _pendingRememberPrefsWrite = next;
    return next;
  }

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
    final pendingWrite = _pendingRememberPrefsWrite;
    if (pendingWrite != null) {
      try {
        await pendingWrite;
      } catch (_) {}
    }
    final pendingEpochWrite = _pendingVaultEpochWrite;
    if (pendingEpochWrite != null) {
      try {
        await pendingEpochWrite;
      } catch (_) {}
    }
    final pendingUpdaterSeqWrite = _pendingUpdaterSeqWrite;
    if (pendingUpdaterSeqWrite != null) {
      try {
        await pendingUpdaterSeqWrite;
      } catch (_) {}
    }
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
    final vaultEpochStateJson = await _prefs.getString(prefKeyVaultEpochState);
    final rawUpdaterSeq = await _prefs.getString(prefKeyUpdaterMaxSeenSeq);
    final parsedUpdaterSeq = rawUpdaterSeq == null
        ? null
        : BigInt.tryParse(rawUpdaterSeq.trim());
    final persistedUpdaterMaxSeenSeq =
        (parsedUpdaterSeq != null && parsedUpdaterSeq >= BigInt.zero)
        ? parsedUpdaterSeq
        : null;

    final keychainSupported = isOsKeychainSupported();
    final readEpoch = _rememberPrefsEpoch;
    final rememberCreds =
        keychainSupported &&
        (await _prefs.getBool(prefKeyRememberCredentials) ?? false);
    final rememberVault =
        keychainSupported &&
        rememberCreds &&
        (await _prefs.getBool(prefKeyRememberVaultKey) ?? false);
    if (_rememberPrefsEpoch == readEpoch) {
      _knownRememberCredentials = rememberCreds;
      _knownRememberVaultKey = rememberVault;
    }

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
      rememberCredentials: rememberCreds,
      rememberVaultKey: rememberVault,
      vaultEpochStateJson: vaultEpochStateJson,
      persistedUpdaterMaxSeenSeq: persistedUpdaterMaxSeenSeq,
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
    // Restored profile remains unverified/inactive until the user clicks Connect (`29.30`).
    session.setGatewaySessionActive(active: false);
  }

  /// Restores non-sensitive UI & connection profile preferences from `SharedPreferences`
  /// into [session] without invoking any OS Keychain / D-Bus calls (`31.11`).
  Future<PersistedPreferenceSnapshot> restorePreferencesIntoSession(
    S3NomiSession session,
  ) async {
    final snap = await loadSnapshot();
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
    return snap;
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

  /// Asynchronously hydrates opt-in OS Keychain credentials and derived vault key
  /// into [session] under a bounded [timeout], notifying listeners cleanly on completion
  /// or timeout without blocking `runApp()` (`31.11`).
  Future<KeychainHydrationResult> hydrateKeychainSecretsIntoSession(
    S3NomiSession session, {
    PersistedPreferenceSnapshot? snapshot,
    Duration timeout = defaultKeychainHydrationTimeout,
  }) async {
    final hydrationSequence = ++_nextHydrationSequence;
    final startCredsEpoch = _credentialsInvalidationEpoch;
    final startVaultEpoch = _vaultKeyInvalidationEpoch;
    final startSessionCredsEpoch =
        _sessionCredentialsInvalidationEpochs[session] ?? 0;
    final startSessionVaultEpoch =
        _sessionVaultKeyInvalidationEpochs[session] ?? 0;

    bool isCredentialsInvalidated() =>
        _credentialsInvalidationEpoch != startCredsEpoch ||
        (_sessionCredentialsInvalidationEpochs[session] ?? 0) !=
            startSessionCredsEpoch;

    bool isVaultKeyInvalidated() =>
        isCredentialsInvalidated() ||
        _vaultKeyInvalidationEpoch != startVaultEpoch ||
        (_sessionVaultKeyInvalidationEpochs[session] ?? 0) !=
            startSessionVaultEpoch;

    var snap = snapshot ?? await loadSnapshot();
    if (snapshot != null) {
      final keychainOk = isOsKeychainSupported();
      final effectiveCreds =
          keychainOk &&
          !isCredentialsInvalidated() &&
          (_knownRememberCredentials ?? snap.rememberCredentials);
      final effectiveVault =
          effectiveCreds &&
          !isVaultKeyInvalidated() &&
          (_knownRememberVaultKey ?? snap.rememberVaultKey);
      if (effectiveCreds != snap.rememberCredentials ||
          effectiveVault != snap.rememberVaultKey) {
        snap = PersistedPreferenceSnapshot(
          endpoint: snap.endpoint,
          tenant: snap.tenant,
          bucket: snap.bucket,
          designSystem: snap.designSystem,
          themeMode: snap.themeMode,
          colorPreset: snap.colorPreset,
          screenLayoutPref: snap.screenLayoutPref,
          languagePreference: snap.languagePreference,
          fastMode: snap.fastMode,
          allowEnterpriseOsRoots: snap.allowEnterpriseOsRoots,
          privacyProxyRead: snap.privacyProxyRead,
          rememberCredentials: effectiveCreds,
          rememberVaultKey: effectiveVault,
          vaultEpochStateJson: snap.vaultEpochStateJson,
          persistedUpdaterMaxSeenSeq: snap.persistedUpdaterMaxSeenSeq,
        );
      }
    }

    if (session.isDisposed ||
        !isOsKeychainSupported() ||
        !snap.rememberCredentials ||
        isCredentialsInvalidated()) {
      return KeychainHydrationResult(
        snapshot: snap,
        invalidatedCredentials: isCredentialsInvalidated(),
        invalidatedVaultKey: isVaultKeyInvalidated(),
      );
    }

    _activeHydrationCount++;
    _isHydratingKeychainNotifier.value = true;

    var restoredAccessKey = '';
    var restoredSecretKey = '';
    String? restoredVaultKeyHex;
    var importedVaultKey = false;
    var timedOut = false;
    var hadError = false;
    final sw = Stopwatch()..start();

    Future<String?> readBounded(String account) {
      final remaining = timeout - sw.elapsed;
      if (remaining <= Duration.zero) {
        return Future<String?>.error(
          TimeoutException('OS Keychain lookup timed out', timeout),
        );
      }
      return _keychain.readSecret(account).timeout(remaining);
    }

    Future<void> deleteBestEffort(String account) async {
      final remaining = timeout - sw.elapsed;
      if (remaining <= Duration.zero) return;
      try {
        await _keychain.deleteSecret(account).timeout(remaining);
      } catch (_) {}
    }

    try {
      final rawCreds = await readBounded(keychainAccountS3Credentials);
      if (!isCredentialsInvalidated() &&
          rawCreds != null &&
          rawCreds.isNotEmpty) {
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
              await deleteBestEffort(keychainAccountS3Credentials);
              await deleteBestEffort(keychainAccountVaultDerivedKey);
            }
          }
        } catch (_) {
          await deleteBestEffort(keychainAccountS3Credentials);
        }
      }

      if (snap.rememberVaultKey &&
          !isVaultKeyInvalidated() &&
          restoredAccessKey.isNotEmpty &&
          restoredSecretKey.isNotEmpty &&
          snap.tenant.isNotEmpty) {
        try {
          final rawVault = await readBounded(keychainAccountVaultDerivedKey);
          if (!isVaultKeyInvalidated() &&
              rawVault != null &&
              rawVault.isNotEmpty) {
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
                  restoredVaultKeyHex = keyHex;
                } else {
                  await deleteBestEffort(keychainAccountVaultDerivedKey);
                }
              }
            } catch (_) {
              await deleteBestEffort(keychainAccountVaultDerivedKey);
            }
          }
        } on TimeoutException {
          timedOut = true;
        } catch (e) {
          hadError = true;
          debugPrint(
            'AppPersistenceService.hydrateKeychainSecretsIntoSession vault key error: $e',
          );
        }
      }
    } on TimeoutException {
      timedOut = true;
    } catch (e) {
      hadError = true;
      debugPrint(
        'AppPersistenceService.hydrateKeychainSecretsIntoSession error: $e',
      );
    } finally {
      if (isCredentialsInvalidated()) {
        restoredAccessKey = '';
        restoredSecretKey = '';
      }
      if (isVaultKeyInvalidated()) {
        restoredVaultKeyHex = null;
      }

      if (!isCredentialsInvalidated() &&
          !session.isDisposed &&
          !session.isGatewaySessionActive() &&
          restoredAccessKey.isNotEmpty &&
          restoredSecretKey.isNotEmpty) {
        final curCfg = session.getConfig();
        final sameEndpoint =
            _normalizeEndpointKey(curCfg.endpoint) ==
            _normalizeEndpointKey(snap.endpoint);
        final sameTenant = curCfg.tenant.trim() == snap.tenant;
        if (sameEndpoint &&
            sameTenant &&
            curCfg.accessKey.trim().isEmpty &&
            curCfg.secretKey.trim().isEmpty) {
          session.updateConfig(
            config: ConnectionConfig(
              endpoint: curCfg.endpoint,
              tenant: curCfg.tenant,
              bucket: curCfg.bucket,
              accessKey: restoredAccessKey,
              secretKey: restoredSecretKey,
              passphrase: curCfg.passphrase,
            ),
          );
          if (!isVaultKeyInvalidated() &&
              restoredVaultKeyHex != null &&
              curCfg.passphrase.trim().isEmpty &&
              !session.hasVaultKey()) {
            session.importVaultKeyHex(hexKey: restoredVaultKeyHex);
            importedVaultKey = true;
          }
          session.setGatewaySessionActive(active: false);
        }
      }

      if (_activeHydrationCount > 0) {
        _activeHydrationCount--;
      }
      _isHydratingKeychainNotifier.value = _activeHydrationCount > 0;
    }

    final finalCredsInvalidated = isCredentialsInvalidated();
    final finalVaultInvalidated = isVaultKeyInvalidated();
    if (finalCredsInvalidated) {
      restoredAccessKey = '';
      restoredSecretKey = '';
    }
    if (finalVaultInvalidated) {
      restoredVaultKeyHex = null;
      importedVaultKey = false;
    }
    final effectiveSnapshot = (finalCredsInvalidated || finalVaultInvalidated)
        ? PersistedPreferenceSnapshot(
            endpoint: snap.endpoint,
            tenant: snap.tenant,
            bucket: snap.bucket,
            designSystem: snap.designSystem,
            themeMode: snap.themeMode,
            colorPreset: snap.colorPreset,
            screenLayoutPref: snap.screenLayoutPref,
            languagePreference: snap.languagePreference,
            fastMode: snap.fastMode,
            allowEnterpriseOsRoots: snap.allowEnterpriseOsRoots,
            privacyProxyRead: snap.privacyProxyRead,
            rememberCredentials: finalCredsInvalidated
                ? false
                : snap.rememberCredentials,
            rememberVaultKey: (finalCredsInvalidated || finalVaultInvalidated)
                ? false
                : snap.rememberVaultKey,
            vaultEpochStateJson: snap.vaultEpochStateJson,
            persistedUpdaterMaxSeenSeq: snap.persistedUpdaterMaxSeenSeq,
          )
        : snap;

    final result = KeychainHydrationResult(
      snapshot: effectiveSnapshot,
      accessKey: restoredAccessKey,
      secretKey: restoredSecretKey,
      vaultKeyHex: restoredVaultKeyHex,
      importedVaultKey: importedVaultKey,
      timedOut: timedOut,
      hadError: hadError,
      invalidatedCredentials: finalCredsInvalidated,
      invalidatedVaultKey: finalVaultInvalidated,
    );
    _hydrationEventNotifier.value = KeychainHydrationEvent(
      session: session,
      result: result,
      generation: ++_hydrationGeneration,
      hydrationSequence: hydrationSequence,
      startCredentialsInvalidationEpoch: startCredsEpoch,
      startVaultKeyInvalidationEpoch: startVaultEpoch,
    );
    return result;
  }

  /// Restores non-sensitive preferences and (on native OS Keychains when opted in)
  /// saved S3 credentials + tenant-bound 256-bit vault key into [session] on startup.
  Future<PersistedPreferenceSnapshot> restoreIntoSession(
    S3NomiSession session, {
    Duration keychainTimeout = defaultKeychainHydrationTimeout,
  }) async {
    final snap = await restorePreferencesIntoSession(session);
    await hydrateKeychainSecretsIntoSession(
      session,
      snapshot: snap,
      timeout: keychainTimeout,
    );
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

  Future<void> setRememberToggles({
    required bool rememberCredentials,
    required bool rememberVaultKey,
  }) async {
    final keychainOk = isOsKeychainSupported();
    final effCreds = keychainOk && rememberCredentials;
    final effVault = effCreds && rememberVaultKey;
    _rememberPrefsEpoch++;
    _knownRememberCredentials = effCreds;
    _knownRememberVaultKey = effVault;
    if (!effCreds) {
      _credentialsInvalidationEpoch++;
      _vaultKeyInvalidationEpoch++;
    } else if (!effVault) {
      _vaultKeyInvalidationEpoch++;
    }
    await _enqueueRememberPrefsWrite(() async {
      await _prefs.setBool(prefKeyRememberCredentials, effCreds);
      await _prefs.setBool(prefKeyRememberVaultKey, effVault);
    });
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
    await persistVaultEpochState();

    final keychainOk = isOsKeychainSupported();
    final effCreds = keychainOk && rememberCredentials;
    final effVault = effCreds && rememberVaultKey;
    _rememberPrefsEpoch++;
    _knownRememberCredentials = effCreds;
    _knownRememberVaultKey = effVault;
    if (!effCreds) {
      _credentialsInvalidationEpoch++;
      _vaultKeyInvalidationEpoch++;
      _sessionCredentialsInvalidationEpochs[session] =
          (_sessionCredentialsInvalidationEpochs[session] ?? 0) + 1;
      _sessionVaultKeyInvalidationEpochs[session] =
          (_sessionVaultKeyInvalidationEpochs[session] ?? 0) + 1;
    } else if (!effVault) {
      _vaultKeyInvalidationEpoch++;
      _sessionVaultKeyInvalidationEpochs[session] =
          (_sessionVaultKeyInvalidationEpochs[session] ?? 0) + 1;
    }
    await _enqueueRememberPrefsWrite(() async {
      await _prefs.setBool(prefKeyRememberCredentials, effCreds);
      await _prefs.setBool(prefKeyRememberVaultKey, effVault);
    });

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
    _rememberPrefsEpoch++;
    _knownRememberVaultKey = false;
    _vaultKeyInvalidationEpoch++;
    _sessionVaultKeyInvalidationEpochs[session] =
        (_sessionVaultKeyInvalidationEpochs[session] ?? 0) + 1;
    session.lockVault();
    scrubPlatformOobWebCaches();
    await _enqueueRememberPrefsWrite(() async {
      await _prefs.setBool(prefKeyRememberVaultKey, false);
    });
    if (isOsKeychainSupported()) {
      await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
    }
  }

  /// Zeroizes all S3 credentials + vault key in memory (`session.forgetCredentials()`)
  /// and deletes all saved secrets from the OS Keychain.
  Future<void> forgetAllCredentials(S3NomiSession session) async {
    _rememberPrefsEpoch++;
    _knownRememberCredentials = false;
    _knownRememberVaultKey = false;
    _credentialsInvalidationEpoch++;
    _vaultKeyInvalidationEpoch++;
    _sessionCredentialsInvalidationEpochs[session] =
        (_sessionCredentialsInvalidationEpochs[session] ?? 0) + 1;
    _sessionVaultKeyInvalidationEpochs[session] =
        (_sessionVaultKeyInvalidationEpochs[session] ?? 0) + 1;
    session.forgetCredentials();
    scrubPlatformOobWebCaches();
    await _enqueueRememberPrefsWrite(() async {
      await _prefs.setBool(prefKeyRememberCredentials, false);
      await _prefs.setBool(prefKeyRememberVaultKey, false);
    });
    if (isOsKeychainSupported()) {
      await _keychain.deleteSecret(keychainAccountS3Credentials);
      await _keychain.deleteSecret(keychainAccountVaultDerivedKey);
    }
  }
}
