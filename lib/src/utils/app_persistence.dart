import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../l10n/app_language.dart';
import '../rust/api/client.dart';
import 'diagnostic_logger.dart';
import 'platform_io.dart';
import 's3nomi_ffi_validators.dart' show isRustFfiReady;
import 'web_runtime_config.dart';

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

/// User preference for eligible Fast Mode uploads containing files under 18 MB.
enum ShareableUploadPreference { ask, always, never }

/// Decimal 18 MB standalone/sync quota floor used when deciding whether to prompt
/// for immediate link-sharing on eligible Fast Mode uploads.
const int kStandaloneSyncQuotaFloorBytes = 18000000;

/// Estimates the `S3N\x03` framed ciphertext wire length for [plaintextBytes].
///
/// Matches the 32-byte `EnvelopeHeaderV3` header plus 16-byte Poly1305 tag per
/// `8 MiB` STREAM frame (minimum 1 frame, yielding `48` bytes for a 0-byte payload).
int estimateS3nV3CiphertextBytes(int plaintextBytes) {
  final safeLen = plaintextBytes < 0 ? 0 : plaintextBytes;
  final chunks = math.max(1, (safeLen + 8388607) ~/ 8388608);
  return 32 + safeLen + chunks * 16;
}

/// Returns `true` when [plaintextBytes] already exceeds the 18 MB standalone/sync
/// quota floor once encrypted with `S3N\x03`.
bool isAlreadyLargeForStandaloneSync(int plaintextBytes) =>
    estimateS3nV3CiphertextBytes(plaintextBytes) >
    kStandaloneSyncQuotaFloorBytes;

/// Estimates the minimum standalone sync quota cost in bytes for an object.
int estimateStandaloneQuotaCostBytes(int objectSizeBytes) => math.max(
  kStandaloneSyncQuotaFloorBytes,
  objectSizeBytes < 0 ? 0 : objectSizeBytes,
);

/// Formats a byte count in decimal MB/GB for concise quota notices.
String formatStandaloneQuotaMbLabel(int bytes) {
  final safe = bytes < 0 ? 0 : bytes;
  if (safe >= 1000000000) {
    final gb = safe / 1000000000.0;
    return '${gb.toStringAsFixed(gb >= 10 ? 0 : 1)} GB';
  }
  final mb = safe / 1000000.0;
  return '${mb.toStringAsFixed(mb >= 100 || (mb % 1).abs() < 0.05 ? 0 : 1)} MB';
}

/// Resolves whether an upload flow should display the shareable-upload prompt
/// or auto-select standalone vs Fast Mode without prompting.
({bool shouldPrompt, bool defaultAllowLinkSharing})
resolveUploadShareableDecision({
  required bool sharesEligible,
  required bool? explicitAllowLinkSharing,
  required bool fastMode,
  required Iterable<int> plaintextSizes,
  required ShareableUploadPreference savedPreference,
}) {
  if (!sharesEligible) {
    return (shouldPrompt: false, defaultAllowLinkSharing: false);
  }
  if (explicitAllowLinkSharing != null) {
    return (
      shouldPrompt: false,
      defaultAllowLinkSharing: explicitAllowLinkSharing,
    );
  }
  if (!fastMode) {
    return (shouldPrompt: false, defaultAllowLinkSharing: true);
  }
  final sizes = plaintextSizes.toList(growable: false);
  if (sizes.isNotEmpty && sizes.every(isAlreadyLargeForStandaloneSync)) {
    return (shouldPrompt: false, defaultAllowLinkSharing: true);
  }
  return switch (savedPreference) {
    ShareableUploadPreference.always => (
      shouldPrompt: false,
      defaultAllowLinkSharing: true,
    ),
    ShareableUploadPreference.never => (
      shouldPrompt: false,
      defaultAllowLinkSharing: false,
    ),
    ShareableUploadPreference.ask => (
      shouldPrompt: true,
      defaultAllowLinkSharing: false,
    ),
  };
}

/// Resolves the effective `standalone` / shareable flag for an individual file.
///
/// Even when the user selects Standard Fast upload for a mixed batch, any file
/// whose `S3N\x03` ciphertext already exceeds 18 MB is uploaded standalone.
bool resolveEffectiveFileAllowLinkSharing({
  required bool sharesEligible,
  required bool selectionAllowLinkSharing,
  required int plaintextBytes,
  bool? explicitAllowLinkSharing,
}) {
  if (!sharesEligible) return false;
  if (explicitAllowLinkSharing != null) return explicitAllowLinkSharing;
  if (selectionAllowLinkSharing) return true;
  return isAlreadyLargeForStandaloneSync(plaintextBytes);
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
  final VaultUnlockPosture vaultUnlockPosture;
  final bool hasExplicitVaultUnlockPosture;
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
    this.vaultUnlockPosture = VaultUnlockPosture.ephemeralRamOnly,
    this.hasExplicitVaultUnlockPosture = false,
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
/// and explicit opt-in Web `.s3nomi-profile.v3` AEAD blobs.
class AppPersistenceService {
  static final Expando<bool> _authenticatedGatewaySessions = Expando<bool>(
    'authenticatedGatewaySessions',
  );

  /// Records that [session] completed a genuine online gateway login/unlock
  /// (distinguishing it from pre-populated unverified `ConnectionConfig`
  /// instances where Rust `isGatewaySessionActive()` defaults to `true`).
  static void markGatewaySessionAuthenticated(S3NomiSession session) {
    if (!session.isDisposed) {
      _authenticatedGatewaySessions[session] = true;
    }
  }

  /// Clears the authenticated-session marker for [session] on lock, forget, or
  /// recovery exit so login tabs immediately reappear.
  static void clearGatewaySessionAuthenticated(S3NomiSession session) {
    _authenticatedGatewaySessions[session] = false;
  }

  /// Returns whether [session] previously completed an online gateway login or
  /// unlock and has not since been disposed or cleared.
  static bool isGatewaySessionAuthenticated(S3NomiSession session) {
    return !session.isDisposed &&
        (_authenticatedGatewaySessions[session] == true);
  }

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
  static const String prefKeyShareableUploadPreference =
      's3nomi.pref.shareable_upload_preference';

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

  @visibleForTesting
  static bool? debugIsWebOverride;

  final PreferencesBackend _prefs;
  final bool? _explicitForceWebMode;
  Future<void>? _pendingVaultEpochWrite;
  Future<void>? _pendingUpdaterSeqWrite;
  Future<void>? _pendingSecurityEpochWrite;

  bool get isWebEnvironment =>
      _explicitForceWebMode ?? debugIsWebOverride ?? kIsWeb;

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

  AppPersistenceService({PreferencesBackend? prefs, bool? forceWebMode})
    : _prefs = prefs ?? SharedPreferencesBackend(),
      _explicitForceWebMode = forceWebMode;

  /// OS Keychain secret storage is permanently disabled in `33.1`.
  bool isOsKeychainSupported() => false;

  static String _sanitizePersistedEndpoint(String? raw) {
    final fallback = kIsWeb
        ? resolveDefaultWebS3Endpoint(Uri.base)
        : ConnectionConfig.defaultConfig().endpoint;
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

  /// Optional test/override path for `.s3nomi-profile.v3` used by
  /// `ConnectionAuthController.debugCustomSealedProfilePathOverride`.
  static String? debugCustomSealedProfilePathOverride;

  /// Persists the KDF `tenant` hint solely so 1-passphrase `.s3nomi-profile.v3`
  /// unlock works without pre-filling Advanced Entry fields on startup.
  Future<void> saveSealedProfileTenantHint(String tenant) async {
    final clean = _sanitizePersistedTenant(tenant);
    if (clean.isEmpty) {
      await _prefs.remove(prefKeyTenant);
    } else {
      await _prefs.setString(prefKeyTenant, clean);
    }
  }

  /// Reads the stored KDF `tenant` hint for unsealing `.s3nomi-profile.v3`.
  Future<String> loadSealedProfileTenantHint() async {
    return _sanitizePersistedTenant(await _prefs.getString(prefKeyTenant));
  }

  /// Removes any stored KDF `tenant` hint from `SharedPreferences`.
  Future<void> clearSealedProfileTenantHint() async {
    await _prefs.remove(prefKeyTenant);
  }

  Future<PersistedPreferenceSnapshot> loadSnapshot() async {
    await _awaitPendingPreferenceWrites();
    final endpoint = _sanitizePersistedEndpoint(
      await _prefs.getString(prefKeyEndpoint),
    );
    // Never persist or restore default bucket in SharedPreferences; `.s3nomi-profile.v3`
    // stores the bucket encrypted inside its AEAD payload.
    if (await _prefs.getString(prefKeyBucket) != null) {
      await _prefs.remove(prefKeyBucket);
    }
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
    // On Web Vault sessions, browser-extension VPNs/proxies do not tunnel
    // WebRTC UDP, so default unset `privacyProxyRead` to true to avoid
    // unsolicited non-proxied UDP IP exposure until the user explicitly opts out.
    // On native desktop/mobile (L3 OS TUN VPNs), preserve default false.
    final privacyProxyRead =
        await _prefs.getBool(prefKeyPrivacyProxyRead) ?? isWebEnvironment;
    final rawPosture = await _prefs.getString(prefKeyVaultUnlockPosture);
    final hasExplicitVaultUnlockPosture =
        rawPosture != null && rawPosture.trim().isNotEmpty;
    final defaultPosture = isWebEnvironment
        ? VaultUnlockPosture.ephemeralRamOnly
        : VaultUnlockPosture.sealedLocalProfile;
    final parsedPosture = _parseEnumByName(
      VaultUnlockPosture.values,
      rawPosture,
      defaultPosture,
    );
    final vaultUnlockPosture =
        parsedPosture == VaultUnlockPosture.coldKitOrGuardian
        ? defaultPosture
        : parsedPosture;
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
    // Keep `loadSnapshot()` 100% pure `_prefs` (never await native Rust FRB file
    // probes here, which would deadlock Flutter `FakeAsync` tests). On Web we can
    // scrub stale `prefKeyTenant` immediately; on Native, `ConnectionAuthController`
    // scrubs it after probing `hasNativeSealedProfile`.
    final String tenant;
    if (isWebEnvironment && !hasWebSealedProfile) {
      if (await _prefs.getString(prefKeyTenant) != null) {
        await _prefs.remove(prefKeyTenant);
      }
      tenant = '';
    } else {
      tenant = _sanitizePersistedTenant(await _prefs.getString(prefKeyTenant));
    }
    const bucket = '';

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
      vaultUnlockPosture: vaultUnlockPosture,
      hasExplicitVaultUnlockPosture: hasExplicitVaultUnlockPosture,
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
        // Never pre-fill Advanced Entry Tenant ID or Default Bucket on startup.
        tenant: '',
        bucket: '',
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
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'persistence.vault_epoch_restore',
          stackTrace: st,
        );
        debugPrint(
          'AppPersistenceService.restorePreferencesIntoSession vault epoch restore warning: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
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
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'persistence.updater_seq_restore',
          stackTrace: st,
        );
        debugPrint(
          'AppPersistenceService.restorePreferencesIntoSession updater max seq restore warning: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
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
  /// file on disk (`33.1`), along with any stored tenant KDF hint or legacy bucket key.
  Future<bool> wipeSealedLocalProfile({String? customPath}) async {
    final hadWeb = await hasWebOptInSealedProfile();
    await _prefs.remove(prefKeyWebOptInSealedProfileB64);
    await _prefs.setBool(prefKeyWebSealedProfileConsent, false);
    await _prefs.remove(prefKeyTenant);
    await _prefs.remove(prefKeyBucket);
    var deletedNative = false;
    if (!isWebEnvironment && isRustFfiReady) {
      try {
        deletedNative = await deleteNativeSealedProfile(customPath: customPath);
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'persistence.wipe_sealed_profile',
          stackTrace: st,
        );
        debugPrint(
          'AppPersistenceService.wipeSealedLocalProfile native delete warning: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
        );
      }
    }
    return hadWeb || deletedNative;
  }

  /// Securely wipes any Web opt-in sealed profile ciphertext and native
  /// `.s3nomi-profile.v3` file on disk, propagating I/O errors and verifying
  /// post-wipe absence rather than swallowing failures.
  Future<bool> wipeSealedLocalProfileStrict({String? customPath}) async {
    final hadWeb = await hasWebOptInSealedProfile();
    await _prefs.remove(prefKeyWebOptInSealedProfileB64);
    await _prefs.setBool(prefKeyWebSealedProfileConsent, false);
    if (await hasWebOptInSealedProfile()) {
      throw StateError(
        'Web sealed profile remained in local storage after wipe attempt',
      );
    }
    var deletedNative = false;
    if (!isWebEnvironment && isRustFfiReady) {
      deletedNative = await deleteNativeSealedProfile(customPath: customPath);
      if (await hasNativeSealedProfile(customPath: customPath)) {
        throw StateError(
          'Sealed local profile remained on disk after wipe attempt',
        );
      }
    }
    await _prefs.remove(prefKeyTenant);
    await _prefs.remove(prefKeyBucket);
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
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'persistence.updater_seq_export',
          stackTrace: st,
        );
        debugPrint(
          'AppPersistenceService.persistUpdaterMaxSeenSeq export warning: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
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
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'persistence.vault_epoch_export',
        stackTrace: st,
      );
      debugPrint(
        'AppPersistenceService.persistVaultEpochState export warning: '
        '${AppDiagnosticLogger.instance.redact('$e')}',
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

  /// Restores non-sensitive preferences into [session] (`33.1`, `45.1`).
  Future<PersistedPreferenceSnapshot> restoreIntoSession(
    S3NomiSession session,
  ) => restorePreferencesIntoSession(session);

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

  Future<ShareableUploadPreference> loadShareableUploadPreference() async {
    return _parseEnumByName(
      ShareableUploadPreference.values,
      await _prefs.getString(prefKeyShareableUploadPreference),
      ShareableUploadPreference.ask,
    );
  }

  Future<void> setShareableUploadPreference(
    ShareableUploadPreference preference,
  ) async {
    await _prefs.setString(prefKeyShareableUploadPreference, preference.name);
  }

  /// Removes any legacy persisted bucket key without storing bucket names on disk.
  Future<void> persistActiveBucket(String bucketName) async {
    await _prefs.remove(prefKeyBucket);
  }

  /// Persists non-sensitive endpoint, active [VaultUnlockPosture], monotonic
  /// `SECURITY_EPOCH`, and UI preferences on successful gateway authentication
  /// (`33.1`, `45.1`). Never writes `tenant` or `bucket` into `SharedPreferences`
  /// on ordinary/ephemeral logins; sealed-profile KDF tenant hints are stored
  /// exclusively via [saveSealedProfileTenantHint].
  Future<void> persistConnectionSuccess({
    required S3NomiSession session,
    bool persistUnlockPosture = true,
  }) async {
    final cfg = session.getConfig();

    if (cfg.endpoint.trim().isNotEmpty) {
      final sanitizedEndpoint = _sanitizePersistedEndpoint(cfg.endpoint);
      if (sanitizedEndpoint.isNotEmpty) {
        await _prefs.setString(prefKeyEndpoint, sanitizedEndpoint);
      }
    }
    await _prefs.remove(prefKeyBucket);
    if (persistUnlockPosture) {
      final posture = session.getUnlockPosture();
      await persistVaultUnlockPosture(posture);
    }
    await persistUiPreferencesFromSession(session);
    await persistVaultEpochState();
    await updateMaxSeenSecurityEpoch();
  }

  /// Locks the vault immediately (`session.lockVault()`) and scrubs platform OOB web caches.
  Future<void> lockVault(S3NomiSession session) async {
    clearGatewaySessionAuthenticated(session);
    session.lockVault();
    scrubPlatformOobWebCaches();
  }

  /// Zeroizes all S3 credentials + vault key in memory (`session.forgetCredentials()`),
  /// removes persisted local vault epoch clocks and any stored tenant/bucket keys,
  /// and scrubs platform OOB web caches.
  Future<void> forgetAllCredentials(S3NomiSession session) async {
    clearGatewaySessionAuthenticated(session);
    session.forgetCredentials();
    await _prefs.remove(prefKeyVaultEpochState);
    await _prefs.remove(prefKeyTenant);
    await _prefs.remove(prefKeyBucket);
    scrubPlatformOobWebCaches();
  }
}
