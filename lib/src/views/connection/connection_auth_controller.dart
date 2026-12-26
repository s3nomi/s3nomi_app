import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/app_persistence.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/multipart_housekeeping.dart';
import '../../utils/qr_camera_bridge.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart' show isRustFfiReady;
import '../explorer/explorer_catalog_controller.dart';
import 'vault_session_actions.dart';

/// Encapsulates form controllers, scoped per-field validation caches, vault
/// canary confirmation state, local dev-server lifecycle, local vault postures,
/// `.s3nomi-profile.v3` sealing/unlocking, and `"m": "conn"` backup gate state
/// for `ConnectionView` without triggering full-form rebuilds on keystrokes.
class ConnectionAuthController extends ChangeNotifier {
  @visibleForTesting
  static String? get debugCustomSealedProfilePathOverride =>
      AppPersistenceService.debugCustomSealedProfilePathOverride;

  @visibleForTesting
  static set debugCustomSealedProfilePathOverride(String? value) =>
      AppPersistenceService.debugCustomSealedProfilePathOverride = value;

  @visibleForTesting
  static bool debugDisableAutoPairingTimers = false;

  S3NomiSession _activeSession;
  final bool Function()? _devBinariesProbe;
  final bool enableAutoPairingPollTimer;
  late final AppPersistenceService _persistence;

  late final TextEditingController endpointCtrl;
  late final TextEditingController tenantCtrl;
  late final TextEditingController bucketCtrl;
  late final TextEditingController accessKeyCtrl;
  late final TextEditingController secretKeyCtrl;
  late final TextEditingController passphraseCtrl;
  late final TextEditingController confirmPassphraseCtrl;

  final ValueNotifier<bool> _hasPassphraseTextNotifier = ValueNotifier<bool>(
    false,
  );
  final ValueNotifier<bool> _hasCredentialTextNotifier = ValueNotifier<bool>(
    false,
  );
  final ValueNotifier<bool> _canPreservePrederivedKeyNotifier =
      ValueNotifier<bool>(false);
  final ValueNotifier<bool> _canSaveSealedProfileNotifier = ValueNotifier<bool>(
    false,
  );
  final ValueNotifier<bool> _hasTrackedServerNotifier = ValueNotifier<bool>(
    false,
  );
  final ValueNotifier<bool> _hasGeneratedPassphraseNotifier =
      ValueNotifier<bool>(false);

  int _sessionEpoch = 0;
  int _persistenceSyncEpoch = 0;
  int _sealedProfileProbeEpoch = 0;
  bool _userModifiedPosture = false;
  bool _isAdvancedTabActive = false;
  Future<void>? _pendingToggleSync;

  String _baselinePassphrase = '';
  bool _dirtyPassphrase = false;
  bool _isApplyingProgrammaticText = false;

  bool _isConnecting = false;
  bool _isStartingServer = false;
  String? _statusMessage;
  bool _isSuccess = false;
  bool _isConfirmPromptBanner = false;
  bool _showSecretKey = false;
  bool _showPassphrase = false;
  bool _showConfirmPassphrase = false;
  bool _awaitingNewVaultConfirmation = false;
  String _pendingConfirmationSignature = '';
  bool _isSubscriptionLapsedRescueAvailable = false;
  String _lapsedContextSignature = '';
  String _lastSyncedBucket = '';

  VaultUnlockPosture _unlockPosture = VaultUnlockPosture.ephemeralRamOnly;
  bool _allowLowEntropyTabletPin = false;
  bool _lowEntropyPinWarningActive = false;
  bool _webSealedProfileConsent = false;
  bool _hasSavedSealedProfile = false;
  String? _sealedProfileWipeMessage;
  bool _sealedProfileWipeSucceeded = false;
  bool _securityEpochDowngradeDetected = false;
  bool _awaitingRecoveryKitBackup = false;
  bool _awaitingConnVaultPassphrase = false;
  bool _isProbingConnVaultStatus = false;
  BucketVaultStatus? _connVaultProbeStatus;
  bool _connVaultProbeFailed = false;
  bool _connSaveProfile = true;
  bool _hasAuthenticatedGatewaySession = false;
  String _connImportedBucket = '';
  String _connImportedEndpoint = '';
  String _connImportedTenant = '';
  ObjectPathEncryptionMode _objectPathEncryptionMode =
      ObjectPathEncryptionMode.encryptedSiv;
  bool _userModifiedPathEncryptionMode = false;
  bool _clipboardScrubbedNoticeVisible = false;
  bool _resealProfileAfterRotationRecommended = false;
  bool _awaitingInitialProfileSeal = false;
  bool _pendingInitialSealAfterConnBackup = false;
  PairingRelayHandle? _pairingHandle;
  StartedPairingCodeInfo? _activePairingInfo;
  int _pairingRemainingSeconds = 0;
  int _pairingSessionEpoch = 0;
  int _pairingElapsedPollTicks = 0;
  int _pairingBackoffTicksRemaining = 0;
  int _pairingRateLimitStrikes = 0;
  Timer? _pairingTimer;
  bool _isStartingPairing = false;
  bool _isPollingPairing = false;
  GuardianQuorumProgress? _stagedGuardianQuorumProgress;
  bool _restoredViaGuardianRescue = false;
  bool _stolenDeviceAccessDeactivated = false;
  bool _awaitingPostGuardianRestoreReview = false;
  bool _isRotatingStolenDevice = false;
  String? _lastPairingSiteOrigin;

  bool _devBinariesAvailable = false;
  bool _isDisposed = false;

  String? _cachedEndpointInput;
  bool _cachedEndpointIsCleartextRemote = false;
  String? _cachedStrengthInput;
  PassphraseStrengthInfo? _cachedStrengthInfo;
  String? _cachedPqInput;
  PassphrasePqMargin? _cachedPqMargin;
  String? _lastGeneratedPassphrase;

  @visibleForTesting
  int debugEndpointValidationCalls = 0;

  @visibleForTesting
  int debugPassphraseStrengthCalls = 0;

  @visibleForTesting
  int debugPassphrasePqEstimateCalls = 0;

  static VaultUnlockPosture _safeGetUnlockPosture(S3NomiSession s) {
    if (s.isDisposed) return VaultUnlockPosture.ephemeralRamOnly;
    try {
      return s.getUnlockPosture();
    } on NoSuchMethodError {
      return VaultUnlockPosture.ephemeralRamOnly;
    }
  }

  static void _safeSetUnlockPosture(
    S3NomiSession s,
    VaultUnlockPosture posture,
  ) {
    if (s.isDisposed) return;
    try {
      s.setUnlockPosture(posture: posture);
    } on NoSuchMethodError {
      // Minimal test session mocks may not implement 33.1 posture methods.
    }
  }

  static bool _safeIsRecoveryKitBackupRequired(S3NomiSession s) {
    if (s.isDisposed) return false;
    try {
      return s.isRecoveryKitBackupRequired();
    } on NoSuchMethodError {
      return false;
    }
  }

  static ObjectPathEncryptionMode _safeGetObjectPathEncryptionMode(
    S3NomiSession s,
  ) {
    if (s.isDisposed) return ObjectPathEncryptionMode.encryptedSiv;
    try {
      return s.getObjectPathEncryptionMode();
    } on NoSuchMethodError {
      return ObjectPathEncryptionMode.encryptedSiv;
    }
  }

  static void _safeSetObjectPathEncryptionMode(
    S3NomiSession s,
    ObjectPathEncryptionMode mode,
  ) {
    if (s.isDisposed) return;
    try {
      s.setObjectPathEncryptionMode(mode: mode);
    } on NoSuchMethodError {
      // Minimal test session mocks may not implement 33.2 path mode methods.
    }
  }

  static String? _safeVisualVaultAndBuildFingerprint(S3NomiSession s) {
    if (s.isDisposed) return null;
    try {
      final raw = s.visualVaultAndBuildFingerprint()?.trim();
      return (raw != null && raw.isNotEmpty) ? raw : null;
    } on NoSuchMethodError {
      return null;
    } catch (_) {
      return null;
    }
  }

  static GuardianQuorumProgress? _safeStagedGuardianQuorumProgress(
    S3NomiSession s,
  ) {
    if (s.isDisposed) return null;
    try {
      return s.stagedGuardianQuorumProgress();
    } on NoSuchMethodError {
      return null;
    } catch (_) {
      return null;
    }
  }

  static bool _safeHasPendingGuardianOfflineManifest(S3NomiSession s) {
    if (s.isDisposed) return false;
    try {
      return s.hasPendingGuardianOfflineManifest();
    } on NoSuchMethodError {
      return false;
    } catch (_) {
      return false;
    }
  }

  static bool _safeIsOobRecoveryOnly(S3NomiSession s) {
    if (s.isDisposed) return false;
    try {
      return s.isOobRecoveryOnly();
    } on NoSuchMethodError {
      return false;
    } catch (_) {
      return false;
    }
  }

  static bool _safeIsGatewaySessionActive(S3NomiSession s) {
    if (s.isDisposed) return false;
    try {
      return s.isGatewaySessionActive();
    } on NoSuchMethodError {
      return false;
    } catch (_) {
      return false;
    }
  }

  static void _safeClearPendingGuardianOfflineManifest(S3NomiSession s) {
    if (s.isDisposed) return;
    try {
      s.clearPendingGuardianOfflineManifest();
    } on NoSuchMethodError {
      // Minimal test session mocks may not implement 40.2 guardian manifest methods.
    } catch (_) {}
  }

  static bool _shouldFallbackToGuardianOfflineManifestOnConnectError(
    Object error,
  ) {
    final code = S3nomiErrorFormatter.codeOf(error);
    if (code == null) {
      return true;
    }
    return switch (code) {
      S3nomiErrorCode.streamInterrupted ||
      S3nomiErrorCode.rateLimited ||
      S3nomiErrorCode.internal ||
      S3nomiErrorCode.localDaemon ||
      S3nomiErrorCode.notFound ||
      S3nomiErrorCode.subscriptionLapsedNaturalExpiry => true,
      _ => false,
    };
  }

  static void _disposePairingHandle(PairingRelayHandle? handle) {
    if (handle == null) return;
    try {
      if (!handle.isDisposed) {
        handle.close();
        handle.dispose();
      }
    } catch (_) {}
  }

  VaultUnlockPosture _normalizePosture(VaultUnlockPosture posture) {
    if (posture == VaultUnlockPosture.coldKitOrGuardian) {
      return _defaultPostureForCurrentContext();
    }
    return posture;
  }

  VaultUnlockPosture _effectiveImportPosture() => _userModifiedPosture
      ? _normalizePosture(_unlockPosture)
      : _defaultPostureForCurrentContext();

  VaultUnlockPosture _defaultPostureForCurrentContext() {
    if (_persistence.isWebEnvironment || _isAdvancedTabActive) {
      return VaultUnlockPosture.ephemeralRamOnly;
    }
    return VaultUnlockPosture.sealedLocalProfile;
  }

  /// Updates whether the user is currently viewing the Advanced manual-entry tab.
  /// While the user has not explicitly picked a posture (and none was loaded from
  /// preferences), Sign In defaults to `sealedLocalProfile` on Native and Advanced
  /// defaults to `ephemeralRamOnly`.
  void setActiveConnectionTabIsAdvanced(bool isAdvanced) {
    if (_isDisposed || _isAdvancedTabActive == isAdvanced) return;
    _isAdvancedTabActive = isAdvanced;
    if (!_userModifiedPosture) {
      final next = _defaultPostureForCurrentContext();
      if (_unlockPosture != next) {
        _unlockPosture = next;
        if (!_activeSession.isDisposed) {
          _safeSetUnlockPosture(_activeSession, next);
        }
        notifyListeners();
      }
    }
  }

  ConnectionAuthController({
    required S3NomiSession session,
    bool Function()? areDevBinariesAvailableOverride,
    this.enableAutoPairingPollTimer = true,
    bool initialTabIsAdvanced = false,
  }) : _activeSession = session,
       _devBinariesProbe = areDevBinariesAvailableOverride,
       _isAdvancedTabActive = initialTabIsAdvanced {
    _persistence = AppPersistenceService.instance;
    _detectDevBinaries();
    final cfg = _activeSession.getConfig();
    _lastSyncedBucket = cfg.bucket.isNotEmpty
        ? cfg.bucket
        : _activeSession.currentBucket();
    _baselinePassphrase = cfg.passphrase;
    _hasAuthenticatedGatewaySession =
        !_activeSession.isDisposed &&
        AppPersistenceService.isGatewaySessionAuthenticated(_activeSession) &&
        _safeIsGatewaySessionActive(_activeSession);
    final sessionPosture = _safeGetUnlockPosture(_activeSession);
    if (sessionPosture != VaultUnlockPosture.ephemeralRamOnly &&
        sessionPosture != VaultUnlockPosture.coldKitOrGuardian) {
      _unlockPosture = sessionPosture;
      _userModifiedPosture = true;
    } else {
      _userModifiedPosture = false;
      _unlockPosture = _defaultPostureForCurrentContext();
    }
    _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
      _activeSession,
    );
    _awaitingRecoveryKitBackup = _safeIsRecoveryKitBackupRequired(
      _activeSession,
    );
    _stagedGuardianQuorumProgress = _safeStagedGuardianQuorumProgress(
      _activeSession,
    );

    endpointCtrl = TextEditingController(text: cfg.endpoint);
    tenantCtrl = TextEditingController(text: cfg.tenant);
    bucketCtrl = TextEditingController(text: _lastSyncedBucket);
    accessKeyCtrl = TextEditingController(text: cfg.accessKey);
    secretKeyCtrl = TextEditingController(text: cfg.secretKey);
    passphraseCtrl = TextEditingController(text: cfg.passphrase);
    confirmPassphraseCtrl = TextEditingController();

    _syncDerivedFieldFlags();

    endpointCtrl.addListener(_onControllerTextEdited);
    tenantCtrl.addListener(_onControllerTextEdited);
    bucketCtrl.addListener(_onControllerTextEdited);
    accessKeyCtrl.addListener(_onControllerTextEdited);
    secretKeyCtrl.addListener(_onControllerTextEdited);
    passphraseCtrl.addListener(_onControllerTextEdited);
    confirmPassphraseCtrl.addListener(_onControllerTextEdited);

    unawaited(syncPersistenceToggles());
  }

  S3NomiSession get session => _activeSession;
  int get sessionEpoch => _sessionEpoch;
  bool get isDisposed => _isDisposed;
  bool get isConnecting => _isConnecting;
  bool get isStartingServer => _isStartingServer;
  bool get isRotatingStolenDevice => _isRotatingStolenDevice;
  bool get isBusy =>
      _isConnecting || _isStartingServer || _isRotatingStolenDevice;
  String? get statusMessage => _statusMessage;
  bool get isSuccess => _isSuccess;
  bool get isConfirmPromptBanner => _isConfirmPromptBanner;
  bool get showSecretKey => _showSecretKey;
  bool get showPassphrase => _showPassphrase;
  bool get showConfirmPassphrase => _showConfirmPassphrase;
  bool get awaitingNewVaultConfirmation => _awaitingNewVaultConfirmation;
  VaultUnlockPosture get unlockPosture => _unlockPosture;
  bool get allowLowEntropyTabletPin => _allowLowEntropyTabletPin;
  bool get lowEntropyPinWarningActive => _lowEntropyPinWarningActive;
  bool get webSealedProfileConsent => _webSealedProfileConsent;
  bool get hasSavedSealedProfile => _hasSavedSealedProfile;
  String? get sealedProfileWipeMessage => _sealedProfileWipeMessage;
  bool get sealedProfileWipeSucceeded => _sealedProfileWipeSucceeded;
  bool get securityEpochDowngradeDetected => _securityEpochDowngradeDetected;
  bool get awaitingRecoveryKitBackup =>
      !_awaitingConnVaultPassphrase &&
      (_awaitingRecoveryKitBackup ||
          _safeIsRecoveryKitBackupRequired(_activeSession));
  bool get awaitingConnVaultPassphrase => _awaitingConnVaultPassphrase;
  bool get isProbingConnVaultStatus => _isProbingConnVaultStatus;
  BucketVaultStatus? get connVaultProbeStatus => _connVaultProbeStatus;
  bool get connVaultProbeFailed => _connVaultProbeFailed;
  bool get connSaveProfile => _connSaveProfile;
  bool get hasAuthenticatedGatewaySession => _hasAuthenticatedGatewaySession;
  String get connImportedBucket => _connImportedBucket;
  String get connImportedEndpoint => _connImportedEndpoint;
  String get connImportedTenant => _connImportedTenant;
  bool get devBinariesAvailable => _devBinariesAvailable;
  ObjectPathEncryptionMode get objectPathEncryptionMode =>
      _objectPathEncryptionMode;
  String? get visualVaultFingerprint =>
      _safeVisualVaultAndBuildFingerprint(_activeSession);
  bool get clipboardScrubbedNoticeVisible => _clipboardScrubbedNoticeVisible;
  bool get resealProfileAfterRotationRecommended =>
      _resealProfileAfterRotationRecommended;
  bool get awaitingInitialProfileSeal => _awaitingInitialProfileSeal;
  StartedPairingCodeInfo? get activePairingInfo => _activePairingInfo;
  int get pairingRemainingSeconds => _pairingRemainingSeconds;
  bool get isStartingPairing => _isStartingPairing;
  bool get isPollingPairing => _isPollingPairing;
  GuardianQuorumProgress? get stagedGuardianQuorumProgress =>
      _stagedGuardianQuorumProgress;
  bool get restoredViaGuardianRescue => _restoredViaGuardianRescue;
  bool get stolenDeviceAccessDeactivated => _stolenDeviceAccessDeactivated;
  bool get awaitingPostGuardianRestoreReview =>
      _awaitingPostGuardianRestoreReview;
  String? get lastPairingSiteOrigin => _lastPairingSiteOrigin;

  ValueListenable<bool> get hasPassphraseTextListenable =>
      _hasPassphraseTextNotifier;
  ValueListenable<bool> get hasCredentialTextListenable =>
      _hasCredentialTextNotifier;
  ValueListenable<bool> get canPreservePrederivedKeyListenable =>
      _canPreservePrederivedKeyNotifier;
  ValueListenable<bool> get canSaveSealedProfileListenable =>
      _canSaveSealedProfileNotifier;
  ValueListenable<bool> get hasTrackedServerListenable =>
      _hasTrackedServerNotifier;
  ValueListenable<bool> get hasGeneratedPassphraseListenable =>
      _hasGeneratedPassphraseNotifier;

  void _detectDevBinaries() {
    if (_devBinariesProbe != null) {
      try {
        _devBinariesAvailable = _devBinariesProbe();
      } catch (_) {
        _devBinariesAvailable = false;
      }
      return;
    }
    if (!kIsWeb &&
        (defaultTargetPlatform == TargetPlatform.linux ||
            defaultTargetPlatform == TargetPlatform.macOS ||
            defaultTargetPlatform == TargetPlatform.windows)) {
      try {
        _devBinariesAvailable = areLocalS3NomiDevBinariesAvailable();
      } catch (_) {
        _devBinariesAvailable = false;
      }
    }
  }

  bool get isSubscriptionLapsedRescueAvailable =>
      _isSubscriptionLapsedRescueAvailable;

  void clearSubscriptionLapsedRescueState() {
    if (_isSubscriptionLapsedRescueAvailable) {
      _isSubscriptionLapsedRescueAvailable = false;
      _lapsedContextSignature = '';
      notifyListeners();
    }
  }

  String currentVaultContextSignature() {
    final normEndpoint = endpointCtrl.text.trim().replaceAll(
      RegExp(r'/+$'),
      '',
    );
    return '$normEndpoint\n${tenantCtrl.text.trim()}\n${bucketCtrl.text.trim()}\n${accessKeyCtrl.text.trim()}';
  }

  bool computeCanPreservePrederivedKey([S3NomiSession? targetSession]) {
    final s = targetSession ?? _activeSession;
    if (s.isDisposed) return false;
    final prevCfg = s.getConfig();
    if (!s.hasVaultKey() || prevCfg.passphrase.trim().isNotEmpty) {
      return false;
    }
    final curEndpoint = endpointCtrl.text.trim().replaceAll(RegExp(r'/+$'), '');
    final prevEndpoint = prevCfg.endpoint.trim().replaceAll(RegExp(r'/+$'), '');
    return curEndpoint == prevEndpoint &&
        tenantCtrl.text.trim() == prevCfg.tenant.trim() &&
        accessKeyCtrl.text.trim() == prevCfg.accessKey.trim() &&
        secretKeyCtrl.text.trim() == prevCfg.secretKey.trim();
  }

  void _syncDerivedFieldFlags() {
    if (_isDisposed) return;
    _hasPassphraseTextNotifier.value = passphraseCtrl.text.trim().isNotEmpty;
    _hasCredentialTextNotifier.value =
        accessKeyCtrl.text.trim().isNotEmpty ||
        secretKeyCtrl.text.trim().isNotEmpty;
    _canPreservePrederivedKeyNotifier.value = computeCanPreservePrederivedKey();
    final cfg = _activeSession.isDisposed ? null : _activeSession.getConfig();
    final hasServerCreds =
        cfg != null &&
        cfg.accessKey.trim().isNotEmpty &&
        cfg.secretKey.trim().isNotEmpty;
    final hasDecryptedManifestRecovery =
        cfg != null &&
        _safeIsOobRecoveryOnly(_activeSession) &&
        cfg.tenant.trim().isNotEmpty;
    if (_activeSession.isDisposed ||
        !_safeIsGatewaySessionActive(_activeSession)) {
      _hasAuthenticatedGatewaySession = false;
      if (!_activeSession.isDisposed) {
        AppPersistenceService.clearGatewaySessionAuthenticated(_activeSession);
      }
    }
    _canSaveSealedProfileNotifier.value =
        !_activeSession.isDisposed &&
        _activeSession.hasVaultKey() &&
        (hasServerCreds || hasDecryptedManifestRecovery);
    _hasTrackedServerNotifier.value =
        !_activeSession.isDisposed && _activeSession.getSpawnedServer() != null;
  }

  void _onControllerTextEdited() {
    if (_isDisposed) return;
    if (!_isApplyingProgrammaticText) {
      if (passphraseCtrl.text != _baselinePassphrase) _dirtyPassphrase = true;
      if (_lastGeneratedPassphrase != null &&
          passphraseCtrl.text != _lastGeneratedPassphrase) {
        _lastGeneratedPassphrase = null;
        _hasGeneratedPassphraseNotifier.value = false;
      }
    }
    _syncDerivedFieldFlags();
    var stateChanged = false;
    if (_isSubscriptionLapsedRescueAvailable &&
        !_isApplyingProgrammaticText &&
        (currentVaultContextSignature() != _lapsedContextSignature ||
            _dirtyPassphrase)) {
      _isSubscriptionLapsedRescueAvailable = false;
      _lapsedContextSignature = '';
      stateChanged = true;
    }
    if (_awaitingNewVaultConfirmation) {
      if (passphraseCtrl.text.trim().isEmpty ||
          currentVaultContextSignature() != _pendingConfirmationSignature) {
        _awaitingNewVaultConfirmation = false;
        _isConfirmPromptBanner = false;
        _pendingConfirmationSignature = '';
        confirmPassphraseCtrl.clear();
        stateChanged = true;
      }
    }
    if (stateChanged) {
      notifyListeners();
    }
  }

  /// Evaluates whether [rawEndpoint] is a valid non-loopback cleartext `http://`
  /// URL, memoizing the last string so cursor/selection changes do not re-run FFI.
  bool isCleartextRemoteHttpEndpoint(String rawEndpoint) {
    if (_cachedEndpointInput == rawEndpoint) {
      return _cachedEndpointIsCleartextRemote;
    }
    _cachedEndpointInput = rawEndpoint;
    debugEndpointValidationCalls++;
    final trimmed = rawEndpoint.trim();
    if (trimmed.isEmpty) {
      _cachedEndpointIsCleartextRemote = false;
      return false;
    }
    try {
      validateEndpoint(endpoint: trimmed);
      _cachedEndpointIsCleartextRemote = !isEndpointSecure(endpoint: trimmed);
    } catch (_) {
      _cachedEndpointIsCleartextRemote = false;
    }
    return _cachedEndpointIsCleartextRemote;
  }

  /// Evaluates [rawPassphrase] strength in Rust, memoizing the last string so
  /// cursor movements or theme updates do not re-invoke FFI unnecessarily.
  PassphraseStrengthInfo evaluateStrengthCached(String rawPassphrase) {
    final cached = _cachedStrengthInfo;
    if (_cachedStrengthInput == rawPassphrase && cached != null) {
      return cached;
    }
    _cachedStrengthInput = rawPassphrase;
    debugPassphraseStrengthCalls++;
    final info = evaluatePassphraseStrength(passphrase: rawPassphrase);
    _cachedStrengthInfo = info;
    return info;
  }

  /// Estimates post-quantum Grover passphrase margin in Rust, memoizing the
  /// last string so cursor movements or theme updates do not re-invoke FFI.
  PassphrasePqMargin estimatePqMarginCached(String rawPassphrase) {
    final cached = _cachedPqMargin;
    if (_cachedPqInput == rawPassphrase && cached != null) {
      return cached;
    }
    _cachedPqInput = rawPassphrase;
    debugPassphrasePqEstimateCalls++;
    final margin = estimatePassphrasePqBits(passphrase: rawPassphrase);
    _cachedPqMargin = margin;
    return margin;
  }

  /// Generates a 256-bit CSPRNG quantum-safe passphrase, populates
  /// `passphraseCtrl` (and `confirmPassphraseCtrl` when new-vault confirmation
  /// is visible), reveals it for user backup, and speaks an announcement.
  bool generateAndApplyQuantumSafePassphrase({
    required AppLocalizations Function() resolveL10n,
    required void Function(String message) announce,
  }) {
    if (isBusy || _isDisposed || _activeSession.isDisposed) return false;
    final l10n = resolveL10n();
    final String generated;
    try {
      generated = generateQuantumSafePassphrase();
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'passphrase_generate',
        stackTrace: st,
      );
      _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      return false;
    }

    _isApplyingProgrammaticText = true;
    try {
      _dirtyPassphrase = true;
      _lastGeneratedPassphrase = generated;
      _hasGeneratedPassphraseNotifier.value = true;
      passphraseCtrl.text = generated;
      if (_awaitingNewVaultConfirmation) {
        confirmPassphraseCtrl.text = generated;
      }
    } finally {
      _isApplyingProgrammaticText = false;
    }
    _syncDerivedFieldFlags();

    var stateChanged = false;
    if (!_showPassphrase) {
      _showPassphrase = true;
      stateChanged = true;
    }
    if (_awaitingNewVaultConfirmation && !_showConfirmPassphrase) {
      _showConfirmPassphrase = true;
      stateChanged = true;
    }
    if (!_isSuccess && !_isConfirmPromptBanner && _statusMessage != null) {
      _statusMessage = null;
      stateChanged = true;
    }
    if (stateChanged) {
      notifyListeners();
    }

    announce(l10n.quantumSafePassphraseGeneratedAnnouncement);
    return true;
  }

  void _resetSecretVisibilityAndConfirmation() {
    _showSecretKey = false;
    _showPassphrase = false;
    _showConfirmPassphrase = false;
    _awaitingNewVaultConfirmation = false;
    _isConfirmPromptBanner = false;
    _pendingConfirmationSignature = '';
    _lastGeneratedPassphrase = null;
    _hasGeneratedPassphraseNotifier.value = false;
    confirmPassphraseCtrl.clear();
  }

  Future<bool> _computeHasSavedSealedProfile(
    PersistedPreferenceSnapshot snap,
  ) async {
    final persistence = AppPersistenceService.instance;
    if (persistence.isWebEnvironment) {
      return snap.hasWebSealedProfile;
    }
    if (isRustFfiReady) {
      try {
        if (await hasNativeSealedProfile(
          customPath: debugCustomSealedProfilePathOverride,
        )) {
          return true;
        }
      } catch (_) {}
    }
    return snap.hasWebSealedProfile;
  }

  Future<void> syncPersistenceToggles() {
    final syncEpoch = _persistenceSyncEpoch;
    final opSessionEpoch = _sessionEpoch;
    final probeEpoch = _sealedProfileProbeEpoch;
    late final Future<void> op;
    op = () async {
      try {
        final persistence = AppPersistenceService.instance;
        final snap = await persistence.loadSnapshot();
        if (_isDisposed ||
            _persistenceSyncEpoch != syncEpoch ||
            _sessionEpoch != opSessionEpoch) {
          return;
        }
        var changed = false;
        if (!_userModifiedPosture) {
          if (snap.hasExplicitVaultUnlockPosture) {
            final normalized = _normalizePosture(snap.vaultUnlockPosture);
            _userModifiedPosture = true;
            if (_unlockPosture != normalized) {
              _unlockPosture = normalized;
              changed = true;
            }
            _safeSetUnlockPosture(_activeSession, normalized);
          } else {
            final contextualDefault = _defaultPostureForCurrentContext();
            if (_unlockPosture != contextualDefault) {
              _unlockPosture = contextualDefault;
              changed = true;
            }
          }
        }
        if (snap.objectPathEncryptionMode != null &&
            !_userModifiedPathEncryptionMode &&
            _objectPathEncryptionMode != snap.objectPathEncryptionMode!) {
          _objectPathEncryptionMode = snap.objectPathEncryptionMode!;
          _safeSetObjectPathEncryptionMode(
            _activeSession,
            _objectPathEncryptionMode,
          );
          changed = true;
        }
        if (_webSealedProfileConsent != snap.webSealedProfileConsent) {
          _webSealedProfileConsent = snap.webSealedProfileConsent;
          changed = true;
        }
        if (persistence.isWebEnvironment &&
            _hasSavedSealedProfile != snap.hasWebSealedProfile) {
          _hasSavedSealedProfile = snap.hasWebSealedProfile;
          changed = true;
        }
        if (_securityEpochDowngradeDetected !=
            snap.securityEpochDowngradeDetected) {
          _securityEpochDowngradeDetected = snap.securityEpochDowngradeDetected;
          changed = true;
        }
        if (changed) {
          notifyListeners();
        }
        if (!persistence.isWebEnvironment) {
          final hasSaved = await _computeHasSavedSealedProfile(snap);
          if (_isDisposed ||
              _sessionEpoch != opSessionEpoch ||
              _sealedProfileProbeEpoch != probeEpoch) {
            return;
          }
          if (!hasSaved) {
            await persistence.clearSealedProfileTenantHint();
            if (_isDisposed ||
                _sessionEpoch != opSessionEpoch ||
                _sealedProfileProbeEpoch != probeEpoch) {
              return;
            }
          }
          if (_hasSavedSealedProfile != hasSaved) {
            _hasSavedSealedProfile = hasSaved;
            notifyListeners();
          }
        }
      } finally {
        if (identical(_pendingToggleSync, op)) {
          _pendingToggleSync = null;
        }
      }
    }();
    _pendingToggleSync = op;
    return op;
  }

  void syncWithWidgetUpdate({
    required S3NomiSession nextSession,
    required bool sessionOrRevisionChanged,
  }) {
    if (_isDisposed) return;
    final prevSession = _activeSession;
    _activeSession = nextSession;
    if (sessionOrRevisionChanged) {
      final sameSession = identical(prevSession, nextSession);
      _sessionEpoch++;
      _persistenceSyncEpoch++;
      _cancelActivePairingInternal(notify: false);
      if (!sameSession) {
        _hasAuthenticatedGatewaySession = false;
        _userModifiedPosture = false;
        _userModifiedPathEncryptionMode = false;
        _clipboardScrubbedNoticeVisible = false;
        _resealProfileAfterRotationRecommended = false;
        _awaitingInitialProfileSeal = false;
        _pendingInitialSealAfterConnBackup = false;
        _resetConnVaultPassphraseState();
        _stagedGuardianQuorumProgress = _safeStagedGuardianQuorumProgress(
          _activeSession,
        );
        _restoredViaGuardianRescue = false;
        _stolenDeviceAccessDeactivated = false;
        _awaitingPostGuardianRestoreReview = false;
        _lastPairingSiteOrigin = null;
      }
      // Disowning in-flight opEpoch operations requires clearing busy flags on
      // both session swaps and same-session securityRevision invalidations.
      _isConnecting = false;
      _isStartingServer = false;
      _isRotatingStolenDevice = false;
      if (_activeSession.isDisposed) {
        _hasAuthenticatedGatewaySession = false;
        _syncDerivedFieldFlags();
        notifyListeners();
        return;
      }
      _hasAuthenticatedGatewaySession =
          AppPersistenceService.isGatewaySessionAuthenticated(_activeSession) &&
          _safeIsGatewaySessionActive(_activeSession);
      final cfg = _activeSession.getConfig();
      _lastSyncedBucket = cfg.bucket.isNotEmpty
          ? cfg.bucket
          : _activeSession.currentBucket();
      _isApplyingProgrammaticText = true;
      try {
        _baselinePassphrase = cfg.passphrase;
        _dirtyPassphrase = false;
        endpointCtrl.text = cfg.endpoint;
        tenantCtrl.text = cfg.tenant;
        bucketCtrl.text = _lastSyncedBucket;
        accessKeyCtrl.text = cfg.accessKey;
        secretKeyCtrl.text = cfg.secretKey;
        passphraseCtrl.text = cfg.passphrase;
      } finally {
        _isApplyingProgrammaticText = false;
      }
      final sessionPosture = _safeGetUnlockPosture(_activeSession);
      if (sessionPosture != VaultUnlockPosture.ephemeralRamOnly &&
          sessionPosture != VaultUnlockPosture.coldKitOrGuardian) {
        _unlockPosture = sessionPosture;
        _userModifiedPosture = true;
      } else {
        _unlockPosture = _defaultPostureForCurrentContext();
      }
      _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
        _activeSession,
      );
      _awaitingRecoveryKitBackup = _safeIsRecoveryKitBackupRequired(
        _activeSession,
      );
      _resetSecretVisibilityAndConfirmation();
      _isSubscriptionLapsedRescueAvailable = false;
      _lapsedContextSignature = '';
      _syncDerivedFieldFlags();
      notifyListeners();
      unawaited(syncPersistenceToggles());
      return;
    }
    if (_activeSession.isDisposed) return;
    final activeBucket = _activeSession.currentBucket();
    if (activeBucket.isNotEmpty && activeBucket != _lastSyncedBucket) {
      _lastSyncedBucket = activeBucket;
      if (bucketCtrl.text.trim() != activeBucket) {
        _isApplyingProgrammaticText = true;
        try {
          bucketCtrl.text = activeBucket;
        } finally {
          _isApplyingProgrammaticText = false;
        }
      }
    }
    final nextBackupRequired = _safeIsRecoveryKitBackupRequired(_activeSession);
    final nextPathMode = _safeGetObjectPathEncryptionMode(_activeSession);
    if (nextBackupRequired != _awaitingRecoveryKitBackup ||
        nextPathMode != _objectPathEncryptionMode) {
      _awaitingRecoveryKitBackup = nextBackupRequired;
      _objectPathEncryptionMode = nextPathMode;
      notifyListeners();
    }
    _syncDerivedFieldFlags();
  }

  bool toggleSecretKeyVisibility() {
    _showSecretKey = !_showSecretKey;
    notifyListeners();
    return _showSecretKey;
  }

  bool togglePassphraseVisibility() {
    _showPassphrase = !_showPassphrase;
    notifyListeners();
    return _showPassphrase;
  }

  bool toggleConfirmPassphraseVisibility() {
    _showConfirmPassphrase = !_showConfirmPassphrase;
    notifyListeners();
    return _showConfirmPassphrase;
  }

  void clearSealedProfileWipeFeedback() {
    if (_isDisposed || _sealedProfileWipeMessage == null) return;
    _sealedProfileWipeMessage = null;
    _sealedProfileWipeSucceeded = false;
    notifyListeners();
  }

  void _resetConnVaultPassphraseState() {
    _awaitingConnVaultPassphrase = false;
    _isProbingConnVaultStatus = false;
    _connVaultProbeStatus = null;
    _connVaultProbeFailed = false;
    _connSaveProfile = true;
    _connImportedBucket = '';
    _connImportedEndpoint = '';
    _connImportedTenant = '';
  }

  /// Selects whether the inline `m: conn` passphrase setup saves a local sealed
  /// profile (`true`) or stays strictly in volatile RAM (`false`).
  void setConnSaveProfile(bool save) {
    if (_isDisposed || isBusy || _connSaveProfile == save) return;
    _connSaveProfile = save;
    _unlockPosture = save
        ? VaultUnlockPosture.sealedLocalProfile
        : VaultUnlockPosture.ephemeralRamOnly;
    _userModifiedPosture = true;
    _safeSetUnlockPosture(_activeSession, _unlockPosture);
    notifyListeners();
  }

  void setUnlockPosture(VaultUnlockPosture posture) {
    if (isBusy || _isDisposed) return;
    _persistenceSyncEpoch++;
    final normalized = _normalizePosture(posture);
    _userModifiedPosture = true;
    _unlockPosture = normalized;
    _sealedProfileWipeMessage = null;
    _sealedProfileWipeSucceeded = false;
    _safeSetUnlockPosture(_activeSession, normalized);
    notifyListeners();
    unawaited(
      AppPersistenceService.instance.persistVaultUnlockPosture(normalized),
    );
  }

  /// Selects and persists [ObjectPathEncryptionMode] (`EncryptedSiv` vs `Cleartext`) (`33.2.3`).
  void setObjectPathEncryptionMode(ObjectPathEncryptionMode mode) {
    if (isBusy || _isDisposed) return;
    _persistenceSyncEpoch++;
    _userModifiedPathEncryptionMode = true;
    _objectPathEncryptionMode = mode;
    _safeSetObjectPathEncryptionMode(_activeSession, mode);
    notifyListeners();
    unawaited(
      AppPersistenceService.instance.persistObjectPathEncryptionMode(mode),
    );
  }

  /// Records that a pasted setup token was immediately scrubbed from the OS clipboard (`33.2.2`).
  void markClipboardScrubbedNotice() {
    if (_isDisposed) return;
    if (_clipboardScrubbedNoticeVisible) return;
    _clipboardScrubbedNoticeVisible = true;
    notifyListeners();
  }

  void setAllowLowEntropyTabletPin(bool enabled) {
    if (isBusy || _isDisposed) return;
    if (_allowLowEntropyTabletPin == enabled) return;
    _allowLowEntropyTabletPin = enabled;
    if (!enabled) {
      _lowEntropyPinWarningActive = false;
    }
    notifyListeners();
  }

  Future<void> setWebSealedProfileConsent(bool consented) async {
    if (isBusy || _isDisposed) return;
    _persistenceSyncEpoch++;
    _sealedProfileProbeEpoch++;
    _webSealedProfileConsent = consented;
    await AppPersistenceService.instance.setWebSealedProfileConsent(consented);
    if (!consented && AppPersistenceService.instance.isWebEnvironment) {
      _hasSavedSealedProfile = false;
    }
    if (!_isDisposed) {
      notifyListeners();
    }
  }

  Future<void> dismissSecurityEpochDowngradeWarning() async {
    if (_isDisposed) return;
    _securityEpochDowngradeDetected = false;
    notifyListeners();
    await AppPersistenceService.instance.setSecurityEpochDowngradeDetected(
      false,
    );
  }

  static bool wouldMutateSessionAuthOrContext(
    S3NomiSession session,
    ConnectionConfig nextCfg,
  ) {
    if (session.isDisposed) return false;
    final cur = session.getConfig();
    final curEp = cur.endpoint.trim().replaceAll(RegExp(r'/+$'), '');
    final nextEp = nextCfg.endpoint.trim().replaceAll(RegExp(r'/+$'), '');
    final curPass = cur.passphrase.trim().isEmpty ? '' : cur.passphrase;
    final nextPass = nextCfg.passphrase.trim().isEmpty
        ? ''
        : nextCfg.passphrase;
    return curEp != nextEp ||
        cur.tenant.trim() != nextCfg.tenant.trim() ||
        cur.accessKey.trim() != nextCfg.accessKey.trim() ||
        cur.secretKey.trim() != nextCfg.secretKey.trim() ||
        curPass != nextPass;
  }

  ConnectionConfig buildConfig({
    bool persistToSession = true,
    S3NomiSession? targetSession,
  }) {
    final s = targetSession ?? _activeSession;
    final rawPassphrase = passphraseCtrl.text;
    // Preserve non-whitespace-only passphrases verbatim (NIST SP 800-63B §5.1.1.2 / 29.33).
    final effectivePassphrase = rawPassphrase.trim().isEmpty
        ? ''
        : rawPassphrase;
    final cfg = ConnectionConfig(
      endpoint: endpointCtrl.text.trim(),
      tenant: tenantCtrl.text.trim(),
      bucket: bucketCtrl.text.trim(),
      accessKey: accessKeyCtrl.text.trim(),
      secretKey: secretKeyCtrl.text.trim(),
      passphrase: effectivePassphrase,
    );
    if (persistToSession && !s.isDisposed) {
      if (wouldMutateSessionAuthOrContext(s, cfg)) {
        ExplorerCatalogController.prepareSessionForCredentialMutation(s);
      }
      if (identical(s, _activeSession)) {
        _lastSyncedBucket = cfg.bucket;
      }
      s.updateConfig(config: cfg);
      _safeSetObjectPathEncryptionMode(s, _objectPathEncryptionMode);
      if (identical(s, _activeSession)) {
        _syncDerivedFieldFlags();
      }
    }
    return cfg;
  }

  void _setValidationFailure(String err, void Function(String) announce) {
    _isConnecting = false;
    _isSuccess = false;
    _isConfirmPromptBanner = false;
    _statusMessage = err;
    notifyListeners();
    announce(err);
  }

  /// Surfaces a localized validation or file-picker error from a posture card in the main banner.
  void reportPostureError(String err, void Function(String) announce) {
    if (_isDisposed) return;
    _setValidationFailure(err, announce);
  }

  bool _preparePostGuardianRestoreReview(S3NomiSession targetSession) {
    _restoredViaGuardianRescue = true;
    _stolenDeviceAccessDeactivated = false;
    _awaitingPostGuardianRestoreReview = true;
    if (!(kIsWeb && !_webSealedProfileConsent) &&
        _unlockPosture != VaultUnlockPosture.sealedLocalProfile &&
        !_userModifiedPosture) {
      _unlockPosture = VaultUnlockPosture.sealedLocalProfile;
      _safeSetUnlockPosture(targetSession, _unlockPosture);
      return true;
    }
    return false;
  }

  void _applyUnlockedProfileToControllers(
    UnlockedProfileSummary summary,
    S3NomiSession targetSession, {
    bool preserveUnlockPosture = false,
  }) {
    if (_isDisposed || targetSession.isDisposed) return;
    final cfg = targetSession.getConfig();
    final activeBucket = targetSession.currentBucket().trim().isNotEmpty
        ? targetSession.currentBucket().trim()
        : cfg.bucket.trim();
    _isApplyingProgrammaticText = true;
    try {
      _baselinePassphrase = '';
      _dirtyPassphrase = false;
      endpointCtrl.text = cfg.endpoint;
      tenantCtrl.text = cfg.tenant;
      bucketCtrl.text = activeBucket;
      _lastSyncedBucket = activeBucket;
      accessKeyCtrl.text = cfg.accessKey;
      secretKeyCtrl.text = cfg.secretKey;
      passphraseCtrl.clear();
      confirmPassphraseCtrl.clear();
    } finally {
      _isApplyingProgrammaticText = false;
    }
    if (!preserveUnlockPosture) {
      _unlockPosture = _normalizePosture(summary.posture);
    }
    _userModifiedPosture = true;
    _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(targetSession);
    _userModifiedPathEncryptionMode = true;
    _awaitingRecoveryKitBackup =
        !summary.requiresVaultPassphrase &&
        (summary.requiresRecoveryKitBackup ||
            _safeIsRecoveryKitBackupRequired(targetSession));
    _lowEntropyPinWarningActive = summary.lowEntropyPinWarning;
    _resetSecretVisibilityAndConfirmation();
    _syncDerivedFieldFlags();
  }

  Future<void> _mountPendingGuardianManifestAndEnterRecovery({
    required S3NomiSession targetSession,
    required int opEpoch,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) async {
    if (_isDisposed ||
        !isMounted() ||
        _sessionEpoch != opEpoch ||
        targetSession.isDisposed) {
      return;
    }
    final summary = await targetSession.mountPendingGuardianOfflineManifest(
      rawCiphertextOnly: false,
    );
    if (_isDisposed ||
        !isMounted() ||
        _sessionEpoch != opEpoch ||
        targetSession.isDisposed) {
      return;
    }
    final activeBucket = targetSession.currentBucket().trim().isNotEmpty
        ? targetSession.currentBucket().trim()
        : summary.bucket.trim();
    if (activeBucket.isNotEmpty && bucketCtrl.text.trim() != activeBucket) {
      bucketCtrl.text = activeBucket;
      _lastSyncedBucket = activeBucket;
    }
    _syncDerivedFieldFlags();
    _awaitingPostGuardianRestoreReview = false;
    _restoredViaGuardianRescue = false;
    _stolenDeviceAccessDeactivated = false;
    final announcement = resolveL10n().offlineRecoveryMountedAnnouncement(
      summary.bucket,
      summary.objectCount.toInt(),
    );
    _isSuccess = true;
    _isConfirmPromptBanner = false;
    _statusMessage = announcement;
    _isConnecting = false;
    notifyListeners();
    announce(announcement);
    onConnected();
  }

  Future<void> _completeUnlockedProfileOutcome({
    required UnlockedProfileSummary summary,
    required S3NomiSession targetSession,
    required int opEpoch,
    bool preserveUnlockPosture = false,
    required bool allowGuardianOfflineManifestFallback,
    required bool mountOfflineManifestImmediately,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) async {
    if (_isDisposed ||
        !isMounted() ||
        _sessionEpoch != opEpoch ||
        targetSession.isDisposed) {
      return;
    }
    if (mountOfflineManifestImmediately &&
        allowGuardianOfflineManifestFallback) {
      _applyUnlockedProfileToControllers(
        summary,
        targetSession,
        preserveUnlockPosture: preserveUnlockPosture,
      );
      await _mountPendingGuardianManifestAndEnterRecovery(
        targetSession: targetSession,
        opEpoch: opEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onOfflineRecoveryMounted ?? onConnected,
      );
      return;
    }
    await _handlePostUnlockSummary(
      summary: summary,
      targetSession: targetSession,
      opEpoch: opEpoch,
      preserveUnlockPosture: preserveUnlockPosture,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      fallbackToPendingGuardianManifest: allowGuardianOfflineManifestFallback
          ? () => _mountPendingGuardianManifestAndEnterRecovery(
              targetSession: targetSession,
              opEpoch: opEpoch,
              resolveL10n: resolveL10n,
              isMounted: isMounted,
              announce: announce,
              onConnected: onOfflineRecoveryMounted ?? onConnected,
            )
          : null,
    );
  }

  Future<void> _handlePostUnlockSummary({
    required UnlockedProfileSummary summary,
    required S3NomiSession targetSession,
    required int opEpoch,
    bool preserveUnlockPosture = false,
    bool promptInitialSealIfUnsealed = false,
    bool isRotationPayload = false,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    Future<void> Function()? fallbackToPendingGuardianManifest,
  }) async {
    if (_isDisposed ||
        !isMounted() ||
        _sessionEpoch != opEpoch ||
        targetSession.isDisposed) {
      return;
    }
    final wasExplicitlyModified = _userModifiedPosture;
    _applyUnlockedProfileToControllers(
      summary,
      targetSession,
      preserveUnlockPosture: preserveUnlockPosture,
    );

    final l10n = resolveL10n();
    if (summary.requiresVaultPassphrase) {
      await _beginConnVaultPassphraseSetup(
        targetSession: targetSession,
        opEpoch: opEpoch,
        l10n: l10n,
        isMounted: isMounted,
        announce: announce,
      );
      return;
    }
    final shouldPromptInitialSeal =
        promptInitialSealIfUnsealed &&
        !isRotationPayload &&
        !_resealProfileAfterRotationRecommended &&
        !_restoredViaGuardianRescue &&
        _normalizePosture(summary.posture) ==
            VaultUnlockPosture.sealedLocalProfile;
    if (_awaitingRecoveryKitBackup) {
      _pendingInitialSealAfterConnBackup = shouldPromptInitialSeal;
      _isConnecting = false;
      _isSuccess = false;
      _isConfirmPromptBanner = true;
      _statusMessage = l10n.saveCompleteRecoveryKitGateTitle;
      notifyListeners();
      announce(l10n.saveCompleteRecoveryKitGateTitle);
      return;
    }
    if (_resealProfileAfterRotationRecommended) {
      _pendingInitialSealAfterConnBackup = false;
      _isConnecting = false;
      _isSuccess = false;
      _isConfirmPromptBanner = true;
      _statusMessage = l10n.rotationAppliedResealPrompt;
      notifyListeners();
      announce(l10n.rotationAppliedResealPrompt);
      return;
    }
    if (shouldPromptInitialSeal) {
      _pendingInitialSealAfterConnBackup = false;
      _awaitingInitialProfileSeal = true;
      _isConnecting = false;
      _isSuccess = false;
      _isConfirmPromptBanner = true;
      _statusMessage = l10n.initialProfileSealPromptTitle;
      notifyListeners();
      announce(l10n.initialProfileSealPromptTitle);
      return;
    }

    try {
      final status = await targetSession.verifyAndConnect();
      await _applyVerifiedGatewayConnectionStatus(
        status: status,
        targetSession: targetSession,
        opEpoch: opEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
        fallbackToPendingGuardianManifest: fallbackToPendingGuardianManifest,
        persistUnlockPosture: wasExplicitlyModified,
      );
    } catch (e) {
      if (fallbackToPendingGuardianManifest != null &&
          _shouldFallbackToGuardianOfflineManifestOnConnectError(e)) {
        await fallbackToPendingGuardianManifest();
        return;
      }
      rethrow;
    }
  }

  Future<void> _applyVerifiedGatewayConnectionStatus({
    required ConnectionStatus status,
    required S3NomiSession targetSession,
    required int opEpoch,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    Future<void> Function()? fallbackToPendingGuardianManifest,
    bool persistUnlockPosture = true,
  }) async {
    if (_isDisposed ||
        !isMounted() ||
        _sessionEpoch != opEpoch ||
        targetSession.isDisposed) {
      return;
    }
    if (status.isConnected) {
      AppPersistenceService.markGatewaySessionAuthenticated(targetSession);
      _hasAuthenticatedGatewaySession = true;
      _safeClearPendingGuardianOfflineManifest(targetSession);
      await AppPersistenceService.instance.persistConnectionSuccess(
        session: targetSession,
        persistUnlockPosture: persistUnlockPosture,
      );
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return;
      }
      final activeBucket = targetSession.currentBucket();
      if (activeBucket.isNotEmpty && bucketCtrl.text.trim() != activeBucket) {
        bucketCtrl.text = activeBucket;
        _lastSyncedBucket = activeBucket;
      }
      final activeTenant = targetSession.getConfig().tenant.trim();
      if (activeTenant.isNotEmpty && tenantCtrl.text.trim() != activeTenant) {
        tenantCtrl.text = activeTenant;
      }
      _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
        targetSession,
      );
      _syncDerivedFieldFlags();
      final currentL10n = resolveL10n();
      final localizedStatus = localizeGatewayStatusMessage(
        currentL10n,
        status.message,
      );
      _isSuccess = true;
      _isConfirmPromptBanner = false;
      _statusMessage = localizedStatus;
      _isConnecting = false;
      notifyListeners();
      announce(localizedStatus);
      if (targetSession.currentBucket().trim().isNotEmpty) {
        unawaited(_runPostConnectMultipartCleanup(targetSession));
      }
      if (!_awaitingPostGuardianRestoreReview ||
          _safeIsOobRecoveryOnly(targetSession)) {
        onConnected();
      }
    } else if (fallbackToPendingGuardianManifest != null) {
      await fallbackToPendingGuardianManifest();
    } else {
      final currentL10n = resolveL10n();
      final localizedDetail = localizeGatewayStatusMessage(
        currentL10n,
        status.message,
      );
      final errMsg = currentL10n.gatewayErrorStatus(localizedDetail);
      _isSuccess = false;
      _isConfirmPromptBanner = false;
      _statusMessage = errMsg;
      _isConnecting = false;
      notifyListeners();
      announce(errMsg);
    }
  }

  Future<void> _runKeylessUnlockFlow({
    required Future<UnlockedProfileSummary> Function(
      S3NomiSession targetSession,
      VaultUnlockPosture posture,
    )
    performUnlock,
    required VaultUnlockPosture targetPosture,
    bool promptInitialSealIfUnsealed = false,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? cleanupInFinally,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) {
      cleanupInFinally?.call();
      return;
    }
    final opEpoch = _sessionEpoch;
    final prevHasKey = targetSession.hasVaultKey();
    final prevPosture = _unlockPosture;
    final prevSessionPosture = _safeGetUnlockPosture(targetSession);
    final prevTenant = targetSession.getConfig().tenant.trim();
    final prevAk = targetSession.getConfig().accessKey.trim();
    final prevSk = targetSession.getConfig().secretKey;
    final prevFp = _safeVisualVaultAndBuildFingerprint(targetSession);

    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();
    try {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        targetSession,
      );
      final summary = await performUnlock(targetSession, targetPosture);
      cleanupInFinally?.call();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return;
      }
      final isRotationPayload =
          prevHasKey &&
          !summary.requiresRecoveryKitBackup &&
          prevTenant.isNotEmpty &&
          summary.tenant.trim() == prevTenant &&
          prevFp != null &&
          _safeVisualVaultAndBuildFingerprint(targetSession) == prevFp &&
          (summary.accessKey.trim() != prevAk ||
              targetSession.getConfig().secretKey != prevSk);
      final wasSealed =
          prevPosture == VaultUnlockPosture.sealedLocalProfile ||
          prevSessionPosture == VaultUnlockPosture.sealedLocalProfile;
      if (isRotationPayload && wasSealed) {
        _resealProfileAfterRotationRecommended = true;
      }
      await _handlePostUnlockSummary(
        summary: summary,
        targetSession: targetSession,
        opEpoch: opEpoch,
        promptInitialSealIfUnsealed: promptInitialSealIfUnsealed,
        isRotationPayload: isRotationPayload,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'onboarding_unlock',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final l10n = resolveL10n();
        _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      }
    } finally {
      cleanupInFinally?.call();
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  Future<void> _beginConnVaultPassphraseSetup({
    required S3NomiSession targetSession,
    required int opEpoch,
    required AppLocalizations l10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
  }) async {
    final cfg = targetSession.getConfig();
    final activeBucket = targetSession.currentBucket().trim().isNotEmpty
        ? targetSession.currentBucket().trim()
        : cfg.bucket.trim();
    _awaitingRecoveryKitBackup = false;
    _awaitingInitialProfileSeal = false;
    _pendingInitialSealAfterConnBackup = false;
    _awaitingConnVaultPassphrase = true;
    _isProbingConnVaultStatus = true;
    _connVaultProbeStatus = null;
    _connVaultProbeFailed = false;
    _connSaveProfile = true;
    _unlockPosture = VaultUnlockPosture.sealedLocalProfile;
    _safeSetUnlockPosture(targetSession, VaultUnlockPosture.sealedLocalProfile);
    _connImportedBucket = activeBucket;
    _connImportedEndpoint = cfg.endpoint.trim();
    _connImportedTenant = cfg.tenant.trim();
    _isConnecting = false;
    _isSuccess = false;
    _isConfirmPromptBanner = true;
    _statusMessage = l10n.connVaultPassphraseSetupTitle;
    notifyListeners();
    announce(l10n.connVaultPassphraseSetupTitle);

    try {
      final status = await targetSession.probeBucketVaultStatus();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed ||
          !_awaitingConnVaultPassphrase) {
        return;
      }
      final resolvedTenant = targetSession.getConfig().tenant.trim();
      if (resolvedTenant.isNotEmpty) {
        _connImportedTenant = resolvedTenant;
        if (tenantCtrl.text.trim() != resolvedTenant) {
          _isApplyingProgrammaticText = true;
          try {
            tenantCtrl.text = resolvedTenant;
          } finally {
            _isApplyingProgrammaticText = false;
          }
        }
      }
      _connVaultProbeStatus = status;
      _connVaultProbeFailed = false;
      _isProbingConnVaultStatus = false;
      _statusMessage = status == BucketVaultStatus.uninitializedEmptyVault
          ? l10n.connVaultPassphraseSetupNewTitle
          : l10n.connVaultPassphraseSetupTitle;
      notifyListeners();
    } catch (_) {
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed ||
          !_awaitingConnVaultPassphrase) {
        return;
      }
      _connVaultProbeStatus = null;
      _connVaultProbeFailed = true;
      _isProbingConnVaultStatus = false;
      notifyListeners();
    } finally {
      if (!_isDisposed &&
          _sessionEpoch == opEpoch &&
          _isProbingConnVaultStatus) {
        _isProbingConnVaultStatus = false;
        notifyListeners();
      }
    }
  }

  /// Dismisses the inline `m: conn` Vault Passphrase setup card and returns
  /// the user to onboarding options without writing a vault canary.
  void cancelConnVaultPassphraseSetup() {
    if (_isDisposed || isBusy) return;
    _resetConnVaultPassphraseState();
    _isApplyingProgrammaticText = true;
    try {
      passphraseCtrl.clear();
      confirmPassphraseCtrl.clear();
    } finally {
      _isApplyingProgrammaticText = false;
    }
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();
  }

  /// Completes inline `m: conn` Vault Passphrase setup/unlock using the
  /// verbatim passphrase, enforces pre-canary `.s3nomi-profile.v3` strength
  /// validation when initializing a brand-new vault under `sealedLocalProfile`,
  /// persists non-secret connection metadata, and automatically seals the local
  /// profile (without double-prompting) when `sealedLocalProfile` is active.
  Future<bool> submitConnVaultPassphraseSetup({
    required String passphrase,
    required String confirmPassphrase,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    String? customPath,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return false;
    final opEpoch = _sessionEpoch;
    final l10n = resolveL10n();
    final persistence = AppPersistenceService.instance;

    // Preserve non-whitespace-only passphrases verbatim (NIST SP 800-63B).
    final effectivePassphrase = passphrase.trim().isEmpty ? '' : passphrase;
    if (effectivePassphrase.isEmpty) {
      _setValidationFailure(l10n.missingPassphraseError, announce);
      return false;
    }

    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();

    ConnectionConfig? importedBaseCfg;
    var keyVerifiedAndConnected = false;
    void scrubUnverifiedKey() {
      if (keyVerifiedAndConnected ||
          _isDisposed ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return;
      }
      final base = importedBaseCfg;
      if (base == null) return;
      final currentCfg = targetSession.getConfig();
      if (currentCfg.endpoint != base.endpoint ||
          currentCfg.accessKey != base.accessKey ||
          currentCfg.secretKey != base.secretKey ||
          currentCfg.passphrase != base.passphrase ||
          (base.tenant.isNotEmpty && currentCfg.tenant != base.tenant) ||
          (base.bucket.isNotEmpty && currentCfg.bucket != base.bucket)) {
        return;
      }
      final nextCfg = ConnectionConfig(
        endpoint: currentCfg.endpoint,
        tenant: currentCfg.tenant,
        bucket: currentCfg.bucket,
        accessKey: currentCfg.accessKey,
        secretKey: currentCfg.secretKey,
        passphrase: '',
      );
      if (wouldMutateSessionAuthOrContext(targetSession, nextCfg) ||
          targetSession.hasVaultKey()) {
        ExplorerCatalogController.prepareSessionForCredentialMutation(
          targetSession,
        );
      }
      targetSession.updateConfig(config: nextCfg);
    }

    try {
      var probeStatus = _connVaultProbeStatus;
      if (probeStatus == null) {
        probeStatus = await targetSession.probeBucketVaultStatus();
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          return false;
        }
        _connVaultProbeStatus = probeStatus;
        _connVaultProbeFailed = false;
        final resolvedTenant = targetSession.getConfig().tenant.trim();
        if (resolvedTenant.isNotEmpty) {
          _connImportedTenant = resolvedTenant;
          if (tenantCtrl.text.trim() != resolvedTenant) {
            _isApplyingProgrammaticText = true;
            try {
              tenantCtrl.text = resolvedTenant;
            } finally {
              _isApplyingProgrammaticText = false;
            }
          }
        }
        if (probeStatus == BucketVaultStatus.uninitializedEmptyVault &&
            confirmPassphrase.isEmpty) {
          final vaultLabel = _connImportedBucket.isNotEmpty
              ? _connImportedBucket
              : (targetSession.currentBucket().isNotEmpty
                    ? targetSession.currentBucket()
                    : l10n.defaultVaultLabel);
          final prompt = l10n.newVaultConfirmPassphrasePrompt(vaultLabel);
          _isConnecting = false;
          _isConfirmPromptBanner = true;
          _isSuccess = false;
          _statusMessage = prompt;
          notifyListeners();
          announce(prompt);
          return false;
        }
      }

      final isNewVault =
          probeStatus == BucketVaultStatus.uninitializedEmptyVault;
      if (isNewVault &&
          (confirmPassphrase.isEmpty ||
              confirmPassphrase != effectivePassphrase)) {
        _setValidationFailure(
          l10n.passphraseConfirmationMismatchError,
          announce,
        );
        return false;
      }

      final shouldSealLocalProfile = _connSaveProfile;
      final effectivePosture = shouldSealLocalProfile
          ? VaultUnlockPosture.sealedLocalProfile
          : VaultUnlockPosture.ephemeralRamOnly;
      _unlockPosture = effectivePosture;

      // Validate seal strength BEFORE deriving, connecting, or writing
      // .s3nomi-vault-canary.v3 for both new and existing vaults.
      var lowEntropyPinWarning = false;
      if (shouldSealLocalProfile) {
        lowEntropyPinWarning = validateLocalUnlockPassphrase(
          passphrase: effectivePassphrase,
          allowLowEntropyTabletPin: _allowLowEntropyTabletPin,
        );
      }

      final baseCfg = targetSession.getConfig();
      final effectiveCfg = ConnectionConfig(
        endpoint: baseCfg.endpoint.trim().isNotEmpty
            ? baseCfg.endpoint.trim()
            : endpointCtrl.text.trim(),
        tenant: baseCfg.tenant.trim().isNotEmpty
            ? baseCfg.tenant.trim()
            : tenantCtrl.text.trim(),
        bucket: baseCfg.bucket.trim().isNotEmpty
            ? baseCfg.bucket.trim()
            : bucketCtrl.text.trim(),
        accessKey: baseCfg.accessKey.trim().isNotEmpty
            ? baseCfg.accessKey.trim()
            : accessKeyCtrl.text.trim(),
        secretKey: baseCfg.secretKey.isNotEmpty
            ? baseCfg.secretKey
            : secretKeyCtrl.text.trim(),
        passphrase: effectivePassphrase,
      );
      if (wouldMutateSessionAuthOrContext(targetSession, effectiveCfg)) {
        ExplorerCatalogController.prepareSessionForCredentialMutation(
          targetSession,
        );
      }
      importedBaseCfg = effectiveCfg;
      targetSession.updateConfig(config: effectiveCfg);
      _safeSetUnlockPosture(targetSession, effectivePosture);
      _safeSetObjectPathEncryptionMode(
        targetSession,
        _objectPathEncryptionMode,
      );

      // Offload 64 MiB Argon2id derivation off the Flutter UI thread.
      await targetSession.warmVaultKey();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        scrubUnverifiedKey();
        return false;
      }

      final status = await targetSession.verifyAndConnect();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        scrubUnverifiedKey();
        return false;
      }
      if (!status.isConnected) {
        scrubUnverifiedKey();
        final currentL10n = resolveL10n();
        final localizedDetail = localizeGatewayStatusMessage(
          currentL10n,
          status.message,
        );
        _setValidationFailure(
          currentL10n.gatewayErrorStatus(localizedDetail),
          announce,
        );
        return false;
      }

      if (shouldSealLocalProfile && persistence.isWebEnvironment) {
        _webSealedProfileConsent = true;
        await persistence.setWebSealedProfileConsent(true);
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          scrubUnverifiedKey();
          return false;
        }
      }

      if (isNewVault && targetSession.currentBucket().trim().isNotEmpty) {
        await targetSession.initializeBucketVaultCanary();
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          scrubUnverifiedKey();
          return false;
        }
      }

      final activeBucket = targetSession.currentBucket().trim();
      final activeTenant = targetSession.getConfig().tenant.trim();
      _isApplyingProgrammaticText = true;
      try {
        if (activeBucket.isNotEmpty) {
          bucketCtrl.text = activeBucket;
          _lastSyncedBucket = activeBucket;
        }
        if (activeTenant.isNotEmpty) {
          tenantCtrl.text = activeTenant;
        }
      } finally {
        _isApplyingProgrammaticText = false;
      }

      if (shouldSealLocalProfile) {
        final minEpoch = await persistence.getEffectiveMinSecurityEpoch();
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          scrubUnverifiedKey();
          return false;
        }
        if (persistence.isWebEnvironment) {
          final sealedBytes = await targetSession.sealSessionToProfileBytes(
            localPassphrase: effectivePassphrase,
            allowLowEntropyTabletPin: _allowLowEntropyTabletPin,
            minSecurityEpoch: minEpoch,
          );
          try {
            if (_isDisposed ||
                !isMounted() ||
                _sessionEpoch != opEpoch ||
                targetSession.isDisposed) {
              scrubUnverifiedKey();
              return false;
            }
            await persistence.saveWebOptInSealedProfileBytes(sealedBytes);
          } finally {
            sealedBytes.fillRange(0, sealedBytes.length, 0);
          }
        } else {
          await targetSession.saveSealedProfileToDisk(
            localPassphrase: effectivePassphrase,
            allowLowEntropyTabletPin: _allowLowEntropyTabletPin,
            minSecurityEpoch: minEpoch,
            customPath: customPath ?? debugCustomSealedProfilePathOverride,
          );
        }
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          scrubUnverifiedKey();
          return false;
        }
        _sealedProfileProbeEpoch++;
        _hasSavedSealedProfile = true;
        _lowEntropyPinWarningActive = lowEntropyPinWarning;
      }

      keyVerifiedAndConnected = true;

      if (shouldSealLocalProfile) {
        await persistence.saveSealedProfileTenantHint(activeTenant);
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          return false;
        }
      }

      await persistence.persistConnectionSuccess(
        session: targetSession,
        persistUnlockPosture: true,
      );
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }

      AppPersistenceService.markGatewaySessionAuthenticated(targetSession);
      _hasAuthenticatedGatewaySession = true;
      _resetConnVaultPassphraseState();
      _awaitingInitialProfileSeal = false;
      _pendingInitialSealAfterConnBackup = false;
      _awaitingRecoveryKitBackup = false;
      _isApplyingProgrammaticText = true;
      try {
        _baselinePassphrase = '';
        _dirtyPassphrase = false;
        passphraseCtrl.clear();
        confirmPassphraseCtrl.clear();
      } finally {
        _isApplyingProgrammaticText = false;
      }
      _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
        targetSession,
      );
      _syncDerivedFieldFlags();
      final currentL10n = resolveL10n();
      final localizedStatus = localizeGatewayStatusMessage(
        currentL10n,
        status.message,
      );
      _isSuccess = true;
      _isConfirmPromptBanner = false;
      _statusMessage = localizedStatus;
      _isConnecting = false;
      notifyListeners();
      announce(localizedStatus);
      if (targetSession.currentBucket().trim().isNotEmpty) {
        unawaited(_runPostConnectMultipartCleanup(targetSession));
      }
      onConnected();
      return true;
    } catch (e, st) {
      scrubUnverifiedKey();
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'conn_vault_passphrase_setup',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final currentL10n = resolveL10n();
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, currentL10n),
          announce,
        );
      }
      return false;
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Imports a `.s3nomi-kit` / token file from a verified symlink-free [kitPath] (`33.1`).
  Future<void> importColdRecoveryKitFromPath({
    required String kitPath,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) =>
          targetSession.importKitFromPath(kitPath: kitPath, posture: posture),
      targetPosture: _effectiveImportPosture(),
      promptInitialSealIfUnsealed: true,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
    );
  }

  /// Imports a `.s3nomi-kit` JSON, `s3nomi-kit-v1:` token, scheme-free opaque Base32 QR
  /// token, or legacy `s3nomi://claim/v1#` URI from [kitBytes] and zero-fills [kitBytes]
  /// in `finally`.
  Future<void> importColdRecoveryKitFromBytes({
    required Uint8List kitBytes,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) => targetSession
          .importKitOrTokenFromBytes(kitBytes: kitBytes, posture: posture),
      targetPosture: _effectiveImportPosture(),
      promptInitialSealIfUnsealed: true,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      cleanupInFinally: () {
        if (kitBytes.isNotEmpty) {
          kitBytes.fillRange(0, kitBytes.length, 0);
        }
      },
    );
  }

  /// Imports a claim/conn/rotate or Guardian QR payload (scheme-free opaque Base32 token,
  /// SVG, legacy `s3nomi://claim/v1#...`, or legacy `S3NOMI://GUARDIAN/V1/...`), respecting
  /// the active unlock posture (`sealedLocalProfile` default on Native, `ephemeralRamOnly`
  /// default on Web).
  Future<void> importOnboardingClaimQr({
    required String rawQrInput,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) => targetSession
          .importClaimQrPayload(rawQrInput: rawQrInput, posture: posture),
      targetPosture: _effectiveImportPosture(),
      promptInitialSealIfUnsealed: true,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
    );
  }

  /// Decodes an 8-bit grayscale camera frame locally in `Zeroizing` Rust memory, zero-fills
  /// [frame] in `finally`, respects the active unlock posture, and prompts for initial
  /// `.s3nomi-profile.v3` sealing when `sealedLocalProfile` is active on an `m: claim` kit.
  Future<void> importOnboardingClaimQrLumaFrame({
    required QrLumaFrame frame,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) =>
          targetSession.importClaimQrLumaFrame(
            luma: frame.luma,
            width: frame.width,
            height: frame.height,
            posture: posture,
          ),
      targetPosture: _effectiveImportPosture(),
      promptInitialSealIfUnsealed: true,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      cleanupInFinally: frame.scrub,
    );
  }

  /// Non-mutating live-viewfinder variant of [importOnboardingClaimQrLumaFrame].
  ///
  /// Returns `false` silently when no QR code is detected in [frame] (zero
  /// diagnostic log entries or UI status churn), `true` when a valid `s3nomi`
  /// QR payload is imported and processed, and rethrows when a decoded QR code
  /// is invalid so the live viewfinder stops immediately.
  Future<bool> tryImportOnboardingClaimQrLumaFrame({
    required QrLumaFrame frame,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    bool Function()? isCancelled,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) {
      frame.scrub();
      return false;
    }
    final opEpoch = _sessionEpoch;
    final preScanCfg = targetSession.getConfig();
    final prevHasKey = targetSession.hasVaultKey();
    final prevPosture = _unlockPosture;
    final prevSessionPosture = _safeGetUnlockPosture(targetSession);
    final prevTenant = preScanCfg.tenant.trim();
    final prevAk = preScanCfg.accessKey.trim();
    final prevSk = preScanCfg.secretKey;
    final prevFp = _safeVisualVaultAndBuildFingerprint(targetSession);
    final targetPosture = _effectiveImportPosture();
    bool checkCancelled() => isCancelled?.call() ?? false;
    var checkpointResolved = false;
    _safeStashQrCheckpoint(targetSession);

    try {
      final summary = await targetSession.tryImportClaimQrLumaFrame(
        luma: frame.luma,
        width: frame.width,
        height: frame.height,
        posture: targetPosture,
      );
      frame.scrub();
      if (summary == null) {
        _safeResolveQrCheckpoint(targetSession, restore: false);
        checkpointResolved = true;
        return false;
      }
      if (checkCancelled() ||
          _isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        if (_sessionEpoch == opEpoch && !targetSession.isDisposed) {
          _safeResolveQrCheckpoint(targetSession, restore: true);
          checkpointResolved = true;
        }
        return false;
      }
      _safeResolveQrCheckpoint(targetSession, restore: false);
      checkpointResolved = true;
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        targetSession,
        cancelRustTransfers: false,
      );
      final isRotationPayload =
          prevHasKey &&
          !summary.requiresVaultPassphrase &&
          !summary.requiresRecoveryKitBackup &&
          prevTenant.isNotEmpty &&
          summary.tenant.trim() == prevTenant &&
          prevFp != null &&
          _safeVisualVaultAndBuildFingerprint(targetSession) == prevFp &&
          (summary.accessKey.trim() != prevAk ||
              targetSession.getConfig().secretKey != prevSk);
      final wasSealed =
          prevPosture == VaultUnlockPosture.sealedLocalProfile ||
          prevSessionPosture == VaultUnlockPosture.sealedLocalProfile;
      if (isRotationPayload && wasSealed) {
        _resealProfileAfterRotationRecommended = true;
      }
      _isConnecting = true;
      _isConfirmPromptBanner = false;
      _isSuccess = false;
      _statusMessage = null;
      notifyListeners();
      // Return true immediately once local QR decoding succeeds so the native
      // camera viewfinder dismisses before remote S3 probing/verification runs.
      unawaited(() async {
        try {
          await _handlePostUnlockSummary(
            summary: summary,
            targetSession: targetSession,
            opEpoch: opEpoch,
            promptInitialSealIfUnsealed: true,
            isRotationPayload: isRotationPayload,
            resolveL10n: resolveL10n,
            isMounted: isMounted,
            announce: announce,
            onConnected: onConnected,
          );
        } catch (e, st) {
          AppDiagnosticLogger.instance.recordOperationalError(
            e,
            source: 'onboarding_unlock',
            stackTrace: st,
          );
          if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
            _setValidationFailure(
              S3nomiErrorFormatter.format(e, resolveL10n()),
              announce,
            );
          }
        } finally {
          if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
            _isConnecting = false;
            notifyListeners();
          }
        }
      }());
      return true;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'onboarding_unlock',
        stackTrace: st,
      );
      if (!checkCancelled() &&
          !_isDisposed &&
          isMounted() &&
          _sessionEpoch == opEpoch) {
        final l10n = resolveL10n();
        _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      }
      rethrow;
    } finally {
      frame.scrub();
      if (!checkpointResolved && !targetSession.isDisposed) {
        _safeResolveQrCheckpoint(
          targetSession,
          restore: _sessionEpoch == opEpoch,
        );
      }
    }
  }

  /// Imports a picked recovery kit or setup token file from disk while respecting
  /// the active unlock posture (`sealedLocalProfile` default on Native with initial
  /// seal prompt on `m: claim` kits, `ephemeralRamOnly` default on Web).
  Future<void> importOnboardingKitPath({
    required String kitPath,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) =>
          targetSession.importKitFromPath(kitPath: kitPath, posture: posture),
      targetPosture: _effectiveImportPosture(),
      promptInitialSealIfUnsealed: true,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
    );
  }

  /// Imports a picked recovery kit or setup token file from in-memory bytes while
  /// respecting the active unlock posture and zero-filling [kitBytes] in `finally`.
  Future<void> importOnboardingKitFileBytes({
    required Uint8List kitBytes,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) => targetSession
          .importKitOrTokenFromBytes(kitBytes: kitBytes, posture: posture),
      targetPosture: _effectiveImportPosture(),
      promptInitialSealIfUnsealed: true,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      cleanupInFinally: () {
        if (kitBytes.isNotEmpty) {
          kitBytes.fillRange(0, kitBytes.length, 0);
        }
      },
    );
  }

  /// Imports a pasted setup token from clipboard or text entry while respecting
  /// the active unlock posture and prompting to seal `.s3nomi-profile.v3` on `m: claim`.
  Future<void> importOnboardingPastedTokenBytes({
    required Uint8List kitBytes,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) => targetSession
          .importKitOrTokenFromBytes(kitBytes: kitBytes, posture: posture),
      targetPosture: _effectiveImportPosture(),
      promptInitialSealIfUnsealed: true,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      cleanupInFinally: () {
        if (kitBytes.isNotEmpty) {
          kitBytes.fillRange(0, kitBytes.length, 0);
        }
      },
    );
  }

  /// Delegates legacy byte-based onboarding calls to [importOnboardingPastedTokenBytes].
  Future<void> importOnboardingKitBytes({
    required Uint8List kitBytes,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return importOnboardingPastedTokenBytes(
      kitBytes: kitBytes,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
    );
  }

  /// Imports a post-KDF Guardian-recovered claim JSON (`"m": "guardian_claim"`,
  /// emitted by `s3nomi-cli guardian combine -o`) without double-deriving `master_key` (`44.1`),
  /// zero-filling [claimBytes] in `finally`.
  Future<void> importGuardianClaimBytes({
    required Uint8List claimBytes,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) {
    return _runKeylessUnlockFlow(
      performUnlock: (targetSession, posture) =>
          targetSession.importGuardianClaimFromBytes(
            claimBytes: claimBytes,
            posture: posture,
          ),
      targetPosture: _unlockPosture,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      cleanupInFinally: () {
        if (claimBytes.isNotEmpty) {
          claimBytes.fillRange(0, claimBytes.length, 0);
        }
      },
    );
  }

  void _cancelActivePairingInternal({required bool notify}) {
    _pairingTimer?.cancel();
    _pairingTimer = null;
    _pairingSessionEpoch++;
    _disposePairingHandle(_pairingHandle);
    _pairingHandle = null;
    _activePairingInfo = null;
    _pairingRemainingSeconds = 0;
    _pairingElapsedPollTicks = 0;
    _pairingBackoffTicksRemaining = 0;
    _pairingRateLimitStrikes = 0;
    _isPollingPairing = false;
    if (notify && !_isDisposed) {
      notifyListeners();
    }
  }

  void cancelPairingCodeSession({
    AppLocalizations Function()? resolveL10n,
    void Function(String message)? announce,
  }) {
    if (_isDisposed) return;
    _cancelActivePairingInternal(notify: true);
    if (resolveL10n != null && announce != null) {
      announce(resolveL10n().cancelPairingCodeButton);
    }
  }

  void _scheduleNextPairingTick({
    required int opEpoch,
    required int pairingEpoch,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) {
    if (_isDisposed ||
        !enableAutoPairingPollTimer ||
        debugDisableAutoPairingTimers ||
        _sessionEpoch != opEpoch ||
        _pairingSessionEpoch != pairingEpoch ||
        _activePairingInfo == null) {
      return;
    }
    _pairingTimer?.cancel();
    _pairingTimer = Timer(const Duration(seconds: 1), () {
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          _pairingSessionEpoch != pairingEpoch ||
          _activePairingInfo == null) {
        return;
      }
      if (_pairingRemainingSeconds <= 1) {
        _cancelActivePairingInternal(notify: false);
        final l10n = resolveL10n();
        _setValidationFailure(l10n.errorPairingSlotExpired, announce);
        return;
      }
      _pairingRemainingSeconds--;
      _pairingElapsedPollTicks++;
      notifyListeners();
      _scheduleNextPairingTick(
        opEpoch: opEpoch,
        pairingEpoch: pairingEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
        onOfflineRecoveryMounted: onOfflineRecoveryMounted,
      );
      if (_pairingBackoffTicksRemaining > 0) {
        _pairingBackoffTicksRemaining--;
      } else if (_pairingElapsedPollTicks % 2 == 0 &&
          !_isPollingPairing &&
          !isBusy) {
        unawaited(
          pollPairingSlotNow(
            resolveL10n: resolveL10n,
            isMounted: isMounted,
            announce: announce,
            onConnected: onConnected,
            onOfflineRecoveryMounted: onOfflineRecoveryMounted,
          ),
        );
      }
    });
  }

  /// Registers a fresh `SLOT4-SAS4-PIN4` hybrid `X25519 + ML-KEM-768` pairing slot (`33.2.2`).
  Future<void> startPairingCodeSession({
    required String siteOrigin,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) async {
    final targetSession = _activeSession;
    if (isBusy ||
        _isStartingPairing ||
        _isDisposed ||
        targetSession.isDisposed) {
      return;
    }
    _cancelActivePairingInternal(notify: false);
    final opEpoch = _sessionEpoch;
    final pairingEpoch = ++_pairingSessionEpoch;
    _isStartingPairing = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();

    PairingRelayHandle? acquiredHandle;
    try {
      final cleanOrigin = siteOrigin.trim();
      final (handle, info) = await targetSession.startPairingCodeSession(
        siteOrigin: cleanOrigin.isEmpty ? null : cleanOrigin,
      );
      acquiredHandle = handle;
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          _pairingSessionEpoch != pairingEpoch ||
          targetSession.isDisposed) {
        return;
      }
      _pairingHandle = acquiredHandle;
      acquiredHandle = null;
      _activePairingInfo = info;
      final resolvedOrigin = info.siteOrigin.trim().isNotEmpty
          ? info.siteOrigin.trim()
          : cleanOrigin;
      if (resolvedOrigin.isNotEmpty) {
        _lastPairingSiteOrigin = resolvedOrigin;
      }
      final rawTtl = info.expiresInSecs.toInt();
      final ttl = rawTtl > 0 ? rawTtl : 120;
      _pairingRemainingSeconds = ttl;
      _pairingElapsedPollTicks = 0;
      _pairingBackoffTicksRemaining = 0;
      _pairingRateLimitStrikes = 0;
      _isStartingPairing = false;
      notifyListeners();
      announce(resolveL10n().pairingCodeCountdownLabel(ttl));
      _scheduleNextPairingTick(
        opEpoch: opEpoch,
        pairingEpoch: pairingEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
        onOfflineRecoveryMounted: onOfflineRecoveryMounted,
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'pairing_start',
        stackTrace: st,
      );
      if (!_isDisposed &&
          isMounted() &&
          _sessionEpoch == opEpoch &&
          _pairingSessionEpoch == pairingEpoch) {
        final l10n = resolveL10n();
        _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      }
    } finally {
      _disposePairingHandle(acquiredHandle);
      if (!_isDisposed &&
          _sessionEpoch == opEpoch &&
          _pairingSessionEpoch == pairingEpoch &&
          _isStartingPairing) {
        _isStartingPairing = false;
        notifyListeners();
      }
    }
  }

  /// Polls `POST /api/pair/consume` once for the active `SLOT4-SAS4-PIN4` slot (`33.2.2`).
  Future<void> pollPairingSlotNow({
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) async {
    final targetSession = _activeSession;
    final handle = _pairingHandle;
    if (_isDisposed ||
        targetSession.isDisposed ||
        handle == null ||
        handle.isDisposed ||
        _isPollingPairing ||
        isBusy) {
      return;
    }
    final opEpoch = _sessionEpoch;
    final pairingEpoch = _pairingSessionEpoch;
    _isPollingPairing = true;
    notifyListeners();
    try {
      final outcome = await targetSession.pollAndApplyPairingCode(
        handle: handle,
        posture: _unlockPosture,
      );
      if (!targetSession.isDisposed &&
          outcome != null &&
          (outcome.unlockedProfile != null ||
              outcome.resealProfileRecommended)) {
        ExplorerCatalogController.prepareSessionForCredentialMutation(
          targetSession,
          cancelRustTransfers: false,
        );
      }
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          _pairingSessionEpoch != pairingEpoch ||
          targetSession.isDisposed) {
        return;
      }
      if (outcome == null) {
        _pairingRateLimitStrikes = 0;
        _pairingBackoffTicksRemaining = 0;
        return;
      }
      final previousPairingOrigin = _activePairingInfo?.siteOrigin ?? '';
      if (previousPairingOrigin.trim().isNotEmpty) {
        _lastPairingSiteOrigin = previousPairingOrigin.trim();
      }
      _cancelActivePairingInternal(notify: false);
      if (outcome.resealProfileRecommended) {
        _resealProfileAfterRotationRecommended = true;
      }
      if (outcome.unlockedProfile != null) {
        final isGuardianUnlock = outcome.guardianQuorumProgress != null;
        final hasPendingManifest =
            outcome.hasPendingOfflineManifest ||
            _safeHasPendingGuardianOfflineManifest(targetSession);
        _stagedGuardianQuorumProgress = null;
        var preservePromotedPosture = false;
        if (isGuardianUnlock) {
          preservePromotedPosture = _preparePostGuardianRestoreReview(
            targetSession,
          );
        } else {
          _restoredViaGuardianRescue = false;
          _stolenDeviceAccessDeactivated = false;
          _awaitingPostGuardianRestoreReview = false;
        }
        _isConnecting = true;
        _isConfirmPromptBanner = false;
        _isSuccess = false;
        _statusMessage = null;
        notifyListeners();
        await _completeUnlockedProfileOutcome(
          summary: outcome.unlockedProfile!,
          targetSession: targetSession,
          opEpoch: opEpoch,
          preserveUnlockPosture: preservePromotedPosture,
          allowGuardianOfflineManifestFallback:
              isGuardianUnlock && hasPendingManifest,
          mountOfflineManifestImmediately: false,
          resolveL10n: resolveL10n,
          isMounted: isMounted,
          announce: announce,
          onConnected: onConnected,
          onOfflineRecoveryMounted: onOfflineRecoveryMounted,
        );
      } else if (outcome.guardianQuorumProgress != null) {
        final progress = outcome.guardianQuorumProgress!;
        _stagedGuardianQuorumProgress = progress;
        final setBadge = progress.setCode.startsWith('#')
            ? progress.setCode
            : '#${progress.setCode}';
        final progressBanner = resolveL10n().guardianQuorumProgressReadyBadge(
          progress.collectedShares,
          progress.requiredThreshold,
          setBadge,
        );
        if (progress.collectedShares < progress.requiredThreshold) {
          _isPollingPairing = false;
          await startPairingCodeSession(
            siteOrigin: previousPairingOrigin,
            resolveL10n: resolveL10n,
            isMounted: isMounted,
            announce: announce,
            onConnected: onConnected,
            onOfflineRecoveryMounted: onOfflineRecoveryMounted,
          );
          if (!_isDisposed &&
              isMounted() &&
              _sessionEpoch == opEpoch &&
              _statusMessage == null) {
            _isSuccess = true;
            _isConfirmPromptBanner = false;
            _statusMessage = progressBanner;
            notifyListeners();
            announce(progressBanner);
          }
        } else {
          _isSuccess = true;
          _isConfirmPromptBanner = false;
          _statusMessage = progressBanner;
          notifyListeners();
          announce(progressBanner);
        }
      }
    } catch (e, st) {
      if (_isDisposed ||
          _sessionEpoch != opEpoch ||
          _pairingSessionEpoch != pairingEpoch) {
        return;
      }
      if (S3nomiErrorFormatter.codeOf(e) == S3nomiErrorCode.rateLimited) {
        // Respect HTTP 429 Retry-After without spamming error banners (`43.3`).
        final msg = e.toString();
        final match = RegExp(r'Retry-After:\s*(\d+)s').firstMatch(msg);
        final parsed = match != null ? int.tryParse(match.group(1)!) : null;
        final fallbackSecs = switch (_pairingRateLimitStrikes) {
          0 => 4,
          1 => 8,
          2 => 16,
          _ => 30,
        };
        _pairingRateLimitStrikes++;
        final backoff = (parsed ?? fallbackSecs).clamp(1, 300);
        _pairingBackoffTicksRemaining = backoff;
        return;
      }
      if (S3nomiErrorFormatter.codeOf(e) == S3nomiErrorCode.missingVaultKey) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'pairing_poll',
          stackTrace: st,
        );
        // Keep the active pairing handle alive (preserving the stashed rotation kit in
        // zeroizing Rust memory) and pause periodic polling until the user unlocks (`44.6`).
        _pairingTimer?.cancel();
        _pairingTimer = null;
        if (isMounted()) {
          final l10n = resolveL10n();
          _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
        }
        return;
      }
      if (S3nomiErrorFormatter.isPairingSlotExpired(e) ||
          S3nomiErrorFormatter.isPairingSasMismatch(e)) {
        _cancelActivePairingInternal(notify: false);
      }
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'pairing_poll',
        stackTrace: st,
      );
      if (isMounted()) {
        final l10n = resolveL10n();
        _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      }
    } finally {
      _isPollingPairing = false;
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
      }
      if (!_isDisposed) {
        notifyListeners();
      }
    }
  }

  /// Atomically re-seals `.s3nomi-profile.v3` after `"m": "rotate"` while preserving
  /// `derived_key` and the active bucket, then verifies gateway connectivity (`33.2.1`).
  Future<bool> confirmResealProfileAfterRotation({
    required String localPassphrase,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    String? customPath,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return false;
    final opEpoch = _sessionEpoch;
    final sealedOk = await sealAndSaveLocalProfile(
      localPassphrase: localPassphrase,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      customPath: customPath,
    );
    if (!sealedOk ||
        _isDisposed ||
        !isMounted() ||
        _sessionEpoch != opEpoch ||
        targetSession.isDisposed) {
      return false;
    }
    _resealProfileAfterRotationRecommended = false;
    notifyListeners();

    final cfg = targetSession.getConfig();
    if (cfg.endpoint.trim().isNotEmpty &&
        cfg.accessKey.trim().isNotEmpty &&
        cfg.secretKey.trim().isNotEmpty) {
      _isConnecting = true;
      notifyListeners();
      try {
        final status = await targetSession.verifyAndConnect();
        await _applyVerifiedGatewayConnectionStatus(
          status: status,
          targetSession: targetSession,
          opEpoch: opEpoch,
          resolveL10n: resolveL10n,
          isMounted: isMounted,
          announce: announce,
          onConnected: onConnected,
        );
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'profile_reseal_connect',
          stackTrace: st,
        );
        if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
          final currentL10n = resolveL10n();
          _setValidationFailure(
            S3nomiErrorFormatter.format(e, currentL10n),
            announce,
          );
        }
      } finally {
        if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
          _isConnecting = false;
          notifyListeners();
        }
      }
    }
    return true;
  }

  /// Unlocks a keyless vault session from a 24-word English BIP-39 phrase (`33.1`).
  Future<void> unlockWithBip39({
    required String bip39Phrase,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return;
    final opEpoch = _sessionEpoch;
    final l10n = resolveL10n();
    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();
    try {
      validateBip3924Words(phrase: bip39Phrase);
      final cfg = buildConfig(
        persistToSession: false,
        targetSession: targetSession,
      );
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        targetSession,
      );
      final summary = await targetSession.unlockWithBip39Phrase(
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        bip39Phrase: bip39Phrase,
        posture: VaultUnlockPosture.coldKitOrGuardian,
      );
      await _handlePostUnlockSummary(
        summary: summary,
        targetSession: targetSession,
        opEpoch: opEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'vault_bip39_unlock',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      }
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Unlocks a vault session from a `T`-of-`N` quorum of `S3G\x01` Guardian shares
  /// (raw binary, QR/fragment URIs, or `.s3nomi-guardian-kit` JSON), falls back to
  /// mounting any embedded `K_rec`-sealed offline manifest when the gateway cannot
  /// be reached (or immediately when [offlineManifestOnly] is true), and zero-fills
  /// every buffer in [shareInputs] inside `finally`.
  Future<void> unlockWithGuardianShares({
    required List<Uint8List> shareInputs,
    bool offlineManifestOnly = false,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) async {
    void scrubInputs() {
      for (final buf in shareInputs) {
        if (buf.isNotEmpty) {
          buf.fillRange(0, buf.length, 0);
        }
      }
    }

    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) {
      scrubInputs();
      return;
    }
    final opEpoch = _sessionEpoch;
    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();
    try {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        targetSession,
      );
      final summary = await targetSession.unlockWithGuardianShares(
        shareInputs: shareInputs,
        posture: _effectiveImportPosture(),
      );
      scrubInputs();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return;
      }
      final hasPendingManifest = _safeHasPendingGuardianOfflineManifest(
        targetSession,
      );
      final willMountOfflineImmediately =
          offlineManifestOnly && hasPendingManifest;
      _stagedGuardianQuorumProgress = null;
      if (willMountOfflineImmediately) {
        _restoredViaGuardianRescue = false;
        _stolenDeviceAccessDeactivated = false;
        _awaitingPostGuardianRestoreReview = false;
      } else {
        _restoredViaGuardianRescue = true;
        _stolenDeviceAccessDeactivated = false;
        _awaitingPostGuardianRestoreReview = true;
      }
      await _completeUnlockedProfileOutcome(
        summary: summary,
        targetSession: targetSession,
        opEpoch: opEpoch,
        preserveUnlockPosture: false,
        allowGuardianOfflineManifestFallback: hasPendingManifest,
        mountOfflineManifestImmediately: willMountOfflineImmediately,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
        onOfflineRecoveryMounted: onOfflineRecoveryMounted,
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_unlock',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final l10n = resolveL10n();
        _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      }
    } finally {
      scrubInputs();
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  Future<PairingConsumeOutcome?> _runGuardianStageFlow({
    required Future<PairingConsumeOutcome> Function(
      S3NomiSession targetSession,
      VaultUnlockPosture posture,
    )
    performStage,
    required bool offlineManifestOnly,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
    required VoidCallback cleanupInFinally,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) {
      cleanupInFinally();
      return null;
    }
    final opEpoch = _sessionEpoch;
    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();
    try {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        targetSession,
      );
      final outcome = await performStage(targetSession, _unlockPosture);
      cleanupInFinally();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return outcome;
      }
      if (outcome.unlockedProfile != null) {
        final hasPendingManifest =
            outcome.hasPendingOfflineManifest ||
            _safeHasPendingGuardianOfflineManifest(targetSession);
        final willMountOfflineImmediately =
            offlineManifestOnly && hasPendingManifest;
        _stagedGuardianQuorumProgress = null;
        var preservePromotedPosture = false;
        if (willMountOfflineImmediately) {
          _restoredViaGuardianRescue = false;
          _stolenDeviceAccessDeactivated = false;
          _awaitingPostGuardianRestoreReview = false;
        } else {
          preservePromotedPosture = _preparePostGuardianRestoreReview(
            targetSession,
          );
        }
        await _completeUnlockedProfileOutcome(
          summary: outcome.unlockedProfile!,
          targetSession: targetSession,
          opEpoch: opEpoch,
          preserveUnlockPosture: preservePromotedPosture,
          allowGuardianOfflineManifestFallback: hasPendingManifest,
          mountOfflineManifestImmediately: willMountOfflineImmediately,
          resolveL10n: resolveL10n,
          isMounted: isMounted,
          announce: announce,
          onConnected: onConnected,
          onOfflineRecoveryMounted: onOfflineRecoveryMounted,
        );
      } else {
        final progress = outcome.guardianQuorumProgress;
        _stagedGuardianQuorumProgress = progress;
        _isConnecting = false;
        if (progress != null) {
          final setBadge = progress.setCode.startsWith('#')
              ? progress.setCode
              : '#${progress.setCode}';
          final msg = resolveL10n().guardianQuorumProgressReadyBadge(
            progress.collectedShares,
            progress.requiredThreshold,
            setBadge,
          );
          _isSuccess = true;
          _isConfirmPromptBanner = false;
          _statusMessage = msg;
          notifyListeners();
          announce(msg);
        } else {
          notifyListeners();
        }
      }
      return outcome;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_stage',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, resolveL10n()),
          announce,
        );
      }
      return null;
    } finally {
      cleanupInFinally();
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Stages an opaque `S3G\x01` Guardian share (binary, `.s3nomi-guardian-kit`, URI,
  /// or printable Fridge SVG) in `ZeroizeOnDrop` Rust RAM, automatically combining and
  /// unlocking or mounting offline P2P recovery once quorum is met (`40.2`).
  Future<PairingConsumeOutcome?> stageGuardianShareBytes({
    required Uint8List shareBytes,
    required bool offlineManifestOnly,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) {
    return _runGuardianStageFlow(
      performStage: (targetSession, posture) =>
          targetSession.stageGuardianShareOrUnlock(
            rawShareInput: shareBytes,
            posture: posture,
          ),
      offlineManifestOnly: offlineManifestOnly,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      onOfflineRecoveryMounted: onOfflineRecoveryMounted,
      cleanupInFinally: () {
        if (shareBytes.isNotEmpty) {
          shareBytes.fillRange(0, shareBytes.length, 0);
        }
      },
    );
  }

  /// Encodes a Guardian share token (scheme-free Base32 QR token or legacy
  /// `S3NOMI://GUARDIAN/V1/...` / `s3nomi://guardian/v1#...` URI) to UTF-8 bytes, stages it
  /// in `ZeroizeOnDrop` Rust RAM, and zero-fills the temporary byte buffer in `finally`.
  Future<PairingConsumeOutcome?> stageGuardianShareText({
    required String rawShareText,
    bool offlineManifestOnly = false,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) {
    final shareBytes = Uint8List.fromList(utf8.encode(rawShareText.trim()));
    return stageGuardianShareBytes(
      shareBytes: shareBytes,
      offlineManifestOnly: offlineManifestOnly,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      onOfflineRecoveryMounted: onOfflineRecoveryMounted,
    );
  }

  /// Decodes and stages a single Guardian QR safety card directly from an 8-bit
  /// grayscale camera frame in `ZeroizeOnDrop` Rust RAM, zero-filling [frame] in `finally` (`40.2`).
  Future<PairingConsumeOutcome?> stageGuardianCameraFrame({
    required QrLumaFrame frame,
    required bool offlineManifestOnly,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
  }) {
    return _runGuardianStageFlow(
      performStage: (targetSession, posture) =>
          targetSession.stageGuardianQrLumaFrameOrUnlock(
            luma: frame.luma,
            width: frame.width,
            height: frame.height,
            posture: posture,
          ),
      offlineManifestOnly: offlineManifestOnly,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      onConnected: onConnected,
      onOfflineRecoveryMounted: onOfflineRecoveryMounted,
      cleanupInFinally: frame.scrub,
    );
  }

  /// Non-mutating live-viewfinder variant of [stageGuardianCameraFrame].
  ///
  /// Returns `false` silently when no QR code is detected in [frame] (zero
  /// diagnostic log entries or UI status churn), `true` when a valid Guardian QR
  /// share is staged or unlocks the vault, and rethrows on invalid payloads so
  /// the live viewfinder stops immediately.
  Future<bool> tryStageGuardianQrLumaFrame({
    required QrLumaFrame frame,
    required bool offlineManifestOnly,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onOfflineRecoveryMounted,
    void Function(PairingConsumeOutcome outcome)? onOutcome,
    bool Function()? isCancelled,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) {
      frame.scrub();
      return false;
    }
    final opEpoch = _sessionEpoch;
    bool checkCancelled() => isCancelled?.call() ?? false;
    var checkpointResolved = false;
    _safeStashQrCheckpoint(targetSession);
    try {
      final outcome = await targetSession.tryStageGuardianQrLumaFrameOrUnlock(
        luma: frame.luma,
        width: frame.width,
        height: frame.height,
        posture: _effectiveImportPosture(),
      );
      frame.scrub();
      if (outcome == null) {
        _safeResolveQrCheckpoint(targetSession, restore: false);
        checkpointResolved = true;
        return false;
      }
      if (checkCancelled() ||
          _isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        if (_sessionEpoch == opEpoch && !targetSession.isDisposed) {
          _safeResolveQrCheckpoint(targetSession, restore: true);
          checkpointResolved = true;
        }
        return false;
      }
      _safeResolveQrCheckpoint(targetSession, restore: false);
      checkpointResolved = true;
      if (outcome.unlockedProfile != null) {
        ExplorerCatalogController.prepareSessionForCredentialMutation(
          targetSession,
          cancelRustTransfers: false,
        );
        final hasPendingManifest =
            outcome.hasPendingOfflineManifest ||
            _safeHasPendingGuardianOfflineManifest(targetSession);
        final willMountOfflineImmediately =
            offlineManifestOnly && hasPendingManifest;
        _stagedGuardianQuorumProgress = null;
        var preservePromotedPosture = false;
        if (willMountOfflineImmediately) {
          _restoredViaGuardianRescue = false;
          _stolenDeviceAccessDeactivated = false;
          _awaitingPostGuardianRestoreReview = false;
        } else {
          preservePromotedPosture = _preparePostGuardianRestoreReview(
            targetSession,
          );
        }
        _isConnecting = true;
        _isConfirmPromptBanner = false;
        _isSuccess = false;
        _statusMessage = null;
        notifyListeners();
        onOutcome?.call(outcome);
        // Return true immediately so the native camera viewfinder dismisses
        // before remote verifyAndConnect() or offline manifest mount completes.
        unawaited(() async {
          try {
            await _completeUnlockedProfileOutcome(
              summary: outcome.unlockedProfile!,
              targetSession: targetSession,
              opEpoch: opEpoch,
              preserveUnlockPosture: preservePromotedPosture,
              allowGuardianOfflineManifestFallback: hasPendingManifest,
              mountOfflineManifestImmediately: willMountOfflineImmediately,
              resolveL10n: resolveL10n,
              isMounted: isMounted,
              announce: announce,
              onConnected: onConnected,
              onOfflineRecoveryMounted: onOfflineRecoveryMounted,
            );
          } catch (e, st) {
            AppDiagnosticLogger.instance.recordOperationalError(
              e,
              source: 'guardian_stage',
              stackTrace: st,
            );
            if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
              _setValidationFailure(
                S3nomiErrorFormatter.format(e, resolveL10n()),
                announce,
              );
            }
          } finally {
            if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
              _isConnecting = false;
              notifyListeners();
            }
          }
        }());
        return true;
      } else {
        final progress = outcome.guardianQuorumProgress;
        _stagedGuardianQuorumProgress = progress;
        if (progress != null) {
          final setBadge = progress.setCode.startsWith('#')
              ? progress.setCode
              : '#${progress.setCode}';
          final msg = resolveL10n().guardianQuorumProgressReadyBadge(
            progress.collectedShares,
            progress.requiredThreshold,
            setBadge,
          );
          _isSuccess = true;
          _isConfirmPromptBanner = false;
          _statusMessage = msg;
          notifyListeners();
          announce(msg);
        } else {
          notifyListeners();
        }
      }
      if (checkCancelled()) {
        return false;
      }
      onOutcome?.call(outcome);
      return true;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'guardian_stage',
        stackTrace: st,
      );
      if (!checkCancelled() &&
          !_isDisposed &&
          isMounted() &&
          _sessionEpoch == opEpoch) {
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, resolveL10n()),
          announce,
        );
      }
      rethrow;
    } finally {
      frame.scrub();
      if (!checkpointResolved && !targetSession.isDisposed) {
        _safeResolveQrCheckpoint(
          targetSession,
          restore: _sessionEpoch == opEpoch,
        );
      }
    }
  }

  /// Clears and zeroizes any partially staged Guardian safety cards from Rust RAM (`40.2`).
  void clearStagedGuardianRescueShares({
    AppLocalizations Function()? resolveL10n,
    void Function(String message)? announce,
  }) {
    if (_isDisposed) return;
    final targetSession = _activeSession;
    if (!targetSession.isDisposed) {
      try {
        targetSession.clearStagedGuardianShares();
      } on NoSuchMethodError {
        // Minimal test session mocks may not implement 40.2 guardian methods.
      }
    }
    _stagedGuardianQuorumProgress = null;
    if (resolveL10n != null) {
      final msg = resolveL10n().guardianClearStagedSharesButton;
      _isSuccess = false;
      _isConfirmPromptBanner = false;
      _statusMessage = msg;
      announce?.call(msg);
    }
    notifyListeners();
  }

  /// Rotates gateway S3 credentials via `POST /account/rotate-key` to revoke a
  /// stolen device's access while keeping `vk` intact (`40.2`).
  Future<bool> deactivateStolenDeviceAccess({
    String? siteOrigin,
    required String localeCode,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return false;
    final opEpoch = _sessionEpoch;
    _isRotatingStolenDevice = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();

    final trimmedArg = siteOrigin?.trim() ?? '';
    final fallbackOrigin = _lastPairingSiteOrigin?.trim() ?? '';
    final effectiveOrigin = trimmedArg.isNotEmpty ? trimmedArg : fallbackOrigin;
    final cleanOrigin = effectiveOrigin.isEmpty ? null : effectiveOrigin;
    final cleanLocale = localeCode.trim().isEmpty ? 'en' : localeCode.trim();

    try {
      final summary = await targetSession.rotateS3CredentialsViaSite(
        siteOrigin: cleanOrigin,
        lang: cleanLocale,
      );
      if (!targetSession.isDisposed) {
        ExplorerCatalogController.prepareSessionForCredentialMutation(
          targetSession,
          cancelRustTransfers: false,
        );
      }
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }
      _applyUnlockedProfileToControllers(summary, targetSession);
      _stolenDeviceAccessDeactivated = true;
      if (_unlockPosture == VaultUnlockPosture.sealedLocalProfile ||
          summary.posture == VaultUnlockPosture.sealedLocalProfile) {
        _resealProfileAfterRotationRecommended = true;
      }
      await _persistence.persistConnectionSuccess(session: targetSession);
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }
      final msg = resolveL10n().stolenDeviceRotatedSupersedePrompt;
      _isRotatingStolenDevice = false;
      _isSuccess = true;
      _isConfirmPromptBanner = false;
      _statusMessage = msg;
      notifyListeners();
      announce(msg);
      return true;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'stolen_device_rotate',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, resolveL10n()),
          announce,
        );
      }
      return false;
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isRotatingStolenDevice) {
        _isRotatingStolenDevice = false;
        notifyListeners();
      }
    }
  }

  /// Dismisses the post-Guardian-recovery stolen-device rotation banner (`40.2`)
  /// and enters Explorer when a verified online Guardian restore was awaiting review.
  void dismissStolenDeviceBanner({VoidCallback? onConnected}) {
    if (_isDisposed) return;
    final wasAwaiting = _awaitingPostGuardianRestoreReview;
    _restoredViaGuardianRescue = false;
    _stolenDeviceAccessDeactivated = false;
    _awaitingPostGuardianRestoreReview = false;
    notifyListeners();
    if (wasAwaiting &&
        !_isDisposed &&
        !_activeSession.isDisposed &&
        _activeSession.hasVaultKey() &&
        !_safeIsOobRecoveryOnly(_activeSession)) {
      onConnected?.call();
    }
  }

  /// Completes the blocking `"Save Your Complete Recovery Kit"` gate after `"m": "conn"`
  /// by clearing the backup-required lock, writing `.s3nomi-vault-canary.v3`, verifying
  /// the gateway connection, and entering Explorer (`33.1`).
  Future<bool> confirmRecoveryKitBackupAndConnect({
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return false;
    final opEpoch = _sessionEpoch;
    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();
    try {
      targetSession.confirmRecoveryKitBackupSaved();
      if (targetSession.currentBucket().trim().isNotEmpty) {
        await targetSession.initializeBucketVaultCanary();
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          return false;
        }
      }
      if (_pendingInitialSealAfterConnBackup &&
          _unlockPosture == VaultUnlockPosture.sealedLocalProfile) {
        _awaitingRecoveryKitBackup = false;
        _pendingInitialSealAfterConnBackup = false;
        _awaitingInitialProfileSeal = true;
        final currentL10n = resolveL10n();
        _isConnecting = false;
        _isSuccess = false;
        _isConfirmPromptBanner = true;
        _statusMessage = currentL10n.initialProfileSealPromptTitle;
        _syncDerivedFieldFlags();
        notifyListeners();
        announce(currentL10n.initialProfileSealPromptTitle);
        return true;
      }
      final status = await targetSession.verifyAndConnect();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }
      if (status.isConnected) {
        await AppPersistenceService.instance.persistConnectionSuccess(
          session: targetSession,
          persistUnlockPosture: _userModifiedPosture,
        );
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          return false;
        }
        _awaitingRecoveryKitBackup = false;
        final currentL10n = resolveL10n();
        final localizedStatus = localizeGatewayStatusMessage(
          currentL10n,
          status.message,
        );
        _isSuccess = true;
        _statusMessage = localizedStatus;
        _isConnecting = false;
        _syncDerivedFieldFlags();
        notifyListeners();
        announce(localizedStatus);
        if (targetSession.currentBucket().trim().isNotEmpty) {
          unawaited(_runPostConnectMultipartCleanup(targetSession));
        }
        onConnected();
        return true;
      }
      final currentL10n = resolveL10n();
      final localizedDetail = localizeGatewayStatusMessage(
        currentL10n,
        status.message,
      );
      _setValidationFailure(
        currentL10n.gatewayErrorStatus(localizedDetail),
        announce,
      );
      return false;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'recovery_kit_connect',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final l10n = resolveL10n();
        _setValidationFailure(S3nomiErrorFormatter.format(e, l10n), announce);
      }
      return false;
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Seals the newly imported QR/paste session into `.s3nomi-profile.v3` protected
  /// by [localPassphrase], verifies gateway connectivity, and enters Explorer.
  Future<bool> confirmInitialProfileSealAndConnect({
    required String localPassphrase,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    String? customPath,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return false;
    final opEpoch = _sessionEpoch;
    final sealedOk = await sealAndSaveLocalProfile(
      localPassphrase: localPassphrase,
      resolveL10n: resolveL10n,
      isMounted: isMounted,
      announce: announce,
      customPath: customPath,
    );
    if (!sealedOk ||
        _isDisposed ||
        !isMounted() ||
        _sessionEpoch != opEpoch ||
        targetSession.isDisposed) {
      return false;
    }
    _awaitingInitialProfileSeal = false;
    _pendingInitialSealAfterConnBackup = false;
    notifyListeners();

    _isConnecting = true;
    notifyListeners();
    try {
      final status = await targetSession.verifyAndConnect();
      await _applyVerifiedGatewayConnectionStatus(
        status: status,
        targetSession: targetSession,
        opEpoch: opEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
        persistUnlockPosture: false,
      );
      return status.isConnected;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'profile_initial_seal_connect',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final currentL10n = resolveL10n();
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, currentL10n),
          announce,
        );
      }
      return false;
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Explicitly skips initial `.s3nomi-profile.v3` sealing, switches to ephemeral
  /// RAM-only posture, verifies gateway connectivity, and enters Explorer.
  Future<bool> skipInitialProfileSealAndConnect({
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return false;
    final opEpoch = _sessionEpoch;
    _awaitingInitialProfileSeal = false;
    _pendingInitialSealAfterConnBackup = false;
    _userModifiedPosture = true;
    _unlockPosture = VaultUnlockPosture.ephemeralRamOnly;
    _safeSetUnlockPosture(targetSession, VaultUnlockPosture.ephemeralRamOnly);
    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSuccess = false;
    _statusMessage = null;
    notifyListeners();
    try {
      final status = await targetSession.verifyAndConnect();
      await _applyVerifiedGatewayConnectionStatus(
        status: status,
        targetSession: targetSession,
        opEpoch: opEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
        persistUnlockPosture: false,
      );
      return status.isConnected;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'profile_skip_seal_connect',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final currentL10n = resolveL10n();
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, currentL10n),
          announce,
        );
      }
      return false;
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Seals the unlocked session into `.s3nomi-profile.v3` protected by verbatim
  /// [localPassphrase] (`64 MiB` Argon2id + `COMPILED_SECURITY_EPOCH` AAD) (`33.1`).
  Future<bool> sealAndSaveLocalProfile({
    required String localPassphrase,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    String? customPath,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return false;
    final opEpoch = _sessionEpoch;
    final l10n = resolveL10n();
    final persistence = AppPersistenceService.instance;

    if (persistence.isWebEnvironment && !_webSealedProfileConsent) {
      _setValidationFailure(l10n.webSealedProfileOptInDisclosure, announce);
      return false;
    }

    _isConnecting = true;
    _isSuccess = false;
    _isConfirmPromptBanner = false;
    _sealedProfileWipeMessage = null;
    _sealedProfileWipeSucceeded = false;
    _statusMessage = null;
    notifyListeners();

    try {
      final lowEntropyPinWarning = validateLocalUnlockPassphrase(
        passphrase: localPassphrase,
        allowLowEntropyTabletPin: _allowLowEntropyTabletPin,
      );
      final minEpoch = await persistence.getEffectiveMinSecurityEpoch();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }
      if (persistence.isWebEnvironment) {
        final sealedBytes = await targetSession.sealSessionToProfileBytes(
          localPassphrase: localPassphrase,
          allowLowEntropyTabletPin: _allowLowEntropyTabletPin,
          minSecurityEpoch: minEpoch,
        );
        try {
          if (_isDisposed ||
              !isMounted() ||
              _sessionEpoch != opEpoch ||
              targetSession.isDisposed) {
            return false;
          }
          await persistence.saveWebOptInSealedProfileBytes(sealedBytes);
        } finally {
          sealedBytes.fillRange(0, sealedBytes.length, 0);
        }
      } else {
        await targetSession.saveSealedProfileToDisk(
          localPassphrase: localPassphrase,
          allowLowEntropyTabletPin: _allowLowEntropyTabletPin,
          minSecurityEpoch: minEpoch,
          customPath: customPath ?? debugCustomSealedProfilePathOverride,
        );
      }
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }
      targetSession.setUnlockPosture(
        posture: VaultUnlockPosture.sealedLocalProfile,
      );
      await persistence.saveSealedProfileTenantHint(
        targetSession.getConfig().tenant,
      );
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }
      await persistence.persistConnectionSuccess(session: targetSession);
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return false;
      }
      _sealedProfileProbeEpoch++;
      _unlockPosture = VaultUnlockPosture.sealedLocalProfile;
      _userModifiedPosture = true;
      _hasSavedSealedProfile = true;
      _lowEntropyPinWarningActive = lowEntropyPinWarning;
      _isConnecting = false;
      _isSuccess = true;
      _statusMessage = l10n.saveSealedLocalProfileButton;
      notifyListeners();
      announce(l10n.saveSealedLocalProfileButton);
      return true;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'profile_seal',
        stackTrace: st,
      );
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final currentL10n = resolveL10n();
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, currentL10n),
          announce,
        );
      }
      return false;
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Unseals `.s3nomi-profile.v3` using verbatim [localPassphrase] and monotonic
  /// `minAllowedSecurityEpoch`, flagging downgrade attacks cleanly (`33.1`).
  Future<void> unlockSealedLocalProfile({
    required String localPassphrase,
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    String? customPath,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return;
    final opEpoch = _sessionEpoch;
    final persistence = AppPersistenceService.instance;

    _isConnecting = true;
    _isSuccess = false;
    _isConfirmPromptBanner = false;
    _sealedProfileWipeMessage = null;
    _sealedProfileWipeSucceeded = false;
    _statusMessage = null;
    notifyListeners();

    try {
      final storedTenantHint = await persistence.loadSealedProfileTenantHint();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return;
      }
      final tenantHint = tenantCtrl.text.trim().isNotEmpty
          ? tenantCtrl.text.trim()
          : (targetSession.getConfig().tenant.trim().isNotEmpty
                ? targetSession.getConfig().tenant.trim()
                : storedTenantHint);
      final minUnlockEpoch = await persistence
          .getPersistedMinAllowedUnlockEpoch();
      if (_isDisposed ||
          !isMounted() ||
          _sessionEpoch != opEpoch ||
          targetSession.isDisposed) {
        return;
      }
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        targetSession,
      );
      final UnlockedProfileSummary summary;
      if (persistence.isWebEnvironment) {
        final sealedBytes = await persistence.loadWebOptInSealedProfileBytes();
        if (sealedBytes == null) {
          throw const S3nomiError(
            code: S3nomiErrorCode.notFound,
            message: 'No sealed local profile found in browser storage',
          );
        }
        try {
          summary = await targetSession.unlockFromSealedProfileBytes(
            profileBytes: sealedBytes,
            localPassphrase: localPassphrase,
            tenantHint: tenantHint,
            minAllowedSecurityEpoch: minUnlockEpoch,
            verifyOnline: false,
          );
          if (summary.upgradedSecurityEpoch && _webSealedProfileConsent) {
            final reSealed = await targetSession.sealSessionToProfileBytes(
              localPassphrase: localPassphrase,
              allowLowEntropyTabletPin:
                  _allowLowEntropyTabletPin || summary.lowEntropyPinWarning,
              minSecurityEpoch: await persistence
                  .getEffectiveMinSecurityEpoch(),
            );
            try {
              await persistence.saveWebOptInSealedProfileBytes(reSealed);
            } finally {
              reSealed.fillRange(0, reSealed.length, 0);
            }
          }
        } finally {
          sealedBytes.fillRange(0, sealedBytes.length, 0);
        }
      } else {
        summary = await targetSession.unlockFromNativeSealedProfile(
          localPassphrase: localPassphrase,
          tenantHint: tenantHint,
          minAllowedSecurityEpoch: minUnlockEpoch,
          customPath: customPath ?? debugCustomSealedProfilePathOverride,
          verifyOnline: false,
        );
      }
      await persistence.updateMaxSeenSecurityEpoch();
      await persistence.setSecurityEpochDowngradeDetected(false);
      if (!_isDisposed && _sessionEpoch == opEpoch) {
        _securityEpochDowngradeDetected = false;
      }
      await _handlePostUnlockSummary(
        summary: summary,
        targetSession: targetSession,
        opEpoch: opEpoch,
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
      );
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'profile_unlock',
        stackTrace: st,
      );
      if (S3nomiErrorFormatter.isProfileSecurityEpochDowngrade(e)) {
        _securityEpochDowngradeDetected = true;
        await persistence.setSecurityEpochDowngradeDetected(true);
      }
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final currentL10n = resolveL10n();
        _setValidationFailure(
          S3nomiErrorFormatter.format(e, currentL10n),
          announce,
        );
      }
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  /// Securely overwrites and deletes any sealed `.s3nomi-profile.v3` file on disk
  /// and Web opt-in storage blob (`33.1`), verifying absence and surfacing an
  /// explicit localized success, already-clean, or redacted failure message.
  Future<void> wipeSealedLocalProfile({
    required AppLocalizations Function() resolveL10n,
    required void Function(String message) announce,
    String? customPath,
  }) async {
    if (isBusy || _isDisposed) return;
    final opEpoch = _sessionEpoch;
    final effectivePath = customPath ?? debugCustomSealedProfilePathOverride;
    _sealedProfileProbeEpoch++;
    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _sealedProfileWipeMessage = null;
    _sealedProfileWipeSucceeded = false;
    _statusMessage = null;
    notifyListeners();
    try {
      final wipedAny = await AppPersistenceService.instance
          .wipeSealedLocalProfileStrict(customPath: effectivePath);
      if (_isDisposed || _sessionEpoch != opEpoch) return;
      _hasSavedSealedProfile = false;
      _webSealedProfileConsent = false;
      _lowEntropyPinWarningActive = false;
      if (!_activeSession.isDisposed &&
          !_safeIsGatewaySessionActive(_activeSession) &&
          !_safeIsOobRecoveryOnly(_activeSession) &&
          !_activeSession.hasVaultKey()) {
        _isApplyingProgrammaticText = true;
        try {
          tenantCtrl.clear();
          bucketCtrl.clear();
        } finally {
          _isApplyingProgrammaticText = false;
        }
        _lastSyncedBucket = '';
        final currentCfg = _activeSession.getConfig();
        final clearedCfg = ConnectionConfig(
          endpoint: currentCfg.endpoint,
          tenant: '',
          bucket: '',
          accessKey: currentCfg.accessKey,
          secretKey: currentCfg.secretKey,
          passphrase: currentCfg.passphrase,
        );
        if (wouldMutateSessionAuthOrContext(_activeSession, clearedCfg)) {
          ExplorerCatalogController.prepareSessionForCredentialMutation(
            _activeSession,
          );
        }
        _activeSession.updateConfig(config: clearedCfg);
      }
      _syncDerivedFieldFlags();
      final currentL10n = resolveL10n();
      final msg = wipedAny
          ? currentL10n.wipeSealedProfileSuccessMessage
          : currentL10n.wipeSealedProfileAlreadyCleanMessage;
      _sealedProfileWipeMessage = msg;
      _sealedProfileWipeSucceeded = true;
      _isSuccess = true;
      _isConfirmPromptBanner = false;
      _statusMessage = msg;
      _isConnecting = false;
      notifyListeners();
      announce(msg);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'profile_wipe',
        stackTrace: st,
      );
      if (_isDisposed || _sessionEpoch != opEpoch) return;
      bool stillHasSaved = _hasSavedSealedProfile;
      bool stillWebConsent = _webSealedProfileConsent;
      try {
        final snap = await AppPersistenceService.instance.loadSnapshot();
        stillWebConsent = snap.webSealedProfileConsent;
        stillHasSaved = await _computeHasSavedSealedProfile(snap);
      } catch (_) {
        // Keep prior known state if storage cannot be re-probed.
      }
      if (_isDisposed || _sessionEpoch != opEpoch) return;
      _hasSavedSealedProfile = stillHasSaved;
      _webSealedProfileConsent = stillWebConsent;
      final currentL10n = resolveL10n();
      final rawDetail = S3nomiErrorFormatter.format(e, currentL10n);
      final safeDetail = AppDiagnosticLogger.instance.redact(rawDetail);
      final msg = currentL10n.wipeSealedProfileFailedMessage(safeDetail);
      _sealedProfileWipeMessage = msg;
      _sealedProfileWipeSucceeded = false;
      _isSuccess = false;
      _isConfirmPromptBanner = false;
      _statusMessage = msg;
      _isConnecting = false;
      notifyListeners();
      announce(msg);
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  Future<void> verifyConnection({
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onRequestConfirmPassphraseFocus,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return;
    final opEpoch = _sessionEpoch;
    final l10n = resolveL10n();

    if (_awaitingRecoveryKitBackup ||
        _safeIsRecoveryKitBackupRequired(targetSession)) {
      _awaitingRecoveryKitBackup = true;
      _setValidationFailure(l10n.errorRecoveryKitBackupRequired, announce);
      return;
    }

    final cfg = buildConfig(
      persistToSession: false,
      targetSession: targetSession,
    );
    _isConnecting = true;
    _isConfirmPromptBanner = false;
    _isSubscriptionLapsedRescueAvailable = false;
    _lapsedContextSignature = '';
    _statusMessage = null;
    notifyListeners();

    try {
      validateEndpoint(endpoint: cfg.endpoint);
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'connection_validation',
        stackTrace: st,
      );
      _setValidationFailure(
        l10n.invalidEndpointConfig(S3nomiErrorFormatter.format(e, l10n)),
        announce,
      );
      return;
    }

    if (!isEndpointSecure(endpoint: cfg.endpoint)) {
      _setValidationFailure(l10n.insecureEndpointRejectedError, announce);
      return;
    }

    if (cfg.tenant.isNotEmpty) {
      try {
        validateTenantName(name: cfg.tenant);
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'connection_validation',
          stackTrace: st,
        );
        _setValidationFailure(
          l10n.invalidTenantConfig(S3nomiErrorFormatter.format(e, l10n)),
          announce,
        );
        return;
      }
    }

    if (cfg.bucket.isNotEmpty) {
      try {
        validateBucketName(name: cfg.bucket);
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'connection_validation',
          stackTrace: st,
        );
        _setValidationFailure(
          l10n.invalidBucketConfig(S3nomiErrorFormatter.format(e, l10n)),
          announce,
        );
        return;
      }
    }

    if (cfg.accessKey.isEmpty || cfg.secretKey.isEmpty) {
      _setValidationFailure(l10n.missingAwsCredentialsError, announce);
      return;
    }

    final canPreservePrederivedKey = computeCanPreservePrederivedKey(
      targetSession,
    );
    if (cfg.passphrase.isEmpty && !canPreservePrederivedKey) {
      _setValidationFailure(l10n.missingPassphraseError, announce);
      return;
    }

    if (_awaitingNewVaultConfirmation && !canPreservePrederivedKey) {
      if (confirmPassphraseCtrl.text.isEmpty ||
          confirmPassphraseCtrl.text != cfg.passphrase) {
        _setValidationFailure(
          l10n.passphraseConfirmationMismatchError,
          announce,
        );
        if (isMounted()) {
          onRequestConfirmPassphraseFocus?.call();
        }
        return;
      }
    }

    if (wouldMutateSessionAuthOrContext(targetSession, cfg)) {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        targetSession,
      );
    }
    _lastSyncedBucket = cfg.bucket;
    targetSession.updateConfig(config: cfg);
    if (!_userModifiedPosture) {
      _unlockPosture = VaultUnlockPosture.ephemeralRamOnly;
      _safeSetUnlockPosture(targetSession, VaultUnlockPosture.ephemeralRamOnly);
    }
    _safeSetObjectPathEncryptionMode(targetSession, _objectPathEncryptionMode);
    _syncDerivedFieldFlags();

    if (isMounted()) {
      announce(l10n.connectingToGatewayAnnouncement(cfg.endpoint));
    }

    try {
      final confirmingNewVault =
          _awaitingNewVaultConfirmation && !canPreservePrederivedKey;
      if (!canPreservePrederivedKey && !confirmingNewVault) {
        final vaultStatus = await targetSession.probeBucketVaultStatus();
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          return;
        }
        final resolvedTenant = targetSession.getConfig().tenant.trim();
        if (resolvedTenant.isNotEmpty &&
            tenantCtrl.text.trim() != resolvedTenant) {
          tenantCtrl.text = resolvedTenant;
        }
        if (vaultStatus == BucketVaultStatus.uninitializedEmptyVault) {
          final currentL10n = resolveL10n();
          final vaultLabel = cfg.bucket.isNotEmpty
              ? cfg.bucket
              : (targetSession.currentBucket().isNotEmpty
                    ? targetSession.currentBucket()
                    : currentL10n.defaultVaultLabel);
          final prompt = currentL10n.newVaultConfirmPassphrasePrompt(
            vaultLabel,
          );
          _awaitingNewVaultConfirmation = true;
          _pendingConfirmationSignature = currentVaultContextSignature();
          _isSuccess = false;
          _isConfirmPromptBanner = true;
          _statusMessage = prompt;
          _isConnecting = false;
          notifyListeners();
          announce(prompt);
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (!_isDisposed &&
                isMounted() &&
                _sessionEpoch == opEpoch &&
                _awaitingNewVaultConfirmation) {
              onRequestConfirmPassphraseFocus?.call();
            }
          });
          return;
        }
      }

      final status = await targetSession.verifyAndConnect();
      if (targetSession.isDisposed || _sessionEpoch != opEpoch) return;

      if (status.isConnected) {
        if (confirmingNewVault &&
            targetSession.currentBucket().trim().isNotEmpty) {
          await targetSession.initializeBucketVaultCanary();
          if (targetSession.isDisposed || _sessionEpoch != opEpoch) return;
        }
        final pendingSync = _pendingToggleSync;
        if (pendingSync != null) {
          await pendingSync;
          if (targetSession.isDisposed || _sessionEpoch != opEpoch) return;
        }
        await AppPersistenceService.instance.persistConnectionSuccess(
          session: targetSession,
          persistUnlockPosture: _userModifiedPosture,
        );
        if (_isDisposed ||
            !isMounted() ||
            _sessionEpoch != opEpoch ||
            targetSession.isDisposed) {
          return;
        }
        final activeBucket = targetSession.currentBucket();
        if (activeBucket.isNotEmpty && bucketCtrl.text.trim() != activeBucket) {
          bucketCtrl.text = activeBucket;
          _lastSyncedBucket = activeBucket;
        }
        final activeTenant = targetSession.getConfig().tenant.trim();
        if (activeTenant.isNotEmpty && tenantCtrl.text.trim() != activeTenant) {
          tenantCtrl.text = activeTenant;
        }
        _resetSecretVisibilityAndConfirmation();
        _isSubscriptionLapsedRescueAvailable = false;
        _lapsedContextSignature = '';
        AppPersistenceService.markGatewaySessionAuthenticated(targetSession);
        _hasAuthenticatedGatewaySession = true;
        _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
          targetSession,
        );
        _syncDerivedFieldFlags();
        final currentL10n = resolveL10n();
        final localizedStatus = localizeGatewayStatusMessage(
          currentL10n,
          status.message,
        );
        _isSuccess = true;
        _statusMessage = localizedStatus;
        _isConnecting = false;
        notifyListeners();
        announce(localizedStatus);
        if (targetSession.currentBucket().trim().isNotEmpty) {
          unawaited(_runPostConnectMultipartCleanup(targetSession));
        }
        onConnected();
      } else if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final currentL10n = resolveL10n();
        final localizedDetail = localizeGatewayStatusMessage(
          currentL10n,
          status.message,
        );
        final errMsg = currentL10n.gatewayErrorStatus(localizedDetail);
        _isSuccess = false;
        _isConfirmPromptBanner = false;
        _isSubscriptionLapsedRescueAvailable =
            !targetSession.isDisposed &&
            targetSession.isSubscriptionLapsedNaturalExpiry();
        _lapsedContextSignature = _isSubscriptionLapsedRescueAvailable
            ? currentVaultContextSignature()
            : '';
        _statusMessage = errMsg;
        _isConnecting = false;
        notifyListeners();
        announce(errMsg);
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'connection_connect',
        stackTrace: st,
      );
      final bool isLapsed =
          S3nomiErrorFormatter.codeOf(e) ==
              S3nomiErrorCode.subscriptionLapsedNaturalExpiry ||
          (!targetSession.isDisposed &&
              targetSession.isSubscriptionLapsedNaturalExpiry());
      if (!targetSession.isDisposed && _sessionEpoch == opEpoch) {
        if (!_isDisposed && isMounted()) {
          final resolvedTenant = targetSession.getConfig().tenant.trim();
          if (resolvedTenant.isNotEmpty && tenantCtrl.text.trim().isEmpty) {
            tenantCtrl.text = resolvedTenant;
          }
        }
        if (canPreservePrederivedKey &&
            S3nomiErrorFormatter.isStaleVaultOrTenantMismatch(e)) {
          await VaultSessionActions.lockVaultSession(targetSession);
          if (!_isDisposed && _sessionEpoch == opEpoch) {
            _persistenceSyncEpoch++;
            _syncDerivedFieldFlags();
          }
        }
      }
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final currentL10n = resolveL10n();
        final cleanErr = S3nomiErrorFormatter.format(e, currentL10n);
        final errMsg = currentL10n.connectionFailedStatus(cleanErr);
        _isSuccess = false;
        _isConfirmPromptBanner = false;
        _isSubscriptionLapsedRescueAvailable = isLapsed;
        _lapsedContextSignature = isLapsed
            ? currentVaultContextSignature()
            : '';
        _statusMessage = errMsg;
        _isConnecting = false;
        notifyListeners();
        announce(errMsg);
      }
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isConnecting) {
        _isConnecting = false;
        notifyListeners();
      }
    }
  }

  Future<void> startLocalServer({
    required AppLocalizations Function() resolveL10n,
    required bool Function() isMounted,
    required void Function(String message) announce,
    required VoidCallback onConnected,
    VoidCallback? onRequestConfirmPassphraseFocus,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return;
    final opEpoch = _sessionEpoch;
    final prevCfg = targetSession.getConfig();
    final hasPrederivedVaultKey =
        targetSession.hasVaultKey() && prevCfg.passphrase.trim().isEmpty;
    if (passphraseCtrl.text.trim().isEmpty && !hasPrederivedVaultKey) {
      final err = resolveL10n().missingPassphraseError;
      _isStartingServer = false;
      _isSuccess = false;
      _statusMessage = err;
      notifyListeners();
      if (isMounted()) {
        announce(err);
      }
      return;
    }

    _isStartingServer = true;
    _isSubscriptionLapsedRescueAvailable = false;
    _lapsedContextSignature = '';
    _statusMessage = null;
    notifyListeners();
    if (isMounted()) {
      announce(resolveL10n().startingLocalServerAnnouncement);
    }

    var shouldChainVerify = false;
    try {
      final endpointStr = endpointCtrl.text.trim();
      final parsedUri = Uri.tryParse(endpointStr);
      if (parsedUri != null &&
          parsedUri.hasPort &&
          (parsedUri.port < 1 || parsedUri.port > 65535)) {
        throw S3nomiError(
          code: S3nomiErrorCode.invalidEndpoint,
          message:
              'Invalid port ${parsedUri.port}: Port must be between 1 and 65535',
        );
      }
      final port = parsedUri != null && parsedUri.hasPort
          ? parsedUri.port
          : 8080;
      final tenant = tenantCtrl.text.trim().isNotEmpty
          ? tenantCtrl.text.trim()
          : defaultLocalServerTenant();
      final bucket = bucketCtrl.text.trim().isNotEmpty
          ? bucketCtrl.text.trim()
          : defaultLocalServerBucket();

      validateTenantName(name: tenant);
      validateBucketName(name: bucket);

      final prevServer = targetSession.getSpawnedServer();
      if (prevServer != null) {
        if (prevServer.port != port) {
          targetSession.stopSpawnedServer();
          if (identical(targetSession, _activeSession)) {
            _syncDerivedFieldFlags();
          }
        } else if ((prevServer.tenant != tenant ||
                prevServer.bucket != bucket) &&
            prevServer.pid > 0) {
          stopLocalS3NomiGateway(pid: prevServer.pid);
        }
      }

      final info = await startLocalS3NomiGateway(
        port: port,
        tenant: tenant,
        bucket: bucket,
      );
      if (targetSession.isDisposed || _sessionEpoch != opEpoch) {
        final activePidOnTarget = targetSession.isDisposed
            ? null
            : targetSession.getSpawnedServer()?.pid;
        if (info.pid > 0 && activePidOnTarget != info.pid) {
          stopLocalS3NomiGateway(pid: info.pid);
        }
        return;
      }

      // Record spawned server on targetSession before mounted check so normal
      // unmount-on-navigation still tracks info.pid for app-exit teardown (29.9, 29.68).
      targetSession.setSpawnedServer(server: info);
      if (!_isDisposed && identical(targetSession, _activeSession)) {
        _syncDerivedFieldFlags();
      }

      if (_isDisposed || !isMounted() || _sessionEpoch != opEpoch) return;
      final l10n = resolveL10n();

      _isApplyingProgrammaticText = true;
      try {
        endpointCtrl.text = info.endpoint;
        tenantCtrl.text = info.tenant;
        bucketCtrl.text = info.bucket;
        _lastSyncedBucket = info.bucket;
        accessKeyCtrl.text = info.accessKey;
        secretKeyCtrl.text = info.secretKey;
      } finally {
        _isApplyingProgrammaticText = false;
      }
      _syncDerivedFieldFlags();

      if (_isDisposed || !isMounted() || _sessionEpoch != opEpoch) return;
      _isStartingServer = false;
      final localizedServerMsg = localizeLocalServerMessage(l10n, info.message);
      _statusMessage = l10n.localServerSetupSuccessStatus(
        localizedServerMsg,
        info.tenant,
        info.bucket,
      );
      _isSuccess = true;
      notifyListeners();
      announce(
        l10n.localServerSetupSuccessAnnouncement(
          info.tenant,
          info.bucket,
          info.endpoint,
        ),
      );
      shouldChainVerify = true;
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'local_server_start',
        stackTrace: st,
      );
      if (!targetSession.isDisposed && _sessionEpoch == opEpoch) {
        final tracked = targetSession.getSpawnedServer();
        if (tracked != null && !isLocalS3NomiRunning(port: tracked.port)) {
          targetSession.stopSpawnedServer();
        }
        if (!_isDisposed && identical(targetSession, _activeSession)) {
          _syncDerivedFieldFlags();
        }
      }
      if (!_isDisposed && isMounted() && _sessionEpoch == opEpoch) {
        final l10n = resolveL10n();
        final err = l10n.startLocalServerFailed(
          S3nomiErrorFormatter.format(e, l10n),
        );
        _isStartingServer = false;
        _isSuccess = false;
        _isSubscriptionLapsedRescueAvailable =
            S3nomiErrorFormatter.codeOf(e) ==
                S3nomiErrorCode.subscriptionLapsedNaturalExpiry ||
            (!targetSession.isDisposed &&
                targetSession.isSubscriptionLapsedNaturalExpiry());
        _lapsedContextSignature = _isSubscriptionLapsedRescueAvailable
            ? currentVaultContextSignature()
            : '';
        _statusMessage = err;
        notifyListeners();
        announce(err);
      }
    } finally {
      if (!_isDisposed && _sessionEpoch == opEpoch && _isStartingServer) {
        _isStartingServer = false;
        notifyListeners();
      }
    }

    if (shouldChainVerify &&
        !_isDisposed &&
        isMounted() &&
        _sessionEpoch == opEpoch) {
      await verifyConnection(
        resolveL10n: resolveL10n,
        isMounted: isMounted,
        announce: announce,
        onConnected: onConnected,
        onRequestConfirmPassphraseFocus: onRequestConfirmPassphraseFocus,
      );
    }
  }

  bool completeResetLocalDevSandbox({
    required S3NomiSession expectedSession,
    required int expectedEpoch,
    required int port,
    required AppLocalizations l10n,
  }) {
    if (isBusy ||
        _isDisposed ||
        _sessionEpoch != expectedEpoch ||
        !identical(_activeSession, expectedSession) ||
        expectedSession.isDisposed) {
      return false;
    }
    expectedSession.shutdownAndCleanupServer();
    _syncDerivedFieldFlags();
    final msg = l10n.localDevSandboxResetSuccessStatus(port);
    _isSuccess = false;
    _isConfirmPromptBanner = false;
    _statusMessage = msg;
    notifyListeners();
    return true;
  }

  Future<void> lockVault(
    BuildContext context, {
    VoidCallback? onVaultLocked,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return;
    _sessionEpoch++;
    final opEpoch = _sessionEpoch;
    _persistenceSyncEpoch++;
    _cancelActivePairingInternal(notify: false);
    await VaultSessionActions.lockVaultWithFeedback(
      context: context,
      session: targetSession,
      shouldCommitUi: () => !_isDisposed && _sessionEpoch == opEpoch,
      onAfterPersistence: () {
        _isApplyingProgrammaticText = true;
        try {
          _baselinePassphrase = '';
          _dirtyPassphrase = false;
          passphraseCtrl.clear();
        } finally {
          _isApplyingProgrammaticText = false;
        }
        _awaitingRecoveryKitBackup = false;
        AppPersistenceService.clearGatewaySessionAuthenticated(targetSession);
        _hasAuthenticatedGatewaySession = false;
        _resetConnVaultPassphraseState();
        _lowEntropyPinWarningActive = false;
        _clipboardScrubbedNoticeVisible = false;
        _resealProfileAfterRotationRecommended = false;
        _awaitingInitialProfileSeal = false;
        _pendingInitialSealAfterConnBackup = false;
        _stagedGuardianQuorumProgress = null;
        _restoredViaGuardianRescue = false;
        _stolenDeviceAccessDeactivated = false;
        _awaitingPostGuardianRestoreReview = false;
        _isRotatingStolenDevice = false;
        _lastPairingSiteOrigin = null;
        _resetSecretVisibilityAndConfirmation();
        _isSubscriptionLapsedRescueAvailable = false;
        _lapsedContextSignature = '';
        _isSuccess = false;
        _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
          targetSession,
        );
        _syncDerivedFieldFlags();
        if (context.mounted) {
          _statusMessage = context.l10n.vaultLockedAnnouncement;
        }
        notifyListeners();
      },
      onVaultLocked: onVaultLocked,
    );
  }

  Future<void> forgetCredentials(
    BuildContext context, {
    VoidCallback? onVaultLocked,
  }) async {
    final targetSession = _activeSession;
    if (isBusy || _isDisposed || targetSession.isDisposed) return;
    _sessionEpoch++;
    final opEpoch = _sessionEpoch;
    _persistenceSyncEpoch++;
    _cancelActivePairingInternal(notify: false);
    await VaultSessionActions.forgetCredentialsWithFeedback(
      context: context,
      session: targetSession,
      shouldCommitUi: () => !_isDisposed && _sessionEpoch == opEpoch,
      onAfterPersistence: () {
        _isApplyingProgrammaticText = true;
        try {
          _baselinePassphrase = '';
          _dirtyPassphrase = false;
          tenantCtrl.clear();
          bucketCtrl.clear();
          accessKeyCtrl.clear();
          secretKeyCtrl.clear();
          passphraseCtrl.clear();
        } finally {
          _isApplyingProgrammaticText = false;
        }
        _lastSyncedBucket = '';
        _awaitingRecoveryKitBackup = false;
        AppPersistenceService.clearGatewaySessionAuthenticated(targetSession);
        _hasAuthenticatedGatewaySession = false;
        _resetConnVaultPassphraseState();
        _lowEntropyPinWarningActive = false;
        _clipboardScrubbedNoticeVisible = false;
        _resealProfileAfterRotationRecommended = false;
        _awaitingInitialProfileSeal = false;
        _pendingInitialSealAfterConnBackup = false;
        _stagedGuardianQuorumProgress = null;
        _restoredViaGuardianRescue = false;
        _stolenDeviceAccessDeactivated = false;
        _awaitingPostGuardianRestoreReview = false;
        _isRotatingStolenDevice = false;
        _lastPairingSiteOrigin = null;
        _userModifiedPathEncryptionMode = false;
        _resetSecretVisibilityAndConfirmation();
        _isSubscriptionLapsedRescueAvailable = false;
        _lapsedContextSignature = '';
        _isSuccess = false;
        _objectPathEncryptionMode = _safeGetObjectPathEncryptionMode(
          targetSession,
        );
        _syncDerivedFieldFlags();
        if (context.mounted) {
          _statusMessage = context.l10n.credentialsForgottenAnnouncement;
        }
        notifyListeners();
      },
      onVaultLocked: onVaultLocked,
    );
  }

  @override
  void dispose() {
    _isDisposed = true;
    _cancelActivePairingInternal(notify: false);
    endpointCtrl.removeListener(_onControllerTextEdited);
    tenantCtrl.removeListener(_onControllerTextEdited);
    bucketCtrl.removeListener(_onControllerTextEdited);
    accessKeyCtrl.removeListener(_onControllerTextEdited);
    secretKeyCtrl.removeListener(_onControllerTextEdited);
    passphraseCtrl.removeListener(_onControllerTextEdited);
    confirmPassphraseCtrl.removeListener(_onControllerTextEdited);
    endpointCtrl.dispose();
    tenantCtrl.dispose();
    bucketCtrl.dispose();
    accessKeyCtrl.dispose();
    secretKeyCtrl.dispose();
    passphraseCtrl.dispose();
    confirmPassphraseCtrl.dispose();
    _hasPassphraseTextNotifier.dispose();
    _hasCredentialTextNotifier.dispose();
    _canPreservePrederivedKeyNotifier.dispose();
    _canSaveSealedProfileNotifier.dispose();
    _hasTrackedServerNotifier.dispose();
    _hasGeneratedPassphraseNotifier.dispose();
    super.dispose();
  }

  static final RegExp _httpStatusRe = RegExp(
    r'^Gateway returned HTTP error status:\s*(\d+)\s*$',
  );
  static final RegExp _serverAlreadyActiveRe = RegExp(
    r'^s3nomi server is already active on port\s+(\d+)\s*$',
  );
  static final RegExp _daemonActiveRe = RegExp(
    r'^s3nomi daemon active on port\s+(\d+)\s+\(PID\s+(\d+)\)\s*$',
  );

  /// Maps canonical Rust gateway status messages to localized [AppLocalizations]
  /// strings while preserving custom test/mock messages verbatim.
  static String localizeGatewayStatusMessage(
    AppLocalizations l10n,
    String rawMessage,
  ) {
    final trimmed = rawMessage.trim();
    if (trimmed == 'Connected to s3nomi Gateway! Spool cache active.') {
      return l10n.gatewayConnectedSpoolActiveStatus;
    }
    if (trimmed == 'Connected to s3nomi Gateway! S3 credentials verified.') {
      return l10n.gatewayConnectedCredentialsVerifiedStatus;
    }
    if (trimmed ==
        'Connected to s3nomi Gateway! S3 credentials verified (metrics telemetry restricted).') {
      return l10n.gatewayConnectedMetricsRestrictedStatus;
    }
    if (trimmed == 'Connected to host, but s3nomi metrics not confirmed.') {
      return l10n.gatewayMetricsNotConfirmedDetail;
    }
    final httpMatch = _httpStatusRe.firstMatch(trimmed);
    if (httpMatch != null) {
      return l10n.gatewayHttpErrorStatusDetail(httpMatch.group(1)!);
    }
    return rawMessage;
  }

  static Future<void> _runPostConnectMultipartCleanup(
    S3NomiSession targetSession,
  ) async {
    // Best-effort post-connect housekeeping via the shared coordinator
    // (`32.8`): `force: true` so the first sweep after a (re)connect always
    // runs, while the coordinator's in-flight guard and `(endpoint, bucket)`
    // cooldown dedupe overlapping triggers from shell/explorer call sites.
    await MultipartHousekeepingCoordinator.instance.maybeSweep(
      targetSession,
      force: true,
    );
  }

  /// Maps canonical Rust local-daemon startup messages to localized
  /// [AppLocalizations] strings while preserving custom test/mock messages.
  static String localizeLocalServerMessage(
    AppLocalizations l10n,
    String rawMessage,
  ) {
    final trimmed = rawMessage.trim();
    final alreadyMatch = _serverAlreadyActiveRe.firstMatch(trimmed);
    if (alreadyMatch != null) {
      return l10n.localServerAlreadyActiveDetail(alreadyMatch.group(1)!);
    }
    final daemonMatch = _daemonActiveRe.firstMatch(trimmed);
    if (daemonMatch != null) {
      return l10n.localServerDaemonActiveDetail(
        daemonMatch.group(1)!,
        daemonMatch.group(2)!,
      );
    }
    return rawMessage;
  }

  void _safeStashQrCheckpoint(S3NomiSession session) {
    if (session.isDisposed) return;
    try {
      session.stashQrScanRollbackCheckpoint();
    } on NoSuchMethodError {
      // Minimal unit-test session mocks may omit checkpoint methods.
    }
  }

  void _safeResolveQrCheckpoint(
    S3NomiSession session, {
    required bool restore,
  }) {
    if (session.isDisposed) return;
    try {
      session.restoreOrDiscardQrScanRollbackCheckpoint(restore: restore);
    } on NoSuchMethodError {
      // Minimal unit-test session mocks may omit checkpoint methods.
    }
  }
}
