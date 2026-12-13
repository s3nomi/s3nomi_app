import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/app_persistence.dart';
import '../../utils/multipart_housekeeping.dart';
import '../../utils/s3nomi_error_formatter.dart';
import 'vault_session_actions.dart';

/// Encapsulates form controllers, scoped per-field validation caches, vault
/// canary confirmation state, local dev-server lifecycle, and Keychain toggles
/// for `ConnectionView` without triggering full-form rebuilds on keystrokes.
class ConnectionAuthController extends ChangeNotifier {
  S3NomiSession _activeSession;
  final bool Function()? _devBinariesProbe;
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
  final ValueNotifier<bool> _hasTrackedServerNotifier = ValueNotifier<bool>(
    false,
  );
  final ValueNotifier<bool> _isHydratingKeychainNotifier = ValueNotifier<bool>(
    false,
  );
  final ValueNotifier<bool> _hasGeneratedPassphraseNotifier =
      ValueNotifier<bool>(false);

  int _sessionEpoch = 0;
  int _persistenceToggleEpoch = 0;
  int _lastHandledHydrationGeneration = 0;
  int _invalidatedUpToHydrationSequence = 0;
  int _hydrationToggleSyncSuppressedUpToSequence = 0;
  bool _userModifiedPersistenceToggles = false;
  Future<void>? _pendingToggleSync;

  String _baselineEndpoint = '';
  String _baselineTenant = '';
  String _baselineAccessKey = '';
  String _baselineSecretKey = '';
  String _baselinePassphrase = '';
  bool _dirtyEndpoint = false;
  bool _dirtyTenant = false;
  bool _dirtyAccessKey = false;
  bool _dirtySecretKey = false;
  bool _dirtyPassphrase = false;
  bool _isApplyingProgrammaticText = false;
  bool _vaultInvalidatedByUser = false;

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
  bool _rememberCredentials = false;
  bool _rememberVaultKey = false;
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

  ConnectionAuthController({
    required S3NomiSession session,
    bool Function()? areDevBinariesAvailableOverride,
  }) : _activeSession = session,
       _devBinariesProbe = areDevBinariesAvailableOverride {
    _persistence = AppPersistenceService.instance;
    _detectDevBinaries();
    final cfg = _activeSession.getConfig();
    _lastSyncedBucket = cfg.bucket.isNotEmpty
        ? cfg.bucket
        : _activeSession.currentBucket();
    _baselineEndpoint = cfg.endpoint;
    _baselineTenant = cfg.tenant;
    _baselineAccessKey = cfg.accessKey;
    _baselineSecretKey = cfg.secretKey;
    _baselinePassphrase = cfg.passphrase;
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

    _isHydratingKeychainNotifier.value = _persistence.isHydratingKeychain;
    _lastHandledHydrationGeneration =
        _persistence.hydrationEventListenable.value?.generation ?? 0;
    _persistence.isHydratingKeychainListenable.addListener(
      _onHydrationProgressChanged,
    );
    _persistence.hydrationEventListenable.addListener(
      _onKeychainHydrationEvent,
    );

    unawaited(syncPersistenceToggles());
  }

  S3NomiSession get session => _activeSession;
  int get sessionEpoch => _sessionEpoch;
  bool get isDisposed => _isDisposed;
  bool get isConnecting => _isConnecting;
  bool get isStartingServer => _isStartingServer;
  bool get isBusy => _isConnecting || _isStartingServer;
  bool get isHydratingKeychain => _isHydratingKeychainNotifier.value;
  String? get statusMessage => _statusMessage;
  bool get isSuccess => _isSuccess;
  bool get isConfirmPromptBanner => _isConfirmPromptBanner;
  bool get showSecretKey => _showSecretKey;
  bool get showPassphrase => _showPassphrase;
  bool get showConfirmPassphrase => _showConfirmPassphrase;
  bool get awaitingNewVaultConfirmation => _awaitingNewVaultConfirmation;
  bool get rememberCredentials => _rememberCredentials;
  bool get rememberVaultKey => _rememberVaultKey;
  bool get devBinariesAvailable => _devBinariesAvailable;

  ValueListenable<bool> get hasPassphraseTextListenable =>
      _hasPassphraseTextNotifier;
  ValueListenable<bool> get hasCredentialTextListenable =>
      _hasCredentialTextNotifier;
  ValueListenable<bool> get canPreservePrederivedKeyListenable =>
      _canPreservePrederivedKeyNotifier;
  ValueListenable<bool> get hasTrackedServerListenable =>
      _hasTrackedServerNotifier;
  ValueListenable<bool> get isHydratingKeychainListenable =>
      _isHydratingKeychainNotifier;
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
    _hasTrackedServerNotifier.value =
        !_activeSession.isDisposed && _activeSession.getSpawnedServer() != null;
  }

  void _onControllerTextEdited() {
    if (_isDisposed) return;
    if (!_isApplyingProgrammaticText) {
      if (endpointCtrl.text != _baselineEndpoint) _dirtyEndpoint = true;
      if (tenantCtrl.text != _baselineTenant) _dirtyTenant = true;
      if (accessKeyCtrl.text != _baselineAccessKey) _dirtyAccessKey = true;
      if (secretKeyCtrl.text != _baselineSecretKey) _dirtySecretKey = true;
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

  void _onHydrationProgressChanged() {
    if (_isDisposed) return;
    _isHydratingKeychainNotifier.value = _persistence.isHydratingKeychain;
  }

  void _onKeychainHydrationEvent() {
    if (_isDisposed) return;
    final event = _persistence.hydrationEventListenable.value;
    if (event == null || event.generation <= _lastHandledHydrationGeneration) {
      return;
    }
    _lastHandledHydrationGeneration = event.generation;
    if (!identical(event.session, _activeSession) ||
        _activeSession.isDisposed) {
      return;
    }
    if (_isConnecting ||
        _isStartingServer ||
        _activeSession.isGatewaySessionActive() ||
        _vaultInvalidatedByUser ||
        event.hydrationSequence <= _invalidatedUpToHydrationSequence) {
      return;
    }

    final res = event.result;
    final credsEpochChanged =
        event.startCredentialsInvalidationEpoch !=
        _persistence.credentialsInvalidationEpoch;
    final vaultEpochChanged =
        event.startVaultKeyInvalidationEpoch !=
        _persistence.vaultKeyInvalidationEpoch;
    if (res.invalidatedCredentials || credsEpochChanged) {
      return;
    }

    final snapEndpointNorm = res.snapshot.endpoint.trim().replaceAll(
      RegExp(r'/+$'),
      '',
    );
    final curEndpointNorm = endpointCtrl.text.trim().replaceAll(
      RegExp(r'/+$'),
      '',
    );
    final sameEndpoint = !_dirtyEndpoint || curEndpointNorm == snapEndpointNorm;
    final sameTenant =
        !_dirtyTenant || tenantCtrl.text.trim() == res.snapshot.tenant;

    if (sameEndpoint && sameTenant) {
      _isApplyingProgrammaticText = true;
      try {
        if (!_dirtyAccessKey &&
            accessKeyCtrl.text.isEmpty &&
            res.accessKey.isNotEmpty) {
          _baselineAccessKey = res.accessKey;
          accessKeyCtrl.text = res.accessKey;
        }
        if (!_dirtySecretKey &&
            secretKeyCtrl.text.isEmpty &&
            res.secretKey.isNotEmpty) {
          _baselineSecretKey = res.secretKey;
          secretKeyCtrl.text = res.secretKey;
        }
      } finally {
        _isApplyingProgrammaticText = false;
      }
    }

    final userEditedAuthContext =
        _dirtyEndpoint ||
        _dirtyTenant ||
        _dirtyAccessKey ||
        _dirtySecretKey ||
        _dirtyPassphrase;
    if (userEditedAuthContext && !_activeSession.isGatewaySessionActive()) {
      if (res.importedVaultKey && _activeSession.hasVaultKey()) {
        _activeSession.lockVault();
      }
      if (!sameEndpoint || !sameTenant || _dirtyAccessKey || _dirtySecretKey) {
        final curCfg = _activeSession.getConfig();
        _activeSession.updateConfig(
          config: ConnectionConfig(
            endpoint: curCfg.endpoint,
            tenant: curCfg.tenant,
            bucket: curCfg.bucket,
            accessKey: (sameEndpoint && sameTenant && !_dirtyAccessKey)
                ? accessKeyCtrl.text.trim()
                : '',
            secretKey: (sameEndpoint && sameTenant && !_dirtySecretKey)
                ? secretKeyCtrl.text.trim()
                : '',
            passphrase: curCfg.passphrase,
          ),
        );
      }
    }

    _syncDerivedFieldFlags();

    final canSyncTogglesFromHydration =
        !_userModifiedPersistenceToggles &&
        event.hydrationSequence > _hydrationToggleSyncSuppressedUpToSequence &&
        !res.invalidatedVaultKey &&
        !vaultEpochChanged;
    if (canSyncTogglesFromHydration &&
        (_rememberCredentials != res.snapshot.rememberCredentials ||
            _rememberVaultKey != res.snapshot.rememberVaultKey)) {
      _persistenceToggleEpoch++;
      _rememberCredentials = res.snapshot.rememberCredentials;
      _rememberVaultKey = res.snapshot.rememberVaultKey;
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
    } catch (e) {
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

  Future<void> syncPersistenceToggles() {
    final toggleEpoch = _persistenceToggleEpoch;
    late final Future<void> op;
    op = () async {
      try {
        final snap = await AppPersistenceService.instance.loadSnapshot();
        if (_isDisposed || _persistenceToggleEpoch != toggleEpoch) return;
        if (_rememberCredentials != snap.rememberCredentials ||
            _rememberVaultKey != snap.rememberVaultKey) {
          _rememberCredentials = snap.rememberCredentials;
          _rememberVaultKey = snap.rememberVaultKey;
          notifyListeners();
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
      _persistenceToggleEpoch++;
      if (sameSession) {
        _invalidatedUpToHydrationSequence = math.max(
          _invalidatedUpToHydrationSequence,
          _persistence.currentHydrationSequence,
        );
        _hydrationToggleSyncSuppressedUpToSequence = math.max(
          _hydrationToggleSyncSuppressedUpToSequence,
          _persistence.currentHydrationSequence,
        );
      } else {
        _userModifiedPersistenceToggles = false;
        _hydrationToggleSyncSuppressedUpToSequence = 0;
      }
      _vaultInvalidatedByUser = false;
      _lastHandledHydrationGeneration =
          _persistence.hydrationEventListenable.value?.generation ??
          _lastHandledHydrationGeneration;
      // Disowning in-flight opEpoch operations requires clearing busy flags on
      // both session swaps and same-session securityRevision invalidations.
      _isConnecting = false;
      _isStartingServer = false;
      if (_activeSession.isDisposed) {
        _syncDerivedFieldFlags();
        notifyListeners();
        return;
      }
      final cfg = _activeSession.getConfig();
      _lastSyncedBucket = cfg.bucket.isNotEmpty
          ? cfg.bucket
          : _activeSession.currentBucket();
      _isApplyingProgrammaticText = true;
      try {
        _baselineEndpoint = cfg.endpoint;
        _baselineTenant = cfg.tenant;
        _baselineAccessKey = cfg.accessKey;
        _baselineSecretKey = cfg.secretKey;
        _baselinePassphrase = cfg.passphrase;
        _dirtyEndpoint = false;
        _dirtyTenant = false;
        _dirtyAccessKey = false;
        _dirtySecretKey = false;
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

  void setRememberCredentials(bool enabled) {
    if (isBusy || _isDisposed) return;
    _persistenceToggleEpoch++;
    _userModifiedPersistenceToggles = true;
    _hydrationToggleSyncSuppressedUpToSequence = math.max(
      _hydrationToggleSyncSuppressedUpToSequence,
      _persistence.currentHydrationSequence,
    );
    if (!enabled) {
      _invalidatedUpToHydrationSequence = math.max(
        _invalidatedUpToHydrationSequence,
        _persistence.currentHydrationSequence,
      );
    }
    final nextVault = enabled ? _rememberVaultKey : false;
    _rememberCredentials = enabled;
    _rememberVaultKey = nextVault;
    notifyListeners();
    unawaited(
      AppPersistenceService.instance.setRememberToggles(
        rememberCredentials: enabled,
        rememberVaultKey: nextVault,
      ),
    );
  }

  void setRememberVaultKey(bool enabled) {
    if (!_rememberCredentials || isBusy || _isDisposed) return;
    _persistenceToggleEpoch++;
    _userModifiedPersistenceToggles = true;
    _hydrationToggleSyncSuppressedUpToSequence = math.max(
      _hydrationToggleSyncSuppressedUpToSequence,
      _persistence.currentHydrationSequence,
    );
    _rememberVaultKey = enabled;
    notifyListeners();
    unawaited(
      AppPersistenceService.instance.setRememberToggles(
        rememberCredentials: _rememberCredentials,
        rememberVaultKey: enabled,
      ),
    );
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
      if (identical(s, _activeSession)) {
        _lastSyncedBucket = cfg.bucket;
      }
      s.updateConfig(config: cfg);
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
    } catch (e) {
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
      } catch (e) {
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
      } catch (e) {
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

    _lastSyncedBucket = cfg.bucket;
    targetSession.updateConfig(config: cfg);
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
          rememberCredentials: _rememberCredentials,
          rememberVaultKey: _rememberVaultKey,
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
    } catch (e) {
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
            _persistenceToggleEpoch++;
            _rememberVaultKey = false;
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
        _baselineEndpoint = info.endpoint;
        _baselineTenant = info.tenant;
        _baselineAccessKey = info.accessKey;
        _baselineSecretKey = info.secretKey;
        _dirtyEndpoint = false;
        _dirtyTenant = false;
        _dirtyAccessKey = false;
        _dirtySecretKey = false;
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
    } catch (e) {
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
    _persistenceToggleEpoch++;
    _vaultInvalidatedByUser = true;
    _invalidatedUpToHydrationSequence = math.max(
      _invalidatedUpToHydrationSequence,
      _persistence.currentHydrationSequence,
    );
    _hydrationToggleSyncSuppressedUpToSequence = math.max(
      _hydrationToggleSyncSuppressedUpToSequence,
      _persistence.currentHydrationSequence,
    );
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
        _resetSecretVisibilityAndConfirmation();
        _isSubscriptionLapsedRescueAvailable = false;
        _lapsedContextSignature = '';
        _rememberVaultKey = false;
        _isSuccess = false;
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
    _persistenceToggleEpoch++;
    _vaultInvalidatedByUser = true;
    _invalidatedUpToHydrationSequence = math.max(
      _invalidatedUpToHydrationSequence,
      _persistence.currentHydrationSequence,
    );
    _hydrationToggleSyncSuppressedUpToSequence = math.max(
      _hydrationToggleSyncSuppressedUpToSequence,
      _persistence.currentHydrationSequence,
    );
    await VaultSessionActions.forgetCredentialsWithFeedback(
      context: context,
      session: targetSession,
      shouldCommitUi: () => !_isDisposed && _sessionEpoch == opEpoch,
      onAfterPersistence: () {
        _isApplyingProgrammaticText = true;
        try {
          _baselineAccessKey = '';
          _baselineSecretKey = '';
          _baselinePassphrase = '';
          _dirtyAccessKey = false;
          _dirtySecretKey = false;
          _dirtyPassphrase = false;
          accessKeyCtrl.clear();
          secretKeyCtrl.clear();
          passphraseCtrl.clear();
        } finally {
          _isApplyingProgrammaticText = false;
        }
        _resetSecretVisibilityAndConfirmation();
        _isSubscriptionLapsedRescueAvailable = false;
        _lapsedContextSignature = '';
        _rememberCredentials = false;
        _rememberVaultKey = false;
        _isSuccess = false;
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
    _persistence.isHydratingKeychainListenable.removeListener(
      _onHydrationProgressChanged,
    );
    _persistence.hydrationEventListenable.removeListener(
      _onKeychainHydrationEvent,
    );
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
    _hasTrackedServerNotifier.dispose();
    _isHydratingKeychainNotifier.dispose();
    _hasGeneratedPassphraseNotifier.dispose();
    super.dispose();
  }

  static final RegExp _httpStatusRe = RegExp(
    r'^Gateway returned HTTP error status:\s*(\d+)\s*$',
  );
  static final RegExp _serverAlreadyActiveRe = RegExp(
    r'^S3nomi server is already active on port\s+(\d+)\s*$',
  );
  static final RegExp _daemonActiveRe = RegExp(
    r'^S3nomi daemon active on port\s+(\d+)\s+\(PID\s+(\d+)\)\s*$',
  );

  /// Maps canonical Rust gateway status messages to localized [AppLocalizations]
  /// strings while preserving custom test/mock messages verbatim.
  static String localizeGatewayStatusMessage(
    AppLocalizations l10n,
    String rawMessage,
  ) {
    final trimmed = rawMessage.trim();
    if (trimmed == 'Connected to S3nomi Gateway! Spool cache active.') {
      return l10n.gatewayConnectedSpoolActiveStatus;
    }
    if (trimmed == 'Connected to S3nomi Gateway! S3 credentials verified.') {
      return l10n.gatewayConnectedCredentialsVerifiedStatus;
    }
    if (trimmed ==
        'Connected to S3nomi Gateway! S3 credentials verified (metrics telemetry restricted).') {
      return l10n.gatewayConnectedMetricsRestrictedStatus;
    }
    if (trimmed == 'Connected to host, but S3nomi metrics not confirmed.') {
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
}
