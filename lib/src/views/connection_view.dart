import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/app_persistence.dart';
import '../utils/s3nomi_error_formatter.dart';

class ConnectionView extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onConnected;
  final VoidCallback? onVaultLocked;
  final int securityRevision;
  final bool? enableDevServerOverride;

  /// Compile-time check for `--dart-define=S3NOMI_ENABLE_DEV_SERVER=...` (`29.9`).
  static const bool hasDevServerEnvFlag = bool.hasEnvironment(
    'S3NOMI_ENABLE_DEV_SERVER',
  );
  static const bool enableDevServerFromEnv = bool.fromEnvironment(
    'S3NOMI_ENABLE_DEV_SERVER',
  );

  @visibleForTesting
  static bool? debugDevServerEnabledOverride;

  /// Resolves whether the developer-only local `s3nomi --devnet` sandbox launcher should be shown (`29.9`).
  ///
  /// - Always `false` on Web (`isWeb`) and mobile/non-desktop OSes (`android`, `iOS`, `fuchsia`),
  ///   where spawning local `onboard`/`s3nomi` binaries is impossible.
  /// - On desktop (`linux`, `macOS`, `windows`):
  ///   - Honors [override] when non-null (for widget/driver tests).
  ///   - Else honors `--dart-define=S3NOMI_ENABLE_DEV_SERVER=true|false` when explicitly set at build time.
  ///   - Else returns `true` only in desktop debug/test builds (`isDebugMode`) when both
  ///     `onboard` and `s3nomi` binaries are detected (`binariesAvailable`).
  static bool resolveShowDevLocalServerLauncher({
    required bool isWeb,
    required TargetPlatform platform,
    required bool isDebugMode,
    required bool hasEnvFlag,
    required bool envFlagValue,
    required bool binariesAvailable,
    bool? override,
  }) {
    if (isWeb) return false;
    switch (platform) {
      case TargetPlatform.android:
      case TargetPlatform.iOS:
      case TargetPlatform.fuchsia:
        return false;
      case TargetPlatform.linux:
      case TargetPlatform.macOS:
      case TargetPlatform.windows:
        break;
    }
    if (override != null) return override;
    if (hasEnvFlag) return envFlagValue;
    return isDebugMode && binariesAvailable;
  }

  /// Queries whether the developer local server launcher is enabled on the active runtime/platform.
  static bool isDevLocalServerLauncherEnabledForCurrentPlatform({
    bool? override,
  }) {
    final platform = defaultTargetPlatform;
    var binariesAvailable = false;
    if (!kIsWeb &&
        (platform == TargetPlatform.linux ||
            platform == TargetPlatform.macOS ||
            platform == TargetPlatform.windows)) {
      try {
        binariesAvailable = areLocalS3NomiDevBinariesAvailable();
      } catch (_) {
        binariesAvailable = false;
      }
    }
    return resolveShowDevLocalServerLauncher(
      isWeb: kIsWeb,
      platform: platform,
      isDebugMode: kDebugMode,
      hasEnvFlag: hasDevServerEnvFlag,
      envFlagValue: enableDevServerFromEnv,
      binariesAvailable: binariesAvailable,
      override: override ?? debugDevServerEnabledOverride,
    );
  }

  const ConnectionView({
    super.key,
    required this.session,
    required this.onConnected,
    this.onVaultLocked,
    this.securityRevision = 0,
    this.enableDevServerOverride,
  });

  @override
  State<ConnectionView> createState() => _ConnectionViewState();
}

class _ConnectionViewState extends State<ConnectionView> {
  late TextEditingController _endpointCtrl;
  late TextEditingController _tenantCtrl;
  late TextEditingController _bucketCtrl;
  late TextEditingController _accessKeyCtrl;
  late TextEditingController _secretKeyCtrl;
  late TextEditingController _passphraseCtrl;
  late TextEditingController _confirmPassphraseCtrl;
  final FocusNode _confirmPassphraseFocusNode = FocusNode(
    debugLabel: 'input_confirm_passphrase',
  );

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
  String _lastSyncedBucket = '';
  bool _rememberCredentials = false;
  bool _rememberVaultKey = false;
  bool _devBinariesAvailable = false;

  bool get _shouldShowDevLocalServerLauncher {
    return ConnectionView.resolveShowDevLocalServerLauncher(
      isWeb: kIsWeb,
      platform: defaultTargetPlatform,
      isDebugMode: kDebugMode,
      hasEnvFlag: ConnectionView.hasDevServerEnvFlag,
      envFlagValue: ConnectionView.enableDevServerFromEnv,
      binariesAvailable: _devBinariesAvailable,
      override:
          widget.enableDevServerOverride ??
          ConnectionView.debugDevServerEnabledOverride,
    );
  }

  @override
  void initState() {
    super.initState();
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
    final cfg = widget.session.getConfig();
    _lastSyncedBucket = cfg.bucket.isNotEmpty
        ? cfg.bucket
        : widget.session.currentBucket();
    _endpointCtrl = TextEditingController(text: cfg.endpoint);
    _tenantCtrl = TextEditingController(text: cfg.tenant);
    _bucketCtrl = TextEditingController(text: cfg.bucket);
    _accessKeyCtrl = TextEditingController(text: cfg.accessKey);
    _secretKeyCtrl = TextEditingController(text: cfg.secretKey);
    _passphraseCtrl = TextEditingController(text: cfg.passphrase);
    _confirmPassphraseCtrl = TextEditingController();
    _endpointCtrl.addListener(_onFieldChanged);
    _tenantCtrl.addListener(_onFieldChanged);
    _bucketCtrl.addListener(_onFieldChanged);
    _accessKeyCtrl.addListener(_onFieldChanged);
    _secretKeyCtrl.addListener(_onFieldChanged);
    _passphraseCtrl.addListener(_onFieldChanged);
    _confirmPassphraseCtrl.addListener(_onFieldChanged);
    unawaited(_syncPersistenceToggles());
  }

  String _currentVaultContextSignature() {
    final normEndpoint = _endpointCtrl.text.trim().replaceAll(
      RegExp(r'/+$'),
      '',
    );
    return '$normEndpoint\n${_tenantCtrl.text.trim()}\n${_bucketCtrl.text.trim()}\n${_accessKeyCtrl.text.trim()}';
  }

  void _resetSecretVisibilityAndConfirmation() {
    _showSecretKey = false;
    _showPassphrase = false;
    _showConfirmPassphrase = false;
    _awaitingNewVaultConfirmation = false;
    _isConfirmPromptBanner = false;
    _pendingConfirmationSignature = '';
    _confirmPassphraseCtrl.clear();
  }

  Future<void> _syncPersistenceToggles() async {
    final snap = await AppPersistenceService.instance.loadSnapshot();
    if (!mounted) return;
    if (_rememberCredentials != snap.rememberCredentials ||
        _rememberVaultKey != snap.rememberVaultKey) {
      setState(() {
        _rememberCredentials = snap.rememberCredentials;
        _rememberVaultKey = snap.rememberVaultKey;
      });
    }
  }

  @override
  void didUpdateWidget(ConnectionView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.session != oldWidget.session ||
        widget.securityRevision != oldWidget.securityRevision) {
      final cfg = widget.session.getConfig();
      _lastSyncedBucket = cfg.bucket.isNotEmpty
          ? cfg.bucket
          : widget.session.currentBucket();
      _endpointCtrl.text = cfg.endpoint;
      _tenantCtrl.text = cfg.tenant;
      _bucketCtrl.text = _lastSyncedBucket;
      _accessKeyCtrl.text = cfg.accessKey;
      _secretKeyCtrl.text = cfg.secretKey;
      _passphraseCtrl.text = cfg.passphrase;
      _resetSecretVisibilityAndConfirmation();
      unawaited(_syncPersistenceToggles());
      return;
    }
    final activeBucket = widget.session.currentBucket();
    if (activeBucket.isNotEmpty && activeBucket != _lastSyncedBucket) {
      _lastSyncedBucket = activeBucket;
      if (_bucketCtrl.text.trim() != activeBucket) {
        _bucketCtrl.text = activeBucket;
      }
    }
  }

  void _onFieldChanged() {
    if (_awaitingNewVaultConfirmation) {
      if (_passphraseCtrl.text.trim().isEmpty ||
          _currentVaultContextSignature() != _pendingConfirmationSignature) {
        _awaitingNewVaultConfirmation = false;
        _isConfirmPromptBanner = false;
        _pendingConfirmationSignature = '';
        _confirmPassphraseCtrl.clear();
      }
    }
    if (mounted) {
      setState(() {});
    }
  }

  bool _canPreservePrederivedKey() {
    final prevCfg = widget.session.getConfig();
    if (!widget.session.hasVaultKey() ||
        prevCfg.passphrase.trim().isEmpty == false) {
      return false;
    }
    final curEndpoint = _endpointCtrl.text.trim().replaceAll(
      RegExp(r'/+$'),
      '',
    );
    final prevEndpoint = prevCfg.endpoint.trim().replaceAll(RegExp(r'/+$'), '');
    return curEndpoint == prevEndpoint &&
        _tenantCtrl.text.trim() == prevCfg.tenant.trim() &&
        _accessKeyCtrl.text.trim() == prevCfg.accessKey.trim() &&
        _secretKeyCtrl.text.trim() == prevCfg.secretKey.trim();
  }

  @override
  void dispose() {
    _endpointCtrl.removeListener(_onFieldChanged);
    _tenantCtrl.removeListener(_onFieldChanged);
    _bucketCtrl.removeListener(_onFieldChanged);
    _accessKeyCtrl.removeListener(_onFieldChanged);
    _secretKeyCtrl.removeListener(_onFieldChanged);
    _passphraseCtrl.removeListener(_onFieldChanged);
    _confirmPassphraseCtrl.removeListener(_onFieldChanged);
    _endpointCtrl.dispose();
    _tenantCtrl.dispose();
    _bucketCtrl.dispose();
    _accessKeyCtrl.dispose();
    _secretKeyCtrl.dispose();
    _passphraseCtrl.dispose();
    _confirmPassphraseCtrl.dispose();
    _confirmPassphraseFocusNode.dispose();
    super.dispose();
  }

  Future<void> _startLocalServer() async {
    if (_isStartingServer || _isConnecting) return;
    final prevCfg = widget.session.getConfig();
    final hasPrederivedVaultKey =
        widget.session.hasVaultKey() && prevCfg.passphrase.trim().isEmpty;
    if (_passphraseCtrl.text.trim().isEmpty && !hasPrederivedVaultKey) {
      final err = context.l10n.missingPassphraseError;
      setState(() {
        _isStartingServer = false;
        _isSuccess = false;
        _statusMessage = err;
      });
      if (mounted) {
        AppAccessibility.announce(context, err);
      }
      return;
    }
    setState(() {
      _isStartingServer = true;
      _statusMessage = null;
    });
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.startingLocalServerAnnouncement,
      );
    }

    try {
      final endpointStr = _endpointCtrl.text.trim();
      final parsedUri = Uri.tryParse(endpointStr);
      if (parsedUri != null &&
          parsedUri.hasPort &&
          (parsedUri.port < 1 || parsedUri.port > 65535)) {
        throw StateError(
          'Invalid port ${parsedUri.port}: Port must be between 1 and 65535',
        );
      }
      final port = parsedUri != null && parsedUri.hasPort
          ? parsedUri.port
          : 8080;
      final tenant = _tenantCtrl.text.trim().isNotEmpty
          ? _tenantCtrl.text.trim()
          : defaultLocalServerTenant();
      final bucket = _bucketCtrl.text.trim().isNotEmpty
          ? _bucketCtrl.text.trim()
          : defaultLocalServerBucket();

      validateTenantName(name: tenant);
      validateBucketName(name: bucket);

      final prevServer = widget.session.getSpawnedServer();
      if (prevServer != null) {
        if (prevServer.port != port) {
          // Stop the previous port's daemon while preserving its s3nomi.db & spool/ (29.9, 29.68).
          widget.session.stopSpawnedServer();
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

      widget.session.setSpawnedServer(server: info);

      if (!mounted) return;
      final l10n = context.l10n;

      _endpointCtrl.text = info.endpoint;
      _tenantCtrl.text = info.tenant;
      _bucketCtrl.text = info.bucket;
      _lastSyncedBucket = info.bucket;
      _accessKeyCtrl.text = info.accessKey;
      _secretKeyCtrl.text = info.secretKey;
      if (!mounted) return;
      setState(() {
        _isStartingServer = false;
        _statusMessage = l10n.localServerSetupSuccessStatus(
          info.message,
          info.tenant,
          info.bucket,
        );
        _isSuccess = true;
      });
      AppAccessibility.announce(
        context,
        l10n.localServerSetupSuccessAnnouncement(
          info.tenant,
          info.bucket,
          info.endpoint,
        ),
      );
      await _verifyConnection();
    } catch (e) {
      final tracked = widget.session.getSpawnedServer();
      if (tracked != null && !isLocalS3NomiRunning(port: tracked.port)) {
        // Clear stale tracking without wiping existing s3nomi.db / spool/ on error (29.68).
        widget.session.stopSpawnedServer();
      }
      if (mounted) {
        final err = context.l10n.startLocalServerFailed(
          S3nomiErrorFormatter.format(e, context.l10n),
        );
        setState(() {
          _isStartingServer = false;
          _isSuccess = false;
          _statusMessage = err;
        });
        AppAccessibility.announce(context, err);
      }
    }
  }

  Future<void> _confirmAndResetLocalDevSandbox() async {
    if (_isConnecting || _isStartingServer) return;
    final tracked = widget.session.getSpawnedServer();
    if (tracked == null) return;
    final l10n = context.l10n;
    final port = tracked.port;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) {
        final dialogL10n = dialogCtx.l10n;
        final errColor = Theme.of(dialogCtx).colorScheme.error;
        return AlertDialog(
          key: const Key('dialog_reset_local_dev_sandbox'),
          title: Text(dialogL10n.resetLocalDevSandboxDialogTitle),
          content: Text(dialogL10n.resetLocalDevSandboxDialogBody(port)),
          actions: [
            TextButton(
              key: const Key('btn_cancel_reset_dev_sandbox'),
              style: TextButton.styleFrom(minimumSize: const Size(88, 48)),
              onPressed: () => Navigator.of(dialogCtx).pop(false),
              child: Text(
                MaterialLocalizations.of(dialogCtx).cancelButtonLabel,
              ),
            ),
            FilledButton(
              key: const Key('btn_confirm_reset_dev_sandbox'),
              style: FilledButton.styleFrom(
                backgroundColor: errColor,
                foregroundColor: Colors.white,
                minimumSize: const Size(120, 48),
              ),
              onPressed: () => Navigator.of(dialogCtx).pop(true),
              child: Text(dialogL10n.resetLocalDevSandboxConfirmButton),
            ),
          ],
        );
      },
    );
    if (confirmed != true || !mounted) return;
    widget.session.shutdownAndCleanupServer();
    final msg = l10n.localDevSandboxResetSuccessStatus(port);
    setState(() {
      _isSuccess = false;
      _isConfirmPromptBanner = false;
      _statusMessage = msg;
    });
    AppAccessibility.announce(context, msg);
  }

  ConnectionConfig _buildConfig({bool persistToSession = true}) {
    final rawPassphrase = _passphraseCtrl.text;
    // Preserve non-whitespace-only passphrases verbatim (NIST SP 800-63B §5.1.1.2 / 29.33).
    final effectivePassphrase = rawPassphrase.trim().isEmpty
        ? ''
        : rawPassphrase;
    final cfg = ConnectionConfig(
      endpoint: _endpointCtrl.text.trim(),
      tenant: _tenantCtrl.text.trim(),
      bucket: _bucketCtrl.text.trim(),
      accessKey: _accessKeyCtrl.text.trim(),
      secretKey: _secretKeyCtrl.text.trim(),
      passphrase: effectivePassphrase,
    );
    if (persistToSession) {
      _lastSyncedBucket = cfg.bucket;
      widget.session.updateConfig(config: cfg);
    }
    return cfg;
  }

  static bool _isCleartextRemoteHttpEndpoint(String rawEndpoint) {
    final trimmed = rawEndpoint.trim();
    if (trimmed.isEmpty) return false;
    try {
      validateEndpoint(endpoint: trimmed);
      return !isEndpointSecure(endpoint: trimmed);
    } catch (_) {
      return false;
    }
  }

  Future<void> _verifyConnection() async {
    if (_isConnecting || _isStartingServer) return;
    final l10n = context.l10n;
    final cfg = _buildConfig(persistToSession: false);
    setState(() {
      _isConnecting = true;
      _isConfirmPromptBanner = false;
      _statusMessage = null;
    });

    try {
      validateEndpoint(endpoint: cfg.endpoint);
    } catch (e) {
      final err = l10n.invalidEndpointConfig(
        S3nomiErrorFormatter.format(e, l10n),
      );
      setState(() {
        _isConnecting = false;
        _isSuccess = false;
        _statusMessage = err;
      });
      if (mounted) {
        AppAccessibility.announce(context, err);
      }
      return;
    }

    if (!isEndpointSecure(endpoint: cfg.endpoint)) {
      final err = l10n.insecureEndpointRejectedError;
      setState(() {
        _isConnecting = false;
        _isSuccess = false;
        _statusMessage = err;
      });
      if (mounted) {
        AppAccessibility.announce(context, err);
      }
      return;
    }

    if (cfg.tenant.isNotEmpty) {
      try {
        validateTenantName(name: cfg.tenant);
      } catch (e) {
        final err = l10n.invalidTenantConfig(
          S3nomiErrorFormatter.format(e, l10n),
        );
        setState(() {
          _isConnecting = false;
          _isSuccess = false;
          _statusMessage = err;
        });
        if (mounted) {
          AppAccessibility.announce(context, err);
        }
        return;
      }
    }

    if (cfg.bucket.isNotEmpty) {
      try {
        validateBucketName(name: cfg.bucket);
      } catch (e) {
        final err = l10n.invalidBucketConfig(
          S3nomiErrorFormatter.format(e, l10n),
        );
        setState(() {
          _isConnecting = false;
          _isSuccess = false;
          _statusMessage = err;
        });
        if (mounted) {
          AppAccessibility.announce(context, err);
        }
        return;
      }
    }

    if (cfg.accessKey.isEmpty || cfg.secretKey.isEmpty) {
      final err = l10n.missingAwsCredentialsError;
      setState(() {
        _isConnecting = false;
        _isSuccess = false;
        _statusMessage = err;
      });
      if (mounted) {
        AppAccessibility.announce(context, err);
      }
      return;
    }

    final canPreservePrederivedKey = _canPreservePrederivedKey();
    if (cfg.passphrase.isEmpty && !canPreservePrederivedKey) {
      final err = l10n.missingPassphraseError;
      setState(() {
        _isConnecting = false;
        _isSuccess = false;
        _statusMessage = err;
      });
      if (mounted) {
        AppAccessibility.announce(context, err);
      }
      return;
    }

    if (_awaitingNewVaultConfirmation && !canPreservePrederivedKey) {
      if (_confirmPassphraseCtrl.text.isEmpty ||
          _confirmPassphraseCtrl.text != cfg.passphrase) {
        final err = l10n.passphraseConfirmationMismatchError;
        setState(() {
          _isConnecting = false;
          _isSuccess = false;
          _isConfirmPromptBanner = false;
          _statusMessage = err;
        });
        if (mounted) {
          AppAccessibility.announce(context, err);
          _confirmPassphraseFocusNode.requestFocus();
        }
        return;
      }
    }

    widget.session.updateConfig(config: cfg);

    if (mounted) {
      AppAccessibility.announce(
        context,
        l10n.connectingToGatewayAnnouncement(cfg.endpoint),
      );
    }

    try {
      final confirmingNewVault =
          _awaitingNewVaultConfirmation && !canPreservePrederivedKey;
      if (!canPreservePrederivedKey && !confirmingNewVault) {
        final vaultStatus = await widget.session.probeBucketVaultStatus();
        if (!mounted) return;
        final resolvedTenant = widget.session.getConfig().tenant.trim();
        if (resolvedTenant.isNotEmpty &&
            _tenantCtrl.text.trim() != resolvedTenant) {
          _tenantCtrl.text = resolvedTenant;
        }
        if (vaultStatus == BucketVaultStatus.uninitializedEmptyVault) {
          final vaultLabel = cfg.bucket.isNotEmpty
              ? cfg.bucket
              : (widget.session.currentBucket().isNotEmpty
                    ? widget.session.currentBucket()
                    : 'default');
          final prompt = context.l10n.newVaultConfirmPassphrasePrompt(
            vaultLabel,
          );
          setState(() {
            _awaitingNewVaultConfirmation = true;
            _pendingConfirmationSignature = _currentVaultContextSignature();
            _isSuccess = false;
            _isConfirmPromptBanner = true;
            _statusMessage = prompt;
          });
          AppAccessibility.announce(context, prompt);
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (mounted && _awaitingNewVaultConfirmation) {
              _confirmPassphraseFocusNode.requestFocus();
            }
          });
          return;
        }
      }

      final status = await widget.session.verifyAndConnect();

      if (status.isConnected) {
        if (confirmingNewVault &&
            widget.session.currentBucket().trim().isNotEmpty) {
          await widget.session.initializeBucketVaultCanary();
        }
        await AppPersistenceService.instance.persistConnectionSuccess(
          session: widget.session,
          rememberCredentials: _rememberCredentials,
          rememberVaultKey: _rememberVaultKey,
        );
        if (mounted) {
          final activeBucket = widget.session.currentBucket();
          if (activeBucket.isNotEmpty &&
              _bucketCtrl.text.trim() != activeBucket) {
            _bucketCtrl.text = activeBucket;
          }
          final activeTenant = widget.session.getConfig().tenant.trim();
          if (activeTenant.isNotEmpty &&
              _tenantCtrl.text.trim() != activeTenant) {
            _tenantCtrl.text = activeTenant;
          }
          setState(() {
            _resetSecretVisibilityAndConfirmation();
            _isSuccess = true;
            _statusMessage = status.message;
          });
          AppAccessibility.announce(context, status.message);
          widget.onConnected();
        }
      } else {
        if (mounted) {
          final errMsg = context.l10n.gatewayErrorStatus(status.message);
          setState(() {
            _isSuccess = false;
            _isConfirmPromptBanner = false;
            _statusMessage = errMsg;
          });
          AppAccessibility.announce(context, errMsg);
        }
      }
    } catch (e) {
      final resolvedTenant = widget.session.getConfig().tenant.trim();
      if (mounted &&
          resolvedTenant.isNotEmpty &&
          _tenantCtrl.text.trim().isEmpty) {
        _tenantCtrl.text = resolvedTenant;
      }
      if (canPreservePrederivedKey &&
          S3nomiErrorFormatter.isStaleVaultOrTenantMismatch(e)) {
        // 29.34 / 29.39 / 30.6: Stale OS Keychain derived key no longer matches the remote vault
        // or authenticated gateway tenant; clear the stale cached key immediately via typed
        // S3nomiErrorCode matching so the user is not trapped on "Vault Key Ready".
        await AppPersistenceService.instance.lockVault(widget.session);
        if (mounted) {
          setState(() {
            _rememberVaultKey = false;
          });
        }
      }
      if (mounted) {
        final cleanErr = S3nomiErrorFormatter.format(e, context.l10n);
        final errMsg = context.l10n.connectionFailedStatus(cleanErr);
        setState(() {
          _isSuccess = false;
          _isConfirmPromptBanner = false;
          _statusMessage = errMsg;
        });
        AppAccessibility.announce(context, errMsg);
      }
    } finally {
      if (mounted) {
        setState(() {
          _isConnecting = false;
        });
      }
    }
  }

  Future<void> _handleLockVault() async {
    await AppPersistenceService.instance.lockVault(widget.session);
    _passphraseCtrl.clear();
    _resetSecretVisibilityAndConfirmation();
    if (!mounted) return;
    final msg = context.l10n.vaultLockedAnnouncement;
    setState(() {
      _rememberVaultKey = false;
      _isSuccess = false;
      _statusMessage = msg;
    });
    AppAccessibility.announce(context, msg);
    widget.onVaultLocked?.call();
  }

  Future<void> _handleForgetCredentials() async {
    await AppPersistenceService.instance.forgetAllCredentials(widget.session);
    _accessKeyCtrl.clear();
    _secretKeyCtrl.clear();
    _passphraseCtrl.clear();
    _resetSecretVisibilityAndConfirmation();
    if (!mounted) return;
    final msg = context.l10n.credentialsForgottenAnnouncement;
    setState(() {
      _rememberCredentials = false;
      _rememberVaultKey = false;
      _isSuccess = false;
      _statusMessage = msg;
    });
    AppAccessibility.announce(context, msg);
    widget.onVaultLocked?.call();
  }

  Widget _buildObscurableSecretField({
    required BuildContext context,
    required Key fieldKey,
    required Key toggleKey,
    required TextEditingController controller,
    FocusNode? focusNode,
    required bool isShown,
    required VoidCallback onToggleVisibility,
    required String fieldSemanticLabel,
    required String labelText,
    String? helperText,
    required IconData prefixIcon,
    required String showSemanticLabel,
    required String hideSemanticLabel,
    required String showTooltip,
    required String hideTooltip,
    required TextInputAction textInputAction,
    ValueChanged<String>? onSubmitted,
  }) {
    return Stack(
      alignment: Alignment.centerRight,
      children: [
        Semantics(
          label: fieldSemanticLabel,
          textField: true,
          obscured: !isShown,
          child: TextField(
            key: fieldKey,
            controller: controller,
            focusNode: focusNode,
            obscureText: !isShown,
            enableSuggestions: false,
            autocorrect: false,
            textInputAction: textInputAction,
            onSubmitted: onSubmitted,
            decoration: InputDecoration(
              labelText: labelText,
              border: const OutlineInputBorder(),
              prefixIcon: Icon(prefixIcon),
              helperText: helperText,
              helperMaxLines: 2,
              suffixIcon: const SizedBox(width: 48, height: 48),
            ),
          ),
        ),
        Positioned(
          top: 4,
          right: 4,
          child: Semantics(
            button: true,
            label: isShown ? hideSemanticLabel : showSemanticLabel,
            child: IconButton(
              key: toggleKey,
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              tooltip: isShown ? hideTooltip : showTooltip,
              icon: Icon(
                isShown
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
              ),
              onPressed: onToggleVisibility,
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return SingleChildScrollView(
      key: const Key('view_connection'),
      padding: const EdgeInsets.fromLTRB(24, 24, 24, 100),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 600),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Semantics(
                header: true,
                child: Column(
                  children: [
                    Icon(
                      Icons.shield_outlined,
                      size: 64,
                      color: Colors.blueAccent,
                      semanticLabel: l10n.zeroKnowledgeShieldIconSemantic,
                    ),
                    const SizedBox(height: 12),
                    Text(
                      l10n.connectionHeaderTitle,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        fontSize: 24,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      l10n.connectionHeaderSubtitle,
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: Theme.of(context).brightness == Brightness.dark
                            ? Colors.grey.shade300
                            : Colors.grey.shade800,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 24),
              Semantics(
                label: l10n.endpointUrlSemantic,
                textField: true,
                child: TextField(
                  key: const Key('input_endpoint'),
                  controller: _endpointCtrl,
                  textInputAction: TextInputAction.next,
                  decoration: InputDecoration(
                    labelText: l10n.endpointUrlLabel,
                    border: const OutlineInputBorder(),
                    prefixIcon: const Icon(Icons.link),
                  ),
                ),
              ),
              if (_isCleartextRemoteHttpEndpoint(_endpointCtrl.text)) ...[
                const SizedBox(height: 8),
                Builder(
                  builder: (warnCtx) {
                    final isDark =
                        Theme.of(warnCtx).brightness == Brightness.dark;
                    final warnFg = isDark
                        ? Colors.redAccent.shade100
                        : Colors.red.shade900;
                    return Semantics(
                      liveRegion: true,
                      child: Container(
                        key: const Key('insecure_endpoint_warning'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: Colors.red.withAlpha(25),
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: warnFg),
                        ),
                        child: Row(
                          children: [
                            Icon(
                              Icons.gpp_bad_outlined,
                              color: warnFg,
                              size: 20,
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                l10n.insecureEndpointWarning,
                                style: TextStyle(
                                  fontSize: 12,
                                  color: warnFg,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    );
                  },
                ),
              ],
              const SizedBox(height: 16),
              Row(
                children: [
                  Expanded(
                    child: Semantics(
                      label: l10n.tenantIdSemantic,
                      textField: true,
                      child: TextField(
                        key: const Key('input_tenant'),
                        controller: _tenantCtrl,
                        textInputAction: TextInputAction.next,
                        decoration: InputDecoration(
                          labelText: l10n.tenantIdLabel,
                          border: const OutlineInputBorder(),
                          prefixIcon: const Icon(Icons.person_outline),
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Semantics(
                      label: l10n.defaultBucketSemantic,
                      textField: true,
                      child: TextField(
                        key: const Key('input_bucket'),
                        controller: _bucketCtrl,
                        textInputAction: TextInputAction.next,
                        decoration: InputDecoration(
                          labelText: l10n.defaultBucketLabel,
                          border: const OutlineInputBorder(),
                          prefixIcon: const Icon(Icons.folder_outlined),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              Semantics(
                label: l10n.awsAccessKeySemantic,
                textField: true,
                child: TextField(
                  key: const Key('input_access_key'),
                  controller: _accessKeyCtrl,
                  textInputAction: TextInputAction.next,
                  decoration: InputDecoration(
                    labelText: l10n.awsAccessKeyLabel,
                    border: const OutlineInputBorder(),
                    prefixIcon: const Icon(Icons.key),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              _buildObscurableSecretField(
                context: context,
                fieldKey: const Key('input_secret_key'),
                toggleKey: const Key('btn_toggle_secret_key_visibility'),
                controller: _secretKeyCtrl,
                isShown: _showSecretKey,
                onToggleVisibility: () {
                  final next = !_showSecretKey;
                  setState(() {
                    _showSecretKey = next;
                  });
                  AppAccessibility.announce(
                    context,
                    next
                        ? l10n.secretKeyVisibleAnnouncement
                        : l10n.secretKeyHiddenAnnouncement,
                  );
                },
                fieldSemanticLabel: l10n.awsSecretKeySemantic,
                labelText: l10n.awsSecretKeyLabel,
                prefixIcon: Icons.lock_outline,
                showSemanticLabel: l10n.showSecretKeySemantic,
                hideSemanticLabel: l10n.hideSecretKeySemantic,
                showTooltip: l10n.showSecretKeyTooltip,
                hideTooltip: l10n.hideSecretKeyTooltip,
                textInputAction: TextInputAction.next,
              ),
              const SizedBox(height: 16),
              _buildObscurableSecretField(
                context: context,
                fieldKey: const Key('input_passphrase'),
                toggleKey: const Key('btn_toggle_passphrase_visibility'),
                controller: _passphraseCtrl,
                isShown: _showPassphrase,
                onToggleVisibility: () {
                  final next = !_showPassphrase;
                  setState(() {
                    _showPassphrase = next;
                  });
                  AppAccessibility.announce(
                    context,
                    next
                        ? l10n.passphraseVisibleAnnouncement
                        : l10n.passphraseHiddenAnnouncement,
                  );
                },
                fieldSemanticLabel: l10n.masterPassphraseSemantic,
                labelText: l10n.masterPassphraseLabel,
                helperText: l10n.masterPassphraseHelper,
                prefixIcon: Icons.security,
                showSemanticLabel: l10n.showPassphraseSemantic,
                hideSemanticLabel: l10n.hidePassphraseSemantic,
                showTooltip: l10n.showPassphraseTooltip,
                hideTooltip: l10n.hidePassphraseTooltip,
                textInputAction: _awaitingNewVaultConfirmation
                    ? TextInputAction.next
                    : TextInputAction.done,
                onSubmitted: (_) {
                  if (_awaitingNewVaultConfirmation) {
                    _confirmPassphraseFocusNode.requestFocus();
                  } else {
                    unawaited(_verifyConnection());
                  }
                },
              ),
              if (_awaitingNewVaultConfirmation) ...[
                const SizedBox(height: 16),
                _buildObscurableSecretField(
                  context: context,
                  fieldKey: const Key('input_confirm_passphrase'),
                  toggleKey: const Key(
                    'btn_toggle_confirm_passphrase_visibility',
                  ),
                  controller: _confirmPassphraseCtrl,
                  focusNode: _confirmPassphraseFocusNode,
                  isShown: _showConfirmPassphrase,
                  onToggleVisibility: () {
                    final next = !_showConfirmPassphrase;
                    setState(() {
                      _showConfirmPassphrase = next;
                    });
                    AppAccessibility.announce(
                      context,
                      next
                          ? l10n.confirmPassphraseVisibleAnnouncement
                          : l10n.confirmPassphraseHiddenAnnouncement,
                    );
                  },
                  fieldSemanticLabel: l10n.confirmMasterPassphraseSemantic,
                  labelText: l10n.confirmMasterPassphraseLabel,
                  helperText: l10n.confirmMasterPassphraseHelper,
                  prefixIcon: Icons.verified_user_outlined,
                  showSemanticLabel: l10n.showConfirmPassphraseSemantic,
                  hideSemanticLabel: l10n.hideConfirmPassphraseSemantic,
                  showTooltip: l10n.showPassphraseTooltip,
                  hideTooltip: l10n.hidePassphraseTooltip,
                  textInputAction: TextInputAction.done,
                  onSubmitted: (_) => _verifyConnection(),
                ),
                const SizedBox(height: 8),
                Builder(
                  builder: (matchCtx) {
                    final isDark =
                        Theme.of(matchCtx).brightness == Brightness.dark;
                    final confirmText = _confirmPassphraseCtrl.text;
                    final primaryText = _passphraseCtrl.text;
                    final bool isPending = confirmText.isEmpty;
                    final bool isMatch =
                        !isPending && confirmText == primaryText;
                    final Color badgeColor = isPending
                        ? (isDark
                              ? Colors.amber.shade200
                              : Colors.amber.shade900)
                        : (isMatch
                              ? (isDark
                                    ? Colors.greenAccent.shade200
                                    : Colors.green.shade900)
                              : (isDark
                                    ? Colors.redAccent.shade100
                                    : Colors.red.shade900));
                    final String badgeText = isPending
                        ? l10n.confirmPassphrasePendingBadge
                        : (isMatch
                              ? l10n.passphrasesMatchBadge
                              : l10n.passphrasesMismatchBadge);
                    return Align(
                      alignment: Alignment.centerLeft,
                      child: Container(
                        key: const Key('passphrase_confirm_match_badge'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: badgeColor.withAlpha(30),
                          borderRadius: BorderRadius.circular(4),
                          border: Border.all(color: badgeColor),
                        ),
                        child: Text(
                          badgeText,
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.bold,
                            color: badgeColor,
                          ),
                        ),
                      ),
                    );
                  },
                ),
              ],
              const SizedBox(height: 8),
              Builder(
                builder: (context) {
                  final isDark =
                      Theme.of(context).brightness == Brightness.dark;
                  final mutedText = isDark
                      ? Colors.grey.shade300
                      : Colors.grey.shade800;
                  final usingPrederivedKey =
                      _passphraseCtrl.text.trim().isEmpty &&
                      _canPreservePrederivedKey();
                  Color color;
                  String label;
                  String localizedFeedback;
                  if (usingPrederivedKey) {
                    color = isDark
                        ? Colors.greenAccent.shade200
                        : Colors.green.shade900;
                    label = l10n.passphraseVaultKeyReady;
                    localizedFeedback = l10n.passphraseFeedbackKeychainReady;
                  } else {
                    final strength = evaluatePassphraseStrength(
                      passphrase: _passphraseCtrl.text,
                    );
                    switch (strength.rating) {
                      case PassphraseRating.weak:
                        color = isDark
                            ? Colors.redAccent.shade100
                            : Colors.red.shade900;
                        label = l10n.passphraseStrengthWeak;
                        localizedFeedback = _passphraseCtrl.text.trim().isEmpty
                            ? l10n.passphraseFeedbackEmpty
                            : l10n.passphraseFeedbackWeak;
                        break;
                      case PassphraseRating.fair:
                        color = isDark
                            ? Colors.amber.shade200
                            : Colors.amber.shade900;
                        label = l10n.passphraseStrengthFair;
                        localizedFeedback = l10n.passphraseFeedbackFair;
                        break;
                      case PassphraseRating.good:
                        color = isDark
                            ? Colors.lightBlueAccent.shade100
                            : Colors.blue.shade900;
                        label = l10n.passphraseStrengthGood;
                        localizedFeedback = l10n.passphraseFeedbackGood;
                        break;
                      case PassphraseRating.strong:
                        color = isDark
                            ? Colors.greenAccent.shade200
                            : Colors.green.shade900;
                        label = l10n.passphraseStrengthStrong;
                        localizedFeedback = l10n.passphraseFeedbackStrong;
                        break;
                    }
                  }
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Container(
                            key: const Key('passphrase_strength_badge'),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 4,
                            ),
                            decoration: BoxDecoration(
                              color: color.withAlpha(30),
                              borderRadius: BorderRadius.circular(4),
                              border: Border.all(color: color),
                            ),
                            child: Text(
                              label,
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.bold,
                                color: color,
                              ),
                            ),
                          ),
                          Text(
                            localizedFeedback,
                            style: TextStyle(fontSize: 12, color: mutedText),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        l10n.zeroKnowledgeNotice,
                        style: TextStyle(
                          fontSize: 11,
                          fontStyle: FontStyle.italic,
                          color: mutedText,
                        ),
                      ),
                    ],
                  );
                },
              ),
              const SizedBox(height: 24),
              Semantics(
                key: const Key('btn_connect'),
                button: true,
                label: _isConnecting
                    ? l10n.connectingToGatewaySemantic
                    : (_awaitingNewVaultConfirmation
                          ? l10n.confirmAndInitializeVaultSemantic
                          : l10n.connectToGatewaySemantic),
                child: ElevatedButton(
                  style: ElevatedButton.styleFrom(
                    minimumSize: const Size(double.infinity, 48),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 12,
                    ),
                  ),
                  onPressed: (_isConnecting || _isStartingServer)
                      ? null
                      : _verifyConnection,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      _isConnecting
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : Icon(
                              _awaitingNewVaultConfirmation
                                  ? Icons.verified_user_outlined
                                  : Icons.login,
                            ),
                      const SizedBox(width: 8),
                      Flexible(
                        child: Text(
                          _awaitingNewVaultConfirmation
                              ? l10n.confirmAndInitializeVaultButton
                              : l10n.connectToGatewayButton,
                          textAlign: TextAlign.center,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (_statusMessage != null) ...[
                const SizedBox(height: 20),
                Builder(
                  builder: (statusCtx) {
                    final isDark =
                        Theme.of(statusCtx).brightness == Brightness.dark;
                    final statusFg = _isSuccess
                        ? (isDark
                              ? Colors.greenAccent.shade200
                              : Colors.green.shade900)
                        : (_isConfirmPromptBanner
                              ? (isDark
                                    ? Colors.amber.shade200
                                    : const Color(0xFF78350F))
                              : (isDark
                                    ? Colors.redAccent.shade100
                                    : Colors.red.shade900));
                    final statusBg = _isSuccess
                        ? Colors.green.withAlpha(30)
                        : (_isConfirmPromptBanner
                              ? Colors.amber.withAlpha(30)
                              : Colors.red.withAlpha(30));
                    final statusIcon = _isSuccess
                        ? Icons.check_circle
                        : (_isConfirmPromptBanner
                              ? Icons.verified_user_outlined
                              : Icons.error_outline);
                    return Semantics(
                      liveRegion: true,
                      label: l10n.gatewayConnectionStatusSemantic(
                        _statusMessage!,
                      ),
                      child: Container(
                        key: const Key('status_banner'),
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: statusBg,
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: statusFg),
                        ),
                        child: Row(
                          children: [
                            Icon(statusIcon, color: statusFg),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Text(
                                _statusMessage!,
                                style: TextStyle(
                                  color: statusFg,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    );
                  },
                ),
              ],
              if (_shouldShowDevLocalServerLauncher) ...[
                const SizedBox(height: 20),
                _buildDevLocalServerSandboxCard(context, l10n),
              ],
              const SizedBox(height: 20),
              _buildKeychainPersistenceCard(context, l10n),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildDevLocalServerSandboxCard(
    BuildContext context,
    AppLocalizations l10n,
  ) {
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final accentFg = isDark ? Colors.tealAccent.shade100 : Colors.teal.shade900;
    final trackedServer = widget.session.getSpawnedServer();

    return Card(
      key: const Key('card_dev_local_server_sandbox'),
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: accentFg.withAlpha(140)),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14.0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Semantics(
              header: true,
              child: Row(
                children: [
                  Icon(Icons.science_outlined, size: 18, color: accentFg),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.devServerSandboxSectionTitle,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.bold,
                        color: accentFg,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            Text(
              l10n.devServerSandboxNotice,
              key: const Key('notice_dev_server_sandbox'),
              style: TextStyle(
                fontSize: 12,
                color: isDark ? Colors.grey.shade300 : Colors.grey.shade800,
              ),
            ),
            const SizedBox(height: 12),
            Semantics(
              key: const Key('btn_start_local_server'),
              button: true,
              label: _isStartingServer
                  ? l10n.startingLocalServerSemantic
                  : l10n.startLocalServerSemantic,
              child: FilledButton(
                style: FilledButton.styleFrom(
                  backgroundColor: Colors.teal.shade700,
                  foregroundColor: Colors.white,
                  minimumSize: const Size(double.infinity, 48),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 12,
                  ),
                ),
                onPressed: (_isStartingServer || _isConnecting)
                    ? null
                    : _startLocalServer,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    _isStartingServer
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.rocket_launch_outlined),
                    const SizedBox(width: 8),
                    Flexible(
                      child: Text(
                        _isStartingServer
                            ? l10n.startingLocalServerButton
                            : l10n.startLocalServerButton,
                        textAlign: TextAlign.center,
                        style: const TextStyle(fontWeight: FontWeight.bold),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (trackedServer != null) ...[
              const SizedBox(height: 10),
              Semantics(
                button: true,
                label: l10n.resetLocalDevSandboxSemantic,
                child: OutlinedButton(
                  key: const Key('btn_reset_local_dev_sandbox'),
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(double.infinity, 48),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 10,
                    ),
                    foregroundColor: theme.colorScheme.error,
                  ),
                  onPressed: (_isStartingServer || _isConnecting)
                      ? null
                      : _confirmAndResetLocalDevSandbox,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.delete_sweep_outlined, size: 18),
                      const SizedBox(width: 8),
                      Flexible(
                        child: Text(
                          l10n.resetLocalDevSandboxButton,
                          textAlign: TextAlign.center,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildKeychainPersistenceCard(
    BuildContext context,
    AppLocalizations l10n,
  ) {
    final theme = Theme.of(context);
    final keychainSupported = AppPersistenceService.instance
        .isOsKeychainSupported();
    final canLockVault =
        widget.session.hasVaultKey() || _passphraseCtrl.text.trim().isNotEmpty;
    final canForgetCreds =
        canLockVault ||
        _accessKeyCtrl.text.trim().isNotEmpty ||
        _secretKeyCtrl.text.trim().isNotEmpty ||
        _rememberCredentials;

    return Card(
      key: const Key('card_keychain_persistence'),
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: theme.colorScheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14.0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              header: true,
              child: Row(
                children: [
                  Icon(
                    Icons.vpn_key_outlined,
                    size: 18,
                    color: theme.colorScheme.primary,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.credentialPersistenceSectionTitle,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            if (keychainSupported) ...[
              SwitchListTile.adaptive(
                key: const Key('switch_remember_credentials'),
                contentPadding: EdgeInsets.zero,
                title: Text(
                  l10n.rememberCredentialsTitle,
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                subtitle: Text(
                  l10n.rememberCredentialsSubtitle,
                  style: const TextStyle(fontSize: 12),
                ),
                value: _rememberCredentials,
                onChanged: (_isConnecting || _isStartingServer)
                    ? null
                    : (val) {
                        final nextVault = val ? _rememberVaultKey : false;
                        setState(() {
                          _rememberCredentials = val;
                          _rememberVaultKey = nextVault;
                        });
                        unawaited(
                          AppPersistenceService.instance.setRememberToggles(
                            rememberCredentials: val,
                            rememberVaultKey: nextVault,
                          ),
                        );
                      },
              ),
              SwitchListTile.adaptive(
                key: const Key('switch_remember_vault_key'),
                contentPadding: EdgeInsets.zero,
                title: Text(
                  l10n.rememberVaultKeyTitle,
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                subtitle: Text(
                  l10n.rememberVaultKeySubtitle,
                  style: const TextStyle(fontSize: 12),
                ),
                value: _rememberVaultKey,
                onChanged:
                    (!_rememberCredentials ||
                        _isConnecting ||
                        _isStartingServer)
                    ? null
                    : (val) {
                        setState(() {
                          _rememberVaultKey = val;
                        });
                        unawaited(
                          AppPersistenceService.instance.setRememberToggles(
                            rememberCredentials: _rememberCredentials,
                            rememberVaultKey: val,
                          ),
                        );
                      },
              ),
            ] else ...[
              Container(
                key: const Key('notice_keychain_unavailable'),
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainerHighest.withAlpha(
                    80,
                  ),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      Icons.info_outline,
                      size: 18,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        kIsWeb
                            ? l10n.webKeychainUnavailableNotice
                            : l10n.desktopKeychainUnavailableNotice,
                        style: TextStyle(
                          fontSize: 12,
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: 12),
            Wrap(
              spacing: 10,
              runSpacing: 10,
              children: [
                Semantics(
                  button: true,
                  label: l10n.lockVaultSemantic,
                  child: OutlinedButton(
                    key: const Key('btn_lock_vault'),
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(140, 48),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 10,
                      ),
                    ),
                    onPressed:
                        (!canLockVault || _isConnecting || _isStartingServer)
                        ? null
                        : _handleLockVault,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Icon(Icons.lock_clock_outlined, size: 18),
                        const SizedBox(width: 8),
                        Flexible(child: Text(l10n.lockVaultButton)),
                      ],
                    ),
                  ),
                ),
                Semantics(
                  button: true,
                  label: l10n.forgetCredentialsSemantic,
                  child: OutlinedButton(
                    key: const Key('btn_forget_credentials'),
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(160, 48),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 10,
                      ),
                      foregroundColor: theme.colorScheme.error,
                    ),
                    onPressed:
                        (!canForgetCreds || _isConnecting || _isStartingServer)
                        ? null
                        : _handleForgetCredentials,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Icon(Icons.delete_forever_outlined, size: 18),
                        const SizedBox(width: 8),
                        Flexible(child: Text(l10n.forgetCredentialsButton)),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
