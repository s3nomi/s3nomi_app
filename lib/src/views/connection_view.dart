import 'package:flutter/material.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';

class ConnectionView extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onConnected;

  const ConnectionView({
    super.key,
    required this.session,
    required this.onConnected,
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

  bool _isConnecting = false;
  bool _isStartingServer = false;
  String? _statusMessage;
  bool _isSuccess = false;
  String _lastSyncedBucket = '';

  @override
  void initState() {
    super.initState();
    final cfg = widget.session.getConfig();
    _lastSyncedBucket = cfg.bucket.isNotEmpty ? cfg.bucket : widget.session.currentBucket();
    _endpointCtrl = TextEditingController(text: cfg.endpoint);
    _tenantCtrl = TextEditingController(text: cfg.tenant);
    _bucketCtrl = TextEditingController(text: cfg.bucket);
    _accessKeyCtrl = TextEditingController(text: cfg.accessKey);
    _secretKeyCtrl = TextEditingController(text: cfg.secretKey);
    _passphraseCtrl = TextEditingController(text: cfg.passphrase);
    _endpointCtrl.addListener(_onFieldChanged);
    _passphraseCtrl.addListener(_onFieldChanged);
  }

  @override
  void didUpdateWidget(ConnectionView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.session != oldWidget.session) {
      final cfg = widget.session.getConfig();
      _lastSyncedBucket = cfg.bucket.isNotEmpty ? cfg.bucket : widget.session.currentBucket();
      _endpointCtrl.text = cfg.endpoint;
      _tenantCtrl.text = cfg.tenant;
      _bucketCtrl.text = _lastSyncedBucket;
      _accessKeyCtrl.text = cfg.accessKey;
      _secretKeyCtrl.text = cfg.secretKey;
      _passphraseCtrl.text = cfg.passphrase;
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
    if (mounted) {
      setState(() {});
    }
  }

  @override
  void dispose() {
    _endpointCtrl.removeListener(_onFieldChanged);
    _passphraseCtrl.removeListener(_onFieldChanged);
    _endpointCtrl.dispose();
    _tenantCtrl.dispose();
    _bucketCtrl.dispose();
    _accessKeyCtrl.dispose();
    _secretKeyCtrl.dispose();
    _passphraseCtrl.dispose();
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
      final port = parsedUri != null && parsedUri.hasPort ? parsedUri.port : 8080;
      final tenant = _tenantCtrl.text.trim().isNotEmpty ? _tenantCtrl.text.trim() : 's3nomi-admin';
      final bucket = _bucketCtrl.text.trim().isNotEmpty ? _bucketCtrl.text.trim() : 'vault-primary';

      if (tenant.isEmpty ||
          tenant.length > 63 ||
          tenant.startsWith('-') ||
          tenant == '.' ||
          tenant.contains('..') ||
          tenant == '__batch__' ||
          tenant == '__system__' ||
          tenant == '__autonomi_batch__' ||
          !RegExp(r'^[a-zA-Z0-9._-]+$').hasMatch(tenant)) {
        throw ArgumentError(
          'Invalid tenant name: must contain only alphanumeric characters, hyphens, underscores, or dots',
        );
      }
      validateBucketName(name: bucket);

      final prevServer = widget.session.getSpawnedServer();
      if (prevServer != null) {
        if (prevServer.port != port) {
          widget.session.shutdownAndCleanupServer();
        } else if ((prevServer.tenant != tenant || prevServer.bucket != bucket) &&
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
        widget.session.setSpawnedServer(server: null);
      }
      if (mounted) {
        final err = context.l10n.startLocalServerFailed('$e');
        setState(() {
          _isStartingServer = false;
          _isSuccess = false;
          _statusMessage = err;
        });
        AppAccessibility.announce(context, err);
      }
    }
  }

  ConnectionConfig _buildConfig({bool persistToSession = true}) {
    final cfg = ConnectionConfig(
      endpoint: _endpointCtrl.text.trim(),
      tenant: _tenantCtrl.text.trim(),
      bucket: _bucketCtrl.text.trim(),
      accessKey: _accessKeyCtrl.text.trim(),
      secretKey: _secretKeyCtrl.text.trim(),
      passphrase: _passphraseCtrl.text.trim(),
    );
    if (persistToSession) {
      _lastSyncedBucket = cfg.bucket;
      widget.session.updateConfig(config: cfg);
    }
    return cfg;
  }

  Future<void> _verifyConnection() async {
    if (_isConnecting || _isStartingServer) return;
    final l10n = context.l10n;
    final cfg = _buildConfig(persistToSession: false);
    setState(() {
      _isConnecting = true;
      _statusMessage = null;
    });

    try {
      validateEndpoint(endpoint: cfg.endpoint);
    } catch (e) {
      final err = l10n.invalidEndpointConfig('$e');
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

    if (cfg.bucket.isNotEmpty) {
      try {
        validateBucketName(name: cfg.bucket);
      } catch (e) {
        final err = l10n.invalidBucketConfig('$e');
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

    final prevCfg = widget.session.getConfig();
    final endpointChanged = cfg.endpoint.replaceAll(RegExp(r'/+$'), '') !=
        prevCfg.endpoint.trim().replaceAll(RegExp(r'/+$'), '');
    final tenantChanged = cfg.tenant != prevCfg.tenant.trim();
    final accessKeyChanged = cfg.accessKey != prevCfg.accessKey.trim();
    final secretKeyChanged = cfg.secretKey != prevCfg.secretKey.trim();
    final credsOrTenantChanged =
        endpointChanged || tenantChanged || accessKeyChanged || secretKeyChanged;
    final canPreservePrederivedKey = widget.session.hasVaultKey() &&
        prevCfg.passphrase.trim().isEmpty &&
        !credsOrTenantChanged;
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

    widget.session.updateConfig(config: cfg);

    if (mounted) {
      AppAccessibility.announce(
        context,
        l10n.connectingToGatewayAnnouncement(cfg.endpoint),
      );
    }

    try {
      final status = await widget.session.verifyAndConnect();

      if (status.isConnected) {
        if (mounted) {
          final activeBucket = widget.session.currentBucket();
          if (activeBucket.isNotEmpty && _bucketCtrl.text.trim() != activeBucket) {
            _bucketCtrl.text = activeBucket;
          }
          final activeTenant = widget.session.getConfig().tenant.trim();
          if (activeTenant.isNotEmpty && _tenantCtrl.text.trim() != activeTenant) {
            _tenantCtrl.text = activeTenant;
          }
          setState(() {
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
            _statusMessage = errMsg;
          });
          AppAccessibility.announce(context, errMsg);
        }
      }
    } catch (e) {
      if (mounted) {
        final errMsg = context.l10n.connectionFailedStatus('$e');
        setState(() {
          _isSuccess = false;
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
                      style: const TextStyle(fontSize: 24, fontWeight: FontWeight.bold),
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
              if (!isEndpointSecure(endpoint: _endpointCtrl.text) && _endpointCtrl.text.isNotEmpty) ...[
                const SizedBox(height: 8),
                Builder(
                  builder: (warnCtx) {
                    final isDark = Theme.of(warnCtx).brightness == Brightness.dark;
                    final warnFg = isDark ? Colors.amber.shade200 : Colors.amber.shade900;
                    return Container(
                      key: const Key('insecure_endpoint_warning'),
                      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                      decoration: BoxDecoration(
                        color: Colors.amber.withAlpha(25),
                        borderRadius: BorderRadius.circular(6),
                        border: Border.all(color: warnFg),
                      ),
                      child: Row(
                        children: [
                          Icon(Icons.warning_amber_rounded, color: warnFg, size: 20),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              l10n.insecureEndpointWarning,
                              style: TextStyle(fontSize: 12, color: warnFg, fontWeight: FontWeight.w500),
                            ),
                          ),
                        ],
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
              Semantics(
                label: l10n.awsSecretKeySemantic,
                textField: true,
                obscured: true,
                child: TextField(
                  key: const Key('input_secret_key'),
                  controller: _secretKeyCtrl,
                  obscureText: true,
                  textInputAction: TextInputAction.next,
                  decoration: InputDecoration(
                    labelText: l10n.awsSecretKeyLabel,
                    border: const OutlineInputBorder(),
                    prefixIcon: const Icon(Icons.lock_outline),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Semantics(
                label: l10n.masterPassphraseSemantic,
                textField: true,
                obscured: true,
                child: TextField(
                  key: const Key('input_passphrase'),
                  controller: _passphraseCtrl,
                  obscureText: true,
                  textInputAction: TextInputAction.done,
                  onSubmitted: (_) => _verifyConnection(),
                  decoration: InputDecoration(
                    labelText: l10n.masterPassphraseLabel,
                    border: const OutlineInputBorder(),
                    prefixIcon: const Icon(Icons.security),
                    helperText: l10n.masterPassphraseHelper,
                  ),
                ),
              ),
              const SizedBox(height: 8),
              Builder(
                builder: (context) {
                  final isDark = Theme.of(context).brightness == Brightness.dark;
                  final mutedText = isDark ? Colors.grey.shade300 : Colors.grey.shade800;
                  final strength = evaluatePassphraseStrength(passphrase: _passphraseCtrl.text);
                  Color color;
                  String label;
                  String localizedFeedback;
                  switch (strength.rating) {
                    case PassphraseRating.weak:
                      color = isDark ? Colors.redAccent.shade100 : Colors.red.shade900;
                      label = l10n.passphraseStrengthWeak;
                      localizedFeedback = _passphraseCtrl.text.trim().isEmpty
                          ? l10n.passphraseFeedbackEmpty
                          : l10n.passphraseFeedbackWeak;
                      break;
                    case PassphraseRating.fair:
                      color = isDark ? Colors.amber.shade200 : Colors.amber.shade900;
                      label = l10n.passphraseStrengthFair;
                      localizedFeedback = l10n.passphraseFeedbackFair;
                      break;
                    case PassphraseRating.good:
                      color = isDark ? Colors.lightBlueAccent.shade100 : Colors.blue.shade900;
                      label = l10n.passphraseStrengthGood;
                      localizedFeedback = l10n.passphraseFeedbackGood;
                      break;
                    case PassphraseRating.strong:
                      color = isDark ? Colors.greenAccent.shade200 : Colors.green.shade900;
                      label = l10n.passphraseStrengthStrong;
                      localizedFeedback = l10n.passphraseFeedbackStrong;
                      break;
                  }
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Container(
                            key: const Key('passphrase_strength_badge'),
                            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                            decoration: BoxDecoration(
                              color: color.withAlpha(30),
                              borderRadius: BorderRadius.circular(4),
                              border: Border.all(color: color),
                            ),
                            child: Text(
                              label,
                              style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: color),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              localizedFeedback,
                              style: TextStyle(fontSize: 12, color: mutedText),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        l10n.zeroKnowledgeNotice,
                        style: TextStyle(fontSize: 11, fontStyle: FontStyle.italic, color: mutedText),
                      ),
                    ],
                  );
                },
              ),
              const SizedBox(height: 24),
              Semantics(
                key: const Key('btn_start_local_server'),
                button: true,
                label: _isStartingServer
                    ? l10n.startingLocalServerSemantic
                    : l10n.startLocalServerSemantic,
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: Colors.teal.shade700,
                    foregroundColor: Colors.white,
                    minimumSize: const Size(double.infinity, 48),
                    fixedSize: const Size.fromHeight(48),
                  ),
                  onPressed: (_isStartingServer || _isConnecting) ? null : _startLocalServer,
                  icon: _isStartingServer
                      ? const SizedBox(
                          width: 18,
                          height: 18,
                          child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                        )
                      : const Icon(Icons.rocket_launch_outlined),
                  label: Text(
                    _isStartingServer
                        ? l10n.startingLocalServerButton
                        : l10n.startLocalServerButton,
                    style: const TextStyle(fontWeight: FontWeight.bold),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Semantics(
                key: const Key('btn_connect'),
                button: true,
                label: _isConnecting
                    ? l10n.connectingToGatewaySemantic
                    : l10n.connectToGatewaySemantic,
                child: ElevatedButton.icon(
                  style: ElevatedButton.styleFrom(
                    minimumSize: const Size(double.infinity, 48),
                    fixedSize: const Size.fromHeight(48),
                  ),
                  onPressed: (_isConnecting || _isStartingServer) ? null : _verifyConnection,
                  icon: _isConnecting
                      ? const SizedBox(
                          width: 18,
                          height: 18,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.login),
                  label: Text(l10n.connectToGatewayButton),
                ),
              ),
              if (_statusMessage != null) ...[
                const SizedBox(height: 20),
                Builder(
                  builder: (statusCtx) {
                    final isDark = Theme.of(statusCtx).brightness == Brightness.dark;
                    final statusFg = _isSuccess
                        ? (isDark ? Colors.greenAccent.shade200 : Colors.green.shade900)
                        : (isDark ? Colors.redAccent.shade100 : Colors.red.shade900);
                    return Semantics(
                      liveRegion: true,
                      label: l10n.gatewayConnectionStatusSemantic(_statusMessage!),
                      child: Container(
                        key: const Key('status_banner'),
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: _isSuccess ? Colors.green.withAlpha(30) : Colors.red.withAlpha(30),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(
                            color: statusFg,
                          ),
                        ),
                        child: Row(
                          children: [
                            Icon(
                              _isSuccess ? Icons.check_circle : Icons.error_outline,
                              color: statusFg,
                            ),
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
            ],
          ),
        ),
      ),
    );
  }
}
