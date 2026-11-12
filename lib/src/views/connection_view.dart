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

  @override
  void initState() {
    super.initState();
    final cfg = widget.session.getConfig();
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
    final activeBucket = widget.session.currentBucket();
    if (activeBucket.isNotEmpty && _bucketCtrl.text.trim() != activeBucket) {
      _bucketCtrl.text = activeBucket;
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

      setState(() {
        _isStartingServer = false;
        _endpointCtrl.text = info.endpoint;
        _tenantCtrl.text = info.tenant;
        _bucketCtrl.text = info.bucket;
        _accessKeyCtrl.text = info.accessKey;
        _secretKeyCtrl.text = info.secretKey;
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
          setState(() {
            _isSuccess = true;
            _statusMessage = status.message;
          });
          AppAccessibility.announce(context, status.message);
        }
        widget.onConnected();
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
                      style: const TextStyle(color: Colors.grey),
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
                Container(
                  key: const Key('insecure_endpoint_warning'),
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                  decoration: BoxDecoration(
                    color: Colors.amber.withAlpha(25),
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(color: Colors.amber.shade700),
                  ),
                  child: Row(
                    children: [
                      Icon(Icons.warning_amber_rounded, color: Colors.amber.shade800, size: 20),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          l10n.insecureEndpointWarning,
                          style: TextStyle(fontSize: 12, color: Colors.amber.shade900, fontWeight: FontWeight.w500),
                        ),
                      ),
                    ],
                  ),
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
                  final strength = evaluatePassphraseStrength(passphrase: _passphraseCtrl.text);
                  Color color;
                  String label;
                  switch (strength.rating) {
                    case PassphraseRating.weak:
                      color = Colors.red;
                      label = l10n.passphraseStrengthWeak;
                      break;
                    case PassphraseRating.fair:
                      color = Colors.amber.shade800;
                      label = l10n.passphraseStrengthFair;
                      break;
                    case PassphraseRating.good:
                      color = Colors.blue.shade700;
                      label = l10n.passphraseStrengthGood;
                      break;
                    case PassphraseRating.strong:
                      color = Colors.green.shade700;
                      label = l10n.passphraseStrengthStrong;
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
                              strength.feedback,
                              style: TextStyle(fontSize: 12, color: Colors.grey.shade700),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        l10n.zeroKnowledgeNotice,
                        style: TextStyle(fontSize: 11, fontStyle: FontStyle.italic, color: Colors.grey.shade600),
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
                Semantics(
                  liveRegion: true,
                  label: l10n.gatewayConnectionStatusSemantic(_statusMessage!),
                  child: Container(
                    key: const Key('status_banner'),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: _isSuccess ? Colors.green.withAlpha(30) : Colors.red.withAlpha(30),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(
                        color: _isSuccess ? Colors.green : Colors.red,
                      ),
                    ),
                    child: Row(
                      children: [
                        Icon(
                          _isSuccess ? Icons.check_circle : Icons.error_outline,
                          color: _isSuccess ? Colors.green : Colors.red,
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Text(
                            _statusMessage!,
                            style: TextStyle(
                              color: _isSuccess ? Colors.green.shade900 : Colors.red.shade900,
                              fontWeight: FontWeight.w600,
                            ),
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
      ),
    );
  }
}
