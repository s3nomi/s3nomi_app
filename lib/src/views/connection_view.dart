import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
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

  void _autofillTestCredentials() {
    final creds = ConnectionConfig.autofillTestCredentials();
    setState(() {
      _endpointCtrl.text = creds.endpoint;
      _tenantCtrl.text = creds.tenant;
      _bucketCtrl.text = creds.bucket;
      _accessKeyCtrl.text = creds.accessKey;
      _secretKeyCtrl.text = creds.secretKey;
      _passphraseCtrl.text = creds.passphrase;
    });
    widget.session.updateConfig(config: creds);
    if (mounted) {
      AppAccessibility.announce(
        context,
        'Test credentials autofilled for tenant ${creds.tenant} and bucket ${creds.bucket}',
      );
    }
  }

  Future<void> _startLocalServer() async {
    setState(() {
      _isStartingServer = true;
      _statusMessage = null;
    });
    if (mounted) {
      AppAccessibility.announce(context, 'Starting local S3nomi daemon, setting up user and vault...');
    }

    try {
      final endpointStr = _endpointCtrl.text.trim();
      final parsedUri = Uri.tryParse(endpointStr);
      final port = parsedUri != null && parsedUri.hasPort ? parsedUri.port : 8080;
      final tenant = _tenantCtrl.text.trim().isNotEmpty ? _tenantCtrl.text.trim() : 's3nomi-admin';
      final bucket = _bucketCtrl.text.trim().isNotEmpty ? _bucketCtrl.text.trim() : 'vault-primary';

      final info = await startLocalS3NomiGateway(
        port: port,
        tenant: tenant,
        bucket: bucket,
      );

      if (mounted) {
        setState(() {
          _isStartingServer = false;
          _endpointCtrl.text = info.endpoint;
          _tenantCtrl.text = info.tenant;
          _bucketCtrl.text = info.bucket;
          _accessKeyCtrl.text = info.accessKey;
          _secretKeyCtrl.text = info.secretKey;
          if (_passphraseCtrl.text.trim().isEmpty) {
            _passphraseCtrl.text = 'S3nomi#LiveVault2026!';
          }
          _statusMessage = '${info.message}. User "${info.tenant}" and vault "${info.bucket}" setup complete. Live details prepopulated.';
          _isSuccess = true;
        });
        AppAccessibility.announce(
          context,
          'User ${info.tenant} and vault ${info.bucket} set up on ${info.endpoint}. Form details prepopulated.',
        );
      }
      await _verifyConnection();
    } catch (e) {
      if (mounted) {
        setState(() {
          _isStartingServer = false;
          _isSuccess = false;
          _statusMessage = 'Failed to start local S3nomi server: $e';
        });
        AppAccessibility.announce(context, 'Failed to start local S3nomi server: $e');
      }
    }
  }

  ConnectionConfig _buildConfig() {
    final cfg = ConnectionConfig(
      endpoint: _endpointCtrl.text.trim(),
      tenant: _tenantCtrl.text.trim(),
      bucket: _bucketCtrl.text.trim(),
      accessKey: _accessKeyCtrl.text.trim(),
      secretKey: _secretKeyCtrl.text.trim(),
      passphrase: _passphraseCtrl.text.trim(),
    );
    widget.session.updateConfig(config: cfg);
    return cfg;
  }

  Future<void> _verifyConnection() async {
    final cfg = _buildConfig();
    setState(() {
      _isConnecting = true;
      _statusMessage = null;
    });

    try {
      validateEndpoint(endpoint: cfg.endpoint);
    } catch (e) {
      final err = 'Invalid endpoint configuration: $e';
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

    if (mounted) {
      AppAccessibility.announce(context, 'Connecting to S3nomi gateway at ${cfg.endpoint}...');
    }

    try {
      final client = HttpClient();
      final uri = Uri.parse('${cfg.endpoint}/metrics');
      final req = await client.getUrl(uri).timeout(const Duration(seconds: 4));
      final resp = await req.close();
      final body = await resp.transform(utf8.decoder).join();
      client.close();

      final status = parseMetricsResponse(
        statusCode: resp.statusCode,
        body: body,
      );

      if (resp.statusCode == 200 && status.isConnected) {
        if (mounted) {
          setState(() {
            _isSuccess = true;
            _statusMessage = status.message;
          });
          AppAccessibility.announce(context, status.message);
        }
        widget.onConnected();
      } else {
        final errMsg = 'Gateway error (${resp.statusCode}): ${status.message}';
        if (mounted) {
          setState(() {
            _isSuccess = false;
            _statusMessage = errMsg;
          });
          AppAccessibility.announce(context, errMsg);
        }
      }
    } catch (e) {
      final errMsg = 'Connection failed: Unable to reach gateway at ${cfg.endpoint}. Verify S3nomi daemon is running.';
      if (mounted) {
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

  void _enterOfflineSandbox() {
    final cfg = _buildConfig();
    final fallback = parseMetricsResponse(
      statusCode: 200,
      body: 's3nomi_spool_used_bytes 4096\ns3nomi_spool_max_bytes 21474836480\n',
    );
    widget.session.updateConfig(config: cfg);
    setState(() {
      _isSuccess = true;
      _statusMessage = '${fallback.message} (Offline sandbox active)';
    });
    if (mounted) {
      AppAccessibility.announce(context, 'Offline sandbox mode activated');
    }
    widget.onConnected();
  }

  @override
  Widget build(BuildContext context) {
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
                child: const Column(
                  children: [
                    Icon(
                      Icons.shield_outlined,
                      size: 64,
                      color: Colors.blueAccent,
                      semanticLabel: 'Zero-knowledge shield icon',
                    ),
                    SizedBox(height: 12),
                    Text(
                      'S3nomi Zero-Knowledge Vault',
                      textAlign: TextAlign.center,
                      style: TextStyle(fontSize: 24, fontWeight: FontWeight.bold),
                    ),
                    SizedBox(height: 8),
                    Text(
                      'Decentralized Autonomi Gateway Client & Client-Side Encryption',
                      textAlign: TextAlign.center,
                      style: TextStyle(color: Colors.grey),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 24),
              Semantics(
                label: 'S3nomi Gateway Endpoint URL input',
                textField: true,
                child: TextField(
                  key: const Key('input_endpoint'),
                  controller: _endpointCtrl,
                  textInputAction: TextInputAction.next,
                  decoration: const InputDecoration(
                    labelText: 'S3nomi Gateway Endpoint URL',
                    border: OutlineInputBorder(),
                    prefixIcon: Icon(Icons.link),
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
                          'Remote cleartext HTTP endpoint detected. Use HTTPS in production to prevent credential exposure.',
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
                      label: 'Tenant identifier input',
                      textField: true,
                      child: TextField(
                        key: const Key('input_tenant'),
                        controller: _tenantCtrl,
                        textInputAction: TextInputAction.next,
                        decoration: const InputDecoration(
                          labelText: 'Tenant ID',
                          border: OutlineInputBorder(),
                          prefixIcon: Icon(Icons.person_outline),
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Semantics(
                      label: 'Default bucket name input',
                      textField: true,
                      child: TextField(
                        key: const Key('input_bucket'),
                        controller: _bucketCtrl,
                        textInputAction: TextInputAction.next,
                        decoration: const InputDecoration(
                          labelText: 'Default Bucket',
                          border: OutlineInputBorder(),
                          prefixIcon: Icon(Icons.folder_outlined),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              Semantics(
                label: 'AWS Access Key ID input',
                textField: true,
                child: TextField(
                  key: const Key('input_access_key'),
                  controller: _accessKeyCtrl,
                  textInputAction: TextInputAction.next,
                  decoration: const InputDecoration(
                    labelText: 'AWS Access Key ID',
                    border: OutlineInputBorder(),
                    prefixIcon: Icon(Icons.key),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Semantics(
                label: 'AWS Secret Access Key input',
                textField: true,
                obscured: true,
                child: TextField(
                  key: const Key('input_secret_key'),
                  controller: _secretKeyCtrl,
                  obscureText: true,
                  textInputAction: TextInputAction.next,
                  decoration: const InputDecoration(
                    labelText: 'AWS Secret Access Key',
                    border: OutlineInputBorder(),
                    prefixIcon: Icon(Icons.lock_outline),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Semantics(
                label: 'Client-Side Master Passphrase input for zero-knowledge encryption',
                textField: true,
                obscured: true,
                child: TextField(
                  key: const Key('input_passphrase'),
                  controller: _passphraseCtrl,
                  obscureText: true,
                  textInputAction: TextInputAction.done,
                  onSubmitted: (_) => _verifyConnection(),
                  decoration: const InputDecoration(
                    labelText: 'Client-Side Master Passphrase (Zero-Knowledge)',
                    border: OutlineInputBorder(),
                    prefixIcon: Icon(Icons.security),
                    helperText: 'Used for in-memory ChaCha20-Poly1305 encryption before upload',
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
                      label = 'Weak Passphrase';
                      break;
                    case PassphraseRating.fair:
                      color = Colors.amber.shade800;
                      label = 'Fair Protection';
                      break;
                    case PassphraseRating.good:
                      color = Colors.blue.shade700;
                      label = 'Good Protection';
                      break;
                    case PassphraseRating.strong:
                      color = Colors.green.shade700;
                      label = 'Strong Zero-Knowledge Vault';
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
                        'Zero-Knowledge Notice: If lost, your vault passphrase cannot be recovered by anyone.',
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
                    ? 'Starting local S3nomi server and setting up user in progress'
                    : 'Start Local S3nomi Server, setup user and vault, and prepopulate form',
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
                        ? 'Setting Up User & Starting Server...'
                        : 'Start Local S3nomi Server (Setup User & Vault)',
                    style: const TextStyle(fontWeight: FontWeight.bold),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: Semantics(
                      key: const Key('btn_autofill'),
                      button: true,
                      label: 'Autofill test credentials for local S3nomi Devnet',
                      child: OutlinedButton.icon(
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(double.infinity, 48),
                          fixedSize: const Size.fromHeight(48),
                        ),
                        onPressed: _autofillTestCredentials,
                        icon: const Icon(Icons.auto_fix_high),
                        label: const Text('Autofill Test'),
                      ),
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Semantics(
                      key: const Key('btn_connect'),
                      button: true,
                      label: _isConnecting ? 'Connecting to gateway in progress' : 'Connect to S3nomi Gateway',
                      child: ElevatedButton.icon(
                        style: ElevatedButton.styleFrom(
                          minimumSize: const Size(double.infinity, 48),
                          fixedSize: const Size.fromHeight(48),
                        ),
                        onPressed: _isConnecting ? null : _verifyConnection,
                        icon: _isConnecting
                            ? const SizedBox(
                                width: 18,
                                height: 18,
                                child: CircularProgressIndicator(strokeWidth: 2),
                              )
                            : const Icon(Icons.login),
                        label: const Text('Connect to Gateway'),
                      ),
                    ),
                  ),
                ],
              ),
              if (_statusMessage != null) ...[
                const SizedBox(height: 20),
                Semantics(
                  liveRegion: true,
                  label: 'Gateway connection status: $_statusMessage',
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
                if (!_isSuccess) ...[
                  const SizedBox(height: 16),
                  Semantics(
                    button: true,
                    label: 'Launch offline sandbox test mode without live gateway',
                    child: ElevatedButton.icon(
                      key: const Key('btn_offline_demo'),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: Colors.amber.shade800,
                        foregroundColor: Colors.white,
                        minimumSize: const Size(double.infinity, 48),
                        fixedSize: const Size.fromHeight(48),
                      ),
                      onPressed: _enterOfflineSandbox,
                      icon: const Icon(Icons.cloud_off),
                      label: const Text('Continue in Offline Sandbox Mode'),
                    ),
                  ),
                ],
              ],
            ],
          ),
        ),
      ),
    );
  }
}
