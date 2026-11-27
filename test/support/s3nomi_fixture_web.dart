import 'dart:async';

import 'package:s3nomi_app/src/utils/platform_io.dart';

import 'web_test_control_client.dart';

class WebDirectoryRef {
  final String path;
  const WebDirectoryRef(this.path);
}

class S3nomiCredentials {
  final String accessKey;
  final String secretKey;
  final String endpoint;
  final String bucket;
  final String tenant;

  const S3nomiCredentials({
    required this.accessKey,
    required this.secretKey,
    required this.endpoint,
    required this.bucket,
    required this.tenant,
  });
}

class S3nomiTestFixture {
  final int port;
  final String tenant;
  final String bucket;
  String? metricsToken;
  late final WebDirectoryRef runDir;
  S3nomiCredentials? _credentials;
  int _onboardSeq = 0;
  bool _started = false;
  final List<Map<String, Object?>> _preStartOnboards = <Map<String, Object?>>[];

  S3nomiCredentials get credentials => _credentials!;

  S3nomiTestFixture({
    required this.port,
    this.tenant = 'test-tenant',
    this.bucket = 'test-bucket',
    this.metricsToken,
  }) {
    runDir = WebDirectoryRef('/tmp/s3nomi_fixture_$port');
  }

  static Future<int> findAvailablePort() async => 39300;

  static String? findBinary(String name) => null;

  static String? get liveDaemonSkipReason => null;

  Future<void> triggerImmediateBatchFlush() async {}

  Future<S3nomiCredentials> onboardTenant(
    String tenantName,
    String bucketName, {
    int quotaGb = 10,
    String? metricsToken,
  }) async {
    if (metricsToken != null) {
      this.metricsToken = metricsToken.isEmpty ? null : metricsToken;
    }
    createLocalDirectorySync('${runDir.path}/s3nomi.db');
    _onboardSeq++;
    final accessKey = 'AKIA_ONBOARD_${_onboardSeq}_S3NOMI';
    final secretKey = 'SECRET_ONBOARD_${_onboardSeq}_KEY_S3NOMI';
    final payload = <String, Object?>{
      'tenant': tenantName,
      'bucket': bucketName,
      'quotaGb': quotaGb,
      'accessKey': accessKey,
      'secretKey': secretKey,
      'metricsToken': ?metricsToken,
    };
    if (_started) {
      WebTestControlClient.sendPortCommand(port, 'onboard_tenant', payload);
    } else {
      _preStartOnboards.add(payload);
    }
    return S3nomiCredentials(
      accessKey: accessKey,
      secretKey: secretKey,
      endpoint: 'http://127.0.0.1:$port',
      bucket: bucketName,
      tenant: tenantName,
    );
  }

  Future<void> start() async {
    createLocalDirectorySync('${runDir.path}/s3nomi.db');
    await WebTestControlClient.waitForPortReady(port);
    WebTestControlClient.sendPortCommand(
      port,
      'init_fixture',
      <String, Object?>{
        'bucket': bucket,
        'tenant': tenant,
        'accessKey': 'AKIA_FIXTURE_S3NOMI',
        'secretKey': 'SECRET_FIXTURE_KEY_S3NOMI',
        'metricsToken': ?metricsToken,
      },
    );
    for (final pending in _preStartOnboards) {
      WebTestControlClient.sendPortCommand(port, 'onboard_tenant', pending);
    }
    _preStartOnboards.clear();
    _started = true;
    _credentials = S3nomiCredentials(
      accessKey: 'AKIA_FIXTURE_S3NOMI',
      secretKey: 'SECRET_FIXTURE_KEY_S3NOMI',
      endpoint: 'http://127.0.0.1:$port',
      bucket: bucket,
      tenant: tenant,
    );
  }

  Future<void> stop() async {
    _started = false;
    _preStartOnboards.clear();
    WebTestControlClient.sendPortCommand(port, 'reset');
    deleteLocalDirectorySync(runDir.path);
  }
}
