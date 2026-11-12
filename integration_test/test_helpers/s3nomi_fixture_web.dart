import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';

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

  Future<void> start() async {
    try {
      validateEndpoint(endpoint: 'wasm-ctl://reset');
    } catch (_) {}
    createLocalDirectorySync('${runDir.path}/s3nomi.db');
    _credentials = S3nomiCredentials(
      accessKey: 'AKIA_FIXTURE_S3NOMI',
      secretKey: 'SECRET_FIXTURE_KEY_S3NOMI',
      endpoint: 'http://127.0.0.1:$port',
      bucket: bucket,
      tenant: tenant,
    );
  }

  Future<void> stop() async {
    try {
      validateEndpoint(endpoint: 'wasm-ctl://reset');
    } catch (_) {}
  }
}
