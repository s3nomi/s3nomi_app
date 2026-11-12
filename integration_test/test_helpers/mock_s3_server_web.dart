import 'package:s3nomi_app/src/rust/api/client.dart';

class MockS3Server {
  final int port;
  final String defaultPassphrase;
  int _bucketCounter = 0;

  MockS3Server._({
    required this.port,
    required this.defaultPassphrase,
  });

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3Server> start({
    String defaultPassphrase = 'TestVaultPassphrase!2026',
  }) async {
    try {
      validateEndpoint(endpoint: 'wasm-ctl://reset');
    } catch (_) {}
    return MockS3Server._(
      port: 39100,
      defaultPassphrase: defaultPassphrase,
    );
  }

  ConnectionConfig config({
    String? bucket,
    String tenant = 'test-tenant',
    String accessKey = 'AKIA_MOCK_TEST',
    String secretKey = 'SECRET_MOCK_TEST_KEY',
    String? passphrase,
    bool reset = true,
  }) {
    if (reset) {
      this.reset();
    }
    final resolvedBucket = bucket ?? 'test-bucket-${++_bucketCounter}';
    return ConnectionConfig(
      endpoint: endpoint,
      tenant: tenant,
      bucket: resolvedBucket,
      accessKey: accessKey,
      secretKey: secretKey,
      passphrase: passphrase ?? defaultPassphrase,
    );
  }

  void seedObject(
    S3NomiSession session,
    ObjectMetadata item, {
    String? bucket,
  }) {
    session.addObject(item: item);
  }

  void reset() {
    try {
      validateEndpoint(endpoint: 'wasm-ctl://reset');
    } catch (_) {}
  }

  Future<void> stop() async {
    reset();
  }
}
