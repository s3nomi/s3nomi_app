import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'package:s3nomi_app/src/utils/platform_io.dart';

bool _sendFixtureControlSync(int port, String action, Map<String, Object?> payload) {
  try {
    final xhrCtor = globalContext.getProperty<JSAny?>('XMLHttpRequest'.toJS);
    if (xhrCtor == null || !xhrCtor.isA<JSFunction>()) return false;
    final xhr = (xhrCtor as JSFunction).callAsConstructor<JSObject>();
    final url = 'http://127.0.0.1:$port/__test_control/$action';
    xhr.callMethodVarArgs<JSAny?>(
      'open'.toJS,
      <JSAny?>['POST'.toJS, url.toJS, false.toJS],
    );
    xhr.callMethodVarArgs<JSAny?>(
      'setRequestHeader'.toJS,
      <JSAny?>['Content-Type'.toJS, 'application/json'.toJS],
    );
    xhr.callMethodVarArgs<JSAny?>(
      'send'.toJS,
      <JSAny?>[jsonEncode(payload).toJS],
    );
    final status = xhr.getProperty<JSNumber?>('status'.toJS)?.toDartInt ?? 0;
    return status == 200;
  } catch (_) {
    return false;
  }
}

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
      _sendFixtureControlSync(port, 'onboard_tenant', payload);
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
    for (int i = 0; i < 50; i++) {
      if (_sendFixtureControlSync(port, 'ping', const <String, Object?>{})) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    _sendFixtureControlSync(port, 'init_fixture', <String, Object?>{
      'bucket': bucket,
      'tenant': tenant,
      'accessKey': 'AKIA_FIXTURE_S3NOMI',
      'secretKey': 'SECRET_FIXTURE_KEY_S3NOMI',
      'metricsToken': ?metricsToken,
    });
    for (final pending in _preStartOnboards) {
      _sendFixtureControlSync(port, 'onboard_tenant', pending);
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
    _sendFixtureControlSync(port, 'reset', const <String, Object?>{});
    deleteLocalDirectorySync(runDir.path);
  }
}
