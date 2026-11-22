import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';

bool _sendControlSync(int port, String action, Map<String, Object?> payload) {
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

class MockS3Server {
  final int port;
  final String defaultPassphrase;
  int _bucketCounter = 0;
  final Map<String, String> _cachedEnvelopesByPassphrase = <String, String>{};

  MockS3Server._({
    required this.port,
    required this.defaultPassphrase,
  });

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3Server> start({
    String defaultPassphrase = 'TestVaultPassphrase!2026',
  }) async {
    const port = 39100;
    for (int i = 0; i < 50; i++) {
      if (_sendControlSync(port, 'ping', const <String, Object?>{})) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    _sendControlSync(port, 'reset', const <String, Object?>{});
    return MockS3Server._(
      port: port,
      defaultPassphrase: defaultPassphrase,
    );
  }

  void registerKey(String accessKey, String secretKey) {
    _sendControlSync(port, 'register_key', <String, Object?>{
      'accessKey': accessKey,
      'secretKey': secretKey,
    });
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
    if (!accessKey.contains('INVALID') &&
        !accessKey.contains('REVOKED') &&
        !secretKey.toLowerCase().startsWith('wrong')) {
      registerKey(accessKey, secretKey);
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

  String _envelopeBase64ForSession(S3NomiSession session) {
    final cfg = session.getConfig();
    final effectivePassphrase =
        cfg.passphrase.isNotEmpty ? cfg.passphrase : defaultPassphrase;
    final effectiveTenant =
        cfg.tenant.trim().isNotEmpty ? cfg.tenant.trim() : 'test-tenant';
    final cacheKey = '$effectiveTenant::$effectivePassphrase';
    final existing = _cachedEnvelopesByPassphrase[cacheKey];
    if (existing != null && session.hasVaultKey() && cfg.passphrase.isNotEmpty) {
      return existing;
    }
    final payload = S3NomiPayload(
      data: Uint8List.fromList(utf8.encode('Mock decrypted S3nomi object')),
    );
    try {
      if (session.hasVaultKey()) {
        session.encryptPayloadEnvelope(payload: payload);
      } else {
        final fallbackSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: endpoint,
            tenant: effectiveTenant,
            bucket: 'seed-bucket',
            accessKey: 'ak',
            secretKey: 'sk',
            passphrase: effectivePassphrase,
          ),
        );
        try {
          fallbackSession.encryptPayloadEnvelope(payload: payload);
        } finally {
          fallbackSession.dispose();
        }
      }
      final encoded = base64Encode(payload.intoBytes());
      if (cfg.passphrase.isNotEmpty) {
        _cachedEnvelopesByPassphrase[cacheKey] = encoded;
      }
      return encoded;
    } finally {
      payload.dispose();
    }
  }

  void seedObject(
    S3NomiSession session,
    ObjectMetadata item, {
    String? bucket,
    bool addToSession = true,
  }) {
    if (addToSession) {
      session.addObject(item: item, bucket: bucket);
    }
    final targetBucket = bucket ?? session.currentBucket();
    String bytesBase64 = '';
    if (!item.key.endsWith('/')) {
      try {
        bytesBase64 = _envelopeBase64ForSession(session);
      } catch (_) {}
    }
    _sendControlSync(port, 'seed', <String, Object?>{
      'bucket': targetBucket,
      'key': item.key,
      'size': item.sizeBytes.toInt(),
      'dataMap': item.dataMap,
      'bytesBase64': bytesBase64,
    });
  }

  void setPutDelayMs(int delayMs) {
    _sendControlSync(port, 'set_put_delay', <String, Object?>{
      'delayMs': delayMs,
    });
  }

  void setGatewayTenantIdentity({String? tenantHeader, String? ownerId}) {
    _sendControlSync(port, 'set_gateway_tenant', <String, Object?>{
      'tenantHeader': tenantHeader,
      'ownerId': ownerId,
    });
  }

  void reset() {
    _sendControlSync(port, 'reset', const <String, Object?>{});
  }

  Future<void> stop() async {
    reset();
  }
}
