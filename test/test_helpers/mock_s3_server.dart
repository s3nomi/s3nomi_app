import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';

class _MockStoredObject {
  final String key;
  final Uint8List bytes;
  final int size;
  final String dataMap;

  _MockStoredObject({
    required this.key,
    required this.bytes,
    required this.size,
    required this.dataMap,
  });
}

class _MockServerInit {
  final SendPort replyPort;
  final Uint8List defaultEnvelopeBytes;

  const _MockServerInit({
    required this.replyPort,
    required this.defaultEnvelopeBytes,
  });
}

Future<void> _mockS3ServerIsolate(_MockServerInit init) async {
  final buckets = <String, Map<String, _MockStoredObject>>{};
  final commandPort = ReceivePort();
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);

  commandPort.listen((msg) {
    if (msg is Map) {
      final cmd = msg['cmd'];
      if (cmd == 'seed') {
        final bucket = (msg['bucket'] as String? ?? 'test-bucket').trim();
        final rawKey = (msg['key'] as String? ?? '').trim();
        final key = rawKey.startsWith('/') ? rawKey.substring(1) : rawKey;
        if (key.isEmpty) return;
        final size = msg['size'] as int? ?? 0;
        final dataMap = msg['dataMap'] as String? ?? 'spooled';
        final bytes = msg['bytes'] as Uint8List? ?? Uint8List(0);
        buckets.putIfAbsent(bucket, () => {})[key] = _MockStoredObject(
          key: key,
          bytes: bytes,
          size: size,
          dataMap: dataMap,
        );
      } else if (cmd == 'reset') {
        buckets.clear();
      } else if (cmd == 'stop') {
        commandPort.close();
        server.close(force: true);
      }
    }
  });

  server.listen((HttpRequest req) async {
    try {
      final path = req.uri.path;
      final segments = req.uri.pathSegments.where((s) => s.isNotEmpty).toList();

      if (req.method == 'GET' && path == '/metrics') {
        int totalUsedBytes = 0;
        int spooledCount = 0;
        for (final bucketMap in buckets.values) {
          for (final obj in bucketMap.values) {
            totalUsedBytes += obj.size;
            if (obj.dataMap.isEmpty || obj.dataMap == 'spooled') {
              spooledCount++;
            }
          }
        }
        final spoolUsed = totalUsedBytes > 0 ? totalUsedBytes : 4096;
        final body =
            's3nomi_spool_used_bytes $spoolUsed\n'
            's3nomi_spool_max_bytes 21474836480\n'
            's3nomi_pending_uploads $spooledCount\n'
            's3nomi_tenant_used_bytes{tenant_id="test-tenant"} $totalUsedBytes\n'
            's3nomi_tenant_quota_bytes{tenant_id="test-tenant"} 107374182400\n'
            's3nomi_tenant_monthly_used_bytes{tenant_id="test-tenant"} $totalUsedBytes\n'
            's3nomi_tenant_monthly_quota_bytes{tenant_id="test-tenant"} 107374182400\n';
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType.text;
        req.response.write(body);
        await req.response.close();
        return;
      }

      final authHeader = req.headers.value('authorization') ?? '';
      if (!authHeader.startsWith('AWS4-HMAC-SHA256 Credential=') ||
          authHeader.contains('INVALID') ||
          authHeader.contains('REVOKED')) {
        req.response.statusCode = 403;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<Error><Code>InvalidAccessKeyId</Code>'
          '<Message>The AWS Access Key Id you provided does not exist in our records.</Message></Error>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && segments.isEmpty) {
        final sb = StringBuffer('<ListAllMyBucketsResult><Buckets>');
        for (final b in buckets.keys) {
          sb.write('<Bucket><Name>${_xmlEscape(b)}</Name></Bucket>');
        }
        sb.write('</Buckets></ListAllMyBucketsResult>');
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(sb.toString());
        await req.response.close();
        return;
      }

      if (req.method == 'GET' &&
          segments.length >= 3 &&
          segments[0] == '_s3nomi' &&
          segments[1] == 'manifest') {
        final bucket = Uri.decodeComponent(segments[2]);
        final bucketMap = buckets[bucket];
        if (bucketMap == null) {
          req.response.statusCode = 404;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<Error><Code>NoSuchBucket</Code>'
            '<Message>The specified bucket does not exist</Message></Error>',
          );
          await req.response.close();
          return;
        }
        final list = bucketMap.values
            .map((o) {
              final rawDm = (o.dataMap.isEmpty || o.dataMap == 'spooled')
                  ? ''
                  : (o.dataMap.startsWith('autonomi://')
                      ? o.dataMap.substring('autonomi://'.length)
                      : o.dataMap);
              return {
                'key': o.key,
                'size': o.size,
                'etag': '"etag-${o.key.hashCode.abs()}"',
                'datamap': rawDm,
                'batch_offset': 0,
                'file_length': o.size,
              };
            })
            .toList();
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType.json;
        req.response.write(jsonEncode(list));
        await req.response.close();
        return;
      }

      if (segments.isEmpty) {
        req.response.statusCode = 404;
        await req.response.close();
        return;
      }

      final bucket = Uri.decodeComponent(segments.first);
      final rawKey = segments.skip(1).map(Uri.decodeComponent).join('/');
      final key = (rawKey.isNotEmpty && path.endsWith('/'))
          ? '$rawKey/'
          : rawKey;

      // s3nomi does not implement CreateBucket (PUT /{bucket}) or DeleteBucket (DELETE /{bucket})
      if ((req.method == 'PUT' || req.method == 'DELETE') && key.isEmpty) {
        req.response.statusCode = 501;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<Error><Code>NotImplemented</Code>'
          '<Message>Bucket operations are not implemented; buckets are provisioned lazily on PutObject</Message></Error>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && segments.length == 1) {
        final bucketMap = buckets[bucket];
        if (bucketMap == null) {
          req.response.statusCode = 404;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<Error><Code>NoSuchBucket</Code>'
            '<Message>The specified bucket does not exist</Message></Error>',
          );
          await req.response.close();
          return;
        }
        final prefix = req.uri.queryParameters['prefix'] ?? '';
        final objs = bucketMap.values;
        final sb = StringBuffer(
          '<ListBucketResult><Name>${_xmlEscape(bucket)}</Name><IsTruncated>false</IsTruncated>',
        );
        for (final o in objs) {
          if (prefix.isEmpty || o.key.startsWith(prefix)) {
            sb.write(
              '<Contents>'
              '<Key>${_xmlEscape(o.key)}</Key>'
              '<Size>${o.size}</Size>'
              '<ETag>"etag-${o.key.hashCode.abs()}"</ETag>'
              '</Contents>',
            );
          }
        }
        sb.write('</ListBucketResult>');
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(sb.toString());
        await req.response.close();
        return;
      }

      if (req.method == 'PUT' && key.isNotEmpty) {
        final builder = BytesBuilder(copy: false);
        await for (final chunk in req) {
          builder.add(chunk);
        }
        final bodyBytes = builder.takeBytes();
        final isSync = req.headers.value('x-s3nomi-sync') == 'true' ||
            req.headers.value('x-amz-meta-sync') == 'true' ||
            req.uri.queryParameters['sync'] == 'true';
        final dataMap = isSync
            ? 'autonomi://{"bucket":"$bucket","key":"$key"}'
            : 'spooled';
        buckets.putIfAbsent(bucket, () => {})[key] = _MockStoredObject(
          key: key,
          bytes: bodyBytes,
          size: bodyBytes.length,
          dataMap: dataMap,
        );
        req.response.statusCode = 200;
        req.response.headers.set('etag', '"etag-${key.hashCode.abs()}"');
        if (isSync) {
          req.response.headers.set('x-amz-meta-datamap', dataMap);
        }
        req.response.headers.set(
          'x-amz-meta-file-length',
          '${bodyBytes.length}',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'HEAD' && key.isNotEmpty) {
        final obj = buckets[bucket]?[key];
        if (obj == null) {
          req.response.statusCode = 404;
          await req.response.close();
          return;
        }
        req.response.statusCode = 200;
        req.response.headers.set('etag', '"etag-${key.hashCode.abs()}"');
        if (obj.dataMap.isNotEmpty && obj.dataMap != 'spooled') {
          req.response.headers.set('x-amz-meta-datamap', obj.dataMap);
        }
        req.response.headers.set('x-amz-meta-file-length', '${obj.size}');
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && key.isNotEmpty) {
        final obj = buckets[bucket]?[key];
        if (obj == null) {
          req.response.statusCode = 404;
          await req.response.close();
          return;
        }
        final payloadBytes = obj.bytes.isNotEmpty
            ? obj.bytes
            : init.defaultEnvelopeBytes;
        req.response.statusCode = 200;
        req.response.contentLength = payloadBytes.length;
        req.response.add(payloadBytes);
        await req.response.close();
        return;
      }

      if (req.method == 'DELETE') {
        final bucketMap = buckets[bucket];
        if (bucketMap != null) {
          bucketMap.remove(key);
          if (bucketMap.isEmpty) {
            buckets.remove(bucket);
          }
        }
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

      req.response.statusCode = 200;
      await req.response.close();
    } catch (_) {
      try {
        req.response.statusCode = 500;
        await req.response.close();
      } catch (_) {}
    }
  });

  init.replyPort.send([server.port, commandPort.sendPort]);
}

String _xmlEscape(String input) {
  return input
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&apos;');
}

/// Lightweight Isolate-backed mock S3nomi gateway for unit and widget tests.
/// Because the HTTP server runs in its own Dart Isolate outside `FakeAsync`,
/// both synchronous (`#[frb(sync)]`) and asynchronous Rust FFI HTTP calls
/// complete without deadlocking `testWidgets`.
class MockS3Server {
  final int port;
  final SendPort _commandPort;
  final Isolate _isolate;
  final String defaultPassphrase;
  int _bucketCounter = 0;

  MockS3Server._({
    required this.port,
    required this._commandPort,
    required this._isolate,
    required this.defaultPassphrase,
  });

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3Server> start({
    String defaultPassphrase = 'TestVaultPassphrase!2026',
  }) async {
    final defaultPayload = S3NomiPayload(
      data: Uint8List.fromList(utf8.encode('Mock decrypted S3nomi object')),
    );
    defaultPayload.encryptEnvelope(passphrase: defaultPassphrase);
    final defaultEnvelopeBytes = defaultPayload.intoBytes();

    final receivePort = ReceivePort();
    final isolate = await Isolate.spawn(
      _mockS3ServerIsolate,
      _MockServerInit(
        replyPort: receivePort.sendPort,
        defaultEnvelopeBytes: defaultEnvelopeBytes,
      ),
    );
    final first = await receivePort.first as List;
    receivePort.close();
    return MockS3Server._(
      port: first[0] as int,
      commandPort: first[1] as SendPort,
      isolate: isolate,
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

  /// Adds [item] to [session] and seeds the same object key in the mock server
  /// so gateway object syncs (`ListObjectsV2`) preserve it.
  void seedObject(
    S3NomiSession session,
    ObjectMetadata item, {
    String? bucket,
  }) {
    session.addObject(item: item);
    final targetBucket = bucket ?? session.currentBucket();
    _commandPort.send({
      'cmd': 'seed',
      'bucket': targetBucket,
      'key': item.key,
      'size': item.sizeBytes.toInt(),
      'dataMap': item.dataMap,
    });
  }

  void reset() {
    _commandPort.send({'cmd': 'reset'});
  }

  Future<void> stop() async {
    _commandPort.send({'cmd': 'stop'});
    _isolate.kill(priority: Isolate.immediate);
  }
}
