import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'walkthrough_gateway.dart';

Future<WalkthroughGatewayHandle> startWalkthroughGateway({
  required S3NomiSession session,
}) async {
  final gateway = await _LoopbackS3Gateway.start();
  return WalkthroughGatewayHandle(
    endpoint: gateway.endpoint,
    stop: gateway.stop,
  );
}

String _xmlEscape(String input) {
  return input
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&apos;');
}

class _StoredObj {
  final String key;
  final List<int> bytes;
  final String dataMap;

  _StoredObj({
    required this.key,
    required this.bytes,
    required this.dataMap,
  });
}

class _LoopbackS3Gateway {
  final HttpServer _server;
  final Map<String, Map<String, _StoredObj>> _buckets = {
    'zero-knowledge-vault': {},
  };

  _LoopbackS3Gateway(this._server);

  String get endpoint => 'http://127.0.0.1:${_server.port}';

  static Future<_LoopbackS3Gateway> start() async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final gateway = _LoopbackS3Gateway(server);
    server.listen(gateway._handleRequest);
    return gateway;
  }

  Future<void> stop() async {
    await _server.close(force: true);
  }

  Future<void> _handleRequest(HttpRequest req) async {
    try {
      final path = req.uri.path;
      final segments = req.uri.pathSegments.where((s) => s.isNotEmpty).toList();

      if (req.method == 'GET' && path == '/metrics') {
        int usedBytes = 0;
        for (final b in _buckets.values) {
          for (final o in b.values) {
            usedBytes += o.bytes.length;
          }
        }
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType.text;
        req.response.write(
          's3nomi_spool_used_bytes ${usedBytes + 4096}\n'
          's3nomi_spool_max_bytes 21474836480\n'
          's3nomi_pending_uploads 0\n'
          's3nomi_tenant_used_bytes{tenant_id="autonomi-enterprise"} ${usedBytes + 1048576}\n'
          's3nomi_tenant_quota_bytes{tenant_id="autonomi-enterprise"} 107374182400\n'
          's3nomi_tenant_monthly_used_bytes{tenant_id="autonomi-enterprise"} ${usedBytes + 1048576}\n'
          's3nomi_tenant_monthly_quota_bytes{tenant_id="autonomi-enterprise"} 107374182400\n',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && segments.isEmpty) {
        final sb = StringBuffer('<ListAllMyBucketsResult><Buckets>');
        for (final name in _buckets.keys) {
          sb.write('<Bucket><Name>${_xmlEscape(name)}</Name></Bucket>');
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
        final map = _buckets[bucket];
        if (map == null) {
          req.response.statusCode = 404;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Error><Code>NoSuchBucket</Code>'
            '<Message>The specified bucket does not exist</Message>'
            '<BucketName>${_xmlEscape(bucket)}</BucketName></Error>',
          );
          await req.response.close();
          return;
        }
        final list = map.values
            .map(
              (o) => {
                'key': o.key,
                'size': o.bytes.length,
                'etag': '"etag-${o.key.hashCode.abs()}"',
                'datamap': o.dataMap.startsWith('autonomi://')
                    ? o.dataMap.substring('autonomi://'.length)
                    : o.dataMap,
                'batch_offset': 0,
                'file_length': o.bytes.length,
              },
            )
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

      final bucket = Uri.decodeComponent(segments[0]);
      final rawObjectKey = segments.length > 1
          ? segments.sublist(1).map(Uri.decodeComponent).join('/')
          : '';
      final objectKey = (rawObjectKey.isNotEmpty && path.endsWith('/'))
          ? '$rawObjectKey/'
          : rawObjectKey;

      if ((req.method == 'PUT' || req.method == 'DELETE') && objectKey.isEmpty) {
        req.response.statusCode = 501;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<?xml version="1.0" encoding="UTF-8"?>'
          '<Error><Code>NotImplemented</Code>'
          '<Message>Bucket-level ${req.method} is not supported; buckets are provisioned lazily via object operations.</Message></Error>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && objectKey.isEmpty) {
        final map = _buckets[bucket];
        if (map == null) {
          req.response.statusCode = 404;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Error><Code>NoSuchBucket</Code>'
            '<Message>The specified bucket does not exist</Message>'
            '<BucketName>${_xmlEscape(bucket)}</BucketName></Error>',
          );
          await req.response.close();
          return;
        }
        final prefix = req.uri.queryParameters['prefix'] ?? '';
        final sb = StringBuffer('<ListBucketResult><IsTruncated>false</IsTruncated>');
        for (final o in map.values) {
          if (prefix.isEmpty || o.key.startsWith(prefix)) {
            sb.write(
              '<Contents><Key>${_xmlEscape(o.key)}</Key><Size>${o.bytes.length}</Size><ETag>"etag-${o.key.hashCode.abs()}"</ETag></Contents>',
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

      if (req.method == 'PUT' && objectKey.isNotEmpty) {
        final body = await req.fold<List<int>>(<int>[], (acc, chunk) => acc..addAll(chunk));
        final dm = 'autonomi://${jsonEncode({
          'chunks': ['8f9d2a7b4c1e6f03a5d8e2b9c4f1a0e7d6c5b4a39281706f5e4d3c2b1a09f8e7'],
          'bucket': bucket,
          'key': objectKey,
        })}';
        final isSync = req.headers.value('x-s3nomi-sync')?.toLowerCase() == 'true' ||
            req.uri.queryParameters['sync'] == 'true';
        _buckets.putIfAbsent(bucket, () => {})[objectKey] = _StoredObj(
          key: objectKey,
          bytes: body,
          dataMap: dm,
        );
        req.response.headers.set('etag', '"etag-${objectKey.hashCode.abs()}"');
        req.response.headers.set('x-amz-meta-datamap', isSync ? dm : 'spooled');
        req.response.headers.set('x-amz-meta-batch-offset', '0');
        req.response.headers.set('x-amz-meta-file-length', '${body.length}');
        req.response.statusCode = 200;
        await req.response.close();
        return;
      }

      if ((req.method == 'GET' || req.method == 'HEAD') && objectKey.isNotEmpty) {
        final obj = _buckets[bucket]?[objectKey];
        if (obj == null) {
          req.response.statusCode = 404;
          await req.response.close();
          return;
        }
        final objEtag = 'etag-${objectKey.hashCode.abs()}';
        final ifMatch = req.headers.value('if-match')?.trim().replaceAll('"', '');
        if (ifMatch != null && ifMatch.isNotEmpty && ifMatch != objEtag) {
          req.response.statusCode = 412;
          await req.response.close();
          return;
        }
        req.response.headers.set('etag', '"$objEtag"');
        req.response.headers.set('accept-ranges', 'bytes');
        req.response.headers.set('x-amz-meta-datamap', obj.dataMap);
        req.response.headers.set('x-amz-meta-batch-offset', '0');
        req.response.headers.set('x-amz-meta-file-length', '${obj.bytes.length}');
        if (req.method == 'GET') {
          final rangeHdr = req.headers.value('range');
          if (rangeHdr != null && rangeHdr.startsWith('bytes=') && obj.bytes.isNotEmpty) {
            final spec = rangeHdr.substring('bytes='.length);
            final dash = spec.indexOf('-');
            if (dash > 0) {
              final start = int.tryParse(spec.substring(0, dash)) ?? 0;
              final endRaw = int.tryParse(spec.substring(dash + 1));
              if (start < obj.bytes.length) {
                final endIncl = ((endRaw ?? (obj.bytes.length - 1))
                    .clamp(start, obj.bytes.length - 1));
                final slice = obj.bytes.sublist(start, endIncl + 1);
                req.response.statusCode = 206;
                req.response.headers.set(
                  'content-range',
                  'bytes $start-$endIncl/${obj.bytes.length}',
                );
                req.response.contentLength = slice.length;
                req.response.add(slice);
                await req.response.close();
                return;
              }
            }
          }
          req.response.statusCode = 200;
          req.response.contentLength = obj.bytes.length;
          req.response.add(obj.bytes);
        } else {
          req.response.statusCode = 200;
        }
        await req.response.close();
        return;
      }

      if (req.method == 'DELETE' && objectKey.isNotEmpty) {
        final bucketMap = _buckets[bucket];
        bucketMap?.remove(objectKey);
        if (bucketMap != null && bucketMap.isEmpty) {
          _buckets.remove(bucket);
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
  }
}
