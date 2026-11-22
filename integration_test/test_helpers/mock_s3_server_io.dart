import 'dart:async' show unawaited;
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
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

enum _SigV4AuthStatus {
  valid,
  invalidAccessKeyId,
  signatureDoesNotMatch,
}

String _canonicalizeQuery(String rawQuery) {
  if (rawQuery.isEmpty) return '';
  final parts = rawQuery.split('&').where((p) => p.isNotEmpty).toList();
  parts.sort((a, b) {
    final eqA = a.indexOf('=');
    final eqB = b.indexOf('=');
    final kA = eqA >= 0 ? a.substring(0, eqA) : a;
    final kB = eqB >= 0 ? b.substring(0, eqB) : b;
    final cmp = kA.compareTo(kB);
    if (cmp != 0) return cmp;
    final vA = eqA >= 0 ? a.substring(eqA + 1) : '';
    final vB = eqB >= 0 ? b.substring(eqB + 1) : '';
    return vA.compareTo(vB);
  });
  return parts.join('&');
}

_SigV4AuthStatus _verifySigV4({
  required HttpRequest req,
  required Uint8List bodyBytes,
  required Map<String, String> credentials,
}) {
  final authHeader = req.headers.value('authorization') ?? '';
  final match = RegExp(
    r'^AWS4-HMAC-SHA256\s+Credential=([^/]+)/([^/]+)/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,\s]+),\s*Signature=([0-9a-fA-F]+)$',
  ).firstMatch(authHeader.trim());
  if (match == null) {
    return _SigV4AuthStatus.invalidAccessKeyId;
  }

  final accessKey = match.group(1)!;
  final dateStamp = match.group(2)!;
  final region = match.group(3)!;
  final service = match.group(4)!;
  final signedHeadersRaw = match.group(5)!;
  final providedSignature = match.group(6)!.toLowerCase();

  if (accessKey.contains('INVALID') || accessKey.contains('REVOKED')) {
    return _SigV4AuthStatus.invalidAccessKeyId;
  }
  final secretKey = credentials[accessKey];
  if (secretKey == null) {
    return _SigV4AuthStatus.invalidAccessKeyId;
  }

  final method = req.method.toUpperCase();
  final canonicalUri = req.uri.path.isEmpty ? '/' : req.uri.path;
  final canonicalQuery = _canonicalizeQuery(req.uri.query);

  final signedHeaderNames = signedHeadersRaw.split(';');
  final canonicalHeadersBuf = StringBuffer();
  for (final hName in signedHeaderNames) {
    final val = (req.headers.value(hName) ?? '').trim();
    canonicalHeadersBuf.write('$hName:$val\n');
  }

  final computedBodyHash = sha256.convert(bodyBytes).toString();
  final payloadHash =
      req.headers.value('x-amz-content-sha256') ?? computedBodyHash;
  if (payloadHash != 'UNSIGNED-PAYLOAD' && payloadHash != computedBodyHash) {
    return _SigV4AuthStatus.signatureDoesNotMatch;
  }

  final canonicalRequest = '$method\n'
      '$canonicalUri\n'
      '$canonicalQuery\n'
      '${canonicalHeadersBuf.toString()}\n'
      '$signedHeadersRaw\n'
      '$payloadHash';

  final canonicalRequestHash =
      sha256.convert(utf8.encode(canonicalRequest)).toString();
  final dateIso = req.headers.value('x-amz-date') ?? '';
  final credentialScope = '$dateStamp/$region/$service/aws4_request';
  final stringToSign = 'AWS4-HMAC-SHA256\n'
      '$dateIso\n'
      '$credentialScope\n'
      '$canonicalRequestHash';

  final kDate = Hmac(sha256, utf8.encode('AWS4$secretKey'))
      .convert(utf8.encode(dateStamp))
      .bytes;
  final kRegion = Hmac(sha256, kDate).convert(utf8.encode(region)).bytes;
  final kService = Hmac(sha256, kRegion).convert(utf8.encode(service)).bytes;
  final kSigning =
      Hmac(sha256, kService).convert(utf8.encode('aws4_request')).bytes;
  final expectedSignature = Hmac(sha256, kSigning)
      .convert(utf8.encode(stringToSign))
      .toString()
      .toLowerCase();

  if (providedSignature != expectedSignature) {
    return _SigV4AuthStatus.signatureDoesNotMatch;
  }
  return _SigV4AuthStatus.valid;
}

Map<String, String> _defaultMockCredentials() => <String, String>{
  'AKIA_MOCK_TEST': 'SECRET_MOCK_TEST_KEY',
  'AKIA_TEST': 'SECRET_TEST',
  'AKIA_DRIVER_TEST_KEY': 'SECRET_DRIVER_TEST_KEY_S3NOMI',
  'AKIA_FIXTURE_S3NOMI': 'SECRET_FIXTURE_KEY_S3NOMI',
  'AKIA_S3NOMI_LIVE_DRIVER': 'SECRET_S3NOMI_LIVE_DRIVER_KEY_2026',
  'AKIA_UNIT_TEST_KEY': 'SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5',
  'AKIA_UPLOAD_DIALOG': 'SECRET_UPLOAD_DIALOG',
  'AKIA_SYNC_TEST': 'SECRET_SYNC_TEST',
  'AKIA_TEST_KEY': 'SECRET_TEST_KEY',
  'AK_DRV': 'SK_DRV',
  'ak': 'sk',
  'ak-test': 'sk-test',
  'ak1': 'sk1',
  'ak2': 'sk2',
};

Future<void> _mockS3ServerIsolate(_MockServerInit init) async {
  final buckets = <String, Map<String, _MockStoredObject>>{};
  final multipartUploads = <String, Map<int, Uint8List>>{};
  final credentials = _defaultMockCredentials();
  final commandPort = ReceivePort();
  int putDelayMs = 0;
  int mpuCounter = 0;
  String? gatewayTenantHeader;
  String? gatewayOwnerId;
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);

  commandPort.listen((msg) {
    if (msg is Map) {
      final cmd = msg['cmd'];
      if (cmd == 'seed') {
        final bucket = (msg['bucket'] as String? ?? 'test-bucket').trim();
        final rawKey = msg['key'] as String? ?? '';
        final key = rawKey.replaceAll(RegExp(r'^/+'), '');
        if (key.trim().isEmpty) return;
        final size = msg['size'] as int? ?? 0;
        final dataMap = msg['dataMap'] as String? ?? 'spooled';
        final bytes = msg['bytes'] as Uint8List? ?? Uint8List(0);
        buckets.putIfAbsent(bucket, () => {})[key] = _MockStoredObject(
          key: key,
          bytes: bytes,
          size: size,
          dataMap: dataMap,
        );
      } else if (cmd == 'register_key') {
        final ak = (msg['accessKey'] as String? ?? '').trim();
        final sk = (msg['secretKey'] as String? ?? '').trim();
        if (ak.isNotEmpty && sk.isNotEmpty) {
          credentials[ak] = sk;
        }
      } else if (cmd == 'set_put_delay') {
        putDelayMs = (msg['delayMs'] as int? ?? 0).clamp(0, 10000);
      } else if (cmd == 'set_gateway_tenant') {
        final rawHdr = msg['tenantHeader'] as String?;
        final rawOwner = msg['ownerId'] as String?;
        gatewayTenantHeader =
            (rawHdr != null && rawHdr.trim().isNotEmpty) ? rawHdr.trim() : null;
        gatewayOwnerId =
            (rawOwner != null && rawOwner.trim().isNotEmpty) ? rawOwner.trim() : null;
      } else if (cmd == 'reset') {
        putDelayMs = 0;
        gatewayTenantHeader = null;
        gatewayOwnerId = null;
        buckets.clear();
        multipartUploads.clear();
        credentials
          ..clear()
          ..addAll(_defaultMockCredentials());
      } else if (cmd == 'stop') {
        commandPort.close();
        unawaited(server.close(force: true));
      }
    }
  });

  server.listen((HttpRequest req) async {
    try {
      final reqHeaders = req.headers.value('access-control-request-headers');
      final allowHeaders = (reqHeaders != null && reqHeaders.isNotEmpty)
          ? '$reqHeaders, authorization, x-amz-date, x-amz-content-sha256, x-s3nomi-sync, x-amz-meta-sync, range, if-match, content-type'
          : 'authorization, x-amz-date, x-amz-content-sha256, x-s3nomi-sync, x-amz-meta-sync, range, if-match, content-type, *';
      req.response.headers
        ..set('Access-Control-Allow-Origin', '*')
        ..set('Access-Control-Allow-Methods', 'GET, PUT, HEAD, DELETE, POST, OPTIONS')
        ..set('Access-Control-Allow-Headers', allowHeaders)
        ..set(
          'Access-Control-Expose-Headers',
          'etag, content-range, accept-ranges, x-amz-meta-datamap, x-amz-meta-batch-offset, x-amz-meta-file-length, content-length, x-amz-request-id, x-s3nomi-tenant-id, x-s3nomi-tenant-used-bytes, x-s3nomi-tenant-quota-bytes, x-s3nomi-tenant-monthly-used-bytes, x-s3nomi-tenant-monthly-quota-bytes',
        )
        ..set('Cross-Origin-Resource-Policy', 'cross-origin');
      if (req.method == 'OPTIONS') {
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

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
            's3nomi_tenant_monthly_quota_bytes{tenant_id="test-tenant"} 107374182400\n'
            's3nomi_tenant_used_bytes{tenant_id="driver-tenant"} $totalUsedBytes\n'
            's3nomi_tenant_quota_bytes{tenant_id="driver-tenant"} 107374182400\n'
            's3nomi_tenant_monthly_used_bytes{tenant_id="driver-tenant"} $totalUsedBytes\n'
            's3nomi_tenant_monthly_quota_bytes{tenant_id="driver-tenant"} 107374182400\n'
            's3nomi_tenant_used_bytes{tenant_id="shell-tenant"} $totalUsedBytes\n'
            's3nomi_tenant_quota_bytes{tenant_id="shell-tenant"} 107374182400\n'
            's3nomi_tenant_monthly_used_bytes{tenant_id="shell-tenant"} $totalUsedBytes\n'
            's3nomi_tenant_monthly_quota_bytes{tenant_id="shell-tenant"} 107374182400\n';
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType.text;
        req.response.write(body);
        await req.response.close();
        return;
      }

      final bodyBuilder = BytesBuilder(copy: false);
      await for (final chunk in req) {
        bodyBuilder.add(chunk);
      }
      final bodyBytes = bodyBuilder.takeBytes();

      final authStatus = _verifySigV4(
        req: req,
        bodyBytes: bodyBytes,
        credentials: credentials,
      );
      if (authStatus == _SigV4AuthStatus.invalidAccessKeyId) {
        req.response.statusCode = 403;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<Error><Code>InvalidAccessKeyId</Code>'
          '<Message>The AWS Access Key Id you provided does not exist in our records.</Message></Error>',
        );
        await req.response.close();
        return;
      }
      if (authStatus == _SigV4AuthStatus.signatureDoesNotMatch) {
        req.response.statusCode = 403;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<Error><Code>SignatureDoesNotMatch</Code>'
          '<Message>The request signature we calculated does not match the signature you provided.</Message></Error>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && segments.isEmpty) {
        final sb = StringBuffer('<ListAllMyBucketsResult>');
        if (gatewayOwnerId != null && gatewayOwnerId!.isNotEmpty) {
          sb.write(
            '<Owner><ID>${_xmlEscape(gatewayOwnerId!)}</ID>'
            '<DisplayName>${_xmlEscape(gatewayOwnerId!)}</DisplayName></Owner>',
          );
        }
        sb.write('<Buckets>');
        for (final b in buckets.keys) {
          sb.write('<Bucket><Name>${_xmlEscape(b)}</Name></Bucket>');
        }
        sb.write('</Buckets></ListAllMyBucketsResult>');
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        if (gatewayTenantHeader != null && gatewayTenantHeader!.isNotEmpty) {
          req.response.headers.set('x-s3nomi-tenant-id', gatewayTenantHeader!);
        }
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

      if (req.method == 'POST' && key.isNotEmpty && req.uri.queryParameters.containsKey('uploads')) {
        final uploadId = 'mpu-${++mpuCounter}';
        multipartUploads[uploadId] = <int, Uint8List>{};
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.write(
          '<InitiateMultipartUploadResult>'
          '<Bucket>${_xmlEscape(bucket)}</Bucket>'
          '<Key>${_xmlEscape(key)}</Key>'
          '<UploadId>$uploadId</UploadId>'
          '</InitiateMultipartUploadResult>',
        );
        await req.response.close();
        return;
      }

      if (req.method == 'PUT' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        if (putDelayMs > 0) {
          await Future<void>.delayed(Duration(milliseconds: putDelayMs));
        }
        final uploadId = req.uri.queryParameters['uploadId']!;
        final partNum = int.tryParse(req.uri.queryParameters['partNumber'] ?? '0') ?? 0;
        multipartUploads.putIfAbsent(uploadId, () => <int, Uint8List>{})[partNum] = bodyBytes;
        req.response.statusCode = 200;
        req.response.headers.set('etag', '"part-etag-$partNum"');
        await req.response.close();
        return;
      }

      if (req.method == 'POST' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        final uploadId = req.uri.queryParameters['uploadId']!;
        final partsMap = multipartUploads.remove(uploadId) ?? const <int, Uint8List>{};
        final sortedNums = partsMap.keys.toList()..sort();
        final assembledBuilder = BytesBuilder(copy: false);
        for (final pn in sortedNums) {
          assembledBuilder.add(partsMap[pn]!);
        }
        final assembled = assembledBuilder.takeBytes();
        final isSync = req.headers.value('x-s3nomi-sync') == 'true' ||
            req.headers.value('x-amz-meta-sync') == 'true' ||
            req.uri.queryParameters['sync'] == 'true';
        final dataMap = isSync
            ? 'autonomi://${jsonEncode({
                'chunks': ['8f9d2a7b4c1e6f03a5d8e2b9c4f1a0e7d6c5b4a39281706f5e4d3c2b1a09f8e7'],
                'bucket': bucket,
                'key': key,
              })}'
            : 'spooled';
        final etag = 'etag-${key.hashCode.abs()}-${assembled.length}';
        buckets.putIfAbsent(bucket, () => {})[key] = _MockStoredObject(
          key: key,
          bytes: assembled,
          size: assembled.length,
          dataMap: dataMap,
        );
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.headers.set('etag', '"$etag"');
        if (isSync) {
          req.response.headers.set('x-amz-meta-datamap', dataMap);
        }
        req.response.headers.set('x-amz-meta-file-length', '${assembled.length}');
        req.response.write('<CompleteMultipartUploadResult><ETag>"$etag"</ETag></CompleteMultipartUploadResult>');
        await req.response.close();
        return;
      }

      if (req.method == 'DELETE' &&
          key.isNotEmpty &&
          req.uri.queryParameters.containsKey('uploadId')) {
        multipartUploads.remove(req.uri.queryParameters['uploadId']);
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

      if (req.method == 'PUT' && key.isNotEmpty) {
        if (putDelayMs > 0) {
          await Future<void>.delayed(Duration(milliseconds: putDelayMs));
        }
        final isSync = req.headers.value('x-s3nomi-sync') == 'true' ||
            req.headers.value('x-amz-meta-sync') == 'true' ||
            req.uri.queryParameters['sync'] == 'true';
        final dataMap = isSync
            ? 'autonomi://${jsonEncode({
                'chunks': ['8f9d2a7b4c1e6f03a5d8e2b9c4f1a0e7d6c5b4a39281706f5e4d3c2b1a09f8e7'],
                'bucket': bucket,
                'key': key,
              })}'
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
        req.response.headers.set('accept-ranges', 'bytes');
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
        final objEtag = 'etag-${key.hashCode.abs()}';
        final ifMatch = req.headers.value('if-match')?.trim().replaceAll('"', '');
        if (ifMatch != null && ifMatch.isNotEmpty && ifMatch != objEtag) {
          req.response.statusCode = 412;
          await req.response.close();
          return;
        }
        req.response.headers.set('etag', '"$objEtag"');
        req.response.headers.set('accept-ranges', 'bytes');
        final rangeHdr = req.headers.value('range');
        if (rangeHdr != null && rangeHdr.startsWith('bytes=') && payloadBytes.isNotEmpty) {
          final spec = rangeHdr.substring('bytes='.length);
          final dash = spec.indexOf('-');
          if (dash > 0) {
            final start = int.tryParse(spec.substring(0, dash)) ?? 0;
            final endRaw = int.tryParse(spec.substring(dash + 1));
            if (start < payloadBytes.length) {
              final endIncl = ((endRaw ?? (payloadBytes.length - 1))
                  .clamp(start, payloadBytes.length - 1));
              final slice = payloadBytes.sublist(start, endIncl + 1);
              req.response.statusCode = 206;
              req.response.headers.set(
                'content-range',
                'bytes $start-$endIncl/${payloadBytes.length}',
              );
              req.response.contentLength = slice.length;
              req.response.add(slice);
              await req.response.close();
              return;
            }
          }
        }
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
    final Uint8List defaultEnvelopeBytes;
    try {
      await defaultPayload.encryptEnvelope(
        passphrase: defaultPassphrase,
        tenantId: 'test-tenant',
      );
      defaultEnvelopeBytes = defaultPayload.intoBytes();
    } finally {
      defaultPayload.dispose();
    }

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

  void registerKey(String accessKey, String secretKey) {
    _commandPort.send({
      'cmd': 'register_key',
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

  /// Adds [item] to [session] and seeds the same object key in the mock server
  /// so gateway object syncs (`ListObjectsV2`) preserve it.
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
    Uint8List? seededBytes;
    if (!item.key.endsWith('/')) {
      try {
        if (session.hasVaultKey()) {
          final p = S3NomiPayload(
            data: Uint8List.fromList(utf8.encode('Mock decrypted S3nomi object')),
          );
          try {
            session.encryptPayloadEnvelope(payload: p);
            seededBytes = p.intoBytes();
          } finally {
            p.dispose();
          }
        }
      } catch (_) {}
    }
    _commandPort.send({
      'cmd': 'seed',
      'bucket': targetBucket,
      'key': item.key,
      'size': item.sizeBytes.toInt(),
      'dataMap': item.dataMap,
      'bytes': ?seededBytes,
    });
  }

  void setPutDelayMs(int delayMs) {
    _commandPort.send({
      'cmd': 'set_put_delay',
      'delayMs': delayMs,
    });
  }

  void setGatewayTenantIdentity({String? tenantHeader, String? ownerId}) {
    _commandPort.send({
      'cmd': 'set_gateway_tenant',
      'tenantHeader': tenantHeader,
      'ownerId': ownerId,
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
