import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';

class _StoredObject {
  final String key;
  final Uint8List bytes;
  final int size;
  final String dataMap;

  const _StoredObject({
    required this.key,
    required this.bytes,
    required this.size,
    required this.dataMap,
  });
}

enum _SigV4Status {
  valid,
  invalidAccessKeyId,
  signatureDoesNotMatch,
}

Map<String, String> _defaultCredentials() => <String, String>{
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

void _applyCorsHeaders(HttpRequest req) {
  final reqHeaders = req.headers.value('access-control-request-headers');
  final allowHeaders = (reqHeaders != null && reqHeaders.isNotEmpty)
      ? '$reqHeaders, authorization, cache-control, pragma, x-amz-date, x-amz-content-sha256, x-amz-meta-x-amz-key, x-amz-meta-x-amz-key-v2, x-s3nomi-sync, x-amz-meta-sync, range, if-match, if-none-match, if-range, content-type'
      : 'authorization, cache-control, pragma, x-amz-date, x-amz-content-sha256, x-amz-meta-x-amz-key, x-amz-meta-x-amz-key-v2, x-s3nomi-sync, x-amz-meta-sync, range, if-match, if-none-match, if-range, content-type';
  req.response.headers
    ..set('Access-Control-Allow-Origin', '*')
    ..set('Access-Control-Allow-Methods', 'GET, PUT, HEAD, DELETE, POST, OPTIONS')
    ..set('Access-Control-Allow-Headers', allowHeaders)
    ..set(
      'Access-Control-Expose-Headers',
      'etag, content-range, accept-ranges, content-length, x-amz-request-id, '
      'x-amz-meta-datamap, x-amz-meta-batch-offset, x-amz-meta-file-length, '
      'x-s3nomi-tenant-id, x-s3nomi-tenant-used-bytes, x-s3nomi-tenant-quota-bytes, '
      'x-s3nomi-tenant-monthly-used-bytes, x-s3nomi-tenant-monthly-quota-bytes',
    )
    ..set('Cross-Origin-Resource-Policy', 'cross-origin');
}

String _xmlEscape(String input) {
  return input
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&apos;');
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

_SigV4Status _verifySigV4({
  required HttpRequest req,
  required Uint8List bodyBytes,
  required Map<String, String> credentials,
}) {
  final authHeader = req.headers.value('authorization') ?? '';
  final match = RegExp(
    r'^AWS4-HMAC-SHA256\s+Credential=([^/]+)/([^/]+)/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,\s]+),\s*Signature=([0-9a-fA-F]+)$',
  ).firstMatch(authHeader.trim());
  if (match == null) {
    return _SigV4Status.invalidAccessKeyId;
  }

  final accessKey = match.group(1)!;
  final dateStamp = match.group(2)!;
  final region = match.group(3)!;
  final service = match.group(4)!;
  final signedHeadersRaw = match.group(5)!;
  final providedSignature = match.group(6)!.toLowerCase();

  if (accessKey.contains('INVALID') || accessKey.contains('REVOKED')) {
    return _SigV4Status.invalidAccessKeyId;
  }
  final secretKey = credentials[accessKey];
  if (secretKey == null) {
    return _SigV4Status.invalidAccessKeyId;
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
    return _SigV4Status.signatureDoesNotMatch;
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
    return _SigV4Status.signatureDoesNotMatch;
  }
  return _SigV4Status.valid;
}

Future<HttpServer?> _startMockS3ServerOnPort(
  int port, {
  Set<String> initialPersistentBuckets = const <String>{},
  bool verifySigV4 = true,
  bool autoCommitSpooledOnManifest = false,
}) async {
  HttpServer server;
  try {
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, port);
  } on SocketException {
    return null;
  }

  final buckets = <String, Map<String, _StoredObject>>{};
  final multipartUploads = <String, Map<int, Uint8List>>{};
  final persistentBuckets = <String>{...initialPersistentBuckets};
  final credentials = _defaultCredentials();
  int putDelayMs = 0;
  int mpuCounter = 0;
  String? activeMetricsToken;
  String? gatewayTenantHeader;
  String? gatewayOwnerId;
  final knownTenants = <String>{
    'test-tenant',
    'driver-tenant',
    'shell-tenant',
    'autonomi-enterprise',
  };

  void resetState() {
    putDelayMs = 0;
    activeMetricsToken = null;
    gatewayTenantHeader = null;
    gatewayOwnerId = null;
    buckets.clear();
    multipartUploads.clear();
    for (final b in persistentBuckets) {
      buckets[b] = <String, _StoredObject>{};
    }
    credentials
      ..clear()
      ..addAll(_defaultCredentials());
  }

  resetState();

  server.listen((HttpRequest req) async {
    try {
      _applyCorsHeaders(req);
      if (req.method == 'OPTIONS') {
        req.response.statusCode = 204;
        await req.response.close();
        return;
      }

      final path = req.uri.path;
      final segments = req.uri.pathSegments.where((s) => s.isNotEmpty).toList();

      final bodyBuilder = BytesBuilder(copy: false);
      await for (final chunk in req) {
        bodyBuilder.add(chunk);
      }
      final bodyBytes = bodyBuilder.takeBytes();

      // Out-of-band test control endpoints
      if (path.startsWith('/__test_control/')) {
        final action = path.substring('/__test_control/'.length);
        if (action == 'ping') {
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType.json;
          req.response.write('{"ok":true}');
          await req.response.close();
          return;
        }
        final Map<String, dynamic> payload = bodyBytes.isNotEmpty
            ? (jsonDecode(utf8.decode(bodyBytes)) as Map<String, dynamic>)
            : const <String, dynamic>{};
        if (action == 'reset') {
          resetState();
        } else if (action == 'set_put_delay') {
          putDelayMs = ((payload['delayMs'] as num?)?.toInt() ?? 0).clamp(0, 10000);
        } else if (action == 'set_gateway_tenant') {
          final rawHdr = payload['tenantHeader'] as String?;
          final rawOwner = payload['ownerId'] as String?;
          gatewayTenantHeader =
              (rawHdr != null && rawHdr.trim().isNotEmpty) ? rawHdr.trim() : null;
          gatewayOwnerId =
              (rawOwner != null && rawOwner.trim().isNotEmpty) ? rawOwner.trim() : null;
          if (gatewayTenantHeader != null) {
            knownTenants.add(gatewayTenantHeader!);
          }
          if (gatewayOwnerId != null) {
            knownTenants.add(gatewayOwnerId!);
          }
        } else if (action == 'register_key') {
          final ak = (payload['accessKey'] as String? ?? '').trim();
          final sk = (payload['secretKey'] as String? ?? '').trim();
          if (ak.isNotEmpty && sk.isNotEmpty) {
            credentials[ak] = sk;
          }
        } else if (action == 'seed') {
          final bucket = (payload['bucket'] as String? ?? 'test-bucket').trim();
          final rawKey = payload['key'] as String? ?? '';
          final key = rawKey.replaceAll(RegExp(r'^/+'), '');
          if (key.trim().isNotEmpty) {
            final size = (payload['size'] as num?)?.toInt() ?? 0;
            final dataMap = payload['dataMap'] as String? ?? 'spooled';
            final rawB64 = payload['bytesBase64'] as String?;
            final bytes = (rawB64 != null && rawB64.isNotEmpty)
                ? Uint8List.fromList(base64Decode(rawB64))
                : Uint8List(0);
            buckets.putIfAbsent(bucket, () => <String, _StoredObject>{})[key] =
                _StoredObject(
              key: key,
              bytes: bytes,
              size: size,
              dataMap: dataMap,
            );
          }
        } else if (action == 'init_fixture') {
          final bucket = (payload['bucket'] as String? ?? 'driver-bucket').trim();
          final tenant = (payload['tenant'] as String? ?? 'driver-tenant').trim();
          final ak = (payload['accessKey'] as String? ?? 'AKIA_FIXTURE_S3NOMI').trim();
          final sk =
              (payload['secretKey'] as String? ?? 'SECRET_FIXTURE_KEY_S3NOMI').trim();
          final token = payload['metricsToken'] as String?;
          persistentBuckets
            ..clear()
            ..addAll(<String>{'b_test', bucket});
          knownTenants.add(tenant);
          resetState();
          if (token != null) {
            activeMetricsToken = token.isEmpty ? null : token;
          }
          if (ak.isNotEmpty && sk.isNotEmpty) {
            credentials[ak] = sk;
          }
        } else if (action == 'onboard_tenant') {
          final bucket = (payload['bucket'] as String? ?? 'driver-bucket').trim();
          final tenant = (payload['tenant'] as String? ?? 'driver-tenant').trim();
          final ak = (payload['accessKey'] as String? ?? '').trim();
          final sk = (payload['secretKey'] as String? ?? '').trim();
          final token = payload['metricsToken'] as String?;
          if (token != null) {
            activeMetricsToken = token.isEmpty ? null : token;
          }
          if (bucket.isNotEmpty) {
            persistentBuckets.add(bucket);
            buckets.putIfAbsent(bucket, () => <String, _StoredObject>{});
          }
          if (tenant.isNotEmpty) {
            knownTenants.add(tenant);
          }
          if (ak.isNotEmpty && sk.isNotEmpty) {
            credentials[ak] = sk;
          }
        }
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType.json;
        req.response.write('{"ok":true}');
        await req.response.close();
        return;
      }

      if (req.method == 'GET' && path == '/metrics') {
        if (activeMetricsToken != null && activeMetricsToken!.isNotEmpty) {
          final authHeader =
              req.headers.value(HttpHeaders.authorizationHeader) ?? '';
          if (authHeader != 'Bearer $activeMetricsToken') {
            req.response.statusCode = 401;
            await req.response.close();
            return;
          }
        }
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
        final tenantUsed = totalUsedBytes > 0 ? totalUsedBytes : 1048576;
        final sb = StringBuffer()
          ..write('s3nomi_spool_used_bytes $spoolUsed\n')
          ..write('s3nomi_spool_max_bytes 21474836480\n')
          ..write('s3nomi_pending_uploads $spooledCount\n');
        for (final t in knownTenants) {
          sb
            ..write('s3nomi_tenant_used_bytes{tenant_id="$t"} $tenantUsed\n')
            ..write('s3nomi_tenant_quota_bytes{tenant_id="$t"} 107374182400\n')
            ..write(
              's3nomi_tenant_monthly_used_bytes{tenant_id="$t"} $tenantUsed\n',
            )
            ..write(
              's3nomi_tenant_monthly_quota_bytes{tenant_id="$t"} 107374182400\n',
            );
        }
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType.text;
        req.response.write(sb.toString());
        await req.response.close();
        return;
      }

      if (verifySigV4) {
        final authStatus = _verifySigV4(
          req: req,
          bodyBytes: bodyBytes,
          credentials: credentials,
        );
        if (authStatus == _SigV4Status.invalidAccessKeyId) {
          req.response.statusCode = 403;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<Error><Code>InvalidAccessKeyId</Code>'
            '<Message>The AWS Access Key Id you provided does not exist in our records.</Message></Error>',
          );
          await req.response.close();
          return;
        }
        if (authStatus == _SigV4Status.signatureDoesNotMatch) {
          req.response.statusCode = 403;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<Error><Code>SignatureDoesNotMatch</Code>'
            '<Message>The request signature we calculated does not match the signature you provided.</Message></Error>',
          );
          await req.response.close();
          return;
        }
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
        if (autoCommitSpooledOnManifest) {
          for (final entry in bucketMap.entries.toList()) {
            final existing = entry.value;
            if (existing.dataMap.isEmpty || existing.dataMap == 'spooled') {
              final committedDm = 'autonomi://${jsonEncode({
                'chunks': ['8f9d2a7b4c1e6f03a5d8e2b9c4f1a0e7d6c5b4a39281706f5e4d3c2b1a09f8e7'],
                'bucket': bucket,
                'key': existing.key,
              })}';
              bucketMap[entry.key] = _StoredObject(
                key: existing.key,
                bytes: existing.bytes,
                size: existing.size,
                dataMap: committedDm,
              );
            }
          }
        }
        final list = bucketMap.values.map((o) {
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
        }).toList();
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
      final key =
          (rawKey.isNotEmpty && path.endsWith('/')) ? '$rawKey/' : rawKey;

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
        final etag = 'etag-${key.hashCode.abs()}';
        buckets.putIfAbsent(bucket, () => <String, _StoredObject>{})[key] = _StoredObject(
          key: key,
          bytes: assembled,
          size: assembled.length,
          dataMap: dataMap,
        );
        req.response.statusCode = 200;
        req.response.headers.contentType = ContentType('application', 'xml');
        req.response.headers.set('etag', '"$etag"');
        req.response.headers.set('x-amz-meta-datamap', dataMap);
        req.response.headers.set('x-amz-meta-batch-offset', '0');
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
        buckets.putIfAbsent(bucket, () => <String, _StoredObject>{})[key] =
            _StoredObject(
          key: key,
          bytes: bodyBytes,
          size: bodyBytes.length,
          dataMap: dataMap,
        );
        req.response.statusCode = 200;
        req.response.headers.set('etag', '"etag-${key.hashCode.abs()}"');
        req.response.headers.set('x-amz-meta-datamap', dataMap);
        req.response.headers.set('x-amz-meta-batch-offset', '0');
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
        req.response.headers.set('x-amz-meta-batch-offset', '0');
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
        final objEtag = 'etag-${key.hashCode.abs()}';
        final ifMatch = req.headers.value('if-match')?.trim().replaceAll('"', '');
        if (ifMatch != null && ifMatch.isNotEmpty && ifMatch != objEtag) {
          req.response.statusCode = 412;
          await req.response.close();
          return;
        }
        req.response.headers.set('etag', '"$objEtag"');
        req.response.headers.set('accept-ranges', 'bytes');
        if (obj.dataMap.isNotEmpty) {
          req.response.headers.set('x-amz-meta-datamap', obj.dataMap);
        }
        req.response.headers.set('x-amz-meta-batch-offset', '0');
        req.response.headers.set('x-amz-meta-file-length', '${obj.size}');
        final ifNoneMatch =
            req.headers.value('if-none-match')?.trim().replaceAll('"', '');
        if (ifNoneMatch != null &&
            ifNoneMatch.isNotEmpty &&
            (ifNoneMatch == '*' || ifNoneMatch == objEtag)) {
          req.response.statusCode = 304;
          await req.response.close();
          return;
        }
        final rangeHdr = req.headers.value('range');
        if (rangeHdr != null && rangeHdr.startsWith('bytes=') && obj.bytes.isNotEmpty) {
          final spec = rangeHdr.substring('bytes='.length);
          final dash = spec.indexOf('-');
          if (dash > 0) {
            final start = int.tryParse(spec.substring(0, dash)) ?? 0;
            final endRaw = int.tryParse(spec.substring(dash + 1));
            if (start >= obj.bytes.length) {
              req.response.statusCode = 416;
              req.response.headers.set(
                'content-range',
                'bytes */${obj.bytes.length}',
              );
              await req.response.close();
              return;
            }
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
        req.response.statusCode = 200;
        req.response.contentLength = obj.bytes.length;
        req.response.add(obj.bytes);
        await req.response.close();
        return;
      }

      if (req.method == 'DELETE') {
        final bucketMap = buckets[bucket];
        if (bucketMap != null) {
          bucketMap.remove(key);
          if (bucketMap.isEmpty && !persistentBuckets.contains(bucket)) {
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

  return server;
}

Future<HttpServer?> _startTimeoutServerOnPort(int port) async {
  HttpServer server;
  try {
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, port);
  } on SocketException {
    return null;
  }

  bool returnTimeout = true;
  int reqCount = 0;
  final spooledSyncKeys = <String>{};
  final storedObjects = <String, Uint8List>{};

  server.listen((HttpRequest request) async {
    try {
      _applyCorsHeaders(request);
      if (request.method == 'OPTIONS') {
        request.response.statusCode = 204;
        await request.response.close();
        return;
      }

      final method = request.method;
      final path = request.uri.path;
      reqCount++;

      final bodyBuilder = BytesBuilder(copy: false);
      await for (final chunk in request) {
        bodyBuilder.add(chunk);
      }
      final bodyBytes = bodyBuilder.takeBytes();

      if (path.startsWith('/__test_control/')) {
        final action = path.substring('/__test_control/'.length);
        if (action == 'ping') {
          request.response.statusCode = 200;
          request.response.headers.contentType = ContentType.json;
          request.response.write('{"ok":true}');
          await request.response.close();
          return;
        }
        if (action == 'mode') {
          final Map<String, dynamic> payload = bodyBytes.isNotEmpty
              ? (jsonDecode(utf8.decode(bodyBytes)) as Map<String, dynamic>)
              : const <String, dynamic>{};
          final timeout = payload['timeout'] as bool? ?? true;
          returnTimeout = timeout;
          if (timeout) {
            spooledSyncKeys.clear();
          }
        }
        request.response.statusCode = 200;
        request.response.headers.contentType = ContentType.json;
        request.response.write('{"ok":true}');
        await request.response.close();
        return;
      }

      if (path == '/metrics') {
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.text
          ..write(
            's3nomi_spool_max_bytes 53687091200\n'
            's3nomi_spool_used_bytes 1048576\n'
            's3nomi_pending_uploads ${spooledSyncKeys.length}\n'
            's3nomi_tenant_used_bytes{tenant_id="driver-tenant"} 1048576\n'
            's3nomi_tenant_quota_bytes{tenant_id="driver-tenant"} 53687091200\n'
            's3nomi_tenant_monthly_used_bytes{tenant_id="driver-tenant"} 1048576\n'
            's3nomi_tenant_monthly_quota_bytes{tenant_id="driver-tenant"} 107374182400\n',
          );
        await request.response.close();
        return;
      }

      if (method == 'GET' && (path == '/' || path == '')) {
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType('application', 'xml')
          ..write('''<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket>
      <Name>driver-bucket</Name>
      <CreationDate>2026-10-11T00:00:00.000Z</CreationDate>
    </Bucket>
  </Buckets>
</ListAllMyBucketsResult>''');
        await request.response.close();
        return;
      }

      if (method == 'GET' && path == '/_s3nomi/manifest/driver-bucket') {
        final entries = spooledSyncKeys
            .map(
              (k) => {
                'key': k,
                'size': 128,
                'etag': 'spooled-etag',
                'datamap': returnTimeout ? '' : 'mock-datamap/driver-bucket/$k',
                'datamap_json': returnTimeout
                    ? null
                    : {
                        'chunks': [k],
                      },
                'batch_offset': returnTimeout ? 0 : 64,
                'file_length': 1024,
                'created_at': '2026-10-11 00:00:00',
              },
            )
            .toList();
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.json
          ..write(jsonEncode(entries));
        await request.response.close();
        return;
      }

      if (method == 'GET' && (path == '/driver-bucket' || path == '/driver-bucket/')) {
        final allKeys = <String>{...storedObjects.keys, ...spooledSyncKeys};
        final contentsXml = allKeys
            .map(
              (k) =>
                  '  <Contents><Key>${_xmlEscape(k)}</Key><Size>${storedObjects[k]?.length ?? 128}</Size><ETag>"spooled-etag"</ETag></Contents>',
            )
            .join('\n');
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType('application', 'xml')
          ..write('''<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>driver-bucket</Name>
  <Prefix></Prefix>
  <KeyCount>${allKeys.length}</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
$contentsXml
</ListBucketResult>''');
        await request.response.close();
        return;
      }

      if (method == 'GET' && path.startsWith('/driver-bucket/')) {
        final objKey = Uri.decodeComponent(path.substring('/driver-bucket/'.length));
        final bytes = storedObjects[objKey];
        if (bytes == null) {
          request.response
            ..statusCode = HttpStatus.notFound
            ..headers.contentType = ContentType('application', 'xml')
            ..write('<Error><Code>NoSuchKey</Code></Error>');
        } else {
          request.response
            ..statusCode = HttpStatus.ok
            ..contentLength = bytes.length
            ..add(bytes);
        }
        await request.response.close();
        return;
      }

      if (method == 'PUT') {
        final isSyncHeader = request.headers.value('x-s3nomi-sync') == 'true';
        final key = path.startsWith('/driver-bucket/')
            ? Uri.decodeComponent(path.substring('/driver-bucket/'.length))
            : '';
        final isVaultCanary = key == '.s3nomi-vault-canary.v3';
        if (isVaultCanary || (!returnTimeout && key.isNotEmpty)) {
          storedObjects[key] = bodyBytes;
        }
        if (returnTimeout && !isVaultCanary) {
          if (isSyncHeader && key.isNotEmpty) {
            spooledSyncKeys.add(key);
          }
          request.response
            ..statusCode = HttpStatus.badRequest
            ..headers.contentType = ContentType('application', 'xml')
            ..headers.add('x-amz-request-id', 'tx-autonomi-timeout-$reqCount')
            ..headers.set(HttpHeaders.connectionHeader, 'close')
            ..write('''<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>RequestTimeout</Code>
  <Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message>
  <Resource>${_xmlEscape(path)}</Resource>
  <RequestId>tx-autonomi-timeout-$reqCount</RequestId>
</Error>''');
          await request.response.close();
        } else {
          request.response
            ..statusCode = HttpStatus.ok
            ..headers.add('etag', '"mock-etag-hash-$reqCount"')
            ..headers.add(
              'x-amz-meta-datamap',
              'autonomi://mock-datamap/driver-bucket/$reqCount',
            )
            ..headers.add('x-amz-meta-batch-offset', '0')
            ..headers.add('x-amz-meta-file-length', '1024')
            ..headers.set(HttpHeaders.connectionHeader, 'close');
          await request.response.close();
        }
        return;
      }

      if (method == 'HEAD') {
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.add('etag', '"mock-etag-head-$reqCount"');
        if (!returnTimeout) {
          request.response
            ..headers.add('x-amz-meta-datamap', 'autonomi://mock-datamap$path')
            ..headers.add('x-amz-meta-batch-offset', '64')
            ..headers.add('x-amz-meta-file-length', '1024');
        }
        await request.response.close();
        return;
      }

      request.response
        ..statusCode = HttpStatus.ok
        ..write('OK');
      await request.response.close();
    } catch (_) {
      try {
        request.response.statusCode = 500;
        await request.response.close();
      } catch (_) {}
    }
  });

  return server;
}

class WebTestServersHandle {
  final List<HttpServer> _servers;
  const WebTestServersHandle(this._servers);

  Future<void> stop() async {
    for (final s in _servers) {
      try {
        await s.close(force: true);
      } catch (_) {}
    }
  }
}

Future<WebTestServersHandle> startWebTestServers() async {
  final servers = <HttpServer>[];
  final s1 = await _startMockS3ServerOnPort(39100);
  if (s1 != null) servers.add(s1);
  final s2 = await _startTimeoutServerOnPort(39200);
  if (s2 != null) servers.add(s2);
  final s3 = await _startMockS3ServerOnPort(
    39300,
    initialPersistentBuckets: const <String>{
      'b_test',
      'driver-bucket',
      'shell-bucket',
      'test-bucket',
    },
  );
  if (s3 != null) servers.add(s3);
  final s4 = await _startMockS3ServerOnPort(
    9000,
    initialPersistentBuckets: const <String>{'zero-knowledge-vault'},
    verifySigV4: true,
    autoCommitSpooledOnManifest: true,
  );
  if (s4 != null) servers.add(s4);
  return WebTestServersHandle(servers);
}

Future<void> main() async {
  final handle = await startWebTestServers();
  final completer = Completer<void>();
  late final StreamSubscription<ProcessSignal> sigintSub;
  late final StreamSubscription<ProcessSignal> sigtermSub;
  sigintSub = ProcessSignal.sigint.watch().listen((_) {
    if (!completer.isCompleted) completer.complete();
  });
  sigtermSub = ProcessSignal.sigterm.watch().listen((_) {
    if (!completer.isCompleted) completer.complete();
  });
  await completer.future;
  await sigintSub.cancel();
  await sigtermSub.cancel();
  await handle.stop();
  exit(0);
}
