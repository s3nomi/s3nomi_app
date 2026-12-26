import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';

import 's3_mock_engine.dart';

/// Connection and hook descriptor allowing [runSharedS3nomiWireContractSuite]
/// to execute identically against `MockS3Server` (`S3MockEngine`) and live
/// `s3nomi --devnet` (`S3nomiTestFixture`).
class S3WireContractTarget {
  final String endpoint;
  final String accessKey;
  final String secretKey;
  final String tenant;
  final String bucket;
  final String? metricsToken;
  final String? adminToken;
  final bool isLiveDaemon;
  final Future<void> Function()? triggerImmediateBatchFlush;
  final Future<void> Function()? beforeEachTest;

  const S3WireContractTarget({
    required this.endpoint,
    required this.accessKey,
    required this.secretKey,
    required this.tenant,
    required this.bucket,
    this.metricsToken,
    this.adminToken,
    this.isLiveDaemon = false,
    this.triggerImmediateBatchFlush,
    this.beforeEachTest,
  });

  S3WireContractTarget withCredentials({
    required String accessKey,
    required String secretKey,
    required String tenant,
    required String bucket,
  }) => S3WireContractTarget(
    endpoint: endpoint,
    accessKey: accessKey,
    secretKey: secretKey,
    tenant: tenant,
    bucket: bucket,
    metricsToken: metricsToken,
    adminToken: adminToken,
    isLiveDaemon: isLiveDaemon,
    triggerImmediateBatchFlush: triggerImmediateBatchFlush,
    beforeEachTest: beforeEachTest,
  );
}

class _RawHttpResponse {
  final int status;
  final Map<String, String> headers;
  final Uint8List body;

  const _RawHttpResponse({
    required this.status,
    required this.headers,
    required this.body,
  });

  String get bodyText => utf8.decode(body, allowMalformed: true);
}

class _WireSigV4Client {
  final HttpClient _http = HttpClient();
  final S3WireContractTarget target;

  _WireSigV4Client(this.target);

  void close() {
    _http.close(force: true);
  }

  static String _awsUriEncode(String input) {
    final bytes = utf8.encode(input);
    final sb = StringBuffer();
    for (final b in bytes) {
      final isUnreserved =
          (b >= 0x41 && b <= 0x5A) ||
          (b >= 0x61 && b <= 0x7A) ||
          (b >= 0x30 && b <= 0x39) ||
          b == 0x2D || // -
          b == 0x5F || // _
          b == 0x2E || // .
          b == 0x7E; // ~
      if (isUnreserved) {
        sb.writeCharCode(b);
      } else {
        sb.write('%');
        sb.write(b.toRadixString(16).toUpperCase().padLeft(2, '0'));
      }
    }
    return sb.toString();
  }

  static String _encodePath(String rawPath) {
    final normalized = rawPath.startsWith('/') ? rawPath : '/$rawPath';
    if (normalized == '/') return '/';
    final segments = normalized.split('/');
    return segments
        .asMap()
        .entries
        .map(
          (e) => (e.key == 0 && e.value.isEmpty) ? '' : _awsUriEncode(e.value),
        )
        .join('/');
  }

  static String _buildCanonicalQuery(Map<String, String> queryParams) {
    if (queryParams.isEmpty) return '';
    final encodedPairs =
        <({String key, String value})>[
          for (final entry in queryParams.entries)
            (key: _awsUriEncode(entry.key), value: _awsUriEncode(entry.value)),
        ]..sort((a, b) {
          final cmp = a.key.compareTo(b.key);
          return cmp != 0 ? cmp : a.value.compareTo(b.value);
        });
    return encodedPairs.map((p) => '${p.key}=${p.value}').join('&');
  }

  static int _wireInvocationSeq = 0;

  static String _nextInvocationId() {
    final seq = ++_wireInvocationSeq;
    final microsHex = DateTime.now()
        .toUtc()
        .microsecondsSinceEpoch
        .toRadixString(16);
    return 'wire-$microsHex-${seq.toRadixString(16).padLeft(8, '0')}';
  }

  Future<_RawHttpResponse> send({
    required String method,
    required String path,
    Map<String, String> query = const <String, String>{},
    List<int> body = const <int>[],
    Map<String, String> headers = const <String, String>{},
    bool signSigV4 = true,
    bool includeInvocationId = true,
    DateTime? dateOverride,
    String? invocationIdOverride,
    String? accessKeyOverride,
    String? secretKeyOverride,
  }) async {
    final cleanEndpoint = target.endpoint.endsWith('/')
        ? target.endpoint.substring(0, target.endpoint.length - 1)
        : target.endpoint;
    final encodedPath = _encodePath(path);
    final canonicalQuery = _buildCanonicalQuery(query);
    final urlStr = canonicalQuery.isEmpty
        ? '$cleanEndpoint$encodedPath'
        : '$cleanEndpoint$encodedPath?$canonicalQuery';
    final uri = Uri.parse(urlStr);

    final methodUpper = method.toUpperCase();
    final req = await _http.openUrl(methodUpper, uri);
    req.followRedirects = false;
    req.persistentConnection = false;
    final bodyBytes = Uint8List.fromList(body);

    final rawHost = uri.host.contains(':') && !uri.host.startsWith('[')
        ? '[${uri.host}]'
        : uri.host;
    final defaultPort =
        (uri.scheme == 'http' && uri.port == 80) ||
        (uri.scheme == 'https' && uri.port == 443) ||
        !uri.hasPort;
    final hostHeader = defaultPort ? rawHost : '$rawHost:${uri.port}';

    final lowerHeaders = <String, String>{
      'host': hostHeader.toLowerCase(),
      for (final e in headers.entries) e.key.toLowerCase(): e.value.trim(),
    };

    if (signSigV4) {
      final ak = accessKeyOverride ?? target.accessKey;
      final sk = secretKeyOverride ?? target.secretKey;
      final now = (dateOverride ?? DateTime.now()).toUtc();
      String two(int n) => n.toString().padLeft(2, '0');
      final dateStamp =
          '${now.year.toString().padLeft(4, '0')}${two(now.month)}${two(now.day)}';
      final amzDate =
          '${dateStamp}T${two(now.hour)}${two(now.minute)}${two(now.second)}Z';
      const region = 'us-east-1';
      const service = 's3';
      final payloadHash = sha256.convert(bodyBytes).toString();
      lowerHeaders['x-amz-date'] = amzDate;
      lowerHeaders['x-amz-content-sha256'] = payloadHash;
      if (invocationIdOverride != null) {
        lowerHeaders['amz-sdk-invocation-id'] = invocationIdOverride;
      } else if (includeInvocationId &&
          (methodUpper == 'PUT' ||
              methodUpper == 'POST' ||
              methodUpper == 'DELETE' ||
              methodUpper == 'PATCH') &&
          !lowerHeaders.containsKey('amz-sdk-invocation-id')) {
        lowerHeaders['amz-sdk-invocation-id'] = _nextInvocationId();
      }

      final sortedHeaderNames = lowerHeaders.keys.toList()..sort();
      final signedHeaders = sortedHeaderNames.join(';');
      final canonicalHeaders = sortedHeaderNames
          .map((k) => '$k:${lowerHeaders[k]!}\n')
          .join();
      final canonicalRequest =
          '$methodUpper\n'
          '$encodedPath\n'
          '$canonicalQuery\n'
          '$canonicalHeaders\n'
          '$signedHeaders\n'
          '$payloadHash';
      final canonicalHash = sha256
          .convert(utf8.encode(canonicalRequest))
          .toString();
      final scope = '$dateStamp/$region/$service/aws4_request';
      final stringToSign = 'AWS4-HMAC-SHA256\n$amzDate\n$scope\n$canonicalHash';

      final kDate = Hmac(
        sha256,
        utf8.encode('AWS4$sk'),
      ).convert(utf8.encode(dateStamp)).bytes;
      final kRegion = Hmac(sha256, kDate).convert(utf8.encode(region)).bytes;
      final kService = Hmac(
        sha256,
        kRegion,
      ).convert(utf8.encode(service)).bytes;
      final kSigning = Hmac(
        sha256,
        kService,
      ).convert(utf8.encode('aws4_request')).bytes;
      final signature = Hmac(
        sha256,
        kSigning,
      ).convert(utf8.encode(stringToSign)).toString().toLowerCase();

      lowerHeaders['authorization'] =
          'AWS4-HMAC-SHA256 Credential=$ak/$scope, '
          'SignedHeaders=$signedHeaders, Signature=$signature';
    }

    for (final e in lowerHeaders.entries) {
      if (e.key == 'host') continue;
      req.headers.set(e.key, e.value);
    }
    if (bodyBytes.isNotEmpty) {
      req.contentLength = bodyBytes.length;
      req.add(bodyBytes);
    }

    final resp = await req.close();
    final builder = BytesBuilder(copy: false);
    await for (final chunk in resp) {
      builder.add(chunk);
    }
    final respHeaders = <String, String>{};
    resp.headers.forEach((name, values) {
      respHeaders[name.toLowerCase()] = values.join(', ');
    });
    return _RawHttpResponse(
      status: resp.statusCode,
      headers: respHeaders,
      body: builder.takeBytes(),
    );
  }

  Future<_RawHttpResponse> sendPresignedGet({
    required String path,
    int expiresSeconds = 300,
    DateTime? dateOverride,
    String? accessKeyOverride,
    String? secretKeyOverride,
    Map<String, String> extraHeaders = const <String, String>{},
  }) => sendPresigned(
    method: 'GET',
    path: path,
    expiresSeconds: expiresSeconds,
    dateOverride: dateOverride,
    accessKeyOverride: accessKeyOverride,
    secretKeyOverride: secretKeyOverride,
    extraHeaders: extraHeaders,
  );

  Future<_RawHttpResponse> sendPresigned({
    required String method,
    required String path,
    int expiresSeconds = 300,
    DateTime? dateOverride,
    String? accessKeyOverride,
    String? secretKeyOverride,
    Map<String, String> extraHeaders = const <String, String>{},
  }) async {
    final upperMethod = method.toUpperCase();
    final cleanEndpoint = target.endpoint.endsWith('/')
        ? target.endpoint.substring(0, target.endpoint.length - 1)
        : target.endpoint;
    final endpointUri = Uri.parse(cleanEndpoint);
    final encodedPath = _encodePath(path);
    final hostHeader = endpointUri.hasPort
        ? '${endpointUri.host}:${endpointUri.port}'
        : endpointUri.host;
    final now = (dateOverride ?? DateTime.now()).toUtc();
    final dateStamp =
        '${now.year.toString().padLeft(4, '0')}'
        '${now.month.toString().padLeft(2, '0')}'
        '${now.day.toString().padLeft(2, '0')}';
    final amzDate =
        '${dateStamp}T'
        '${now.hour.toString().padLeft(2, '0')}'
        '${now.minute.toString().padLeft(2, '0')}'
        '${now.second.toString().padLeft(2, '0')}Z';
    const region = 'us-east-1';
    const service = 's3';
    final ak = accessKeyOverride ?? target.accessKey;
    final sk = secretKeyOverride ?? target.secretKey;
    final scope = '$dateStamp/$region/$service/aws4_request';

    final lowerHeaders = <String, String>{
      'host': hostHeader,
      for (final e in extraHeaders.entries) e.key.toLowerCase(): e.value.trim(),
    };
    final sortedHeaderNames = lowerHeaders.keys.toList()..sort();
    final signedHeaders = sortedHeaderNames.join(';');
    final canonicalHeaders = sortedHeaderNames
        .map((k) => '$k:${lowerHeaders[k]!}\n')
        .join();

    final queryParams = <String, String>{
      'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
      'X-Amz-Credential': '$ak/$scope',
      'X-Amz-Date': amzDate,
      'X-Amz-Expires': '$expiresSeconds',
      'X-Amz-SignedHeaders': signedHeaders,
    };
    final canonicalQuery = _buildCanonicalQuery(queryParams);
    final canonicalRequest =
        '$upperMethod\n'
        '$encodedPath\n'
        '$canonicalQuery\n'
        '$canonicalHeaders\n'
        '$signedHeaders\n'
        'UNSIGNED-PAYLOAD';
    final canonicalHash = sha256
        .convert(utf8.encode(canonicalRequest))
        .toString();
    final stringToSign = 'AWS4-HMAC-SHA256\n$amzDate\n$scope\n$canonicalHash';

    final kDate = Hmac(
      sha256,
      utf8.encode('AWS4$sk'),
    ).convert(utf8.encode(dateStamp)).bytes;
    final kRegion = Hmac(sha256, kDate).convert(utf8.encode(region)).bytes;
    final kService = Hmac(sha256, kRegion).convert(utf8.encode(service)).bytes;
    final kSigning = Hmac(
      sha256,
      kService,
    ).convert(utf8.encode('aws4_request')).bytes;
    final signature = Hmac(
      sha256,
      kSigning,
    ).convert(utf8.encode(stringToSign)).toString().toLowerCase();

    final url =
        '$cleanEndpoint$encodedPath?$canonicalQuery&X-Amz-Signature=$signature';
    final req = await _http.openUrl(upperMethod, Uri.parse(url));
    req.followRedirects = false;
    req.headers.set('host', hostHeader);
    for (final e in lowerHeaders.entries) {
      if (e.key == 'host') continue;
      req.headers.set(e.key, e.value);
    }

    final resp = await req.close();
    final builder = BytesBuilder(copy: false);
    await for (final chunk in resp) {
      builder.add(chunk);
    }
    final respHeaders = <String, String>{};
    resp.headers.forEach((name, values) {
      respHeaders[name.toLowerCase()] = values.join(', ');
    });
    return _RawHttpResponse(
      status: resp.statusCode,
      headers: respHeaders,
      body: builder.takeBytes(),
    );
  }
}

Future<Uint8List> _sealV3Bytes({
  required String tenantId,
  required String passphrase,
  required Uint8List plaintext,
}) async {
  final payload = S3NomiPayload(data: plaintext);
  try {
    await payload.encryptEnvelope(passphrase: passphrase, tenantId: tenantId);
    return Uint8List.fromList(payload.intoBytes());
  } finally {
    payload.dispose();
  }
}

Uint8List _deterministicPlaintext(int length, {int seed = 17}) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = ((i * 73 + seed) ^ (i >> 3)) & 0xFF;
  }
  return out;
}

String? _extractFirstXmlTag(String xml, String tagName) {
  final m = RegExp(
    '<(?:[A-Za-z0-9_]+:)?$tagName>([\\s\\S]*?)</(?:[A-Za-z0-9_]+:)?$tagName>',
  ).firstMatch(xml);
  return m?.group(1)?.trim();
}

List<String> _extractAllXmlTags(String xml, String tagName) {
  return <String>[
    for (final m in RegExp(
      '<(?:[A-Za-z0-9_]+:)?$tagName>([\\s\\S]*?)</(?:[A-Za-z0-9_]+:)?$tagName>',
    ).allMatches(xml))
      m.group(1)!.trim(),
  ];
}

Future<List<Map<String, dynamic>>> _awaitCommittedManifestEntries({
  required _WireSigV4Client wire,
  required String bucket,
  required Set<String> expectedKeys,
  required S3WireContractTarget target,
}) async {
  final maxAttempts = target.isLiveDaemon ? 150 : 20;
  for (var attempt = 0; attempt < maxAttempts; attempt++) {
    if (attempt % 5 == 0) {
      await target.triggerImmediateBatchFlush?.call();
    }
    final resp = await wire.send(
      method: 'GET',
      path: '/_s3nomi/manifest/$bucket',
    );
    if (resp.status == 200) {
      final decoded = (jsonDecode(resp.bodyText) as List)
          .cast<Map<String, dynamic>>();
      final byKey = <String, Map<String, dynamic>>{
        for (final entry in decoded)
          if (entry['key'] is String) entry['key'] as String: entry,
      };
      final allPresentAndCommitted = expectedKeys.every((k) {
        final item = byKey[k];
        if (item == null) return false;
        final dm = item['datamap'] as String? ?? '';
        return dm.isNotEmpty && dm != 'spooled';
      });
      if (allPresentAndCommitted) {
        return decoded;
      }
    }
    await Future<void>.delayed(
      Duration(milliseconds: target.isLiveDaemon ? 200 : 10),
    );
  }
  fail(
    'Timed out waiting for committed manifest entries $expectedKeys in $bucket',
  );
}

Future<Map<String, String>> _putStandaloneOrAwaitCommit({
  required _WireSigV4Client wire,
  required S3WireContractTarget target,
  required String bucket,
  required String key,
  required Uint8List body,
}) async {
  final putResp = await wire.send(
    method: 'PUT',
    path: '/$bucket/$key',
    body: body,
    headers: const <String, String>{
      'x-s3nomi-sync': 'true',
      'x-s3nomi-standalone': 'true',
    },
  );
  if (putResp.status == 200) {
    return putResp.headers;
  }
  final isSyncTimeout =
      (putResp.status == 400 || putResp.status == 408) &&
      _extractFirstXmlTag(putResp.bodyText, 'Code') == 'RequestTimeout';
  expect(
    isSyncTimeout,
    isTrue,
    reason:
        'Unexpected standalone PUT response (${putResp.status}): ${putResp.bodyText}',
  );
  await _awaitCommittedManifestEntries(
    wire: wire,
    bucket: bucket,
    expectedKeys: <String>{key},
    target: target,
  );
  final headResp = await wire.send(method: 'HEAD', path: '/$bucket/$key');
  expect(headResp.status, equals(200));
  return headResp.headers;
}

Uint8List _extractPublicShareCapsuleBytes(_RawHttpResponse resp) {
  expect(resp.status, equals(200), reason: resp.bodyText);
  if (resp.body.isNotEmpty && resp.body[0] == 0x7B) {
    final decoded = jsonDecode(resp.bodyText) as Map<String, dynamic>;
    final rawB64 = '${decoded['capsule_b64'] ?? ''}';
    final padLen = (4 - (rawB64.length % 4)) % 4;
    return Uint8List.fromList(base64Url.decode('$rawB64${'=' * padLen}'));
  }
  return resp.body;
}

void _expectShareExpiredOrRevoked(_RawHttpResponse resp) {
  expect(resp.status, isIn(const <int>[404, 410]), reason: resp.bodyText);
  final lower = resp.bodyText.toLowerCase();
  expect(
    lower.contains('sharelinkexpiredorrevoked') ||
        lower.contains('share_expired') ||
        lower.contains('share_revoked'),
    isTrue,
    reason: 'Unexpected share error payload: ${resp.bodyText}',
  );
}

Future<T> _withContractAdminToken<T>(
  S3WireContractTarget target,
  _WireSigV4Client wire,
  Future<T> Function(String adminToken) action,
) async {
  final provided = target.adminToken?.trim();
  if (provided != null && provided.isNotEmpty) {
    return action(provided);
  }
  if (target.isLiveDaemon) {
    throw StateError(
      'Live daemon wire contract target requires S3WireContractTarget.adminToken',
    );
  }
  const ephemeralToken = 'wire-contract-ephemeral-admin-token';
  final setResp = await wire.send(
    method: 'POST',
    path: '/__test_control/set_admin_token',
    signSigV4: false,
    headers: const <String, String>{'content-type': 'application/json'},
    body: utf8.encode(jsonEncode(<String, Object?>{'token': ephemeralToken})),
  );
  expect(setResp.status, equals(200), reason: setResp.bodyText);
  try {
    return await action(ephemeralToken);
  } finally {
    await wire.send(
      method: 'POST',
      path: '/__test_control/set_admin_token',
      signSigV4: false,
      headers: const <String, String>{'content-type': 'application/json'},
      body: utf8.encode(jsonEncode(<String, Object?>{'token': ''})),
    );
  }
}

Future<({String tenantId, String bucket, String accessKey, String secretKey})>
_onboardContractTenant({
  required S3WireContractTarget target,
  required _WireSigV4Client wire,
  required String adminToken,
  required String tenantId,
  required String bucket,
  int quotaGb = 10,
  int? durationDays,
}) async {
  final mockAk =
      'AKIAWIRE${tenantId.hashCode.abs().toRadixString(16).toUpperCase().padLeft(12, '0')}';
  final mockSk =
      'SECRETWIREKEY_${tenantId.hashCode.abs().toRadixString(16).padLeft(16, '0')}_S3NOMI';
  final payload = <String, Object?>{
    'order_type': 'subscription',
    'tenant_id': tenantId,
    'bucket': bucket,
    'quota_gb': quotaGb,
    'duration_days': ?durationDays,
    if (!target.isLiveDaemon) ...<String, Object?>{
      'access_key': mockAk,
      'secret_key': mockSk,
    },
  };
  final resp = await wire.send(
    method: 'POST',
    path: '/_s3nomi/admin/onboard',
    signSigV4: false,
    headers: <String, String>{
      'authorization': 'Bearer $adminToken',
      'content-type': 'application/json',
    },
    body: utf8.encode(jsonEncode(payload)),
  );
  expect(resp.status, equals(200), reason: resp.bodyText);
  final json = jsonDecode(resp.bodyText) as Map<String, dynamic>;
  return (
    tenantId: '${json['tenant_id'] ?? tenantId}',
    bucket: '${json['bucket'] ?? bucket}',
    accessKey: '${json['access_key'] ?? mockAk}',
    secretKey: '${json['secret_key'] ?? mockSk}',
  );
}

/// Shared differential wire-contract suite verifying S3 HTTP, SigV4, zero-knowledge
/// admission, multipart/range/precondition semantics, manifest pagination, and
/// `35.1` standalone `/_s3nomi/shares` parity across both `MockS3Server` and
/// live `../s3nomi`.
void runSharedS3nomiWireContractSuite(
  Future<S3WireContractTarget> Function() resolveTarget, {
  String suiteLabel = 's3nomi Wire Contract Suite',
}) {
  var bucketCounter = 0;
  final runToken = DateTime.now().toUtc().millisecondsSinceEpoch;

  String nextIsolatedBucket(String slug) {
    bucketCounter++;
    return 'w414-$slug-$runToken-$bucketCounter';
  }

  group(suiteLabel, () {
    test('SigV4 authentication: valid ListBuckets, missing auth 403, unknown AKIA InvalidAccessKeyId, and bad secret SignatureDoesNotMatch', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final valid = await wire.send(method: 'GET', path: '/');
      expect(valid.status, equals(200), reason: valid.bodyText);
      expect(valid.bodyText, contains('<ListAllMyBucketsResult'));
      expect(valid.bodyText, contains('<Name>'));

      final unauth = await wire.send(
        method: 'GET',
        path: '/',
        signSigV4: false,
      );
      expect(unauth.status, equals(403));

      final unknownAkia = await wire.send(
        method: 'GET',
        path: '/',
        accessKeyOverride: 'AKIA_UNKNOWN_WIRE_CONTRACT',
      );
      expect(unknownAkia.status, equals(403));
      expect(
        _extractFirstXmlTag(unknownAkia.bodyText, 'Code'),
        equals('InvalidAccessKeyId'),
      );

      final badSecret = await wire.send(
        method: 'GET',
        path: '/',
        secretKeyOverride: 'WRONG_SECRET_KEY_WIRE_CONTRACT',
      );
      expect(badSecret.status, equals(403));
      expect(
        _extractFirstXmlTag(badSecret.bodyText, 'Code'),
        equals('SignatureDoesNotMatch'),
      );
    });

    test('/metrics bearer-token gate: unauthenticated 401 vs valid bearer token 200 with Prometheus spool telemetry', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final token = target.metricsToken;
      expect(token, isNotNull);
      expect(token, isNotEmpty);

      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final unauth = await wire.send(
        method: 'GET',
        path: '/metrics',
        signSigV4: false,
      );
      expect(unauth.status, equals(401));

      final badBearer = await wire.send(
        method: 'GET',
        path: '/metrics',
        signSigV4: false,
        headers: const <String, String>{
          'Authorization': 'Bearer invalid-wire-metrics-token',
        },
      );
      expect(badBearer.status, anyOf(equals(401), equals(403)));

      final ok = await wire.send(
        method: 'GET',
        path: '/metrics',
        signSigV4: false,
        headers: <String, String>{'Authorization': 'Bearer $token'},
      );
      expect(ok.status, equals(200), reason: ok.bodyText);
      expect(ok.bodyText, contains('s3nomi_spool_max_bytes'));
      expect(ok.bodyText, contains('s3nomi_spool_used_bytes'));
    });

    test('XML 404 parity: unmaterialized bucket returns NoSuchBucket and missing key returns NoSuchKey', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final missingBucket = nextIsolatedBucket('missing');
      final missingList = await wire.send(
        method: 'GET',
        path: '/$missingBucket',
        query: const <String, String>{'list-type': '2'},
      );
      expect(missingList.status, equals(404));
      expect(
        _extractFirstXmlTag(missingList.bodyText, 'Code'),
        equals('NoSuchBucket'),
      );

      final missingObjFromMissingBucket = await wire.send(
        method: 'GET',
        path: '/$missingBucket/absent.bin',
      );
      expect(missingObjFromMissingBucket.status, equals(404));
      expect(
        _extractFirstXmlTag(missingObjFromMissingBucket.bodyText, 'Code'),
        equals('NoSuchBucket'),
      );

      final liveBucket = nextIsolatedBucket('existing');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireContractPassphrase!2026',
        plaintext: _deterministicPlaintext(256, seed: 3),
      );
      final seededPut = await wire.send(
        method: 'PUT',
        path: '/$liveBucket/present.bin',
        body: sealed,
      );
      expect(seededPut.status, equals(200), reason: seededPut.bodyText);

      final missingKey = await wire.send(
        method: 'GET',
        path: '/$liveBucket/does_not_exist.bin',
      );
      expect(missingKey.status, equals(404));
      expect(
        _extractFirstXmlTag(missingKey.bodyText, 'Code'),
        equals('NoSuchKey'),
      );
    });

    test('Zero-knowledge admission gate rejects cleartext, low-entropy, and unencrypted PDF payloads with 403 AccessDenied', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('zk-reject');
      // Provision bucket lazily with one valid sealed object so key existence checks hit 404 NoSuchKey.
      final validBytes = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireZkGatePassphrase!2026',
        plaintext: _deterministicPlaintext(256, seed: 11),
      );
      expect(
        (await wire.send(
          method: 'PUT',
          path: '/$workBucket/seed.bin',
          body: validBytes,
        )).status,
        equals(200),
      );

      final cleartextPut = await wire.send(
        method: 'PUT',
        path: '/$workBucket/plaintext.txt',
        body: utf8.encode(
          'Unencrypted plaintext secret that zero-knowledge gateway must reject immediately.',
        ),
      );
      expect(cleartextPut.status, equals(403), reason: cleartextPut.bodyText);
      expect(
        _extractFirstXmlTag(cleartextPut.bodyText, 'Code'),
        equals('AccessDenied'),
      );

      final lowEntropyPut = await wire.send(
        method: 'PUT',
        path: '/$workBucket/all_zeros.bin',
        body: Uint8List(2048),
      );
      expect(lowEntropyPut.status, equals(403), reason: lowEntropyPut.bodyText);
      expect(
        _extractFirstXmlTag(lowEntropyPut.bodyText, 'Code'),
        equals('AccessDenied'),
      );

      final pdfPut = await wire.send(
        method: 'PUT',
        path: '/$workBucket/plain.pdf',
        body: utf8.encode('%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n'),
      );
      expect(pdfPut.status, equals(403), reason: pdfPut.bodyText);
      expect(
        _extractFirstXmlTag(pdfPut.bodyText, 'Code'),
        equals('AccessDenied'),
      );

      final readRejected = await wire.send(
        method: 'GET',
        path: '/$workBucket/plaintext.txt',
      );
      expect(readRejected.status, equals(404));
    });

    test('Valid S3N\\x03 single-part PutObject sets quoted ETag and standalone metadata; Day-2 canary verifies right vs wrong passphrase', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('canary-day2');
      const rightPass = 'CorrectWireVaultPass!2026';
      const wrongPass = 'WrongWireVaultPass!2026';

      final rawPlain = _deterministicPlaintext(512, seed: 29);
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: rightPass,
        plaintext: rawPlain,
      );
      expect(sealed.sublist(0, 4), equals(const <int>[0x53, 0x33, 0x4E, 0x03]));

      final putHeaders = await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: workBucket,
        key: 'wire/standalone_seal.bin',
        body: sealed,
      );
      final etag = putHeaders['etag'] ?? '';
      expect(etag, startsWith('"'));
      expect(etag, endsWith('"'));
      expect(putHeaders['x-amz-meta-standalone'], equals('true'));
      if (putHeaders.containsKey('x-amz-meta-batch-offset')) {
        expect(putHeaders['x-amz-meta-batch-offset'], equals('0'));
      }

      // Day-1 session initializes `.s3nomi-vault-canary.v3` and uploads object.
      final day1 = S3NomiSession(
        config: ConnectionConfig(
          endpoint: target.endpoint,
          tenant: target.tenant,
          bucket: workBucket,
          accessKey: target.accessKey,
          secretKey: target.secretKey,
          passphrase: rightPass,
        ),
      );
      addTearDown(day1.dispose);
      expect((await day1.verifyAndConnect()).isConnected, isTrue);
      expect(
        await day1.initializeBucketVaultCanary(bucket: workBucket),
        isTrue,
      );

      final day1Secret = utf8.encode(
        'Day-1 vault canary sealed secret payload',
      );
      await day1.uploadObjectMode(
        key: 'day1/verified.bin',
        rawBytes: day1Secret,
        isSync: false,
      );

      // Day-2 session with right passphrase passes canary check and decrypts.
      final day2Ok = S3NomiSession(
        config: ConnectionConfig(
          endpoint: target.endpoint,
          tenant: target.tenant,
          bucket: workBucket,
          accessKey: target.accessKey,
          secretKey: target.secretKey,
          passphrase: rightPass,
        ),
      );
      addTearDown(day2Ok.dispose);
      expect((await day2Ok.verifyAndConnect()).isConnected, isTrue);
      final canaryOk = await day2Ok.probeBucketVaultStatus();
      expect(canaryOk, equals(BucketVaultStatus.verifiedExistingVault));

      final dec = await day2Ok.downloadObjectToPayload(
        key: 'day1/verified.bin',
      );
      addTearDown(dec.dispose);
      expect(dec.intoBytes(), equals(day1Secret));

      // Day-2 session with wrong passphrase fails canary verification and download.
      final day2Bad = S3NomiSession(
        config: ConnectionConfig(
          endpoint: target.endpoint,
          tenant: target.tenant,
          bucket: workBucket,
          accessKey: target.accessKey,
          secretKey: target.secretKey,
          passphrase: wrongPass,
        ),
      );
      addTearDown(day2Bad.dispose);
      await expectLater(
        day2Bad.probeBucketVaultStatus(),
        throwsA(isA<Object>()),
      );
      await expectLater(day2Bad.verifyAndConnect(), throwsA(isA<Object>()));
    });

    test('Multipart upload lifecycle: CreateMultipartUpload -> UploadPart -> CompleteMultipartUpload + AbortMultipartUpload cleanup', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('multipart');
      const key = 'mpu/assembled_stream.bin';

      // Use >= 5 MiB Part 1 + 16 KiB Part 2 from a sealed S3N\x03 envelope so both
      // S3 minimum non-final part size (5 MiB) and zero-knowledge inspection pass.
      const totalPlainLen = 5 * 1024 * 1024 + 16384;
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireMultipartPass!2026',
        plaintext: _deterministicPlaintext(totalPlainLen, seed: 41),
      );
      const splitOffset = 5 * 1024 * 1024;
      final part1 = sealed.sublist(0, splitOffset);
      final part2 = sealed.sublist(splitOffset);

      final createResp = await wire.send(
        method: 'POST',
        path: '/$workBucket/$key',
        query: const <String, String>{'uploads': ''},
        headers: const <String, String>{
          'content-type': 'application/octet-stream',
          'x-amz-meta-x-amz-key': 'chacha20-poly1305',
          'x-amz-meta-x-amz-key-v2': 'chacha20-poly1305',
        },
      );
      expect(createResp.status, equals(200), reason: createResp.bodyText);
      final uploadId = _extractFirstXmlTag(createResp.bodyText, 'UploadId');
      expect(uploadId, isNotNull);
      expect(uploadId, isNotEmpty);

      final up1 = await wire.send(
        method: 'PUT',
        path: '/$workBucket/$key',
        query: <String, String>{'partNumber': '1', 'uploadId': uploadId!},
        body: part1,
      );
      expect(up1.status, equals(200), reason: up1.bodyText);
      final etag1 = up1.headers['etag'] ?? '';
      expect(etag1, isNotEmpty);

      final up2 = await wire.send(
        method: 'PUT',
        path: '/$workBucket/$key',
        query: <String, String>{'partNumber': '2', 'uploadId': uploadId},
        body: part2,
      );
      expect(up2.status, equals(200), reason: up2.bodyText);
      final etag2 = up2.headers['etag'] ?? '';
      expect(etag2, isNotEmpty);

      final completeXml =
          '<CompleteMultipartUpload>'
          '<Part><PartNumber>1</PartNumber><ETag>$etag1</ETag></Part>'
          '<Part><PartNumber>2</PartNumber><ETag>$etag2</ETag></Part>'
          '</CompleteMultipartUpload>';
      final completeResp = await wire.send(
        method: 'POST',
        path: '/$workBucket/$key',
        query: <String, String>{'uploadId': uploadId},
        body: utf8.encode(completeXml),
        headers: const <String, String>{'content-type': 'application/xml'},
      );
      expect(completeResp.status, equals(200), reason: completeResp.bodyText);
      final completedEtag = _extractFirstXmlTag(completeResp.bodyText, 'ETag');
      expect(completedEtag, isNotNull);
      expect(completedEtag, startsWith('"'));

      final getAssembled = await wire.send(
        method: 'GET',
        path: '/$workBucket/$key',
      );
      expect(getAssembled.status, equals(200));
      expect(getAssembled.body.length, equals(sealed.length));
      expect(getAssembled.body, equals(sealed));

      // Verify AbortMultipartUpload cleans up active upload ID and later UploadPart fails 404 NoSuchUpload.
      final createAbort = await wire.send(
        method: 'POST',
        path: '/$workBucket/mpu/aborted_stream.bin',
        query: const <String, String>{'uploads': ''},
      );
      expect(createAbort.status, equals(200));
      final abortId = _extractFirstXmlTag(createAbort.bodyText, 'UploadId')!;

      final listBeforeAbort = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'uploads': ''},
      );
      expect(listBeforeAbort.status, equals(200));
      expect(
        _extractAllXmlTags(listBeforeAbort.bodyText, 'UploadId'),
        contains(abortId),
      );

      final abortResp = await wire.send(
        method: 'DELETE',
        path: '/$workBucket/mpu/aborted_stream.bin',
        query: <String, String>{'uploadId': abortId},
      );
      expect(abortResp.status, equals(204));

      final listAfterAbort = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'uploads': ''},
      );
      expect(listAfterAbort.status, equals(200));
      expect(
        _extractAllXmlTags(listAfterAbort.bodyText, 'UploadId'),
        isNot(contains(abortId)),
      );

      final uploadAfterAbort = await wire.send(
        method: 'PUT',
        path: '/$workBucket/mpu/aborted_stream.bin',
        query: <String, String>{'partNumber': '1', 'uploadId': abortId},
        body: part2,
      );
      expect(uploadAfterAbort.status, equals(404));
      expect(
        _extractFirstXmlTag(uploadAfterAbort.bodyText, 'Code'),
        equals('NoSuchUpload'),
      );
    });

    test('ListObjectsV2 supports prefix, delimiter CommonPrefixes, max-keys, and continuation-token pagination', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('listv2');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireListV2Pass!2026',
        plaintext: _deterministicPlaintext(256, seed: 53),
      );
      for (final k in const <String>[
        'alpha/one.bin',
        'alpha/two.bin',
        'beta/sub/deep.bin',
        'top.bin',
      ]) {
        final r = await wire.send(
          method: 'PUT',
          path: '/$workBucket/$k',
          body: sealed,
        );
        expect(r.status, equals(200), reason: r.bodyText);
      }

      final delimResp = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'list-type': '2', 'delimiter': '/'},
      );
      expect(delimResp.status, equals(200), reason: delimResp.bodyText);
      expect(
        _extractAllXmlTags(delimResp.bodyText, 'Key'),
        equals(const <String>['top.bin']),
      );
      expect(
        _extractAllXmlTags(delimResp.bodyText, 'Prefix'),
        containsAll(const <String>['alpha/', 'beta/']),
      );

      final page1 = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{
          'list-type': '2',
          'prefix': 'alpha/',
          'max-keys': '1',
        },
      );
      expect(page1.status, equals(200), reason: page1.bodyText);
      expect(
        _extractFirstXmlTag(page1.bodyText, 'IsTruncated'),
        equals('true'),
      );
      expect(
        _extractAllXmlTags(page1.bodyText, 'Key'),
        equals(const <String>['alpha/one.bin']),
      );
      final nextToken = _extractFirstXmlTag(
        page1.bodyText,
        'NextContinuationToken',
      );
      expect(nextToken, isNotNull);
      expect(nextToken, isNotEmpty);

      final page2 = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: <String, String>{
          'list-type': '2',
          'prefix': 'alpha/',
          'max-keys': '1',
          'continuation-token': nextToken!,
        },
      );
      expect(page2.status, equals(200), reason: page2.bodyText);
      expect(
        _extractFirstXmlTag(page2.bodyText, 'IsTruncated'),
        equals('false'),
      );
      expect(
        _extractAllXmlTags(page2.bodyText, 'Key'),
        equals(const <String>['alpha/two.bin']),
      );
    });

    test('HeadObject, GetObject 200 & 206 Partial Content Range/Content-Range, 416, and If-Match 412 PreconditionFailed', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('range-precond');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireRangePass!2026',
        plaintext: _deterministicPlaintext(2048, seed: 67),
      );
      final putResp = await wire.send(
        method: 'PUT',
        path: '/$workBucket/range_obj.bin',
        body: sealed,
      );
      expect(putResp.status, equals(200), reason: putResp.bodyText);
      final quotedEtag = putResp.headers['etag'] ?? '';
      expect(quotedEtag, startsWith('"'));
      expect(quotedEtag, endsWith('"'));

      final headResp = await wire.send(
        method: 'HEAD',
        path: '/$workBucket/range_obj.bin',
      );
      expect(headResp.status, equals(200));
      expect(headResp.headers['etag'], equals(quotedEtag));
      expect(
        int.parse(headResp.headers['content-length'] ?? '-1'),
        equals(sealed.length),
      );
      expect(
        (headResp.headers['accept-ranges'] ?? '').toLowerCase(),
        contains('bytes'),
      );

      final fullGet = await wire.send(
        method: 'GET',
        path: '/$workBucket/range_obj.bin',
      );
      expect(fullGet.status, equals(200));
      expect(fullGet.body, equals(sealed));

      final rangeGet = await wire.send(
        method: 'GET',
        path: '/$workBucket/range_obj.bin',
        headers: const <String, String>{'Range': 'bytes=16-79'},
      );
      expect(rangeGet.status, equals(206));
      expect(
        rangeGet.headers['content-range'],
        equals('bytes 16-79/${sealed.length}'),
      );
      expect(rangeGet.body, equals(sealed.sublist(16, 80)));

      final badRangeGet = await wire.send(
        method: 'GET',
        path: '/$workBucket/range_obj.bin',
        headers: <String, String>{
          'Range': 'bytes=${sealed.length + 100}-${sealed.length + 200}',
        },
      );
      expect(badRangeGet.status, equals(416));

      final badIfMatch = await wire.send(
        method: 'GET',
        path: '/$workBucket/range_obj.bin',
        headers: const <String, String>{'If-Match': '"stale-etag-mismatch"'},
      );
      expect(badIfMatch.status, equals(412));
      expect(
        _extractFirstXmlTag(badIfMatch.bodyText, 'Code'),
        equals('PreconditionFailed'),
      );

      final okIfMatch = await wire.send(
        method: 'GET',
        path: '/$workBucket/range_obj.bin',
        headers: <String, String>{'If-Match': quotedEtag},
      );
      expect(okIfMatch.status, equals(200));
      expect(okIfMatch.body, equals(sealed));
    });

    test('CopyObject, DeleteObject, POST ?delete 501 parity, and S3NomiSession batch deleteRemoteObjects purge', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('copy-del');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireCopyDeletePass!2026',
        plaintext: _deterministicPlaintext(384, seed: 79),
      );

      expect(
        (await wire.send(
          method: 'PUT',
          path: '/$workBucket/copied/src.bin',
          body: sealed,
        )).status,
        equals(200),
      );

      final copyResp = await wire.send(
        method: 'PUT',
        path: '/$workBucket/copied/dest.bin',
        headers: <String, String>{
          'x-amz-copy-source': '/$workBucket/copied/src.bin',
        },
      );
      expect(copyResp.status, equals(200), reason: copyResp.bodyText);
      expect(copyResp.bodyText, contains('CopyObjectResult'));
      expect(_extractFirstXmlTag(copyResp.bodyText, 'ETag'), startsWith('"'));

      final getDest = await wire.send(
        method: 'GET',
        path: '/$workBucket/copied/dest.bin',
      );
      expect(getDest.status, equals(200));
      expect(getDest.body, equals(sealed));

      final delSrc = await wire.send(
        method: 'DELETE',
        path: '/$workBucket/copied/src.bin',
      );
      expect(delSrc.status, equals(204));
      final getSrcAfter = await wire.send(
        method: 'GET',
        path: '/$workBucket/copied/src.bin',
      );
      expect(getSrcAfter.status, equals(404));
      expect(
        _extractFirstXmlTag(getSrcAfter.bodyText, 'Code'),
        equals('NoSuchKey'),
      );

      // Live s3nomi implements S3 DeleteObjects (POST ?delete=) returning 200 <DeleteResult>;
      // S3MockEngine currently returns 501 NotImplemented (tracked for mock alignment).
      final deleteXmlBytes = utf8.encode(
        '<Delete><Object><Key>copied/dest.bin</Key></Object></Delete>',
      );
      final deleteMd5 = base64Encode(md5.convert(deleteXmlBytes).bytes);
      final postDelete = await wire.send(
        method: 'POST',
        path: '/$workBucket',
        query: const <String, String>{'delete': ''},
        body: deleteXmlBytes,
        headers: <String, String>{
          'content-type': 'application/xml',
          'content-md5': deleteMd5,
        },
      );
      if (target.isLiveDaemon) {
        expect(postDelete.status, equals(200), reason: postDelete.bodyText);
        expect(postDelete.bodyText, contains('<DeleteResult'));
        expect(postDelete.bodyText, contains('copied/dest.bin'));
      } else {
        expect(postDelete.status, equals(501), reason: postDelete.bodyText);
        expect(
          _extractFirstXmlTag(postDelete.bodyText, 'Code'),
          equals('NotImplemented'),
        );
      }

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: target.endpoint,
          tenant: target.tenant,
          bucket: workBucket,
          accessKey: target.accessKey,
          secretKey: target.secretKey,
          passphrase: 'WireCopyDeletePass!2026',
        ),
      );
      addTearDown(session.dispose);
      expect((await session.verifyAndConnect()).isConnected, isTrue);
      expect(
        await session.initializeBucketVaultCanary(bucket: workBucket),
        isTrue,
      );

      await session.uploadObjectMode(
        key: 'batch/a.bin',
        rawBytes: utf8.encode('Batch item alpha'),
        isSync: false,
      );
      await session.uploadObjectMode(
        key: 'batch/b.bin',
        rawBytes: utf8.encode('Batch item beta'),
        isSync: false,
      );
      // Sync the gateway listing first so mixed-bucket SIV override tracking
      // records raw cleartext `copied/dest.bin` alongside SIV-encoded `batch/*.bin`.
      session.beginObjectSync();
      final listSrc = session.objectStreamSource();
      try {
        await for (final page in streamGatewayObjects(source: listSrc)) {
          session.applyObjectPage(page: page);
        }
      } finally {
        listSrc.dispose();
      }
      session.finishObjectSync(complete: true, streamCapped: false);

      final expectedDeletedWireKeys = <String>[
        'copied/dest.bin',
        session.encodeWireObjectKey(key: 'batch/a.bin', bucket: workBucket),
        session.encodeWireObjectKey(key: 'batch/b.bin', bucket: workBucket),
      ];
      await session.deleteRemoteObjects(
        keys: const <String>['copied/dest.bin', 'batch/a.bin', 'batch/b.bin'],
      );

      for (final deletedWireKey in expectedDeletedWireKeys) {
        final afterBatch = await wire.send(
          method: 'GET',
          path: '/$workBucket/$deletedWireKey',
        );
        expect(afterBatch.status, equals(404));
      }
      final canaryStillPresent = await wire.send(
        method: 'HEAD',
        path: '/$workBucket/.s3nomi-vault-canary.v3',
      );
      expect(canaryStillPresent.status, equals(200));
    });

    test('GET /_s3nomi/manifest/{bucket} JSON, ?format=ndjson pagination (?limit= & ?cursor=), standalone flags, and .s3nomi-manifest.v3 offline recovery roundtrip', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('manifest-recovery');
      const pass = 'WireManifestRecovery!2026';

      final s1 = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: pass,
        plaintext: _deterministicPlaintext(256, seed: 83),
      );
      final s2 = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: pass,
        plaintext: _deterministicPlaintext(280, seed: 89),
      );
      final p3 = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: pass,
        plaintext: _deterministicPlaintext(300, seed: 97),
      );

      await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: workBucket,
        key: 'm/alpha_standalone.bin',
        body: s1,
      );
      await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: workBucket,
        key: 'm/beta_standalone.bin',
        body: s2,
      );
      // Upload the private (non-standalone) object in fast spool mode without `x-s3nomi-sync: true`
      // so single-item devnet batch dwell (`--commit-batch-size 5`) never times out waiting for 5 items;
      // `_awaitCommittedManifestEntries` triggers `triggerImmediateBatchFlush` cleanly.
      expect(
        (await wire.send(
          method: 'PUT',
          path: '/$workBucket/m/gamma_private.bin',
          body: p3,
        )).status,
        equals(200),
      );

      final expectedCommittedKeys = target.isLiveDaemon
          ? const <String>{'m/alpha_standalone.bin', 'm/beta_standalone.bin'}
          : const <String>{
              'm/alpha_standalone.bin',
              'm/beta_standalone.bin',
              'm/gamma_private.bin',
            };
      final fullManifest = await _awaitCommittedManifestEntries(
        wire: wire,
        bucket: workBucket,
        expectedKeys: expectedCommittedKeys,
        target: target,
      );
      final manifestByKey = <String, Map<String, dynamic>>{
        for (final entry in fullManifest) entry['key'] as String: entry,
      };
      expect(manifestByKey['m/alpha_standalone.bin']!['standalone'], isTrue);
      expect(manifestByKey['m/beta_standalone.bin']!['standalone'], isTrue);
      if (target.isLiveDaemon) {
        // Real s3nomi GET /_s3nomi/admin/vacant is strictly read-only and small-tier
        // trickle batches dwell up to 15 min unless filled, so verify gamma's
        // non-standalone flag directly via HEAD while paginating committed entries.
        final gammaHead = await wire.send(
          method: 'HEAD',
          path: '/$workBucket/m/gamma_private.bin',
        );
        expect(gammaHead.status, equals(200), reason: gammaHead.bodyText);
        expect(gammaHead.headers['x-amz-meta-standalone'], equals('false'));
      } else {
        expect(manifestByKey['m/gamma_private.bin']!['standalone'], isFalse);
      }

      // Verify NDJSON cursor pagination returns identical records across pages.
      final page1Limit = target.isLiveDaemon ? 1 : 2;
      final ndjsonPage1 = await wire.send(
        method: 'GET',
        path: '/_s3nomi/manifest/$workBucket',
        query: <String, String>{'format': 'ndjson', 'limit': '$page1Limit'},
      );
      expect(ndjsonPage1.status, equals(200), reason: ndjsonPage1.bodyText);
      expect(ndjsonPage1.headers['x-s3nomi-has-more'], equals('true'));
      final nextCursor = ndjsonPage1.headers['x-s3nomi-next-cursor'] ?? '';
      expect(nextCursor, isNotEmpty);
      final lines1 = const LineSplitter()
          .convert(ndjsonPage1.bodyText)
          .where((l) => l.trim().isNotEmpty)
          .map((l) => jsonDecode(l) as Map<String, dynamic>)
          .toList();
      expect(lines1.length, equals(page1Limit));

      final ndjsonPage2 = await wire.send(
        method: 'GET',
        path: '/_s3nomi/manifest/$workBucket',
        query: <String, String>{
          'format': 'ndjson',
          'limit': '2',
          'cursor': nextCursor,
        },
      );
      expect(ndjsonPage2.status, equals(200), reason: ndjsonPage2.bodyText);
      expect(ndjsonPage2.headers['x-s3nomi-has-more'], equals('false'));
      final lines2 = const LineSplitter()
          .convert(ndjsonPage2.bodyText)
          .where((l) => l.trim().isNotEmpty)
          .map((l) => jsonDecode(l) as Map<String, dynamic>)
          .toList();
      expect(lines2.length, equals(1));
      final pagedKeys = <String>{
        for (final e in <Map<String, dynamic>>[...lines1, ...lines2])
          e['key'] as String,
      };
      expect(pagedKeys, equals(expectedCommittedKeys));

      // Export `.s3nomi-manifest.v3` via S3NomiSession and mount offline.
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: target.endpoint,
          tenant: target.tenant,
          bucket: workBucket,
          accessKey: target.accessKey,
          secretKey: target.secretKey,
          passphrase: pass,
        ),
      );
      addTearDown(session.dispose);
      expect((await session.verifyAndConnect()).isConnected, isTrue);

      session.beginObjectSync();
      final source = session.objectStreamSource();
      try {
        await for (final page in streamGatewayObjects(source: source)) {
          session.applyObjectPage(page: page);
        }
      } finally {
        source.dispose();
      }
      session.finishObjectSync(complete: true, streamCapped: false);
      final updates = await session.fetchPendingDatamaps(bucket: workBucket);
      session.applyDatamapUpdates(updates: updates, bucket: workBucket);

      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_wire_v3_');
      addTearDown(() {
        if (tmpDir.existsSync()) tmpDir.deleteSync(recursive: true);
      });
      final archivePath = '${tmpDir.path}/$workBucket.s3nomi-manifest.v3';
      final exported = await session.exportBucketRecoveryManifestToPath(
        targetPath: archivePath,
        format: RecoveryManifestExportFormat.sealedV3,
        overwrite: true,
        bucket: workBucket,
      );
      expect(
        exported.exportedEntries,
        equals(BigInt.from(expectedCommittedKeys.length)),
      );

      final offline = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(offline.dispose);
      final summary = await offline.mountOfflineManifestRecoveryFromPath(
        archivePath: archivePath,
        bucketName: workBucket,
        tenantId: target.tenant,
        passphrase: pass,
        rawCiphertextOnly: false,
      );
      expect(
        summary.objectCount,
        equals(BigInt.from(expectedCommittedKeys.length)),
      );
      expect(
        offline.listObjects().map((o) => o.key).toSet(),
        equals(expectedCommittedKeys),
      );
    });

    test('Object-blind capability shares enforce strict wire schema, status anti-oracle, non-burning HEAD, token-authenticated DELETE, and AAD anti-rebasing', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('shares-blind');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireSharesPass!2026',
        plaintext: _deterministicPlaintext(256, seed: 103),
      );
      await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: workBucket,
        key: 'shared/public_doc.bin',
        body: sealed,
      );

      await _awaitCommittedManifestEntries(
        wire: wire,
        bucket: workBucket,
        expectedKeys: const <String>{'shared/public_doc.bin'},
        target: target,
      );

      // Canonical unpadded base64url S3S\x01 64-byte sealed capsule.
      final capsule = Uint8List(64)
        ..[0] =
            0x53 // S
        ..[1] =
            0x33 // 3
        ..[2] =
            0x53 // S
        ..[3] = 0x01;
      for (var i = 4; i < capsule.length; i++) {
        capsule[i] = ((i * 53 + 19) ^ 0xA5) & 0xFF;
      }
      final capsuleB64 = base64UrlEncode(capsule).replaceAll('=', '');

      ({
        Uint8List idToken,
        String idTokenB64,
        String shareId,
        Uint8List revokeToken,
        String revokeTokenB64,
        String revokeVerifierB64,
      })
      makeCapSlot(int seed) {
        final idToken = Uint8List.fromList(
          List<int>.generate(24, (i) => ((i + 1) * 13 + seed * 37) & 0xFF),
        );
        final revokeToken = Uint8List.fromList(
          List<int>.generate(32, (i) => ((i + 1) * 29 + seed * 53) & 0xFF),
        );
        return (
          idToken: idToken,
          idTokenB64: base64UrlEncode(idToken).replaceAll('=', ''),
          shareId: S3MockEngine.deriveShareIdFromToken(idToken),
          revokeToken: revokeToken,
          revokeTokenB64: base64UrlEncode(revokeToken).replaceAll('=', ''),
          revokeVerifierB64: S3MockEngine.deriveShareRevokeVerifierB64(
            revokeToken,
          ),
        );
      }

      final slotBurn = makeCapSlot(1);
      final slotRevoke = makeCapSlot(2);
      final slotWrongTok = makeCapSlot(3);
      final slotRebase = makeCapSlot(4);
      final slotLegal = makeCapSlot(5);

      // Unauthenticated POST /_s3nomi/shares fails with 403.
      final unauthPost = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares',
        signSigV4: false,
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotBurn.idTokenB64,
            'revoke_verifier_b64': slotBurn.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 600,
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(
        unauthPost.status,
        isIn(const <int>[401, 403]),
        reason: unauthPost.bodyText,
      );

      // Strict blind-only schema: S3MockEngine rejects smuggled legacy object/token
      // fields with 400; current live s3nomi CreateShareRequest silently zeroizes and
      // drops legacy fields without persisting or echoing them (flagged for upstream hardening).
      var smuggleSeed = 20;
      for (final forbidden in <String, Object?>{
        'bucket': 'smuggled-bucket',
        'key': 'shared/public_doc.bin',
        'revoke_token': slotBurn.revokeTokenB64,
        'revoke_token_b64': slotBurn.revokeTokenB64,
      }.entries) {
        final smuggleSlot = makeCapSlot(smuggleSeed++);
        final badMint = await wire.send(
          method: 'POST',
          path: '/_s3nomi/shares',
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'capsule_id_token_b64': smuggleSlot.idTokenB64,
              'revoke_verifier_b64': smuggleSlot.revokeVerifierB64,
              'capsule_b64': capsuleB64,
              'ttl_secs': 600,
              forbidden.key: forbidden.value,
            }),
          ),
          headers: const <String, String>{'content-type': 'application/json'},
        );
        if (target.isLiveDaemon) {
          expect(
            badMint.status,
            isIn(const <int>[201, 400]),
            reason:
                'Unexpected status for smuggled ${forbidden.key}: ${badMint.bodyText}',
          );
          if (badMint.status == 201) {
            expect(badMint.bodyText, isNot(contains('smuggled-bucket')));
            expect(badMint.bodyText, isNot(contains('shared/public_doc.bin')));
            expect(badMint.bodyText, isNot(contains(slotBurn.revokeTokenB64)));
          }
        } else {
          expect(
            badMint.status,
            equals(400),
            reason: 'Expected 400 when smuggling ${forbidden.key}',
          );
        }
      }

      // Collection listing GET /_s3nomi/shares without /{share_id} is disabled
      // (405 on S3MockEngine; 400 Bad Request on live s3nomi).
      final legacyList = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares',
        query: <String, String>{'bucket': workBucket},
      );
      expect(
        legacyList.status,
        target.isLiveDaemon ? isIn(const <int>[400, 405]) : equals(405),
        reason: legacyList.bodyText,
      );

      // 1. Canonical blind POST mint (max_opens == 1) + duplicate 409 Conflict.
      final mintBurn = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotBurn.idTokenB64,
            'revoke_verifier_b64': slotBurn.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 600,
            'max_opens': 1,
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(
        mintBurn.status,
        anyOf(equals(200), equals(201)),
        reason: mintBurn.bodyText,
      );
      final mintedBurnJson =
          jsonDecode(mintBurn.bodyText) as Map<String, dynamic>;
      expect(mintedBurnJson.containsKey('bucket'), isFalse);
      expect(mintedBurnJson.containsKey('key'), isFalse);
      final burnId = '${mintedBurnJson['share_id']}';
      expect(burnId, equals(slotBurn.shareId));
      expect(burnId, startsWith('sh_'));
      expect(burnId.length, equals(35));

      final dupMint = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotBurn.idTokenB64,
            'revoke_verifier_b64': slotBurn.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 600,
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(dupMint.status, equals(409));

      // 2. Unauthenticated POST /_s3nomi/shares/status returns active metadata for matching
      //    revoke_token_b64 and anti-oracle "not_found" for wrong revoke_token_b64.
      final statusBeforeHead = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares/status',
        signSigV4: false,
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'probes': <Map<String, String>>[
              <String, String>{
                'share_id': burnId,
                'revoke_token_b64': slotBurn.revokeTokenB64,
              },
              <String, String>{
                'share_id': burnId,
                'revoke_token_b64': slotWrongTok.revokeTokenB64,
              },
            ],
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(
        statusBeforeHead.status,
        equals(200),
        reason: statusBeforeHead.bodyText,
      );
      final probeResults =
          ((jsonDecode(statusBeforeHead.bodyText)
                      as Map<String, dynamic>)['results']
                  as List)
              .cast<Map<String, dynamic>>();
      expect(probeResults.length, equals(2));
      expect(probeResults[0]['status'], equals('active'));
      expect(probeResults[0]['open_count'], equals(0));
      expect(probeResults[0]['max_opens'], equals(1));
      expect(probeResults[0]['expires_at_ms'], isNotNull);
      expect(probeResults[0].containsKey('created_at_ms'), isFalse);
      expect(probeResults[1]['status'], equals('not_found'));

      // 3. Non-burning HEAD /_s3nomi/shares/{share_id} returns x-s3nomi-share-remaining-opens
      //    without incrementing open_count.
      final headShare = await wire.send(
        method: 'HEAD',
        path: '/_s3nomi/shares/$burnId',
        signSigV4: false,
      );
      expect(headShare.status, equals(200));
      expect(headShare.headers['x-s3nomi-share-remaining-opens'], equals('1'));

      final statusAfterHead = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares/status',
        signSigV4: false,
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'probes': <Map<String, String>>[
              <String, String>{
                'share_id': burnId,
                'revoke_token_b64': slotBurn.revokeTokenB64,
              },
            ],
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(statusAfterHead.status, equals(200));
      final afterHeadResults =
          ((jsonDecode(statusAfterHead.bodyText)
                      as Map<String, dynamic>)['results']
                  as List)
              .cast<Map<String, dynamic>>();
      expect(afterHeadResults[0]['open_count'], equals(0));

      // 4. First public GET consumes max_opens == 1; second GET returns 404/410.
      final pubOpen1 = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares/$burnId',
        signSigV4: false,
      );
      expect(_extractPublicShareCapsuleBytes(pubOpen1), equals(capsule));

      final pubOpen2 = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares/$burnId',
        signSigV4: false,
      );
      _expectShareExpiredOrRevoked(pubOpen2);

      // 5. Capability-authenticated DELETE /_s3nomi/shares/{share_id} (zero SigV4)
      //    rejects wrong token (403/404) without removing the capsule, and deletes on match.
      final mintRevoke = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotRevoke.idTokenB64,
            'revoke_verifier_b64': slotRevoke.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 600,
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(
        mintRevoke.status,
        anyOf(equals(200), equals(201)),
        reason: mintRevoke.bodyText,
      );
      final revokeId =
          '${(jsonDecode(mintRevoke.bodyText) as Map<String, dynamic>)['share_id']}';
      expect(revokeId, equals(slotRevoke.shareId));

      final delWrongTok = await wire.send(
        method: 'DELETE',
        path: '/_s3nomi/shares/$revokeId',
        signSigV4: false,
        headers: <String, String>{
          'x-s3nomi-share-revoke-token': slotWrongTok.revokeTokenB64,
        },
      );
      expect(delWrongTok.status, anyOf(equals(403), equals(404)));

      // Wrong-token DELETE must leave the share active.
      final headStillAlive = await wire.send(
        method: 'HEAD',
        path: '/_s3nomi/shares/$revokeId',
        signSigV4: false,
      );
      expect(headStillAlive.status, equals(200));

      final delShare = await wire.send(
        method: 'DELETE',
        path: '/_s3nomi/shares/$revokeId',
        signSigV4: false,
        headers: <String, String>{
          'x-s3nomi-share-revoke-token': slotRevoke.revokeTokenB64,
        },
      );
      expect(delShare.status, equals(204));

      final getRevoked = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares/$revokeId',
        signSigV4: false,
      );
      _expectShareExpiredOrRevoked(getRevoked);

      // 6. Anti-rebasing: swapping a real S3S\x01 capsule onto a different share_id fails AEAD AAD.
      final ownerSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: target.endpoint,
          tenant: target.tenant,
          bucket: workBucket,
          accessKey: target.accessKey,
          secretKey: target.secretKey,
          passphrase: 'WireSharesPass!2026',
        ),
      );
      addTearDown(ownerSession.dispose);
      expect((await ownerSession.verifyAndConnect()).isConnected, isTrue);

      var boundMeta = await ownerSession.uploadObjectWithOptions(
        key: 'shared/aad_rebind_check.bin',
        rawBytes: _deterministicPlaintext(256, seed: 109),
        isSync: true,
        standalone: true,
        bucket: workBucket,
      );
      if (!s3IsCommittedDatamap(boundMeta.dataMap)) {
        await target.triggerImmediateBatchFlush?.call();
        for (
          var i = 0;
          i < 40 && !s3IsCommittedDatamap(boundMeta.dataMap);
          i++
        ) {
          await Future<void>.delayed(const Duration(milliseconds: 500));
          final updates = await ownerSession.fetchPendingDatamaps(
            bucket: workBucket,
          );
          ownerSession.applyDatamapUpdates(
            updates: updates,
            bucket: workBucket,
          );
          final refreshed = ownerSession.getObjectMetadata(
            key: 'shared/aad_rebind_check.bin',
            bucket: workBucket,
          );
          if (refreshed != null) {
            boundMeta = refreshed;
          }
        }
      }
      expect(
        s3IsCommittedDatamap(boundMeta.dataMap),
        isTrue,
        reason: boundMeta.dataMap,
      );

      final createdReal = await ownerSession.createObjectShareLink(
        key: 'shared/aad_rebind_check.bin',
        bucket: workBucket,
        includeFilename: true,
        ttlSecs: BigInt.from(3600),
        maxOpens: BigInt.from(2),
        allowRawCiphertext: false,
        shareOrigin: target.endpoint,
      );
      final realHashIdx = createdReal.shareUrl.indexOf('#');
      expect(realHashIdx, greaterThan(0));
      final realFragment = createdReal.shareUrl.substring(realHashIdx + 1);

      final fetchedReal = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares/${createdReal.shareId}',
        signSigV4: false,
      );
      final realCapsuleBytes = _extractPublicShareCapsuleBytes(fetchedReal);

      final mintRebased = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotRebase.idTokenB64,
            'revoke_verifier_b64': slotRebase.revokeVerifierB64,
            'capsule_b64': base64UrlEncode(realCapsuleBytes)
                .replaceAll('=', ''),
            'ttl_secs': 600,
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(
        mintRebased.status,
        anyOf(equals(200), equals(201)),
        reason: mintRebased.bodyText,
      );

      final receiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(receiver.dispose);
      await expectLater(
        () => receiver.openSharedLinkCapsule(
          shareUrl: '${target.endpoint}/s/${slotRebase.shareId}#$realFragment',
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.shareCapsuleInvalid,
          ),
        ),
      );

      // 7. End-to-end client-side overwrite cascade and delete cascade revocation.
      final listedBeforeOverwrite = await ownerSession.listObjectShareLinks(
        key: 'shared/aad_rebind_check.bin',
        bucket: workBucket,
      );
      expect(
        listedBeforeOverwrite.map((e) => e.shareId),
        contains(createdReal.shareId),
      );

      var overwrittenMeta = await ownerSession.uploadObjectWithOptions(
        key: 'shared/aad_rebind_check.bin',
        rawBytes: _deterministicPlaintext(256, seed: 127),
        isSync: true,
        standalone: true,
        bucket: workBucket,
      );
      if (!s3IsCommittedDatamap(overwrittenMeta.dataMap)) {
        await target.triggerImmediateBatchFlush?.call();
        for (
          var i = 0;
          i < 40 && !s3IsCommittedDatamap(overwrittenMeta.dataMap);
          i++
        ) {
          await Future<void>.delayed(const Duration(milliseconds: 500));
          final updates = await ownerSession.fetchPendingDatamaps(
            bucket: workBucket,
          );
          ownerSession.applyDatamapUpdates(
            updates: updates,
            bucket: workBucket,
          );
          final refreshed = ownerSession.getObjectMetadata(
            key: 'shared/aad_rebind_check.bin',
            bucket: workBucket,
          );
          if (refreshed != null) {
            overwrittenMeta = refreshed;
          }
        }
      }
      expect(
        s3IsCommittedDatamap(overwrittenMeta.dataMap),
        isTrue,
        reason: overwrittenMeta.dataMap,
      );

      final getAfterOverwrite = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares/${createdReal.shareId}',
        signSigV4: false,
      );
      _expectShareExpiredOrRevoked(getAfterOverwrite);
      final listedAfterOverwrite = await ownerSession.listObjectShareLinks(
        key: 'shared/aad_rebind_check.bin',
        bucket: workBucket,
      );
      expect(
        listedAfterOverwrite.map((e) => e.shareId),
        isNot(contains(createdReal.shareId)),
      );
      await expectLater(
        () => receiver.openSharedLinkCapsule(shareUrl: createdReal.shareUrl),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.shareLinkExpiredOrRevoked,
          ),
        ),
      );

      final createdForDelete = await ownerSession.createObjectShareLink(
        key: 'shared/aad_rebind_check.bin',
        bucket: workBucket,
        includeFilename: false,
        ttlSecs: BigInt.from(3600),
        maxOpens: BigInt.from(2),
        allowRawCiphertext: false,
        shareOrigin: target.endpoint,
      );
      final listedBeforeDelete = await ownerSession.listObjectShareLinks(
        key: 'shared/aad_rebind_check.bin',
        bucket: workBucket,
      );
      expect(
        listedBeforeDelete.map((e) => e.shareId),
        contains(createdForDelete.shareId),
      );

      await ownerSession.deleteRemoteObjects(
        keys: const <String>['shared/aad_rebind_check.bin'],
        bucket: workBucket,
      );

      final getAfterDelete = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares/${createdForDelete.shareId}',
        signSigV4: false,
      );
      _expectShareExpiredOrRevoked(getAfterDelete);
      final listedAfterDelete = await ownerSession.listObjectShareLinks(
        key: 'shared/aad_rebind_check.bin',
        bucket: workBucket,
      );
      expect(
        listedAfterDelete.map((e) => e.shareId),
        isNot(contains(createdForDelete.shareId)),
      );
      await expectLater(
        () =>
            receiver.openSharedLinkCapsule(shareUrl: createdForDelete.shareUrl),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.shareLinkExpiredOrRevoked,
          ),
        ),
      );

      // 8. Legal takedown via loopback Bearer admin API returns HTTP 451 ShareLinkDisabledLegal
      //    and coarsens expires_at_ms upward to the hour (>=3600s) / minute (<3600s) boundary.
      final beforeShortMs = DateTime.now().millisecondsSinceEpoch;
      final mintShort = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': makeCapSlot(6).idTokenB64,
            'revoke_verifier_b64': makeCapSlot(6).revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 300,
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      final afterShortMs = DateTime.now().millisecondsSinceEpoch;
      expect(mintShort.status, equals(201), reason: mintShort.bodyText);
      final shortJson = jsonDecode(mintShort.bodyText) as Map<String, dynamic>;
      expect(shortJson.containsKey('created_at_ms'), isFalse);
      final shortExpiresAt = shortJson['expires_at_ms'] as int;
      expect(
        shortExpiresAt % 60000,
        equals(0),
        reason:
            'Short TTL shares must coarsen expires_at_ms to 1-minute boundary',
      );
      expect(
        shortExpiresAt,
        inInclusiveRange(
          S3MockEngine.coarsenExpiryMs(beforeShortMs, 300),
          S3MockEngine.coarsenExpiryMs(afterShortMs, 300),
        ),
        reason: 'Short TTL shares must round expires_at_ms upward to the next minute boundary',
      );

      final beforeLegalMs = DateTime.now().millisecondsSinceEpoch;
      final mintLegal = await wire.send(
        method: 'POST',
        path: '/_s3nomi/shares',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'capsule_id_token_b64': slotLegal.idTokenB64,
            'revoke_verifier_b64': slotLegal.revokeVerifierB64,
            'capsule_b64': capsuleB64,
            'ttl_secs': 3600,
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      final afterLegalMs = DateTime.now().millisecondsSinceEpoch;
      expect(mintLegal.status, equals(201), reason: mintLegal.bodyText);
      final legalJson = jsonDecode(mintLegal.bodyText) as Map<String, dynamic>;
      expect(legalJson.containsKey('created_at_ms'), isFalse);
      final legalExpiresAt = legalJson['expires_at_ms'] as int;
      expect(
        legalExpiresAt % 3600000,
        equals(0),
        reason:
            'Hourly+ TTL shares must coarsen expires_at_ms to 1-hour boundary',
      );
      expect(
        legalExpiresAt,
        inInclusiveRange(
          S3MockEngine.coarsenExpiryMs(beforeLegalMs, 3600),
          S3MockEngine.coarsenExpiryMs(afterLegalMs, 3600),
        ),
        reason: 'Hourly+ TTL shares must round expires_at_ms upward to the next hour boundary',
      );

      await _withContractAdminToken(target, wire, (adminToken) async {
        final disableReq = await wire.send(
          method: 'POST',
          path: '/_s3nomi/admin/shares/${slotLegal.shareId}/takedown',
          signSigV4: false,
          headers: <String, String>{
            'authorization': 'Bearer $adminToken',
            'content-type': 'application/json',
          },
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'reason': 'dmca',
              'notice_ref': 'dmca-contract-share-test',
              'strike_threshold': 99,
            }),
          ),
        );
        expect(disableReq.status, equals(200), reason: disableReq.bodyText);
      });

      final getLegal = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares/${slotLegal.shareId}',
        signSigV4: false,
      );
      expect(getLegal.status, equals(451));
      expect(getLegal.bodyText, contains('ShareLinkDisabledLegal'));
    });

    test('x-amz-meta-s3n-bind round-trip, CopyObject REPLACE, and .s3nomi-vault-epoch.v3 412 preconditions', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('s3nbind-cond');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'WireBindPrecondPass!2026',
        plaintext: _deterministicPlaintext(320, seed: 113),
      );

      const bindTagAlpha = 'v3bind-alpha-00112233445566778899';
      const bindTagOmega = 'v3bind-omega-99887766554433221100';

      final putBound = await wire.send(
        method: 'PUT',
        path: '/$workBucket/wire/bound.bin',
        body: sealed,
        headers: const <String, String>{
          'x-amz-meta-s3n-bind': bindTagAlpha,
          'x-amz-meta-client-tag': 'alpha-tag',
        },
      );
      expect(putBound.status, equals(200), reason: putBound.bodyText);

      final headBound = await wire.send(
        method: 'HEAD',
        path: '/$workBucket/wire/bound.bin',
      );
      expect(headBound.status, equals(200));
      expect(headBound.headers['x-amz-meta-s3n-bind'], equals(bindTagAlpha));
      expect(headBound.headers['x-amz-meta-client-tag'], equals('alpha-tag'));

      final getBound = await wire.send(
        method: 'GET',
        path: '/$workBucket/wire/bound.bin',
      );
      expect(getBound.status, equals(200));
      expect(getBound.headers['x-amz-meta-s3n-bind'], equals(bindTagAlpha));

      // CopyObject COPY preserves x-amz-meta-s3n-bind; REPLACE overrides it.
      final copyPreserve = await wire.send(
        method: 'PUT',
        path: '/$workBucket/wire/bound_copy.bin',
        headers: <String, String>{
          'x-amz-copy-source': '/$workBucket/wire/bound.bin',
          'x-amz-metadata-directive': 'COPY',
        },
      );
      expect(copyPreserve.status, equals(200), reason: copyPreserve.bodyText);
      final headCopy = await wire.send(
        method: 'HEAD',
        path: '/$workBucket/wire/bound_copy.bin',
      );
      expect(headCopy.status, equals(200));
      expect(headCopy.headers['x-amz-meta-s3n-bind'], equals(bindTagAlpha));

      final copyReplace = await wire.send(
        method: 'PUT',
        path: '/$workBucket/wire/bound_replaced.bin',
        headers: <String, String>{
          'x-amz-copy-source': '/$workBucket/wire/bound.bin',
          'x-amz-metadata-directive': 'REPLACE',
          'x-amz-meta-s3n-bind': bindTagOmega,
        },
      );
      expect(copyReplace.status, equals(200), reason: copyReplace.bodyText);
      final headReplaced = await wire.send(
        method: 'HEAD',
        path: '/$workBucket/wire/bound_replaced.bin',
      );
      expect(headReplaced.status, equals(200));
      expect(headReplaced.headers['x-amz-meta-s3n-bind'], equals(bindTagOmega));

      // Conditional CAS semantics for `.s3nomi-vault-epoch.v3`.
      final epochPayloadV1 = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'EpochPrecondPass!2026',
        plaintext: _deterministicPlaintext(96, seed: 117),
      );
      final epochCreate = await wire.send(
        method: 'PUT',
        path: '/$workBucket/.s3nomi-vault-epoch.v3',
        body: epochPayloadV1,
        headers: const <String, String>{'if-none-match': '*'},
      );
      expect(epochCreate.status, equals(200), reason: epochCreate.bodyText);
      final epochEtag1 = (epochCreate.headers['etag'] ?? '').trim();
      expect(epochEtag1, isNotEmpty);

      // Second create with `If-None-Match: *` MUST fail with 412 PreconditionFailed.
      final epochDupCreate = await wire.send(
        method: 'PUT',
        path: '/$workBucket/.s3nomi-vault-epoch.v3',
        body: epochPayloadV1,
        headers: const <String, String>{'if-none-match': '*'},
      );
      expect(epochDupCreate.status, equals(412));

      // Update with mismatched `If-Match` MUST fail with 412 PreconditionFailed.
      final epochWrongCas = await wire.send(
        method: 'PUT',
        path: '/$workBucket/.s3nomi-vault-epoch.v3',
        body: epochPayloadV1,
        headers: const <String, String>{'if-match': '"wrong-etag-000"'},
      );
      expect(epochWrongCas.status, equals(412));

      // Update with matching `If-Match` succeeds with 200.
      final epochPayloadV2 = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'EpochPrecondPass!2026',
        plaintext: _deterministicPlaintext(128, seed: 119),
      );
      final epochGoodCas = await wire.send(
        method: 'PUT',
        path: '/$workBucket/.s3nomi-vault-epoch.v3',
        body: epochPayloadV2,
        headers: <String, String>{'if-match': epochEtag1},
      );
      expect(epochGoodCas.status, equals(200), reason: epochGoodCas.bodyText);
    });

    test('GetBucketVersioning and PutBucketVersioning wire contract (Suspended, EconomicCoalesced, StrictS3)', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('versioning');
      final seedPayload = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'VersioningSeedPass!2026',
        plaintext: _deterministicPlaintext(256, seed: 121),
      );
      final seedPut = await wire.send(
        method: 'PUT',
        path: '/$workBucket/wire/ver_seed.bin',
        body: seedPayload,
      );
      expect(seedPut.status, equals(200), reason: seedPut.bodyText);

      // Initial GET /{bucket}?versioning succeeds cleanly.
      final getInitial = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
      );
      expect(getInitial.status, equals(200), reason: getInitial.bodyText);
      expect(getInitial.bodyText, contains('<VersioningConfiguration'));

      // Empty XML body without <Status> is rejected (live & mock consistency).
      final putMalformed = await wire.send(
        method: 'PUT',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
        body: utf8.encode(
          '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>',
        ),
        headers: const <String, String>{'content-type': 'application/xml'},
      );
      expect(putMalformed.status, equals(400));

      // Transition to EconomicCoalesced.
      final putEconomic = await wire.send(
        method: 'PUT',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
        body: utf8.encode(
          '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
          '<Status>Enabled</Status></VersioningConfiguration>',
        ),
        headers: const <String, String>{
          'content-type': 'application/xml',
          'x-s3nomi-versioning-mode': 'economic-coalesced',
        },
      );
      expect(putEconomic.status, equals(200), reason: putEconomic.bodyText);

      final getEconomic = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
      );
      expect(getEconomic.status, equals(200));
      expect(getEconomic.bodyText, contains('<Status>Enabled</Status>'));
      final ecoHdr = (getEconomic.headers['x-s3nomi-versioning-mode'] ?? '')
          .trim()
          .toLowerCase();
      expect(
        ecoHdr.isEmpty || ecoHdr.contains('economic') || ecoHdr == 'coalesced',
        isTrue,
        reason: 'Unexpected economic mode header: $ecoHdr',
      );

      // Transition to StrictS3.
      final putStrict = await wire.send(
        method: 'PUT',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
        body: utf8.encode(
          '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
          '<Status>Enabled</Status></VersioningConfiguration>',
        ),
        headers: const <String, String>{
          'content-type': 'application/xml',
          'x-s3nomi-versioning-mode': 'strict-s3',
        },
      );
      expect(putStrict.status, equals(200), reason: putStrict.bodyText);

      final getStrict = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
      );
      expect(getStrict.status, equals(200));
      expect(getStrict.bodyText, contains('<Status>Enabled</Status>'));
      expect(
        (getStrict.headers['x-s3nomi-versioning-mode'] ?? '').toLowerCase(),
        contains('strict'),
      );

      // Transition to Unversioned (<Status>Suspended</Status>).
      final putSuspended = await wire.send(
        method: 'PUT',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
        body: utf8.encode(
          '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
          '<Status>Suspended</Status></VersioningConfiguration>',
        ),
        headers: const <String, String>{'content-type': 'application/xml'},
      );
      expect(putSuspended.status, equals(200), reason: putSuspended.bodyText);

      final getSuspended = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'versioning': ''},
      );
      expect(getSuspended.status, equals(200));
      expect(getSuspended.bodyText, contains('<Status>Suspended</Status>'));
    });

    test('In-band /_s3nomi/notices inbox + ack via admin share takedown, lapsed_natural_expiry manifest rescue, and suspended_abuse 403 isolation', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      await _withContractAdminToken(target, wire, (adminToken) async {
        final ephemeralTenantId = 'wire-notices-$runToken-${++bucketCounter}';
        final workBucket = nextIsolatedBucket('notices-rescue');
        final tenantCreds = await _onboardContractTenant(
          target: target,
          wire: wire,
          adminToken: adminToken,
          tenantId: ephemeralTenantId,
          bucket: workBucket,
          durationDays: 1,
        );
        final tenantTarget = target.withCredentials(
          accessKey: tenantCreds.accessKey,
          secretKey: tenantCreds.secretKey,
          tenant: tenantCreds.tenantId,
          bucket: tenantCreds.bucket,
        );
        final tenantWire = _WireSigV4Client(tenantTarget);
        addTearDown(tenantWire.close);

        final sealed = await _sealV3Bytes(
          tenantId: tenantCreds.tenantId,
          passphrase: 'NoticeRescuePass!2026',
          plaintext: _deterministicPlaintext(256, seed: 131),
        );
        await _putStandaloneOrAwaitCommit(
          wire: tenantWire,
          target: tenantTarget,
          bucket: tenantCreds.bucket,
          key: 'rescue/doc.bin',
          body: sealed,
        );

        // Zero-copy clone 119 long-key objects (120 total <= 128 single-page
        // non-streaming manifest batch threshold on s3nomi) so each manifest
        // response is ~150+ KiB and exhausts the 64 MiB lapsed rescue reserve cleanly.
        final keyPad = 'x' * 880;
        const cloneCount = 119;
        for (var start = 0; start < cloneCount; start += 16) {
          final end = (start + 16 < cloneCount) ? start + 16 : cloneCount;
          final copies = await Future.wait<_RawHttpResponse>(
            List<Future<_RawHttpResponse>>.generate(end - start, (offset) {
              final idx = (start + offset).toString().padLeft(3, '0');
              return tenantWire.send(
                method: 'PUT',
                path: '/${tenantCreds.bucket}/rescue/p$idx-$keyPad',
                headers: <String, String>{
                  'x-amz-copy-source': '/${tenantCreds.bucket}/rescue/doc.bin',
                },
              );
            }),
          );
          for (final copyResp in copies) {
            expect(copyResp.status, equals(200), reason: copyResp.bodyText);
          }
        }

        // Mint a real S3S\x01 share capsule owned by the ephemeral tenant, then take it down
        // via loopback Bearer-authenticated POST /_s3nomi/admin/shares/{share_id}/takedown.
        final capsule = Uint8List(360)
          ..[0] = 0x53
          ..[1] = 0x33
          ..[2] = 0x53
          ..[3] = 0x01;
        for (var i = 4; i < capsule.length; i++) {
          capsule[i] = ((i * 37 + 11) ^ 0x5A) & 0xFF;
        }
        final idToken = Uint8List.fromList(
          List<int>.generate(24, (i) => ((i + 3) * 17 + bucketCounter) & 0xFF),
        );
        final revokeToken = Uint8List.fromList(
          List<int>.generate(32, (i) => ((i + 5) * 23 + bucketCounter) & 0xFF),
        );
        final shareId = S3MockEngine.deriveShareIdFromToken(idToken);
        final mintShare = await tenantWire.send(
          method: 'POST',
          path: '/_s3nomi/shares',
          headers: const <String, String>{'content-type': 'application/json'},
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'capsule_id_token_b64': base64UrlEncode(idToken)
                  .replaceAll('=', ''),
              'revoke_verifier_b64': S3MockEngine.deriveShareRevokeVerifierB64(
                revokeToken,
              ),
              'capsule_b64': base64UrlEncode(capsule).replaceAll('=', ''),
              'ttl_secs': 3600,
            }),
          ),
        );
        expect(mintShare.status, equals(201), reason: mintShare.bodyText);

        final takedownResp = await wire.send(
          method: 'POST',
          path: '/_s3nomi/admin/shares/$shareId/takedown',
          signSigV4: false,
          headers: <String, String>{
            'authorization': 'Bearer $adminToken',
            'content-type': 'application/json',
          },
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'reason': 'dmca',
              'notice_ref': 'dmca-notice-contract-$runToken',
              'tenant_id': tenantCreds.tenantId,
              'bucket': tenantCreds.bucket,
              'strike_threshold': 99,
            }),
          ),
        );
        expect(takedownResp.status, equals(200), reason: takedownResp.bodyText);

        final getDisabled = await wire.send(
          method: 'GET',
          path: '/_s3nomi/shares/$shareId',
          signSigV4: false,
        );
        expect(getDisabled.status, equals(451), reason: getDisabled.bodyText);
        expect(getDisabled.bodyText, contains('ShareLinkDisabledLegal'));

        // Normal S3 ListObjectsV2 emits x-s3nomi-pending-notices: 1.
        final listWithNotice = await tenantWire.send(
          method: 'GET',
          path: '/${tenantCreds.bucket}',
          query: const <String, String>{'list-type': '2'},
        );
        expect(listWithNotice.status, equals(200));
        expect(listWithNotice.headers['x-s3nomi-pending-notices'], equals('1'));

        // Fetch wrapped /_s3nomi/notices via SigV4.
        final listNotices = await tenantWire.send(
          method: 'GET',
          path: '/_s3nomi/notices',
        );
        expect(listNotices.status, equals(200), reason: listNotices.bodyText);
        final wrappedNotices =
            jsonDecode(listNotices.bodyText) as Map<String, dynamic>;
        expect(wrappedNotices['pending_notices'], equals(1));
        final decodedNotices = wrappedNotices['notices'] as List<dynamic>;
        expect(decodedNotices.length, equals(1));
        final notice = decodedNotices.first as Map<String, dynamic>;
        final noticeId = notice['notice_id'] as String;
        expect(noticeId, isNotEmpty);
        expect(notice['created_at_ms'], isA<int>());
        expect(notice['kind'], isA<String>());
        expect(notice['acknowledged'], isFalse);

        // Missing notice ID ack rejects cleanly with 404/400.
        final missingAck = await tenantWire.send(
          method: 'POST',
          path: '/_s3nomi/notices/contract-missing-notice/ack',
        );
        expect(
          missingAck.status,
          anyOf(equals(404), equals(400)),
          reason: missingAck.bodyText,
        );

        // Acknowledge notice -> canonical ack body & header drops to absent/0.
        final ackResp = await tenantWire.send(
          method: 'POST',
          path: '/_s3nomi/notices/$noticeId/ack',
        );
        expect(ackResp.status, equals(200), reason: ackResp.bodyText);
        final ackBody = jsonDecode(ackResp.bodyText) as Map<String, dynamic>;
        expect(ackBody['status'], equals('acknowledged'));
        expect(ackBody['notice_id'], equals(noticeId));

        final listAfterAck = await tenantWire.send(
          method: 'GET',
          path: '/${tenantCreds.bucket}',
          query: const <String, String>{'list-type': '2'},
        );
        expect(listAfterAck.status, equals(200));
        expect(
          listAfterAck.headers['x-s3nomi-pending-notices'],
          anyOf(isNull, equals('0')),
        );

        // Transition tenant to lapsed_natural_expiry via loopback admin onboard API
        // using identical order_type='deactivate' + reason='subscription_deleted' payload
        // across both S3MockEngine and live s3nomi.
        final lapsePayload = <String, Object?>{
          'order_type': 'deactivate',
          'tenant_id': tenantCreds.tenantId,
          'revocation_id': 'sub_del:$runToken-$bucketCounter',
          'reason': 'subscription_deleted',
        };
        final lapseResp = await wire.send(
          method: 'POST',
          path: '/_s3nomi/admin/onboard',
          signSigV4: false,
          headers: <String, String>{
            'authorization': 'Bearer $adminToken',
            'content-type': 'application/json',
          },
          body: utf8.encode(jsonEncode(lapsePayload)),
        );
        expect(lapseResp.status, equals(200), reason: lapseResp.bodyText);
        final lapseJson =
            jsonDecode(lapseResp.bodyText) as Map<String, dynamic>;
        expect(
          lapseJson['deactivation_reason'],
          equals('lapsed_natural_expiry'),
        );

        final lapsedList = await tenantWire.send(
          method: 'GET',
          path: '/${tenantCreds.bucket}',
          query: const <String, String>{'list-type': '2'},
        );
        expect(lapsedList.status, equals(403));

        final rescueManifest = await tenantWire.send(
          method: 'GET',
          path: '/_s3nomi/manifest/${tenantCreds.bucket}',
        );
        expect(
          rescueManifest.status,
          equals(200),
          reason: rescueManifest.bodyText,
        );
        expect(
          rescueManifest.headers['x-s3nomi-deactivation-reason'],
          equals('lapsed_natural_expiry'),
        );
        final manifestEntries =
            jsonDecode(rescueManifest.bodyText) as List<dynamic>;
        expect(
          manifestEntries.any(
            (e) => (e as Map<String, dynamic>)['key'] == 'rescue/doc.bin',
          ),
          isTrue,
        );

        // Deterministically exhaust the 64 MiB lapsed_natural_expiry manifest rescue
        // wire-byte cap (200 -> 429) on both S3MockEngine and live s3nomi.
        const rescueCapBytes = 64 * 1024 * 1024;
        final singleRespBytes = rescueManifest.body.length;
        expect(
          singleRespBytes,
          greaterThan(1024),
          reason: 'Seeded manifest response must carry substantial wire bytes for deterministic exhaustion',
        );
        var consumedRescueBytes = singleRespBytes;
        final maxRequests = (rescueCapBytes ~/ singleRespBytes) + 32;
        _RawHttpResponse? exhaustedResp;
        var requestsSent = 1;
        while (exhaustedResp == null && requestsSent < maxRequests) {
          final approxLeft =
              ((rescueCapBytes - consumedRescueBytes) / singleRespBytes).ceil();
          final batchSize = approxLeft > 12 ? 8 : 1;
          final batch = await Future.wait<_RawHttpResponse>(
            List<Future<_RawHttpResponse>>.generate(
              batchSize,
              (_) => tenantWire.send(
                method: 'GET',
                path: '/_s3nomi/manifest/${tenantCreds.bucket}',
              ),
            ),
          );
          var sawSlowDown = false;
          for (final resp in batch) {
            requestsSent++;
            if (resp.status == 200) {
              consumedRescueBytes += resp.body.length;
              expect(
                resp.headers['x-s3nomi-deactivation-reason'],
                equals('lapsed_natural_expiry'),
              );
            } else if (resp.status == 429) {
              final lowerBody = resp.bodyText.toLowerCase();
              if (lowerBody.contains('slowdown') ||
                  lowerBody.contains('rate limit')) {
                sawSlowDown = true;
                continue;
              }
              exhaustedResp = resp;
              break;
            } else {
              fail(
                'Unexpected status ${resp.status} during lapsed manifest rescue exhaustion: ${resp.bodyText}',
              );
            }
          }
          if (sawSlowDown && exhaustedResp == null) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        }
        expect(
          exhaustedResp,
          isNotNull,
          reason:
              'Expected HTTP 429 after exhausting 64 MiB lapsed manifest rescue cap '
              '(consumed $consumedRescueBytes bytes in $requestsSent requests, singleRespBytes=$singleRespBytes)',
        );
        expect(exhaustedResp!.status, equals(429));
        expect(
          exhaustedResp.headers['x-s3nomi-deactivation-reason'],
          equals('lapsed_natural_expiry'),
        );
        final postExhaustResp = await tenantWire.send(
          method: 'GET',
          path: '/_s3nomi/manifest/${tenantCreds.bucket}',
        );
        expect(postExhaustResp.status, equals(429));
        expect(
          postExhaustResp.headers['x-s3nomi-deactivation-reason'],
          equals('lapsed_natural_expiry'),
        );
        expect(
          postExhaustResp.bodyText.toLowerCase().contains('slowdown'),
          isFalse,
          reason:
              'Post-exhaustion 429 must be rescue egress exhaustion, not rate limiting: ${postExhaustResp.bodyText}',
        );

        // Transition tenant to suspended_abuse via POST /_s3nomi/admin/tenant/suspend:
        // both normal S3 ops AND manifest rescue must reject with 403 suspended_abuse.
        final suspendResp = await wire.send(
          method: 'POST',
          path: '/_s3nomi/admin/tenant/suspend',
          signSigV4: false,
          headers: <String, String>{
            'authorization': 'Bearer $adminToken',
            'content-type': 'application/json',
          },
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'tenant_id': tenantCreds.tenantId,
              'is_active': false,
              'reason': 'abuse',
            }),
          ),
        );
        expect(suspendResp.status, equals(200), reason: suspendResp.bodyText);
        final suspendJson =
            jsonDecode(suspendResp.bodyText) as Map<String, dynamic>;
        expect(suspendJson['deactivation_reason'], equals('suspended_abuse'));

        final suspendedList = await tenantWire.send(
          method: 'GET',
          path: '/${tenantCreds.bucket}',
          query: const <String, String>{'list-type': '2'},
        );
        expect(suspendedList.status, equals(403));

        final suspendedManifest = await tenantWire.send(
          method: 'GET',
          path: '/_s3nomi/manifest/${tenantCreds.bucket}',
        );
        expect(suspendedManifest.status, equals(403));
        expect(
          suspendedManifest.headers['x-s3nomi-deactivation-reason'],
          equals('suspended_abuse'),
        );
      });
    });

    test('Mutating SigV4 replay rejection versus distinct amz-sdk-invocation-id and ±900s clock skew', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('sigv4-replay');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'ReplaySkewPass!2026',
        plaintext: _deterministicPlaintext(256, seed: 141),
      );

      final fixedNow = DateTime.now().toUtc();
      const fixedInvId = 'replay-fixed-invocation-0001';

      // Seed object so bucket exists, then test zero-body mutating DELETE replay
      // (avoids TCP RST/broken-pipe races when HTTP/1.1 servers return 403 pre-body).
      final seedPut = await wire.send(
        method: 'PUT',
        path: '/$workBucket/replay/obj.bin',
        body: sealed,
      );
      expect(seedPut.status, equals(200), reason: seedPut.bodyText);

      final firstDelete = await wire.send(
        method: 'DELETE',
        path: '/$workBucket/replay/obj.bin',
        dateOverride: fixedNow,
        invocationIdOverride: fixedInvId,
      );
      expect(firstDelete.status, equals(204), reason: firstDelete.bodyText);

      // Exact replay (identical timestamp, headers, and amz-sdk-invocation-id) must reject 403.
      final replayedDelete = await wire.send(
        method: 'DELETE',
        path: '/$workBucket/replay/obj.bin',
        dateOverride: fixedNow,
        invocationIdOverride: fixedInvId,
      );
      expect(
        replayedDelete.status,
        equals(403),
        reason: replayedDelete.bodyText,
      );

      // Distinct amz-sdk-invocation-id with identical timestamp must succeed with 204.
      final distinctInvDelete = await wire.send(
        method: 'DELETE',
        path: '/$workBucket/replay/obj.bin',
        dateOverride: fixedNow,
        invocationIdOverride: 'replay-distinct-invocation-0002',
      );
      expect(
        distinctInvDelete.status,
        equals(204),
        reason: distinctInvDelete.bodyText,
      );

      // Clock skew within ±900s (±890s) is accepted; outside ±900s (±901s) rejects 403.
      for (final skew in const <Duration>[
        Duration(seconds: 890),
        Duration(seconds: -890),
      ]) {
        final okSkewed = await wire.send(
          method: 'GET',
          path: '/',
          dateOverride: DateTime.now().toUtc().add(skew),
        );
        expect(
          okSkewed.status,
          equals(200),
          reason:
              'Clock skew ${skew.inSeconds}s must be accepted: ${okSkewed.bodyText}',
        );
      }

      for (final skew in const <Duration>[
        Duration(seconds: 901),
        Duration(seconds: -901),
      ]) {
        final skewed = await wire.send(
          method: 'GET',
          path: '/',
          dateOverride: DateTime.now().toUtc().add(skew),
        );
        expect(skewed.status, equals(403), reason: skewed.bodyText);
        expect(
          _extractFirstXmlTag(skewed.bodyText, 'Code'),
          equals('RequestTimeTooSkewed'),
        );
      }
    });

    test('Cross-tenant bucket access isolation returns 403 across object and listing operations', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final ownerBucket = nextIsolatedBucket('iso-owner');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'CrossTenantPass!2026',
        plaintext: _deterministicPlaintext(256, seed: 151),
      );
      expect(
        (await wire.send(
          method: 'PUT',
          path: '/$ownerBucket/secret.bin',
          body: sealed,
        )).status,
        equals(200),
      );

      await _withContractAdminToken(target, wire, (adminToken) async {
        final otherTenantId = 'wire-other-$runToken-${++bucketCounter}';
        final otherBucket = nextIsolatedBucket('iso-other');
        final otherCreds = await _onboardContractTenant(
          target: target,
          wire: wire,
          adminToken: adminToken,
          tenantId: otherTenantId,
          bucket: otherBucket,
        );
        final otherWire = _WireSigV4Client(
          target.withCredentials(
            accessKey: otherCreds.accessKey,
            secretKey: otherCreds.secretKey,
            tenant: otherCreds.tenantId,
            bucket: otherCreds.bucket,
          ),
        );
        addTearDown(otherWire.close);

        for (final check
            in <
              ({
                String method,
                String path,
                Map<String, String> query,
                List<int> body,
              })
            >[
              (
                method: 'GET',
                path: '/$ownerBucket/secret.bin',
                query: const <String, String>{},
                body: const <int>[],
              ),
              (
                method: 'HEAD',
                path: '/$ownerBucket/secret.bin',
                query: const <String, String>{},
                body: const <int>[],
              ),
              (
                method: 'PUT',
                path: '/$ownerBucket/hijack.bin',
                query: const <String, String>{},
                body: sealed,
              ),
              (
                method: 'DELETE',
                path: '/$ownerBucket/secret.bin',
                query: const <String, String>{},
                body: const <int>[],
              ),
              (
                method: 'GET',
                path: '/$ownerBucket',
                query: const <String, String>{'list-type': '2'},
                body: const <int>[],
              ),
            ]) {
          final resp = await otherWire.send(
            method: check.method,
            path: check.path,
            query: check.query,
            body: check.body,
          );
          expect(
            resp.status,
            equals(403),
            reason:
                'Cross-tenant ${check.method} ${check.path} must return 403, got ${resp.status}: ${resp.bodyText}',
          );
        }
      });
    });

    test('Full-stream 64 KiB head and tail zero-knowledge inspection rejects embedded plaintext on PutObject and UploadPart continuation', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('zk-fullstream');
      final validSealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'ZkFullStreamPass!2026',
        plaintext: _deterministicPlaintext(72 * 1024, seed: 161),
      );
      final plaintextTail = Uint8List.fromList(
        utf8.encode(
          'UNENCRYPTED_TAIL_PLAINTEXT_SENTINEL_'.padRight(64 * 1024, 'A'),
        ),
      );

      // PutObject: valid 64 KiB+ sealed prefix followed by 64 KiB plaintext tail must reject 403.
      final poisonedPutBytes =
          (BytesBuilder(copy: false)
                ..add(validSealed.sublist(0, 64 * 1024))
                ..add(plaintextTail))
              .takeBytes();
      final putResp = await wire.send(
        method: 'PUT',
        path: '/$workBucket/poisoned_tail.bin',
        body: poisonedPutBytes,
      );
      expect(putResp.status, equals(403), reason: putResp.bodyText);
      expect(
        _extractFirstXmlTag(putResp.bodyText, 'Code'),
        equals('AccessDenied'),
      );

      // UploadPart(partNumber >= 2): plaintext continuation tail must reject 403 while valid sealed bytes succeed.
      final initResp = await wire.send(
        method: 'POST',
        path: '/$workBucket/mpu/zk_cont.bin',
        query: const <String, String>{'uploads': ''},
      );
      expect(initResp.status, equals(200), reason: initResp.bodyText);
      final uploadId = _extractFirstXmlTag(initResp.bodyText, 'UploadId')!;
      addTearDown(
        () => wire.send(
          method: 'DELETE',
          path: '/$workBucket/mpu/zk_cont.bin',
          query: <String, String>{'uploadId': uploadId},
        ),
      );

      final contReject = await wire.send(
        method: 'PUT',
        path: '/$workBucket/mpu/zk_cont.bin',
        query: <String, String>{'partNumber': '2', 'uploadId': uploadId},
        body: plaintextTail,
      );
      expect(contReject.status, equals(403), reason: contReject.bodyText);
      expect(
        _extractFirstXmlTag(contReject.bodyText, 'Code'),
        equals('AccessDenied'),
      );

      final contSandwichReject = await wire.send(
        method: 'PUT',
        path: '/$workBucket/mpu/zk_cont.bin',
        query: <String, String>{'partNumber': '2', 'uploadId': uploadId},
        body: poisonedPutBytes,
      );
      expect(
        contSandwichReject.status,
        equals(403),
        reason: contSandwichReject.bodyText,
      );
      expect(
        _extractFirstXmlTag(contSandwichReject.bodyText, 'Code'),
        equals('AccessDenied'),
      );

      final contOk = await wire.send(
        method: 'PUT',
        path: '/$workBucket/mpu/zk_cont.bin',
        query: <String, String>{'partNumber': '2', 'uploadId': uploadId},
        body: validSealed.sublist(0, 16 * 1024),
      );
      expect(contOk.status, equals(200), reason: contOk.bodyText);
    });

    test('Multipart validation enforces 5 MiB EntityTooSmall, InvalidPartOrder, ListParts parity, and BLAKE3 composite -N ETag', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('mpu-validate');
      const key = 'mpu/validated.bin';
      const totalPlainLen = 5 * 1024 * 1024 + 16 * 1024;
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'MpuValidatePass!2026',
        plaintext: _deterministicPlaintext(totalPlainLen, seed: 171),
      );

      // 1. Non-final part smaller than 5 MiB rejects with 400 EntityTooSmall.
      final smallCreate = await wire.send(
        method: 'POST',
        path: '/$workBucket/mpu/too_small.bin',
        query: const <String, String>{'uploads': ''},
      );
      expect(smallCreate.status, equals(200), reason: smallCreate.bodyText);
      final smallId = _extractFirstXmlTag(smallCreate.bodyText, 'UploadId')!;
      final smallP1 = await wire.send(
        method: 'PUT',
        path: '/$workBucket/mpu/too_small.bin',
        query: <String, String>{'partNumber': '1', 'uploadId': smallId},
        body: sealed.sublist(0, 32 * 1024),
      );
      final smallP2 = await wire.send(
        method: 'PUT',
        path: '/$workBucket/mpu/too_small.bin',
        query: <String, String>{'partNumber': '2', 'uploadId': smallId},
        body: sealed.sublist(32 * 1024, 64 * 1024),
      );
      expect(smallP1.status, equals(200));
      expect(smallP2.status, equals(200));

      final smallComplete = await wire.send(
        method: 'POST',
        path: '/$workBucket/mpu/too_small.bin',
        query: <String, String>{'uploadId': smallId},
        headers: const <String, String>{'content-type': 'application/xml'},
        body: utf8.encode(
          '<CompleteMultipartUpload>'
          '<Part><PartNumber>1</PartNumber><ETag>${smallP1.headers['etag']}</ETag></Part>'
          '<Part><PartNumber>2</PartNumber><ETag>${smallP2.headers['etag']}</ETag></Part>'
          '</CompleteMultipartUpload>',
        ),
      );
      expect(smallComplete.status, equals(400), reason: smallComplete.bodyText);
      expect(
        _extractFirstXmlTag(smallComplete.bodyText, 'Code'),
        equals('EntityTooSmall'),
      );
      await wire.send(
        method: 'DELETE',
        path: '/$workBucket/mpu/too_small.bin',
        query: <String, String>{'uploadId': smallId},
      );

      // 2. Valid 5 MiB + tail parts: verify ListParts, InvalidPartOrder rejection, and composite BLAKE3 -2 ETag.
      const splitOffset = 5 * 1024 * 1024;
      final createResp = await wire.send(
        method: 'POST',
        path: '/$workBucket/$key',
        query: const <String, String>{'uploads': ''},
      );
      expect(createResp.status, equals(200), reason: createResp.bodyText);
      final uploadId = _extractFirstXmlTag(createResp.bodyText, 'UploadId')!;

      final p1 = await wire.send(
        method: 'PUT',
        path: '/$workBucket/$key',
        query: <String, String>{'partNumber': '1', 'uploadId': uploadId},
        body: sealed.sublist(0, splitOffset),
      );
      final p2 = await wire.send(
        method: 'PUT',
        path: '/$workBucket/$key',
        query: <String, String>{'partNumber': '2', 'uploadId': uploadId},
        body: sealed.sublist(splitOffset),
      );
      expect(p1.status, equals(200), reason: p1.bodyText);
      expect(p2.status, equals(200), reason: p2.bodyText);

      final listParts = await wire.send(
        method: 'GET',
        path: '/$workBucket/$key',
        query: <String, String>{'uploadId': uploadId},
      );
      expect(listParts.status, equals(200), reason: listParts.bodyText);
      expect(listParts.bodyText, contains('<ListPartsResult'));
      expect(
        _extractAllXmlTags(listParts.bodyText, 'PartNumber'),
        equals(const <String>['1', '2']),
      );

      final outOfOrder = await wire.send(
        method: 'POST',
        path: '/$workBucket/$key',
        query: <String, String>{'uploadId': uploadId},
        headers: const <String, String>{'content-type': 'application/xml'},
        body: utf8.encode(
          '<CompleteMultipartUpload>'
          '<Part><PartNumber>2</PartNumber><ETag>${p2.headers['etag']}</ETag></Part>'
          '<Part><PartNumber>1</PartNumber><ETag>${p1.headers['etag']}</ETag></Part>'
          '</CompleteMultipartUpload>',
        ),
      );
      expect(outOfOrder.status, equals(400), reason: outOfOrder.bodyText);
      expect(
        _extractFirstXmlTag(outOfOrder.bodyText, 'Code'),
        equals('InvalidPartOrder'),
      );

      final completeOk = await wire.send(
        method: 'POST',
        path: '/$workBucket/$key',
        query: <String, String>{'uploadId': uploadId},
        headers: const <String, String>{'content-type': 'application/xml'},
        body: utf8.encode(
          '<CompleteMultipartUpload>'
          '<Part><PartNumber>1</PartNumber><ETag>${p1.headers['etag']}</ETag></Part>'
          '<Part><PartNumber>2</PartNumber><ETag>${p2.headers['etag']}</ETag></Part>'
          '</CompleteMultipartUpload>',
        ),
      );
      expect(completeOk.status, equals(200), reason: completeOk.bodyText);
      final compositeEtag =
          _extractFirstXmlTag(completeOk.bodyText, 'ETag') ?? '';
      Uint8List decodeRawEtagHex(String? rawQuoted) {
        final hex = (rawQuoted ?? '').trim().replaceAll('"', '');
        expect(
          hex.length,
          equals(64),
          reason: 'Part ETag must be 64-hex BLAKE3',
        );
        return Uint8List.fromList(
          List<int>.generate(
            32,
            (i) => int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16),
          ),
        );
      }

      final rawDigestConcat = BytesBuilder(copy: false)
        ..add(decodeRawEtagHex(p1.headers['etag']))
        ..add(decodeRawEtagHex(p2.headers['etag']));
      final expectedCompositeEtag =
          '"${S3MockEngine.blake3Hex(rawDigestConcat.takeBytes())}-2"';
      expect(
        compositeEtag,
        equals(expectedCompositeEtag),
        reason: 'Composite multipart ETag must equal BLAKE3(raw_etag_1 || raw_etag_2)-2',
      );
    });

    test('x-s3nomi-shares-eligible header consistency across eligible and non-eligible routes', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('shares-elig');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'SharesEligiblePass!2026',
        plaintext: _deterministicPlaintext(256, seed: 181),
      );
      final putHeaders = await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: workBucket,
        key: 'elig/obj.bin',
        body: sealed,
      );
      expect(
        putHeaders['x-s3nomi-shares-eligible'],
        isNull,
        reason: 'PutObject must not emit x-s3nomi-shares-eligible',
      );

      final listBuckets = await wire.send(method: 'GET', path: '/');
      final headBucket = await wire.send(method: 'HEAD', path: '/$workBucket');
      final listObjects = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'list-type': '2'},
      );
      final headObject = await wire.send(
        method: 'HEAD',
        path: '/$workBucket/elig/obj.bin',
      );
      final getManifest = await wire.send(
        method: 'GET',
        path: '/_s3nomi/manifest/$workBucket',
      );
      final headManifest = await wire.send(
        method: 'HEAD',
        path: '/_s3nomi/manifest/$workBucket',
      );
      final getBucketLocation = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'location': ''},
      );
      final getObject = await wire.send(
        method: 'GET',
        path: '/$workBucket/elig/obj.bin',
      );
      final deleteObject = await wire.send(
        method: 'DELETE',
        path: '/$workBucket/elig/obj.bin',
      );

      final eligibleResponses = <({String route, _RawHttpResponse resp})>[
        (route: 'ListBuckets', resp: listBuckets),
        (route: 'HeadBucket', resp: headBucket),
        (route: 'ListObjectsV2', resp: listObjects),
        (route: 'HeadObject', resp: headObject),
        (route: 'GET /_s3nomi/manifest', resp: getManifest),
        (route: 'HEAD /_s3nomi/manifest', resp: headManifest),
      ];
      for (final entry in eligibleResponses) {
        expect(
          entry.resp.status,
          equals(200),
          reason: '${entry.route} failed: ${entry.resp.bodyText}',
        );
        expect(
          entry.resp.headers['x-s3nomi-shares-eligible'],
          equals('true'),
          reason: '${entry.route} must emit x-s3nomi-shares-eligible: true',
        );
      }

      final nonEligibleResponses =
          <({String route, _RawHttpResponse resp, int expectedStatus})>[
            (
              route: 'GET /{bucket}?location=',
              resp: getBucketLocation,
              expectedStatus: 200,
            ),
            (route: 'GetObject', resp: getObject, expectedStatus: 200),
            (route: 'DeleteObject', resp: deleteObject, expectedStatus: 204),
          ];
      for (final entry in nonEligibleResponses) {
        expect(
          entry.resp.status,
          equals(entry.expectedStatus),
          reason: '${entry.route} failed: ${entry.resp.bodyText}',
        );
        expect(
          entry.resp.headers['x-s3nomi-shares-eligible'],
          isNull,
          reason: '${entry.route} must not emit x-s3nomi-shares-eligible',
        );
      }
    });

    test('Bucket datamap-key control plane enforces lifecycle, validation, anti-downgrade, cross-tenant isolation, and SigV4 replay protection', () async {
      final target = await resolveTarget();
      final wire = _WireSigV4Client(target);
      final workBucket = nextIsolatedBucket('dmkey-life');
      addTearDown(wire.close);

      // Provision bucket cleanly via CreateBucket.
      final createResp = await wire.send(method: 'PUT', path: '/$workBucket');
      expect(createResp.status, equals(200), reason: createResp.bodyText);

      // 1. Initial GET reports unconfigured without sealed encryption header.
      final initGet = await wire.send(
        method: 'GET',
        path: '/_s3nomi/datamap-key/$workBucket',
      );
      expect(initGet.status, equals(200), reason: initGet.bodyText);
      expect(initGet.headers['x-s3nomi-datamap-encryption'], isNull);
      final initJson = jsonDecode(initGet.bodyText) as Map<String, dynamic>;
      expect(initJson['bucket'], equals(workBucket));
      expect(initJson['mode'], equals('unconfigured'));
      expect(initJson['pubkey'], isNull);
      expect(initJson['fingerprint_hex'], isNull);

      final initHead = await wire.send(
        method: 'HEAD',
        path: '/_s3nomi/datamap-key/$workBucket',
      );
      expect(initHead.status, equals(200), reason: initHead.bodyText);
      expect(initHead.body, isEmpty);
      expect(initHead.headers['x-s3nomi-datamap-encryption'], isNull);

      final initPresignedHead = await wire.sendPresigned(
        method: 'HEAD',
        path: '/_s3nomi/datamap-key/$workBucket',
      );
      expect(
        initPresignedHead.status,
        equals(200),
        reason: initPresignedHead.bodyText,
      );
      expect(initPresignedHead.body, isEmpty);
      expect(initPresignedHead.headers['x-s3nomi-datamap-encryption'], isNull);

      // 2. Auth, method, and query-param negative guards.
      final unauthGet = await wire.send(
        method: 'GET',
        path: '/_s3nomi/datamap-key/$workBucket',
        signSigV4: false,
      );
      expect(unauthGet.status, equals(401), reason: unauthGet.bodyText);

      final directCredGet = await wire.send(
        method: 'GET',
        path: '/_s3nomi/datamap-key/$workBucket',
        signSigV4: false,
        headers: const <String, String>{'x-api-key': 'leaked'},
      );
      expect(directCredGet.status, equals(401), reason: directCredGet.bodyText);

      final badQueryGet = await wire.send(
        method: 'GET',
        path: '/_s3nomi/datamap-key/$workBucket',
        query: const <String, String>{'extra': '1'},
      );
      expect(badQueryGet.status, equals(400), reason: badQueryGet.bodyText);

      final upperSecretQueryGet = await wire.send(
        method: 'GET',
        path: '/_s3nomi/datamap-key/$workBucket',
        signSigV4: false,
        query: const <String, String>{'SECRET_KEY': 'leaked'},
      );
      expect(
        upperSecretQueryGet.status,
        equals(400),
        reason: upperSecretQueryGet.bodyText,
      );

      final lowerSecretQueryGet = await wire.send(
        method: 'GET',
        path: '/_s3nomi/datamap-key/$workBucket',
        signSigV4: false,
        query: const <String, String>{'secret_key': 'leaked'},
      );
      expect(
        lowerSecretQueryGet.status,
        equals(401),
        reason: lowerSecretQueryGet.bodyText,
      );

      final presignedGet = await wire.sendPresignedGet(
        path: '/_s3nomi/datamap-key/$workBucket',
      );
      expect(presignedGet.status, equals(200), reason: presignedGet.bodyText);

      final badQueryPut = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$workBucket',
        query: const <String, String>{'mode': 'gateway_interop'},
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode(jsonEncode(const {'mode': 'gateway_interop'})),
      );
      expect(badQueryPut.status, equals(400), reason: badQueryPut.bodyText);

      final badMethod = await wire.send(
        method: 'DELETE',
        path: '/_s3nomi/datamap-key/$workBucket',
      );
      expect(badMethod.status, equals(405), reason: badMethod.bodyText);

      // 3. Invalid ML-KEM-768 modulus, low-order X25519, bad fingerprint, unknown field, and explicit unconfigured.
      final masterA = Uint8List.fromList(List<int>.filled(32, 0x33));
      final kpA = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(masterA);
      final masterB = Uint8List.fromList(List<int>.filled(32, 0x55));
      final kpB = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(masterB);

      final badMlKemPk = Uint8List.fromList(kpA.pubkey)
        ..[S3MockDatamapCrypto.x25519KeyLen] = 0xFF
        ..[S3MockDatamapCrypto.x25519KeyLen + 1] = 0x0F; // coeff 4095 >= 3329
      final lowOrderPk = Uint8List.fromList(kpA.pubkey)
        ..fillRange(0, S3MockDatamapCrypto.x25519KeyLen, 0);

      for (final badBody in <Map<String, Object?>>[
        <String, Object?>{
          'mode': 'tenant_sealed',
          'pubkey': S3MockDatamapCrypto.encodeBase64UrlNoPad(badMlKemPk),
        },
        <String, Object?>{
          'mode': 'tenant_sealed',
          'pubkey': S3MockDatamapCrypto.encodeBase64UrlNoPad(lowOrderPk),
        },
        <String, Object?>{
          'mode': 'tenant_sealed',
          'pubkey': kpA.pubkeyB64,
          'fingerprint_hex': '00000000000000000000000000000000',
        },
        <String, Object?>{'mode': 'unconfigured'},
        <String, Object?>{'mode': 'gateway_interop', 'pubkey': kpA.pubkeyB64},
        <String, Object?>{'mode': 'gateway_interop', 'extra_field': true},
      ]) {
        final badPut = await wire.send(
          method: 'PUT',
          path: '/_s3nomi/datamap-key/$workBucket',
          headers: const <String, String>{'content-type': 'application/json'},
          body: utf8.encode(jsonEncode(badBody)),
        );
        expect(
          badPut.status,
          equals(400),
          reason: 'Expected 400 for body $badBody, got: ${badPut.bodyText}',
        );
      }

      // 4. Empty bucket transitions: unconfigured -> gateway_interop -> tenant_sealed.
      final interopPut = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$workBucket',
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode(jsonEncode(const {'mode': 'gateway_interop'})),
      );
      expect(interopPut.status, equals(200), reason: interopPut.bodyText);
      expect(interopPut.headers['x-s3nomi-datamap-encryption'], isNull);

      final replayDate = DateTime.now().toUtc();
      const replayInvId = 'datamap-replay-check-inv-001';
      final sealBody = utf8.encode(
        jsonEncode(<String, Object?>{
          'mode': 'tenant_sealed',
          'pubkey': kpA.pubkeyB64,
          'fingerprint_hex': kpA.fingerprintHex,
        }),
      );
      final sealPut = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$workBucket',
        headers: const <String, String>{'content-type': 'application/json'},
        body: sealBody,
        dateOverride: replayDate,
        invocationIdOverride: replayInvId,
      );
      expect(sealPut.status, equals(200), reason: sealPut.bodyText);
      expect(
        sealPut.headers['x-s3nomi-datamap-encryption'],
        equals('tenant-sealed-v1'),
      );
      final sealJson = jsonDecode(sealPut.bodyText) as Map<String, dynamic>;
      expect(sealJson['mode'], equals('tenant_sealed'));
      expect(sealJson['pubkey'], equals(kpA.pubkeyB64));
      expect(sealJson['fingerprint_hex'], equals(kpA.fingerprintHex));

      final sealedHead = await wire.send(
        method: 'HEAD',
        path: '/_s3nomi/datamap-key/$workBucket',
      );
      expect(sealedHead.status, equals(200), reason: sealedHead.bodyText);
      expect(sealedHead.body, isEmpty);
      expect(
        sealedHead.headers['x-s3nomi-datamap-encryption'],
        equals('tenant-sealed-v1'),
      );

      final sealedPresignedHead = await wire.sendPresigned(
        method: 'HEAD',
        path: '/_s3nomi/datamap-key/$workBucket',
      );
      expect(
        sealedPresignedHead.status,
        equals(200),
        reason: sealedPresignedHead.bodyText,
      );
      expect(sealedPresignedHead.body, isEmpty);
      expect(
        sealedPresignedHead.headers['x-s3nomi-datamap-encryption'],
        equals('tenant-sealed-v1'),
      );

      // Exact replay of the mutating PUT signature must be rejected with 403.
      final replayPut = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$workBucket',
        headers: const <String, String>{'content-type': 'application/json'},
        body: sealBody,
        dateOverride: replayDate,
        invocationIdOverride: replayInvId,
      );
      expect(replayPut.status, equals(403), reason: replayPut.bodyText);

      // Idempotent re-PUT with a fresh signature succeeds.
      final idempotentPut = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$workBucket',
        headers: const <String, String>{'content-type': 'application/json'},
        body: sealBody,
      );
      expect(idempotentPut.status, equals(200), reason: idempotentPut.bodyText);

      // 5. Commit a sealed object and verify conflict + anti-downgrade 409 guards.
      final sealedPayload = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'datamap-lifecycle-test-passphrase',
        plaintext: _deterministicPlaintext(4096, seed: 31),
      );
      await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: workBucket,
        key: 'sealed/item.bin',
        body: sealedPayload,
      );

      final conflictPut = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$workBucket',
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'mode': 'tenant_sealed',
            'pubkey': kpB.pubkeyB64,
          }),
        ),
      );
      expect(conflictPut.status, equals(409), reason: conflictPut.bodyText);

      final downgradePut = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$workBucket',
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode(jsonEncode(const {'mode': 'gateway_interop'})),
      );
      expect(downgradePut.status, equals(409), reason: downgradePut.bodyText);

      // 6. Cross-tenant GET/PUT isolation.
      await _withContractAdminToken(target, wire, (adminToken) async {
        final otherBucket = nextIsolatedBucket('dmkey-other');
        final otherCreds = await _onboardContractTenant(
          target: target,
          wire: wire,
          adminToken: adminToken,
          tenantId: 'dm-other-$runToken',
          bucket: otherBucket,
        );
        final otherWire = _WireSigV4Client(
          target.withCredentials(
            accessKey: otherCreds.accessKey,
            secretKey: otherCreds.secretKey,
            tenant: otherCreds.tenantId,
            bucket: otherCreds.bucket,
          ),
        );
        try {
          final crossGet = await otherWire.send(
            method: 'GET',
            path: '/_s3nomi/datamap-key/$workBucket',
          );
          expect(crossGet.status, equals(403), reason: crossGet.bodyText);

          final crossPut = await otherWire.send(
            method: 'PUT',
            path: '/_s3nomi/datamap-key/$workBucket',
            headers: const <String, String>{'content-type': 'application/json'},
            body: utf8.encode(
              jsonEncode(<String, Object?>{
                'mode': 'tenant_sealed',
                'pubkey': kpB.pubkeyB64,
              }),
            ),
          );
          expect(crossPut.status, equals(403), reason: crossPut.bodyText);
        } finally {
          otherWire.close();
        }
      });
    });

    test('Inline x-s3nomi-datamap-pubkey bootstraps sealed DataMaps retrievable via blind chunk proxy while refusing gateway_interop override', () async {
      final target = await resolveTarget();
      final wire = _WireSigV4Client(target);
      final sealedBucket = nextIsolatedBucket('dm-inline');
      final interopBucket = nextIsolatedBucket('dm-interop');
      addTearDown(wire.close);

      final masterKey = Uint8List.fromList(List<int>.filled(32, 0x42));
      final kp = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(masterKey);
      final badMlKemPk = Uint8List.fromList(kp.pubkey)
        ..[S3MockDatamapCrypto.x25519KeyLen] = 0xFF
        ..[S3MockDatamapCrypto.x25519KeyLen + 1] = 0x0F;

      final payload = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'datamap-inline-bootstrap-passphrase',
        plaintext: _deterministicPlaintext(4096, seed: 53),
      );

      // Invalid header rejected with 400.
      final badHeaderPut = await wire.send(
        method: 'PUT',
        path: '/$sealedBucket/bad.bin',
        body: payload,
        headers: <String, String>{
          'x-s3nomi-datamap-pubkey': S3MockDatamapCrypto.encodeBase64UrlNoPad(
            badMlKemPk,
          ),
        },
      );
      expect(badHeaderPut.status, equals(400), reason: badHeaderPut.bodyText);

      // Valid inline header bootstraps bucket policy and commits s3dm1:.
      final putResp = await wire.send(
        method: 'PUT',
        path: '/$sealedBucket/boot.bin',
        body: payload,
        headers: <String, String>{
          'x-s3nomi-sync': 'true',
          'x-s3nomi-standalone': 'true',
          'x-s3nomi-datamap-pubkey': kp.pubkeyB64,
        },
      );
      if (putResp.status == 200) {
        expect(
          putResp.headers['x-amz-meta-datamap'],
          startsWith('autonomi-sealed://s3dm1:'),
        );
        expect(
          putResp.headers['x-s3nomi-datamap-encryption'],
          equals('tenant-sealed-v1'),
        );
      } else {
        expect(
          _extractFirstXmlTag(putResp.bodyText, 'Code'),
          equals('RequestTimeout'),
          reason: putResp.bodyText,
        );
      }

      final manifestEntries = await _awaitCommittedManifestEntries(
        wire: wire,
        bucket: sealedBucket,
        expectedKeys: const <String>{'boot.bin'},
        target: target,
      );
      final bootEntry = manifestEntries.singleWhere(
        (e) => e['key'] == 'boot.bin',
      );
      final manifestDm = bootEntry['datamap'] as String;
      expect(manifestDm, startsWith('s3dm1:'));
      expect(bootEntry['datamap_sealed'], isTrue);
      expect(bootEntry.containsKey('datamap_json'), isFalse);

      final headResp = await wire.send(
        method: 'HEAD',
        path: '/$sealedBucket/boot.bin',
      );
      expect(headResp.status, equals(200), reason: headResp.bodyText);
      expect(
        headResp.headers['x-amz-meta-datamap'],
        equals('autonomi-sealed://$manifestDm'),
      );
      expect(
        headResp.headers['x-s3nomi-datamap-encryption'],
        equals('tenant-sealed-v1'),
      );

      // NDJSON manifest stream emits the exact same sealed coordinate.
      final ndjsonResp = await wire.send(
        method: 'GET',
        path: '/_s3nomi/manifest/$sealedBucket',
        query: const <String, String>{'format': 'ndjson'},
      );
      expect(ndjsonResp.status, equals(200), reason: ndjsonResp.bodyText);
      final ndjsonLine = ndjsonResp.bodyText
          .split('\n')
          .map((l) => l.trim())
          .firstWhere((l) => l.isNotEmpty);
      final ndjsonObj = jsonDecode(ndjsonLine) as Map<String, dynamic>;
      expect(ndjsonObj['datamap'], equals(manifestDm));
      expect(ndjsonObj['datamap_sealed'], isTrue);

      // Unseal locally with master_key and fetch every referenced chunk via blind chunk proxy.
      final unsealedJson = S3MockDatamapCrypto.openTenantSealedDatamapV1(
        masterKey,
        manifestDm,
      );
      expect(unsealedJson, isNotNull);
      final parsedDm = jsonDecode(unsealedJson!) as Map<String, dynamic>;
      final chunks = (parsedDm['chunk_identifiers'] as List)
          .cast<Map<String, dynamic>>();
      expect(chunks.length, greaterThanOrEqualTo(3));

      for (final chunk in chunks) {
        final dstHash = chunk['dst_hash'] as String;
        final chunkResp = await wire.send(
          method: 'GET',
          path: '/_s3nomi/chunks/$dstHash',
        );
        expect(
          chunkResp.status,
          equals(200),
          reason: 'Chunk $dstHash missing: ${chunkResp.bodyText}',
        );
        expect(
          chunkResp.headers['content-type'],
          contains('application/octet-stream'),
        );
        expect(chunkResp.headers['cache-control'], contains('no-store'));
        expect(chunkResp.headers['x-content-type-options'], equals('nosniff'));
        expect(chunkResp.headers['referrer-policy'], equals('no-referrer'));
        expect(S3MockDatamapCrypto.blake3Hex(chunkResp.body), equals(dstHash));
      }

      // Canonical SigV4 presigned GET also retrieves chunks with Referrer-Policy.
      final firstDstHash = chunks.first['dst_hash'] as String;
      final presignedChunk = await wire.sendPresignedGet(
        path: '/_s3nomi/chunks/$firstDstHash',
      );
      expect(
        presignedChunk.status,
        equals(200),
        reason: presignedChunk.bodyText,
      );
      expect(presignedChunk.headers['referrer-policy'], equals('no-referrer'));
      expect(
        S3MockDatamapCrypto.blake3Hex(presignedChunk.body),
        equals(firstDstHash),
      );

      // Explicit gateway_interop bucket refuses inline x-s3nomi-datamap-pubkey override.
      final createInterop = await wire.send(
        method: 'PUT',
        path: '/$interopBucket',
      );
      expect(createInterop.status, equals(200), reason: createInterop.bodyText);
      final setInterop = await wire.send(
        method: 'PUT',
        path: '/_s3nomi/datamap-key/$interopBucket',
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode(jsonEncode(const {'mode': 'gateway_interop'})),
      );
      expect(setInterop.status, equals(200), reason: setInterop.bodyText);

      final overridePut = await wire.send(
        method: 'PUT',
        path: '/$interopBucket/override.bin',
        body: payload,
        headers: <String, String>{'x-s3nomi-datamap-pubkey': kp.pubkeyB64},
      );
      expect(overridePut.status, equals(409), reason: overridePut.bodyText);
      expect(
        _extractFirstXmlTag(overridePut.bodyText, 'Code'),
        equals('BucketDataMapPolicyConflict'),
      );
    });

    test('Committed tenant-sealed objects reject direct GetObject, cross-key or metadata-stripping CopyObject, and UploadPartCopy while allowing same-key cloning', () async {
      final target = await resolveTarget();
      final wire = _WireSigV4Client(target);
      final bktA1 = nextIsolatedBucket('dm-cpy-a1');
      final bktA2 = nextIsolatedBucket('dm-cpy-a2');
      final bktB = nextIsolatedBucket('dm-cpy-b');
      final bktInterop = nextIsolatedBucket('dm-cpy-io');
      final bktUnconf = nextIsolatedBucket('dm-cpy-uc');
      addTearDown(wire.close);

      final kpA = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(
        Uint8List.fromList(List<int>.filled(32, 0x61)),
      );
      final kpB = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(
        Uint8List.fromList(List<int>.filled(32, 0x72)),
      );

      for (final entry in <(String, Map<String, Object?>)>[
        (bktA1, {'mode': 'tenant_sealed', 'pubkey': kpA.pubkeyB64}),
        (bktA2, {'mode': 'tenant_sealed', 'pubkey': kpA.pubkeyB64}),
        (bktB, {'mode': 'tenant_sealed', 'pubkey': kpB.pubkeyB64}),
        (bktInterop, {'mode': 'gateway_interop'}),
      ]) {
        final c = await wire.send(method: 'PUT', path: '/${entry.$1}');
        expect(c.status, equals(200), reason: c.bodyText);
        final p = await wire.send(
          method: 'PUT',
          path: '/_s3nomi/datamap-key/${entry.$1}',
          headers: const <String, String>{'content-type': 'application/json'},
          body: utf8.encode(jsonEncode(entry.$2)),
        );
        expect(p.status, equals(200), reason: p.bodyText);
      }
      final createUnconf = await wire.send(method: 'PUT', path: '/$bktUnconf');
      expect(createUnconf.status, equals(200), reason: createUnconf.bodyText);

      final payload = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'datamap-copy-guard-passphrase',
        plaintext: _deterministicPlaintext(4096, seed: 89),
      );
      await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: bktA1,
        key: 'sealed.bin',
        body: payload,
      );
      await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: bktInterop,
        key: 'plain.bin',
        body: payload,
      );
      final srcHead = await wire.send(
        method: 'HEAD',
        path: '/$bktA1/sealed.bin',
      );
      expect(srcHead.status, equals(200), reason: srcHead.bodyText);
      final srcDm = srcHead.headers['x-amz-meta-datamap']!;
      expect(srcDm, startsWith('autonomi-sealed://s3dm1:'));

      // Direct GetObject must return 403 TenantSealedDataMap.
      final getResp = await wire.send(
        method: 'GET',
        path: '/$bktA1/sealed.bin',
      );
      expect(getResp.status, equals(403), reason: getResp.bodyText);
      expect(
        _extractFirstXmlTag(getResp.bodyText, 'Code'),
        equals('TenantSealedDataMap'),
      );

      // Same-key whole-object CopyObject clones s3dm1: opaque coordinate verbatim.
      final okCopy = await wire.send(
        method: 'PUT',
        path: '/$bktA2/cloned.bin',
        headers: <String, String>{'x-amz-copy-source': '/$bktA1/sealed.bin'},
      );
      expect(okCopy.status, equals(200), reason: okCopy.bodyText);
      final dstHead = await wire.send(
        method: 'HEAD',
        path: '/$bktA2/cloned.bin',
      );
      expect(dstHead.status, equals(200), reason: dstHead.bodyText);
      expect(dstHead.headers['x-amz-meta-datamap'], equals(srcDm));
      expect(
        dstHead.headers['x-s3nomi-datamap-encryption'],
        equals('tenant-sealed-v1'),
      );

      // Same-key CopyObject with REPLACE carrying a complete valid CSE v3 envelope succeeds.
      final validCseV3Copy = await wire.send(
        method: 'PUT',
        path: '/$bktA2/cloned-cse-v3.bin',
        headers: <String, String>{
          'x-amz-copy-source': '/$bktA1/sealed.bin',
          'x-amz-metadata-directive': 'REPLACE',
          'x-amz-meta-x-amz-3': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'x-amz-meta-x-amz-c': '115',
          'x-amz-meta-x-amz-d': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
          'x-amz-meta-x-amz-i': 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA==',
          'x-amz-meta-x-amz-w': '02',
          'x-amz-meta-x-amz-m': '{}',
          'x-amz-meta-x-amz-t': '{"ctx":"v3"}',
        },
      );
      expect(
        validCseV3Copy.status,
        equals(200),
        reason: validCseV3Copy.bodyText,
      );
      final cseDstHead = await wire.send(
        method: 'HEAD',
        path: '/$bktA2/cloned-cse-v3.bin',
      );
      expect(cseDstHead.status, equals(200), reason: cseDstHead.bodyText);
      expect(cseDstHead.headers['x-amz-meta-datamap'], equals(srcDm));
      expect(
        cseDstHead.headers['x-s3nomi-datamap-encryption'],
        equals('tenant-sealed-v1'),
      );

      // Cross-key, cross-mode, and metadata-stripping CopyObject all reject with 403 TenantSealedDataMap.
      for (final (srcBkt, srcKey, dstBkt, dstKey, extraHeaders)
          in <(String, String, String, String, Map<String, String>)>[
            (bktA1, 'sealed.bin', bktB, 'cross.bin', const <String, String>{}),
            (
              bktA1,
              'sealed.bin',
              bktInterop,
              'downgrade.bin',
              const <String, String>{},
            ),
            (
              bktA1,
              'sealed.bin',
              bktUnconf,
              'unconf.bin',
              const <String, String>{},
            ),
            (
              bktInterop,
              'plain.bin',
              bktA1,
              'smuggled.bin',
              const <String, String>{},
            ),
            (
              bktA1,
              'sealed.bin',
              bktA2,
              'stripped.bin',
              const <String, String>{'x-amz-metadata-directive': 'REPLACE'},
            ),
            (
              bktA1,
              'sealed.bin',
              bktA2,
              'bogus-cse.bin',
              const <String, String>{
                'x-amz-metadata-directive': 'REPLACE',
                'x-amz-meta-s3n-bind': 'not-a-cse-envelope',
              },
            ),
            (
              bktA1,
              'sealed.bin',
              bktA2,
              'partial-cse-v3.bin',
              const <String, String>{
                'x-amz-metadata-directive': 'REPLACE',
                'x-amz-meta-x-amz-3':
                    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                'x-amz-meta-x-amz-c': '115',
                'x-amz-meta-x-amz-i':
                    'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA==',
                'x-amz-meta-x-amz-w': '02',
              },
            ),
          ]) {
        final badCopy = await wire.send(
          method: 'PUT',
          path: '/$dstBkt/$dstKey',
          headers: <String, String>{
            'x-amz-copy-source': '/$srcBkt/$srcKey',
            ...extraHeaders,
          },
        );
        expect(
          badCopy.status,
          equals(403),
          reason:
              'Copy $srcBkt/$srcKey -> $dstBkt/$dstKey: ${badCopy.bodyText}',
        );
        expect(
          _extractFirstXmlTag(badCopy.bodyText, 'Code'),
          equals('TenantSealedDataMap'),
        );
      }

      // UploadPartCopy from committed s3dm1: source rejects with 403 TenantSealedDataMap.
      final mpuInit = await wire.send(
        method: 'POST',
        path: '/$bktA2/partcopy.bin',
        query: const <String, String>{'uploads': ''},
      );
      expect(mpuInit.status, equals(200), reason: mpuInit.bodyText);
      final uploadId = _extractFirstXmlTag(mpuInit.bodyText, 'UploadId')!;
      final partCopy = await wire.send(
        method: 'PUT',
        path: '/$bktA2/partcopy.bin',
        query: <String, String>{'uploadId': uploadId, 'partNumber': '1'},
        headers: <String, String>{
          'x-amz-copy-source': '/$bktA1/sealed.bin',
          'x-amz-copy-source-range': 'bytes=0-1023',
        },
      );
      expect(partCopy.status, equals(403), reason: partCopy.bodyText);
      expect(
        _extractFirstXmlTag(partCopy.bodyText, 'Code'),
        equals('TenantSealedDataMap'),
      );
      await wire.send(
        method: 'DELETE',
        path: '/$bktA2/partcopy.bin',
        query: <String, String>{'uploadId': uploadId},
      );
    });

    test('Blind chunk proxy enforces SigV4 auth, hex validation, not-found handling, and tenant suspension guards', () async {
      final target = await resolveTarget();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final missingHex = List<String>.filled(64, 'a').join();

      for (final badMethod in const <String>['HEAD', 'POST']) {
        final methodResp = await wire.send(
          method: badMethod,
          path: '/_s3nomi/chunks/$missingHex',
        );
        expect(
          methodResp.status,
          equals(405),
          reason: '$badMethod must return 405: ${methodResp.bodyText}',
        );
      }

      final unauth = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        signSigV4: false,
      );
      expect(unauth.status, equals(401), reason: unauth.bodyText);

      final directCred = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        signSigV4: false,
        headers: const <String, String>{'x-api-key': 'leaked'},
      );
      expect(directCred.status, equals(401), reason: directCred.bodyText);

      final badSig = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        secretKeyOverride: 'wrong-secret-key-for-blind-chunk-test',
      );
      expect(badSig.status, equals(403), reason: badSig.bodyText);

      final badQuery = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        query: const <String, String>{'unexpected': '1'},
      );
      expect(badQuery.status, equals(400), reason: badQuery.bodyText);

      final secretQuery = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        query: const <String, String>{'secret_key': 'leaked'},
      );
      expect(secretQuery.status, equals(403), reason: secretQuery.bodyText);

      final secretQueryUpper = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        query: const <String, String>{'SECRET_KEY': 'leaked'},
      );
      expect(
        secretQueryUpper.status,
        equals(403),
        reason: secretQueryUpper.bodyText,
      );

      final nonCanonicalSigQuery = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        query: const <String, String>{'x-amz-algorithm': 'AWS4-HMAC-SHA256'},
      );
      expect(
        nonCanonicalSigQuery.status,
        equals(400),
        reason: nonCanonicalSigQuery.bodyText,
      );

      final secTokenQuery = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
        query: const <String, String>{'X-Amz-Security-Token': 'temp-token'},
      );
      expect(secTokenQuery.status, equals(400), reason: secTokenQuery.bodyText);

      final presignedMissing = await wire.sendPresignedGet(
        path: '/_s3nomi/chunks/$missingHex',
      );
      expect(
        presignedMissing.status,
        equals(404),
        reason: presignedMissing.bodyText,
      );

      for (final badHex in <String>[
        'abcd',
        List<String>.filled(64, 'z').join(),
        List<String>.filled(66, 'a').join(),
      ]) {
        final badResp = await wire.send(
          method: 'GET',
          path: '/_s3nomi/chunks/$badHex',
        );
        expect(
          badResp.status,
          equals(400),
          reason: 'Expected 400 for malformed xorname $badHex',
        );
      }

      final notFoundResp = await wire.send(
        method: 'GET',
        path: '/_s3nomi/chunks/$missingHex',
      );
      expect(notFoundResp.status, equals(404), reason: notFoundResp.bodyText);

      // Lapsed and suspended tenants must be rejected with 403 and exact deactivation reason header.
      await _withContractAdminToken(target, wire, (adminToken) async {
        final suspBucket = nextIsolatedBucket('dm-chunk-susp');
        final suspCreds = await _onboardContractTenant(
          target: target,
          wire: wire,
          adminToken: adminToken,
          tenantId: 'dm-chunk-susp-$runToken',
          bucket: suspBucket,
        );
        final suspWire = _WireSigV4Client(
          target.withCredentials(
            accessKey: suspCreds.accessKey,
            secretKey: suspCreds.secretKey,
            tenant: suspCreds.tenantId,
            bucket: suspCreds.bucket,
          ),
        );
        try {
          final lapseResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/onboard',
            signSigV4: false,
            headers: <String, String>{
              'authorization': 'Bearer $adminToken',
              'content-type': 'application/json',
            },
            body: utf8.encode(
              jsonEncode(<String, Object?>{
                'order_type': 'deactivate',
                'tenant_id': suspCreds.tenantId,
                'revocation_id': 'sub_del:chunk-guard-$runToken-$bucketCounter',
                'reason': 'subscription_deleted',
              }),
            ),
          );
          expect(lapseResp.status, equals(200), reason: lapseResp.bodyText);

          final lapsedChunk = await suspWire.send(
            method: 'GET',
            path: '/_s3nomi/chunks/$missingHex',
          );
          expect(lapsedChunk.status, equals(403), reason: lapsedChunk.bodyText);
          expect(
            lapsedChunk.headers['x-s3nomi-deactivation-reason'],
            equals('lapsed_natural_expiry'),
          );

          final revokeResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/onboard',
            signSigV4: false,
            headers: <String, String>{
              'authorization': 'Bearer $adminToken',
              'content-type': 'application/json',
            },
            body: utf8.encode(
              jsonEncode(<String, Object?>{
                'order_type': 'deactivate',
                'tenant_id': suspCreds.tenantId,
                'revocation_id': 'dispute:chunk-guard-$runToken-$bucketCounter',
                'reason': 'dispute_created',
              }),
            ),
          );
          expect(revokeResp.status, equals(200), reason: revokeResp.bodyText);

          final revokedChunk = await suspWire.send(
            method: 'GET',
            path: '/_s3nomi/chunks/$missingHex',
          );
          expect(
            revokedChunk.status,
            equals(403),
            reason: revokedChunk.bodyText,
          );
          expect(
            revokedChunk.headers['x-s3nomi-deactivation-reason'],
            equals('payment_revoked'),
          );

          final suspendResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/tenant/suspend',
            signSigV4: false,
            headers: <String, String>{
              'authorization': 'Bearer $adminToken',
              'content-type': 'application/json',
            },
            body: utf8.encode(
              jsonEncode(<String, Object?>{
                'tenant_id': suspCreds.tenantId,
                'is_active': false,
                'reason': 'abuse',
              }),
            ),
          );
          expect(suspendResp.status, equals(200), reason: suspendResp.bodyText);

          final suspendedChunk = await suspWire.send(
            method: 'GET',
            path: '/_s3nomi/chunks/$missingHex',
          );
          expect(
            suspendedChunk.status,
            equals(403),
            reason: suspendedChunk.bodyText,
          );
          expect(
            suspendedChunk.headers['x-s3nomi-deactivation-reason'],
            equals('suspended_abuse'),
          );
        } finally {
          suspWire.close();
        }
      });
    });

    test('Scheduled maintenance admin endpoint enforces bearer auth and strict Zulu validation', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      // Public pre-unlock endpoint rejects unexpected query parameters fail-closed.
      final badQuery = await wire.send(
        method: 'GET',
        path: '/_s3nomi/maintenance',
        query: const <String, String>{'foo': 'bar'},
        signSigV4: false,
      );
      expect(badQuery.status, equals(400), reason: badQuery.bodyText);

      final secretQuery = await wire.send(
        method: 'GET',
        path: '/_s3nomi/maintenance',
        query: const <String, String>{'secret_key': 'leaked'},
        signSigV4: false,
      );
      expect(secretQuery.status, equals(403), reason: secretQuery.bodyText);

      // Missing and invalid bearer tokens are rejected before body parsing.
      final unauthGet = await wire.send(
        method: 'GET',
        path: '/_s3nomi/admin/maintenance',
        signSigV4: false,
      );
      expect(unauthGet.status, anyOf(401, 403), reason: unauthGet.bodyText);

      final unauthPost = await wire.send(
        method: 'POST',
        path: '/_s3nomi/admin/maintenance',
        signSigV4: false,
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode('{not-valid-json'),
      );
      expect(unauthPost.status, anyOf(401, 403), reason: unauthPost.bodyText);

      final badTokenPost = await wire.send(
        method: 'POST',
        path: '/_s3nomi/admin/maintenance',
        signSigV4: false,
        headers: const <String, String>{
          'authorization': 'Bearer wrong_maintenance_admin_token',
          'content-type': 'application/json',
        },
        body: utf8.encode('{not-valid-json'),
      );
      expect(
        badTokenPost.status,
        anyOf(401, 403),
        reason: badTokenPost.bodyText,
      );

      await _withContractAdminToken(target, wire, (adminToken) async {
        final adminHeaders = <String, String>{
          'authorization': 'Bearer $adminToken',
          'content-type': 'application/json',
        };
        final beforeResp = await wire.send(
          method: 'GET',
          path: '/_s3nomi/admin/maintenance',
          signSigV4: false,
          headers: <String, String>{'authorization': 'Bearer $adminToken'},
        );
        expect(beforeResp.status, equals(200), reason: beforeResp.bodyText);
        expect(beforeResp.headers['cache-control'], equals('no-store'));
        expect(beforeResp.headers['x-content-type-options'], equals('nosniff'));
        expect(beforeResp.headers.containsKey('x-s3nomi-maintenance'), isFalse);
        final beforeBody = beforeResp.bodyText;

        final oversizedPost = await wire.send(
          method: 'POST',
          path: '/_s3nomi/admin/maintenance',
          signSigV4: false,
          headers: adminHeaders,
          body: Uint8List(65537),
        );
        expect(
          oversizedPost.status,
          equals(413),
          reason: oversizedPost.bodyText,
        );

        final tooLongNote = 'n' * 281;
        final invalidPayloads = <String>[
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
            'extra': 1,
          }),
          jsonEncode(<String, Object?>{'action': 'bogus'}),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00+00:00',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-02-29T02:00:00Z',
            'ends_at_zulu': '2026-03-01T02:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T04:00:00Z',
            'ends_at_zulu': '2026-12-27T02:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T02:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-20T00:00:00Z',
            'ends_at_zulu': '2026-12-27T00:00:01Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
            'reason_code': 'arbitrary_reason',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
            'operator_note': tooLongNote,
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
            'operator_note': 'unsafe <script> tag',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
            'operator_note': 'line1\nline2',
          }),
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
            'operator_note': 'injected;rev=999',
          }),
          jsonEncode(<String, Object?>{
            'action': 'all_clear',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'all_clear',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
          }),
          jsonEncode(<String, Object?>{
            'action': 'all_clear',
            'reason_code': 'scheduled_maintenance',
          }),
        ];

        for (final payload in invalidPayloads) {
          final badResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/maintenance',
            signSigV4: false,
            headers: adminHeaders,
            body: utf8.encode(payload),
          );
          expect(
            badResp.status,
            equals(400),
            reason:
                'Expected 400 for payload $payload; got ${badResp.status} ${badResp.bodyText}',
          );
          expect(badResp.headers.containsKey('x-s3nomi-maintenance'), isFalse);
        }

        final afterResp = await wire.send(
          method: 'GET',
          path: '/_s3nomi/admin/maintenance',
          signSigV4: false,
          headers: <String, String>{'authorization': 'Bearer $adminToken'},
        );
        expect(afterResp.status, equals(200), reason: afterResp.bodyText);
        expect(afterResp.bodyText, equals(beforeBody));
      });
    });

    test('Scheduled maintenance announce propagates to public, notices, and passive headers until all_clear', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      await _withContractAdminToken(target, wire, (adminToken) async {
        final adminHeaders = <String, String>{
          'authorization': 'Bearer $adminToken',
          'content-type': 'application/json',
        };
        final initialAdmin = await wire.send(
          method: 'GET',
          path: '/_s3nomi/admin/maintenance',
          signSigV4: false,
          headers: <String, String>{'authorization': 'Bearer $adminToken'},
        );
        expect(initialAdmin.status, equals(200), reason: initialAdmin.bodyText);
        final initialJson =
            jsonDecode(initialAdmin.bodyText) as Map<String, dynamic>;
        final baselineRevision =
            ((initialJson['maintenance'] as Map<String, dynamic>?)?['revision']
                as int?) ??
            0;

        try {
          const startZulu = '2020-01-01T02:00:00Z';
          const endZulu = '2020-01-01T04:00:00Z';
          final announceResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/maintenance',
            signSigV4: false,
            headers: adminHeaders,
            body: utf8.encode(
              jsonEncode(<String, Object?>{
                'action': 'announce',
                'starts_at_zulu': startZulu,
                'ends_at_zulu': endZulu,
                'reason_code': 'os_kernel_upgrade',
                'operator_note': 'Kernel reboot window',
              }),
            ),
          );
          expect(
            announceResp.status,
            equals(200),
            reason: announceResp.bodyText,
          );
          expect(
            announceResp.headers.containsKey('x-s3nomi-maintenance'),
            isFalse,
          );
          final annJson =
              jsonDecode(announceResp.bodyText) as Map<String, dynamic>;
          expect(annJson['status'], equals('ok'));
          final annMaint = annJson['maintenance'] as Map<String, dynamic>;
          final noticeId = annMaint['notice_id'] as String;
          final announcedRev = annMaint['revision'] as int;
          expect(annMaint['state'], equals('active'));
          expect(announcedRev, equals(baselineRevision + 1));
          expect(annMaint['starts_at_zulu'], equals(startZulu));
          expect(annMaint['ends_at_zulu'], equals(endZulu));
          expect(annMaint['cleared_at_zulu'], isNull);
          expect(annMaint['reason_code'], equals('os_kernel_upgrade'));
          expect(annMaint['operator_note'], equals('Kernel reboot window'));
          expect(annMaint['backup_manifests_reminder'], isTrue);
          final guidance = annMaint['manifest_backup_guidance'] as String;
          expect(guidance, contains('.s3nomi-manifest.v3'));
          expect(guidance, contains('.ndjson'));
          final summary = annMaint['summary'] as String;
          expect(summary, contains(startZulu));
          expect(summary, contains(endZulu));
          expect(summary, contains('Kernel reboot window'));

          final expectedActiveHeader =
              'active;id=$noticeId;rev=$announcedRev;start=$startZulu;end=$endZulu;backup_manifests=true';

          // Unauthenticated pre-unlock endpoint surfaces active notice and passive header.
          final pubResp = await wire.send(
            method: 'GET',
            path: '/_s3nomi/maintenance',
            signSigV4: false,
          );
          expect(pubResp.status, equals(200), reason: pubResp.bodyText);
          expect(pubResp.headers['cache-control'], equals('no-store'));
          expect(pubResp.headers['x-content-type-options'], equals('nosniff'));
          expect(pubResp.headers['referrer-policy'], equals('no-referrer'));
          expect(
            pubResp.headers['x-s3nomi-maintenance'],
            equals(expectedActiveHeader),
          );
          final pubJson = jsonDecode(pubResp.bodyText) as Map<String, dynamic>;
          expect(pubJson['maintenance'], equals(annMaint));

          // Authenticated notices endpoint includes maintenance alongside tenant notices.
          final noticesResp = await wire.send(
            method: 'GET',
            path: '/_s3nomi/notices',
          );
          expect(noticesResp.status, equals(200), reason: noticesResp.bodyText);
          expect(
            noticesResp.headers['x-s3nomi-maintenance'],
            equals(expectedActiveHeader),
          );
          final noticesJson =
              jsonDecode(noticesResp.bodyText) as Map<String, dynamic>;
          expect(noticesJson['maintenance'], equals(annMaint));

          // Standard S3 data/control-plane responses carry the passive maintenance header.
          final listResp = await wire.send(method: 'GET', path: '/');
          expect(listResp.status, equals(200), reason: listResp.bodyText);
          expect(
            listResp.headers['x-s3nomi-maintenance'],
            equals(expectedActiveHeader),
          );

          // Tenant notice acknowledgement cannot dismiss the server-wide maintenance banner.
          final ackResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/notices/$noticeId/ack',
          );
          expect(ackResp.status, equals(404), reason: ackResp.bodyText);
          final afterAckPub = await wire.send(
            method: 'GET',
            path: '/_s3nomi/maintenance',
            signSigV4: false,
          );
          expect(afterAckPub.status, equals(200));
          expect(
            afterAckPub.headers['x-s3nomi-maintenance'],
            equals(expectedActiveHeader),
          );
          final afterAckJson =
              jsonDecode(afterAckPub.bodyText) as Map<String, dynamic>;
          expect(afterAckJson['maintenance'], equals(annMaint));

          // Re-announcement bumps revision monotonically and defaults reason_code.
          const startTwo = '2026-12-27T01:00:00Z';
          const endTwo = '2026-12-27T03:00:00Z';
          final reannounceResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/maintenance',
            signSigV4: false,
            headers: adminHeaders,
            body: utf8.encode(
              jsonEncode(<String, Object?>{
                'action': 'announce',
                'starts_at_zulu': startTwo,
                'ends_at_zulu': endTwo,
              }),
            ),
          );
          expect(
            reannounceResp.status,
            equals(200),
            reason: reannounceResp.bodyText,
          );
          final reannJson =
              jsonDecode(reannounceResp.bodyText) as Map<String, dynamic>;
          final reannMaint = reannJson['maintenance'] as Map<String, dynamic>;
          final reannId = reannMaint['notice_id'] as String;
          final reannRev = reannMaint['revision'] as int;
          expect(reannMaint['state'], equals('active'));
          expect(reannRev, equals(announcedRev + 1));
          expect(reannMaint['reason_code'], equals('scheduled_maintenance'));
          expect(reannMaint.containsKey('operator_note'), isFalse);
          expect(reannMaint['backup_manifests_reminder'], isTrue);
          expect(
            (await wire.send(
              method: 'GET',
              path: '/_s3nomi/maintenance',
              signSigV4: false,
            )).headers['x-s3nomi-maintenance'],
            equals(
              'active;id=$reannId;rev=$reannRev;start=$startTwo;end=$endTwo;backup_manifests=true',
            ),
          );

          // Explicit all_clear transitions deterministically and updates passive header.
          final clearResp = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/maintenance',
            signSigV4: false,
            headers: adminHeaders,
            body: utf8.encode(
              jsonEncode(<String, Object?>{
                'action': 'all_clear',
                'note': 'Post-maintenance checks passed',
              }),
            ),
          );
          expect(clearResp.status, equals(200), reason: clearResp.bodyText);
          final clearJson =
              jsonDecode(clearResp.bodyText) as Map<String, dynamic>;
          final clearMaint = clearJson['maintenance'] as Map<String, dynamic>;
          final clearRev = clearMaint['revision'] as int;
          final clearedAt = clearMaint['cleared_at_zulu'] as String;
          expect(clearMaint['state'], equals('all_clear'));
          expect(clearMaint['notice_id'], equals(reannId));
          expect(clearRev, equals(reannRev + 1));
          expect(clearMaint['backup_manifests_reminder'], isFalse);
          expect(
            clearMaint['operator_note'],
            equals('Post-maintenance checks passed'),
          );
          expect(clearedAt.endsWith('Z'), isTrue);

          final expectedClearHeader =
              'all_clear;id=$reannId;rev=$clearRev;cleared=$clearedAt';
          final pubClear = await wire.send(
            method: 'GET',
            path: '/_s3nomi/maintenance',
            signSigV4: false,
          );
          expect(pubClear.status, equals(200));
          expect(
            pubClear.headers['x-s3nomi-maintenance'],
            equals(expectedClearHeader),
          );
          final noticesClear = await wire.send(
            method: 'GET',
            path: '/_s3nomi/notices',
          );
          expect(noticesClear.status, equals(200));
          expect(
            noticesClear.headers['x-s3nomi-maintenance'],
            equals(expectedClearHeader),
          );
          expect(
            (jsonDecode(noticesClear.bodyText)
                as Map<String, dynamic>)['maintenance'],
            equals(clearMaint),
          );

          // Repeat all_clear is idempotent without incrementing revision.
          final repeatClear = await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/maintenance',
            signSigV4: false,
            headers: adminHeaders,
            body: utf8.encode(
              jsonEncode(<String, Object?>{'action': 'all_clear'}),
            ),
          );
          expect(repeatClear.status, equals(200), reason: repeatClear.bodyText);
          final repeatMaint =
              (jsonDecode(repeatClear.bodyText)
                      as Map<String, dynamic>)['maintenance']
                  as Map<String, dynamic>;
          expect(repeatMaint, equals(clearMaint));
        } finally {
          await wire.send(
            method: 'POST',
            path: '/_s3nomi/admin/maintenance',
            signSigV4: false,
            headers: adminHeaders,
            body: utf8.encode(
              jsonEncode(<String, Object?>{'action': 'all_clear'}),
            ),
          );
        }
      });
    });
  });
}
