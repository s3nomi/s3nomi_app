import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';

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
    this.isLiveDaemon = false,
    this.triggerImmediateBatchFlush,
    this.beforeEachTest,
  });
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
      final now = DateTime.now().toUtc();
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
      if (includeInvocationId &&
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

      // Gateway intentionally leaves S3 DeleteObjects (POST ?delete=) unimplemented (501);
      // include valid Content-MD5 so s3s pre-validation passes cleanly to S3Gateway::delete_objects,
      // while client batch delete runs via parallel DELETE /{bucket}/{key} in deleteRemoteObjects.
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
      expect(postDelete.status, equals(501));
      expect(
        _extractFirstXmlTag(postDelete.bodyText, 'Code'),
        equals('NotImplemented'),
      );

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

      final fullManifest = await _awaitCommittedManifestEntries(
        wire: wire,
        bucket: workBucket,
        expectedKeys: const <String>{
          'm/alpha_standalone.bin',
          'm/beta_standalone.bin',
          'm/gamma_private.bin',
        },
        target: target,
      );
      final manifestByKey = <String, Map<String, dynamic>>{
        for (final entry in fullManifest) entry['key'] as String: entry,
      };
      expect(manifestByKey['m/alpha_standalone.bin']!['standalone'], isTrue);
      expect(manifestByKey['m/beta_standalone.bin']!['standalone'], isTrue);
      expect(manifestByKey['m/gamma_private.bin']!['standalone'], isFalse);

      // Verify NDJSON cursor pagination returns identical records across pages.
      final ndjsonPage1 = await wire.send(
        method: 'GET',
        path: '/_s3nomi/manifest/$workBucket',
        query: const <String, String>{'format': 'ndjson', 'limit': '2'},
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
      expect(lines1.length, equals(2));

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
      expect(
        pagedKeys,
        equals(const <String>{
          'm/alpha_standalone.bin',
          'm/beta_standalone.bin',
          'm/gamma_private.bin',
        }),
      );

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
      expect(exported.exportedEntries, equals(BigInt.from(3)));

      final offline = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(offline.dispose);
      final summary = await offline.mountOfflineManifestRecoveryFromPath(
        archivePath: archivePath,
        bucketName: workBucket,
        tenantId: target.tenant,
        passphrase: pass,
        rawCiphertextOnly: false,
      );
      expect(summary.objectCount, equals(BigInt.from(3)));
      expect(
        offline.listObjects().map((o) => o.key).toSet(),
        equals(const <String>{
          'm/alpha_standalone.bin',
          'm/beta_standalone.bin',
          'm/gamma_private.bin',
        }),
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
      expect(unauthPost.status, equals(403));

      // Strict blind-only schema rejects smuggled legacy object/token fields with 400.
      for (final forbidden in <String, Object?>{
        'bucket': 'smuggled-bucket',
        'key': 'shared/public_doc.bin',
        'revoke_token': slotBurn.revokeTokenB64,
        'revoke_token_b64': slotBurn.revokeTokenB64,
      }.entries) {
        final badMint = await wire.send(
          method: 'POST',
          path: '/_s3nomi/shares',
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'capsule_id_token_b64': slotBurn.idTokenB64,
              'revoke_verifier_b64': slotBurn.revokeVerifierB64,
              'capsule_b64': capsuleB64,
              'ttl_secs': 600,
              forbidden.key: forbidden.value,
            }),
          ),
          headers: const <String, String>{'content-type': 'application/json'},
        );
        expect(
          badMint.status,
          equals(400),
          reason: 'Expected 400 when smuggling ${forbidden.key}',
        );
      }

      // Collection listing GET /_s3nomi/shares without /{share_id} is disabled (405).
      final legacyList = await wire.send(
        method: 'GET',
        path: '/_s3nomi/shares',
        query: <String, String>{'bucket': workBucket},
      );
      expect(legacyList.status, equals(405));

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
      if (!boundMeta.dataMap.startsWith('autonomi://')) {
        await target.triggerImmediateBatchFlush?.call();
        for (
          var i = 0;
          i < 40 && !boundMeta.dataMap.startsWith('autonomi://');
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
      expect(boundMeta.dataMap, startsWith('autonomi://'));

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
      if (!overwrittenMeta.dataMap.startsWith('autonomi://')) {
        await target.triggerImmediateBatchFlush?.call();
        for (
          var i = 0;
          i < 40 && !overwrittenMeta.dataMap.startsWith('autonomi://');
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
      expect(overwrittenMeta.dataMap, startsWith('autonomi://'));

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

      // 8. Legal takedown returns HTTP 451 ShareLinkDisabledLegal (mock control hook).
      if (!target.isLiveDaemon) {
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
        expect(mintLegal.status, equals(201), reason: mintLegal.bodyText);

        final disableReq = await wire.send(
          method: 'POST',
          path: '/__test_control/disable_share_legal',
          signSigV4: false,
          body: utf8.encode(
            jsonEncode(<String, Object?>{
              'shareId': slotLegal.shareId,
              'disabled': true,
            }),
          ),
          headers: const <String, String>{'content-type': 'application/json'},
        );
        expect(disableReq.status, equals(200), reason: disableReq.bodyText);

        final getLegal = await wire.send(
          method: 'GET',
          path: '/_s3nomi/shares/${slotLegal.shareId}',
          signSigV4: false,
        );
        expect(getLegal.status, equals(451));
        expect(getLegal.bodyText, contains('ShareLinkDisabledLegal'));
      }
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

    test('In-band /_s3nomi/notices inbox + ack and 403 lapsed_natural_expiry 64 MiB manifest rescue contract', () async {
      final target = await resolveTarget();
      await target.beforeEachTest?.call();
      final wire = _WireSigV4Client(target);
      addTearDown(wire.close);

      final workBucket = nextIsolatedBucket('notices-rescue');
      final sealed = await _sealV3Bytes(
        tenantId: target.tenant,
        passphrase: 'NoticeRescuePass!2026',
        plaintext: _deterministicPlaintext(256, seed: 131),
      );
      await _putStandaloneOrAwaitCommit(
        wire: wire,
        target: target,
        bucket: workBucket,
        key: 'rescue/doc.bin',
        body: sealed,
      );

      if (target.isLiveDaemon) {
        final liveNotices = await wire.send(
          method: 'GET',
          path: '/_s3nomi/notices',
        );
        if (liveNotices.status == 200) {
          final parsed = jsonDecode(liveNotices.bodyText);
          expect(parsed, isA<Map<String, dynamic>>());
          final wrapped = parsed as Map<String, dynamic>;
          expect(wrapped['pending_notices'], isA<int>());
          expect(wrapped['notices'], isA<List<dynamic>>());
          for (final rawItem in (wrapped['notices'] as List<dynamic>)) {
            expect(rawItem, isA<Map<String, dynamic>>());
            final item = rawItem as Map<String, dynamic>;
            expect(item['notice_id'], isA<String>());
            expect(item['created_at_ms'], isA<int>());
            expect(item['kind'], isA<String>());
            expect(item['acknowledged'], isA<bool>());
          }
          final missingAck = await wire.send(
            method: 'POST',
            path: '/_s3nomi/notices/contract-missing-notice/ack',
          );
          expect(
            missingAck.status,
            anyOf(equals(404), equals(400)),
            reason: missingAck.bodyText,
          );
        } else {
          expect(liveNotices.status, anyOf(equals(404), equals(501)));
        }

        final liveManifest = await wire.send(
          method: 'GET',
          path: '/_s3nomi/manifest/$workBucket',
        );
        expect(liveManifest.status, equals(200), reason: liveManifest.bodyText);
        final manifestEntries =
            jsonDecode(liveManifest.bodyText) as List<dynamic>;
        expect(
          manifestEntries.any(
            (e) => (e as Map<String, dynamic>)['key'] == 'rescue/doc.bin',
          ),
          isTrue,
        );
        return;
      }

      final seedResp = await wire.send(
        method: 'POST',
        path: '/__test_control/seed_account_notices',
        signSigV4: false,
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'notices': <Map<String, Object?>>[
              <String, Object?>{
                'notice_id': 'ntc-dmca-414',
                'created_at_ms': 1776000000000,
                'kind': 'dmca_takedown',
                'share_id': 'sh_example_414',
                'bucket': workBucket,
                'reason_code': 'dmca_512c',
                'restore_eligible_after_ms': 1776864000000,
                'acknowledged': false,
              },
            ],
          }),
        ),
      );
      expect(seedResp.status, equals(200), reason: seedResp.bodyText);

      // Normal S3 ListObjectsV2 emits x-s3nomi-pending-notices: 1.
      final listWithNotice = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'list-type': '2'},
      );
      expect(listWithNotice.status, equals(200));
      expect(listWithNotice.headers['x-s3nomi-pending-notices'], equals('1'));

      // Fetch /_s3nomi/notices via SigV4.
      final listNotices = await wire.send(
        method: 'GET',
        path: '/_s3nomi/notices',
      );
      expect(listNotices.status, equals(200), reason: listNotices.bodyText);
      final wrappedNotices =
          jsonDecode(listNotices.bodyText) as Map<String, dynamic>;
      expect(wrappedNotices['pending_notices'], equals(1));
      final decodedNotices = wrappedNotices['notices'] as List<dynamic>;
      expect(decodedNotices.length, equals(1));
      expect(
        (decodedNotices.first as Map<String, dynamic>)['notice_id'],
        equals('ntc-dmca-414'),
      );

      // Acknowledge notice -> canonical ack body & header drops to absent/0.
      final ackResp = await wire.send(
        method: 'POST',
        path: '/_s3nomi/notices/ntc-dmca-414/ack',
      );
      expect(ackResp.status, equals(200), reason: ackResp.bodyText);
      final ackBody = jsonDecode(ackResp.bodyText) as Map<String, dynamic>;
      expect(ackBody['status'], equals('acknowledged'));
      expect(ackBody['notice_id'], equals('ntc-dmca-414'));

      final listAfterAck = await wire.send(
        method: 'GET',
        path: '/$workBucket',
        query: const <String, String>{'list-type': '2'},
      );
      expect(listAfterAck.status, equals(200));
      expect(listAfterAck.headers['x-s3nomi-pending-notices'], isNull);

      // Enable lapsed_natural_expiry mode: S3 ops return 403 + header, manifest rescue stays 200.
      final lapseResp = await wire.send(
        method: 'POST',
        path: '/__test_control/set_lapsed_natural_expiry',
        signSigV4: false,
        headers: const <String, String>{'content-type': 'application/json'},
        body: utf8.encode(jsonEncode(<String, Object?>{'enabled': true})),
      );
      expect(lapseResp.status, equals(200));
      try {
        final lapsedList = await wire.send(
          method: 'GET',
          path: '/$workBucket',
          query: const <String, String>{'list-type': '2'},
        );
        expect(lapsedList.status, equals(403));
        expect(
          lapsedList.headers['x-s3nomi-deactivation-reason'],
          equals('lapsed_natural_expiry'),
        );

        final rescueManifest = await wire.send(
          method: 'GET',
          path: '/_s3nomi/manifest/$workBucket',
        );
        expect(
          rescueManifest.status,
          equals(200),
          reason: rescueManifest.bodyText,
        );
        final manifestEntries =
            jsonDecode(rescueManifest.bodyText) as List<dynamic>;
        expect(
          manifestEntries.any(
            (e) => (e as Map<String, dynamic>)['key'] == 'rescue/doc.bin',
          ),
          isTrue,
        );
      } finally {
        await wire.send(
          method: 'POST',
          path: '/__test_control/set_lapsed_natural_expiry',
          signSigV4: false,
          headers: const <String, String>{'content-type': 'application/json'},
          body: utf8.encode(jsonEncode(<String, Object?>{'enabled': false})),
        );
      }
    });
  });
}
