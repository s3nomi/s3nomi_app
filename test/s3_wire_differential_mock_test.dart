import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';

import 'support/s3_mock_engine.dart';
import 'support/s3_mock_server.dart';
import 'support/s3_wire_contract_suite.dart';
import 'support/test_rust_lib.dart';

const String _kMockMetricsToken = 'mock-s3nomi-metrics-secret-2026';

Future<void> _configureZeroKnowledgeMockServer(
  MockS3Server server, {
  required String bucket,
  required String tenant,
}) async {
  final client = HttpClient();
  try {
    final req = await client.postUrl(
      Uri.parse('${server.endpoint}/__test_control/configure_engine'),
    );
    req.headers.contentType = ContentType.json;
    req.write(
      jsonEncode(<String, Object?>{
        'enforceZeroKnowledgeInspection': true,
        'initialPersistentBuckets': <String>[bucket],
        'verifySigV4': true,
      }),
    );
    final resp = await req.close();
    await resp.drain<void>();
    if (resp.statusCode != 200) {
      throw StateError(
        'Failed to configure S3MockServer zero-knowledge inspection: HTTP ${resp.statusCode}',
      );
    }
  } finally {
    client.close(force: true);
  }
  server.setMetricsAuth(activeToken: _kMockMetricsToken);
  server.setGatewayTenantIdentity(tenantHeader: tenant);
  server.setSharesEligible(eligible: true);
}

Future<void> _commitSpooledMockServer(MockS3Server server) async {
  final client = HttpClient();
  try {
    final req = await client.postUrl(
      Uri.parse('${server.endpoint}/__test_control/commit_spooled'),
    );
    req.headers.contentType = ContentType.json;
    req.write('{}');
    final resp = await req.close();
    await resp.drain<void>();
    if (resp.statusCode != 200) {
      throw StateError(
        'Failed to commit spooled mock objects: HTTP ${resp.statusCode}',
      );
    }
  } finally {
    client.close(force: true);
  }
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start(
      initialPersistentBuckets: const <String>{'test-bucket'},
      verifySigV4: true,
    );
    await _configureZeroKnowledgeMockServer(
      mockServer,
      bucket: 'test-bucket',
      tenant: 'test-tenant',
    );
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  runSharedS3nomiWireContractSuite(
    () async => S3WireContractTarget(
      endpoint: mockServer.endpoint,
      accessKey: 'AKIA_MOCK_TEST',
      secretKey: 'SECRET_MOCK_TEST_KEY',
      tenant: 'test-tenant',
      bucket: 'test-bucket',
      metricsToken: _kMockMetricsToken,
      isLiveDaemon: false,
      triggerImmediateBatchFlush: () => _commitSpooledMockServer(mockServer),
      beforeEachTest: () => _configureZeroKnowledgeMockServer(
        mockServer,
        bucket: 'test-bucket',
        tenant: 'test-tenant',
      ),
    ),
    suiteLabel: 'Dual-Target Wire Contract Differential Audit (S3MockEngine)',
  );

  Uint8List makeHighEntropyBytes(int len, {int seed = 0x13572468}) {
    final out = Uint8List(len);
    var state = seed & 0xFFFFFFFF;
    for (var i = 0; i < len; i++) {
      // xorshift32 produces statistically uniform bytes that pass Shannon/chi-square/unique-byte checks.
      state ^= (state << 13) & 0xFFFFFFFF;
      state ^= (state >>> 17) & 0xFFFFFFFF;
      state ^= (state << 5) & 0xFFFFFFFF;
      out[i] = (state >>> 24) & 0xFF;
    }
    return out;
  }

  test('S3MockEngine enables full-stream zero-knowledge inspection by default and enforces BLAKE3 multipart ETags', () async {
    // Default constructor has enforceZeroKnowledgeInspection == true.
    final defaultEngine = S3MockEngine(
      initialPersistentBuckets: const <String>{'strict-bkt'},
      verifySigV4: false,
    );
    expect(defaultEngine.enforceZeroKnowledgeInspection, isTrue);

    final smuggled = Uint8List(1024);
    final asciiPrefix = utf8.encode(
      '{"secret":"plaintext header attempting 512B skip smuggling"}'.padRight(
        512,
        ' ',
      ),
    );
    smuggled.setRange(0, 512, asciiPrefix);
    smuggled.setRange(512, 1024, makeHighEntropyBytes(512, seed: 0x24681357));

    final strictSrv = await S3MockHttpServer.bind(engine: defaultEngine);
    final client = HttpClient();
    addTearDown(() async {
      client.close(force: true);
      await strictSrv.close();
    });

    final smuggleReq = await client.putUrl(
      Uri.parse('${strictSrv.endpoint}/strict-bkt/smuggle.bin'),
    );
    smuggleReq.add(smuggled);
    final smuggleResp = await smuggleReq.close();
    final smuggleBody = await utf8.decodeStream(smuggleResp);
    expect(smuggleResp.statusCode, equals(403));
    expect(smuggleBody, contains('<Code>AccessDenied</Code>'));

    final plaintextReq = await client.putUrl(
      Uri.parse('${strictSrv.endpoint}/strict-bkt/plaintext.bin'),
    );
    plaintextReq.add(Uint8List.fromList(List<int>.filled(64, 0x42)));
    final plaintextResp = await plaintextReq.close();
    await plaintextResp.drain<void>();
    expect(plaintextResp.statusCode, equals(403));

    // Quick S3NomiSession sanity check against the strict mock engine endpoint.
    final sess = S3NomiSession(
      config: ConnectionConfig(
        endpoint: mockServer.endpoint,
        tenant: 'test-tenant',
        bucket: 'test-bucket',
        accessKey: 'AKIA_MOCK_TEST',
        secretKey: 'SECRET_MOCK_TEST_KEY',
        passphrase: 'StrictMockSessionPass!2026',
      ),
    );
    addTearDown(sess.dispose);
    expect((await sess.verifyAndConnect()).isConnected, isTrue);

    // Full-stream inspection rejects high-entropy 256 KiB head followed by low-entropy tail.
    final overCapLowTail = Uint8List(300 * 1024);
    overCapLowTail.setRange(
      0,
      262144,
      makeHighEntropyBytes(262144, seed: 0x31415926),
    );
    final overCapReq = await client.putUrl(
      Uri.parse('${strictSrv.endpoint}/strict-bkt/over_cap_low_tail.bin'),
    );
    overCapReq.add(overCapLowTail);
    final overCapResp = await overCapReq.close();
    await overCapResp.drain<void>();
    expect(overCapResp.statusCode, equals(403));

    // Valid high-entropy 300 KiB stream succeeds and returns real 64-hex BLAKE3 ETag.
    final validCipher = makeHighEntropyBytes(300 * 1024, seed: 0x27182818);
    final validReq = await client.putUrl(
      Uri.parse('${strictSrv.endpoint}/strict-bkt/valid_cipher.bin'),
    );
    validReq.add(validCipher);
    final validResp = await validReq.close();
    await validResp.drain<void>();
    expect(validResp.statusCode, equals(200));
    expect(
      validResp.headers.value('etag'),
      equals('"${S3MockEngine.blake3Hex(validCipher)}"'),
    );

    // CopyObject decodes percent-encoded segments (after stripping ?versionId=) properly.
    final srcSample = validCipher.sublist(0, 1024);
    final srcPlusReq = await client.putUrl(
      Uri.parse('${strictSrv.endpoint}/strict-bkt/dir/a%2Bb%20c.bin'),
    );
    srcPlusReq.add(srcSample);
    final srcPlusResp = await srcPlusReq.close();
    await srcPlusResp.drain<void>();
    expect(srcPlusResp.statusCode, equals(200));

    final copyPlusReq = await client.putUrl(
      Uri.parse('${strictSrv.endpoint}/strict-bkt/dir/copied.bin'),
    );
    copyPlusReq.headers.set(
      'x-amz-copy-source',
      '/strict-bkt/dir/a%2Bb%20c.bin?versionId=null',
    );
    final copyPlusResp = await copyPlusReq.close();
    await copyPlusResp.drain<void>();
    expect(copyPlusResp.statusCode, equals(200));

    // CompleteMultipartUpload rejects mismatched Part ETag with 400 InvalidPart.
    final initMpu = await client.postUrl(
      Uri.parse('${strictSrv.endpoint}/strict-bkt/mpu_bad_etag.bin?uploads='),
    );
    final initResp = await initMpu.close();
    final initBody = await utf8.decodeStream(initResp);
    final uid = RegExp(r'<UploadId>([^<]+)</UploadId>')
        .firstMatch(initBody)!
        .group(1)!;
    final upPart = await client.putUrl(
      Uri.parse(
        '${strictSrv.endpoint}/strict-bkt/mpu_bad_etag.bin?partNumber=1&uploadId=$uid',
      ),
    );
    upPart.add(srcSample);
    final upPartResp = await upPart.close();
    await upPartResp.drain<void>();
    expect(upPartResp.statusCode, equals(200));

    final badComp = await client.postUrl(
      Uri.parse(
        '${strictSrv.endpoint}/strict-bkt/mpu_bad_etag.bin?uploadId=$uid',
      ),
    );
    badComp.write(
      '<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"wrong-etag"</ETag></Part></CompleteMultipartUpload>',
    );
    final badCompResp = await badComp.close();
    final badCompBody = await utf8.decodeStream(badCompResp);
    expect(badCompResp.statusCode, equals(400));
    expect(badCompBody, contains('<Code>InvalidPart</Code>'));
  });

  group('S3MockEngine SigV4 strictness, replay cache, CORS, and tenant isolation', () {
    String fmtDateStamp(DateTime utc) {
      String two(int n) => n.toString().padLeft(2, '0');
      return '${utc.year.toString().padLeft(4, '0')}${two(utc.month)}${two(utc.day)}';
    }

    String fmtAmzDate(DateTime utc) {
      String two(int n) => n.toString().padLeft(2, '0');
      return '${fmtDateStamp(utc)}T${two(utc.hour)}${two(utc.minute)}${two(utc.second)}Z';
    }

    Map<String, String> buildSignedHeaders({
      required String method,
      required String host,
      required String rawPath,
      String rawQuery = '',
      required List<int> body,
      required String accessKey,
      required String secretKey,
      required DateTime timestampUtc,
      String? dateStampOverride,
      Map<String, String> extraHeaders = const <String, String>{},
      Map<String, String> unsignedExtraHeaders = const <String, String>{},
      String? payloadHashOverride,
      bool includeContentSha256Header = true,
      bool signContentSha256Header = true,
      bool reverseSignedHeaderOrder = false,
    }) {
      final dateStamp = dateStampOverride ?? fmtDateStamp(timestampUtc);
      final amzDate = fmtAmzDate(timestampUtc);
      final computedHash = sha256.convert(body).toString();
      final payloadHash = payloadHashOverride ?? computedHash;

      final signedMap = <String, String>{
        'host': host,
        'x-amz-date': amzDate,
        if (includeContentSha256Header && signContentSha256Header)
          'x-amz-content-sha256': payloadHash,
        for (final e in extraHeaders.entries)
          e.key.toLowerCase(): S3MockEngine.trimallHeaderValue(e.value),
      };
      final sortedNames = signedMap.keys.toList()..sort();
      final signedHeaderNames = reverseSignedHeaderOrder
          ? sortedNames.reversed.toList()
          : sortedNames;
      final signedHeaders = signedHeaderNames.join(';');
      final canonicalHeaders = signedHeaderNames
          .map((k) => '$k:${signedMap[k]!}\n')
          .join();
      final canonicalQuery = S3MockEngine.canonicalizeQuery(rawQuery);
      final canonicalRequest =
          '${method.toUpperCase()}\n'
          '$rawPath\n'
          '$canonicalQuery\n'
          '$canonicalHeaders\n'
          '$signedHeaders\n'
          '$payloadHash';
      const region = 'us-east-1';
      const service = 's3';
      final scope = '$dateStamp/$region/$service/aws4_request';
      final stringToSign =
          'AWS4-HMAC-SHA256\n$amzDate\n$scope\n'
          '${sha256.convert(utf8.encode(canonicalRequest))}';
      final kDate = Hmac(
        sha256,
        utf8.encode('AWS4$secretKey'),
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
      final sig = Hmac(
        sha256,
        kSigning,
      ).convert(utf8.encode(stringToSign)).toString().toLowerCase();

      return <String, String>{
        'x-amz-date': amzDate,
        if (includeContentSha256Header) 'x-amz-content-sha256': payloadHash,
        for (final e in extraHeaders.entries) e.key.toLowerCase(): e.value,
        for (final e in unsignedExtraHeaders.entries)
          e.key.toLowerCase(): e.value,
        'authorization':
            'AWS4-HMAC-SHA256 Credential=$accessKey/$scope, '
            'SignedHeaders=$signedHeaders, Signature=$sig',
      };
    }

    Future<({int status, Map<String, String> headers, String body})> sendHttp(
      HttpClient client, {
      required String endpoint,
      required String method,
      required String pathAndQuery,
      List<int> body = const <int>[],
      Map<String, String> headers = const <String, String>{},
    }) async {
      final uri = Uri.parse('$endpoint$pathAndQuery');
      final req = await client.openUrl(method.toUpperCase(), uri);
      req.followRedirects = false;
      for (final e in headers.entries) {
        req.headers.set(e.key, e.value);
      }
      if (body.isNotEmpty) {
        req.contentLength = body.length;
        req.add(body);
      }
      final resp = await req.close();
      final text = await utf8.decodeStream(resp);
      final respHeaders = <String, String>{};
      resp.headers.forEach((name, values) {
        respHeaders[name.toLowerCase()] = values.join(', ');
      });
      return (status: resp.statusCode, headers: respHeaders, body: text);
    }

    String validShareJson(int seed) {
      final idToken = Uint8List.fromList(
        List<int>.generate(24, (i) => ((i + 1) * 17 + seed * 29) & 0xFF),
      );
      final revokeToken = Uint8List.fromList(
        List<int>.generate(32, (i) => ((i + 1) * 13 + seed * 37) & 0xFF),
      );
      final capsule = Uint8List(64)
        ..[0] = 0x53
        ..[1] = 0x33
        ..[2] = 0x53
        ..[3] = 0x01;
      for (var i = 4; i < capsule.length; i++) {
        capsule[i] = (i * 19 + seed) & 0xFF;
      }
      return jsonEncode(<String, Object?>{
        'capsule_id_token_b64': base64UrlEncode(idToken).replaceAll('=', ''),
        'revoke_verifier_b64': S3MockEngine.deriveShareRevokeVerifierB64(
          revokeToken,
        ),
        'capsule_b64': base64UrlEncode(capsule).replaceAll('=', ''),
        'ttl_secs': 600,
      });
    }

    test('rejects replayed mutating signatures across S3 and control-plane routes until re-signed with new invocation id, reset, or expiry', () async {
      final baseMs = DateTime.utc(
        2026,
        11,
        10,
        12,
        0,
        0,
      ).millisecondsSinceEpoch;
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'replay-bkt'},
        verifySigV4: true,
        sharesEligible: true,
      )..mockNowMsOverride = baseMs;
      engine.seedAccountNotices(<Map<String, Object?>>[
        <String, Object?>{
          'notice_id': 'notice-replay-1',
          'acknowledged': false,
          'kind': 'info',
        },
      ]);
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });
      final host = '${srv.address.address}:${srv.port}';
      final baseTime = DateTime.fromMillisecondsSinceEpoch(baseMs, isUtc: true);

      // PUT replay -> 403 XML; re-signing with a distinct amz-sdk-invocation-id succeeds.
      final putBody = makeHighEntropyBytes(128, seed: 0x05060708);
      final putHdrs1 = buildSignedHeaders(
        method: 'PUT',
        host: host,
        rawPath: '/replay-bkt/obj.bin',
        body: putBody,
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'amz-sdk-invocation-id': 'inv-put-1',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/replay-bkt/obj.bin',
          body: putBody,
          headers: putHdrs1,
        )).status,
        equals(200),
      );
      final putReplay = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/replay-bkt/obj.bin',
        body: putBody,
        headers: putHdrs1,
      );
      expect(putReplay.status, equals(403));
      expect(putReplay.body, contains('<Code>AccessDenied</Code>'));

      final putHdrs2 = buildSignedHeaders(
        method: 'PUT',
        host: host,
        rawPath: '/replay-bkt/obj.bin',
        body: putBody,
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'amz-sdk-invocation-id': 'inv-put-2',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/replay-bkt/obj.bin',
          body: putBody,
          headers: putHdrs2,
        )).status,
        equals(200),
      );

      // DELETE replay -> 403 XML; distinct invocation id succeeds.
      final delHdrs1 = buildSignedHeaders(
        method: 'DELETE',
        host: host,
        rawPath: '/replay-bkt/obj.bin',
        body: const <int>[],
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'amz-sdk-invocation-id': 'inv-del-1',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'DELETE',
          pathAndQuery: '/replay-bkt/obj.bin',
          headers: delHdrs1,
        )).status,
        equals(204),
      );
      final delReplay = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'DELETE',
        pathAndQuery: '/replay-bkt/obj.bin',
        headers: delHdrs1,
      );
      expect(delReplay.status, equals(403));
      expect(delReplay.body, contains('<Code>AccessDenied</Code>'));

      final delHdrs2 = buildSignedHeaders(
        method: 'DELETE',
        host: host,
        rawPath: '/replay-bkt/obj.bin',
        body: const <int>[],
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'amz-sdk-invocation-id': 'inv-del-2',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'DELETE',
          pathAndQuery: '/replay-bkt/obj.bin',
          headers: delHdrs2,
        )).status,
        equals(204),
      );

      // POST /_s3nomi/shares replay -> 403 JSON; new share + distinct invocation id succeeds.
      final shareBody1 = utf8.encode(validShareJson(1));
      final shareHdrs1 = buildSignedHeaders(
        method: 'POST',
        host: host,
        rawPath: '/_s3nomi/shares',
        body: shareBody1,
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'content-type': 'application/json',
          'amz-sdk-invocation-id': 'inv-share-1',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'POST',
          pathAndQuery: '/_s3nomi/shares',
          body: shareBody1,
          headers: shareHdrs1,
        )).status,
        equals(201),
      );
      final shareReplay = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: shareBody1,
        headers: shareHdrs1,
      );
      expect(shareReplay.status, equals(403));
      expect(
        (jsonDecode(shareReplay.body) as Map)['error'].toString(),
        contains('Replay'),
      );

      final shareBody2 = utf8.encode(validShareJson(2));
      final shareHdrs2 = buildSignedHeaders(
        method: 'POST',
        host: host,
        rawPath: '/_s3nomi/shares',
        body: shareBody2,
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'content-type': 'application/json',
          'amz-sdk-invocation-id': 'inv-share-2',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'POST',
          pathAndQuery: '/_s3nomi/shares',
          body: shareBody2,
          headers: shareHdrs2,
        )).status,
        equals(201),
      );

      // POST /_s3nomi/notices/{id}/ack replay -> 403 JSON; distinct invocation id succeeds.
      final ackHdrs1 = buildSignedHeaders(
        method: 'POST',
        host: host,
        rawPath: '/_s3nomi/notices/notice-replay-1/ack',
        body: const <int>[],
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'amz-sdk-invocation-id': 'inv-ack-1',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'POST',
          pathAndQuery: '/_s3nomi/notices/notice-replay-1/ack',
          headers: ackHdrs1,
        )).status,
        equals(200),
      );
      final ackReplay = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/notices/notice-replay-1/ack',
        headers: ackHdrs1,
      );
      expect(ackReplay.status, equals(403));
      expect(
        (jsonDecode(ackReplay.body) as Map)['error'].toString(),
        contains('Replay'),
      );
      final ackHdrs2 = buildSignedHeaders(
        method: 'POST',
        host: host,
        rawPath: '/_s3nomi/notices/notice-replay-1/ack',
        body: const <int>[],
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime,
        extraHeaders: const <String, String>{
          'amz-sdk-invocation-id': 'inv-ack-2',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'POST',
          pathAndQuery: '/_s3nomi/notices/notice-replay-1/ack',
          headers: ackHdrs2,
        )).status,
        equals(200),
      );

      // Replay cache expires strictly after 1,200s (using a forward-stamped signature still inside ±900s).
      final forwardTs = baseTime.add(const Duration(seconds: 800));
      final expHdrs = buildSignedHeaders(
        method: 'PUT',
        host: host,
        rawPath: '/replay-bkt/window.bin',
        body: putBody,
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: forwardTs,
        extraHeaders: const <String, String>{
          'amz-sdk-invocation-id': 'inv-win-1',
        },
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/replay-bkt/window.bin',
          body: putBody,
          headers: expHdrs,
        )).status,
        equals(200),
      );
      // At +1,199s and +1,201s a forward-stamped (+800s) signature remains replay-protected
      // throughout its entire ±900s validity window (until +1,700s).
      engine.mockNowMsOverride = baseMs + 1199000;
      final replayWithin1200 = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/replay-bkt/window.bin',
        body: putBody,
        headers: expHdrs,
      );
      expect(replayWithin1200.status, equals(403));
      expect(replayWithin1200.body, contains('<Code>AccessDenied</Code>'));

      engine.mockNowMsOverride = baseMs + 1201000;
      final replayStillValidWindow = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/replay-bkt/window.bin',
        body: putBody,
        headers: expHdrs,
      );
      expect(replayStillValidWindow.status, equals(403));
      expect(
        replayStillValidWindow.body,
        contains('<Code>AccessDenied</Code>'),
      );

      // Once past reqTs + 900s (+1,701s), the request is outside the clock-skew window.
      engine.mockNowMsOverride = baseMs + 1701000;
      final replayPastSkew = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/replay-bkt/window.bin',
        body: putBody,
        headers: expHdrs,
      );
      expect(replayPastSkew.status, equals(403));
      expect(
        replayPastSkew.body,
        contains('<Code>RequestTimeTooSkewed</Code>'),
      );

      // reset() clears replay cache, lapsed mode, notices, and restores constructor sharesEligible.
      engine.setLapsedNaturalExpiryMode(true);
      engine.sharesEligible = false;
      engine.reset();
      expect(engine.sharesEligible, isTrue);
      expect(engine.lapsedNaturalExpiryMode, isFalse);
      expect(engine.accountNotices, isEmpty);
      engine.mockNowMsOverride = baseMs;
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/replay-bkt/obj.bin',
          body: putBody,
          headers: putHdrs1,
        )).status,
        equals(200),
      );
    });

    test('enforces clock skew window, credential scope date match, sorted signed headers, x-amz-content-sha256, Trimall, RFC 3986 query sorting, CORS allow-header, and sync-timeout SigV4', () async {
      final baseMs = DateTime.utc(
        2026,
        11,
        10,
        12,
        0,
        0,
      ).millisecondsSinceEpoch;
      final baseTime = DateTime.fromMillisecondsSinceEpoch(baseMs, isUtc: true);
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'strict-auth-bkt'},
        verifySigV4: true,
        sharesEligible: true,
      )..mockNowMsOverride = baseMs;
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });
      final host = '${srv.address.address}:${srv.port}';
      final payload = makeHighEntropyBytes(128, seed: 0x11112222);

      // +901s and -901s clock skew fail with 403 RequestTimeTooSkewed on S3 routes.
      for (final offsetSecs in const <int>[901, -901]) {
        final skewedHdrs = buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/skew_$offsetSecs.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime.add(Duration(seconds: offsetSecs)),
          extraHeaders: <String, String>{
            'amz-sdk-invocation-id': 'inv-skew-$offsetSecs',
          },
        );
        final resp = await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/strict-auth-bkt/skew_$offsetSecs.bin',
          body: payload,
          headers: skewedHdrs,
        );
        expect(resp.status, equals(403));
        expect(resp.body, contains('<Code>RequestTimeTooSkewed</Code>'));
      }

      // Control-plane +901s skew returns 403 JSON.
      final noticesSkew = buildSignedHeaders(
        method: 'GET',
        host: host,
        rawPath: '/_s3nomi/notices',
        body: const <int>[],
        accessKey: 'ak1',
        secretKey: 'sk1',
        timestampUtc: baseTime.add(const Duration(seconds: 901)),
      );
      final noticesSkewResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'GET',
        pathAndQuery: '/_s3nomi/notices',
        headers: noticesSkew,
      );
      expect(noticesSkewResp.status, equals(403));
      expect(jsonDecode(noticesSkewResp.body), isA<Map>());

      // Credential scope dateStamp mismatch fails closed with 403.
      final badScopeResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/bad-scope.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/bad-scope.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          dateStampOverride: '20261109',
        ),
      );
      expect(badScopeResp.status, equals(403));

      // Unsorted SignedHeaders fails closed with 403.
      final unsortedResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/unsorted.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/unsorted.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          reverseSignedHeaderOrder: true,
        ),
      );
      expect(unsortedResp.status, equals(403));

      // Unsigned x-amz-meta-* header fails closed with 403.
      final unsignedMetaResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/unsigned-meta.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/unsigned-meta.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          unsignedExtraHeaders: const <String, String>{
            'x-amz-meta-smuggled': 'evil',
          },
        ),
      );
      expect(unsignedMetaResp.status, equals(403));

      // Missing x-amz-content-sha256 fails closed with 403.
      final missingShaResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/missing-sha.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/missing-sha.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          includeContentSha256Header: false,
        ),
      );
      expect(missingShaResp.status, equals(403));

      // UNSIGNED-PAYLOAD rejected on non-empty /_s3nomi/shares JSON body (403 JSON).
      final shareBody = utf8.encode(validShareJson(9));
      final unsignedShareResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: shareBody,
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/shares',
          body: shareBody,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          payloadHashOverride: 'UNSIGNED-PAYLOAD',
          extraHeaders: const <String, String>{
            'content-type': 'application/json',
            'amz-sdk-invocation-id': 'inv-unsigned-share',
          },
        ),
      );
      expect(unsignedShareResp.status, equals(403));
      expect(jsonDecode(unsignedShareResp.body), isA<Map>());

      // AWS Trimall header value normalization succeeds when signed with collapsed whitespace.
      final trimallResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/trimall.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/trimall.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'x-amz-meta-note': '  alpha   beta\tgamma  ',
            'amz-sdk-invocation-id': 'inv-trimall',
          },
        ),
      );
      expect(trimallResp.status, equals(200));

      // RFC 3986 canonical query encoding normalizes '+', lowercase '%2f', and unreserved '%7e'.
      expect(
        S3MockEngine.canonicalizeQuery('b=a+b&a=x%2fy%7e'),
        equals('a=x%2Fy~&b=a%2Bb'),
      );

      // CORS preflight fallback includes amz-sdk-invocation-id.
      final corsResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'OPTIONS',
        pathAndQuery: '/strict-auth-bkt/obj.bin',
      );
      expect(
        (corsResp.headers['access-control-allow-headers'] ?? '').toLowerCase(),
        contains('amz-sdk-invocation-id'),
      );

      // syncCommitTimeoutMode still enforces SigV4 verification.
      engine.syncCommitTimeoutMode = true;
      final badTimeoutSig = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/timeout-bad-sig.bin',
        body: payload,
        headers: const <String, String>{
          'authorization': 'AWS4-HMAC-SHA256 Credential=ak1/20261110/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=0000000000000000000000000000000000000000000000000000000000000000',
        },
      );
      expect(badTimeoutSig.status, equals(403));
      engine.syncCommitTimeoutMode = false;

      // Structural header and clock-skew checks execute before API key lookup.
      final unknownSkewResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/unknown-skew.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/unknown-skew.bin',
          body: payload,
          accessKey: 'AKIA_UNKNOWN_STRUCTURAL_PROBE',
          secretKey: 'unknown-secret',
          timestampUtc: baseTime.add(const Duration(seconds: 901)),
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-unknown-skew',
          },
        ),
      );
      expect(unknownSkewResp.status, equals(403));
      expect(
        unknownSkewResp.body,
        contains('<Code>RequestTimeTooSkewed</Code>'),
      );

      final unknownUnsortedResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/strict-auth-bkt/unknown-unsorted.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/strict-auth-bkt/unknown-unsorted.bin',
          body: payload,
          accessKey: 'AKIA_UNKNOWN_STRUCTURAL_PROBE',
          secretKey: 'unknown-secret',
          timestampUtc: baseTime,
          reverseSignedHeaderOrder: true,
        ),
      );
      expect(unknownUnsortedResp.status, equals(403));
      expect(unknownUnsortedResp.body, contains('<Code>AccessDenied</Code>'));
    });

    test('isolates bucket ownership between distinct tenant access keys and restores constructor sharesEligible on reset', () async {
      final baseMs = DateTime.utc(
        2026,
        11,
        10,
        12,
        0,
        0,
      ).millisecondsSinceEpoch;
      final baseTime = DateTime.fromMillisecondsSinceEpoch(baseMs, isUtc: true);
      final engine = S3MockEngine(verifySigV4: true, sharesEligible: true)
        ..mockNowMsOverride = baseMs;
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });
      final host = '${srv.address.address}:${srv.port}';
      final payload = makeHighEntropyBytes(128, seed: 0x33334444);

      // Failed writes by Tenant A on an unowned bucket must NOT claim ownership.
      final failedIfMatch = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/unclaimed-bkt/doc.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/unclaimed-bkt/doc.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'if-match': '"missing-etag"',
            'amz-sdk-invocation-id': 'inv-ta-fail-ifmatch',
          },
        ),
      );
      expect(failedIfMatch.status, equals(412));

      final failedCopy = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/unclaimed-bkt/copied.bin',
        body: const <int>[],
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/unclaimed-bkt/copied.bin',
          body: const <int>[],
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'x-amz-copy-source': '/nonexistent-src/file.bin',
            'amz-sdk-invocation-id': 'inv-ta-fail-copy',
          },
        ),
      );
      expect(failedCopy.status, equals(404));

      final failedZk = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/unclaimed-bkt/low-entropy.bin',
        body: List<int>.filled(64, 0x42),
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/unclaimed-bkt/low-entropy.bin',
          body: List<int>.filled(64, 0x42),
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-ta-fail-zk',
          },
        ),
      );
      expect(failedZk.status, equals(403));

      // Because none of those writes committed, Tenant B can still claim `unclaimed-bkt`.
      final bClaimUnclaimed = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/unclaimed-bkt/owned-by-b.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/unclaimed-bkt/owned-by-b.bin',
          body: payload,
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-tb-claim-unclaimed',
          },
        ),
      );
      expect(bClaimUnclaimed.status, equals(200));

      // Tenant A (ak1) creates/claims `tenant-a-bucket`.
      final createResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/tenant-a-bucket/doc.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/tenant-a-bucket/doc.bin',
          body: payload,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-ta-put',
          },
        ),
      );
      expect(createResp.status, equals(200));

      // Tenant B (ak2) is rejected with 403 AccessDenied on every bucket/object/manifest operation.
      final bHeadBucket = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'HEAD',
        pathAndQuery: '/tenant-a-bucket',
        headers: buildSignedHeaders(
          method: 'HEAD',
          host: host,
          rawPath: '/tenant-a-bucket',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bHeadBucket.status, equals(403));

      final bGet = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'GET',
        pathAndQuery: '/tenant-a-bucket/doc.bin',
        headers: buildSignedHeaders(
          method: 'GET',
          host: host,
          rawPath: '/tenant-a-bucket/doc.bin',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bGet.status, equals(403));
      expect(bGet.body, contains('<Code>AccessDenied</Code>'));

      final bPut = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/tenant-a-bucket/overwrite.bin',
        body: payload,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/tenant-a-bucket/overwrite.bin',
          body: payload,
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-tb-put',
          },
        ),
      );
      expect(bPut.status, equals(403));
      expect(bPut.body, contains('<Code>AccessDenied</Code>'));

      final bCopyFromA = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/unclaimed-bkt/stolen.bin',
        body: const <int>[],
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/unclaimed-bkt/stolen.bin',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'x-amz-copy-source': '/tenant-a-bucket/doc.bin',
            'amz-sdk-invocation-id': 'inv-tb-copy-src',
          },
        ),
      );
      expect(bCopyFromA.status, equals(403));
      expect(bCopyFromA.body, contains('<Code>AccessDenied</Code>'));

      final bCopyIntoA = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/tenant-a-bucket/injected.bin',
        body: const <int>[],
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/tenant-a-bucket/injected.bin',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'x-amz-copy-source': '/unclaimed-bkt/owned-by-b.bin',
            'amz-sdk-invocation-id': 'inv-tb-copy-dst',
          },
        ),
      );
      expect(bCopyIntoA.status, equals(403));
      expect(bCopyIntoA.body, contains('<Code>AccessDenied</Code>'));

      final bCreateMpu = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/tenant-a-bucket/mpu.bin?uploads=',
        body: const <int>[],
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/tenant-a-bucket/mpu.bin',
          rawQuery: 'uploads=',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-tb-mpu',
          },
        ),
      );
      expect(bCreateMpu.status, equals(403));
      expect(bCreateMpu.body, contains('<Code>AccessDenied</Code>'));

      final bList = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'GET',
        pathAndQuery: '/tenant-a-bucket?list-type=2',
        headers: buildSignedHeaders(
          method: 'GET',
          host: host,
          rawPath: '/tenant-a-bucket',
          rawQuery: 'list-type=2',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bList.status, equals(403));
      expect(bList.body, contains('<Code>AccessDenied</Code>'));

      final bManifest = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'GET',
        pathAndQuery: '/_s3nomi/manifest/tenant-a-bucket',
        headers: buildSignedHeaders(
          method: 'GET',
          host: host,
          rawPath: '/_s3nomi/manifest/tenant-a-bucket',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bManifest.status, equals(403));
      expect(bManifest.body, contains('<Code>AccessDenied</Code>'));

      // Object-blind POST /_s3nomi/shares rejects unknown `bucket` unconditionally with 400
      // (zero cross-tenant bucket-existence oracle), while enforcing SigV4 auth and deactivation 403.
      final bShareWithBucket = utf8.encode(
        jsonEncode(<String, Object?>{
          ...jsonDecode(validShareJson(5)) as Map<String, Object?>,
          'bucket': 'tenant-a-bucket',
        }),
      );
      final bShareOracleResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: bShareWithBucket,
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/shares',
          body: bShareWithBucket,
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'content-type': 'application/json',
            'amz-sdk-invocation-id': 'inv-tb-share-oracle',
          },
        ),
      );
      expect(bShareOracleResp.status, equals(400));

      final unauthShareResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: utf8.encode(validShareJson(6)),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(unauthShareResp.status, equals(403));

      final validShareA = utf8.encode(validShareJson(7));
      final shareMintA = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: validShareA,
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/shares',
          body: validShareA,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'content-type': 'application/json',
            'amz-sdk-invocation-id': 'inv-ta-share-mint',
          },
        ),
      );
      expect(shareMintA.status, equals(201));
      final shareIdA = '${(jsonDecode(shareMintA.body) as Map)['share_id']}';
      expect(engine.shares[shareIdA]?.ownerTenant, equals('tenant-1'));

      engine.deactivatedTenants.add('tenant-2');
      final deactivatedShareBody = utf8.encode(validShareJson(8));
      final deactivatedShareResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: deactivatedShareBody,
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/shares',
          body: deactivatedShareBody,
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'content-type': 'application/json',
            'amz-sdk-invocation-id': 'inv-tb-deactivated-share',
          },
        ),
      );
      expect(deactivatedShareResp.status, equals(403));
      engine.deactivatedTenants.remove('tenant-2');

      // ListBuckets for Tenant B does not expose Tenant A's bucket.
      final bBuckets = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'GET',
        pathAndQuery: '/',
        headers: buildSignedHeaders(
          method: 'GET',
          host: host,
          rawPath: '/',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bBuckets.status, equals(200));
      expect(bBuckets.body, isNot(contains('tenant-a-bucket')));
      expect(bBuckets.body, contains('unclaimed-bkt'));

      // Verify MockS3Server.start propagates enforceZeroKnowledgeInspection, sharesEligible,
      // and config() tenant bindings across the isolate boundary and restores baseline on reset().
      final configuredServer = await MockS3Server.start(
        verifySigV4: true,
        enforceZeroKnowledgeInspection: true,
        sharesEligible: true,
      );
      addTearDown(configuredServer.stop);
      final cfgHost = '${configuredServer.host}:${configuredServer.port}';
      final liveNow = DateTime.now().toUtc();

      final alphaCfg = configuredServer.config(
        bucket: 'alpha-bkt',
        tenant: 'tenant-alpha',
        accessKey: 'ak-alpha',
        secretKey: 'sk-alpha',
        reset: false,
      );
      final betaCfg = configuredServer.config(
        bucket: 'beta-bkt',
        tenant: 'tenant-beta',
        accessKey: 'ak-beta',
        secretKey: 'sk-beta',
        reset: false,
      );

      // (a) Low-entropy PUT is rejected with 403 by the isolate's ZK inspection gate.
      final lowEntropyBody = List<int>.filled(64, 0x42);
      final zkRejectResp = await sendHttp(
        client,
        endpoint: configuredServer.endpoint,
        method: 'PUT',
        pathAndQuery: '/${alphaCfg.bucket}/plaintext.bin',
        body: lowEntropyBody,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: cfgHost,
          rawPath: '/${alphaCfg.bucket}/plaintext.bin',
          body: lowEntropyBody,
          accessKey: alphaCfg.accessKey,
          secretKey: alphaCfg.secretKey,
          timestampUtc: liveNow,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-iso-zk-reject',
          },
        ),
      );
      expect(zkRejectResp.status, equals(403));

      // (b) Disabling sharesEligible rejects POST /_s3nomi/shares with 403.
      configuredServer.setSharesEligible(eligible: false);
      final isoShareBody1 = utf8.encode(validShareJson(11));
      final isoShareDenied = await sendHttp(
        client,
        endpoint: configuredServer.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: isoShareBody1,
        headers: buildSignedHeaders(
          method: 'POST',
          host: cfgHost,
          rawPath: '/_s3nomi/shares',
          body: isoShareBody1,
          accessKey: alphaCfg.accessKey,
          secretKey: alphaCfg.secretKey,
          timestampUtc: liveNow,
          extraHeaders: const <String, String>{
            'content-type': 'application/json',
            'amz-sdk-invocation-id': 'inv-iso-share-off',
          },
        ),
      );
      expect(isoShareDenied.status, equals(403));

      // (c) reset() restores constructor sharesEligible: true inside the isolate.
      configuredServer.reset();
      final reRegAlpha = configuredServer.config(
        bucket: 'alpha-bkt',
        tenant: 'tenant-alpha',
        accessKey: 'ak-alpha',
        secretKey: 'sk-alpha',
        reset: false,
      );
      final reRegBeta = configuredServer.config(
        bucket: 'beta-bkt',
        tenant: 'tenant-beta',
        accessKey: 'ak-beta',
        secretKey: 'sk-beta',
        reset: false,
      );
      final isoShareBody2 = utf8.encode(validShareJson(12));
      final isoShareRestored = await sendHttp(
        client,
        endpoint: configuredServer.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: isoShareBody2,
        headers: buildSignedHeaders(
          method: 'POST',
          host: cfgHost,
          rawPath: '/_s3nomi/shares',
          body: isoShareBody2,
          accessKey: reRegAlpha.accessKey,
          secretKey: reRegAlpha.secretKey,
          timestampUtc: liveNow,
          extraHeaders: const <String, String>{
            'content-type': 'application/json',
            'amz-sdk-invocation-id': 'inv-iso-share-restored',
          },
        ),
      );
      expect(isoShareRestored.status, equals(201));

      // (d) Distinct tenants registered via MockS3Server.config() are strictly isolated.
      final highEntropyBody = Uint8List(1024);
      for (var i = 0; i < highEntropyBody.length; i++) {
        highEntropyBody[i] =
            ((i * 179 + (i >> 5) * 43 + 11) ^ (i >> 11)) & 0xFF;
      }
      final alphaPutResp = await sendHttp(
        client,
        endpoint: configuredServer.endpoint,
        method: 'PUT',
        pathAndQuery: '/${reRegAlpha.bucket}/secret.bin',
        body: highEntropyBody,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: cfgHost,
          rawPath: '/${reRegAlpha.bucket}/secret.bin',
          body: highEntropyBody,
          accessKey: reRegAlpha.accessKey,
          secretKey: reRegAlpha.secretKey,
          timestampUtc: liveNow,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-alpha-put-ok',
          },
        ),
      );
      expect(alphaPutResp.status, equals(200));

      final betaGetAlpha = await sendHttp(
        client,
        endpoint: configuredServer.endpoint,
        method: 'GET',
        pathAndQuery: '/${reRegAlpha.bucket}/secret.bin',
        headers: buildSignedHeaders(
          method: 'GET',
          host: cfgHost,
          rawPath: '/${reRegAlpha.bucket}/secret.bin',
          body: const <int>[],
          accessKey: reRegBeta.accessKey,
          secretKey: reRegBeta.secretKey,
          timestampUtc: liveNow,
        ),
      );
      expect(betaGetAlpha.status, equals(403));
      expect(betaGetAlpha.body, contains('<Code>AccessDenied</Code>'));
      expect(betaCfg.accessKey, equals(reRegBeta.accessKey));
    });

    test('retains bucket ownership when last committed object is deleted while multipart uploads, spooled entries, or versioning config remain', () async {
      final baseMs = DateTime.utc(
        2026,
        11,
        10,
        12,
        0,
        0,
      ).millisecondsSinceEpoch;
      final baseTime = DateTime.fromMillisecondsSinceEpoch(baseMs, isUtc: true);
      final engine = S3MockEngine(verifySigV4: true)
        ..mockNowMsOverride = baseMs;
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });
      final host = '${srv.address.address}:${srv.port}';
      final payload = makeHighEntropyBytes(128, seed: 0x55556666);

      // 1. Tenant A uploads an object, initiates an in-flight multipart upload, sets versioning,
      //    and adds a spooled entry on `sticky-bkt`.
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/sticky-bkt/a.bin',
          body: payload,
          headers: buildSignedHeaders(
            method: 'PUT',
            host: host,
            rawPath: '/sticky-bkt/a.bin',
            body: payload,
            accessKey: 'ak1',
            secretKey: 'sk1',
            timestampUtc: baseTime,
            extraHeaders: const <String, String>{
              'amz-sdk-invocation-id': 'inv-sticky-put',
            },
          ),
        )).status,
        equals(200),
      );

      final initMpuResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/sticky-bkt/large.bin?uploads=',
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/sticky-bkt/large.bin',
          rawQuery: 'uploads=',
          body: const <int>[],
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-sticky-mpu-init',
          },
        ),
      );
      expect(initMpuResp.status, equals(200));
      final uploadId = RegExp(r'<UploadId>([^<]+)</UploadId>')
          .firstMatch(initMpuResp.body)!
          .group(1)!;

      final verBody = utf8.encode(
        '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>',
      );
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/sticky-bkt?versioning=',
          body: verBody,
          headers: buildSignedHeaders(
            method: 'PUT',
            host: host,
            rawPath: '/sticky-bkt',
            rawQuery: 'versioning=',
            body: verBody,
            accessKey: 'ak1',
            secretKey: 'sk1',
            timestampUtc: baseTime,
            extraHeaders: const <String, String>{
              'amz-sdk-invocation-id': 'inv-sticky-ver',
            },
          ),
        )).status,
        equals(200),
      );

      engine.spooledSyncKeysByBucket['sticky-bkt'] = <String>{'spooled.bin'};

      // 2. Tenant A deletes the only committed object `a.bin`.
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'DELETE',
          pathAndQuery: '/sticky-bkt/a.bin',
          headers: buildSignedHeaders(
            method: 'DELETE',
            host: host,
            rawPath: '/sticky-bkt/a.bin',
            body: const <int>[],
            accessKey: 'ak1',
            secretKey: 'sk1',
            timestampUtc: baseTime,
            extraHeaders: const <String, String>{
              'amz-sdk-invocation-id': 'inv-sticky-del',
            },
          ),
        )).status,
        equals(204),
      );

      // 3. Tenant B must still get 403 AccessDenied across uploads, versioning, manifest, and PUT.
      Future<void> expectTenantBDenied(
        String method,
        String pathAndQuery,
        String rawPath, {
        String rawQuery = '',
        List<int> body = const <int>[],
        String? invId,
      }) async {
        final resp = await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: method,
          pathAndQuery: pathAndQuery,
          body: body,
          headers: buildSignedHeaders(
            method: method,
            host: host,
            rawPath: rawPath,
            rawQuery: rawQuery,
            body: body,
            accessKey: 'ak2',
            secretKey: 'sk2',
            timestampUtc: baseTime,
            extraHeaders: invId == null
                ? const <String, String>{}
                : <String, String>{'amz-sdk-invocation-id': invId},
          ),
        );
        expect(
          resp.status,
          equals(403),
          reason: '$method $pathAndQuery must remain isolated',
        );
        expect(resp.body, contains('<Code>AccessDenied</Code>'));
      }

      await expectTenantBDenied(
        'GET',
        '/sticky-bkt?uploads=',
        '/sticky-bkt',
        rawQuery: 'uploads=',
      );
      await expectTenantBDenied(
        'GET',
        '/sticky-bkt?versioning=',
        '/sticky-bkt',
        rawQuery: 'versioning=',
      );
      await expectTenantBDenied(
        'GET',
        '/_s3nomi/manifest/sticky-bkt',
        '/_s3nomi/manifest/sticky-bkt',
      );
      await expectTenantBDenied(
        'PUT',
        '/sticky-bkt/hijack.bin',
        '/sticky-bkt/hijack.bin',
        body: payload,
        invId: 'inv-sticky-hijack',
      );

      // 4. Aborting the multipart upload while versioning & spooled keys remain still preserves ownership.
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'DELETE',
          pathAndQuery: '/sticky-bkt/large.bin?uploadId=$uploadId',
          headers: buildSignedHeaders(
            method: 'DELETE',
            host: host,
            rawPath: '/sticky-bkt/large.bin',
            rawQuery: 'uploadId=$uploadId',
            body: const <int>[],
            accessKey: 'ak1',
            secretKey: 'sk1',
            timestampUtc: baseTime,
            extraHeaders: const <String, String>{
              'amz-sdk-invocation-id': 'inv-sticky-abort',
            },
          ),
        )).status,
        equals(204),
      );
      expect(engine.bucketOwners['sticky-bkt'], equals('tenant-1'));

      // 5. After removing all remaining bucket-scoped state and deleting the last spooled key,
      //    ephemeral bucket ownership is released cleanly.
      engine.bucketVersioning.remove('sticky-bkt');
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'DELETE',
          pathAndQuery: '/sticky-bkt/spooled.bin',
          headers: buildSignedHeaders(
            method: 'DELETE',
            host: host,
            rawPath: '/sticky-bkt/spooled.bin',
            body: const <int>[],
            accessKey: 'ak1',
            secretKey: 'sk1',
            timestampUtc: baseTime,
            extraHeaders: const <String, String>{
              'amz-sdk-invocation-id': 'inv-sticky-del-spooled',
            },
          ),
        )).status,
        equals(204),
      );
      expect(engine.bucketOwners.containsKey('sticky-bkt'), isFalse);
    });

    test('prevents cross-tenant uploadId existence oracle and protects Tenant A multipart uploads from cross-bucket probes', () async {
      final baseMs = DateTime.utc(
        2026,
        11,
        10,
        12,
        0,
        0,
      ).millisecondsSinceEpoch;
      final baseTime = DateTime.fromMillisecondsSinceEpoch(baseMs, isUtc: true);
      final engine = S3MockEngine(verifySigV4: true)
        ..mockNowMsOverride = baseMs;
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });
      final host = '${srv.address.address}:${srv.port}';
      final partBytes = makeHighEntropyBytes(128, seed: 0x77778888);

      // Tenant A initiates an active multipart upload on `tenant-a-mpu-bkt/doc.bin`.
      final initA = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/tenant-a-mpu-bkt/doc.bin?uploads=',
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/tenant-a-mpu-bkt/doc.bin',
          rawQuery: 'uploads=',
          body: const <int>[],
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-a-mpu-init',
          },
        ),
      );
      expect(initA.status, equals(200));
      final tenantAUploadId = RegExp(r'<UploadId>([^<]+)</UploadId>')
          .firstMatch(initA.body)!
          .group(1)!;

      // Tenant B creates its own bucket `tenant-b-mpu-bkt`.
      expect(
        (await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/tenant-b-mpu-bkt/seed.bin',
          body: partBytes,
          headers: buildSignedHeaders(
            method: 'PUT',
            host: host,
            rawPath: '/tenant-b-mpu-bkt/seed.bin',
            body: partBytes,
            accessKey: 'ak2',
            secretKey: 'sk2',
            timestampUtc: baseTime,
            extraHeaders: const <String, String>{
              'amz-sdk-invocation-id': 'inv-b-seed',
            },
          ),
        )).status,
        equals(200),
      );

      // Compare Tenant B probing its own bucket with Tenant A's uploadId vs a nonexistent uploadId
      // across PUT (UploadPart), GET (ListParts), POST (Complete), and DELETE (Abort).
      Future<int> probeMpu(
        String method,
        String uploadId, {
        String querySuffix = '',
        List<int> body = const <int>[],
        required String invId,
      }) async {
        final rawQuery = querySuffix.isEmpty
            ? 'uploadId=$uploadId'
            : '$querySuffix&uploadId=$uploadId';
        final resp = await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: method,
          pathAndQuery: '/tenant-b-mpu-bkt/doc.bin?$rawQuery',
          body: body,
          headers: buildSignedHeaders(
            method: method,
            host: host,
            rawPath: '/tenant-b-mpu-bkt/doc.bin',
            rawQuery: rawQuery,
            body: body,
            accessKey: 'ak2',
            secretKey: 'sk2',
            timestampUtc: baseTime,
            extraHeaders: <String, String>{'amz-sdk-invocation-id': invId},
          ),
        );
        return resp.status;
      }

      const missingId = 'mpu-does-not-exist';
      expect(
        await probeMpu(
          'PUT',
          tenantAUploadId,
          querySuffix: 'partNumber=1',
          body: partBytes,
          invId: 'inv-probe-put-a',
        ),
        equals(404),
      );
      expect(
        await probeMpu(
          'PUT',
          missingId,
          querySuffix: 'partNumber=1',
          body: partBytes,
          invId: 'inv-probe-put-miss',
        ),
        equals(404),
      );
      expect(
        await probeMpu('GET', tenantAUploadId, invId: 'inv-probe-get-a'),
        equals(404),
      );
      expect(
        await probeMpu('GET', missingId, invId: 'inv-probe-get-miss'),
        equals(404),
      );
      expect(
        await probeMpu(
          'POST',
          tenantAUploadId,
          body: utf8.encode('<CompleteMultipartUpload/>'),
          invId: 'inv-probe-post-a',
        ),
        equals(404),
      );
      expect(
        await probeMpu(
          'POST',
          missingId,
          body: utf8.encode('<CompleteMultipartUpload/>'),
          invId: 'inv-probe-post-miss',
        ),
        equals(404),
      );
      final delProbeA = await probeMpu(
        'DELETE',
        tenantAUploadId,
        invId: 'inv-probe-del-a',
      );
      final delProbeMiss = await probeMpu(
        'DELETE',
        missingId,
        invId: 'inv-probe-del-miss',
      );
      expect(delProbeA, equals(delProbeMiss));
      expect(delProbeA, equals(404));

      // Tenant A's multipart upload remains completely intact and usable.
      expect(engine.multipartUploadMeta.containsKey(tenantAUploadId), isTrue);
      expect(engine.abortedUploadIds, isNot(contains(tenantAUploadId)));
      final tenantAUploadPart = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery:
            '/tenant-a-mpu-bkt/doc.bin?partNumber=1&uploadId=$tenantAUploadId',
        body: partBytes,
        headers: buildSignedHeaders(
          method: 'PUT',
          host: host,
          rawPath: '/tenant-a-mpu-bkt/doc.bin',
          rawQuery: 'partNumber=1&uploadId=$tenantAUploadId',
          body: partBytes,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
          extraHeaders: const <String, String>{
            'amz-sdk-invocation-id': 'inv-a-mpu-part-ok',
          },
        ),
      );
      expect(tenantAUploadPart.status, equals(200));
    });

    test('UploadPartCopy rejects unknown, aborted, cross-tenant uploads and invalid or out-of-bounds byte ranges', () async {
      final baseMs = DateTime.utc(2026, 12, 26, 7, 0, 0).millisecondsSinceEpoch;
      final baseTime = DateTime.fromMillisecondsSinceEpoch(baseMs, isUtc: true);
      final server = await S3MockHttpServer.bind(
        engine: S3MockEngine(
          initialPersistentBuckets: const <String>{'src-bkt', 'other-bkt'},
          verifySigV4: true,
          enforceZeroKnowledgeInspection: false,
        )..mockNowMsOverride = baseMs,
      );
      final host = '${server.address.address}:${server.port}';
      final client = HttpClient();
      var invCounter = 0;
      String nextInv() => 'inv-upc-${++invCounter}';
      try {
        // Seed a 4-byte source object and an empty 0-byte source object for tenant-a (ak1).
        Future<HttpClientResponse> putObj(String key, List<int> body) async {
          final req = await client.openUrl(
            'PUT',
            Uri.parse('${server.endpoint}/src-bkt/$key'),
          );
          final hdrs = buildSignedHeaders(
            method: 'PUT',
            host: host,
            rawPath: '/src-bkt/$key',
            body: body,
            accessKey: 'ak1',
            secretKey: 'sk1',
            timestampUtc: baseTime,
            extraHeaders: <String, String>{'amz-sdk-invocation-id': nextInv()},
          );
          hdrs.forEach(req.headers.set);
          req.add(body);
          final resp = await req.close();
          await resp.drain<void>();
          return resp;
        }

        expect((await putObj('four.bin', [1, 2, 3, 4])).statusCode, 200);
        expect((await putObj('empty.bin', const <int>[])).statusCode, 200);

        // Seed Tenant B's bucket ownership via ak2.
        final seedB = await sendHttp(
          client,
          endpoint: server.endpoint,
          method: 'PUT',
          pathAndQuery: '/other-bkt/seed.bin',
          body: const <int>[9],
          headers: buildSignedHeaders(
            method: 'PUT',
            host: host,
            rawPath: '/other-bkt/seed.bin',
            body: const <int>[9],
            accessKey: 'ak2',
            secretKey: 'sk2',
            timestampUtc: baseTime,
            extraHeaders: <String, String>{'amz-sdk-invocation-id': nextInv()},
          ),
        );
        expect(seedB.status, equals(200));

        // Helper to send SigV4-signed UploadPartCopy with optional tenant & range.
        Future<(int, String)> sendPartCopy({
          required String uploadId,
          required String sourceKey,
          String? range,
          String tenant = 'tenant-a',
          String bucket = 'src-bkt',
          String key = 'dst.bin',
        }) async {
          final rawQuery = 'partNumber=1&uploadId=$uploadId';
          final ak = tenant == 'tenant-b' ? 'ak2' : 'ak1';
          final sk = tenant == 'tenant-b' ? 'sk2' : 'sk1';
          final extra = <String, String>{
            'x-amz-copy-source': '/src-bkt/$sourceKey',
            'amz-sdk-invocation-id': nextInv(),
            'x-amz-copy-source-range': ?range,
          };
          final resp = await sendHttp(
            client,
            endpoint: server.endpoint,
            method: 'PUT',
            pathAndQuery: '/$bucket/$key?$rawQuery',
            headers: buildSignedHeaders(
              method: 'PUT',
              host: host,
              rawPath: '/$bucket/$key',
              rawQuery: rawQuery,
              body: const <int>[],
              accessKey: ak,
              secretKey: sk,
              timestampUtc: baseTime,
              extraHeaders: extra,
            ),
          );
          return (resp.status, resp.body);
        }

        // Initiate upload for tenant-a and another upload to abort.
        Future<String> initUpload(String key) async {
          final resp = await sendHttp(
            client,
            endpoint: server.endpoint,
            method: 'POST',
            pathAndQuery: '/src-bkt/$key?uploads=',
            headers: buildSignedHeaders(
              method: 'POST',
              host: host,
              rawPath: '/src-bkt/$key',
              rawQuery: 'uploads=',
              body: const <int>[],
              accessKey: 'ak1',
              secretKey: 'sk1',
              timestampUtc: baseTime,
              extraHeaders: <String, String>{
                'amz-sdk-invocation-id': nextInv(),
              },
            ),
          );
          expect(resp.status, equals(200), reason: resp.body);
          return RegExp(r'<UploadId>([^<]+)</UploadId>')
              .firstMatch(resp.body)!
              .group(1)!;
        }

        final activeUploadId = await initUpload('dst.bin');
        final abortedUploadId = await initUpload('aborted.bin');
        final abortResp = await sendHttp(
          client,
          endpoint: server.endpoint,
          method: 'DELETE',
          pathAndQuery: '/src-bkt/aborted.bin?uploadId=$abortedUploadId',
          headers: buildSignedHeaders(
            method: 'DELETE',
            host: host,
            rawPath: '/src-bkt/aborted.bin',
            rawQuery: 'uploadId=$abortedUploadId',
            body: const <int>[],
            accessKey: 'ak1',
            secretKey: 'sk1',
            timestampUtc: baseTime,
            extraHeaders: <String, String>{'amz-sdk-invocation-id': nextInv()},
          ),
        );
        expect(abortResp.status, equals(204));

        // Unknown and aborted uploadId return 404 NoSuchUpload.
        final (unknownStatus, unknownBody) = await sendPartCopy(
          uploadId: 'nonexistent-upload',
          sourceKey: 'four.bin',
        );
        expect(unknownStatus, equals(404), reason: unknownBody);
        expect(unknownBody, contains('<Code>NoSuchUpload</Code>'));

        final (abortedStatus, abortedBody) = await sendPartCopy(
          uploadId: abortedUploadId,
          sourceKey: 'four.bin',
          key: 'aborted.bin',
        );
        expect(abortedStatus, equals(404), reason: abortedBody);
        expect(abortedBody, contains('<Code>NoSuchUpload</Code>'));

        // Cross-tenant UploadPartCopy against Tenant A's bucket returns 403 AccessDenied.
        final (crossStatus, crossBody) = await sendPartCopy(
          uploadId: activeUploadId,
          sourceKey: 'four.bin',
          tenant: 'tenant-b',
          bucket: 'src-bkt',
        );
        expect(crossStatus, equals(403), reason: crossBody);
        expect(crossBody, contains('<Code>AccessDenied</Code>'));

        // Cross-tenant probe against Tenant B's own bucket returns 404 NoSuchUpload (anti-oracle).
        final (probeStatus, probeBody) = await sendPartCopy(
          uploadId: activeUploadId,
          sourceKey: 'four.bin',
          tenant: 'tenant-b',
          bucket: 'other-bkt',
        );
        expect(probeStatus, equals(404), reason: probeBody);
        expect(probeBody, contains('<Code>NoSuchUpload</Code>'));

        // Empty source and invalid/out-of-bounds ranges return 400 InvalidArgument without crashing.
        for (final (srcKey, badRange) in <(String, String)>[
          ('empty.bin', 'bytes=0-0'),
          ('four.bin', 'bytes=3-1'),
          ('four.bin', 'bytes=-1-2'),
          ('four.bin', 'bytes=0-4'),
          ('four.bin', 'bytes=10-12'),
          ('four.bin', 'items=0-1'),
          ('four.bin', 'bytes=abc-def'),
          ('four.bin', 'bytes=0-1-2'),
        ]) {
          final (status, body) = await sendPartCopy(
            uploadId: activeUploadId,
            sourceKey: srcKey,
            range: badRange,
          );
          expect(
            status,
            equals(400),
            reason: 'Range $badRange on $srcKey: $body',
          );
          expect(body, contains('<Code>InvalidArgument</Code>'));
        }

        // Valid byte range succeeds and copies the exact slice.
        final (okStatus, okBody) = await sendPartCopy(
          uploadId: activeUploadId,
          sourceKey: 'four.bin',
          range: 'bytes=1-2',
        );
        expect(okStatus, equals(200), reason: okBody);
        expect(
          server.engine.multipartUploads[activeUploadId]![1],
          equals(Uint8List.fromList(const <int>[2, 3])),
        );
      } finally {
        client.close(force: true);
        await server.close();
      }
    });

    test('rejects plaintext magic and ASCII prose injected in the trailing 60 KiB remainder beyond the last full 64 KiB window on PutObject and UploadPart', () async {
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'tail-scan-bkt'},
        verifySigV4: false,
      );
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });

      const totalLen = 65536 + 65000; // 130,536 B
      const injectOffset = 70000;
      final samples = <String, String>{
        'pem':
            '-----BEGIN RSA PRIVATE KEY-----\n'
            'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yQ',
        'pdf': '%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
        'prose': 'This is unencrypted English prose hidden inside the trailing remainder window after the first 64 KiB block.',
      };

      for (final entry in samples.entries) {
        final payload = makeHighEntropyBytes(totalLen, seed: 0x51A2B3C4);
        final rawInject = utf8.encode(entry.value);
        final injected = Uint8List(1024);
        for (var i = 0; i < injected.length; i++) {
          injected[i] = rawInject[i % rawInject.length];
        }
        payload.setRange(
          injectOffset,
          injectOffset + injected.length,
          injected,
        );

        // PutObject must reject with 403 AccessDenied.
        final putResp = await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery: '/tail-scan-bkt/tail_${entry.key}.bin',
          body: payload,
        );
        expect(putResp.status, equals(403), reason: 'PutObject ${entry.key}');
        expect(
          putResp.body,
          contains('<Code>AccessDenied</Code>'),
          reason: 'PutObject ${entry.key}',
        );

        // UploadPart(partNumber: 2) must reject with 403 AccessDenied.
        final initResp = await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'POST',
          pathAndQuery: '/tail-scan-bkt/mpu_${entry.key}.bin?uploads=',
        );
        expect(initResp.status, equals(200), reason: 'InitMPU ${entry.key}');
        final uploadId = RegExp(r'<UploadId>([^<]+)</UploadId>')
            .firstMatch(initResp.body)!
            .group(1)!;
        final partResp = await sendHttp(
          client,
          endpoint: srv.endpoint,
          method: 'PUT',
          pathAndQuery:
              '/tail-scan-bkt/mpu_${entry.key}.bin?partNumber=2&uploadId=$uploadId',
          body: payload,
        );
        expect(
          partResp.status,
          equals(403),
          reason: 'UploadPart(2) ${entry.key}',
        );
        expect(
          partResp.body,
          contains('<Code>AccessDenied</Code>'),
          reason: 'UploadPart(2) ${entry.key}',
        );
      }

      // Magic signature straddling the 64 KiB boundary (65,530..65,541) is also rejected.
      final seamPayload = makeHighEntropyBytes(totalLen, seed: 0x62B3C4D5);
      final seamMagic = utf8.encode('-----BEGIN ');
      seamPayload.setRange(65530, 65530 + seamMagic.length, seamMagic);
      final seamResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'PUT',
        pathAndQuery: '/tail-scan-bkt/seam_magic.bin',
        body: seamPayload,
      );
      expect(seamResp.status, equals(403));
      expect(seamResp.body, contains('<Code>AccessDenied</Code>'));
    });

    test('isolates statutory notices per tenant, omits tenant_id from wire JSON, enforces deactivation header on share minting, and preserves takedown reason_code on status', () async {
      final baseMs = DateTime.utc(2026, 12, 1, 10, 0, 0).millisecondsSinceEpoch;
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'t1-bkt'},
        verifySigV4: true,
        sharesEligible: true,
        adminBearerToken: 'adm-iso-2026',
      )..mockNowMsOverride = baseMs;
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });
      final host = '${srv.address.address}:${srv.port}';
      final baseTime = DateTime.fromMillisecondsSinceEpoch(baseMs, isUtc: true);

      // Tenant A (ak1) mints a share.
      final idTok = Uint8List.fromList(List<int>.generate(24, (i) => i + 101));
      final revTok = Uint8List.fromList(List<int>.generate(32, (i) => i + 131));
      final shareId = S3MockEngine.deriveShareIdFromToken(idTok);
      final capsule = Uint8List(64)
        ..[0] = 0x53
        ..[1] = 0x33
        ..[2] = 0x53
        ..[3] = 0x01;
      for (var i = 4; i < capsule.length; i++) {
        capsule[i] = (i * 23) & 0xFF;
      }
      final createBody = utf8.encode(
        jsonEncode(<String, Object?>{
          'capsule_id_token_b64': base64Url.encode(idTok).replaceAll('=', ''),
          'revoke_verifier_b64': S3MockEngine.deriveShareRevokeVerifierB64(
            revTok,
          ),
          'capsule_b64': base64Url.encode(capsule).replaceAll('=', ''),
          'ttl_secs': 600,
        }),
      );
      final createResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: createBody,
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/shares',
          body: createBody,
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
        ),
      );
      expect(createResp.status, equals(201));

      // Admin takes down Tenant A's share with reason 'malware'.
      final tdResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/admin/shares/$shareId/takedown',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'reason': 'malware',
            'notice_ref': 'MAL-2026-009',
            'tenant_id': 'tenant-1',
            'strike_threshold': 3,
          }),
        ),
        headers: const <String, String>{
          'authorization': 'Bearer adm-iso-2026',
          'content-type': 'application/json',
        },
      );
      expect(tdResp.status, equals(200));

      // POST /_s3nomi/shares/status returns stored reason_code ('malware'), not hardcoded 'dmca'.
      final statusResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares/status',
        body: utf8.encode(
          jsonEncode(<String, Object?>{
            'probes': <Map<String, Object?>>[
              <String, Object?>{
                'share_id': shareId,
                'revoke_token_b64': base64Url
                    .encode(revTok)
                    .replaceAll('=', ''),
              },
            ],
          }),
        ),
        headers: const <String, String>{'content-type': 'application/json'},
      );
      expect(statusResp.status, equals(200));
      final statusBody = jsonDecode(statusResp.body) as Map<String, dynamic>;
      final statusItem =
          (statusBody['results'] as List<dynamic>).single
              as Map<String, dynamic>;
      expect(statusItem['status'], equals('admin_disabled'));
      expect(statusItem['reason_code'], equals('malware'));

      // Tenant A sees the notice without 'tenant_id' or '_owner_tenant' on the wire.
      final aNoticesResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'GET',
        pathAndQuery: '/_s3nomi/notices',
        headers: buildSignedHeaders(
          method: 'GET',
          host: host,
          rawPath: '/_s3nomi/notices',
          body: const <int>[],
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
        ),
      );
      expect(aNoticesResp.status, equals(200));
      expect(aNoticesResp.headers['x-s3nomi-pending-notices'], equals('1'));
      final aNoticesBody =
          jsonDecode(aNoticesResp.body) as Map<String, dynamic>;
      expect(aNoticesBody['pending_notices'], equals(1));
      final aNotice =
          (aNoticesBody['notices'] as List<dynamic>).single
              as Map<String, dynamic>;
      expect(aNotice.containsKey('tenant_id'), isFalse);
      expect(aNotice.containsKey('_owner_tenant'), isFalse);
      final noticeId = aNotice['notice_id'] as String;

      // Tenant B (ak2) sees 0 notices, no pending header, and gets 404 attempting to ack Tenant A's notice.
      final bNoticesResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'GET',
        pathAndQuery: '/_s3nomi/notices',
        headers: buildSignedHeaders(
          method: 'GET',
          host: host,
          rawPath: '/_s3nomi/notices',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bNoticesResp.status, equals(200));
      expect(
        bNoticesResp.headers.containsKey('x-s3nomi-pending-notices'),
        isFalse,
      );
      final bNoticesBody =
          jsonDecode(bNoticesResp.body) as Map<String, dynamic>;
      expect(bNoticesBody['pending_notices'], equals(0));
      expect(bNoticesBody['notices'], isEmpty);

      final bAckResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/notices/$noticeId/ack',
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/notices/$noticeId/ack',
          body: const <int>[],
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bAckResp.status, equals(404));
      final bAckBody = jsonDecode(bAckResp.body) as Map<String, dynamic>;
      expect(bAckBody['error'], isA<String>());

      // Tenant A can still ack its own notice.
      final aAckResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/notices/$noticeId/ack',
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/notices/$noticeId/ack',
          body: const <int>[],
          accessKey: 'ak1',
          secretKey: 'sk1',
          timestampUtc: baseTime,
        ),
      );
      expect(aAckResp.status, equals(200));

      // Deactivation via tenantDeactivationReasons blocks POST /_s3nomi/shares with header.
      engine.tenantDeactivationReasons['tenant-2'] = 'payment_revoked';
      final bMintBody = utf8.encode(validShareJson(77));
      final bMintResp = await sendHttp(
        client,
        endpoint: srv.endpoint,
        method: 'POST',
        pathAndQuery: '/_s3nomi/shares',
        body: bMintBody,
        headers: buildSignedHeaders(
          method: 'POST',
          host: host,
          rawPath: '/_s3nomi/shares',
          body: bMintBody,
          accessKey: 'ak2',
          secretKey: 'sk2',
          timestampUtc: baseTime,
        ),
      );
      expect(bMintResp.status, equals(403));
      expect(
        bMintResp.headers['x-s3nomi-deactivation-reason'],
        equals('payment_revoked'),
      );
    });
  });

  group('Default-on zero-knowledge inspection, BLAKE3 multipart rules, and control-plane wire parity', () {
    test('rejects hollow-interior 2 MiB payloads, low-entropy 64 KiB tails on PutObject and UploadPart(partNumber: 2), and SSE headers', () async {
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'zk-parity-bkt'},
        verifySigV4: false,
      );
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });

      // 1. Hollow-interior 2 MiB payload (high-entropy head & tail, plaintext 64 KiB interior) -> 403.
      final hollow = makeHighEntropyBytes(2 * 1024 * 1024, seed: 0x0A0B0C0D);
      hollow.fillRange(512 * 1024, 576 * 1024, 0x41);
      final hollowReq = await client.putUrl(
        Uri.parse('${srv.endpoint}/zk-parity-bkt/hollow.bin'),
      );
      hollowReq.add(hollow);
      final hollowResp = await hollowReq.close();
      await hollowResp.drain<void>();
      expect(hollowResp.statusCode, equals(403));

      // 2. Low-entropy 64 KiB tail on PutObject -> 403.
      final lowTail = makeHighEntropyBytes(512 * 1024, seed: 0x1A2B3C4D);
      lowTail.fillRange(lowTail.length - 65536, lowTail.length, 0x00);
      final lowTailReq = await client.putUrl(
        Uri.parse('${srv.endpoint}/zk-parity-bkt/low_tail.bin'),
      );
      lowTailReq.add(lowTail);
      final lowTailResp = await lowTailReq.close();
      await lowTailResp.drain<void>();
      expect(lowTailResp.statusCode, equals(403));

      // 3. Low-entropy 64 KiB tail on UploadPart(partNumber: 2) -> 403.
      final initReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/zk-parity-bkt/mpu_tail.bin?uploads='),
      );
      final initResp = await initReq.close();
      final initXml = await utf8.decodeStream(initResp);
      final uid = RegExp(r'<UploadId>([^<]+)</UploadId>')
          .firstMatch(initXml)!
          .group(1)!;
      final part2Req = await client.putUrl(
        Uri.parse(
          '${srv.endpoint}/zk-parity-bkt/mpu_tail.bin?partNumber=2&uploadId=$uid',
        ),
      );
      part2Req.add(lowTail);
      final part2Resp = await part2Req.close();
      await part2Resp.drain<void>();
      expect(part2Resp.statusCode, equals(403));

      // 4. SSE headers rejected with 400 InvalidArgument.
      final goodBytes = makeHighEntropyBytes(256, seed: 0x99887766);
      final sseReq = await client.putUrl(
        Uri.parse('${srv.endpoint}/zk-parity-bkt/sse.bin'),
      );
      sseReq.headers.set('x-amz-server-side-encryption', 'AES256');
      sseReq.add(goodBytes);
      final sseResp = await sseReq.close();
      final sseBody = await utf8.decodeStream(sseResp);
      expect(sseResp.statusCode, equals(400));
      expect(sseBody, contains('<Code>InvalidArgument</Code>'));
    });

    test('enforces 5 MiB EntityTooSmall, part-number bounds, InvalidPartOrder, ListParts, NoSuchUpload, metadata scoping, BLAKE3 multipart ETags, and canonical DataMap JSON', () async {
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'mpu-parity-bkt'},
        verifySigV4: false,
      );
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });

      // Initiate multipart upload with custom metadata.
      final initReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/mpu-parity-bkt/archive.bin?uploads='),
      );
      initReq.headers.set('x-amz-meta-origin', 'init-only');
      initReq.headers.set('x-s3nomi-sync', 'true');
      final initResp = await initReq.close();
      final initXml = await utf8.decodeStream(initResp);
      expect(initResp.statusCode, equals(200));
      final uid = RegExp(r'<UploadId>([^<]+)</UploadId>')
          .firstMatch(initXml)!
          .group(1)!;

      // Out-of-bounds partNumber rejected with 400 InvalidArgument.
      final badPnReq = await client.putUrl(
        Uri.parse(
          '${srv.endpoint}/mpu-parity-bkt/archive.bin?partNumber=10001&uploadId=$uid',
        ),
      );
      badPnReq.add(makeHighEntropyBytes(128, seed: 0x01));
      final badPnResp = await badPnReq.close();
      await badPnResp.drain<void>();
      expect(badPnResp.statusCode, equals(400));

      // Upload small Part 1 (1 KiB) + Part 2 (1 KiB) ignoring UploadPart custom metadata.
      final smallPart1 = makeHighEntropyBytes(1024, seed: 0x10101010);
      final smallPart2 = makeHighEntropyBytes(1024, seed: 0x20202020);
      final up1SmallReq = await client.putUrl(
        Uri.parse(
          '${srv.endpoint}/mpu-parity-bkt/archive.bin?partNumber=1&uploadId=$uid',
        ),
      );
      up1SmallReq.headers.set('x-amz-meta-ignored', 'from-part');
      up1SmallReq.add(smallPart1);
      final up1SmallResp = await up1SmallReq.close();
      await up1SmallResp.drain<void>();
      expect(up1SmallResp.statusCode, equals(200));
      final p1SmallEtag = up1SmallResp.headers.value('etag')!;
      expect(p1SmallEtag, equals('"${S3MockEngine.blake3Hex(smallPart1)}"'));

      final up2SmallReq = await client.putUrl(
        Uri.parse(
          '${srv.endpoint}/mpu-parity-bkt/archive.bin?partNumber=2&uploadId=$uid',
        ),
      );
      up2SmallReq.add(smallPart2);
      final up2SmallResp = await up2SmallReq.close();
      await up2SmallResp.drain<void>();
      expect(up2SmallResp.statusCode, equals(200));
      final p2SmallEtag = up2SmallResp.headers.value('etag')!;

      // InvalidPartOrder when completing [2, 1].
      final badOrderReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/mpu-parity-bkt/archive.bin?uploadId=$uid'),
      );
      badOrderReq.write(
        '<CompleteMultipartUpload>'
        '<Part><PartNumber>2</PartNumber><ETag>$p2SmallEtag</ETag></Part>'
        '<Part><PartNumber>1</PartNumber><ETag>$p1SmallEtag</ETag></Part>'
        '</CompleteMultipartUpload>',
      );
      final badOrderResp = await badOrderReq.close();
      final badOrderBody = await utf8.decodeStream(badOrderResp);
      expect(badOrderResp.statusCode, equals(400));
      expect(badOrderBody, contains('<Code>InvalidPartOrder</Code>'));

      // Non-final part < 5 MiB rejected with 400 EntityTooSmall.
      final tooSmallReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/mpu-parity-bkt/archive.bin?uploadId=$uid'),
      );
      tooSmallReq.write(
        '<CompleteMultipartUpload>'
        '<Part><PartNumber>1</PartNumber><ETag>$p1SmallEtag</ETag></Part>'
        '<Part><PartNumber>2</PartNumber><ETag>$p2SmallEtag</ETag></Part>'
        '</CompleteMultipartUpload>',
      );
      final tooSmallResp = await tooSmallReq.close();
      final tooSmallBody = await utf8.decodeStream(tooSmallResp);
      expect(tooSmallResp.statusCode, equals(400));
      expect(tooSmallBody, contains('<Code>EntityTooSmall</Code>'));

      // Replace Part 1 with >= 5 MiB high-entropy payload and complete.
      final bigPart1 = makeHighEntropyBytes(5 * 1024 * 1024, seed: 0x30303030);
      final up1BigReq = await client.putUrl(
        Uri.parse(
          '${srv.endpoint}/mpu-parity-bkt/archive.bin?partNumber=1&uploadId=$uid',
        ),
      );
      up1BigReq.add(bigPart1);
      final up1BigResp = await up1BigReq.close();
      await up1BigResp.drain<void>();
      expect(up1BigResp.statusCode, equals(200));
      final p1BigHex = S3MockEngine.blake3Hex(bigPart1);
      expect(up1BigResp.headers.value('etag'), equals('"$p1BigHex"'));

      // ListParts pagination returns real BLAKE3 ETags.
      final listP1Req = await client.getUrl(
        Uri.parse(
          '${srv.endpoint}/mpu-parity-bkt/archive.bin?uploadId=$uid&max-parts=1',
        ),
      );
      final listP1Resp = await listP1Req.close();
      final listP1Xml = await utf8.decodeStream(listP1Resp);
      expect(listP1Resp.statusCode, equals(200));
      expect(listP1Xml, contains('<IsTruncated>true</IsTruncated>'));
      expect(
        listP1Xml,
        contains('<NextPartNumberMarker>1</NextPartNumberMarker>'),
      );
      expect(listP1Xml, contains('<ETag>"$p1BigHex"</ETag>'));

      // CompleteMultipartUpload ignores x-amz-meta-* on Complete request.
      final compReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/mpu-parity-bkt/archive.bin?uploadId=$uid'),
      );
      compReq.headers.set('x-s3nomi-sync', 'true');
      compReq.headers.set('x-amz-meta-complete-ignored', 'nope');
      compReq.write(
        '<CompleteMultipartUpload>'
        '<Part><PartNumber>1</PartNumber><ETag>"$p1BigHex"</ETag></Part>'
        '<Part><PartNumber>2</PartNumber><ETag>$p2SmallEtag</ETag></Part>'
        '</CompleteMultipartUpload>',
      );
      final compResp = await compReq.close();
      final compXml = await utf8.decodeStream(compResp);
      expect(compResp.statusCode, equals(200));

      final p2Hex = S3MockEngine.blake3Hex(smallPart2);
      final concatRaw = BytesBuilder(copy: false);
      for (final h in <String>[p1BigHex, p2Hex]) {
        for (var i = 0; i < 64; i += 2) {
          concatRaw.addByte(int.parse(h.substring(i, i + 2), radix: 16));
        }
      }
      final expectedMpuEtag =
          '"${S3MockEngine.blake3Hex(concatRaw.takeBytes())}-2"';
      expect(compResp.headers.value('etag'), equals(expectedMpuEtag));
      expect(compXml, contains('<ETag>$expectedMpuEtag</ETag>'));

      // Canonical self_encryption::DataMap JSON with >= 3 chunks matching total size.
      final dmHeader = compResp.headers.value('x-amz-meta-datamap')!;
      expect(dmHeader, startsWith('autonomi://{'));
      final dm = jsonDecode(
        dmHeader.substring('autonomi://'.length),
      ) as Map<String, dynamic>;
      final chunks = dm['chunk_identifiers'] as List<dynamic>;
      expect(chunks.length, greaterThanOrEqualTo(3));
      expect(dm['child'], isNull);
      final totalSrcSize = chunks.fold<int>(
        0,
        (sum, c) => sum + ((c as Map<String, dynamic>)['src_size'] as int),
      );
      expect(totalSrcSize, equals(bigPart1.length + smallPart2.length));

      // HEAD exposes only CreateMultipartUpload custom metadata.
      final headReq = await client.openUrl(
        'HEAD',
        Uri.parse('${srv.endpoint}/mpu-parity-bkt/archive.bin'),
      );
      final headResp = await headReq.close();
      await headResp.drain<void>();
      expect(headResp.headers.value('x-amz-meta-origin'), equals('init-only'));
      expect(headResp.headers.value('x-amz-meta-ignored'), isNull);
      expect(headResp.headers.value('x-amz-meta-complete-ignored'), isNull);

      // Completed uploadId returns 404 NoSuchUpload on subsequent GET/PUT/DELETE.
      final afterListReq = await client.getUrl(
        Uri.parse('${srv.endpoint}/mpu-parity-bkt/archive.bin?uploadId=$uid'),
      );
      final afterListResp = await afterListReq.close();
      final afterListBody = await utf8.decodeStream(afterListResp);
      expect(afterListResp.statusCode, equals(404));
      expect(afterListBody, contains('<Code>NoSuchUpload</Code>'));
    });

    test('enforces coarsened shares, security headers, 5-route eligibility, cumulative 64 MiB rescue 429, deactivation modes, and loopback admin routes', () async {
      final fixedNowMs = DateTime.utc(
        2026,
        12,
        1,
        14,
        23,
        17,
        456,
      ).millisecondsSinceEpoch;
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'ctrl-bkt'},
        verifySigV4: false,
        sharesEligible: true,
        adminBearerToken: 'adm-secret-2026',
      )..mockNowMsOverride = fixedNowMs;
      final srv = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      addTearDown(() async {
        client.close(force: true);
        await srv.close();
      });

      // 1. Exact 5-route x-s3nomi-shares-eligible: true scoping on active 2xx responses only.
      final cipherObj = makeHighEntropyBytes(256, seed: 0x44556677);
      final putReq = await client.putUrl(
        Uri.parse('${srv.endpoint}/ctrl-bkt/obj.bin'),
      );
      putReq.add(cipherObj);
      final putResp = await putReq.close();
      await putResp.drain<void>();
      expect(putResp.statusCode, equals(200));
      expect(putResp.headers.value('x-s3nomi-shares-eligible'), isNull);

      final eligibleRoutes = <(String, String)>[
        ('GET', '/'),
        ('GET', '/ctrl-bkt?list-type=2'),
        ('HEAD', '/ctrl-bkt'),
        ('HEAD', '/ctrl-bkt/obj.bin'),
        ('GET', '/_s3nomi/manifest/ctrl-bkt'),
        ('HEAD', '/_s3nomi/manifest/ctrl-bkt'),
      ];
      for (final (method, path) in eligibleRoutes) {
        final req = await client.openUrl(
          method,
          Uri.parse('${srv.endpoint}$path'),
        );
        final resp = await req.close();
        final body = await resp.fold<List<int>>(
          <int>[],
          (acc, chunk) => acc..addAll(chunk),
        );
        expect(resp.statusCode, equals(200), reason: '$method $path');
        expect(
          resp.headers.value('x-s3nomi-shares-eligible'),
          equals('true'),
          reason: '$method $path must emit x-s3nomi-shares-eligible',
        );
        if (method == 'HEAD') {
          expect(body, isEmpty, reason: '$method $path must return empty body');
        }
      }

      final ineligibleRoutes = <(String, String, int)>[
        ('GET', '/ctrl-bkt?location=', 200),
        ('GET', '/ctrl-bkt?uploads=', 200),
        ('GET', '/ctrl-bkt?versioning=', 200),
        ('GET', '/ctrl-bkt/obj.bin', 200),
        ('HEAD', '/missing-bkt', 404),
        ('GET', '/missing-bkt?list-type=2', 404),
        ('HEAD', '/ctrl-bkt/missing.bin', 404),
        ('GET', '/_s3nomi/manifest/missing-bkt', 404),
        ('HEAD', '/_s3nomi/manifest/missing-bkt', 404),
      ];
      for (final (method, path, expectedStatus) in ineligibleRoutes) {
        final req = await client.openUrl(
          method,
          Uri.parse('${srv.endpoint}$path'),
        );
        final resp = await req.close();
        await resp.drain<void>();
        expect(
          resp.statusCode,
          equals(expectedStatus),
          reason: '$method $path',
        );
        expect(
          resp.headers.value('x-s3nomi-shares-eligible'),
          isNull,
          reason: '$method $path must omit x-s3nomi-shares-eligible',
        );
      }

      // Lapsed natural expiry suppresses x-s3nomi-shares-eligible even on 200 manifest rescue and 403 S3 routes.
      engine.setLapsedNaturalExpiryMode(true);
      for (final (method, path, expectedStatus) in <(String, String, int)>[
        ('GET', '/', 403),
        ('GET', '/ctrl-bkt?list-type=2', 403),
        ('HEAD', '/ctrl-bkt', 403),
        ('GET', '/_s3nomi/manifest/ctrl-bkt', 200),
        ('HEAD', '/_s3nomi/manifest/ctrl-bkt', 200),
      ]) {
        final req = await client.openUrl(
          method,
          Uri.parse('${srv.endpoint}$path'),
        );
        final resp = await req.close();
        await resp.drain<void>();
        expect(
          resp.statusCode,
          equals(expectedStatus),
          reason: 'lapsed $method $path',
        );
        expect(
          resp.headers.value('x-s3nomi-shares-eligible'),
          isNull,
          reason: 'lapsed $method $path must omit x-s3nomi-shares-eligible',
        );
      }
      engine.setLapsedNaturalExpiryMode(false);

      // 2. Coarsened /_s3nomi/shares with default 2592000s TTL, omitted created_at_ms, security headers, and capsule zero-wipe.
      final idTok = Uint8List.fromList(List<int>.generate(24, (i) => i + 10));
      final revTok = Uint8List.fromList(List<int>.generate(32, (i) => i + 40));
      final capsule = Uint8List.fromList(<int>[
        0x53,
        0x33,
        0x53,
        0x01,
        ...List<int>.filled(60, 0xAB),
      ]);
      final expectedShareId = S3MockEngine.deriveShareIdFromToken(idTok);
      final createReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/shares'),
      );
      createReq.headers.contentType = ContentType.json;
      createReq.write(
        jsonEncode(<String, Object?>{
          'capsule_id_token_b64': base64Url.encode(idTok).replaceAll('=', ''),
          'revoke_verifier_b64': S3MockEngine.deriveShareRevokeVerifierB64(
            revTok,
          ),
          'capsule_b64': base64Url.encode(capsule).replaceAll('=', ''),
          'max_opens': 1,
        }),
      );
      final createResp = await createReq.close();
      final createBody = jsonDecode(
        await utf8.decodeStream(createResp),
      ) as Map<String, dynamic>;
      expect(createResp.statusCode, equals(201));
      expect(
        createResp.headers.value('x-content-type-options'),
        equals('nosniff'),
      );
      expect(createResp.headers.value('cache-control'), equals('no-store'));
      expect(createBody.containsKey('created_at_ms'), isFalse);
      expect(
        createBody['expires_at_ms'],
        equals(S3MockEngine.coarsenExpiryMs(fixedNowMs, 2592000)),
      );
      expect((createBody['expires_at_ms'] as int) % 3600000, equals(0));

      // Duplicate share ID collision returns 409 JSON with 'error' field.
      final dupReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/shares'),
      );
      dupReq.headers.contentType = ContentType.json;
      dupReq.write(
        jsonEncode(<String, Object?>{
          'capsule_id_token_b64': base64Url.encode(idTok).replaceAll('=', ''),
          'revoke_verifier_b64': S3MockEngine.deriveShareRevokeVerifierB64(
            revTok,
          ),
          'capsule_b64': base64Url.encode(capsule).replaceAll('=', ''),
          'max_opens': 1,
        }),
      );
      final dupResp = await dupReq.close();
      final dupBody =
          jsonDecode(await utf8.decodeStream(dupResp)) as Map<String, dynamic>;
      expect(dupResp.statusCode, equals(409));
      expect(dupBody['error'], equals('Share ID collision'));
      expect(dupBody['code'], equals('ShareAlreadyExists'));

      // Invalid share_id rejected with 400 JSON envelope + security headers.
      final badIdReq = await client.getUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/shares/sh_invalid'),
      );
      final badIdResp = await badIdReq.close();
      final badIdBody = jsonDecode(
        await utf8.decodeStream(badIdResp),
      ) as Map<String, dynamic>;
      expect(badIdResp.statusCode, equals(400));
      expect(badIdBody['error'], isA<String>());
      expect(
        badIdResp.headers.value('x-content-type-options'),
        equals('nosniff'),
      );

      // Final open returns 200 and zero-wipes stored capsule bytes in RAM.
      final openReq = await client.getUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/shares/$expectedShareId'),
      );
      final openResp = await openReq.close();
      await openResp.drain<void>();
      expect(openResp.statusCode, equals(200));
      expect(
        engine.shares[expectedShareId]!.sealedBytes.every((b) => b == 0),
        isTrue,
      );

      // 3. Loopback Bearer admin routes: takedown records notice & returns 451 on HEAD/GET.
      final idTok2 = Uint8List.fromList(List<int>.generate(24, (i) => i + 80));
      final shareId2 = S3MockEngine.deriveShareIdFromToken(idTok2);
      final c2Req = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/shares'),
      );
      c2Req.headers.contentType = ContentType.json;
      c2Req.write(
        jsonEncode(<String, Object?>{
          'capsule_id_token_b64': base64Url.encode(idTok2).replaceAll('=', ''),
          'revoke_verifier_b64': S3MockEngine.deriveShareRevokeVerifierB64(
            revTok,
          ),
          'capsule_b64': base64Url.encode(capsule).replaceAll('=', ''),
          'ttl_secs': 300,
        }),
      );
      final c2Resp = await c2Req.close();
      final c2Body =
          jsonDecode(await utf8.decodeStream(c2Resp)) as Map<String, dynamic>;
      expect(c2Resp.statusCode, equals(201));
      expect((c2Body['expires_at_ms'] as int) % 60000, equals(0));

      final unauthAdminReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/shares/$shareId2/takedown'),
      );
      unauthAdminReq.write('{}');
      final unauthAdminResp = await unauthAdminReq.close();
      await unauthAdminResp.drain<void>();
      expect(unauthAdminResp.statusCode, equals(401));

      // Metrics bearer token must never authorize admin routes when adminBearerToken is unset.
      engine.adminBearerToken = null;
      engine.activeMetricsToken = 'metrics-only-secret';
      final metricsFallbackReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/shares/$shareId2/takedown'),
      );
      metricsFallbackReq.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer metrics-only-secret',
      );
      metricsFallbackReq.write('{}');
      final metricsFallbackResp = await metricsFallbackReq.close();
      await metricsFallbackResp.drain<void>();
      expect(metricsFallbackResp.statusCode, equals(401));

      // reset() restores the constructor-supplied adminBearerToken.
      engine.reset();
      expect(engine.adminBearerToken, equals('adm-secret-2026'));
      engine.mockNowMsOverride = fixedNowMs;
      engine.sharesEligible = true;
      final reCreateReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/shares'),
      );
      reCreateReq.headers.contentType = ContentType.json;
      reCreateReq.write(
        jsonEncode(<String, Object?>{
          'capsule_id_token_b64': base64Url.encode(idTok2).replaceAll('=', ''),
          'revoke_verifier_b64': S3MockEngine.deriveShareRevokeVerifierB64(
            revTok,
          ),
          'capsule_b64': base64Url.encode(capsule).replaceAll('=', ''),
          'ttl_secs': 300,
        }),
      );
      final reCreateResp = await reCreateReq.close();
      await reCreateResp.drain<void>();
      expect(reCreateResp.statusCode, equals(201));

      // Invalid takedown payloads return 400 JSON with 'error'.
      for (final badPayload in <Map<String, Object?>>[
        <String, Object?>{'notice_ref': 'DMCA-1'},
        <String, Object?>{'reason': 'dmca_512c', 'notice_ref': 'DMCA-1'},
        <String, Object?>{'reason': 'dmca'},
        <String, Object?>{'reason': 'dmca', 'notice_ref': '   '},
        <String, Object?>{'reason': 'dmca', 'notice_ref': 'x' * 257},
      ]) {
        final badTdReq = await client.postUrl(
          Uri.parse('${srv.endpoint}/_s3nomi/admin/shares/$shareId2/takedown'),
        );
        badTdReq.headers.set(
          HttpHeaders.authorizationHeader,
          'Bearer adm-secret-2026',
        );
        badTdReq.headers.contentType = ContentType.json;
        badTdReq.write(jsonEncode(badPayload));
        final badTdResp = await badTdReq.close();
        final badTdBody = jsonDecode(
          await utf8.decodeStream(badTdResp),
        ) as Map<String, dynamic>;
        expect(badTdResp.statusCode, equals(400), reason: '$badPayload');
        expect(badTdBody['error'], isA<String>(), reason: '$badPayload');
      }

      // Malformed/double-encoded share_id path segments fail closed with 400 JSON (never 500 or double-decoded).
      final doubleEncodedId = shareId2.replaceFirst('sh_', 'sh%255F');
      for (final badPathId in <String>['%25', doubleEncodedId]) {
        final badIdReq = await client.postUrl(
          Uri.parse('${srv.endpoint}/_s3nomi/admin/shares/$badPathId/takedown'),
        );
        badIdReq.headers.set(
          HttpHeaders.authorizationHeader,
          'Bearer adm-secret-2026',
        );
        badIdReq.headers.contentType = ContentType.json;
        badIdReq.write(
          jsonEncode(<String, Object?>{'reason': 'dmca', 'notice_ref': 'REF'}),
        );
        final badIdResp = await badIdReq.close();
        await badIdResp.drain<void>();
        expect(badIdResp.statusCode, equals(400), reason: badPathId);
      }

      final tdReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/shares/$shareId2/takedown'),
      );
      tdReq.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer adm-secret-2026',
      );
      tdReq.headers.contentType = ContentType.json;
      tdReq.write(
        jsonEncode(<String, Object?>{
          'reason': 'dmca',
          'notice_ref': 'DMCA-2026-001',
          'tenant_id': 'test-tenant',
        }),
      );
      final tdResp = await tdReq.close();
      final tdBody =
          jsonDecode(await utf8.decodeStream(tdResp)) as Map<String, dynamic>;
      expect(tdResp.statusCode, equals(200));
      expect(tdBody['share_id'], equals(shareId2));
      expect(tdBody['status'], equals('admin_disabled'));
      expect(tdBody['reason_code'], equals('dmca'));
      expect(tdBody['sealed_issuer_box_hex'], isA<String>());
      expect(tdBody['strike_applied'], isTrue);
      expect(tdBody['takedown_strikes'], equals(1));
      expect(tdBody['account_suspended'], isFalse);
      expect(
        tdBody['restore_eligible_after_ms'],
        equals(fixedNowMs + 14 * 86400000),
      );

      // Replaying takedown is idempotent and does not emit a second strike or notice.
      final tdReplayReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/shares/$shareId2/takedown'),
      );
      tdReplayReq.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer adm-secret-2026',
      );
      tdReplayReq.headers.contentType = ContentType.json;
      tdReplayReq.write(
        jsonEncode(<String, Object?>{
          'reason': 'dmca',
          'notice_ref': 'DMCA-2026-001',
          'tenant_id': 'test-tenant',
        }),
      );
      final tdReplayResp = await tdReplayReq.close();
      final tdReplayBody = jsonDecode(
        await utf8.decodeStream(tdReplayResp),
      ) as Map<String, dynamic>;
      expect(tdReplayResp.statusCode, equals(200));
      expect(tdReplayBody['status'], equals('admin_disabled'));
      expect(tdReplayBody['strike_applied'], isTrue);
      expect(tdReplayBody['takedown_strikes'], isNull);

      for (final method in const <String>['HEAD', 'GET']) {
        final req = await client.openUrl(
          method,
          Uri.parse('${srv.endpoint}/_s3nomi/shares/$shareId2'),
        );
        final resp = await req.close();
        await resp.drain<void>();
        expect(resp.statusCode, equals(451));
      }

      // Statutory notice emitted in wrapped GET /_s3nomi/notices.
      final noticesReq = await client.getUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/notices'),
      );
      final noticesResp = await noticesReq.close();
      final noticesBody = jsonDecode(
        await utf8.decodeStream(noticesResp),
      ) as Map<String, dynamic>;
      expect(noticesResp.statusCode, equals(200));
      expect(noticesBody['pending_notices'], equals(1));
      final noticesList = noticesBody['notices'] as List<dynamic>;
      final matchingNotice = noticesList
          .cast<Map<String, dynamic>>()
          .firstWhere((n) => n['share_id'] == shareId2);
      expect(matchingNotice.containsKey('tenant_id'), isFalse);
      expect(matchingNotice.containsKey('_owner_tenant'), isFalse);

      // Admin onboard & release-witness/publish succeed.
      final onboardReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/onboard'),
      );
      onboardReq.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer adm-secret-2026',
      );
      onboardReq.headers.contentType = ContentType.json;
      onboardReq.write(
        jsonEncode(<String, Object?>{
          'tenant_id': 'onboarded-t',
          'access_key': 'ak-onb',
          'secret_key': 'sk-onb',
          'bucket': 'onb-bkt',
        }),
      );
      final onboardResp = await onboardReq.close();
      await onboardResp.drain<void>();
      expect(onboardResp.statusCode, equals(200));
      expect(engine.knownTenants, contains('onboarded-t'));

      final rwReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/release-witness/publish'),
      );
      rwReq.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer adm-secret-2026',
      );
      rwReq.headers.contentType = ContentType.json;
      rwReq.write(
        jsonEncode(<String, Object?>{
          'pointer_address': 'aabbccdd',
          'monotonic_seq': 7,
        }),
      );
      final rwResp = await rwReq.close();
      await rwResp.drain<void>();
      expect(rwResp.statusCode, equals(200));
      expect(engine.publishedReleaseWitness?['monotonic_seq'], equals(7));

      // Forwarded headers on loopback admin routes fail closed with 403.
      for (final fwdHdr in const <String>[
        'x-forwarded-for',
        'x-real-ip',
        'forwarded',
      ]) {
        final fwdReq = await client.postUrl(
          Uri.parse('${srv.endpoint}/_s3nomi/admin/release-witness/publish'),
        );
        fwdReq.headers.set(
          HttpHeaders.authorizationHeader,
          'Bearer adm-secret-2026',
        );
        fwdReq.headers.set(fwdHdr, '203.0.113.9');
        fwdReq.write('{"pointer_address":"aa","monotonic_seq":8}');
        final fwdResp = await fwdReq.close();
        await fwdResp.drain<void>();
        expect(fwdResp.statusCode, equals(403), reason: fwdHdr);
      }

      // Admin tenant/suspend never downgrades to lapsed_natural_expiry, and onboard refuses suspended_abuse.
      final suspReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/tenant/suspend'),
      );
      suspReq.headers.set(
        HttpHeaders.authorizationHeader,
        'bearer   adm-secret-2026  ',
      );
      suspReq.headers.contentType = ContentType.json;
      suspReq.write(
        jsonEncode(<String, Object?>{
          'tenant_id': 'onboarded-t',
          'is_active': false,
          'reason': 'lapsed_natural_expiry',
        }),
      );
      final suspResp = await suspReq.close();
      final suspBody =
          jsonDecode(await utf8.decodeStream(suspResp)) as Map<String, dynamic>;
      expect(suspResp.statusCode, equals(200));
      expect(suspBody['deactivation_reason'], equals('suspended_abuse'));

      final blockedOnboardReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/onboard'),
      );
      blockedOnboardReq.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer adm-secret-2026',
      );
      blockedOnboardReq.headers.contentType = ContentType.json;
      blockedOnboardReq.write(
        jsonEncode(<String, Object?>{'tenant_id': 'onboarded-t'}),
      );
      final blockedOnboardResp = await blockedOnboardReq.close();
      await blockedOnboardResp.drain<void>();
      expect(blockedOnboardResp.statusCode, equals(403));

      // Legacy reason-less deactivatedTenants entries also fail closed on onboard.
      engine.deactivatedTenants.add('legacy-susp');
      final legacyBlockedReq = await client.postUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/admin/onboard'),
      );
      legacyBlockedReq.headers.set(
        HttpHeaders.authorizationHeader,
        'Bearer adm-secret-2026',
      );
      legacyBlockedReq.headers.contentType = ContentType.json;
      legacyBlockedReq.write(
        jsonEncode(<String, Object?>{'tenant_id': 'legacy-susp'}),
      );
      final legacyBlockedResp = await legacyBlockedReq.close();
      await legacyBlockedResp.drain<void>();
      expect(legacyBlockedResp.statusCode, equals(403));
      expect(engine.deactivatedTenants, contains('legacy-susp'));

      // Official BLAKE3 test_vectors.json (cyclic 0..250 input) & minimal 48 B S3N\x03 header check.
      Uint8List blake3Pattern(int len) =>
          Uint8List.fromList(List<int>.generate(len, (i) => i % 251));
      expect(
        S3MockEngine.blake3Hex(blake3Pattern(0)),
        equals(
          'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262',
        ),
      );
      expect(
        S3MockEngine.blake3Hex(blake3Pattern(3)),
        equals(
          'e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f',
        ),
      );
      expect(
        S3MockEngine.blake3Hex(blake3Pattern(1024)),
        equals(
          '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7',
        ),
      );
      expect(
        S3MockEngine.blake3Hex(blake3Pattern(1025)),
        equals(
          'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444',
        ),
      );
      expect(
        S3MockEngine.blake3Hex(blake3Pattern(2049)),
        equals(
          '5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030',
        ),
      );
      final minV3Envelope = Uint8List(48);
      minV3Envelope.setRange(0, 8, const <int>[
        0x53,
        0x33,
        0x4E,
        0x03,
        0x01,
        23,
        0,
        0,
      ]);
      minV3Envelope.setRange(8, 48, makeHighEntropyBytes(40, seed: 0x77777777));
      expect(S3MockZkInspector.inspectPayload(minV3Envelope).ok, isTrue);

      // 4. Cumulative 64 MiB manifest rescue 429 cap & reset.
      final bigManifest = '["${'x' * (33 * 1024 * 1024)}"]';
      engine.manifestOverrides['ctrl-bkt'] = bigManifest;
      engine.setLapsedNaturalExpiryMode(true);
      final m1Req = await client.getUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/manifest/ctrl-bkt'),
      );
      final m1Resp = await m1Req.close();
      await m1Resp.drain<void>();
      expect(m1Resp.statusCode, equals(200));

      final m2Req = await client.getUrl(
        Uri.parse('${srv.endpoint}/_s3nomi/manifest/ctrl-bkt'),
      );
      final m2Resp = await m2Req.close();
      await m2Resp.drain<void>();
      expect(m2Resp.statusCode, equals(429));
      expect(
        m2Resp.headers.value('x-s3nomi-deactivation-reason'),
        equals('lapsed_natural_expiry'),
      );

      // reset() clears cumulative rescue byte accounting.
      engine.reset();
      expect(engine.manifestRescueBytesByTenant, isEmpty);

      // 5. payment_revoked & suspended_abuse reject even /_s3nomi/manifest/* with 403.
      for (final reason in const <String>[
        'payment_revoked',
        'suspended_abuse',
      ]) {
        final e2 =
            S3MockEngine(
              initialPersistentBuckets: const <String>{'deact-bkt'},
              verifySigV4: true,
            )..handleControlCommand(
              'set_tenant_deactivation',
              <String, Object?>{'tenant': 'tenant-1', 'reason': reason},
            );
        final s2 = await S3MockHttpServer.bind(engine: e2);
        try {
          final now = DateTime.now().toUtc();
          String two(int n) => n.toString().padLeft(2, '0');
          final dateStamp =
              '${now.year.toString().padLeft(4, '0')}${two(now.month)}${two(now.day)}';
          final amzDate =
              '${dateStamp}T${two(now.hour)}${two(now.minute)}${two(now.second)}Z';
          final host = '${s2.address.address}:${s2.port}';
          final payloadHash = sha256.convert(const <int>[]).toString();
          final canonHeaders =
              'host:$host\nx-amz-content-sha256:$payloadHash\nx-amz-date:$amzDate\n';
          const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
          final canonReq =
              'GET\n/_s3nomi/manifest/deact-bkt\n\n$canonHeaders\n$signedHeaders\n$payloadHash';
          final scope = '$dateStamp/us-east-1/s3/aws4_request';
          final sts =
              'AWS4-HMAC-SHA256\n$amzDate\n$scope\n${sha256.convert(utf8.encode(canonReq))}';
          final kDate = Hmac(
            sha256,
            utf8.encode('AWS4sk1'),
          ).convert(utf8.encode(dateStamp)).bytes;
          final kRegion = Hmac(
            sha256,
            kDate,
          ).convert(utf8.encode('us-east-1')).bytes;
          final kService = Hmac(
            sha256,
            kRegion,
          ).convert(utf8.encode('s3')).bytes;
          final kSigning = Hmac(
            sha256,
            kService,
          ).convert(utf8.encode('aws4_request')).bytes;
          final sig = Hmac(
            sha256,
            kSigning,
          ).convert(utf8.encode(sts)).toString();

          final manReq = await client.getUrl(
            Uri.parse('${s2.endpoint}/_s3nomi/manifest/deact-bkt'),
          );
          manReq.headers.set('x-amz-date', amzDate);
          manReq.headers.set('x-amz-content-sha256', payloadHash);
          manReq.headers.set(
            'authorization',
            'AWS4-HMAC-SHA256 Credential=ak1/$scope, SignedHeaders=$signedHeaders, Signature=$sig',
          );
          final manResp = await manReq.close();
          await manResp.drain<void>();
          expect(manResp.statusCode, equals(403), reason: reason);
          expect(
            manResp.headers.value('x-s3nomi-deactivation-reason'),
            equals(reason),
          );
        } finally {
          await s2.close();
        }
      }
    });

    test('Pure-Dart hybrid-PQ tenant DataMap keypair derivation and s3dm1 codec match golden server KAT vector', () {
      const katFp = 'a12fdd1e6443c4e0a712182f012227b2';
      const katPkHead = 'ed2bdd6b286c847139b2ae737a5544c9';
      const katPkTail = '7e2fa02906bfd531b58798286848f3ae';
      const katPkBlake3 =
          'a12fdd1e6443c4e0a712182f012227b2164783fc6c7e335e06a4ff42767033df';
      const katS3dm1 =
          's3dm1:Nj-PrFuj8eRNb6L2JowDgVxtgx99VUfaTV8D6zBfanYCJUA_6-PjAEp63ELgYdb-KDtgiQqEhdu6TNGdkZ_mcrYR1JJWRxmT9_5xcMkG5HPIKJxiDFwDUHHPMFRc5SQMIq-xh9WsfHR0GwOl9OdfJPwbHLEe3aSUSACeOVwELlp--smGzdxjvJQH96iAh2ko_jpnqYAMaDHXtKv4oewx2PB-1M4qpUQwuA7oBmjw8WRbVp9VzuQ8_LmbQsquu_SfWaa3h_eVENqS00W5lJA0rtnGi33K1elLGo4g5Ex1HIUwmKkAB9btVUQ1O3fOrxK6k1_szXxa3jbl0PadWAPBV8ZmIkYS_G7Azcsh3RgvAfF_hCWi59orzBm_QaHB4bm6uRc-hG8iFtUD5VqsQOhCwvIrBoXNbu3Mh6LXgwjus2nrJd_iHAgolzPH0RM82ufrs0cvDMF8kxrG0cKxSb73KjphLdyRXvyH5HvRh2ihNXQ8fk2RPlKH1WRl4D-kQdI6Qeq6Fs2NrokDyI5ZQgHXhQGdcyWw1HS9G4x5WPZDeFnMf96dcTm9SO2ObsWkUWjAjk6Hd5QM-0iEQoWy_RURNAUxpD4T1fVNxZsLWmjxhXwpixYlDbAhV-oh2V8_VpcS-xQWspE0cwb3PBOPpGClZZE-yM0VBqfxp4594U-f7UxBDWkT_WjtDJ-t5jA_C5StNGwdZtBm5zx3ZN5HFLR_rxbcWWBIL9s6ob2c1SzZvBg7A_dLYJoEz-e0qJ3eRHDVRadAMPXM7WqKXVRzD_6LgXfT56URgP554N0TRxN7iv58r22JbKdjxD3obMpRjuJlAmqD7aaML9RJOoXg6c1WHXgM2aEg_ZdCQdY-l1ui623pWtpulVIWHiqWHFSIc0aK8zilHO0y8zA8Uf31y3XLDkz6nbkRfYRXpE5gGZMrNP9DUYj9UcSs8fVqRWOD44DOZ202ZXmC5R_sE0mwLtFS-hO3xqn9zwWgGAg0VhRE5oYrADauNedw0uUw8eZy2-kqgZkSpiaUtubZQIKe2qvBwy6CpmlIF2Rb_RuPCF7xXvvP6bshJuzkcxtOWOgbddfK7mkQEibdd5WkTmg0bQV8lTcb9Q2pdou04UBVjzfdC_GdYU_DYdtu1LV_EFdHqM-GBV43lMyuDZSSw30ThI4o-TbBAThjCh9P8cd84OUClyXyyYAUkXvkXySsu7WsnIIyUp0rc8xecf6mLu83Mv0OK4_4zxPmtZTNu59kxuTgKhnuIP8Q8IRxqwefh_a7KsKJcDfoOUZOI-wo4PXLdXmv0gpSeiqKk5he93Q9yiko33yjkTwTTxT6qMywsV8EIYwiI0ZugSF4Q1G2ntu39lB1Ci5DFbgUWJXmCZ6TuBBuJlHMoEcFyCSScPu6L5CKCI8TjgDACcC4bAdJPpGi5oz1XEn3jqTC-EBHWZm2GbsNYiE1U-F7oOzqKTMhvPsJTrNRJziiNuCxCjlJj-kc10ni6fopuUCfQaXCH72N8woLMs_wscC05GNgHLVxhS73BqohtFed0k1NBzsxW8nxrp8g8DQHfwvZ2Nj_MhNGMrOfrx3wzrNgNQh9h-w0vdMlHIzj0hr5spzQzCsye9ZI5ovclyJTwTPiT2PvnXQyf-NAHRTgMprSY4w8d6EJTTPfMAPYoZJWELUNVfqj5CnAwf3AXivxXGVS5t2nkBt-OUamEoSBaokPGxOB3gK8eUln7wi6oh7O3Ugf0hAcwR4z_855y8dp58eRfuLTMU5qn1ZEyKOM1kidWSsmXfTFsCfRSC5vrEglfDcha58WdlgcQZlBqYnhq4hOR6fLiHq4zKqEu4AxsvKp36f4iwxMdK3e7zQ3OmVNSJNN0ffN1nwPNpmIRiMIpVosBqDcD9TZAxMkX7u9RtGQ1kiPaq9Qmq3hcM2mOsWw-gI7shAygnhs7PQY9VWEBOCGXa1QpCSsViXbqFDh612rwXGSA0PL-sseW9u2f9Kom3x0qDjWrWvAbyF5GLlrZJGNmDC1txv1vN4iRw-GP5WRhc-f3ixOii6zHxvNFt_2bdzxsNRwqnHR2u5qaueQPKi4iVKcfbez3d6ftG36bqYxja62_w0E75DEq-6S4oIzq2t17mTMDsSdPfAO0QT50uKqyu1OtwS3DxG4qofblc9lWgCEJZenxZCNwRfp_Km_l3E9fmIMB1wJA1xI5rHc57IfSSw72gXQ_rIbVgR0uhDf_BL94-rFV8x5YhrFgss87wxArdOcv5c-LbCAWmYkYQ7mMd3sXhMjqU7wYC0RlHK1hxdhWWodUlM';

      final masterKey = Uint8List.fromList(List<int>.filled(32, 0x33));
      final kp = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(masterKey);

      expect(kp.fingerprintHex, equals(katFp));
      expect(
        S3MockDatamapCrypto.bytesToHex(kp.pubkey.sublist(0, 16)),
        equals(katPkHead),
      );
      expect(
        S3MockDatamapCrypto.bytesToHex(
          kp.pubkey.sublist(kp.pubkey.length - 16),
        ),
        equals(katPkTail),
      );
      expect(S3MockDatamapCrypto.blake3Hex(kp.pubkey), equals(katPkBlake3));
      expect(S3MockDatamapCrypto.isValidSealedDatamapRaw(katS3dm1), isTrue);

      final openedKat = S3MockDatamapCrypto.openTenantSealedDatamapV1(
        masterKey,
        katS3dm1,
      );
      expect(openedKat, isNotNull);
      final openedUri = S3MockDatamapCrypto.openTenantSealedDatamapV1(
        masterKey,
        'autonomi-sealed://$katS3dm1',
      );
      expect(openedUri, equals(openedKat));
      final katJson = jsonDecode(openedKat!) as Map<String, dynamic>;
      expect(
        (katJson['chunk_identifiers'] as List).length,
        greaterThanOrEqualTo(3),
      );

      // Round-trip freshly sealed payload.
      final freshSealed = S3MockDatamapCrypto.sealTenantDatamapV1(
        kp.pubkey,
        openedKat,
      );
      expect(freshSealed, startsWith('s3dm1:'));
      expect(
        S3MockDatamapCrypto.openTenantSealedDatamapV1(masterKey, freshSealed),
        equals(openedKat),
      );

      // Negative rejections: wrong key, tampered ciphertext, low-order X25519,
      // ML-KEM-768 coeff >= 3329, padded base64url, and oversized JSON.
      final wrongKey = Uint8List.fromList(List<int>.filled(32, 0x44));
      expect(
        S3MockDatamapCrypto.openTenantSealedDatamapV1(wrongKey, freshSealed),
        isNull,
      );
      final tamperedBytes = S3MockDatamapCrypto.decodeBase64UrlNoPad(
        freshSealed.substring('s3dm1:'.length),
      )!;
      tamperedBytes[tamperedBytes.length - 1] ^= 0x01;
      expect(
        S3MockDatamapCrypto.openTenantSealedDatamapV1(
          masterKey,
          's3dm1:${S3MockDatamapCrypto.encodeBase64UrlNoPad(tamperedBytes)}',
        ),
        isNull,
      );
      final lowOrderPk = Uint8List.fromList(kp.pubkey)..fillRange(0, 32, 0);
      expect(
        S3MockDatamapCrypto.validateTenantDatamapPubkey(lowOrderPk),
        isFalse,
      );
      final badEkPk = Uint8List.fromList(kp.pubkey)
        ..[32] = 0xFF
        ..[33] = 0x0F;
      expect(S3MockDatamapCrypto.validateTenantDatamapPubkey(badEkPk), isFalse);
      expect(
        S3MockDatamapCrypto.decodeAndValidatePubkeyB64('${kp.pubkeyB64}='),
        isNull,
      );
      expect(
        () => S3MockDatamapCrypto.sealTenantDatamapV1(
          kp.pubkey,
          '"${'x' * (S3MockDatamapCrypto.maxJsonBytes + 1)}"',
        ),
        throwsArgumentError,
      );
    });

    test('S3MockEngine meters 1x blind-chunk egress, charges zero on sealed GetObject and corrupt chunks, rejects duplicate pubkey headers, and clears state on reset', () async {
      final server = await S3MockHttpServer.bind(
        engine: S3MockEngine(
          initialPersistentBuckets: const <String>{'seal-meter-bkt'},
          verifySigV4: false,
          enforceZeroKnowledgeInspection: false,
        ),
      );
      final client = HttpClient();
      try {
        final kp = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(
          Uint8List.fromList(List<int>.filled(32, 0x22)),
        );

        // Duplicate x-s3nomi-datamap-pubkey header rejected with 400 and leaves no policy.
        final dupReq = await client.putUrl(
          Uri.parse('${server.endpoint}/seal-meter-bkt/dup.bin'),
        );
        dupReq.headers.add('x-s3nomi-datamap-pubkey', kp.pubkeyB64);
        dupReq.headers.add('x-s3nomi-datamap-pubkey', kp.pubkeyB64);
        dupReq.add(const <int>[1, 2, 3, 4]);
        final dupResp = await dupReq.close();
        await dupResp.drain<void>();
        expect(dupResp.statusCode, equals(400));
        expect(server.engine.bucketDatamapPolicies['seal-meter-bkt'], isNull);

        // PutObject with valid inline pubkey and sync=true commits sealed s3dm1: + real chunks.
        final putReq = await client.putUrl(
          Uri.parse('${server.endpoint}/seal-meter-bkt/obj.bin'),
        );
        putReq.headers.set('x-s3nomi-datamap-pubkey', kp.pubkeyB64);
        putReq.headers.set('x-s3nomi-sync', 'true');
        putReq.headers.set('x-s3nomi-standalone', 'true');
        putReq.add(Uint8List(4096));
        final putResp = await putReq.close();
        await putResp.drain<void>();
        expect(putResp.statusCode, equals(200));

        // Direct GetObject returns 403 TenantSealedDataMap with 0 object egress bytes.
        final getReq = await client.getUrl(
          Uri.parse('${server.endpoint}/seal-meter-bkt/obj.bin'),
        );
        final getResp = await getReq.close();
        await getResp.drain<void>();
        expect(getResp.statusCode, equals(403));
        expect(
          server.engine.objectEgressBytesByTenant['test-tenant'] ?? 0,
          equals(0),
        );

        // Valid chunk fetch charges 1x egress (against the 10x annual allowance).
        expect(
          server.engine.chunksByXornameHex.length,
          greaterThanOrEqualTo(3),
        );
        final firstEntry = server.engine.chunksByXornameHex.entries.first;
        final chunkReq = await client.getUrl(
          Uri.parse('${server.endpoint}/_s3nomi/chunks/${firstEntry.key}'),
        );
        final chunkResp = await chunkReq.close();
        await chunkResp.drain<void>();
        expect(chunkResp.statusCode, equals(200));
        expect(
          chunkResp.headers.value('referrer-policy'),
          equals('no-referrer'),
        );
        expect(
          server.engine.chunkRawBytesByTenant['test-tenant'],
          equals(firstEntry.value.length),
        );
        expect(
          server.engine.chunkEgressBytesByTenant['test-tenant'],
          equals(firstEntry.value.length),
        );

        // Corrupt chunk returns 502 ChunkIntegrityError with 0 extra egress.
        final corruptHex = List<String>.filled(64, 'c').join();
        server.engine.chunksByXornameHex[corruptHex] = Uint8List.fromList(
          const <int>[9, 8, 7, 6],
        );
        final corruptReq = await client.getUrl(
          Uri.parse('${server.endpoint}/_s3nomi/chunks/$corruptHex'),
        );
        final corruptResp = await corruptReq.close();
        await corruptResp.drain<void>();
        expect(corruptResp.statusCode, equals(502));
        expect(
          server.engine.chunkEgressBytesByTenant['test-tenant'],
          equals(firstEntry.value.length),
        );

        // reset() clears policies, stored chunks, and all egress counters.
        server.engine.reset();
        expect(server.engine.bucketDatamapPolicies, isEmpty);
        expect(server.engine.chunksByXornameHex, isEmpty);
        expect(server.engine.chunkRawBytesByTenant, isEmpty);
        expect(server.engine.chunkEgressBytesByTenant, isEmpty);
        expect(server.engine.objectEgressBytesByTenant, isEmpty);
      } finally {
        client.close(force: true);
        await server.close();
      }
    });

    test('CopyObject REPLACE deduplicates identical CSE headers and rejects conflicting duplicate CSE headers', () async {
      final server = await S3MockHttpServer.bind(
        engine: S3MockEngine(
          initialPersistentBuckets: const <String>{'cse-dup-bkt'},
          verifySigV4: false,
          enforceZeroKnowledgeInspection: false,
        ),
      );
      final client = HttpClient();
      try {
        final kp = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(
          Uint8List.fromList(List<int>.filled(32, 0x24)),
        );
        final putReq = await client.openUrl(
          'PUT',
          Uri.parse('${server.endpoint}/cse-dup-bkt/src.bin'),
        );
        putReq.headers.set('x-s3nomi-datamap-pubkey', kp.pubkeyB64);
        putReq.headers.set('x-s3nomi-sync', 'true');
        putReq.headers.set('x-s3nomi-standalone', 'true');
        putReq.add(List<int>.filled(64, 0x5A));
        final putResp = await putReq.close();
        await putResp.drain<void>();
        expect(putResp.statusCode, equals(200));

        // Identical trimmed duplicate CSE v3 headers succeed and store deduplicated values.
        final okReq = await client.openUrl(
          'PUT',
          Uri.parse('${server.endpoint}/cse-dup-bkt/dup-ok.bin'),
        );
        okReq.headers.set('x-amz-copy-source', '/cse-dup-bkt/src.bin');
        okReq.headers.set('x-amz-metadata-directive', 'REPLACE');
        okReq.headers.add(
          'x-amz-meta-x-amz-3',
          'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        );
        okReq.headers.add('x-amz-meta-x-amz-c', '115');
        okReq.headers.add('x-amz-meta-x-amz-c', ' 115 ');
        okReq.headers.add(
          'x-amz-meta-x-amz-d',
          'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
        );
        okReq.headers.add(
          'x-amz-meta-x-amz-i',
          'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA==',
        );
        okReq.headers.add('x-amz-meta-x-amz-w', '02');
        okReq.headers.add('x-amz-meta-x-amz-w', '02');
        final okResp = await okReq.close();
        final okBody = await utf8.decodeStream(okResp);
        expect(okResp.statusCode, equals(200), reason: okBody);
        final storedMeta =
            server.engine.buckets['cse-dup-bkt']!['dup-ok.bin']!.customMeta;
        expect(storedMeta['x-amz-meta-x-amz-c'], equals('115'));
        expect(storedMeta['x-amz-meta-x-amz-w'], equals('02'));

        // Conflicting duplicate CSE wrap-alg values must be rejected with 403 TenantSealedDataMap.
        final badReq = await client.openUrl(
          'PUT',
          Uri.parse('${server.endpoint}/cse-dup-bkt/dup-conflict.bin'),
        );
        badReq.headers.set('x-amz-copy-source', '/cse-dup-bkt/src.bin');
        badReq.headers.set('x-amz-metadata-directive', 'REPLACE');
        badReq.headers.add(
          'x-amz-meta-x-amz-3',
          'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        );
        badReq.headers.add('x-amz-meta-x-amz-c', '115');
        badReq.headers.add(
          'x-amz-meta-x-amz-d',
          'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
        );
        badReq.headers.add(
          'x-amz-meta-x-amz-i',
          'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA==',
        );
        badReq.headers.add('x-amz-meta-x-amz-w', '02');
        badReq.headers.add('x-amz-meta-x-amz-w', '03');
        final badResp = await badReq.close();
        final badBody = await utf8.decodeStream(badResp);
        expect(badResp.statusCode, equals(403), reason: badBody);
        expect(badBody, contains('<Code>TenantSealedDataMap</Code>'));
      } finally {
        client.close(force: true);
        await server.close();
      }
    });

    test('Active scheduled maintenance banner persists past ends_at_zulu and across 503 faults until reset or all_clear', () async {
      const adminToken = 'mock-maintenance-clock-token';
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'maint-clock-bkt'},
        verifySigV4: false,
        enforceZeroKnowledgeInspection: false,
        adminBearerToken: adminToken,
      );
      engine.activeMetricsToken = 'mock-maint-metrics-token';
      final server = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      try {
        // Initially null and omitted from passive headers.
        final emptyReq = await client.getUrl(
          Uri.parse('${server.endpoint}/_s3nomi/maintenance'),
        );
        final emptyResp = await emptyReq.close();
        final emptyBody = await utf8.decodeStream(emptyResp);
        expect(emptyResp.statusCode, equals(200));
        expect(emptyResp.headers.value(kS3MockMaintenanceHeader), isNull);
        expect(
          (jsonDecode(emptyBody) as Map<String, dynamic>)['maintenance'],
          isNull,
        );

        // Announce a window in the near future under a controlled clock.
        engine.mockNowMsOverride = DateTime.utc(
          2026,
          12,
          26,
          8,
          0,
          0,
        ).millisecondsSinceEpoch;
        final annReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        annReq.headers.set('authorization', 'Bearer $adminToken');
        annReq.headers.contentType = ContentType.json;
        annReq.write(
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-26T09:00:00Z',
            'ends_at_zulu': '2026-12-26T11:00:00Z',
            'reason_code': 'gateway_release',
          }),
        );
        final annResp = await annReq.close();
        final annBody = await utf8.decodeStream(annResp);
        expect(annResp.statusCode, equals(200), reason: annBody);
        final annMaint =
            (jsonDecode(annBody) as Map<String, dynamic>)['maintenance']
                as Map<String, dynamic>;
        final expectedHeader =
            'active;id=${annMaint['notice_id']};rev=1;start=2026-12-26T09:00:00Z;end=2026-12-26T11:00:00Z;backup_manifests=true';

        // Advance mock clock far past ends_at_zulu; active state must not expire.
        engine.mockNowMsOverride = DateTime.utc(
          2027,
          6,
          1,
          0,
          0,
          0,
        ).millisecondsSinceEpoch;
        final afterOverrunReq = await client.getUrl(
          Uri.parse('${server.endpoint}/_s3nomi/maintenance'),
        );
        final afterOverrunResp = await afterOverrunReq.close();
        final afterOverrunBody = await utf8.decodeStream(afterOverrunResp);
        expect(afterOverrunResp.statusCode, equals(200));
        expect(
          afterOverrunResp.headers.value(kS3MockMaintenanceHeader),
          equals(expectedHeader),
        );
        expect(
          ((jsonDecode(afterOverrunBody) as Map<String, dynamic>)['maintenance']
              as Map<String, dynamic>)['state'],
          equals('active'),
        );

        // HEAD /_s3nomi/maintenance returns empty 200 with passive header.
        final headReq = await client.openUrl(
          'HEAD',
          Uri.parse('${server.endpoint}/_s3nomi/maintenance'),
        );
        final headResp = await headReq.close();
        final headBytes = await headResp.fold<List<int>>(
          <int>[],
          (acc, chunk) => acc..addAll(chunk),
        );
        expect(headResp.statusCode, equals(200));
        expect(headBytes, isEmpty);
        expect(
          headResp.headers.value(kS3MockMaintenanceHeader),
          equals(expectedHeader),
        );

        // Transient 503 fault responses still carry the passive maintenance header.
        engine.faultRules.add(
          S3MockFaultRule(
            exactPath: '/maint-clock-bkt/probe.bin',
            statusCode: 503,
            s3ErrorCode: 'SlowDown',
          ),
        );
        final faultReq = await client.getUrl(
          Uri.parse('${server.endpoint}/maint-clock-bkt/probe.bin'),
        );
        final faultResp = await faultReq.close();
        await faultResp.drain<void>();
        expect(faultResp.statusCode, equals(503));
        expect(
          faultResp.headers.value(kS3MockMaintenanceHeader),
          equals(expectedHeader),
        );

        // Metrics endpoint stays exempt from passive maintenance headers.
        final metricsReq = await client.getUrl(
          Uri.parse('${server.endpoint}/metrics'),
        );
        metricsReq.headers.set(
          'authorization',
          'Bearer mock-maint-metrics-token',
        );
        final metricsResp = await metricsReq.close();
        await metricsResp.drain<void>();
        expect(metricsResp.statusCode, equals(200));
        expect(metricsResp.headers.value(kS3MockMaintenanceHeader), isNull);

        // reset() clears maintenance state and removes the passive header.
        engine.reset();
        final postResetReq = await client.getUrl(
          Uri.parse('${server.endpoint}/_s3nomi/maintenance'),
        );
        final postResetResp = await postResetReq.close();
        final postResetBody = await utf8.decodeStream(postResetResp);
        expect(postResetResp.statusCode, equals(200));
        expect(postResetResp.headers.value(kS3MockMaintenanceHeader), isNull);
        expect(
          (jsonDecode(postResetBody) as Map<String, dynamic>)['maintenance'],
          isNull,
        );
      } finally {
        client.close(force: true);
        await server.close();
      }
    });

    test('Scheduled maintenance admin endpoint rejects forwarded headers, duplicate notes, and invalid clear requests', () async {
      const adminToken = 'mock-maintenance-guard-token';
      final engine = S3MockEngine(
        verifySigV4: false,
        enforceZeroKnowledgeInspection: false,
        adminBearerToken: adminToken,
      );
      final server = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      try {
        // Calling all_clear before any announcement is idempotent and returns null.
        final initialClearReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        initialClearReq.headers.set('authorization', 'Bearer $adminToken');
        initialClearReq.headers.contentType = ContentType.json;
        initialClearReq.write(
          jsonEncode(<String, Object?>{'action': 'all_clear'}),
        );
        final initialClearResp = await initialClearReq.close();
        final initialClearBody = await utf8.decodeStream(initialClearResp);
        expect(initialClearResp.statusCode, equals(200));
        expect(
          (jsonDecode(initialClearBody) as Map<String, dynamic>)['maintenance'],
          isNull,
        );

        // Forwarded headers are forbidden on loopback admin maintenance endpoints.
        for (final spoofHeader in const <String>[
          'x-forwarded-for',
          'x-real-ip',
          'forwarded',
        ]) {
          final spoofReq = await client.getUrl(
            Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
          );
          spoofReq.headers.set('authorization', 'Bearer $adminToken');
          spoofReq.headers.set(spoofHeader, '203.0.113.10');
          final spoofResp = await spoofReq.close();
          await spoofResp.drain<void>();
          expect(spoofResp.statusCode, equals(403), reason: spoofHeader);
        }

        // Unsupported HTTP method on admin maintenance returns 405 with Allow header.
        final putAdminReq = await client.openUrl(
          'PUT',
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        putAdminReq.headers.set('authorization', 'Bearer $adminToken');
        final putAdminResp = await putAdminReq.close();
        await putAdminResp.drain<void>();
        expect(putAdminResp.statusCode, equals(405));
        expect(putAdminResp.headers.value('allow'), equals('GET,HEAD,POST'));

        // Malformed query encoding on public maintenance endpoint returns 400.
        final badEncReq = await client.getUrl(
          Uri.parse('${server.endpoint}/_s3nomi/maintenance?bad=%ZZ'),
        );
        final badEncResp = await badEncReq.close();
        await badEncResp.drain<void>();
        expect(badEncResp.statusCode, equals(400));

        // Providing both note and operator_note aliases returns 400.
        final dupNoteReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        dupNoteReq.headers.set('authorization', 'Bearer $adminToken');
        dupNoteReq.headers.contentType = ContentType.json;
        dupNoteReq.write(
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
            'note': 'first',
            'operator_note': 'second',
          }),
        );
        final dupNoteResp = await dupNoteReq.close();
        await dupNoteResp.drain<void>();
        expect(dupNoteResp.statusCode, equals(400));

        // Action alias "clear" transitions active -> all_clear; invalid note on repeat clear returns 400.
        final annReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        annReq.headers.set('authorization', 'Bearer $adminToken');
        annReq.headers.contentType = ContentType.json;
        annReq.write(
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2024-02-29T12:00:00Z',
            'ends_at_zulu': '2024-03-01T12:00:00Z',
          }),
        );
        final annResp = await annReq.close();
        await annResp.drain<void>();
        expect(annResp.statusCode, equals(200));

        final clearAliasReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        clearAliasReq.headers.set('authorization', 'Bearer $adminToken');
        clearAliasReq.headers.contentType = ContentType.json;
        clearAliasReq.write(jsonEncode(<String, Object?>{'action': 'clear'}));
        final clearAliasResp = await clearAliasReq.close();
        final clearAliasBody = await utf8.decodeStream(clearAliasResp);
        expect(clearAliasResp.statusCode, equals(200));
        final clearedJson =
            (jsonDecode(clearAliasBody) as Map<String, dynamic>)['maintenance']
                as Map<String, dynamic>;
        expect(clearedJson['state'], equals('all_clear'));
        expect(clearedJson['revision'], equals(2));

        final badClearNoteReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        badClearNoteReq.headers.set('authorization', 'Bearer $adminToken');
        badClearNoteReq.headers.contentType = ContentType.json;
        badClearNoteReq.write(
          jsonEncode(<String, Object?>{
            'action': 'all_clear',
            'note': 'bad<note',
          }),
        );
        final badClearNoteResp = await badClearNoteReq.close();
        await badClearNoteResp.drain<void>();
        expect(badClearNoteResp.statusCode, equals(400));

        // Strict Zulu parser checks leap years, leap seconds, and epoch floor.
        expect(
          S3MockEngine.parseStrictZuluTimestampMs('2024-02-29T12:00:00Z'),
          isNotNull,
        );
        expect(
          S3MockEngine.parseStrictZuluTimestampMs('2026-02-29T12:00:00Z'),
          isNull,
        );
        expect(
          S3MockEngine.parseStrictZuluTimestampMs('2026-12-27T23:59:60Z'),
          isNull,
        );
        expect(
          S3MockEngine.parseStrictZuluTimestampMs('1969-12-31T23:59:59Z'),
          isNull,
        );
      } finally {
        client.close(force: true);
        await server.close();
      }
    });

    test('CopyObject REPLACE preserves native S3N v3 envelope CSE metadata and duplicate-slash admin/metrics paths omit maintenance headers', () async {
      const adminToken = 'mock-admin-native-v3-token';
      final engine = S3MockEngine(
        initialPersistentBuckets: const <String>{'native-v3-bkt'},
        verifySigV4: false,
        enforceZeroKnowledgeInspection: false,
        adminBearerToken: adminToken,
      );
      final server = await S3MockHttpServer.bind(engine: engine);
      final client = HttpClient();
      try {
        final masterKey = Uint8List.fromList(List<int>.filled(32, 0x33));
        final kp = S3MockDatamapCrypto.deriveTenantDatamapKeypairV1(masterKey);
        final v3Body = List<int>.filled(64, 0x42)
          ..[0] = 0x53
          ..[1] = 0x33
          ..[2] = 0x4E
          ..[3] = 0x03;

        Future<void> putObj(
          String key,
          List<int> body, {
          Map<String, String> meta = const <String, String>{},
        }) async {
          final req = await client.openUrl(
            'PUT',
            Uri.parse('${server.endpoint}/native-v3-bkt/$key'),
          );
          req.headers.set('x-s3nomi-datamap-pubkey', kp.pubkeyB64);
          req.headers.set('x-s3nomi-sync', 'true');
          req.headers.set('x-s3nomi-standalone', 'true');
          meta.forEach(req.headers.set);
          req.add(body);
          final resp = await req.close();
          await resp.drain<void>();
          expect(resp.statusCode, equals(200), reason: key);
        }

        Future<({int status, String body})> copyReplace(
          String srcKey,
          String dstKey,
          List<MapEntry<String, String>> headers,
        ) async {
          final req = await client.openUrl(
            'PUT',
            Uri.parse('${server.endpoint}/native-v3-bkt/$dstKey'),
          );
          req.headers.set('x-amz-copy-source', '/native-v3-bkt/$srcKey');
          req.headers.set('x-amz-metadata-directive', 'REPLACE');
          for (final h in headers) {
            req.headers.add(h.key, h.value);
          }
          final resp = await req.close();
          final body = await utf8.decodeStream(resp);
          return (status: resp.statusCode, body: body);
        }

        const nativeMeta = <String, String>{
          'x-amz-meta-x-amz-key': 'chacha20-poly1305',
          'x-amz-meta-x-amz-key-v2': 'chacha20-poly1305',
        };
        await putObj('v3-ok.bin', v3Body, meta: nativeMeta);
        await putObj('v3-47b.bin', v3Body.sublist(0, 47), meta: nativeMeta);
        await putObj('v3-short.bin', v3Body.sublist(0, 32), meta: nativeMeta);
        await putObj(
          'non-v3.bin',
          List<int>.filled(64, 0x77),
          meta: nativeMeta,
        );

        // Positive: >= 48 B S3N\x03 source succeeds when both native headers are re-supplied.
        final okRes = await copyReplace(
          'v3-ok.bin',
          'v3-copy.bin',
          nativeMeta.entries.toList(),
        );
        expect(okRes.status, equals(200), reason: okRes.body);

        // Negative: 47 B (< 48 B boundary) and 32 B S3N\x03 sources reject with 403 TenantSealedDataMap.
        final b47Res = await copyReplace(
          'v3-47b.bin',
          'v3-47b-copy.bin',
          nativeMeta.entries.toList(),
        );
        expect(b47Res.status, equals(403), reason: b47Res.body);
        expect(b47Res.body, contains('<Code>TenantSealedDataMap</Code>'));

        final shortRes = await copyReplace(
          'v3-short.bin',
          'v3-short-copy.bin',
          nativeMeta.entries.toList(),
        );
        expect(shortRes.status, equals(403), reason: shortRes.body);
        expect(shortRes.body, contains('<Code>TenantSealedDataMap</Code>'));

        // Negative: non-S3N\x03 source rejects with 403 TenantSealedDataMap.
        final nonV3Res = await copyReplace(
          'non-v3.bin',
          'non-v3-copy.bin',
          nativeMeta.entries.toList(),
        );
        expect(nonV3Res.status, equals(403), reason: nonV3Res.body);
        expect(nonV3Res.body, contains('<Code>TenantSealedDataMap</Code>'));

        // Negative: missing x-amz-meta-x-amz-key or missing x-amz-meta-x-amz-key-v2 reject with 403.
        final missingKeyRes = await copyReplace(
          'v3-ok.bin',
          'v3-missing-key.bin',
          const <MapEntry<String, String>>[
            MapEntry('x-amz-meta-x-amz-key-v2', 'chacha20-poly1305'),
          ],
        );
        expect(missingKeyRes.status, equals(403), reason: missingKeyRes.body);
        expect(
          missingKeyRes.body,
          contains('<Code>TenantSealedDataMap</Code>'),
        );

        final missingV2Res = await copyReplace(
          'v3-ok.bin',
          'v3-missing-v2.bin',
          const <MapEntry<String, String>>[
            MapEntry('x-amz-meta-x-amz-key', 'chacha20-poly1305'),
          ],
        );
        expect(missingV2Res.status, equals(403), reason: missingV2Res.body);
        expect(missingV2Res.body, contains('<Code>TenantSealedDataMap</Code>'));

        // Negative: extra disallowed CSE field rejects with 403 TenantSealedDataMap.
        final extraFieldRes = await copyReplace(
          'v3-ok.bin',
          'v3-extra-w.bin',
          <MapEntry<String, String>>[
            ...nativeMeta.entries,
            const MapEntry('x-amz-meta-x-amz-w', '02'),
          ],
        );
        expect(extraFieldRes.status, equals(403), reason: extraFieldRes.body);
        expect(
          extraFieldRes.body,
          contains('<Code>TenantSealedDataMap</Code>'),
        );

        // Negative: conflicting duplicate x-amz-meta-x-amz-key rejects with 403 TenantSealedDataMap.
        final conflictDupRes = await copyReplace(
          'v3-ok.bin',
          'v3-conflict-dup.bin',
          <MapEntry<String, String>>[
            ...nativeMeta.entries,
            const MapEntry('x-amz-meta-x-amz-key', 'bogus-value'),
          ],
        );
        expect(conflictDupRes.status, equals(403), reason: conflictDupRes.body);
        expect(
          conflictDupRes.body,
          contains('<Code>TenantSealedDataMap</Code>'),
        );

        // Negative: >= 48 B S3N\x03 source uploaded WITH an extra disallowed CSE field rejects on REPLACE.
        await putObj(
          'v3-src-extra-w.bin',
          v3Body,
          meta: <String, String>{...nativeMeta, 'x-amz-meta-x-amz-w': '02'},
        );
        final srcExtraWRes = await copyReplace(
          'v3-src-extra-w.bin',
          'v3-src-extra-w-copy.bin',
          nativeMeta.entries.toList(),
        );
        expect(srcExtraWRes.status, equals(403), reason: srcExtraWRes.body);
        expect(srcExtraWRes.body, contains('<Code>TenantSealedDataMap</Code>'));

        // Negative: >= 48 B S3N\x03 source uploaded WITHOUT native CSE headers rejects attempting to attach them.
        await putObj('v3-src-bare.bin', v3Body);
        final srcBareRes = await copyReplace(
          'v3-src-bare.bin',
          'v3-src-bare-copy.bin',
          nativeMeta.entries.toList(),
        );
        expect(srcBareRes.status, equals(403), reason: srcBareRes.body);
        expect(srcBareRes.body, contains('<Code>TenantSealedDataMap</Code>'));

        // Negative: conflicting duplicate x-amz-meta-x-amz-key-v2 values reject with 403 TenantSealedDataMap.
        final conflictDupV2Res = await copyReplace(
          'v3-ok.bin',
          'v3-conflict-dup-v2.bin',
          <MapEntry<String, String>>[
            ...nativeMeta.entries,
            const MapEntry('x-amz-meta-x-amz-key-v2', 'aes-256-gcm'),
          ],
        );
        expect(
          conflictDupV2Res.status,
          equals(403),
          reason: conflictDupV2Res.body,
        );
        expect(
          conflictDupV2Res.body,
          contains('<Code>TenantSealedDataMap</Code>'),
        );

        // Non-standalone upload with batchOffset > 0 pads container so chunk src_size sums to batchOffset + payload length.
        engine.defaultPutBatchOffset = 128;
        final batchReq = await client.openUrl(
          'PUT',
          Uri.parse('${server.endpoint}/native-v3-bkt/batched.bin'),
        );
        batchReq.headers.set('x-s3nomi-datamap-pubkey', kp.pubkeyB64);
        batchReq.headers.set('x-s3nomi-sync', 'true');
        nativeMeta.forEach(batchReq.headers.set);
        batchReq.add(v3Body);
        final batchResp = await batchReq.close();
        await batchResp.drain<void>();
        expect(batchResp.statusCode, equals(200));
        expect(
          batchResp.headers.value('x-amz-meta-batch-offset'),
          equals('128'),
        );
        final batchObj = engine.buckets['native-v3-bkt']!['batched.bin']!;
        expect(batchObj.batchOffset, equals(128));
        final unsealedBatchDm = S3MockDatamapCrypto.openTenantSealedDatamapV1(
          masterKey,
          batchObj.dataMap,
        );
        expect(unsealedBatchDm, isNotNull);
        final decodedBatchDm =
            jsonDecode(unsealedBatchDm!) as Map<String, dynamic>;
        final batchChunks =
            (decodedBatchDm['chunk_identifiers'] as List<dynamic>)
                .cast<Map<String, dynamic>>();
        final totalContainerBytes = batchChunks.fold<int>(
          0,
          (sum, c) => sum + (c['src_size'] as int),
        );
        expect(totalContainerBytes, equals(128 + v3Body.length));
        for (final c in batchChunks) {
          expect(
            engine.chunksByXornameHex.containsKey(c['dst_hash'] as String),
            isTrue,
          );
        }

        // Duplicate-slash /_s3nomi//admin/maintenance and //metrics omit x-s3nomi-maintenance,
        // while an S3 object path under a bucket named 'metrics' still emits the maintenance header.
        final annReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi/admin/maintenance'),
        );
        annReq.headers.set('authorization', 'Bearer $adminToken');
        annReq.headers.contentType = ContentType.json;
        annReq.write(
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T02:00:00Z',
            'ends_at_zulu': '2026-12-27T04:00:00Z',
          }),
        );
        final annResp = await annReq.close();
        await annResp.drain<void>();
        expect(annResp.statusCode, equals(200));

        final dupMetricsReq = await client.getUrl(
          Uri.parse('${server.endpoint}//metrics'),
        );
        final dupMetricsResp = await dupMetricsReq.close();
        await dupMetricsResp.drain<void>();
        expect(dupMetricsResp.statusCode, equals(200));
        expect(dupMetricsResp.headers.value('x-s3nomi-maintenance'), isNull);

        final metricsBucketObjReq = await client.getUrl(
          Uri.parse('${server.endpoint}/metrics/object.bin'),
        );
        final metricsBucketObjResp = await metricsBucketObjReq.close();
        await metricsBucketObjResp.drain<void>();
        expect(metricsBucketObjResp.statusCode, equals(404));
        expect(
          metricsBucketObjResp.headers.value('x-s3nomi-maintenance'),
          isNotNull,
        );

        final dupAdminReq = await client.postUrl(
          Uri.parse('${server.endpoint}/_s3nomi//admin/maintenance'),
        );
        dupAdminReq.headers.set('authorization', 'Bearer $adminToken');
        dupAdminReq.headers.contentType = ContentType.json;
        dupAdminReq.write(
          jsonEncode(<String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-27T05:00:00Z',
            'ends_at_zulu': '2026-12-27T06:00:00Z',
          }),
        );
        final dupAdminResp = await dupAdminReq.close();
        await dupAdminResp.drain<void>();
        expect(dupAdminResp.statusCode, equals(200));
        expect(dupAdminResp.headers.value('x-s3nomi-maintenance'), isNull);
      } finally {
        client.close(force: true);
        await server.close();
      }
    });
  });
}
