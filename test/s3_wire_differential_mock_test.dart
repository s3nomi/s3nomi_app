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

  test('S3MockEngine enforces 512B plaintext header-smuggling guard and preserves non-breaking default ctor for legacy mock callers', () async {
    // 1. Default ctor keeps enforceZeroKnowledgeInspection == false unless explicitly enabled.
    final legacyEngine = S3MockEngine(
      initialPersistentBuckets: const <String>{'legacy-bkt'},
      verifySigV4: false,
    );
    final smuggled = Uint8List(1024);
    final asciiPrefix = utf8.encode(
      '{"secret":"plaintext header attempting 512B skip smuggling"}'.padRight(
        512,
        ' ',
      ),
    );
    smuggled.setRange(0, 512, asciiPrefix);
    for (var i = 512; i < 1024; i++) {
      smuggled[i] = (i * 199 + 31) & 0xFF;
    }

    final strictEngine = S3MockEngine(
      initialPersistentBuckets: const <String>{'strict-bkt'},
      verifySigV4: false,
      enforceZeroKnowledgeInspection: true,
    );
    final strictSrv = await S3MockHttpServer.bind(engine: strictEngine);
    final legacySrv = await S3MockHttpServer.bind(engine: legacyEngine);
    final client = HttpClient();
    addTearDown(() async {
      client.close(force: true);
      await strictSrv.close();
      await legacySrv.close();
    });

    final strictReq = await client.putUrl(
      Uri.parse(
        'http://${strictSrv.address.address}:${strictSrv.port}/strict-bkt/smuggle.bin',
      ),
    );
    strictReq.add(smuggled);
    final strictResp = await strictReq.close();
    final strictBody = await utf8.decodeStream(strictResp);
    expect(strictResp.statusCode, equals(403));
    expect(strictBody, contains('<Code>AccessDenied</Code>'));

    final legacyReq = await client.putUrl(
      Uri.parse(
        'http://${legacySrv.address.address}:${legacySrv.port}/legacy-bkt/fixture.bin',
      ),
    );
    legacyReq.add(Uint8List.fromList(List<int>.filled(64, 0x42)));
    final legacyResp = await legacyReq.close();
    await legacyResp.drain<void>();
    expect(legacyResp.statusCode, equals(200));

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

    // 2. Leading 256 KiB inspection cap: high-entropy 256 KiB head followed by low-entropy tail passes.
    final overCap = Uint8List(300 * 1024);
    for (var i = 0; i < 262144; i++) {
      overCap[i] = ((i * 179 + (i >> 5) * 43 + 11) ^ (i >> 11)) & 0xFF;
    }
    final overCapReq = await client.putUrl(
      Uri.parse(
        'http://${strictSrv.address.address}:${strictSrv.port}/strict-bkt/over_cap.bin',
      ),
    );
    overCapReq.add(overCap);
    final overCapResp = await overCapReq.close();
    await overCapResp.drain<void>();
    expect(overCapResp.statusCode, equals(200));

    // 3. CopyObject decodes percent-encoded segments (after stripping ?versionId=) properly.
    final srcPlusReq = await client.putUrl(
      Uri.parse(
        'http://${strictSrv.address.address}:${strictSrv.port}/strict-bkt/dir/a%2Bb%20c.bin',
      ),
    );
    srcPlusReq.add(overCap.sublist(0, 1024));
    final srcPlusResp = await srcPlusReq.close();
    await srcPlusResp.drain<void>();
    expect(srcPlusResp.statusCode, equals(200));

    final copyPlusReq = await client.putUrl(
      Uri.parse(
        'http://${strictSrv.address.address}:${strictSrv.port}/strict-bkt/dir/copied.bin',
      ),
    );
    copyPlusReq.headers.set(
      'x-amz-copy-source',
      '/strict-bkt/dir/a%2Bb%20c.bin?versionId=null',
    );
    final copyPlusResp = await copyPlusReq.close();
    await copyPlusResp.drain<void>();
    expect(copyPlusResp.statusCode, equals(200));

    // 4. CompleteMultipartUpload rejects mismatched Part ETag with 400 InvalidPart.
    final initMpu = await client.postUrl(
      Uri.parse(
        'http://${strictSrv.address.address}:${strictSrv.port}/strict-bkt/mpu_bad_etag.bin?uploads=',
      ),
    );
    final initResp = await initMpu.close();
    final initBody = await utf8.decodeStream(initResp);
    final uid = RegExp(r'<UploadId>([^<]+)</UploadId>')
        .firstMatch(initBody)!
        .group(1)!;
    final upPart = await client.putUrl(
      Uri.parse(
        'http://${strictSrv.address.address}:${strictSrv.port}/strict-bkt/mpu_bad_etag.bin?partNumber=1&uploadId=$uid',
      ),
    );
    upPart.add(overCap.sublist(0, 1024));
    final upPartResp = await upPart.close();
    await upPartResp.drain<void>();
    expect(upPartResp.statusCode, equals(200));

    final badComp = await client.postUrl(
      Uri.parse(
        'http://${strictSrv.address.address}:${strictSrv.port}/strict-bkt/mpu_bad_etag.bin?uploadId=$uid',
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
      final putBody = utf8.encode('opaque-ciphertext-bytes');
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
      final payload = utf8.encode('signed-body');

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
      final payload = utf8.encode('tenant-a-secret-envelope');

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

      engine.enforceZeroKnowledgeInspection = true;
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
      engine.enforceZeroKnowledgeInspection = false;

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
      final payload = utf8.encode('tenant-a-ephemeral-object');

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
      final partBytes = utf8.encode('tenant-a-part-bytes');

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
      expect(delProbeA, equals(204));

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
  });
}
