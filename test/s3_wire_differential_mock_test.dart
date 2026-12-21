import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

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
}
