import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';

import '../test_driver/web_test_servers.dart';
import 'support/s3_mock_engine.dart';
import 'support/s3_mock_server.dart';
import 'support/s3_timeout_server.dart';
import 'support/test_rust_lib.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group(
    'S3 Multipart Upload, HTTP Range/ETag, SigV4 & Stream Truncation Tests',
    () {
      test('downloadObjectToPayload retries truncated HTTP GET bodies and decrypts full payload on retry', () async {
        final cfg = mockServer.config(
          bucket: 'trunc-bucket',
          tenant: 'trunc-tenant',
          accessKey: 'AKIA_TRUNC',
          secretKey: 'SECRET_TRUNC',
          passphrase: 'TruncTestPassphrase!2026',
        );
        final session = S3NomiSession(config: cfg);
        addTearDown(() {
          mockServer.reset();
          session.dispose();
        });
        await session.warmVaultKey();
        final largeWireKey = session.encodeWireObjectKey(
          key: 'large_stream.bin',
          bucket: 'trunc-bucket',
        );
        mockServer.addFaultRule(
          S3MockFaultRule(
            method: 'GET',
            exactPath: '/trunc-bucket/$largeWireKey',
            truncateHalfBody: true,
            remainingUses: 1,
          ),
        );

        final plaintext = List<int>.generate(512, (i) => (i * 37 + 11) & 0xFF);
        final uploaded = await session.uploadObjectMode(
          key: 'large_stream.bin',
          rawBytes: plaintext,
          isSync: false,
        );
        expect(uploaded.key, equals('large_stream.bin'));

        mockServer.clearRecordedRequests();
        final downloaded = await session.downloadObjectToPayload(
          key: 'large_stream.bin',
        );
        addTearDown(downloaded.dispose);
        expect(downloaded.intoBytes(), equals(plaintext));

        final getAttempts = (await mockServer.getRecordedRequests())
            .where(
              (r) =>
                  r.method == 'GET' && r.path == '/trunc-bucket/$largeWireKey',
            )
            .length;
        expect(getAttempts, equals(2));
      });

      test('MockS3Server verifies real AWS SigV4 HMAC-SHA256 signatures and validateEndpoint/fromFile reject removed wasm RPC schemes', () async {
        for (final uri in [
          'wasm-ctl://reset',
          'wasm-ctl://timeout/on',
          'wasm-ctl://vfs/delete/test',
        ]) {
          expect(
            () => validateEndpoint(endpoint: uri),
            throwsA(isA<Object>()),
            reason: 'validateEndpoint must reject $uri',
          );
          expect(isEndpointSecure(endpoint: uri), isFalse);
        }
        expect(
          () => S3NomiPayload.fromFile(
            filePath: 'wasm-write:///tmp/test.bin?hex=4142',
          ),
          throwsA(isA<Object>()),
        );

        final badAkSession = S3NomiSession(
          config: mockServer.config(
            bucket: 'sigv4-verify-bucket',
            accessKey: 'AKIA_UNKNOWN_TEST_KEY_999',
            secretKey: 'wrong-secret-for-unknown-ak',
          ),
        );
        mockServer.reset();
        final unregisteredAkSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: 'sigv4-verify-bucket',
            accessKey: 'AKIA_UNREGISTERED_KEY',
            secretKey: 'SOME_SECRET_KEY',
            passphrase: 'TestVaultPassphrase!2026',
          ),
        );
        await expectLater(
          () => unregisteredAkSession.createFolder(folderPath: 'auth_check/'),
          throwsA(
            predicate((e) => e.toString().contains('InvalidAccessKeyId')),
          ),
        );

        final wrongSigSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: 'sigv4-verify-bucket',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'completely-different-secret-key-not-magic',
            passphrase: 'TestVaultPassphrase!2026',
          ),
        );
        await expectLater(
          () => wrongSigSession.createFolder(folderPath: 'auth_check/'),
          throwsA(
            predicate((e) => e.toString().contains('SignatureDoesNotMatch')),
          ),
        );

        final validSigSession = S3NomiSession(
          config: mockServer.config(bucket: 'sigv4-verify-bucket'),
        );
        expect(
          await validSigSession.createFolder(folderPath: 'auth_check/'),
          isTrue,
        );
        badAkSession.dispose();
        unregisteredAkSession.dispose();
        wrongSigSession.dispose();
        validSigSession.dispose();
      });

      test('Chunked v3 STREAM S3 Multipart Upload (> 8 MiB) and HTTP Range (If-Match / If-None-Match / 416) StreamingDownloadSession round-trip via S3MockEngine', () async {
        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'multipart-v3-bucket',
            tenant: 'mpu-dart-tenant',
            passphrase: 'MultipartDartVaultPass!2026',
          ),
        );
        addTearDown(session.dispose);
        await session.warmVaultKey();
        expect(session.hasCachedVaultKey(), isTrue);

        final tempDir = Directory.systemTemp.createTempSync('s3nomi_dart_mpu_');
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        const totalPlainLen = 9 * 1024 * 1024 + 123;
        final srcBytes = Uint8List(totalPlainLen);
        for (int i = 0; i < totalPlainLen; i++) {
          srcBytes[i] = ((i * 59) + 7) & 0xFF;
        }
        final srcFile = File('${tempDir.path}/large_9mib.bin')
          ..writeAsBytesSync(srcBytes);

        final uploaded = await session.uploadFileFromPathMode(
          key: 'archives/large_9mib.bin',
          filePath: srcFile.path,
          isSync: true,
        );
        expect(uploaded.key, equals('archives/large_9mib.bin'));
        expect(
          uploaded.sizeBytes,
          equals(BigInt.from(32 + totalPlainLen + 32)),
        );

        // 1. Streaming file download (.part + hard_link)
        final dstFile = File('${tempDir.path}/restored_9mib.bin');
        final savedPath = await session.downloadObjectToPath(
          key: 'archives/large_9mib.bin',
          targetPath: dstFile.path,
          overwrite: false,
        );
        expect(File(savedPath).readAsBytesSync(), equals(srcBytes));

        // 2. StreamingDownloadSession (Range + If-Match across 2 chunks — verifies Multipart ETag matches GET/HEAD ETag!)
        final dl = await session.beginStreamingDownload(
          key: 'archives/large_9mib.bin',
        );
        try {
          expect(dl.totalPlaintextBytes(), equals(BigInt.from(totalPlainLen)));
          expect(dl.totalChunks(), equals(2));
          final out = BytesBuilder(copy: false);
          while (true) {
            final chunk = await session.readNextStreamingDownloadChunk(
              download: dl,
            );
            if (chunk == null) break;
            out.add(chunk);
          }
          expect(out.takeBytes(), equals(srcBytes));
          expect(dl.blake3Hex().length, equals(64));
        } finally {
          dl.dispose();
        }

        // 3. Direct S3MockEngine HTTP conditional header checks (If-None-Match 304, If-Match 412, Range 416)
        final directMock = await S3MockHttpServer.bind(
          engine: S3MockEngine(verifySigV4: false)
            ..handleControlCommand('seed', <String, Object?>{
              'bucket': 'cond-bucket',
              'key': 'item.bin',
              'size': 16,
              'bytes': Uint8List.fromList(List<int>.generate(16, (i) => i)),
            }),
        );
        addTearDown(directMock.close);

        final httpClient = HttpClient();
        addTearDown(httpClient.close);

        final headReq = await httpClient.openUrl(
          'HEAD',
          Uri.parse('${directMock.endpoint}/cond-bucket/item.bin'),
        );
        final headResp = await headReq.close();
        await headResp.drain<void>();
        expect(headResp.statusCode, equals(200));
        final etag = headResp.headers.value('etag')!;
        expect(etag, isNotEmpty);

        final inmReq =
            await httpClient.getUrl(
                Uri.parse('${directMock.endpoint}/cond-bucket/item.bin'),
              )
              ..headers.set('If-None-Match', etag);
        final inmResp = await inmReq.close();
        await inmResp.drain<void>();
        expect(inmResp.statusCode, equals(304));

        final badImReq =
            await httpClient.getUrl(
                Uri.parse('${directMock.endpoint}/cond-bucket/item.bin'),
              )
              ..headers.set('If-Match', '"stale-etag"');
        final badImResp = await badImReq.close();
        await badImResp.drain<void>();
        expect(badImResp.statusCode, equals(412));

        final oorReq =
            await httpClient.getUrl(
                Uri.parse('${directMock.endpoint}/cond-bucket/item.bin'),
              )
              ..headers.set('Range', 'bytes=999-1024');
        final oorResp = await oorReq.close();
        await oorResp.drain<void>();
        expect(oorResp.statusCode, equals(416));
      });

      test('startWebTestServers fails fast with SocketException when a required port is occupied and cleans up earlier listeners', () async {
        final occupied = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
        );
        addTearDown(occupied.close);

        await expectLater(
          () => startWebTestServers(
            mockPort: 0,
            timeoutPort: occupied.port,
            fixturePort: 0,
            walkthroughPort: 0,
          ),
          throwsA(isA<SocketException>()),
        );
      });

      test('MockS3TimeoutServer post-recovery fast/sync uploads and S3MockEngine configure_engine + init_fixture preserve persistent buckets', () async {
        final timeoutServer = await MockS3TimeoutServer.start();
        addTearDown(timeoutServer.stop);

        // 1. Timeout mode rejects fast-mode PutObject with 400 RequestTimeout
        timeoutServer.setMode(timeout: true);
        final session1 = S3NomiSession(
          config: ConnectionConfig(
            endpoint: timeoutServer.endpoint,
            tenant: 'driver-tenant',
            bucket: 'driver-bucket',
            accessKey: 'AKIA_UNREGISTERED_TIMEOUT_TEST',
            secretKey: 'SECRET_UNREGISTERED_TIMEOUT_TEST',
            passphrase: 'MasterVaultPassphrase!2026',
          ),
        );
        addTearDown(session1.dispose);
        await expectLater(
          () => session1.uploadObject(
            key: 'no-std-http/Cargo.toml',
            rawBytes: utf8.encode('[package]\nname = "no-std-http"\n'),
          ),
          throwsA(predicate((e) => e.toString().contains('RequestTimeout'))),
        );

        // 2. Switching to normal mode succeeds in default Fast Mode with canonical self_encryption DataMap JSON
        timeoutServer.setMode(timeout: false);
        final recoveredMeta = await session1.uploadObject(
          key: 'no-std-http/Cargo.toml',
          rawBytes: utf8.encode('[package]\nname = "no-std-http"\n'),
        );
        expect(recoveredMeta.dataMap, startsWith('autonomi://{'));
        final recoveredDm = jsonDecode(
          recoveredMeta.dataMap.substring('autonomi://'.length),
        ) as Map<String, dynamic>;
        expect(
          (recoveredDm['chunk_identifiers'] as List<dynamic>).length,
          greaterThanOrEqualTo(3),
        );

        // 3. Sync mode spools under timeout and resolves via manifest when normal mode resumes
        timeoutServer.setMode(timeout: true);
        session1.setFastMode(enabled: false);
        final spooledMeta = await session1.uploadObject(
          key: 'no-std-http/src/lib.rs',
          rawBytes: utf8.encode('//! core\n'),
        );
        expect(spooledMeta.dataMap, equals('spooled'));
        timeoutServer.setMode(timeout: false);
        final updates = await session1.fetchPendingDatamaps();
        expect(updates, isNotEmpty);
        expect(
          session1.applyDatamapUpdates(updates: updates),
          greaterThanOrEqualTo(BigInt.one),
        );
        final resolvedDmUri = session1
            .listObjects()
            .firstWhere((o) => o.key == 'no-std-http/src/lib.rs')
            .dataMap;
        expect(resolvedDmUri, startsWith('autonomi://{'));
        final resolvedDm = jsonDecode(
          resolvedDmUri.substring('autonomi://'.length),
        ) as Map<String, dynamic>;
        expect(
          (resolvedDm['chunk_identifiers'] as List<dynamic>).length,
          greaterThanOrEqualTo(3),
        );

        // 4. Engine control commands: init_fixture & configure_engine preserve persistentBuckets across reset()
        final engine = S3MockEngine();
        engine.handleControlCommand('init_fixture', const <String, Object?>{
          'bucket': 'custom-fixture-bucket',
          'tenant': 'custom-fixture-tenant',
        });
        expect(
          engine.buckets.keys,
          containsAll(<String>['b.test', 'b_test', 'custom-fixture-bucket']),
        );
        expect(engine.knownTenants, contains('custom-fixture-tenant'));

        engine.handleControlCommand('configure_engine', const <String, Object?>{
          'initialPersistentBuckets': <String>['shell-bucket'],
          'verifySigV4': false,
          'autoCommitSpooledOnManifest': true,
        });
        engine.reset();
        expect(engine.persistentBuckets, contains('shell-bucket'));
        expect(engine.buckets.containsKey('shell-bucket'), isTrue);
        expect(engine.verifySigV4, isFalse);
        expect(engine.autoCommitSpooledOnManifest, isTrue);
      });

      test('cleanupStaleMultipartUploads aborts stale orphans while preserving young and active uploads, and prepareActiveMultipartAbortRequests omits Fetch-forbidden headers', () async {
        final cfg = mockServer.config(
          bucket: 'mpu-cleanup-bucket',
          tenant: 'test-tenant',
          accessKey: 'AKIA_MPU_CLEANUP',
          secretKey: 'SECRET_MPU_CLEANUP',
          passphrase: 'MpuCleanupPassphrase!2026',
        );
        final session = S3NomiSession(config: cfg);
        addTearDown(session.dispose);

        final now = DateTime.now().toUtc();
        final staleIso = now
            .subtract(const Duration(hours: 48))
            .toIso8601String();
        final recentIso = now
            .subtract(const Duration(hours: 1))
            .toIso8601String();

        mockServer.seedMultipartUpload(
          bucket: 'mpu-cleanup-bucket',
          key: 'stale-orphan.bin',
          uploadId: 'uid-stale-orphan',
          initiatedIso8601: staleIso,
        );
        mockServer.seedMultipartUpload(
          bucket: 'mpu-cleanup-bucket',
          key: 'young-orphan.bin',
          uploadId: 'uid-young-orphan',
          initiatedIso8601: recentIso,
        );

        // Start an active streaming multipart upload (> 8 MiB)
        final activeUpload = await session.beginStreamingUpload(
          key: 'active-in-flight.bin',
          totalPlaintextBytes: BigInt.from(10 * 1024 * 1024),
          isSync: false,
        );

        final activeWireKey = session.encodeWireObjectKey(
          key: 'active-in-flight.bin',
          bucket: 'mpu-cleanup-bucket',
        );

        // Verify prepareActiveMultipartAbortRequests returns signed DELETE without host/content-length or secretKey
        final prepared = session.prepareActiveMultipartAbortRequests();
        expect(prepared.length, equals(1));
        expect(prepared.first.url, startsWith(mockServer.endpoint));
        expect(
          prepared.first.url,
          contains('/mpu-cleanup-bucket/$activeWireKey?uploadId='),
        );
        expect(prepared.first.url, isNot(contains(cfg.secretKey)));
        for (final (k, v) in prepared.first.headers) {
          expect(k.toLowerCase(), isNot(equals('host')));
          expect(k.toLowerCase(), isNot(equals('content-length')));
          expect(v, isNot(contains(cfg.secretKey)));
        }
        expect(
          prepared.first.headers.any(
            (h) => h.$1.toLowerCase() == 'authorization',
          ),
          isTrue,
        );

        // Cleanup should abort only the 48h-old stale orphan, keeping young and active uploads
        final summary = await session.cleanupStaleMultipartUploads();
        expect(summary.listedCount, equals(BigInt.from(3)));
        expect(summary.abortedCount, equals(BigInt.one));
        expect(summary.skippedActiveCount, equals(BigInt.one));
        expect(summary.skippedRecentCount, equals(BigInt.one));
        expect(summary.failedCount, equals(BigInt.zero));

        final remaining = await mockServer.getActiveMultipartUploads(
          bucket: 'mpu-cleanup-bucket',
        );
        final remainingIds = remaining
            .map((u) => u['uploadId'] as String)
            .toSet();
        expect(remainingIds, isNot(contains('uid-stale-orphan')));
        expect(remainingIds, contains('uid-young-orphan'));
        expect(remainingIds.length, equals(2));

        await session.abortStreamingUpload(upload: activeUpload);
        expect(session.prepareActiveMultipartAbortRequests(), isEmpty);

        // 501 NotImplemented on GET /{bucket}?uploads= degrades gracefully
        mockServer.addFaultRule(
          S3MockFaultRule(
            method: 'GET',
            exactPath: '/mpu-cleanup-bucket',
            statusCode: 501,
            s3ErrorCode: 'NotImplemented',
            remainingUses: 1,
          ),
        );
        final fallbackSummary = await session.cleanupStaleMultipartUploads();
        expect(fallbackSummary.listedCount, equals(BigInt.zero));
        expect(fallbackSummary.abortedCount, equals(BigInt.zero));

        final unloadDisposer = registerWebUnloadCancelHook(session);
        unloadDisposer();
        unloadDisposer();
      });
    },
  );
}
