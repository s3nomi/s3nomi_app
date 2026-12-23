import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';

import 'support/s3_mock_server.dart';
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

  group('S3NomiPayload RustAutoOpaque & v3 Crypto Tests', () {
    test('low entropy plaintext fails s3nomi validation', () {
      final plaintext = Uint8List(2048)..fillRange(0, 2048, 65);
      final payload = S3NomiPayload(data: plaintext);
      addTearDown(payload.dispose);

      expect(payload.len(), BigInt.from(2048));
      expect(payload.isEmpty(), isFalse);

      final entropy = payload.computeEntropy();
      expect(entropy, equals(0.0));

      final isValid = payload.isEntropyValid();
      expect(isValid, isFalse);
    });

    test('random bytes satisfy s3nomi entropy >= 7.9', () {
      final payload = S3NomiPayload.randomBytes(len: BigInt.from(4096));
      addTearDown(payload.dispose);

      expect(payload.len(), BigInt.from(4096));
      final entropy = payload.computeEntropy();
      expect(entropy, greaterThanOrEqualTo(7.9));

      final isValid = payload.isEntropyValid();
      expect(isValid, isTrue);
    });

    test(
      'ChaCha20-Poly1305 encryption boosts entropy and decrypts accurately',
      () {
        final raw = Uint8List.fromList(List.filled(4096, 42));
        final payload = S3NomiPayload(data: raw);
        addTearDown(payload.dispose);

        expect(payload.isEntropyValid(), isFalse);

        final key = U8Array32(Uint8List(32)..fillRange(0, 32, 0x11));
        final nonce = U8Array12(Uint8List(12)..fillRange(0, 12, 0x22));

        payload.encryptChacha20(key: key, nonce: nonce);

        expect(payload.isEntropyValid(), isTrue);
        final encryptedEntropy = payload.computeEntropy();
        expect(encryptedEntropy, greaterThanOrEqualTo(7.9));

        payload.decryptChacha20(key: key, nonce: nonce);

        final decryptedBytes = payload.intoBytes();
        expect(decryptedBytes, equals(raw));
      },
    );

    test('opaque chunk slicing creates sub-payloads without memory copies', () {
      final data = Uint8List.fromList(List.generate(100, (i) => i));
      final payload = S3NomiPayload(data: data);
      addTearDown(payload.dispose);

      final chunk1 = payload.sliceChunk(
        offset: BigInt.from(0),
        length: BigInt.from(50),
      );
      addTearDown(chunk1.dispose);
      expect(chunk1.len(), BigInt.from(50));

      final chunk2 = payload.sliceChunk(
        offset: BigInt.from(50),
        length: BigInt.from(50),
      );
      addTearDown(chunk2.dispose);
      expect(chunk2.len(), BigInt.from(50));

      final chunk1Bytes = chunk1.intoBytes();
      expect(chunk1Bytes, equals(data.sublist(0, 50)));

      final chunk2Bytes = chunk2.intoBytes();
      expect(chunk2Bytes, equals(data.sublist(50, 100)));
    });

    test('BLAKE3 digest verification', () {
      final hello = Uint8List.fromList('hello world'.codeUnits);
      final payload = S3NomiPayload(data: hello);
      addTearDown(payload.dispose);

      final digest = payload.blake3Digest();
      expect(
        digest,
        equals(
          'd74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24',
        ),
      );
    });

    test('Passphrase encryption with fresh CSPRNG nonce and tenant-salted Argon2id KDF roundtrip', () async {
      final raw = Uint8List.fromList(List.filled(4096, 88));
      final payload = S3NomiPayload(data: raw);
      addTearDown(payload.dispose);
      const passphrase = 'UltraSecureVaultPassphrase!2026';
      const tenant = 'test-tenant';

      final key1 = await S3NomiPayload.deriveKeyFromPassphrase(
        passphrase: passphrase,
        tenantId: tenant,
      );
      final key2 = await S3NomiPayload.deriveKeyFromPassphrase(
        passphrase: passphrase,
        tenantId: tenant,
      );
      final keyOtherTenant = await S3NomiPayload.deriveKeyFromPassphrase(
        passphrase: passphrase,
        tenantId: 'other-tenant',
      );
      expect(key1, equals(key2));
      expect(key1, isNot(equals(keyOtherTenant)));

      final nonce1 = S3NomiPayload.generateNonce();
      final nonce2 = S3NomiPayload.generateNonce();
      expect(nonce1, isNot(equals(nonce2)));

      final nonce = await payload.encryptWithPassphrase(
        passphrase: passphrase,
        tenantId: tenant,
      );
      expect(payload.isEntropyValid(), isTrue);
      expect(payload.computeEntropy(), greaterThanOrEqualTo(7.9));

      await payload.decryptWithPassphrase(
        passphrase: passphrase,
        tenantId: tenant,
        nonce: nonce,
      );
      expect(payload.intoBytes(), equals(raw));
    });

    test('Zero-Copy: S3NomiPayload.fromFile loads directly in Rust without Dart byte copies', () {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_zero_copy_dart_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });
      final file = File('${tempDir.path}/test_zero_copy.bin');
      final data = Uint8List.fromList(List.generate(2048, (i) => i % 256));
      file.writeAsBytesSync(data);

      final payload = S3NomiPayload.fromFile(filePath: file.path);
      addTearDown(payload.dispose);
      expect(payload.len(), BigInt.from(2048));
      expect(payload.isEmpty(), isFalse);
      expect(payload.intoBytes(), equals(data));
    });

    test('Zero-Copy: S3NomiSession uploadPayload and uploadFileFromPath operate via opaque handles', () async {
      final baseCfg = mockServer.config(
        bucket: 'zero-copy-bucket',
        passphrase: 'ZeroCopyVaultPass!2026',
      );
      final session = S3NomiSession(config: baseCfg);
      addTearDown(session.dispose);

      final d = ConnectionConfig.defaultConfig();
      final unconfiguredSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: d.endpoint,
          tenant: 'unconfigured-tenant',
          bucket: d.bucket,
          accessKey: d.accessKey,
          secretKey: d.secretKey,
          passphrase: 'UnconfiguredVaultPass!2026',
        ),
      );
      addTearDown(unconfiguredSession.dispose);
      final rejectedPayload = S3NomiPayload(data: Uint8List(0));
      addTearDown(rejectedPayload.dispose);
      await expectLater(
        () => unconfiguredSession.uploadPayload(
          key: 'rejected.bin',
          payload: rejectedPayload,
        ),
        throwsA(
          predicate(
            (e) => e.toString().contains('Not connected to an s3nomi gateway'),
          ),
        ),
      );
      await expectLater(
        () => unconfiguredSession.createFolder(folderPath: 'rejected/'),
        throwsA(
          predicate(
            (e) => e.toString().contains('Not connected to an s3nomi gateway'),
          ),
        ),
      );
      unconfiguredSession.addObject(
        item: ObjectMetadata(
          key: 'rejected.bin',
          sizeBytes: BigInt.from(28),
          lastModifiedEpochMs: 1000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(28),
        ),
      );
      await expectLater(
        () => unconfiguredSession.removeObject(key: 'rejected.bin'),
        throwsA(
          predicate(
            (e) => e.toString().contains('Not connected to an s3nomi gateway'),
          ),
        ),
      );
      await expectLater(
        () => unconfiguredSession.deleteFolder(folderPrefix: 'rejected/'),
        throwsA(
          predicate(
            (e) => e.toString().contains('Not connected to an s3nomi gateway'),
          ),
        ),
      );
      await expectLater(
        () => unconfiguredSession.deleteBucket(name: 'rejected-bucket'),
        throwsA(
          predicate(
            (e) => e.toString().contains('Not connected to an s3nomi gateway'),
          ),
        ),
      );

      expect(await session.addBucket(name: 'async-worker-bucket'), isTrue);
      expect(session.currentBucket(), equals('async-worker-bucket'));
      expect(await session.createFolder(folderPath: 'async_dir/'), isTrue);
      final nestedPayload = S3NomiPayload(
        data: Uint8List.fromList([1, 2, 3, 4]),
      );
      addTearDown(nestedPayload.dispose);
      final folderMeta = await session.uploadPayload(
        key: 'async_dir/nested.bin',
        payload: nestedPayload,
      );
      expect(folderMeta.key, equals('async_dir/nested.bin'));
      final standalonePayload = S3NomiPayload(
        data: Uint8List.fromList([5, 6, 7, 8]),
      );
      addTearDown(standalonePayload.dispose);
      final standaloneMeta = await session.uploadPayload(
        key: 'standalone.bin',
        payload: standalonePayload,
      );
      expect(standaloneMeta.key, equals('standalone.bin'));
      final standaloneIdx = session.listObjects().indexWhere(
        (o) => o.key == 'standalone.bin',
      );
      expect(standaloneIdx, greaterThanOrEqualTo(0));
      expect(await session.removeObject(key: 'standalone.bin'), isTrue);
      expect(
        session.listObjects().any((o) => o.key == 'standalone.bin'),
        isFalse,
      );
      final removedFromFolder = await session.deleteFolder(
        folderPrefix: 'async_dir/',
      );
      expect(removedFromFolder, equals(BigInt.from(2)));
      expect(session.listObjects(), isEmpty);
      expect(await session.deleteBucket(name: 'async-worker-bucket'), isTrue);
      expect(session.currentBucket(), equals(baseCfg.bucket));

      final raw = Uint8List.fromList(List.filled(1024, 77));
      final payload = S3NomiPayload(data: raw);
      addTearDown(payload.dispose);
      final meta1 = await session.uploadPayload(
        key: 'opaque_payload.bin',
        payload: payload,
      );
      expect(meta1.key, equals('opaque_payload.bin'));
      expect(meta1.sizeBytes, BigInt.from(1024 + 48));

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_upload_file_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });
      final file = File('${tempDir.path}/source.bin');
      file.writeAsBytesSync(Uint8List.fromList(List.filled(512, 99)));

      final meta2 = await session.uploadFileFromPath(
        key: 'direct_disk.bin',
        filePath: file.path,
      );
      expect(meta2.key, equals('direct_disk.bin'));
      expect(meta2.sizeBytes, BigInt.from(512 + 48));

      final meta3 = await session.uploadFileFromPathMode(
        key: 'disk_sync.bin',
        filePath: file.path,
        isSync: true,
      );
      expect(meta3.key, equals('disk_sync.bin'));

      final meta4 = await session.uploadPayloadMode(
        key: 'payload_sync.bin',
        payload: payload,
        isSync: true,
      );
      expect(meta4.key, equals('payload_sync.bin'));

      final emptyFile = File('${tempDir.path}/empty_zero.txt');
      emptyFile.writeAsBytesSync(const []);
      final emptyPayload = S3NomiPayload.fromFile(filePath: emptyFile.path);
      addTearDown(emptyPayload.dispose);
      expect(emptyPayload.isEmpty(), isTrue);
      expect(emptyPayload.isEntropyValid(), isFalse);
      await emptyPayload.encryptEnvelope(
        passphrase: 'TestVaultPass!2026',
        tenantId: 'test-tenant',
      );
      expect(emptyPayload.len(), BigInt.from(48));
      expect(emptyPayload.isEntropyValid(), isTrue);

      final metaEmpty = await session.uploadFileFromPath(
        key: 'empty_zero.txt',
        filePath: emptyFile.path,
      );
      expect(metaEmpty.key, equals('empty_zero.txt'));
      expect(metaEmpty.sizeBytes, BigInt.from(48));
      expect(
        metaEmpty.dataMap.startsWith('autonomi://folder-marker/'),
        isFalse,
      );

      final emptySyncPayload = S3NomiPayload(data: Uint8List(0));
      addTearDown(emptySyncPayload.dispose);
      final metaEmptyPayloadSync = await session.uploadPayloadMode(
        key: 'empty_sync.txt',
        payload: emptySyncPayload,
        isSync: true,
      );
      expect(metaEmptyPayloadSync.key, equals('empty_sync.txt'));
      expect(metaEmptyPayloadSync.sizeBytes, BigInt.from(48));
      expect(
        metaEmptyPayloadSync.dataMap.startsWith('autonomi://folder-marker/'),
        isFalse,
      );

      final metaEmptyFileSync = await session.uploadFileFromPathMode(
        key: 'empty_file_sync.txt',
        filePath: emptyFile.path,
        isSync: true,
      );
      expect(metaEmptyFileSync.key, equals('empty_file_sync.txt'));
      expect(metaEmptyFileSync.sizeBytes, BigInt.from(48));
      expect(
        metaEmptyFileSync.dataMap.startsWith('autonomi://folder-marker/'),
        isFalse,
      );
    });

    test('uploadPayloadMode and uploadFileFromPathMode transmit genuine encrypted payload bytes and roundtrip', () async {
      final cfg = mockServer.config(
        bucket: 'roundtrip-bucket',
        accessKey: 'AKIA_TEST',
        secretKey: 'SECRET_TEST',
        passphrase: 'RealPayloadRoundtripPass!2026',
      );
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      mockServer.clearRecordedRequests();

      final expectedPayloadBytes = Uint8List.fromList(
        List<int>.generate(384, (i) => (i * 37 + 13) & 0xFF),
      );
      final payload = S3NomiPayload(data: expectedPayloadBytes);
      addTearDown(payload.dispose);
      final metaPayload = await session.uploadPayloadMode(
        key: 'genuine_payload.bin',
        payload: payload,
        isSync: true,
      );
      expect(metaPayload.key, equals('genuine_payload.bin'));
      expect(
        metaPayload.sizeBytes,
        equals(BigInt.from(expectedPayloadBytes.length + 48)),
      );
      expect(metaPayload.dataMap, startsWith('autonomi://'));
      expect(
        await mockServer.getStoredObjectBytes(
          'roundtrip-bucket',
          'genuine_payload.bin',
        ),
        isNull,
      );
      final storedPayload = await mockServer.getStoredObjectBytes(
        'roundtrip-bucket',
        session.encodeWireObjectKey(
          key: 'genuine_payload.bin',
          bucket: 'roundtrip-bucket',
        ),
      );
      expect(storedPayload?.length, equals(expectedPayloadBytes.length + 48));

      final downloadedPayload = await session.downloadObjectToPayload(
        key: 'genuine_payload.bin',
      );
      addTearDown(downloadedPayload.dispose);
      expect(downloadedPayload.intoBytes(), equals(expectedPayloadBytes));

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_genuine_file_mode_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });
      final srcFile = File('${tempDir.path}/input.bin');
      final dstFile = File('${tempDir.path}/output.bin');
      final expectedFileBytes = Uint8List.fromList(
        List<int>.generate(640, (i) => (255 - (i % 251)) & 0xFF),
      );
      srcFile.writeAsBytesSync(expectedFileBytes);

      final metaFile = await session.uploadFileFromPathMode(
        key: 'genuine_file.bin',
        filePath: srcFile.path,
        isSync: false,
      );
      expect(metaFile.key, equals('genuine_file.bin'));
      expect(
        metaFile.sizeBytes,
        equals(BigInt.from(expectedFileBytes.length + 48)),
      );
      expect(metaFile.dataMap, equals('spooled'));

      final payloadWireKey = session.encodeWireObjectKey(
        key: 'genuine_payload.bin',
        bucket: 'roundtrip-bucket',
      );
      final fileWireKey = session.encodeWireObjectKey(
        key: 'genuine_file.bin',
        bucket: 'roundtrip-bucket',
      );
      final recorded = await mockServer.getRecordedRequests();
      final syncPut = recorded.firstWhere(
        (r) =>
            r.method == 'PUT' && r.path == '/roundtrip-bucket/$payloadWireKey',
      );
      final fastPut = recorded.firstWhere(
        (r) => r.method == 'PUT' && r.path == '/roundtrip-bucket/$fileWireKey',
      );
      expect(syncPut.headers['x-s3nomi-sync'], equals('true'));
      expect(fastPut.headers['x-s3nomi-sync'], isNull);

      final savedPath = await session.downloadObjectToPath(
        key: 'genuine_file.bin',
        targetPath: dstFile.path,
        overwrite: true,
      );
      expect(File(savedPath).readAsBytesSync(), equals(expectedFileBytes));
    });

    test('1..35 byte encrypted envelopes pass entropy validation while 70..500 byte unencrypted ASCII plaintexts are rejected', () async {
      final smallKey = await S3NomiPayload.deriveKeyFromPassphrase(
        passphrase: 'SmallEnvelopePass!2026',
        tenantId: 'test-tenant',
      );
      for (final ptLen in [1, 5, 12, 24, 35]) {
        final pt = Uint8List.fromList(
          List.generate(ptLen, (i) => 97 + (i % 26)),
        );
        final payload = S3NomiPayload(data: pt);
        addTearDown(payload.dispose);
        expect(payload.isEntropyValid(), isFalse);

        payload.encryptEnvelopeWithKey(key: smallKey);
        expect(payload.len(), BigInt.from(ptLen + 48));
        expect(payload.len().toInt(), inInclusiveRange(49, 83));
        final entropy = payload.computeEntropy();
        expect(entropy, greaterThan(0.0));
        expect(entropy, lessThan(7.9));
        expect(payload.isEntropyValid(), isTrue);
      }

      const sentence =
          'The quick brown fox jumps over 13 lazy dogs! Confidential s3nomi record #2026-ALPHA.\n';
      for (final len in [70, 120, 255, 300, 500]) {
        final repeated = (sentence * ((len ~/ sentence.length) + 2)).substring(
          0,
          len,
        );
        final asciiPayload = S3NomiPayload(
          data: Uint8List.fromList(repeated.codeUnits),
        );
        addTearDown(asciiPayload.dispose);
        final entropy = asciiPayload.computeEntropy();
        expect(entropy, greaterThanOrEqualTo(4.2));
        expect(entropy, lessThan(6.0));
        expect(asciiPayload.isEntropyValid(), isFalse);
      }

      final highEntropyTail = List<int>.generate(1024, (i) => i & 0xFF);
      final pdfPayload = S3NomiPayload(
        data: Uint8List.fromList([
          ...('%PDF-1.7\n'.codeUnits),
          ...highEntropyTail,
        ]),
      );
      addTearDown(pdfPayload.dispose);
      expect(pdfPayload.isEntropyValid(), isFalse);
      await pdfPayload.encryptEnvelope(
        passphrase: 'PdfVaultPass!2026',
        tenantId: 'test-tenant',
      );
      expect(pdfPayload.isEntropyValid(), isTrue);
    });

    test('Empty or whitespace-only passphrases and tenants are rejected without falling back to a hardcoded default', () async {
      final p = S3NomiPayload(
        data: Uint8List.fromList('confidential'.codeUnits),
      );
      addTearDown(p.dispose);
      final dummyNonce = U8Array12(Uint8List(12)..fillRange(0, 12, 1));
      for (final blank in ['', '   ']) {
        await expectLater(
          () => p.encryptEnvelope(passphrase: blank, tenantId: 'test-tenant'),
          throwsA(
            predicate(
              (e) => e.toString().contains(
                'Vault passphrase is required for zero-knowledge encryption/decryption',
              ),
            ),
          ),
        );
        await expectLater(
          () =>
              p.encryptEnvelope(passphrase: 'ValidPass!2026', tenantId: blank),
          throwsA(
            predicate(
              (e) => e.toString().contains(
                'Tenant ID is required for domain-separated Argon2id key derivation',
              ),
            ),
          ),
        );
        await expectLater(
          () => p.decryptEnvelope(passphrase: blank, tenantId: 'test-tenant'),
          throwsA(
            predicate(
              (e) => e.toString().contains(
                'Vault passphrase is required for zero-knowledge encryption/decryption',
              ),
            ),
          ),
        );
        await expectLater(
          () => p.encryptWithPassphrase(
            passphrase: blank,
            tenantId: 'test-tenant',
          ),
          throwsA(
            predicate(
              (e) => e.toString().contains(
                'Vault passphrase is required for zero-knowledge encryption/decryption',
              ),
            ),
          ),
        );
        await expectLater(
          () => p.decryptWithPassphrase(
            passphrase: blank,
            tenantId: 'test-tenant',
            nonce: dummyNonce,
          ),
          throwsA(
            predicate(
              (e) => e.toString().contains(
                'Vault passphrase is required for zero-knowledge encryption/decryption',
              ),
            ),
          ),
        );
      }

      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);
      expect(
        () => session.uploadPayload(key: 'secret.bin', payload: p),
        throwsA(
          predicate(
            (e) => e.toString().contains(
              'Vault passphrase is required for zero-knowledge encryption/decryption',
            ),
          ),
        ),
      );
      expect(
        () => session.uploadObject(key: 'secret.bin', rawBytes: [1, 2, 3]),
        throwsA(
          predicate(
            (e) => e.toString().contains(
              'Vault passphrase is required for zero-knowledge encryption/decryption',
            ),
          ),
        ),
      );
    });

    test('Pre-derived 32-byte key APIs encrypt and decrypt without exposing cleartext passphrase', () async {
      final parentCfg = ConnectionConfig(
        endpoint: mockServer.endpoint,
        tenant: 'test-tenant',
        bucket: 'test-bucket',
        accessKey: 'AKIA_TEST',
        secretKey: 'SECRET_TEST',
        passphrase: 'SessionVaultMasterKey!2026',
      );
      final parentSession = S3NomiSession(config: parentCfg);
      addTearDown(parentSession.dispose);
      expect(parentSession.hasVaultKey(), isTrue);

      final derivedKey = parentSession.deriveVaultKey();
      expect(derivedKey.length, equals(32));

      final plaintext = Uint8List.fromList(
        'Confidential zero-knowledge payload bytes'.codeUnits,
      );
      final payload = S3NomiPayload(data: plaintext);
      addTearDown(payload.dispose);
      parentSession.encryptPayloadEnvelope(payload: payload);
      expect(payload.isEntropyValid(), isTrue);
      expect(payload.len().toInt(), equals(plaintext.length + 48));

      payload.decryptEnvelopeWithKey(key: derivedKey);
      expect(payload.intoBytes(), equals(plaintext));

      final payload2 = S3NomiPayload(data: plaintext);
      addTearDown(payload2.dispose);
      payload2.encryptEnvelopeWithKey(key: derivedKey);
      expect(payload2.isEntropyValid(), isTrue);
      await payload2.decryptEnvelope(
        passphrase: 'SessionVaultMasterKey!2026',
        tenantId: 'test-tenant',
      );
      expect(payload2.intoBytes(), equals(plaintext));

      final workerCfg = ConnectionConfig(
        endpoint: mockServer.endpoint,
        tenant: 'test-tenant',
        bucket: 'test-bucket',
        accessKey: 'AKIA_TEST',
        secretKey: 'SECRET_TEST',
        passphrase: '',
      );
      final workerSession = S3NomiSession.withDerivedKey(
        config: workerCfg,
        derivedKey: derivedKey,
      );
      addTearDown(workerSession.dispose);
      expect(workerSession.hasVaultKey(), isTrue);
      expect(workerSession.getConfig().passphrase, isEmpty);

      final workerPayload = S3NomiPayload(data: plaintext);
      addTearDown(workerPayload.dispose);
      workerSession.encryptPayloadEnvelope(payload: workerPayload);
      expect(workerPayload.isEntropyValid(), isTrue);
    });

    test('v3 STREAM envelope encryption prepends authenticated 32-byte header (48-byte overhead) and rejects legacy v1/v2 envelopes', () async {
      const passphrase = 'Argon2idRandomSaltPassphrase!2026';
      const tenant = 'tenant-v3-envelope';
      final plaintext = Uint8List.fromList(
        'Identical plaintext encrypted twice with same passphrase'.codeUnits,
      );

      final p1 = S3NomiPayload(data: plaintext);
      addTearDown(p1.dispose);
      await p1.encryptEnvelope(passphrase: passphrase, tenantId: tenant);
      final env1 = p1.intoBytes();

      final p2 = S3NomiPayload(data: plaintext);
      addTearDown(p2.dispose);
      await p2.encryptEnvelope(passphrase: passphrase, tenantId: tenant);
      final env2 = p2.intoBytes();

      expect(env1.length, equals(plaintext.length + 48));
      expect(env2.length, equals(plaintext.length + 48));
      expect(env1.sublist(0, 4), equals([0x53, 0x33, 0x4E, 0x03]));

      final salt1 = env1.sublist(8, 24);
      final baseNonce1 = env1.sublist(24, 32);
      final ct1 = env1.sublist(32);

      final salt2 = env2.sublist(8, 24);
      final baseNonce2 = env2.sublist(24, 32);
      final ct2 = env2.sublist(32);

      expect(
        salt1,
        isNot(equals(salt2)),
        reason: 'Each envelope must use a fresh 16-byte CSPRNG salt',
      );
      expect(
        baseNonce1,
        isNot(equals(baseNonce2)),
        reason: 'Each envelope must use a fresh 8-byte CSPRNG base nonce',
      );
      expect(ct1, isNot(equals(ct2)));

      final swappedSaltEnvelope = Uint8List.fromList([
        ...env1.sublist(0, 8),
        ...salt2,
        ...baseNonce1,
        ...ct1,
      ]);
      final swappedPayload = S3NomiPayload(data: swappedSaltEnvelope);
      addTearDown(swappedPayload.dispose);
      await expectLater(
        () => swappedPayload.decryptEnvelope(
          passphrase: passphrase,
          tenantId: tenant,
        ),
        throwsA(predicate((e) => e.toString().contains('Decryption failure'))),
      );
      expect(swappedPayload.intoBytes(), equals(swappedSaltEnvelope));

      final dec1 = S3NomiPayload(data: env1);
      addTearDown(dec1.dispose);
      await dec1.decryptEnvelope(passphrase: passphrase, tenantId: tenant);
      final dec2 = S3NomiPayload(data: env2);
      addTearDown(dec2.dispose);
      await dec2.decryptEnvelope(passphrase: passphrase, tenantId: tenant);
      expect(dec1.intoBytes(), equals(plaintext));
      expect(dec2.intoBytes(), equals(plaintext));

      for (final invalidLen in [0, 12, 28, 44, 47]) {
        final legacyShort = S3NomiPayload(data: Uint8List(invalidLen));
        addTearDown(legacyShort.dispose);
        await expectLater(
          () => legacyShort.decryptEnvelope(
            passphrase: passphrase,
            tenantId: tenant,
          ),
          throwsA(
            predicate(
              (e) => e.toString().contains(
                'Payload too short for ChaCha20-Poly1305 v3 envelope',
              ),
            ),
          ),
        );
      }
    });

    test('Single-allocation in-place envelope encryption and Bytes upload pipeline preserves borrowed handles and avoids double encryption', () async {
      const passphrase = 'SingleAllocPipelinePass!2026';
      final session = S3NomiSession(
        config: mockServer.config(
          bucket: 'single-alloc-bucket',
          accessKey: 'AKIA_TEST',
          secretKey: 'SECRET_TEST',
          passphrase: passphrase,
        ),
      );
      addTearDown(session.dispose);

      final plaintext = Uint8List.fromList(
        List<int>.generate(65536, (i) => (i * 73 + 19) & 0xFF),
      );
      final borrowed = S3NomiPayload(data: plaintext);
      addTearDown(borrowed.dispose);
      final originalHash = borrowed.blake3Digest();

      final m1 = await session.uploadPayloadMode(
        key: 'borrowed_1.bin',
        payload: borrowed,
        isSync: false,
      );
      final m2 = await session.uploadPayloadMode(
        key: 'borrowed_2.bin',
        payload: borrowed,
        isSync: true,
      );
      expect(borrowed.len(), equals(BigInt.from(plaintext.length)));
      expect(borrowed.blake3Digest(), equals(originalHash));
      expect(m1.sizeBytes, equals(BigInt.from(plaintext.length + 48)));
      expect(m2.sizeBytes, equals(BigInt.from(plaintext.length + 48)));

      final stored1 = await mockServer.getStoredObjectBytes(
        'single-alloc-bucket',
        session.encodeWireObjectKey(
          key: 'borrowed_1.bin',
          bucket: 'single-alloc-bucket',
        ),
      );
      final stored2 = await mockServer.getStoredObjectBytes(
        'single-alloc-bucket',
        session.encodeWireObjectKey(
          key: 'borrowed_2.bin',
          bucket: 'single-alloc-bucket',
        ),
      );
      expect(stored1!.length, equals(plaintext.length + 48));
      expect(stored2!.length, equals(plaintext.length + 48));
      expect(stored1, isNot(equals(stored2)));

      final preEncrypted = S3NomiPayload(data: plaintext);
      addTearDown(preEncrypted.dispose);
      session.encryptPayloadEnvelope(payload: preEncrypted);
      expect(preEncrypted.len(), equals(BigInt.from(plaintext.length + 48)));
      final mPre = await session.uploadPayloadMode(
        key: 'pre_encrypted.bin',
        payload: preEncrypted,
        isSync: false,
      );
      expect(mPre.sizeBytes, equals(BigInt.from(plaintext.length + 48)));
      final storedPre = await mockServer.getStoredObjectBytes(
        'single-alloc-bucket',
        session.encodeWireObjectKey(
          key: 'pre_encrypted.bin',
          bucket: 'single-alloc-bucket',
        ),
      );
      expect(storedPre!.length, equals(plaintext.length + 48));

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_single_alloc_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });
      final diskFile = File('${tempDir.path}/large_chunk.bin');
      diskFile.writeAsBytesSync(plaintext);

      final mDisk = await session.uploadFileFromPathMode(
        key: 'disk_in_place.bin',
        filePath: diskFile.path,
        isSync: false,
      );
      expect(mDisk.sizeBytes, equals(BigInt.from(plaintext.length + 48)));
      final storedDisk = await mockServer.getStoredObjectBytes(
        'single-alloc-bucket',
        session.encodeWireObjectKey(
          key: 'disk_in_place.bin',
          bucket: 'single-alloc-bucket',
        ),
      );
      expect(storedDisk!.length, equals(plaintext.length + 48));

      for (final key in [
        'borrowed_1.bin',
        'borrowed_2.bin',
        'pre_encrypted.bin',
        'disk_in_place.bin',
      ]) {
        final dl = await session.downloadObjectToPayload(key: key);
        addTearDown(dl.dispose);
        expect(dl.intoBytes(), equals(plaintext));
      }
    });
  });
}
