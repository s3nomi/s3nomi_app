import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('S3NomiPayload RustAutoOpaque Tests', () {
    test('low entropy plaintext fails S3nomi validation', () {
      final plaintext = Uint8List(2048)..fillRange(0, 2048, 65); // All 'A's
      final payload = S3NomiPayload(data: plaintext);
      addTearDown(payload.dispose);

      expect(payload.len(), BigInt.from(2048));
      expect(payload.isEmpty(), isFalse);

      final entropy = payload.computeEntropy();
      expect(entropy, equals(0.0));

      final isValid = payload.isEntropyValid();
      expect(isValid, isFalse);
    });

    test('random bytes satisfy S3nomi entropy >= 7.9', () {
      final payload = S3NomiPayload.randomBytes(len: BigInt.from(4096));
      addTearDown(payload.dispose);

      expect(payload.len(), BigInt.from(4096));
      final entropy = payload.computeEntropy();
      expect(entropy, greaterThanOrEqualTo(7.9));

      final isValid = payload.isEntropyValid();
      expect(isValid, isTrue);
    });

    test('ChaCha20-Poly1305 encryption boosts entropy and decrypts accurately', () {
      final raw = Uint8List.fromList(
        List.filled(4096, 42), // Low entropy repetitive bytes
      );
      final payload = S3NomiPayload(data: raw);
      addTearDown(payload.dispose);

      expect(payload.isEntropyValid(), isFalse);

      final key = U8Array32(Uint8List(32)..fillRange(0, 32, 0x11));
      final nonce = U8Array12(Uint8List(12)..fillRange(0, 12, 0x22));

      // In-place encryption
      payload.encryptChacha20(key: key, nonce: nonce);

      // Now encrypted - entropy must be >= 7.9
      expect(payload.isEntropyValid(), isTrue);
      final encryptedEntropy = payload.computeEntropy();
      expect(encryptedEntropy, greaterThanOrEqualTo(7.9));

      // Decrypt in-place
      payload.decryptChacha20(key: key, nonce: nonce);

      final decryptedBytes = payload.intoBytes();
      expect(decryptedBytes, equals(raw));
    });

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
        equals('d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24'),
      );
    });

    test('Passphrase encryption with fresh CSPRNG nonce and tenant-salted Argon2id KDF roundtrip', () async {
      final raw = Uint8List.fromList(List.filled(4096, 88));
      final payload = S3NomiPayload(data: raw);
      addTearDown(payload.dispose);
      const passphrase = 'UltraSecureVaultPassphrase!2026';
      const tenant = 'test-tenant';

      // Verify KDF consistency, per-tenant isolation, and CSPRNG nonce uniqueness across bridge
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

      // Encrypt with passphrase + tenantId
      final nonce = await payload.encryptWithPassphrase(
        passphrase: passphrase,
        tenantId: tenant,
      );
      expect(payload.isEntropyValid(), isTrue);
      expect(payload.computeEntropy(), greaterThanOrEqualTo(7.9));

      // Decrypt with passphrase, tenantId, and nonce
      await payload.decryptWithPassphrase(
        passphrase: passphrase,
        tenantId: tenant,
        nonce: nonce,
      );
      expect(payload.intoBytes(), equals(raw));
    });

    test('Zero-Copy: S3NomiPayload.fromFile loads directly in Rust without Dart byte copies', () {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_zero_copy_dart_');
      final file = File('${tempDir.path}/test_zero_copy.bin');
      final data = Uint8List.fromList(List.generate(2048, (i) => i % 256));
      file.writeAsBytesSync(data);

      final payload = S3NomiPayload.fromFile(filePath: file.path);
      addTearDown(payload.dispose);
      expect(payload.len(), BigInt.from(2048));
      expect(payload.isEmpty(), isFalse);
      expect(payload.intoBytes(), equals(data));

      tempDir.deleteSync(recursive: true);
    });

    test('Zero-Copy: S3NomiSession uploadPayload and uploadFileFromPath operate via opaque handles', () async {
      final session = S3NomiSession(
        config: mockServer.config(passphrase: 'ZeroCopyVaultPass!2026'),
      );
      addTearDown(session.dispose);

      // Unconfigured session must reject remote S3 operations instead of falling back to offline mock state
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
        throwsA(predicate((e) => e.toString().contains('Not connected to an S3nomi gateway'))),
      );
      await expectLater(
        () => unconfiguredSession.createFolder(folderPath: 'rejected/'),
        throwsA(predicate((e) => e.toString().contains('Not connected to an S3nomi gateway'))),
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
        throwsA(predicate((e) => e.toString().contains('Not connected to an S3nomi gateway'))),
      );
      await expectLater(
        () => unconfiguredSession.deleteFolder(folderPrefix: 'rejected/'),
        throwsA(predicate((e) => e.toString().contains('Not connected to an S3nomi gateway'))),
      );
      await expectLater(
        () => unconfiguredSession.deleteBucket(name: 'rejected-bucket'),
        throwsA(predicate((e) => e.toString().contains('Not connected to an S3nomi gateway'))),
      );

      // Verify async worker-pool execution of addBucket, createFolder, removeObject, deleteFolder, and deleteBucket
      expect(await session.addBucket(name: 'async-worker-bucket'), isTrue);
      expect(session.currentBucket(), equals('async-worker-bucket'));
      expect(await session.createFolder(folderPath: 'async_dir/'), isTrue);
      final nestedPayload = S3NomiPayload(data: Uint8List.fromList([1, 2, 3, 4]));
      addTearDown(nestedPayload.dispose);
      final folderMeta = await session.uploadPayload(
        key: 'async_dir/nested.bin',
        payload: nestedPayload,
      );
      expect(folderMeta.key, equals('async_dir/nested.bin'));
      final standalonePayload = S3NomiPayload(data: Uint8List.fromList([5, 6, 7, 8]));
      addTearDown(standalonePayload.dispose);
      final standaloneMeta = await session.uploadPayload(
        key: 'standalone.bin',
        payload: standalonePayload,
      );
      expect(standaloneMeta.key, equals('standalone.bin'));
      final standaloneIdx = session.listObjects().indexWhere((o) => o.key == 'standalone.bin');
      expect(standaloneIdx, greaterThanOrEqualTo(0));
      expect(await session.removeObject(key: 'standalone.bin'), isTrue);
      expect(session.listObjects().any((o) => o.key == 'standalone.bin'), isFalse);
      final removedFromFolder = await session.deleteFolder(folderPrefix: 'async_dir/');
      expect(removedFromFolder, equals(BigInt.from(2)));
      expect(session.listObjects(), isEmpty);
      expect(await session.deleteBucket(name: 'async-worker-bucket'), isTrue);
      expect(session.currentBucket(), equals('test-bucket-1'));

      // 1. Upload via S3NomiPayload handle
      final raw = Uint8List.fromList(List.filled(1024, 77));
      final payload = S3NomiPayload(data: raw);
      addTearDown(payload.dispose);
      final meta1 = await session.uploadPayload(key: 'opaque_payload.bin', payload: payload);
      expect(meta1.key, equals('opaque_payload.bin'));
      expect(meta1.sizeBytes, BigInt.from(1024 + 48)); // 1024 + 32-byte v3 header + 16-byte Poly1305 MAC

      // 2. Upload via file path directly in Rust
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_upload_file_');
      final file = File('${tempDir.path}/source.bin');
      file.writeAsBytesSync(Uint8List.fromList(List.filled(512, 99)));

      final meta2 = await session.uploadFileFromPath(key: 'direct_disk.bin', filePath: file.path);
      expect(meta2.key, equals('direct_disk.bin'));
      expect(meta2.sizeBytes, BigInt.from(512 + 48)); // 512 + 32-byte v3 header + 16-byte Poly1305 MAC

      // Mode variations
      final meta3 = await session.uploadFileFromPathMode(key: 'disk_sync.bin', filePath: file.path, isSync: true);
      expect(meta3.key, equals('disk_sync.bin'));

      final meta4 = await session.uploadPayloadMode(key: 'payload_sync.bin', payload: payload, isSync: true);
      expect(meta4.key, equals('payload_sync.bin'));

      // 3. 0-byte file upload must produce a 48-byte v3 encrypted envelope and not a folder-marker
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

      final metaEmpty = await session.uploadFileFromPath(key: 'empty_zero.txt', filePath: emptyFile.path);
      expect(metaEmpty.key, equals('empty_zero.txt'));
      expect(metaEmpty.sizeBytes, BigInt.from(48));
      expect(metaEmpty.dataMap.startsWith('autonomi://folder-marker/'), isFalse);

      final emptySyncPayload = S3NomiPayload(data: Uint8List(0));
      addTearDown(emptySyncPayload.dispose);
      final metaEmptyPayloadSync = await session.uploadPayloadMode(
        key: 'empty_sync.txt',
        payload: emptySyncPayload,
        isSync: true,
      );
      expect(metaEmptyPayloadSync.key, equals('empty_sync.txt'));
      expect(metaEmptyPayloadSync.sizeBytes, BigInt.from(48));
      expect(metaEmptyPayloadSync.dataMap.startsWith('autonomi://folder-marker/'), isFalse);

      final metaEmptyFileSync = await session.uploadFileFromPathMode(
        key: 'empty_file_sync.txt',
        filePath: emptyFile.path,
        isSync: true,
      );
      expect(metaEmptyFileSync.key, equals('empty_file_sync.txt'));
      expect(metaEmptyFileSync.sizeBytes, BigInt.from(48));
      expect(metaEmptyFileSync.dataMap.startsWith('autonomi://folder-marker/'), isFalse);

      tempDir.deleteSync(recursive: true);
    });

    test('uploadPayloadMode and uploadFileFromPathMode transmit genuine encrypted payload bytes and roundtrip', () async {
      final storedObjects = <String, Uint8List>{};
      final syncHeaders = <String, String?>{};
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() async => server.close(force: true));

      server.listen((HttpRequest req) async {
        final key = req.uri.pathSegments.skip(1).join('/');
        if (req.method == 'PUT') {
          final builder = BytesBuilder(copy: false);
          await for (final chunk in req) {
            builder.add(chunk);
          }
          storedObjects[key] = builder.takeBytes();
          syncHeaders[key] = req.headers.value('x-s3nomi-sync');
          req.response.statusCode = 200;
          req.response.headers.set('etag', '"etag-$key"');
          req.response.headers.set('x-amz-meta-datamap', 'autonomi://{"key":"$key"}');
          await req.response.close();
        } else if (req.method == 'GET') {
          final body = storedObjects[key];
          if (body == null) {
            req.response.statusCode = 404;
            await req.response.close();
            return;
          }
          req.response.statusCode = 200;
          req.response.contentLength = body.length;
          req.response.add(body);
          await req.response.close();
        } else {
          req.response.statusCode = 200;
          await req.response.close();
        }
      });

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:${server.port}',
          tenant: 'test-tenant',
          bucket: 'test-bucket',
          accessKey: 'AKIA_TEST',
          secretKey: 'SECRET_TEST',
          passphrase: 'RealPayloadRoundtripPass!2026',
        ),
      );
      addTearDown(session.dispose);

      // 1. uploadPayloadMode with real payload bytes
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
      expect(metaPayload.sizeBytes, equals(BigInt.from(expectedPayloadBytes.length + 48)));
      expect(metaPayload.dataMap, equals('autonomi://{"key":"genuine_payload.bin"}'));
      expect(syncHeaders['genuine_payload.bin'], equals('true'));
      expect(storedObjects['genuine_payload.bin']?.length, equals(expectedPayloadBytes.length + 48));

      final downloadedPayload = await session.downloadObjectToPayload(key: 'genuine_payload.bin');
      addTearDown(downloadedPayload.dispose);
      expect(downloadedPayload.intoBytes(), equals(expectedPayloadBytes));

      // 2. uploadFileFromPathMode with real file bytes on disk
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_genuine_file_mode_');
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
      expect(metaFile.sizeBytes, equals(BigInt.from(expectedFileBytes.length + 48)));
      expect(syncHeaders['genuine_file.bin'], isNull);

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
      // 1. 1..35 byte plaintexts encrypted via v3 envelope (len 49..83 with 32-byte header + 16-byte tag)
      //    compute genuine Shannon entropy (> 0.0 and < 7.9, without synthetic BLAKE3 XOF)
      //    and satisfy isEntropyValid().
      for (final ptLen in [1, 5, 12, 24, 35]) {
        final pt = Uint8List.fromList(List.generate(ptLen, (i) => 97 + (i % 26)));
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

      // 2. 70..500 byte unencrypted ASCII plaintexts with 19+ distinct characters (entropy >= 4.2)
      //    must report true Shannon entropy (< 6.0, not ~7.95) and fail isEntropyValid().
      const sentence =
          'The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA.\n';
      for (final len in [70, 120, 255, 300, 500]) {
        final repeated = (sentence * ((len ~/ sentence.length) + 2)).substring(0, len);
        final asciiPayload = S3NomiPayload(data: Uint8List.fromList(repeated.codeUnits));
        addTearDown(asciiPayload.dispose);
        final entropy = asciiPayload.computeEntropy();
        expect(entropy, greaterThanOrEqualTo(4.2));
        expect(entropy, lessThan(6.0));
        expect(asciiPayload.isEntropyValid(), isFalse);
      }

      // 3. Unencrypted magic headers (PDF, PNG, ZIP, GZIP) with high-entropy body are rejected until encrypted
      final highEntropyTail = List<int>.generate(1024, (i) => i & 0xFF);
      final pdfPayload = S3NomiPayload(
        data: Uint8List.fromList([...('%PDF-1.7\n'.codeUnits), ...highEntropyTail]),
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
      final p = S3NomiPayload(data: Uint8List.fromList('confidential'.codeUnits));
      addTearDown(p.dispose);
      final dummyNonce = U8Array12(Uint8List(12)..fillRange(0, 12, 1));
      for (final blank in ['', '   ']) {
        await expectLater(
          () => p.encryptEnvelope(passphrase: blank, tenantId: 'test-tenant'),
          throwsA(predicate((e) => e.toString().contains(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ))),
        );
        await expectLater(
          () => p.encryptEnvelope(passphrase: 'ValidPass!2026', tenantId: blank),
          throwsA(predicate((e) => e.toString().contains(
            'Tenant ID is required for domain-separated Argon2id key derivation',
          ))),
        );
        await expectLater(
          () => p.decryptEnvelope(passphrase: blank, tenantId: 'test-tenant'),
          throwsA(predicate((e) => e.toString().contains(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ))),
        );
        await expectLater(
          () => p.encryptWithPassphrase(passphrase: blank, tenantId: 'test-tenant'),
          throwsA(predicate((e) => e.toString().contains(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ))),
        );
        await expectLater(
          () => p.decryptWithPassphrase(
            passphrase: blank,
            tenantId: 'test-tenant',
            nonce: dummyNonce,
          ),
          throwsA(predicate((e) => e.toString().contains(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ))),
        );
      }

      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);
      expect(
        () => session.uploadPayload(key: 'secret.bin', payload: p),
        throwsA(predicate((e) => e.toString().contains(
          'Vault passphrase is required for zero-knowledge encryption/decryption',
        ))),
      );
      expect(
        () => session.uploadObject(key: 'secret.bin', rawBytes: [1, 2, 3]),
        throwsA(predicate((e) => e.toString().contains(
          'Vault passphrase is required for zero-knowledge encryption/decryption',
        ))),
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

      // Encrypt via S3NomiSession.encryptPayloadEnvelope without reading passphrase into Dart
      final plaintext = Uint8List.fromList('Confidential zero-knowledge payload bytes'.codeUnits);
      final payload = S3NomiPayload(data: plaintext);
      addTearDown(payload.dispose);
      parentSession.encryptPayloadEnvelope(payload: payload);
      expect(payload.isEntropyValid(), isTrue);
      expect(payload.len().toInt(), equals(plaintext.length + 48));

      // Decrypt via pre-derived 32-byte key on S3NomiPayload
      payload.decryptEnvelopeWithKey(key: derivedKey);
      expect(payload.intoBytes(), equals(plaintext));

      // Encrypt via S3NomiPayload.encryptEnvelopeWithKey and decrypt with passphrase + matching tenantId
      final payload2 = S3NomiPayload(data: plaintext);
      addTearDown(payload2.dispose);
      payload2.encryptEnvelopeWithKey(key: derivedKey);
      expect(payload2.isEntropyValid(), isTrue);
      await payload2.decryptEnvelope(
        passphrase: 'SessionVaultMasterKey!2026',
        tenantId: 'test-tenant',
      );
      expect(payload2.intoBytes(), equals(plaintext));

      // Worker session initialized with empty passphrase and pre-derived 32-byte key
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
      final plaintext = Uint8List.fromList('Identical plaintext encrypted twice with same passphrase'.codeUnits);

      final p1 = S3NomiPayload(data: plaintext);
      addTearDown(p1.dispose);
      await p1.encryptEnvelope(passphrase: passphrase, tenantId: tenant);
      final env1 = p1.intoBytes();

      final p2 = S3NomiPayload(data: plaintext);
      addTearDown(p2.dispose);
      await p2.encryptEnvelope(passphrase: passphrase, tenantId: tenant);
      final env2 = p2.intoBytes();

      // Layout: [32-byte v3 header (S3N\x03 || kdf || shift || rsv || 16B salt || 8B base_nonce) || ciphertext || 16B Poly1305 tag] -> 48-byte overhead
      expect(env1.length, equals(plaintext.length + 48));
      expect(env2.length, equals(plaintext.length + 48));
      expect(env1.sublist(0, 4), equals([0x53, 0x33, 0x4E, 0x03]));

      final salt1 = env1.sublist(8, 24);
      final baseNonce1 = env1.sublist(24, 32);
      final ct1 = env1.sublist(32);

      final salt2 = env2.sublist(8, 24);
      final baseNonce2 = env2.sublist(24, 32);
      final ct2 = env2.sublist(32);

      expect(salt1, isNot(equals(salt2)), reason: 'Each envelope must use a fresh 16-byte CSPRNG salt');
      expect(baseNonce1, isNot(equals(baseNonce2)), reason: 'Each envelope must use a fresh 8-byte CSPRNG base nonce');
      expect(ct1, isNot(equals(ct2)));

      // Swapping the 16-byte salt inside the 32-byte header must fail Poly1305 AAD + subkey authentication
      final swappedSaltEnvelope = Uint8List.fromList([
        ...env1.sublist(0, 8),
        ...salt2,
        ...baseNonce1,
        ...ct1,
      ]);
      final swappedPayload = S3NomiPayload(data: swappedSaltEnvelope);
      addTearDown(swappedPayload.dispose);
      await expectLater(
        () => swappedPayload.decryptEnvelope(passphrase: passphrase, tenantId: tenant),
        throwsA(predicate((e) => e.toString().contains('Decryption failure'))),
      );
      // Failed decryption must preserve the full 48-byte-overhead envelope in-place
      expect(swappedPayload.intoBytes(), equals(swappedSaltEnvelope));

      // Authentic envelopes decrypt back to exact plaintext
      final dec1 = S3NomiPayload(data: env1);
      addTearDown(dec1.dispose);
      await dec1.decryptEnvelope(passphrase: passphrase, tenantId: tenant);
      final dec2 = S3NomiPayload(data: env2);
      addTearDown(dec2.dispose);
      await dec2.decryptEnvelope(passphrase: passphrase, tenantId: tenant);
      expect(dec1.intoBytes(), equals(plaintext));
      expect(dec2.intoBytes(), equals(plaintext));

      // Legacy v1 (28B), legacy v2 (44B), or any buffer < 48 bytes must be rejected with zero legacy fallback
      for (final invalidLen in [0, 12, 28, 44, 47]) {
        final legacyShort = S3NomiPayload(data: Uint8List(invalidLen));
        addTearDown(legacyShort.dispose);
        await expectLater(
          () => legacyShort.decryptEnvelope(passphrase: passphrase, tenantId: tenant),
          throwsA(predicate((e) => e.toString().contains('Payload too short for ChaCha20-Poly1305 v3 envelope'))),
        );
      }
    });

    test('Single-allocation in-place envelope encryption and Bytes upload pipeline preserves borrowed handles and avoids double encryption', () async {
      final storedBodies = <String, Uint8List>{};
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() async => server.close(force: true));

      server.listen((HttpRequest req) async {
        final key = req.uri.pathSegments.skip(1).join('/');
        if (req.method == 'PUT') {
          final builder = BytesBuilder(copy: false);
          await for (final chunk in req) {
            builder.add(chunk);
          }
          final body = builder.takeBytes();
          storedBodies[key] = body;
          req.response.statusCode = 200;
          req.response.headers.set('etag', '"etag-$key"');
          req.response.headers.set('x-amz-meta-datamap', 'autonomi://{"key":"$key"}');
          req.response.headers.set('x-amz-meta-file-length', '${body.length}');
          await req.response.close();
        } else if (req.method == 'GET') {
          final body = storedBodies[key];
          if (body == null) {
            req.response.statusCode = 404;
            await req.response.close();
            return;
          }
          req.response.statusCode = 200;
          req.response.contentLength = body.length;
          req.response.add(body);
          await req.response.close();
        } else {
          req.response.statusCode = 200;
          await req.response.close();
        }
      });

      const passphrase = 'SingleAllocPipelinePass!2026';
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:${server.port}',
          tenant: 'test-tenant',
          bucket: 'test-bucket',
          accessKey: 'AKIA_TEST',
          secretKey: 'SECRET_TEST',
          passphrase: passphrase,
        ),
      );
      addTearDown(session.dispose);

      // 1. Borrowed unencrypted S3NomiPayload uploaded twice via uploadPayloadMode:
      //    must not mutate the borrowed handle and must produce distinct 48-byte-overhead envelopes.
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
      expect(storedBodies['borrowed_1.bin']!.length, equals(plaintext.length + 48));
      expect(storedBodies['borrowed_2.bin']!.length, equals(plaintext.length + 48));
      expect(storedBodies['borrowed_1.bin'], isNot(equals(storedBodies['borrowed_2.bin'])));

      // 2. Pre-encrypted S3NomiPayload uploaded via uploadPayloadMode:
      //    must transmit exact envelope bytes without double-encrypting (+48, not +96).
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
      expect(storedBodies['pre_encrypted.bin']!.length, equals(plaintext.length + 48));

      // 3. File upload via uploadFileFromPathMode (uses from_file pre-reserved +48 capacity):
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_single_alloc_');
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
      expect(storedBodies['disk_in_place.bin']!.length, equals(plaintext.length + 48));

      // All uploaded objects must decrypt back to exact plaintext
      for (final key in ['borrowed_1.bin', 'borrowed_2.bin', 'pre_encrypted.bin', 'disk_in_place.bin']) {
        final dl = await session.downloadObjectToPayload(key: key);
        addTearDown(dl.dispose);
        expect(dl.intoBytes(), equals(plaintext));
      }
    });

    test('fetchGatewayMetadata fetches only ListBuckets and /metrics while streamGatewayObjects paginates objects once', () async {
      final requestLog = <String>[];
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() async => server.close(force: true));

      server.listen((HttpRequest req) async {
        final fullPath = req.uri.hasQuery ? '${req.uri.path}?${req.uri.query}' : req.uri.path;
        requestLog.add('${req.method} $fullPath');

        if (req.method == 'GET' && req.uri.path == '/') {
          const xml =
              '<ListAllMyBucketsResult><Buckets>'
              '<Bucket><Name>paged-vault</Name></Bucket>'
              '<Bucket><Name>secondary-vault</Name></Bucket>'
              '</Buckets></ListAllMyBucketsResult>';
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(xml);
          await req.response.close();
        } else if (req.method == 'GET' && req.uri.path == '/metrics') {
          const metrics =
              's3nomi_spool_used_bytes 4096\n'
              's3nomi_spool_max_bytes 2097152\n'
              's3nomi_pending_uploads 2\n'
              's3nomi_tenant_used_bytes{tenant_id="test-tenant"} 8192\n'
              's3nomi_tenant_quota_bytes{tenant_id="test-tenant"} 21474836480\n'
              's3nomi_tenant_monthly_used_bytes{tenant_id="test-tenant"} 4096\n'
              's3nomi_tenant_monthly_quota_bytes{tenant_id="test-tenant"} 10737418240\n';
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType.text;
          req.response.write(metrics);
          await req.response.close();
        } else if (req.method == 'GET' &&
            req.uri.path == '/paged-vault' &&
            req.uri.queryParameters['list-type'] == '2') {
          final token = req.uri.queryParameters['continuation-token'];
          if (token == 'tok-page-2') {
            const page2 =
                '<ListBucketResult><IsTruncated>false</IsTruncated>'
                '<Contents><Key>page2_c.bin</Key><Size>3072</Size><ETag>"e3"</ETag></Contents>'
                '</ListBucketResult>';
            req.response.statusCode = 200;
            req.response.headers.contentType = ContentType('application', 'xml');
            req.response.write(page2);
            await req.response.close();
          } else {
            const page1 =
                '<ListBucketResult><IsTruncated>true</IsTruncated>'
                '<NextContinuationToken>tok-page-2</NextContinuationToken>'
                '<Contents><Key>page1_a.bin</Key><Size>1024</Size><ETag>"e1"</ETag></Contents>'
                '<Contents><Key>page1_b.bin</Key><Size>2048</Size><ETag>"e2"</ETag></Contents>'
                '</ListBucketResult>';
            req.response.statusCode = 200;
            req.response.headers.contentType = ContentType('application', 'xml');
            req.response.write(page1);
            await req.response.close();
          }
        } else if (req.method == 'GET' && req.uri.path == '/_s3nomi/manifest/paged-vault') {
          const manifestJson =
              '['
              '{"key":"page1_a.bin","size":1024,"etag":"\\"e1\\"","datamap":"{\\"chunks\\":[\\"ca\\"]}","batch_offset":16,"file_length":1024},'
              '{"key":"page1_b.bin","size":2048,"etag":"\\"e2\\"","datamap":"{\\"chunks\\":[\\"cb\\"]}","batch_offset":32,"file_length":2048},'
              '{"key":"page2_c.bin","size":3072,"etag":"\\"e3\\"","datamap":"{\\"chunks\\":[\\"cc\\"]}","batch_offset":64,"file_length":3072}'
              ']';
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType.json;
          req.response.write(manifestJson);
          await req.response.close();
        } else {
          req.response.statusCode = 404;
          await req.response.close();
        }
      });

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:${server.port}',
          tenant: 'test-tenant',
          bucket: 'paged-vault',
          accessKey: 'AKIA_PAGED',
          secretKey: 'SECRET_PAGED',
          passphrase: 'PagedSyncVaultPass!2026',
        ),
      );
      addTearDown(session.dispose);

      // Pre-populate a spooled object and a stale local object
      session.addObject(
        item: ObjectMetadata(
          key: 'page1_a.bin',
          sizeBytes: BigInt.from(1024),
          lastModifiedEpochMs: 1000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(1024),
        ),
      );
      session.addObject(
        item: ObjectMetadata(
          key: 'stale_deleted.bin',
          sizeBytes: BigInt.from(512),
          lastModifiedEpochMs: 500,
          dataMap: 'autonomi://{"chunks":["stale"]}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(512),
        ),
      );

      // 1. fetchGatewayMetadata must ONLY issue GET / and GET /metrics (never ListObjectsV2 or manifest/HEAD)
      final meta = await session.fetchGatewayMetadata();
      expect(meta.buckets, equals(['paged-vault', 'secondary-vault']));
      expect(meta.objects, isEmpty);
      expect(meta.objectsListed, isFalse);
      expect(meta.datamapUpdates, isEmpty);
      expect(meta.tenantUsedBytes, equals(BigInt.from(8192)));
      expect(meta.tenantQuotaBytes, equals(BigInt.from(21474836480)));
      expect(meta.tenantMonthlyUsedBytes, equals(BigInt.from(4096)));
      expect(meta.tenantMonthlyQuotaBytes, equals(BigInt.from(10737418240)));
      expect(meta.pendingUploads, equals(BigInt.from(2)));

      expect(requestLog, equals(['GET /', 'GET /metrics']));
      requestLog.clear();

      // 2. Apply metadata snapshot and paginate objects once via streamGatewayObjects
      session.applyGatewaySnapshot(snapshot: meta);
      session.beginObjectSync();
      final pagesReceived = <List<String>>[];
      final pagedSource = session.objectStreamSource();
      try {
        await for (final page in streamGatewayObjects(source: pagedSource)) {
          pagesReceived.add(page.map((o) => o.key).toList());
          session.applyObjectPage(page: page);
        }
      } finally {
        pagedSource.dispose();
      }
      session.finishObjectSync(complete: true);

      expect(
        pagesReceived,
        equals([
          ['page1_a.bin', 'page1_b.bin'],
          ['page2_c.bin'],
        ]),
      );
      expect(
        requestLog,
        equals([
          'GET /paged-vault?list-type=2',
          'GET /paged-vault?continuation-token=tok-page-2&list-type=2',
        ]),
      );

      // 3. Resolve pending datamaps once after streaming completes
      requestLog.clear();
      final updates = await session.fetchPendingDatamaps();
      expect(updates.length, equals(3));
      expect(session.applyDatamapUpdates(updates: updates), equals(BigInt.from(3)));
      expect(requestLog, equals(['GET /_s3nomi/manifest/paged-vault?versions=true']));

      final finalObjects = session.listObjects();
      expect(
        finalObjects.map((o) => o.key).toList(),
        equals(['page1_a.bin', 'page1_b.bin', 'page2_c.bin']),
      );
      expect(finalObjects.every((o) => o.dataMap.startsWith('autonomi://')), isTrue);
      expect(
        finalObjects.map((o) => o.dataMap).toList(),
        equals([
          'autonomi://{"chunks":["ca"]}',
          'autonomi://{"chunks":["cb"]}',
          'autonomi://{"chunks":["cc"]}',
        ]),
      );
      expect(
        finalObjects.map((o) => o.batchOffset).toList(),
        equals([BigInt.from(16), BigInt.from(32), BigInt.from(64)]),
      );
      expect(
        finalObjects.map((o) => o.fileLength).toList(),
        equals([BigInt.from(1024), BigInt.from(2048), BigInt.from(3072)]),
      );
    });

    test(
      'setSpawnedServer stops previously tracked server on PID or port change without leaving orphans',
      tags: const ['process-signal'],
      () async {
      final s1 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port1 = s1.port;
      await s1.close();
      final s2 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port2 = s2.port;
      await s2.close();

      final dir1 = Directory('${Directory.systemTemp.path}/s3nomi_srv_$port1')
        ..createSync(recursive: true);
      final dir2 = Directory('${Directory.systemTemp.path}/s3nomi_srv_$port2')
        ..createSync(recursive: true);
      File('${dir1.path}/s3nomi.db').writeAsStringSync('db1');
      File('${dir2.path}/s3nomi.db').writeAsStringSync('db2');

      final spawnedProcesses = <Process>[];
      addTearDown(() {
        for (final p in spawnedProcesses) {
          p.kill(ProcessSignal.sigkill);
        }
        if (dir1.existsSync()) dir1.deleteSync(recursive: true);
        if (dir2.existsSync()) dir2.deleteSync(recursive: true);
      });

      Future<int> spawnDummyDaemon(String tagPath) async {
        final proc = await Process.start('sh', ['-c', 'sleep 60 # --db $tagPath']);
        spawnedProcesses.add(proc);
        return proc.pid;
      }

      bool isPidAlive(int pid) {
        final res = Process.runSync('kill', ['-0', '$pid']);
        return res.exitCode == 0;
      }

      final pid1 = await spawnDummyDaemon(dir1.path);
      expect(isPidAlive(pid1), isTrue);

      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);
      final info1 = LocalServerInfo(
        pid: pid1,
        port: port1,
        endpoint: 'http://127.0.0.1:$port1',
        tenant: 't1',
        bucket: 'b1',
        accessKey: 'ak1',
        secretKey: 'sk1',
        isRunning: true,
        message: 'srv1',
      );
      session.setSpawnedServer(server: info1);
      expect(session.getSpawnedServer(), equals(info1));
      expect(isPidAlive(pid1), isTrue);

      // 1. Setting identical (port1, pid1) keeps pid1 alive and dir1 intact
      session.setSpawnedServer(server: info1);
      expect(isPidAlive(pid1), isTrue);
      expect(dir1.existsSync(), isTrue);

      // 2. Setting a new PID on the same port1 stops pid1 while keeping pid2 alive and dir1 intact
      final pid2 = await spawnDummyDaemon(dir1.path);
      expect(isPidAlive(pid2), isTrue);
      final info1Respawned = LocalServerInfo(
        pid: pid2,
        port: port1,
        endpoint: 'http://127.0.0.1:$port1',
        tenant: 't1',
        bucket: 'b1',
        accessKey: 'ak1',
        secretKey: 'sk1',
        isRunning: true,
        message: 'srv1-respawned',
      );
      session.setSpawnedServer(server: info1Respawned);
      expect(isPidAlive(pid1), isFalse);
      expect(isPidAlive(pid2), isTrue);
      expect(dir1.existsSync(), isTrue);

      // 3. Setting a server on a different port2 shuts down pid2 and cleans up dir1
      final pid3 = await spawnDummyDaemon(dir2.path);
      expect(isPidAlive(pid3), isTrue);
      final info2 = LocalServerInfo(
        pid: pid3,
        port: port2,
        endpoint: 'http://127.0.0.1:$port2',
        tenant: 't2',
        bucket: 'b2',
        accessKey: 'ak2',
        secretKey: 'sk2',
        isRunning: true,
        message: 'srv2',
      );
      session.setSpawnedServer(server: info2);
      expect(isPidAlive(pid2), isFalse);
      expect(dir1.existsSync(), isFalse);
      expect(isPidAlive(pid3), isTrue);
      expect(dir2.existsSync(), isTrue);

      // 4. Clearing spawned server (null) shuts down pid3 and cleans up dir2
      session.setSpawnedServer(server: null);
      expect(isPidAlive(pid3), isFalse);
      expect(dir2.existsSync(), isFalse);
      expect(session.getSpawnedServer(), isNull);
    });

    test(
      'stopLocalS3NomiGateway polls kill -0 every 50ms up to 3s grace period before SIGKILL',
      tags: const ['process-signal'],
      () async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_stop_grace_test_');
      final spawnedProcesses = <Process>[];
      addTearDown(() {
        for (final p in spawnedProcesses) {
          p.kill(ProcessSignal.sigkill);
        }
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      bool isPidAlive(int pid) {
        final res = Process.runSync('kill', ['-0', '$pid']);
        return res.exitCode == 0;
      }

      // 1. Daemon taking >250ms (400ms) to flush Fjall journal & spool directory on SIGTERM
      //    must finish flushing and exit cleanly without being SIGKILLed mid-flush.
      final flushReadyFile = File('${tempDir.path}/fjall_flush_ready.pid');
      final flushMarker = File('${tempDir.path}/fjall_flush_marker.txt');
      final flushScript = File('${tempDir.path}/graceful_flush_daemon.sh')
        ..writeAsStringSync(
          '#!/bin/sh\n'
          'trap \'sleep 0.4 && printf "FJALL_JOURNAL_AND_SPOOL_FLUSHED" > "${flushMarker.path}"; exit 0\' TERM\n'
          'sleep 60 &\n'
          'CHILD_PID=\$!\n'
          'echo \$CHILD_PID > "${flushReadyFile.path}"\n'
          'wait \$CHILD_PID\n',
        );
      Process.runSync('chmod', ['+x', flushScript.path]);

      final flushProc = await Process.start(flushScript.path, []);
      spawnedProcesses.add(flushProc);
      for (var i = 0; i < 50; i++) {
        if (flushReadyFile.existsSync() &&
            int.tryParse(flushReadyFile.readAsStringSync().trim()) != null) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(isPidAlive(flushProc.pid), isTrue);

      final swFlush = Stopwatch()..start();
      final stoppedGracefully = stopLocalS3NomiGateway(pid: flushProc.pid);
      swFlush.stop();
      await flushProc.exitCode.timeout(const Duration(seconds: 1));

      expect(stoppedGracefully, isTrue);
      expect(isPidAlive(flushProc.pid), isFalse);
      expect(swFlush.elapsedMilliseconds, greaterThanOrEqualTo(350));
      expect(swFlush.elapsedMilliseconds, lessThan(2500));
      expect(flushMarker.existsSync(), isTrue);
      expect(flushMarker.readAsStringSync(), equals('FJALL_JOURNAL_AND_SPOOL_FLUSHED'));

      // 2. Stubborn daemon ignoring SIGTERM is polled for the full 3s grace period before SIGKILL.
      final childPidFile = File('${tempDir.path}/stubborn_child.pid');
      final stubbornScript = File('${tempDir.path}/stubborn_daemon.sh')
        ..writeAsStringSync(
          '#!/bin/sh\n'
          'trap \'\' TERM\n'
          'sh -c "trap \'\' TERM; sleep 60" &\n'
          'echo \$! > "${childPidFile.path}"\n'
          'while :; do sleep 1; done\n',
        );
      Process.runSync('chmod', ['+x', stubbornScript.path]);

      final stubbornProc = await Process.start(stubbornScript.path, []);
      spawnedProcesses.add(stubbornProc);
      for (var i = 0; i < 50; i++) {
        if (childPidFile.existsSync() &&
            int.tryParse(childPidFile.readAsStringSync().trim()) != null) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      final stubbornChildPid = int.parse(childPidFile.readAsStringSync().trim());
      expect(isPidAlive(stubbornProc.pid), isTrue);
      expect(isPidAlive(stubbornChildPid), isTrue);

      final swKill = Stopwatch()..start();
      final stoppedForced = stopLocalS3NomiGateway(pid: stubbornProc.pid);
      swKill.stop();
      await stubbornProc.exitCode.timeout(const Duration(seconds: 1));

      expect(stoppedForced, isTrue);
      expect(swKill.elapsedMilliseconds, greaterThanOrEqualTo(3000));
      expect(isPidAlive(stubbornProc.pid), isFalse);
      expect(isPidAlive(stubbornChildPid), isFalse);
    });

    test('shared s3_utils hex, URI path, key/folder normalization, and datamap helpers operate consistently end-to-end', () async {
      final recordedRequests = <String>[];
      final stored = <String, Uint8List>{};
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() async => server.close(force: true));

      server.listen((HttpRequest req) async {
        recordedRequests.add('${req.method} ${req.uri.path}');
        final key = req.uri.pathSegments.skip(1).join('/');
        if (req.method == 'PUT') {
          final builder = BytesBuilder(copy: false);
          await for (final chunk in req) {
            builder.add(chunk);
          }
          stored[key] = builder.takeBytes();
          req.response.statusCode = 200;
          req.response.headers.set('etag', '  "etag-shared-utils"  ');
          await req.response.close();
        } else if (req.method == 'GET' && req.uri.path.startsWith('/_s3nomi/manifest/')) {
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType.json;
          req.response.write(
            '[{"key":"///shared_dir/sub/file name.bin  ","size":48,"etag":"\\"etag-m\\"","datamap":"{\\"chunks\\":[\\"c_shared\\"]}","batch_offset":32,"file_length":48}]',
          );
          await req.response.close();
        } else if (req.method == 'GET' && key.isEmpty && req.uri.queryParameters['list-type'] == '2') {
          final prefix = req.uri.queryParameters['prefix'] ?? '';
          final matchingKeys = stored.keys.where((k) => k.startsWith(prefix)).toList();
          final contentsXml = matchingKeys
              .map((k) => '<Contents><Key>$k</Key><Size>${stored[k]!.length}</Size></Contents>')
              .join();
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<ListBucketResult><IsTruncated>false</IsTruncated>$contentsXml</ListBucketResult>',
          );
          await req.response.close();
        } else if (req.method == 'GET') {
          final bytes = stored[key];
          if (bytes == null) {
            req.response.statusCode = 404;
          } else {
            req.response.statusCode = 200;
            req.response.add(bytes);
          }
          await req.response.close();
        } else if (req.method == 'DELETE') {
          stored.remove(key);
          req.response.statusCode = 204;
          await req.response.close();
        } else {
          req.response.statusCode = 200;
          await req.response.close();
        }
      });

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:${server.port}',
          tenant: 'shared-utils-tenant',
          bucket: '  vault_shared  ',
          accessKey: 'AKIA_SHARED_UTILS',
          secretKey: 'SECRET_SHARED_UTILS',
          passphrase: 'SharedUtilsVaultPass!2026',
        ),
      );
      addTearDown(session.dispose);
      expect(session.currentBucket(), equals('vault_shared'));

      // 1. Folder creation normalizes leading slashes and trailing slash while preserving valid spaces
      expect(await session.createFolder(folderPath: '///shared_dir/sub'), isTrue);
      expect(recordedRequests.last, equals('PUT /vault_shared/shared_dir/sub/'));
      expect(
        session.listObjects().any((o) => o.key == 'shared_dir/sub/' && o.dataMap == 'spooled'),
        isTrue,
      );

      // 2. Upload normalizes leading slashes, preserves trailing spaces, and RFC 3986 URI-encodes spaces in request path
      final pt = Uint8List.fromList([10, 20, 30, 40]);
      final ptPayload = S3NomiPayload(data: pt);
      addTearDown(ptPayload.dispose);
      final uploaded = await session.uploadPayloadMode(
        key: '///shared_dir/sub/file name.bin  ',
        payload: ptPayload,
        isSync: false,
      );
      expect(uploaded.key, equals('shared_dir/sub/file name.bin  '));
      expect(uploaded.dataMap, equals('spooled'));
      expect(
        recordedRequests.last,
        equals('PUT /vault_shared/shared_dir/sub/file%20name.bin%20%20'),
      );

      // 3. Listing prefix normalization treats "/" as root and strips leading slashes on nested prefixes
      final rootListing = session.listFoldersAndFiles(prefix: '/');
      expect(rootListing.currentPrefix, isEmpty);
      expect(rootListing.subfolders, equals(['shared_dir/']));

      final subListing = session.listFoldersAndFiles(prefix: '///shared_dir/sub/');
      expect(subListing.currentPrefix, equals('shared_dir/sub/'));
      expect(subListing.files.map((f) => f.key).toList(), equals(['shared_dir/sub/file name.bin  ']));

      // 4. Manifest polling normalizes raw JSON datamap to canonical autonomi:// URI and matches normalized keys
      final updates = await session.fetchPendingDatamaps();
      expect(updates.length, equals(1));
      expect(updates.first.key, equals('shared_dir/sub/file name.bin  '));
      expect(updates.first.dataMap, equals('autonomi://{"chunks":["c_shared"]}'));
      expect(session.applyDatamapUpdates(updates: updates), equals(BigInt.one));

      // 5. Download normalizes leading slashes on requested key (preserving trailing spaces) and decrypts roundtrip
      final downloaded = await session.downloadObjectToPayload(
        key: '///shared_dir/sub/file name.bin  ',
      );
      addTearDown(downloaded.dispose);
      expect(downloaded.intoBytes(), equals(pt));

      // 6. Folder deletion normalizes prefix and deletes all matching remote objects
      final deletedCount = await session.deleteFolder(folderPrefix: '///shared_dir');
      expect(deletedCount, equals(BigInt.from(2)));
      expect(session.listObjects(), isEmpty);

      // 7. DRM palette hex formatting via s3_utils::format_rgb_hex produces lowercase #rrggbb strings
      final hexRegex = RegExp(r'^#[0-9a-f]{6}$');
      for (final preset in AppColorPreset.values) {
        for (final dark in [true, false]) {
          final info = getDrmPaletteInfo(preset: preset, isDark: dark);
          expect(hexRegex.hasMatch(info.bgHex), isTrue);
          expect(hexRegex.hasMatch(info.gutterBgHex), isTrue);
          expect(hexRegex.hasMatch(info.gutterBorderHex), isTrue);
          expect(hexRegex.hasMatch(info.gutterTextHex), isTrue);
        }
      }
    });

    test('s3nomi server alignment: verifyAndConnect auth/metrics-token, lazy bucket lifecycle, bucket/key validation, and multi-tenant metrics', () async {
      // 1. validateBucketName with underscored s3nomi bucket names and reserved name rejection
      for (final validBucket in ['b_test', 'vault_1', 'primary-vault', 'vault.2026']) {
        expect(() => validateBucketName(name: validBucket), returnsNormally);
      }
      for (final invalidBucket in ['__batch__', '__system__', '.', '..', 'a..b', 'bad/bucket', 'bad\\bucket', '']) {
        expect(() => validateBucketName(name: invalidBucket), throwsA(anything));
      }

      // 2. validateObjectKey rejecting '..' substrings, '.' segments, dot-only keys, and 0x7F DEL
      for (final invalidKey in [
        'folder/report..v2.txt',
        './evil.txt',
        'folder/./evil.txt',
        '...',
        '.',
        '..',
        'bad\x7f.txt',
      ]) {
        expect(() => validateObjectKey(key: invalidKey), throwsA(anything));
      }
      expect(() => validateObjectKey(key: 'folder/report_v2.txt'), returnsNormally);

      // 3. parseMetricsResponseForTenant selects matching tenant_id label and parses spool/pending gauges
      const multiTenantProm =
          's3nomi_spool_used_bytes 2048\n'
          's3nomi_spool_max_bytes 21474836480\n'
          's3nomi_pending_uploads 4\n'
          's3nomi_tenant_used_bytes{tenant_id="other-tenant"} 999999\n'
          's3nomi_tenant_quota_bytes{tenant_id="other-tenant"} 1073741824\n'
          's3nomi_tenant_used_bytes{tenant_id="align-tenant"} 131072\n'
          's3nomi_tenant_quota_bytes{tenant_id="align-tenant"} 32212254720\n'
          's3nomi_tenant_monthly_used_bytes{tenant_id="align-tenant"} 65536\n'
          's3nomi_tenant_monthly_quota_bytes{tenant_id="align-tenant"} 16106127360\n';
      final parsedMetrics = parseMetricsResponseForTenant(
        statusCode: 200,
        body: multiTenantProm,
        tenantId: 'align-tenant',
      );
      expect(parsedMetrics.isConnected, isTrue);
      expect(parsedMetrics.spoolUsedBytes, equals(BigInt.from(2048)));
      expect(parsedMetrics.spoolMaxBytes, equals(BigInt.from(21474836480)));
      expect(parsedMetrics.pendingUploads, equals(BigInt.from(4)));
      expect(parsedMetrics.tenantUsedBytes, equals(BigInt.from(131072)));
      expect(parsedMetrics.tenantQuotaBytes, equals(BigInt.from(32212254720)));
      expect(parsedMetrics.tenantMonthlyUsedBytes, equals(BigInt.from(65536)));
      expect(parsedMetrics.tenantMonthlyQuotaBytes, equals(BigInt.from(16106127360)));

      // 3b. Single-tenant /metrics for a different tenant must NOT leak into an unmatched tenant
      const singleOtherTenantProm =
          's3nomi_spool_used_bytes 2048\n'
          's3nomi_spool_max_bytes 21474836480\n'
          's3nomi_pending_uploads 2\n'
          's3nomi_tenant_used_bytes{tenant_id="tenant-a"} 999999\n'
          's3nomi_tenant_quota_bytes{tenant_id="tenant-a"} 1073741824\n'
          's3nomi_tenant_monthly_used_bytes{tenant_id="tenant-a"} 555555\n'
          's3nomi_tenant_monthly_quota_bytes{tenant_id="tenant-a"} 536870912\n';
      final unmatchedSingleMetrics = parseMetricsResponseForTenant(
        statusCode: 200,
        body: singleOtherTenantProm,
        tenantId: 'tenant-b',
      );
      expect(unmatchedSingleMetrics.isConnected, isTrue);
      expect(unmatchedSingleMetrics.spoolUsedBytes, equals(BigInt.from(2048)));
      expect(unmatchedSingleMetrics.pendingUploads, equals(BigInt.from(2)));
      expect(unmatchedSingleMetrics.tenantUsedBytes, isNull);
      expect(unmatchedSingleMetrics.tenantQuotaBytes, isNull);
      expect(unmatchedSingleMetrics.tenantMonthlyUsedBytes, isNull);
      expect(unmatchedSingleMetrics.tenantMonthlyQuotaBytes, isNull);

      // Legacy/mismatched `tenant="..."` label is rejected when `tenant_id` is expected
      const legacyLabelProm =
          's3nomi_spool_used_bytes 1024\n'
          's3nomi_tenant_used_bytes{tenant="driver-tenant"} 1048576\n'
          's3nomi_tenant_quota_bytes{tenant="driver-tenant"} 53687091200\n';
      final legacyLabelMetrics = parseMetricsResponseForTenant(
        statusCode: 200,
        body: legacyLabelProm,
        tenantId: 'driver-tenant',
      );
      expect(legacyLabelMetrics.tenantUsedBytes, isNull);
      expect(legacyLabelMetrics.tenantQuotaBytes, isNull);

      // Unlabeled metric lines still serve as single-metric fallback
      const unlabeledTenantProm =
          's3nomi_spool_used_bytes 1024\n'
          's3nomi_tenant_used_bytes 262144\n'
          's3nomi_tenant_quota_bytes 10737418240\n';
      final unlabeledMetrics = parseMetricsResponseForTenant(
        statusCode: 200,
        body: unlabeledTenantProm,
        tenantId: 'tenant-b',
      );
      expect(unlabeledMetrics.tenantUsedBytes, equals(BigInt.from(262144)));
      expect(unlabeledMetrics.tenantQuotaBytes, equals(BigInt.from(10737418240)));

      // 4. Stateful HTTP server emulating s3nomi auth (403 InvalidAccessKeyId / SignatureDoesNotMatch),
      //    --metrics-token (401/403 vs 200 OK), lazy bucket 404 NoSuchBucket -> PutObject materialization -> deleteBucket cleanup
      final remoteBuckets = <String, Map<String, Uint8List>>{
        'b_test': <String, Uint8List>{},
      };
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() async => server.close(force: true));

      server.listen((HttpRequest req) async {
        final authHeader = req.headers.value('authorization') ?? '';
        if (req.uri.path == '/metrics') {
          if (authHeader == 'Bearer valid-metrics-secret') {
            req.response.statusCode = 200;
            req.response.headers.contentType = ContentType.text;
            req.response.write(multiTenantProm);
          } else if (authHeader == 'Bearer forbidden-metrics-secret') {
            req.response.statusCode = 403;
            req.response.write('Forbidden');
          } else {
            req.response.statusCode = 401;
            req.response.write('Unauthorized');
          }
          await req.response.close();
          return;
        }

        if (!authHeader.contains('Credential=AKIA_ALIGN/')) {
          req.response.statusCode = 403;
          req.response.headers.contentType = ContentType('application', 'xml');
          if (authHeader.contains('Credential=AKIA_BAD_SIG/')) {
            req.response.write('<Error><Code>SignatureDoesNotMatch</Code></Error>');
          } else {
            req.response.write('<Error><Code>InvalidAccessKeyId</Code></Error>');
          }
          await req.response.close();
          return;
        }

        if (req.method == 'GET' && req.uri.path == '/') {
          final bucketXml = remoteBuckets.keys
              .map((b) => '<Bucket><Name>$b</Name></Bucket>')
              .join();
          req.response.statusCode = 200;
          req.response.headers.contentType = ContentType('application', 'xml');
          req.response.write(
            '<ListAllMyBucketsResult><Buckets>$bucketXml<Bucket><Name>__batch__</Name></Bucket></Buckets></ListAllMyBucketsResult>',
          );
          await req.response.close();
          return;
        }

        final segs = req.uri.pathSegments;
        if (segs.length == 1) {
          final b = segs.first;
          if (req.method == 'GET' && req.uri.queryParameters['list-type'] == '2') {
            final objs = remoteBuckets[b];
            if (objs == null) {
              req.response.statusCode = 404;
              req.response.headers.contentType = ContentType('application', 'xml');
              req.response.write('<Error><Code>NoSuchBucket</Code></Error>');
            } else {
              final contents = objs.entries
                  .map((e) => '<Contents><Key>${e.key}</Key><Size>${e.value.length}</Size><ETag>"e"</ETag></Contents>')
                  .join();
              req.response.statusCode = 200;
              req.response.headers.contentType = ContentType('application', 'xml');
              req.response.write('<ListBucketResult><IsTruncated>false</IsTruncated>$contents</ListBucketResult>');
            }
          } else {
            req.response.statusCode = 501;
            req.response.write('<Error><Code>NotImplemented</Code></Error>');
          }
          await req.response.close();
          return;
        }

        final b = segs.first;
        final k = segs.skip(1).join('/');
        if (req.method == 'PUT') {
          final builder = BytesBuilder(copy: false);
          await for (final chunk in req) {
            builder.add(chunk);
          }
          remoteBuckets.putIfAbsent(b, () => <String, Uint8List>{})[k] = builder.takeBytes();
          req.response.statusCode = 200;
          req.response.headers.set('etag', '"etag-$k"');
          await req.response.close();
        } else if (req.method == 'GET') {
          final existing = remoteBuckets[b]?[k];
          if (existing != null) {
            req.response.statusCode = 200;
            req.response.contentLength = existing.length;
            req.response.add(existing);
          } else {
            req.response.statusCode = 404;
            req.response.write('<Error><Code>NoSuchKey</Code></Error>');
          }
          await req.response.close();
        } else if (req.method == 'DELETE') {
          remoteBuckets[b]?.remove(k);
          req.response.statusCode = 204;
          await req.response.close();
        } else {
          req.response.statusCode = 404;
          await req.response.close();
        }
      });

      final endpoint = 'http://127.0.0.1:${server.port}';

      // 4a. Reject 403 InvalidAccessKeyId and 403 SignatureDoesNotMatch
      final badAkSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: endpoint,
          tenant: 'align-tenant',
          bucket: 'b_test',
          accessKey: 'WRONG_AK',
          secretKey: 'SK',
          passphrase: 'AlignPass!2026',
        ),
      );
      addTearDown(badAkSession.dispose);
      await expectLater(
        badAkSession.verifyAndConnect(),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );

      final badSigSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: endpoint,
          tenant: 'align-tenant',
          bucket: 'b_test',
          accessKey: 'AKIA_BAD_SIG',
          secretKey: 'WRONG_SK',
          passphrase: 'AlignPass!2026',
        ),
      );
      addTearDown(badSigSession.dispose);
      await expectLater(
        badSigSession.verifyAndConnect(),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('SignatureDoesNotMatch'))),
      );

      // 4b. Succeed when /metrics returns 401 or 403, and populate full telemetry with Bearer token
      final alignSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: endpoint,
          tenant: 'align-tenant',
          bucket: 'b_test',
          accessKey: 'AKIA_ALIGN',
          secretKey: 'SECRET_ALIGN',
          passphrase: 'AlignPass!2026',
        ),
      );
      addTearDown(alignSession.dispose);
      final st401 = await alignSession.verifyAndConnect();
      expect(st401.isConnected, isTrue);
      expect(st401.message, contains('metrics telemetry restricted'));

      alignSession.setMetricsToken(token: 'forbidden-metrics-secret');
      final st403 = await alignSession.verifyAndConnect();
      expect(st403.isConnected, isTrue);
      expect(st403.message, contains('metrics telemetry restricted'));

      alignSession.setMetricsToken(token: 'valid-metrics-secret');
      final st200 = await alignSession.verifyAndConnect();
      expect(st200.isConnected, isTrue);
      expect(st200.spoolMaxBytes, equals(BigInt.from(21474836480)));
      expect(alignSession.getQuotaInfo().totalBytes, equals(BigInt.from(32212254720)));

      // 4c. Lazy bucket lifecycle: addBucket('vault_1') -> 404 NoSuchBucket handled as empty -> PutObject materializes -> deleteBucket purges objects
      expect(await alignSession.addBucket(name: 'vault_1'), isTrue);
      expect(alignSession.currentBucket(), equals('vault_1'));
      expect(remoteBuckets.containsKey('vault_1'), isFalse);

      final alignSource = alignSession.objectStreamSource();
      final List<List<ObjectMetadata>> emptyPages;
      try {
        emptyPages = await streamGatewayObjects(
          source: alignSource,
        ).toList();
      } finally {
        alignSource.dispose();
      }
      expect(emptyPages, isEmpty);

      await alignSession.uploadObject(key: 'obj1.bin', rawBytes: [1, 2, 3, 4]);
      await alignSession.uploadObject(key: 'obj2.bin', rawBytes: [5, 6, 7, 8]);
      expect(
        remoteBuckets['vault_1']?.keys.toSet(),
        equals({'.s3nomi-vault-canary.v3', 'obj1.bin', 'obj2.bin'}),
      );
      expect(
        alignSession.listObjects().map((o) => o.key).toSet(),
        equals({'obj1.bin', 'obj2.bin'}),
      );

      expect(await alignSession.deleteBucket(name: 'vault_1'), isTrue);
      expect(alignSession.currentBucket(), equals('b_test'));
      expect(remoteBuckets['vault_1'], isEmpty);
    });

    test(
      'overwriting a committed object with a spooled upload ignores stale manifest datamap until new version commits',
      () async {
        var v2Committed = false;
        final manifestQueries = <String>[];
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        server.listen((HttpRequest req) async {
          if (req.method == 'PUT' && req.uri.path == '/overwrite-vault/doc.bin') {
            await req.drain<void>();
            req.response.statusCode = 200;
            req.response.headers.set('etag', '"etag-v2-spooled"');
            await req.response.close();
            return;
          }
          if (req.method == 'GET' && req.uri.path == '/_s3nomi/manifest/overwrite-vault') {
            manifestQueries.add(req.uri.query);
            final body = v2Committed
                ? jsonEncode([
                    {
                      'key': 'doc.bin',
                      'version_id': 'v2',
                      'is_latest': true,
                      'size': 68,
                      'etag': '"etag-v2"',
                      'datamap': '{"chunks":["v2-chunk"]}',
                      'batch_offset': 96,
                      'file_length': 68,
                      'created_at': '2026-11-11 00:01:00',
                    },
                    {
                      'key': 'doc.bin',
                      'version_id': 'v1',
                      'is_latest': false,
                      'size': 56,
                      'etag': '"etag-v1"',
                      'datamap': '{"chunks":["v1-chunk"]}',
                      'batch_offset': 16,
                      'file_length': 56,
                      'created_at': '2026-11-11 00:00:00',
                    },
                  ])
                : jsonEncode([
                    {
                      'key': 'doc.bin',
                      'version_id': 'v1',
                      'is_latest': false,
                      'size': 56,
                      'etag': '"etag-v1"',
                      'datamap': '{"chunks":["v1-chunk"]}',
                      'batch_offset': 16,
                      'file_length': 56,
                      'created_at': '2026-11-11 00:00:00',
                    },
                  ]);
            req.response
              ..statusCode = 200
              ..headers.contentType = ContentType.json
              ..write(body);
            await req.response.close();
            return;
          }
          req.response.statusCode = 404;
          await req.response.close();
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'overwrite-tenant',
            bucket: 'overwrite-vault',
            accessKey: 'AKIA_OW',
            secretKey: 'SECRET_OW',
            passphrase: 'OverwritePass!2026',
          ),
        );
        addTearDown(session.dispose);

        // Seed committed v1 object (size 56 = 8-byte plaintext + 48-byte v3 envelope)
        session.applyGatewaySnapshot(
          snapshot: GatewaySnapshot(
            buckets: const ['overwrite-vault'],
            objects: const [],
            objectsListed: false,
            datamapUpdates: const [],
            pendingUploads: BigInt.zero,
          ),
        );
        session.addObject(
          item: ObjectMetadata(
            key: 'doc.bin',
            sizeBytes: BigInt.from(56),
            lastModifiedEpochMs: 1000,
            dataMap: 'autonomi://{"chunks":["v1-chunk"]}',
            batchOffset: BigInt.from(16),
            fileLength: BigInt.from(56),
          ),
        );

        // Overwrite with a new 20-byte plaintext -> 68-byte v3 encrypted envelope (spooled)
        final overwritten = await session.uploadObject(
          key: 'doc.bin',
          rawBytes: List<int>.generate(20, (i) => 65 + i),
        );
        expect(overwritten.sizeBytes, equals(BigInt.from(68)));
        expect(overwritten.dataMap, equals('spooled'));
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

        // Poll while v2 is still spooled: stale v1 manifest entry must NOT overwrite "spooled"
        final staleUpdates = await session.fetchPendingDatamaps();
        expect(staleUpdates, isEmpty);
        expect(manifestQueries, equals(['versions=true']));
        final stillSpooled = session.listObjects().single;
        expect(stillSpooled.dataMap, equals('spooled'));
        expect(stillSpooled.sizeBytes, equals(BigInt.from(68)));
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

        // Once v2 commits, manifest poll resolves to v2's autonomi:// datamap and offset
        v2Committed = true;
        final committedUpdates = await session.fetchPendingDatamaps();
        expect(committedUpdates.length, equals(1));
        expect(
          session.applyDatamapUpdates(updates: committedUpdates),
          equals(BigInt.from(1)),
        );
        final resolved = session.listObjects().single;
        expect(resolved.dataMap, equals('autonomi://{"chunks":["v2-chunk"]}'));
        expect(resolved.batchOffset, equals(BigInt.from(96)));
        expect(resolved.fileLength, equals(BigInt.from(68)));
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));
      },
    );

    test(
      'updateConfig purges stale buckets, objects, and quota across tenant/endpoint/accessKey changes and preserves pre-derived vault key',
      () {
        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: 'http://127.0.0.1:18080',
            tenant: 'tenant-one',
            bucket: 't1-primary',
            accessKey: 'AKIA_T1',
            secretKey: 'SECRET_T1',
            passphrase: 'TenantOneVaultPass!2026',
          ),
        );
        addTearDown(session.dispose);

        session.addObject(
          item: ObjectMetadata(
            key: 't1_secret.bin',
            sizeBytes: BigInt.from(2048),
            lastModifiedEpochMs: 1000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(2048),
          ),
        );
        session.applyGatewaySnapshot(
          snapshot: GatewaySnapshot(
            buckets: const ['t1-primary', 't1-secondary'],
            objects: const [],
            objectsListed: false,
            datamapUpdates: const [],
            tenantUsedBytes: BigInt.from(16384),
            tenantQuotaBytes: BigInt.from(1048576),
            pendingUploads: BigInt.from(3),
            spoolUsedBytes: BigInt.from(4096),
            spoolMaxBytes: BigInt.from(65536),
          ),
        );
        expect(session.listBuckets(), containsAll(['t1-primary', 't1-secondary']));
        expect(session.listObjects().length, equals(1));
        expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(16384)));
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(3)));

        // Reconnect as tenant-two: all tenant-one buckets, cached objects, and telemetry must be cleared.
        session.updateConfig(
          config: const ConnectionConfig(
            endpoint: 'http://127.0.0.1:18080',
            tenant: 'tenant-two',
            bucket: 't2-vault',
            accessKey: 'AKIA_T2',
            secretKey: 'SECRET_T2',
            passphrase: 'TenantTwoVaultPass!2026',
          ),
        );
        expect(session.currentBucket(), equals('t2-vault'));
        expect(session.listBuckets(), equals(['t2-vault']));
        expect(session.listObjects(), isEmpty);
        expect(session.getQuotaInfo().usedBytes, equals(BigInt.zero));
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));

        // Pre-derived key via withDerivedKey is preserved when updating bucket with empty passphrase.
        final rawKey = U8Array32(Uint8List.fromList(List<int>.generate(32, (i) => i + 1)));
        final workerSession = S3NomiSession.withDerivedKey(
          config: const ConnectionConfig(
            endpoint: 'http://127.0.0.1:18080',
            tenant: 'worker-tenant',
            bucket: 'worker-b1',
            accessKey: 'AKIA_W',
            secretKey: 'SECRET_W',
            passphrase: '',
          ),
          derivedKey: rawKey,
        );
        addTearDown(workerSession.dispose);
        expect(workerSession.hasVaultKey(), isTrue);
        final cfg = workerSession.getConfig();
        expect(cfg.passphrase, isEmpty);

        workerSession.updateConfig(
          config: ConnectionConfig(
            endpoint: cfg.endpoint,
            tenant: cfg.tenant,
            bucket: 'worker-b2',
            accessKey: cfg.accessKey,
            secretKey: cfg.secretKey,
            passphrase: '',
          ),
        );
        expect(workerSession.currentBucket(), equals('worker-b2'));
        expect(workerSession.hasVaultKey(), isTrue);
        expect(workerSession.deriveVaultKey(), equals(rawKey));
      },
    );

    test(
      'pendingUploads accounting stays exact across overwrites, folder creation, batch/folder deletes, and bucket deletes',
      () async {
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        server.listen((HttpRequest req) async {
          await req.drain<void>();
          final isSync = req.headers.value('x-s3nomi-sync') == 'true';
          if (req.method == 'PUT') {
            req.response.statusCode = 200;
            req.response.headers.set('etag', '"etag-7-3"');
            if (isSync) {
              req.response.headers.set(
                'x-amz-meta-datamap',
                'autonomi://{"chunks":["sync-chunk-7-3"]}',
              );
            }
            await req.response.close();
          } else if (req.method == 'DELETE') {
            req.response.statusCode = 204;
            await req.response.close();
          } else if (req.method == 'GET' &&
              req.uri.queryParameters['list-type'] == '2') {
            final xml =
                '<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>';
            req.response.statusCode = 200;
            req.response.headers.contentType = ContentType('application', 'xml');
            req.response.write(xml);
            await req.response.close();
          } else {
            req.response.statusCode = 404;
            await req.response.close();
          }
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'pending-7-3-tenant',
            bucket: 'pending-vault',
            accessKey: 'AKIA_P73',
            secretKey: 'SECRET_P73',
            passphrase: 'PendingVaultPass!2026',
          ),
        );
        addTearDown(session.dispose);

        // Restricted /metrics fallback (pending_uploads == None) tracks local uncommitted count.
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));
        expect(await session.createFolder(folderPath: 'reports/'), isTrue);
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

        // Seed baseline from /metrics (1 pending).
        session.applyGatewaySnapshot(
          snapshot: GatewaySnapshot(
            buckets: const ['pending-vault'],
            objects: const [],
            objectsListed: false,
            datamapUpdates: const [],
            pendingUploads: BigInt.one,
          ),
        );

        // Fast-mode upload adds 1 spooled object -> 2 pending.
        final fastObj = await session.uploadObject(
          key: 'reports/q1.bin',
          rawBytes: const [1, 2, 3, 4],
        );
        expect(fastObj.dataMap, equals('spooled'));
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(2)));

        // Overwriting spooled `reports/q1.bin` via Sync Mode commits immediately -> 1 pending.
        final syncObj = await session.uploadObjectSync(
          key: 'reports/q1.bin',
          rawBytes: const [5, 6, 7, 8, 9],
        );
        expect(syncObj.dataMap, startsWith('autonomi://'));
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

        // Add two spooled objects via addObject -> 3 pending, then batch-remove one -> 2 pending.
        session.addObject(
          item: ObjectMetadata(
            key: 'reports/q2.bin',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: 2000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
        );
        session.addObject(
          item: ObjectMetadata(
            key: 'scratch.bin',
            sizeBytes: BigInt.from(64),
            lastModifiedEpochMs: 2100,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(64),
          ),
        );
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(3)));

        expect(
          session.removeLocalObjects(keys: const ['scratch.bin']),
          equals(BigInt.one),
        );
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(2)));

        // Removing folder `reports/` removes `reports/` (spooled), `reports/q2.bin` (spooled),
        // and `reports/q1.bin` (committed) -> 0 pending.
        expect(
          session.removeLocalFolder(folderPrefix: 'reports/'),
          equals(BigInt.from(3)),
        );
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));

        // Deleting a bucket containing spooled objects decrements pendingUploads back to 0.
        expect(await session.addBucket(name: 'temp-vault'), isTrue);
        session.addObject(
          item: ObjectMetadata(
            key: 'temp.bin',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 3000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));
        expect(await session.deleteBucket(name: 'temp-vault'), isTrue);
        expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));
      },
    );

    test(
      'object keys and folder prefixes preserve leading and trailing spaces without colliding with trimmed keys',
      () async {
        final store = <String, List<int>>{};
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        server.listen((HttpRequest req) async {
          final bodyBytes = await req.fold<List<int>>(
            <int>[],
            (prev, chunk) => prev..addAll(chunk),
          );
          final rawPath = req.requestedUri.path;
          if (req.method == 'PUT') {
            store[rawPath] = bodyBytes;
            req.response.statusCode = 200;
            req.response.headers.set('etag', '"etag-space"');
            await req.response.close();
          } else if (req.method == 'GET' && store.containsKey(rawPath)) {
            final payload = store[rawPath]!;
            req.response.statusCode = 200;
            req.response.contentLength = payload.length;
            req.response.add(payload);
            await req.response.close();
          } else if (req.method == 'DELETE') {
            store.remove(rawPath);
            req.response.statusCode = 204;
            await req.response.close();
          } else {
            req.response.statusCode = 404;
            await req.response.close();
          }
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'space-tenant',
            bucket: 'space-vault',
            accessKey: 'AKIA_SPACE',
            secretKey: 'SECRET_SPACE',
            passphrase: 'SpacePreservationVault!2026',
          ),
        );
        addTearDown(session.dispose);

        await session.uploadObject(
          key: 'report.txt',
          rawBytes: utf8.encode('exact-report'),
        );
        await session.uploadObject(
          key: ' report.txt ',
          rawBytes: utf8.encode('spaced-report'),
        );
        expect(session.listObjects().length, equals(2));

        // Both keys decrypt to their own distinct payloads.
        final decExact = await session.downloadObjectToPayload(key: 'report.txt');
        addTearDown(decExact.dispose);
        final decSpaced = await session.downloadObjectToPayload(key: ' report.txt ');
        addTearDown(decSpaced.dispose);
        expect(utf8.decode(decExact.intoBytes()), equals('exact-report'));
        expect(utf8.decode(decSpaced.intoBytes()), equals('spaced-report'));

        // Deleting `' report.txt '` must NOT delete `'report.txt'`.
        expect(await session.removeObject(key: ' report.txt '), isTrue);
        expect(
          session.listObjects().map((o) => o.key).toList(),
          equals(['report.txt']),
        );
        final decExactAfter = await session.downloadObjectToPayload(key: 'report.txt');
        addTearDown(decExactAfter.dispose);
        expect(utf8.decode(decExactAfter.intoBytes()), equals('exact-report'));
      },
    );

    test(
      'downloadObjectToPayload retries truncated HTTP GET bodies and decrypts full payload on retry',
      () async {
        final rawSocketServer = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() async {
          await rawSocketServer.close();
        });

        Uint8List? storedCiphertext;
        int getAttempt = 0;

        rawSocketServer.listen((Socket client) async {
          final buffer = BytesBuilder(copy: false);
          int? expectedBodyLen;
          int? headerEndIdx;

          await for (final chunk in client) {
            buffer.add(chunk);
            final bytes = buffer.toBytes();
            if (headerEndIdx == null) {
              for (int i = 0; i + 3 < bytes.length; i++) {
                if (bytes[i] == 13 &&
                    bytes[i + 1] == 10 &&
                    bytes[i + 2] == 13 &&
                    bytes[i + 3] == 10) {
                  headerEndIdx = i + 4;
                  final hdrStr = ascii.decode(bytes.sublist(0, i), allowInvalid: true);
                  final match = RegExp(
                    r'content-length:\s*(\d+)',
                    caseSensitive: false,
                  ).firstMatch(hdrStr);
                  expectedBodyLen = match != null ? int.parse(match.group(1)!) : 0;
                  break;
                }
              }
            }
            if (headerEndIdx != null &&
                bytes.length >= headerEndIdx + (expectedBodyLen ?? 0)) {
              break;
            }
          }

          final allBytes = buffer.toBytes();
          final hdrEnd = headerEndIdx ?? allBytes.length;
          final reqHeaders = ascii.decode(allBytes.sublist(0, hdrEnd), allowInvalid: true);
          final firstLine = reqHeaders.split('\r\n').first;

          if (firstLine.startsWith('PUT ')) {
            storedCiphertext = Uint8List.fromList(allBytes.sublist(hdrEnd));
            client.write(
              'HTTP/1.1 200 OK\r\n'
              'ETag: "etag-trunc-test"\r\n'
              'x-amz-meta-datamap: autonomi://{"chunks":["c_trunc"]}\r\n'
              'Content-Length: 0\r\n'
              'Connection: close\r\n\r\n',
            );
            await client.flush();
            await client.close();
          } else if (firstLine.startsWith('GET ')) {
            getAttempt++;
            final body = storedCiphertext ?? Uint8List(0);
            client.write(
              'HTTP/1.1 200 OK\r\n'
              'Content-Type: application/octet-stream\r\n'
              'Content-Length: ${body.length}\r\n'
              'Connection: close\r\n\r\n',
            );
            if (getAttempt == 1) {
              // First GET attempt: send only half the ciphertext and close socket prematurely.
              client.add(body.sublist(0, body.length ~/ 2));
            } else {
              // Second GET attempt: send full ciphertext.
              client.add(body);
            }
            await client.flush();
            await client.close();
          } else {
            client.write('HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
            await client.flush();
            await client.close();
          }
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${rawSocketServer.port}',
            tenant: 'trunc-tenant',
            bucket: 'trunc-bucket',
            accessKey: 'AKIA_TRUNC',
            secretKey: 'SECRET_TRUNC',
            passphrase: 'TruncTestPassphrase!2026',
          ),
        );
        addTearDown(session.dispose);

        final plaintext = List<int>.generate(512, (i) => (i * 37 + 11) & 0xFF);
        final uploaded = await session.uploadObjectMode(
          key: 'large_stream.bin',
          rawBytes: plaintext,
          isSync: false,
        );
        expect(uploaded.key, equals('large_stream.bin'));
        expect(storedCiphertext, isNotNull);

        final downloaded = await session.downloadObjectToPayload(key: 'large_stream.bin');
        addTearDown(downloaded.dispose);
        expect(downloaded.intoBytes(), equals(plaintext));
        expect(getAttempt, equals(2));
      },
    );

    test(
      'Cross-bucket download isolation and worker session download without pre-populated local objects',
      () async {
        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'bucket-alpha',
            passphrase: 'CrossBucketDartPass!2026',
          ),
        );
        addTearDown(session.dispose);

        expect(await session.addBucket(name: 'bucket-beta'), isTrue);

        final alphaBytes = Uint8List.fromList('Alpha bucket confidential payload'.codeUnits);
        final betaBytes = Uint8List.fromList('Beta bucket DIFFERENT payload'.codeUnits);

        final alphaPayload = S3NomiPayload(data: alphaBytes);
        addTearDown(alphaPayload.dispose);
        await session.uploadPayload(
          key: 'shared/doc.bin',
          payload: alphaPayload,
          bucket: 'bucket-alpha',
        );
        final betaPayload = S3NomiPayload(data: betaBytes);
        addTearDown(betaPayload.dispose);
        await session.uploadPayload(
          key: 'shared/doc.bin',
          payload: betaPayload,
          bucket: 'bucket-beta',
        );

        // Switch active bucket to bucket-beta while downloading from bucket-alpha.
        session.selectBucket(name: 'bucket-beta');
        expect(session.currentBucket(), equals('bucket-beta'));

        final payloadFromAlpha = await session.downloadObjectToPayload(
          key: 'shared/doc.bin',
          bucket: 'bucket-alpha',
        );
        addTearDown(payloadFromAlpha.dispose);
        expect(payloadFromAlpha.intoBytes(), equals(alphaBytes));

        final tempDir = Directory.systemTemp.createTempSync('s3nomi_cross_bucket_dart_');
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final targetAlphaPath = '${tempDir.path}/alpha_doc.bin';
        final savedAlphaPath = await session.downloadObjectToPath(
          key: 'shared/doc.bin',
          targetPath: targetAlphaPath,
          overwrite: false,
          bucket: 'bucket-alpha',
        );
        expect(File(savedAlphaPath).readAsBytesSync(), equals(alphaBytes));

        final dlDir = Directory('${tempDir.path}/downloads')..createSync();
        session.setDownloadsDirOverride(path: dlDir.path);
        final savedDownloadsPath = await session.downloadObjectToDownloadsFolder(
          key: 'shared/doc.bin',
          bucket: 'bucket-alpha',
        );
        expect(savedDownloadsPath.startsWith(dlDir.path), isTrue);
        expect(File(savedDownloadsPath).readAsBytesSync(), equals(alphaBytes));

        // Fresh worker session created via withDerivedKey has an empty local `objects` list,
        // yet must still download remote objects from any target bucket.
        final derivedKey = session.deriveVaultKey();
        final workerSession = S3NomiSession.withDerivedKey(
          config: mockServer.config(
            bucket: 'bucket-alpha',
            passphrase: '',
            reset: false,
          ),
          derivedKey: derivedKey,
        );
        addTearDown(workerSession.dispose);
        expect(workerSession.listObjects(), isEmpty);

        final workerAlphaPayload = await workerSession.downloadObjectToPayload(
          key: 'shared/doc.bin',
        );
        addTearDown(workerAlphaPayload.dispose);
        expect(workerAlphaPayload.intoBytes(), equals(alphaBytes));

        final targetBetaPath = '${tempDir.path}/beta_doc.bin';
        final savedBetaPath = await workerSession.downloadObjectToPath(
          key: 'shared/doc.bin',
          targetPath: targetBetaPath,
          overwrite: false,
          bucket: 'bucket-beta',
        );
        expect(File(savedBetaPath).readAsBytesSync(), equals(betaBytes));
      },
    );

    test(
      'fetchPendingDatamaps, applyDatamapUpdates, listObjects, and renderDrmViewportFromS3Object accept explicit bucket and survive active bucket switch',
      () async {
        final storedBodies = <String, Uint8List>{};
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() async => server.close(force: true));

        server.listen((HttpRequest req) async {
          final path = req.uri.path;
          if (path.startsWith('/_s3nomi/manifest/')) {
            req.response.statusCode = 501;
            await req.response.close();
            return;
          }
          if (req.method == 'PUT') {
            final builder = BytesBuilder(copy: false);
            await for (final chunk in req) {
              builder.add(chunk);
            }
            storedBodies[path] = builder.takeBytes();
            req.response.statusCode = 200;
            req.response.headers.set('etag', '"etag-1"');
            await req.response.close();
          } else if (req.method == 'HEAD') {
            if (path == '/bucket-alpha/pending.rs') {
              req.response.statusCode = 200;
              req.response.headers.set(
                'x-amz-meta-datamap',
                'autonomi://confirmed-alpha-datamap',
              );
              req.response.headers.set('x-amz-meta-batch-offset', '32');
              req.response.headers.set('x-amz-meta-file-length', '96');
            } else {
              req.response.statusCode = 404;
            }
            await req.response.close();
          } else if (req.method == 'GET') {
            final body = storedBodies[path];
            if (body != null) {
              req.response.statusCode = 200;
              req.response.contentLength = body.length;
              req.response.add(body);
            } else {
              req.response.statusCode = 404;
            }
            await req.response.close();
          } else {
            req.response.statusCode = 200;
            await req.response.close();
          }
        });

        const passphrase = 'BucketScopeTestPass!2026';
        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'tenant-scope',
            bucket: 'bucket-alpha',
            accessKey: 'AKIA_TEST',
            secretKey: 'SECRET_TEST',
            passphrase: passphrase,
          ),
        );
        addTearDown(session.dispose);

        final alphaScopePayload = S3NomiPayload(
          data: Uint8List.fromList('fn alpha_only() {}\n'.codeUnits),
        );
        addTearDown(alphaScopePayload.dispose);
        await session.uploadPayload(
          key: 'pending.rs',
          payload: alphaScopePayload,
          bucket: 'bucket-alpha',
        );
        final betaScopePayload = S3NomiPayload(
          data: Uint8List.fromList(
            'fn beta_line_1() {}\nfn beta_line_2() {}\nfn beta_line_3() {}\n'
                .codeUnits,
          ),
        );
        addTearDown(betaScopePayload.dispose);
        await session.uploadPayload(
          key: 'pending.rs',
          payload: betaScopePayload,
          bucket: 'bucket-beta',
        );

        // Switch active bucket to bucket-beta before fetching/applying datamaps and rendering DRM for bucket-alpha.
        session.selectBucket(name: 'bucket-beta');
        expect(session.currentBucket(), equals('bucket-beta'));

        final updates = await session.fetchPendingDatamaps(
          bucket: 'bucket-alpha',
        );
        expect(updates.length, equals(1));
        expect(
          updates.first.dataMap,
          equals('autonomi://confirmed-alpha-datamap'),
        );

        final updatedCount = session.applyDatamapUpdates(
          updates: updates,
          bucket: 'bucket-alpha',
        );
        expect(updatedCount, equals(BigInt.one));

        final alphaObjects = session.listObjects(bucket: 'bucket-alpha');
        final betaObjects = session.listObjects(bucket: 'bucket-beta');
        expect(
          alphaObjects.single.dataMap,
          equals('autonomi://confirmed-alpha-datamap'),
        );
        expect(betaObjects.single.dataMap, equals('spooled'));

        final drmFrame = await renderDrmViewportFromS3Object(
          session: session,
          objectKey: 'pending.rs',
          tenantId: 'tenant-scope',
          lineOffset: BigInt.zero,
          viewportWidth: 640,
          viewportHeight: 360,
          fontSize: 14.0,
          bucket: 'bucket-alpha',
        );
        expect(drmFrame.totalLines, equals(BigInt.one));
        expect(drmFrame.watermarkDetected, isTrue);
      },
    );

    testWidgets(
      'ConnectionView rejects cleared passphrase and cross-tenant pre-derived key reuse while preserving same-tenant pre-derived key on bucket switch',
      (WidgetTester tester) async {
        // 1. Session with a configured passphrase: clearing the passphrase in ConnectionView must be rejected.
        final sessionWithPass = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: 'http://127.0.0.1:18080',
            tenant: 'tenant-a',
            bucket: 'bucket-a',
            accessKey: 'AKIA_A',
            secretKey: 'SECRET_A',
            passphrase: 'InitialPassphrase!2026',
          ),
        );
        addTearDown(sessionWithPass.dispose);
        var connectedCount = 0;

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: sessionWithPass,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Clear the passphrase input field and tap Connect
        await tester.enterText(find.byKey(AppKeys.inputPassphrase), '');
        await tester.pump();
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettle();

        expect(connectedCount, equals(0));
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.textContaining('passphrase'),
          findsWidgets,
        );

        // 2. Session initialized with a pre-derived key (empty passphrase): changing tenant with empty passphrase must be rejected.
        late U8Array32 prederivedKey;
        await tester.runAsync(() async {
          prederivedKey = await S3NomiPayload.deriveKeyFromPassphrase(
            passphrase: 'PrederivedMasterKey!2026',
            tenantId: 'tenant-one',
          );
        });
        final workerSession = S3NomiSession.withDerivedKey(
          config: const ConnectionConfig(
            endpoint: 'http://127.0.0.1:18080',
            tenant: 'tenant-one',
            bucket: 'bucket-one',
            accessKey: 'AKIA_ONE',
            secretKey: 'SECRET_ONE',
            passphrase: '',
          ),
          derivedKey: prederivedKey,
        );
        addTearDown(workerSession.dispose);
        expect(workerSession.hasVaultKey(), isTrue);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: workerSession,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Change tenant while leaving passphrase empty -> must be rejected to prevent cross-tenant vault key leak!
        await tester.enterText(
          find.byKey(AppKeys.inputTenant),
          'tenant-two',
        );
        await tester.pump();
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettle();

        expect(connectedCount, equals(0));
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        // Original session config and pre-derived key must remain untouched because validation failed before updateConfig
        expect(workerSession.getConfig().tenant, equals('tenant-one'));
        expect(workerSession.hasVaultKey(), isTrue);
        expect(workerSession.deriveVaultKey(), equals(prederivedKey));
      },
    );

    test(
      'MockS3Server verifies real AWS SigV4 HMAC-SHA256 signatures and validateEndpoint/fromFile reject removed wasm RPC schemes',
      () async {
        // 1. Removed wasm-ctl:// and wasm-write:// test RPC URIs must fail validation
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

        // 2. Real SigV4 verification in MockS3Server:
        //    - Unknown accessKey -> 403 InvalidAccessKeyId
        //    - Registered accessKey ('AKIA_MOCK_TEST') with wrong secretKey -> 403 SignatureDoesNotMatch
        //    - Registered accessKey with matching secretKey -> 200 OK
        final badAkSession = S3NomiSession(
          config: mockServer.config(
            bucket: 'sigv4-verify-bucket',
            accessKey: 'AKIA_UNKNOWN_TEST_KEY_999',
            secretKey: 'wrong-secret-for-unknown-ak',
          ),
        );
        // Because config() registers non-wrong keys, test an unregistered key by resetting or using a fresh session:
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
      },
    );

    test(
      'Chunked v3 STREAM S3 Multipart Upload (> 8 MiB) and HTTP Range (If-Match) StreamingDownloadSession round-trip via MockS3Server',
      () async {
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

        // 9 MiB + 123 bytes -> 2 STREAM frames (8 MiB + ~1 MiB) uploaded via S3 Multipart Upload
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
        // 32-byte header + totalPlainLen + 2 * 16-byte Poly1305 tags
        expect(uploaded.sizeBytes, equals(BigInt.from(32 + totalPlainLen + 32)));

        // 1. Streaming file download (.part + hard_link)
        final dstFile = File('${tempDir.path}/restored_9mib.bin');
        final savedPath = await session.downloadObjectToPath(
          key: 'archives/large_9mib.bin',
          targetPath: dstFile.path,
          overwrite: false,
        );
        expect(File(savedPath).readAsBytesSync(), equals(srcBytes));

        // 2. StreamingDownloadSession (Range + If-Match)
        final dl = await session.beginStreamingDownload(
          key: 'archives/large_9mib.bin',
        );
        try {
          expect(dl.totalPlaintextBytes(), equals(BigInt.from(totalPlainLen)));
          expect(dl.totalChunks(), equals(2));
          final out = BytesBuilder(copy: false);
          while (true) {
            final chunk = await session.readNextStreamingDownloadChunk(download: dl);
            if (chunk == null) break;
            out.add(chunk);
          }
          expect(out.takeBytes(), equals(srcBytes));
          expect(dl.blake3Hex().length, equals(64));
        } finally {
          dl.dispose();
        }
      },
    );
  });
}
