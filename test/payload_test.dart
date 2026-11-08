import 'dart:io';
import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';

void main() {
  setUpAll(() async {
    await RustLib.init();
  });

  group('S3NomiPayload RustAutoOpaque Tests', () {
    test('low entropy plaintext fails S3nomi validation', () {
      final plaintext = Uint8List(2048)..fillRange(0, 2048, 65); // All 'A's
      final payload = S3NomiPayload(data: plaintext);

      expect(payload.len(), BigInt.from(2048));
      expect(payload.isEmpty(), isFalse);

      final entropy = payload.computeEntropy();
      expect(entropy, equals(0.0));

      final isValid = payload.isEntropyValid();
      expect(isValid, isFalse);
    });

    test('random bytes satisfy S3nomi entropy >= 7.9', () {
      final payload = S3NomiPayload.randomBytes(len: BigInt.from(4096));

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

      final chunk1 = payload.sliceChunk(
        offset: BigInt.from(0),
        length: BigInt.from(50),
      );
      expect(chunk1.len(), BigInt.from(50));

      final chunk2 = payload.sliceChunk(
        offset: BigInt.from(50),
        length: BigInt.from(50),
      );
      expect(chunk2.len(), BigInt.from(50));

      final chunk1Bytes = chunk1.intoBytes();
      expect(chunk1Bytes, equals(data.sublist(0, 50)));

      final chunk2Bytes = chunk2.intoBytes();
      expect(chunk2Bytes, equals(data.sublist(50, 100)));
    });

    test('BLAKE3 digest verification', () {
      final hello = Uint8List.fromList('hello world'.codeUnits);
      final payload = S3NomiPayload(data: hello);

      final digest = payload.blake3Digest();
      expect(
        digest,
        equals('d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24'),
      );
    });

    test('Passphrase encryption with fresh CSPRNG nonce and BLAKE3 KDF roundtrip', () {
      final raw = Uint8List.fromList(List.filled(4096, 88));
      final payload = S3NomiPayload(data: raw);
      const passphrase = 'UltraSecureVaultPassphrase!2026';

      // Verify KDF consistency and CSPRNG nonce uniqueness across bridge
      final key1 = S3NomiPayload.deriveKeyFromPassphrase(passphrase: passphrase);
      final key2 = S3NomiPayload.deriveKeyFromPassphrase(passphrase: passphrase);
      expect(key1, equals(key2));

      final nonce1 = S3NomiPayload.generateNonce();
      final nonce2 = S3NomiPayload.generateNonce();
      expect(nonce1, isNot(equals(nonce2)));

      // Encrypt with passphrase
      final nonce = payload.encryptWithPassphrase(passphrase: passphrase);
      expect(payload.isEntropyValid(), isTrue);
      expect(payload.computeEntropy(), greaterThanOrEqualTo(7.9));

      // Decrypt with passphrase and nonce
      payload.decryptWithPassphrase(passphrase: passphrase, nonce: nonce);
      expect(payload.intoBytes(), equals(raw));
    });

    test('Zero-Copy: S3NomiPayload.fromFile loads directly in Rust without Dart byte copies', () {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_zero_copy_dart_');
      final file = File('${tempDir.path}/test_zero_copy.bin');
      final data = Uint8List.fromList(List.generate(2048, (i) => i % 256));
      file.writeAsBytesSync(data);

      final payload = S3NomiPayload.fromFile(filePath: file.path);
      expect(payload.len(), BigInt.from(2048));
      expect(payload.isEmpty(), isFalse);
      expect(payload.intoBytes(), equals(data));

      tempDir.deleteSync(recursive: true);
    });

    test('Zero-Copy: S3NomiSession uploadPayload and uploadFileFromPath operate via opaque handles', () async {
      final config = ConnectionConfig.defaultConfig();
      final session = S3NomiSession(config: config);

      // 1. Upload via S3NomiPayload handle
      final raw = Uint8List.fromList(List.filled(1024, 77));
      final payload = S3NomiPayload(data: raw);
      final meta1 = await session.uploadPayload(key: 'opaque_payload.bin', payload: payload);
      expect(meta1.key, equals('opaque_payload.bin'));
      expect(meta1.sizeBytes, BigInt.from(1024 + 28)); // 1024 + 12-byte nonce + 16-byte Poly1305 MAC

      // 2. Upload via file path directly in Rust
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_upload_file_');
      final file = File('${tempDir.path}/source.bin');
      file.writeAsBytesSync(Uint8List.fromList(List.filled(512, 99)));

      final meta2 = await session.uploadFileFromPath(key: 'direct_disk.bin', filePath: file.path);
      expect(meta2.key, equals('direct_disk.bin'));
      expect(meta2.sizeBytes, BigInt.from(512 + 28)); // 512 + 12-byte nonce + 16-byte Poly1305 MAC

      // Mode variations
      final meta3 = await session.uploadFileFromPathMode(key: 'disk_sync.bin', filePath: file.path, isSync: true);
      expect(meta3.key, equals('disk_sync.bin'));

      final meta4 = await session.uploadPayloadMode(key: 'payload_sync.bin', payload: payload, isSync: true);
      expect(meta4.key, equals('payload_sync.bin'));

      // 3. 0-byte file upload must produce a 28-byte encrypted envelope and not a folder-marker
      final emptyFile = File('${tempDir.path}/empty_zero.txt');
      emptyFile.writeAsBytesSync(const []);
      final emptyPayload = S3NomiPayload.fromFile(filePath: emptyFile.path);
      expect(emptyPayload.isEmpty(), isTrue);
      expect(emptyPayload.isEntropyValid(), isFalse);
      emptyPayload.encryptEnvelope(passphrase: 'TestVaultPass!2026');
      expect(emptyPayload.len(), BigInt.from(28));
      expect(emptyPayload.isEntropyValid(), isTrue);

      final metaEmpty = await session.uploadFileFromPath(key: 'empty_zero.txt', filePath: emptyFile.path);
      expect(metaEmpty.key, equals('empty_zero.txt'));
      expect(metaEmpty.sizeBytes, BigInt.from(28));
      expect(metaEmpty.dataMap.startsWith('autonomi://folder-marker/'), isFalse);

      final metaEmptySync = await session.putObjectSync(
        key: 'empty_sync.txt',
        payloadLen: BigInt.zero,
        blake3Hash: '0123456789abcdef0123456789abcdef',
      );
      expect(metaEmptySync.sizeBytes, BigInt.from(28));
      expect(metaEmptySync.dataMap.startsWith('autonomi://folder-marker/'), isFalse);

      tempDir.deleteSync(recursive: true);
    });

    test('1..35 byte encrypted envelopes pass entropy validation while 70..500 byte unencrypted ASCII plaintexts are rejected', () {
      // 1. 1..35 byte plaintexts encrypted via encryptEnvelope (len 29..63) and 45..79 byte salted
      //    envelopes compute genuine Shannon entropy (> 0.0 and < 7.9, without synthetic BLAKE3 XOF)
      //    and satisfy isEntropyValid().
      for (final ptLen in [1, 5, 12, 24, 35]) {
        final pt = Uint8List.fromList(List.generate(ptLen, (i) => 97 + (i % 26)));
        final payload = S3NomiPayload(data: pt);
        expect(payload.isEntropyValid(), isFalse);

        payload.encryptEnvelope(passphrase: 'SmallEnvelopePass!2026');
        expect(payload.len(), BigInt.from(ptLen + 28));
        final entropy = payload.computeEntropy();
        expect(entropy, greaterThan(0.0));
        expect(entropy, lessThan(7.9));
        expect(payload.isEntropyValid(), isTrue);

        final saltedEnvelope = S3NomiPayload.randomBytes(len: BigInt.from(ptLen + 44));
        expect(saltedEnvelope.len().toInt(), inInclusiveRange(45, 79));
        expect(saltedEnvelope.computeEntropy(), greaterThan(0.0));
        expect(saltedEnvelope.isEntropyValid(), isTrue);
      }

      // 2. 70..500 byte unencrypted ASCII plaintexts with 19+ distinct characters (entropy >= 4.2)
      //    must report true Shannon entropy (< 6.0, not ~7.95) and fail isEntropyValid().
      const sentence =
          'The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA.\n';
      for (final len in [70, 120, 255, 300, 500]) {
        final repeated = (sentence * ((len ~/ sentence.length) + 2)).substring(0, len);
        final asciiPayload = S3NomiPayload(data: Uint8List.fromList(repeated.codeUnits));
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
      expect(pdfPayload.isEntropyValid(), isFalse);
      pdfPayload.encryptEnvelope(passphrase: 'PdfVaultPass!2026');
      expect(pdfPayload.isEntropyValid(), isTrue);
    });
  });
}
