import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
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
  });
}
