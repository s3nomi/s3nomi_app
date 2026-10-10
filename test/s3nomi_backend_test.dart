import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'test_helpers/s3nomi_fixture.dart';

void main() {
  late S3nomiTestFixture fixture;

  setUpAll(() async {
    await RustLib.init();
    final port = await S3nomiTestFixture.findAvailablePort();
    fixture = S3nomiTestFixture(port: port);
    await fixture.start();
  });

  tearDownAll(() async {
    await fixture.stop();
  });

  group('Real S3nomi Backend Integration', () {
    test('s3nomi daemon health metrics check', () async {
      final client = HttpClient();
      final req = await client.getUrl(
        Uri.parse('${fixture.credentials.endpoint}/metrics'),
      );
      final resp = await req.close();
      expect(resp.statusCode, equals(200));

      final body = await resp.transform(SystemEncoding().decoder).join();
      expect(body, contains('s3nomi_spool_max_bytes'));
      expect(body, contains('s3nomi_spool_used_bytes'));
      client.close();
    });

    test('high entropy payload meets s3nomi zero-knowledge requirement', () {
      // Create high-entropy 64KB payload using RustAutoOpaque
      final payload = S3NomiPayload.randomBytes(len: BigInt.from(65536));
      expect(payload.len(), BigInt.from(65536));

      // Must satisfy S3nomi's Shannon entropy threshold (>= 7.9)
      final isValid = payload.isEntropyValid();
      expect(isValid, isTrue);

      final entropy = payload.computeEntropy();
      expect(entropy, greaterThan(7.9));

      // Slicing into 16KB parts for multipart upload emulation
      final part1 = payload.sliceChunk(
        offset: BigInt.from(0),
        length: BigInt.from(16384),
      );
      expect(part1.len(), BigInt.from(16384));
      expect(part1.isEntropyValid(), isTrue);

      final hash = payload.blake3Digest();
      expect(hash.length, equals(64));
    });

    test('tenant credentials provisioned correctly', () {
      expect(fixture.credentials.accessKey, isNotEmpty);
      expect(fixture.credentials.secretKey, isNotEmpty);
      expect(fixture.credentials.bucket, equals('test-bucket'));
      expect(fixture.credentials.tenant, equals('test-tenant'));
    });

    test('dynamic tenant onboarding within test framework', () async {
      final secondTenant = await fixture.onboardTenant(
        'dynamic-tenant-2',
        'dynamic-bucket-2',
        quotaGb: 25,
      );
      expect(secondTenant.accessKey, isNotEmpty);
      expect(secondTenant.secretKey, isNotEmpty);
      expect(secondTenant.bucket, equals('dynamic-bucket-2'));
      expect(secondTenant.tenant, equals('dynamic-tenant-2'));
      expect(secondTenant.accessKey, isNot(equals(fixture.credentials.accessKey)));
    });
  });
}
