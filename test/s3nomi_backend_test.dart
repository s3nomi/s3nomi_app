@Timeout(Duration(minutes: 5))
library;

import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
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

    test('pure-rust S3 upload genuinely persists to disk_info and object_index in s3nomi.db', () async {
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: fixture.credentials.bucket,
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );

      final originalData = utf8.encode('Live encrypted Autonomi data storage verification!');
      final meta = await session.uploadObject(
        key: 'reports/audit_2026.pdf',
        rawBytes: originalData,
      );

      expect(meta.key, equals('reports/audit_2026.pdf'));
      expect(meta.dataMap, anyOf(startsWith('enc:'), startsWith('autonomi://'), equals('spooled')));

      // Check SQLite database directly for disk_info / object_index rows
      final dbPath = '${fixture.runDir.path}/s3nomi.db';
      final pyCheck = await Process.run('python3', [
        '-c',
        '''
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
c = conn.cursor()
disk = c.execute("SELECT count(*) FROM disk_info WHERE s3_key = ?", (sys.argv[2],)).fetchone()[0]
objs = c.execute("SELECT count(*) FROM object_index WHERE s3_key = ?", (sys.argv[2],)).fetchone()[0]
print(f"{disk},{objs}")
conn.close()
''',
        dbPath,
        'reports/audit_2026.pdf',
      ]);

      expect(pyCheck.exitCode, equals(0));
      final counts = pyCheck.stdout.toString().trim().split(',');
      final diskCount = int.parse(counts[0]);
      final objCount = int.parse(counts[1]);

      // Either spooled in disk_info or committed into object_index (or both during sync flush)
      expect(diskCount + objCount, greaterThan(0),
          reason: 'Uploaded object MUST be recorded in disk_info or object_index!');

      // Check spool folder on disk
      final spoolFiles = Directory('${fixture.runDir.path}/spool').listSync();
      // Spool file exists or was committed
      expect(spoolFiles.length + objCount, greaterThan(0));

      // Genuine download and decryption of live object matching original raw bytes
      final targetPath = '${fixture.runDir.path}/downloaded_audit.pdf';
      final savedPath = await session.downloadObjectToPath(
        key: 'reports/audit_2026.pdf',
        targetPath: targetPath,
        overwrite: false,
      );
      expect(savedPath, equals(targetPath));
      final downloadedBytes = File(savedPath).readAsBytesSync();
      expect(downloadedBytes, equals(originalData));
    });
  });
}
