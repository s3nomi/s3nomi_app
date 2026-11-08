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

      // Verify Fjall LSM-tree database directory (s3nomi.db) and gateway index persistence
      final dbDir = Directory('${fixture.runDir.path}/s3nomi.db');
      expect(dbDir.existsSync(), isTrue, reason: 'Fjall s3nomi.db directory must exist on disk');
      final dbEntries = dbDir.listSync(recursive: true).whereType<File>().toList();
      expect(dbEntries, isNotEmpty, reason: 'Fjall journal/keyspace files must be present on disk');

      final keyBytes = utf8.encode('reports/audit_2026.pdf');
      var foundInFjallStorage = false;
      for (final file in dbEntries) {
        final bytes = file.readAsBytesSync();
        for (var i = 0; i <= bytes.length - keyBytes.length; i++) {
          var match = true;
          for (var j = 0; j < keyBytes.length; j++) {
            if (bytes[i + j] != keyBytes[j]) {
              match = false;
              break;
            }
          }
          if (match) {
            foundInFjallStorage = true;
            break;
          }
        }
        if (foundInFjallStorage) break;
      }
      expect(
        foundInFjallStorage,
        isTrue,
        reason: 'Uploaded object key must be persisted in Fjall s3nomi.db storage!',
      );

      final syncedObjects = session.listObjects();
      expect(
        syncedObjects.any((o) => o.key == 'reports/audit_2026.pdf'),
        isTrue,
        reason: 'Uploaded object MUST be returned by live gateway Fjall index!',
      );

      // Check spool folder on disk or committed object index
      final spoolFiles = Directory('${fixture.runDir.path}/spool').listSync();
      expect(spoolFiles.length + syncedObjects.length, greaterThan(0));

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
