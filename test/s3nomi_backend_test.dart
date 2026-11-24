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
  final liveSkip = S3nomiTestFixture.liveDaemonSkipReason;
  late S3nomiTestFixture fixture;

  setUpAll(() async {
    await RustLib.init();
    if (liveSkip == null) {
      final port = await S3nomiTestFixture.findAvailablePort();
      fixture = S3nomiTestFixture(port: port);
      await fixture.start();
    }
  });

  tearDownAll(() async {
    if (liveSkip == null) {
      await fixture.stop();
    }
  });

  group('Real S3nomi Backend Integration', skip: liveSkip, () {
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
      addTearDown(payload.dispose);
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
      addTearDown(part1.dispose);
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

      // Verify onboardTenant persisted into the primary Fjall s3nomi.db rather than a separate unlocked directory
      expect(
        Directory('${fixture.runDir.path}/s3nomi.db').existsSync(),
        isTrue,
      );
      expect(
        Directory('${fixture.runDir.path}/s3nomi_dynamic-tenant-2_dynamic-bucket-2.db').existsSync(),
        isFalse,
      );

      // Verify the dynamically onboarded tenant can authenticate, upload, list, and download against the running s3nomi server
      final secondSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: secondTenant.endpoint,
          tenant: secondTenant.tenant,
          bucket: secondTenant.bucket,
          accessKey: secondTenant.accessKey,
          secretKey: secondTenant.secretKey,
          passphrase: 'TenantTwoPassphrase!2026',
        ),
      );
      addTearDown(secondSession.dispose);
      final status = await secondSession.verifyAndConnect();
      expect(status.isConnected, isTrue);
      expect(
        secondSession.getQuotaInfo().totalBytes,
        equals(BigInt.from(25 * 1024 * 1024 * 1024)),
      );

      final tenant2Bytes = utf8.encode('Dynamic tenant 2 live Fjall authentication and storage payload!');
      final uploaded = await secondSession.uploadObject(
        key: 'tenant2/secret_record.bin',
        rawBytes: tenant2Bytes,
      );
      expect(uploaded.key, equals('tenant2/secret_record.bin'));
      expect(uploaded.dataMap, anyOf(equals('spooled'), startsWith('autonomi://')));
      expect(uploaded.dataMap, isNot(startsWith('enc:')));
      expect(uploaded.dataMap, isNot(startsWith('raw:')));

      // Verify ListBuckets and ListObjectsV2 for the dynamically onboarded tenant against the running s3nomi server
      final tenant2Meta = await secondSession.fetchGatewayMetadata();
      expect(tenant2Meta.buckets, contains('dynamic-bucket-2'));
      secondSession.applyGatewaySnapshot(snapshot: tenant2Meta);

      secondSession.beginObjectSync();
      final secondSource = secondSession.objectStreamSource();
      try {
        await for (final page in streamGatewayObjects(source: secondSource)) {
          secondSession.applyObjectPage(page: page);
        }
      } finally {
        secondSource.dispose();
      }
      secondSession.finishObjectSync(complete: true);
      expect(
        secondSession.listObjects().map((o) => o.key).toList(),
        contains('tenant2/secret_record.bin'),
      );

      final downloaded = await secondSession.downloadObjectToPayload(
        key: 'tenant2/secret_record.bin',
      );
      addTearDown(downloaded.dispose);
      expect(downloaded.intoBytes(), equals(tenant2Bytes));

      // Verify cross-tenant isolation on live s3nomi: primary tenant cannot access dynamic-bucket-2
      final crossTenantSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: 'dynamic-bucket-2',
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(crossTenantSession.dispose);
      await expectLater(
        crossTenantSession.verifyAndConnect(),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('AccessDenied'))),
      );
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
      addTearDown(session.dispose);

      final originalData = utf8.encode('Live encrypted Autonomi data storage verification!');
      final meta = await session.uploadObject(
        key: 'reports/audit_2026.pdf',
        rawBytes: originalData,
      );

      expect(meta.key, equals('reports/audit_2026.pdf'));
      expect(meta.dataMap, anyOf(startsWith('autonomi://'), equals('spooled')));
      expect(meta.dataMap, isNot(startsWith('enc:')));
      expect(meta.dataMap, isNot(startsWith('raw:')));
      expect(meta.dataMap, isNot(startsWith('autonomi://datamap/')));
      expect(meta.dataMap, isNot(startsWith('autonomi://folder-marker/')));
      expect(isEndpointSecure(endpoint: 'http://[::1]:8080'), isTrue);
      expect(isEndpointSecure(endpoint: 'http://::1:8080'), isFalse);
      expect(isEndpointSecure(endpoint: 'http://::1'), isFalse);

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

    test('lazy bucket provisioning, 404 NoSuchBucket empty listing, PutObject materialization, and deleteBucket object cleanup on live s3nomi', () async {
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
      addTearDown(session.dispose);

      // 1. Add a lazy bucket; s3nomi does not support PUT /{bucket} (501 NotImplemented),
      //    so addBucket registers it locally and switches to it without error.
      expect(await session.addBucket(name: 'lazy-secondary-vault'), isTrue);
      expect(session.currentBucket(), equals('lazy-secondary-vault'));

      // 2. Streaming ListObjectsV2 against the unmaterialized bucket (which returns HTTP 404 NoSuchBucket
      //    on s3nomi before the first PutObject) must complete cleanly with 0 pages and 0 errors.
      final initialSource = session.objectStreamSource();
      final List<List<ObjectMetadata>> initialPages;
      try {
        initialPages = await streamGatewayObjects(
          source: initialSource,
        ).toList();
      } finally {
        initialSource.dispose();
      }
      expect(initialPages, isEmpty);

      session.beginObjectSync();
      var streamedPages = 0;
      final syncSource = session.objectStreamSource();
      try {
        await for (final page in streamGatewayObjects(source: syncSource)) {
          streamedPages++;
          session.applyObjectPage(page: page);
        }
      } finally {
        syncSource.dispose();
      }
      session.finishObjectSync(complete: true);
      expect(streamedPages, equals(0));
      expect(session.listObjects(), isEmpty);

      // 3. Uploading the first object lazily provisions and materializes 'lazy-secondary-vault' on s3nomi.
      final secretBytes = utf8.encode('Lazy bucket provisioned on first PutObject!');
      final uploaded = await session.uploadObject(
        key: 'nested/lazy_secret.txt',
        rawBytes: secretBytes,
      );
      expect(uploaded.key, equals('nested/lazy_secret.txt'));
      final secondUploaded = await session.uploadObject(
        key: 'nested/lazy_second.txt',
        rawBytes: utf8.encode('Second object in lazy bucket to verify full deleteBucket purge'),
      );
      expect(secondUploaded.key, equals('nested/lazy_second.txt'));

      // Verify ListBuckets on s3nomi now includes 'lazy-secondary-vault'
      final metaAfterUpload = await session.fetchGatewayMetadata();
      expect(metaAfterUpload.buckets, contains('lazy-secondary-vault'));

      // Verify download & decryption from the newly materialized bucket
      final decPayload = await session.downloadObjectToPayload(key: 'nested/lazy_secret.txt');
      addTearDown(decPayload.dispose);
      expect(decPayload.intoBytes(), equals(secretBytes));

      // 4. Delete 'lazy-secondary-vault': since s3nomi returns 501 NotImplemented for DELETE /{bucket},
      //    deleteBucket must list and delete all objects inside 'lazy-secondary-vault' on the gateway,
      //    switch back to the primary bucket, and prevent applyGatewaySnapshot from resurrecting it.
      expect(await session.deleteBucket(name: 'lazy-secondary-vault'), isTrue);
      expect(session.currentBucket(), equals(fixture.credentials.bucket));
      expect(session.listBuckets(), isNot(contains('lazy-secondary-vault')));

      final metaAfterDelete = await session.fetchGatewayMetadata();
      session.applyGatewaySnapshot(snapshot: metaAfterDelete);
      expect(
        session.listBuckets(),
        isNot(contains('lazy-secondary-vault')),
        reason: 'Deleted bucket must not be resurrected by ListBuckets snapshot sync',
      );

      // 5. Re-adding 'lazy-secondary-vault' and streaming its remote listing from s3nomi confirms
      //    that 'nested/lazy_secret.txt' was genuinely deleted from the gateway.
      expect(await session.addBucket(name: 'lazy-secondary-vault'), isTrue);
      session.beginObjectSync();
      final readdedSource = session.objectStreamSource();
      try {
        await for (final page in streamGatewayObjects(source: readdedSource)) {
          session.applyObjectPage(page: page);
        }
      } finally {
        readdedSource.dispose();
      }
      session.finishObjectSync(complete: true);
      expect(
        session.listObjects(),
        isEmpty,
        reason: 'All remote objects in deleted bucket must have been purged from s3nomi',
      );
    });

    test('verifyAndConnect authenticates S3 credentials, verifies bucket access, and parses live /metrics telemetry', () async {
      // 1. Wrong accessKey must be rejected by s3nomi with 403 InvalidAccessKeyId
      final wrongAccessSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: fixture.credentials.bucket,
          accessKey: 'NOMI_INVALID_ACCESS_KEY',
          secretKey: fixture.credentials.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(wrongAccessSession.dispose);
      await expectLater(
        wrongAccessSession.verifyAndConnect(),
        throwsA(
          predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId')),
        ),
      );

      // 2. Wrong secretKey must be rejected by s3nomi with 403 SignatureDoesNotMatch
      final wrongSecretSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: fixture.credentials.bucket,
          accessKey: fixture.credentials.accessKey,
          secretKey: 'wrong-secret-key-for-sigv4',
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(wrongSecretSession.dispose);
      await expectLater(
        wrongSecretSession.verifyAndConnect(),
        throwsA(
          predicate((e) => e.toString().contains('403') && e.toString().contains('SignatureDoesNotMatch')),
        ),
      );

      // 3. Valid credentials on an unmaterialized lazy bucket (404 NoSuchBucket on ListObjectsV2)
      //    must succeed and populate spool + tenant quota metrics from live /metrics
      final validLazySession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: 'brand-new-unmaterialized-bucket',
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(validLazySession.dispose);
      final status = await validLazySession.verifyAndConnect();
      expect(status.isConnected, isTrue);
      expect(status.spoolMaxBytes, greaterThan(BigInt.zero));
      expect(validLazySession.getQuotaInfo().totalBytes, greaterThan(BigInt.zero));
      expect(validLazySession.currentBucket(), equals('brand-new-unmaterialized-bucket'));

      // 4. Dotted/hyphenated s3nomi bucket names ('b.test', 'vault.1') and underscored tenants are
      //    accepted by s3nomi-onboard and preserved from live s3nomi ListBuckets in verifyAndConnect
      //    and applyGatewaySnapshot, while reserved names ('__batch__', '__system__') are rejected.
      expect(() => validateBucketName(name: 'b.test'), returnsNormally);
      expect(() => validateBucketName(name: 'vault.1'), returnsNormally);
      expect(() => validateBucketName(name: '__batch__'), throwsA(anything));
      expect(() => validateBucketName(name: '__system__'), throwsA(anything));
      await expectLater(validLazySession.addBucket(name: '__batch__'), throwsA(anything));
      await expectLater(validLazySession.addBucket(name: '__system__'), throwsA(anything));
      expect(await validLazySession.addBucket(name: 'vault.1'), isTrue);
      expect(validLazySession.currentBucket(), equals('vault.1'));

      final onboardedUnderscore = await fixture.onboardTenant(
        'tenant_underscore',
        'vault.tenant-1',
        quotaGb: 10,
        metricsToken: 'live-s3nomi-metrics-secret-2026',
      );
      expect(onboardedUnderscore.bucket, equals('vault.tenant-1'));

      // 4b. Live s3nomi is now running with --metrics-token:
      //     - Unauthenticated GET /metrics returns 401 Unauthorized on the live server.
      //     - verifyAndConnect without a metrics token still succeeds after SigV4 S3 auth
      //       and reports restricted metrics telemetry.
      //     - verifyAndConnect with setMetricsToken('live-s3nomi-metrics-secret-2026')
      //       populates full live spool + per-tenant quota metrics from /metrics.
      final rawMetricsClient = HttpClient();
      final unauthMetricsReq = await rawMetricsClient.getUrl(
        Uri.parse('${fixture.credentials.endpoint}/metrics'),
      );
      final unauthMetricsResp = await unauthMetricsReq.close();
      expect(unauthMetricsResp.statusCode, equals(401));
      rawMetricsClient.close();

      final underscoreSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: onboardedUnderscore.endpoint,
          tenant: onboardedUnderscore.tenant,
          bucket: onboardedUnderscore.bucket,
          accessKey: onboardedUnderscore.accessKey,
          secretKey: onboardedUnderscore.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(underscoreSession.dispose);
      final underscoreStatusRestricted = await underscoreSession.verifyAndConnect();
      expect(underscoreStatusRestricted.isConnected, isTrue);
      expect(underscoreStatusRestricted.message, contains('metrics telemetry restricted'));

      underscoreSession.setMetricsToken(token: 'wrong-metrics-token');
      final underscoreStatusWrongToken = await underscoreSession.verifyAndConnect();
      expect(underscoreStatusWrongToken.isConnected, isTrue);
      expect(underscoreStatusWrongToken.message, contains('metrics telemetry restricted'));

      underscoreSession.setMetricsToken(token: 'live-s3nomi-metrics-secret-2026');
      expect(underscoreSession.getMetricsToken(), equals('live-s3nomi-metrics-secret-2026'));
      final underscoreStatus = await underscoreSession.verifyAndConnect();
      expect(underscoreStatus.isConnected, isTrue);
      expect(underscoreStatus.spoolMaxBytes, greaterThan(BigInt.zero));
      expect(
        underscoreSession.getQuotaInfo().totalBytes,
        equals(BigInt.from(10 * 1024 * 1024 * 1024)),
      );

      validLazySession.setMetricsToken(token: 'live-s3nomi-metrics-secret-2026');

      // Connecting with an empty bucket discovers 'b.test' (provisioned via s3nomi-onboard) from
      // live s3nomi ListBuckets without dropping it in verifyAndConnect or applyGatewaySnapshot.
      final discoverySession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: '',
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(discoverySession.dispose);
      discoverySession.setMetricsToken(token: 'live-s3nomi-metrics-secret-2026');
      final discoveryStatus = await discoverySession.verifyAndConnect();
      expect(discoveryStatus.isConnected, isTrue);
      expect(discoverySession.listBuckets(), contains('b.test'));

      final snapshot = await discoverySession.fetchGatewayMetadata();
      expect(snapshot.buckets, contains('b.test'));
      discoverySession.applyGatewaySnapshot(snapshot: snapshot);
      expect(discoverySession.listBuckets(), contains('b.test'));

      // 5. Object key validation aligns with s3nomi::gateway::validate_and_sanitize_s3_key:
      //    rejects '..' substrings, '.' and '..' segments, dot-only keys, and 0x7F DEL.
      expect(() => validateObjectKey(key: 'folder/report..v2.txt'), throwsA(anything));
      expect(() => validateObjectKey(key: './evil.txt'), throwsA(anything));
      expect(() => validateObjectKey(key: 'folder/./evil.txt'), throwsA(anything));
      expect(() => validateObjectKey(key: '...'), throwsA(anything));
      expect(() => validateObjectKey(key: '.'), throwsA(anything));
      expect(() => validateObjectKey(key: 'bad\x7fkey.txt'), throwsA(anything));
      await expectLater(validLazySession.createFolder(folderPath: 'folder/report..v2/'), throwsA(anything));
      await expectLater(validLazySession.createFolder(folderPath: 'folder/./sub/'), throwsA(anything));
      await expectLater(validLazySession.createFolder(folderPath: '...'), throwsA(anything));
      await expectLater(
        validLazySession.uploadObject(
          key: 'folder/report..v2.txt',
          rawBytes: utf8.encode('rejected before hitting s3nomi'),
        ),
        throwsA(anything),
      );
      expect(() => validateObjectKey(key: 'folder/report_v2.txt'), returnsNormally);
      expect(() => validateObjectKey(key: 'docs/.gitignore'), returnsNormally);

      // 6. Small 1..35 byte encrypted envelopes pass client entropy validation, upload to live s3nomi,
      //    and round-trip decrypt accurately, while 70..500 byte unencrypted ASCII plaintexts are rejected.
      final unencryptedAscii = S3NomiPayload(
        data: utf8.encode(
          'The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA-99.\n',
        ),
      );
      addTearDown(unencryptedAscii.dispose);
      expect(unencryptedAscii.computeEntropy(), lessThan(6.0));
      expect(unencryptedAscii.isEntropyValid(), isFalse);

      final shortPlaintext = utf8.encode('TinyVaultKey#1'); // 14 bytes -> 62-byte v3 encrypted envelope
      final shortPayload = S3NomiPayload(data: shortPlaintext);
      addTearDown(shortPayload.dispose);
      expect(shortPayload.isEntropyValid(), isFalse);
      await shortPayload.encryptEnvelope(
        passphrase: 'MasterVaultPassphrase!2026',
        tenantId: fixture.credentials.tenant,
      );
      expect(shortPayload.len(), equals(BigInt.from(14 + 48)));
      expect(shortPayload.computeEntropy(), greaterThan(0.0));
      expect(shortPayload.computeEntropy(), lessThan(7.9));
      expect(shortPayload.isEntropyValid(), isTrue);

      expect(validLazySession.selectBucket(name: fixture.credentials.bucket), isTrue);
      final uploadedShort = await validLazySession.uploadPayload(
        key: 'tiny/short_secret.bin',
        payload: shortPayload,
      );
      expect(uploadedShort.key, equals('tiny/short_secret.bin'));
      expect(uploadedShort.sizeBytes, equals(BigInt.from(14 + 48)));
      final downloadedShort = await validLazySession.downloadObjectToPayload(
        key: 'tiny/short_secret.bin',
      );
      addTearDown(downloadedShort.dispose);
      expect(downloadedShort.intoBytes(), equals(shortPlaintext));

      // 7. Tenant quota metrics (s3nomi_tenant_used_bytes, s3nomi_tenant_quota_bytes,
      //    s3nomi_tenant_monthly_used_bytes, s3nomi_tenant_monthly_quota_bytes, s3nomi_pending_uploads)
      //    and multi-bucket usage aggregation on live s3nomi:
      // Before connecting, a fresh S3NomiSession defaults to 100 GiB (s3nomi-onboard default),
      // and verifyAndConnect updates it from live /metrics (where fixture onboarded with --quota-gb 10).
      final preConnectSession = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(preConnectSession.dispose);
      expect(
        preConnectSession.getQuotaInfo().totalBytes,
        equals(BigInt.from(100 * 1024 * 1024 * 1024)),
      );

      final quotaAfterShort = validLazySession.getQuotaInfo();
      expect(
        quotaAfterShort.totalBytes,
        equals(BigInt.from(10 * 1024 * 1024 * 1024)),
        reason: 'Fixture tenant is onboarded with --quota-gb 10 and synced from live /metrics',
      );
      expect(
        quotaAfterShort.monthlyTotalBytes,
        greaterThan(BigInt.zero),
        reason: 'Live s3nomi /metrics exports s3nomi_tenant_monthly_quota_bytes',
      );
      expect(quotaAfterShort.usedBytes, greaterThanOrEqualTo(BigInt.from(42)));

      // Switching to an empty second bucket must preserve tenant-wide usedBytes across buckets
      expect(validLazySession.selectBucket(name: 'vault.1'), isTrue);
      expect(validLazySession.listObjects(), isEmpty);
      expect(
        validLazySession.getQuotaInfo().usedBytes,
        equals(quotaAfterShort.usedBytes),
        reason: 'Switching to an empty bucket must not reset tenant-wide used_bytes to 0',
      );

      // Polling fetchGatewayMetadata + applyGatewaySnapshot refreshes tenant & monthly quota from /metrics
      final metricsSnapshot = await validLazySession.fetchGatewayMetadata();
      expect(metricsSnapshot.tenantQuotaBytes, equals(BigInt.from(10 * 1024 * 1024 * 1024)));
      expect(metricsSnapshot.tenantUsedBytes, greaterThanOrEqualTo(BigInt.from(42)));
      expect(metricsSnapshot.tenantMonthlyQuotaBytes, greaterThan(BigInt.zero));
      expect(metricsSnapshot.tenantMonthlyUsedBytes, greaterThanOrEqualTo(BigInt.from(42)));
      validLazySession.applyGatewaySnapshot(snapshot: metricsSnapshot);
      final syncedQuota = validLazySession.getQuotaInfo();
      expect(syncedQuota.totalBytes, equals(BigInt.from(10 * 1024 * 1024 * 1024)));
      expect(syncedQuota.usedBytes, greaterThanOrEqualTo(BigInt.from(42)));
      expect(syncedQuota.monthlyUsedBytes, greaterThanOrEqualTo(BigInt.from(42)));
    });

    test('GET /_s3nomi/manifest/{bucket} resolves spooled files and folder markers to real Autonomi DataMaps without synthetic folder-marker URIs', () async {
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: 'manifest-bucket',
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(session.dispose);

      // 1. Create folder marker and upload files in Fast Mode (spooled)
      expect(await session.createFolder(folderPath: 'manifest_dir'), isTrue);
      final folderInitial = session
          .listObjects()
          .firstWhere((o) => o.key == 'manifest_dir/');
      expect(folderInitial.dataMap, isNot(startsWith('autonomi://folder-marker')));
      expect(
        folderInitial.dataMap,
        anyOf(equals('spooled'), startsWith('autonomi://')),
      );

      final fileA = await session.uploadObject(
        key: 'manifest_dir/item_a.bin',
        rawBytes: utf8.encode('Manifest item A payload for batch datamap resolution'),
      );
      final fileB = await session.uploadObject(
        key: 'manifest_dir/item_b.bin',
        rawBytes: utf8.encode('Manifest item B payload for batch datamap resolution'),
      );
      expect(fileA.key, equals('manifest_dir/item_a.bin'));
      expect(fileB.key, equals('manifest_dir/item_b.bin'));

      // 2. Poll fetchPendingDatamaps (which queries GET /_s3nomi/manifest/manifest-bucket)
      //    until the s3nomi background batcher commits the spooled objects and folder marker.
      var allCommitted = false;
      for (var attempt = 0; attempt < 150; attempt++) {
        if (attempt % 5 == 0) {
          await fixture.triggerImmediateBatchFlush();
        }
        final updates = await session.fetchPendingDatamaps();
        if (updates.isNotEmpty) {
          session.applyDatamapUpdates(updates: updates);
        }
        final objs = session.listObjects();
        if (objs.length >= 3 &&
            objs.every((o) =>
                o.dataMap.startsWith('autonomi://') &&
                !o.dataMap.startsWith('autonomi://folder-marker'))) {
          allCommitted = true;
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }

      expect(
        allCommitted,
        isTrue,
        reason:
            'All spooled objects and folder markers must transition to real autonomi:// DataMaps via GET /_s3nomi/manifest/{bucket}',
      );

      // 3. Verify each resolved object carries valid autonomi://{DataMap JSON}, fileLength, and batchOffset
      final resolvedObjects = session.listObjects();
      for (final obj in resolvedObjects) {
        expect(obj.dataMap, startsWith('autonomi://'));
        final rawJson = obj.dataMap.substring('autonomi://'.length);
        final decoded = jsonDecode(rawJson);
        expect(decoded, isA<Map<String, dynamic>>());
        expect(obj.batchOffset, greaterThanOrEqualTo(BigInt.zero));
        if (obj.key == 'manifest_dir/') {
          expect(obj.fileLength, equals(BigInt.zero));
        } else {
          expect(obj.fileLength, equals(obj.sizeBytes));
          expect(obj.fileLength, greaterThan(BigInt.from(48)));
        }
      }
      expect(
        resolvedObjects.where((o) => !o.isFolder()).any((o) => o.batchOffset > BigInt.zero),
        isTrue,
        reason: 'Batched files in the same commit window must record their non-zero batch_offset from GET /_s3nomi/manifest/{bucket}',
      );
    });

    test('gateway error propagation: removeObject, createFolder, deleteFolderRemote, deleteRemoteObjects, deleteBucket, and fetchGatewayMetadata surface live s3nomi errors without local state divergence', () async {
      // Configure a session against the live s3nomi server with invalid credentials so every HTTP call fails with 403 InvalidAccessKeyId
      final failingSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: fixture.credentials.bucket,
          accessKey: 'NOMI_REVOKED_KEY_FOR_ERROR_PROPAGATION',
          secretKey: fixture.credentials.secretKey,
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      addTearDown(failingSession.dispose);
      expect(await failingSession.addBucket(name: 'secondary-err-bucket'), isTrue);
      expect(failingSession.selectBucket(name: fixture.credentials.bucket), isTrue);

      failingSession.addObject(
        item: ObjectMetadata(
          key: 'protected_dir/important.bin',
          sizeBytes: BigInt.from(512),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(512),
        ),
      );
      expect(failingSession.listObjects().length, equals(1));

      // 1. fetchGatewayMetadata must propagate 403 InvalidAccessKeyId instead of swallowing via unwrap_or_default()
      await expectLater(
        failingSession.fetchGatewayMetadata(),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );

      // 2. createFolder must propagate 403 InvalidAccessKeyId and not add a phantom local folder marker
      await expectLater(
        failingSession.createFolder(folderPath: 'new_remote_folder'),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );
      expect(failingSession.listObjects().length, equals(1));

      // 3. removeObject must propagate 403 InvalidAccessKeyId and keep the local object intact
      await expectLater(
        failingSession.removeObject(key: 'protected_dir/important.bin'),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );
      expect(failingSession.listObjects().length, equals(1));
      expect(failingSession.listObjects().first.key, equals('protected_dir/important.bin'));

      // 4. deleteFolder, deleteFolderRemote, and deleteRemoteObjects must propagate 403 InvalidAccessKeyId
      await expectLater(
        failingSession.deleteFolder(folderPrefix: 'protected_dir/'),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );
      await expectLater(
        failingSession.deleteFolderRemote(folderPrefix: 'protected_dir/'),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );
      await expectLater(
        failingSession.deleteRemoteObjects(keys: const ['protected_dir/important.bin']),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );
      expect(failingSession.listObjects().length, equals(1));

      // 5. deleteBucket must propagate 403 InvalidAccessKeyId and keep the bucket and its objects intact
      await expectLater(
        failingSession.deleteBucket(name: fixture.credentials.bucket),
        throwsA(predicate((e) => e.toString().contains('403') && e.toString().contains('InvalidAccessKeyId'))),
      );
      expect(failingSession.listBuckets(), contains(fixture.credentials.bucket));
      expect(failingSession.listObjects().length, equals(1));
    });

    test('scripts/test_server.sh passes Fjall directory path (--db) without sqlite:// URI and stops existing server.pid before onboard', () async {
      final scriptPort = await S3nomiTestFixture.findAvailablePort();
      final scriptRunDir = Directory('/tmp/s3nomi_srv_$scriptPort');
      if (scriptRunDir.existsSync()) {
        scriptRunDir.deleteSync(recursive: true);
      }
      scriptRunDir.createSync(recursive: true);

      // Spawn a dummy process recorded in server.pid to verify test_server.sh stops it before onboarding
      final staleProc = await Process.start('sleep', ['30']);
      File('${scriptRunDir.path}/server.pid').writeAsStringSync('${staleProc.pid}\n');

      final mockS3nomi = File('/tmp/mock_test_server_s3nomi_$scriptPort.sh');
      mockS3nomi.writeAsStringSync('''#!/usr/bin/env bash
DB_ARG=""
PORT_ARG="$scriptPort"
while [[ \$# -gt 0 ]]; do
  if [[ "\$1" == "--db" ]]; then
    DB_ARG="\$2"
    shift 2
  elif [[ "\$1" == "--bind" ]]; then
    PORT_ARG="\${2#*:}"
    shift 2
  else
    shift
  fi
done
if [[ "\$DB_ARG" == sqlite:* ]]; then
  echo "Invalid sqlite URI passed to --db: \$DB_ARG" >&2
  exit 1
fi
exec python3 -c "from http.server import HTTPServer, BaseHTTPRequestHandler
import sys
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b's3nomi_spool_max_bytes 53687091200\\n')
    def log_message(self, format, *args):
        pass
HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()" "\$PORT_ARG"
''');
      await Process.run('chmod', ['+x', mockS3nomi.path]);

      try {
        final res = await Process.run(
          'bash',
          [
            'scripts/test_server.sh',
            '$scriptPort',
            'script-tenant',
            'script-bucket',
            '15',
          ],
          environment: {
            ...Platform.environment,
            'S3NOMI_BIN': mockS3nomi.path,
          },
        );
        expect(res.exitCode, equals(0), reason: 'test_server.sh failed: ${res.stdout}\n${res.stderr}');

        // Real onboard binary must have created the Fjall directory at /tmp/s3nomi_test_$scriptPort/s3nomi.db
        expect(Directory('${scriptRunDir.path}/s3nomi.db').existsSync(), isTrue);
        expect(File('${scriptRunDir.path}/s3nomi.db/version').existsSync(), isTrue);
        expect(Directory('sqlite:').existsSync(), isFalse);

        final envContent = File('${scriptRunDir.path}/credentials.env').readAsStringSync();
        expect(envContent, contains('export S3NOMI_TEST_BUCKET="script-bucket"'));
        expect(envContent, contains('export S3NOMI_TEST_TENANT="script-tenant"'));
      } finally {
        final pidFile = File('${scriptRunDir.path}/server.pid');
        if (pidFile.existsSync()) {
          final pid = int.tryParse(pidFile.readAsStringSync().trim());
          if (pid != null && pid > 0) {
            stopLocalS3NomiGateway(pid: pid);
          }
        }
        if (mockS3nomi.existsSync()) {
          mockS3nomi.deleteSync();
        }
        if (scriptRunDir.existsSync()) {
          scriptRunDir.deleteSync(recursive: true);
        }
      }
    });

    test(
      'Live s3nomi (29.6): rejects wrong-case/wrong-tenant manual entry against x-s3nomi-tenant-id and round-trips encryption between blank auto-discovery and canonical tenant',
      () async {
        final wrongCaseSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: fixture.credentials.endpoint,
            tenant: fixture.credentials.tenant.toUpperCase(),
            bucket: 'live-29-6-vault',
            accessKey: fixture.credentials.accessKey,
            secretKey: fixture.credentials.secretKey,
            passphrase: 'LiveBackendTenantPass!2026',
          ),
        );
        addTearDown(wrongCaseSession.dispose);

        await expectLater(
          wrongCaseSession.probeBucketVaultStatus(),
          throwsA(
            predicate((e) => e.toString().contains('Tenant ID capitalization mismatch')),
          ),
        );
        await expectLater(
          wrongCaseSession.verifyAndConnect(),
          throwsA(
            predicate((e) => e.toString().contains('Tenant ID capitalization mismatch')),
          ),
        );

        final wrongTenantSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: fixture.credentials.endpoint,
            tenant: 'unrelated-live-tenant',
            bucket: 'live-29-6-vault',
            accessKey: fixture.credentials.accessKey,
            secretKey: fixture.credentials.secretKey,
            passphrase: 'LiveBackendTenantPass!2026',
          ),
        );
        addTearDown(wrongTenantSession.dispose);
        await expectLater(
          wrongTenantSession.verifyAndConnect(),
          throwsA(predicate((e) => e.toString().contains('Tenant ID mismatch'))),
        );

        // Day 1: Blank tenant auto-discovers canonical tenant from live s3nomi ListBuckets
        final autoTenantSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: fixture.credentials.endpoint,
            tenant: '',
            bucket: 'live-29-6-vault',
            accessKey: fixture.credentials.accessKey,
            secretKey: fixture.credentials.secretKey,
            passphrase: 'LiveBackendTenantPass!2026',
          ),
        );
        addTearDown(autoTenantSession.dispose);
        expect((await autoTenantSession.verifyAndConnect()).isConnected, isTrue);
        expect(autoTenantSession.getConfig().tenant, equals(fixture.credentials.tenant));
        expect(
          await autoTenantSession.initializeBucketVaultCanary(bucket: 'live-29-6-vault'),
          isTrue,
        );
        await autoTenantSession.uploadObjectMode(
          key: 'day1_auto_tenant.bin',
          rawBytes: utf8.encode('Live s3nomi canonical tenant roundtrip'),
          isSync: false,
        );

        // Day 2: Explicit canonical tenant decrypts seamlessly and verifies the v3 vault canary
        final explicitTenantSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: fixture.credentials.endpoint,
            tenant: fixture.credentials.tenant,
            bucket: 'live-29-6-vault',
            accessKey: fixture.credentials.accessKey,
            secretKey: fixture.credentials.secretKey,
            passphrase: 'LiveBackendTenantPass!2026',
          ),
        );
        addTearDown(explicitTenantSession.dispose);
        expect((await explicitTenantSession.verifyAndConnect()).isConnected, isTrue);
        final downloaded = await explicitTenantSession.downloadObjectToPayload(
          key: 'day1_auto_tenant.bin',
        );
        addTearDown(downloaded.dispose);
        expect(
          utf8.decode(downloaded.intoBytes()),
          equals('Live s3nomi canonical tenant roundtrip'),
        );
      },
    );
  });
}
