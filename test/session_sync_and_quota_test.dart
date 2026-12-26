import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';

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

  group('Session Sync, Server Alignment, Quota & Bucket Isolation Tests', () {
    test('fetchGatewayMetadata fetches only ListBuckets and /metrics while streamGatewayObjects paginates objects once', () async {
      final cfg = mockServer.config(
        bucket: 'paged-vault',
        tenant: 'test-tenant',
        accessKey: 'AKIA_PAGED',
        secretKey: 'SECRET_PAGED',
        passphrase: 'PagedSyncVaultPass!2026',
      );
      mockServer.setPersistentBuckets(const ['paged-vault', 'secondary-vault']);
      mockServer.setListPageSize(2);
      mockServer.setMetricsAuth(
        metricsBodyOverride:
            's3nomi_spool_used_bytes 4096\n'
            's3nomi_spool_max_bytes 2097152\n'
            's3nomi_pending_uploads 2\n'
            's3nomi_tenant_used_bytes{tenant_id="test-tenant"} 8192\n'
            's3nomi_tenant_quota_bytes{tenant_id="test-tenant"} 21474836480\n'
            's3nomi_tenant_monthly_used_bytes{tenant_id="test-tenant"} 4096\n'
            's3nomi_tenant_monthly_quota_bytes{tenant_id="test-tenant"} 10737418240\n',
      );
      mockServer.seedRawObject(
        bucket: 'paged-vault',
        key: 'page1_a.bin',
        size: 1024,
        dataMap: 'autonomi://{"chunks":["ca"]}',
        batchOffset: 16,
        fileLength: 1024,
        etagOverride: 'e1',
      );
      mockServer.seedRawObject(
        bucket: 'paged-vault',
        key: 'page1_b.bin',
        size: 2048,
        dataMap: 'autonomi://{"chunks":["cb"]}',
        batchOffset: 32,
        fileLength: 2048,
        etagOverride: 'e2',
      );
      mockServer.seedRawObject(
        bucket: 'paged-vault',
        key: 'page2_c.bin',
        size: 3072,
        dataMap: 'autonomi://{"chunks":["cc"]}',
        batchOffset: 64,
        fileLength: 3072,
        etagOverride: 'e3',
      );
      mockServer.clearRecordedRequests();

      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        mockServer.reset();
        session.dispose();
      });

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

      final metaReqs = await mockServer.getRecordedRequests();
      expect(
        metaReqs.map((r) => '${r.method} ${r.pathWithQuery}').toList(),
        equals(['GET /', 'GET /metrics']),
      );
      mockServer.clearRecordedRequests();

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
      session.finishObjectSync(complete: true, streamCapped: false);

      expect(
        pagesReceived,
        equals([
          ['page1_a.bin', 'page1_b.bin'],
          ['page2_c.bin'],
        ]),
      );
      final listReqs = await mockServer.getRecordedRequests();
      expect(
        listReqs.map((r) => '${r.method} ${r.pathWithQuery}').toList(),
        equals([
          'GET /paged-vault?list-type=2',
          'GET /paged-vault?continuation-token=tok-offset-2&list-type=2',
        ]),
      );

      mockServer.clearRecordedRequests();
      final updates = await session.fetchPendingDatamaps();
      expect(updates.length, equals(3));
      expect(
        session.applyDatamapUpdates(updates: updates),
        equals(BigInt.from(3)),
      );
      final manifestReqs = await mockServer.getRecordedRequests();
      expect(
        manifestReqs.map((r) => '${r.method} ${r.pathWithQuery}').toList(),
        equals([
          'GET /paged-vault/.s3nomi-vault-epoch.v3',
          'GET /_s3nomi/manifest/paged-vault?versions=true',
        ]),
      );

      final finalObjects = session.listObjects();
      expect(
        finalObjects.map((o) => o.key).toList(),
        equals(['page1_a.bin', 'page1_b.bin', 'page2_c.bin']),
      );
      expect(
        finalObjects.every((o) => s3IsCommittedDatamap(o.dataMap)),
        isTrue,
      );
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

    test('shared s3_utils hex, URI path, key/folder normalization, and datamap helpers operate consistently end-to-end', () async {
      final cfg = mockServer.config(
        bucket: '  vault_shared  ',
        tenant: 'shared-utils-tenant',
        accessKey: 'AKIA_SHARED_UTILS',
        secretKey: 'SECRET_SHARED_UTILS',
        passphrase: 'SharedUtilsVaultPass!2026',
      );
      mockServer.setManifestOverride(
        'vault_shared',
        '[{"key":"///shared_dir/sub/file name.bin  ","size":48,"etag":"\\"etag-m\\"","datamap":"{\\"chunks\\":[\\"c_shared\\"]}","batch_offset":32,"file_length":48}]',
      );
      mockServer.clearRecordedRequests();

      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        mockServer.reset();
        session.dispose();
      });
      // Exercise explicit opt-in Cleartext URI percent-encoding and normalization on the wire.
      session.setObjectPathEncryptionMode(
        mode: ObjectPathEncryptionMode.cleartext,
      );
      expect(session.currentBucket(), equals('vault_shared'));

      expect(
        await session.createFolder(folderPath: '///shared_dir/sub'),
        isTrue,
      );
      final afterFolderReqs = await mockServer.getRecordedRequests();
      expect(
        '${afterFolderReqs.last.method} ${afterFolderReqs.last.rawPath}',
        equals('PUT /vault_shared/shared_dir/sub/'),
      );
      expect(
        session.listObjects().any(
          (o) => o.key == 'shared_dir/sub/' && o.dataMap == 'spooled',
        ),
        isTrue,
      );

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
      final afterPutReqs = await mockServer.getRecordedRequests();
      expect(
        '${afterPutReqs.last.method} ${afterPutReqs.last.rawPath}',
        equals('PUT /vault_shared/shared_dir/sub/file%20name.bin%20%20'),
      );

      final rootListing = session.listFoldersAndFiles(prefix: '/');
      expect(rootListing.currentPrefix, isEmpty);
      expect(rootListing.subfolders, equals(['shared_dir/']));

      final subListing = session.listFoldersAndFiles(
        prefix: '///shared_dir/sub/',
      );
      expect(subListing.currentPrefix, equals('shared_dir/sub/'));
      expect(
        subListing.files.map((f) => f.key).toList(),
        equals(['shared_dir/sub/file name.bin  ']),
      );

      final updates = await session.fetchPendingDatamaps();
      expect(updates.length, equals(1));
      expect(updates.first.key, equals('shared_dir/sub/file name.bin  '));
      expect(
        updates.first.dataMap,
        equals('autonomi://{"chunks":["c_shared"]}'),
      );
      expect(session.applyDatamapUpdates(updates: updates), equals(BigInt.one));

      final downloaded = await session.downloadObjectToPayload(
        key: '///shared_dir/sub/file name.bin  ',
      );
      addTearDown(downloaded.dispose);
      expect(downloaded.intoBytes(), equals(pt));

      final deletedCount = await session.deleteFolder(
        folderPrefix: '///shared_dir',
      );
      expect(deletedCount, equals(BigInt.from(2)));
      expect(session.listObjects(), isEmpty);
    });

    test('s3nomi server alignment: verifyAndConnect auth/metrics-token, lazy bucket lifecycle, bucket/key validation, and multi-tenant metrics', () async {
      for (final validBucket in [
        'b_test',
        'vault_1',
        'primary-vault',
        'vault.2026',
      ]) {
        expect(() => validateBucketName(name: validBucket), returnsNormally);
      }
      for (final invalidBucket in [
        '__batch__',
        '__system__',
        '.',
        '..',
        'a..b',
        'bad/bucket',
        'bad\\bucket',
        '',
      ]) {
        expect(
          () => validateBucketName(name: invalidBucket),
          throwsA(anything),
        );
      }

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
      expect(
        () => validateObjectKey(key: 'folder/report_v2.txt'),
        returnsNormally,
      );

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
      expect(
        parsedMetrics.tenantMonthlyQuotaBytes,
        equals(BigInt.from(16106127360)),
      );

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
      expect(
        unlabeledMetrics.tenantQuotaBytes,
        equals(BigInt.from(10737418240)),
      );

      mockServer.reset();
      mockServer.registerKey('AKIA_ALIGN', 'SECRET_ALIGN');
      mockServer.registerKey('AKIA_BAD_SIG', 'TRUE_SECRET_NOT_PROVIDED');
      mockServer.setPersistentBuckets(const ['b_test']);
      mockServer.setExtraListedBuckets(const ['__batch__']);
      mockServer.setMetricsAuth(
        activeToken: 'valid-metrics-secret',
        forbiddenTokens: const ['forbidden-metrics-secret'],
        metricsBodyOverride: multiTenantProm,
      );
      addTearDown(mockServer.reset);

      final endpoint = mockServer.endpoint;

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
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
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
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('SignatureDoesNotMatch'),
          ),
        ),
      );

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
      expect(alignSession.listBuckets(), isNot(contains('__batch__')));

      alignSession.setMetricsToken(token: 'forbidden-metrics-secret');
      final st403 = await alignSession.verifyAndConnect();
      expect(st403.isConnected, isTrue);
      expect(st403.message, contains('metrics telemetry restricted'));

      alignSession.setMetricsToken(token: 'valid-metrics-secret');
      final st200 = await alignSession.verifyAndConnect();
      expect(st200.isConnected, isTrue);
      expect(st200.spoolMaxBytes, equals(BigInt.from(21474836480)));
      expect(
        alignSession.getQuotaInfo().totalBytes,
        equals(BigInt.from(32212254720)),
      );

      expect(await alignSession.addBucket(name: 'vault_1'), isTrue);
      expect(alignSession.currentBucket(), equals('vault_1'));
      expect(
        await mockServer.getStoredObjectBytes(
          'vault_1',
          '.s3nomi-vault-canary.v3',
        ),
        isNull,
      );

      final alignSource = alignSession.objectStreamSource();
      final List<List<ObjectMetadata>> emptyPages;
      try {
        emptyPages = await streamGatewayObjects(source: alignSource).toList();
      } finally {
        alignSource.dispose();
      }
      expect(emptyPages, isEmpty);

      await alignSession.uploadObject(key: 'obj1.bin', rawBytes: [1, 2, 3, 4]);
      await alignSession.uploadObject(key: 'obj2.bin', rawBytes: [5, 6, 7, 8]);
      expect(
        await mockServer.getStoredObjectBytes(
          'vault_1',
          '.s3nomi-vault-canary.v3',
        ),
        isNotNull,
      );
      final obj1Wire = alignSession.encodeWireObjectKey(
        key: 'obj1.bin',
        bucket: 'vault_1',
      );
      final obj2Wire = alignSession.encodeWireObjectKey(
        key: 'obj2.bin',
        bucket: 'vault_1',
      );
      expect(
        await mockServer.getStoredObjectBytes('vault_1', 'obj1.bin'),
        isNull,
      );
      expect(
        await mockServer.getStoredObjectBytes('vault_1', obj1Wire),
        isNotNull,
      );
      expect(
        await mockServer.getStoredObjectBytes('vault_1', obj2Wire),
        isNotNull,
      );
      expect(
        alignSession.listObjects().map((o) => o.key).toSet(),
        equals({'obj1.bin', 'obj2.bin'}),
      );

      expect(await alignSession.deleteBucket(name: 'vault_1'), isTrue);
      expect(alignSession.currentBucket(), equals('b_test'));
      expect(
        await mockServer.getStoredObjectBytes('vault_1', obj1Wire),
        isNull,
      );
    });

    test('overwriting a committed object with a spooled upload ignores stale manifest datamap until new version commits', () async {
      final cfg = mockServer.config(
        bucket: 'overwrite-vault',
        tenant: 'overwrite-tenant',
        accessKey: 'AKIA_OW',
        secretKey: 'SECRET_OW',
        passphrase: 'OverwritePass!2026',
      );
      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        mockServer.reset();
        session.dispose();
      });
      await session.warmVaultKey();
      final docWireKey = session.encodeWireObjectKey(
        key: 'doc.bin',
        bucket: 'overwrite-vault',
      );
      mockServer.setManifestOverride(
        'overwrite-vault',
        jsonEncode([
          {
            'key': docWireKey,
            'version_id': 'v1',
            'is_latest': false,
            'size': 56,
            'etag': '"etag-v1"',
            'datamap': '{"chunks":["v1-chunk"]}',
            'batch_offset': 16,
            'file_length': 56,
            'created_at': '2026-11-11 00:00:00',
          },
        ]),
      );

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

      final overwritten = await session.uploadObject(
        key: 'doc.bin',
        rawBytes: List<int>.generate(20, (i) => 65 + i),
      );
      expect(overwritten.sizeBytes, equals(BigInt.from(68)));
      expect(overwritten.dataMap, equals('spooled'));
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

      mockServer.clearRecordedRequests();
      final staleUpdates = await session.fetchPendingDatamaps();
      expect(staleUpdates, isEmpty);
      final stalePollReqs = await mockServer.getRecordedRequests();
      expect(
        stalePollReqs
            .where(
              (r) =>
                  r.method == 'GET' &&
                  r.path == '/_s3nomi/manifest/overwrite-vault',
            )
            .map((r) => r.query)
            .toList(),
        equals(['versions=true']),
      );
      final stillSpooled = session.listObjects().single;
      expect(stillSpooled.dataMap, equals('spooled'));
      expect(stillSpooled.sizeBytes, equals(BigInt.from(68)));
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

      mockServer.setManifestOverride(
        'overwrite-vault',
        jsonEncode([
          {
            'key': docWireKey,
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
            'key': docWireKey,
            'version_id': 'v1',
            'is_latest': false,
            'size': 56,
            'etag': '"etag-v1"',
            'datamap': '{"chunks":["v1-chunk"]}',
            'batch_offset': 16,
            'file_length': 56,
            'created_at': '2026-11-11 00:00:00',
          },
        ]),
      );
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
    });

    test('updateConfig purges stale buckets, objects, and quota across tenant/endpoint/accessKey changes and preserves pre-derived vault key', () {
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
      expect(
        session.listBuckets(),
        containsAll(['t1-primary', 't1-secondary']),
      );
      expect(session.listObjects().length, equals(1));
      expect(session.getQuotaInfo().usedBytes, equals(BigInt.from(16384)));
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(3)));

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

      final rawKey = U8Array32(
        Uint8List.fromList(List<int>.generate(32, (i) => i + 1)),
      );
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
    });

    test('pendingUploads accounting stays exact across overwrites, folder creation, batch/folder deletes, and bucket deletes', () async {
      final cfg = mockServer.config(
        bucket: 'pending-vault',
        tenant: 'pending-7-3-tenant',
        accessKey: 'AKIA_P73',
        secretKey: 'SECRET_P73',
        passphrase: 'PendingVaultPass!2026',
      );
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);

      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));
      expect(await session.createFolder(folderPath: 'reports/'), isTrue);
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

      session.applyGatewaySnapshot(
        snapshot: GatewaySnapshot(
          buckets: const ['pending-vault'],
          objects: const [],
          objectsListed: false,
          datamapUpdates: const [],
          pendingUploads: BigInt.one,
        ),
      );

      final fastObj = await session.uploadObject(
        key: 'reports/q1.bin',
        rawBytes: const [1, 2, 3, 4],
      );
      expect(fastObj.dataMap, equals('spooled'));
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.from(2)));

      final syncObj = await session.uploadObjectSync(
        key: 'reports/q1.bin',
        rawBytes: const [5, 6, 7, 8, 9],
      );
      expect(
        s3IsCommittedDatamap(syncObj.dataMap),
        isTrue,
        reason: syncObj.dataMap,
      );
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.one));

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

      expect(
        session.removeLocalFolder(folderPrefix: 'reports/'),
        equals(BigInt.from(3)),
      );
      expect(session.getQuotaInfo().pendingUploads, equals(BigInt.zero));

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
    });

    test('object keys and folder prefixes preserve leading and trailing spaces without colliding with trimmed keys', () async {
      final session = S3NomiSession(
        config: mockServer.config(
          bucket: 'space-vault',
          tenant: 'space-tenant',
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

      final decExact = await session.downloadObjectToPayload(key: 'report.txt');
      addTearDown(decExact.dispose);
      final decSpaced = await session.downloadObjectToPayload(
        key: ' report.txt ',
      );
      addTearDown(decSpaced.dispose);
      expect(utf8.decode(decExact.intoBytes()), equals('exact-report'));
      expect(utf8.decode(decSpaced.intoBytes()), equals('spaced-report'));

      expect(await session.removeObject(key: ' report.txt '), isTrue);
      expect(
        session.listObjects().map((o) => o.key).toList(),
        equals(['report.txt']),
      );
      final decExactAfter = await session.downloadObjectToPayload(
        key: 'report.txt',
      );
      addTearDown(decExactAfter.dispose);
      expect(utf8.decode(decExactAfter.intoBytes()), equals('exact-report'));
    });

    test('Cross-bucket download isolation and worker session download without pre-populated local objects', () async {
      final session = S3NomiSession(
        config: mockServer.config(
          bucket: 'bucket-alpha',
          passphrase: 'CrossBucketDartPass!2026',
        ),
      );
      addTearDown(session.dispose);

      expect(await session.addBucket(name: 'bucket-beta'), isTrue);

      final alphaBytes = Uint8List.fromList(
        'Alpha bucket confidential payload'.codeUnits,
      );
      final betaBytes = Uint8List.fromList(
        'Beta bucket DIFFERENT payload'.codeUnits,
      );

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

      session.selectBucket(name: 'bucket-beta');
      expect(session.currentBucket(), equals('bucket-beta'));

      final payloadFromAlpha = await session.downloadObjectToPayload(
        key: 'shared/doc.bin',
        bucket: 'bucket-alpha',
      );
      addTearDown(payloadFromAlpha.dispose);
      expect(payloadFromAlpha.intoBytes(), equals(alphaBytes));

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_cross_bucket_dart_',
      );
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
    });

    test('fetchPendingDatamaps, applyDatamapUpdates, listObjects, and downloadObjectToPayload accept explicit bucket and survive active bucket switch', () async {
      const passphrase = 'BucketScopeTestPass!2026';
      final session = S3NomiSession(
        config: mockServer.config(
          bucket: 'bucket-alpha',
          tenant: 'tenant-scope',
          accessKey: 'AKIA_TEST',
          secretKey: 'SECRET_TEST',
          passphrase: passphrase,
        ),
      );
      addTearDown(() {
        mockServer.reset();
        session.dispose();
      });
      mockServer.addFaultRule(
        S3MockFaultRule(
          method: 'GET',
          pathPrefix: '/_s3nomi/manifest/',
          statusCode: 501,
        ),
      );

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

      // Simulate Autonomi commit on bucket-alpha/pending.rs while manifest returns 501 (forcing HEAD fallback)
      mockServer.updateObjectMetadata(
        bucket: 'bucket-alpha',
        key: session.encodeWireObjectKey(
          key: 'pending.rs',
          bucket: 'bucket-alpha',
        ),
        dataMap: 'autonomi://confirmed-alpha-datamap',
        batchOffset: 32,
        fileLength: 96,
      );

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

      final alphaDownloaded = await session.downloadObjectToPayload(
        key: 'pending.rs',
        bucket: 'bucket-alpha',
      );
      addTearDown(alphaDownloaded.dispose);
      expect(
        utf8.decode(alphaDownloaded.intoBytes()),
        equals('fn alpha_only() {}\n'),
      );
    });

    testWidgets(
      'ConnectionView rejects cleared passphrase and cross-tenant pre-derived key reuse while preserving same-tenant pre-derived key on bucket switch',
      (WidgetTester tester) async {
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
                initialTab: ConnectionTab.advanced,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(find.byKey(AppKeys.inputPassphrase), '');
        await tester.pump();
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettle();

        expect(connectedCount, equals(0));
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(find.textContaining('passphrase'), findsWidgets);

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
                initialTab: ConnectionTab.advanced,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(find.byKey(AppKeys.inputTenant), 'tenant-two');
        await tester.pump();
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettle();

        expect(connectedCount, equals(0));
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(workerSession.getConfig().tenant, equals('tenant-one'));
        expect(workerSession.hasVaultKey(), isTrue);
        expect(workerSession.deriveVaultKey(), equals(prederivedKey));
      },
    );

    test('fetchPendingDatamaps follows x-s3nomi-next-cursor across multiple manifest pages and resets stale nonzero batchOffset on standalone overwrite (34.1)', () async {
      final cfg = mockServer.config(
        bucket: 'cursor-manifest-vault',
        tenant: 'test-tenant',
        accessKey: 'AKIA_CURSOR',
        secretKey: 'SECRET_CURSOR',
        passphrase: 'CursorManifestPass!2026',
      );
      mockServer.setPersistentBuckets(const ['cursor-manifest-vault']);
      mockServer.setManifestPageSize(2);

      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        mockServer.reset();
        session.dispose();
      });
      await session.warmVaultKey();

      for (int i = 0; i < 5; i++) {
        mockServer.seedRawObject(
          bucket: 'cursor-manifest-vault',
          key: session.encodeWireObjectKey(
            key: 'item_$i.bin',
            bucket: 'cursor-manifest-vault',
          ),
          size: 1024 + i,
          dataMap: 'autonomi://{"chunks":["c$i"]}',
          batchOffset: i == 0 ? 0 : i * 128,
          fileLength: 1024 + i,
          etagOverride: 'etag-$i',
        );
      }
      mockServer.clearRecordedRequests();

      for (int i = 0; i < 5; i++) {
        session.addObject(
          item: ObjectMetadata(
            key: 'item_$i.bin',
            sizeBytes: BigInt.from(1024 + i),
            lastModifiedEpochMs: 1000 + i,
            dataMap: 'spooled',
            // Seed item_0.bin with a stale nonzero batchOffset (4096) to prove
            // committed manifest reconciliation with batch_offset == 0 resets it.
            batchOffset: i == 0 ? BigInt.from(4096) : BigInt.zero,
            fileLength: BigInt.from(512),
          ),
        );
      }

      final updates = await session.fetchPendingDatamaps();
      expect(updates.length, equals(5));
      expect(
        session.applyDatamapUpdates(updates: updates),
        equals(BigInt.from(5)),
      );

      final reqs = await mockServer.getRecordedRequests();
      expect(
        reqs.map((r) => '${r.method} ${r.pathWithQuery}').toList(),
        equals([
          'GET /cursor-manifest-vault/.s3nomi-vault-epoch.v3',
          'GET /_s3nomi/manifest/cursor-manifest-vault?versions=true',
          'GET /_s3nomi/manifest/cursor-manifest-vault?cursor=sn1%3A2&versions=true',
          'GET /_s3nomi/manifest/cursor-manifest-vault?cursor=sn1%3A4&versions=true',
        ]),
      );

      final finalObjects = session.listObjects();
      final item0 = finalObjects.firstWhere((o) => o.key == 'item_0.bin');
      expect(item0.dataMap, equals('autonomi://{"chunks":["c0"]}'));
      expect(item0.batchOffset, equals(BigInt.zero));
      expect(item0.fileLength, equals(BigInt.from(1024)));

      final item4 = finalObjects.firstWhere((o) => o.key == 'item_4.bin');
      expect(item4.dataMap, equals('autonomi://{"chunks":["c4"]}'));
      expect(item4.batchOffset, equals(BigInt.from(512)));
      expect(item4.fileLength, equals(BigInt.from(1028)));
    });

    test('S3MockEngine /_s3nomi/manifest honors ?limit=, ?cursor=sn1:..., ?prefix=, ?format=ndjson, CORS pagination headers, and s3nomi:stream-error fault injection (34.1)', () async {
      final rawMock = await MockS3Server.start(
        verifySigV4: false,
        initialPersistentBuckets: const <String>{'ndjson-mock-vault'},
      );
      addTearDown(() async {
        await rawMock.stop();
      });

      for (final (key, dm) in <(String, String)>[
        ('docs/a.bin', 'autonomi://dm-a'),
        ('docs/b.bin', 'autonomi://dm-b'),
        ('docs/c.bin', 'autonomi://dm-c'),
        ('photos/p1.jpg', 'autonomi://dm-p1'),
      ]) {
        rawMock.seedRawObject(
          bucket: 'ndjson-mock-vault',
          key: key,
          size: 256,
          dataMap: dm,
          batchOffset: 32,
          fileLength: 256,
          etagOverride: 'etag-$key',
        );
      }

      Future<(int, Map<String, String>, String)> getRaw(
        String query, {
        String? accept,
      }) async {
        final socket = await Socket.connect(rawMock.host, rawMock.port);
        final reqBuf = StringBuffer()
          ..write('GET /_s3nomi/manifest/ndjson-mock-vault?$query HTTP/1.1\r\n')
          ..write('Host: ${rawMock.host}:${rawMock.port}\r\n')
          ..write('Connection: close\r\n');
        if (accept != null) {
          reqBuf.write('Accept: $accept\r\n');
        }
        reqBuf.write('\r\n');
        socket.add(ascii.encode(reqBuf.toString()));
        await socket.flush();
        final rawBytes = await socket.fold<BytesBuilder>(
          BytesBuilder(copy: false),
          (b, chunk) => b..add(chunk),
        );
        await socket.close();
        final rawText = utf8.decode(rawBytes.takeBytes());
        final splitIdx = rawText.indexOf('\r\n\r\n');
        expect(splitIdx, greaterThan(0));
        final headLines = rawText.substring(0, splitIdx).split('\r\n');
        final statusParts = headLines.first.split(' ');
        final statusCode = int.parse(statusParts[1]);
        final headers = <String, String>{};
        for (final line in headLines.skip(1)) {
          final colon = line.indexOf(':');
          if (colon > 0) {
            headers[line.substring(0, colon).trim().toLowerCase()] = line
                .substring(colon + 1)
                .trim();
          }
        }
        var bodyText = rawText.substring(splitIdx + 4);
        if ((headers['transfer-encoding'] ?? '').toLowerCase().contains(
          'chunked',
        )) {
          final decoded = StringBuffer();
          var idx = 0;
          while (idx < bodyText.length) {
            final lineEnd = bodyText.indexOf('\r\n', idx);
            if (lineEnd < 0) break;
            final chunkLen = int.parse(
              bodyText.substring(idx, lineEnd).trim(),
              radix: 16,
            );
            idx = lineEnd + 2;
            if (chunkLen == 0) break;
            decoded.write(bodyText.substring(idx, idx + chunkLen));
            idx += chunkLen + 2;
          }
          bodyText = decoded.toString();
        }
        return (statusCode, headers, bodyText);
      }

      // 1. `?prefix=docs/&limit=2` returns page 1 (`docs/a.bin`, `docs/b.bin`) + `sn1:2` cursor
      //    and exposes `x-s3nomi-has-more`, `x-s3nomi-next-cursor`, `x-s3nomi-stream` via CORS.
      final (status1, hdrs1, body1) = await getRaw(
        'limit=2&prefix=docs%2F&versions=true',
      );
      expect(status1, equals(200));
      expect(hdrs1['x-s3nomi-has-more'], equals('true'));
      expect(hdrs1['x-s3nomi-next-cursor'], equals('sn1:2'));
      final exposedCors = (hdrs1['access-control-expose-headers'] ?? '')
          .toLowerCase();
      expect(exposedCors, contains('x-s3nomi-has-more'));
      expect(exposedCors, contains('x-s3nomi-next-cursor'));
      expect(exposedCors, contains('x-s3nomi-stream'));
      final page1 = (jsonDecode(body1) as List).cast<Map<String, Object?>>();
      expect(
        page1.map((e) => e['key']).toList(),
        equals(['docs/a.bin', 'docs/b.bin']),
      );

      // Page 2 (`cursor=sn1:2`) returns `docs/c.bin` with `x-s3nomi-has-more: false`.
      final (status2, hdrs2, body2) = await getRaw(
        'cursor=sn1%3A2&limit=2&prefix=docs%2F&versions=true',
      );
      expect(status2, equals(200));
      expect(hdrs2['x-s3nomi-has-more'], equals('false'));
      expect(hdrs2.containsKey('x-s3nomi-next-cursor'), isFalse);
      final page2 = (jsonDecode(body2) as List).cast<Map<String, Object?>>();
      expect(page2.map((e) => e['key']).toList(), equals(['docs/c.bin']));

      // 2. Malformed cursor & zero/invalid limit return HTTP 400.
      final (badCurStatus, _, _) = await getRaw('cursor=invalid');
      expect(badCurStatus, equals(400));
      final (badLimStatus, _, _) = await getRaw('limit=0');
      expect(badLimStatus, equals(400));

      // 3. `?format=ndjson` + `setManifestNdjsonStreamError` fault injection end-to-end over
      //    `MockS3Server`'s isolate control endpoint.
      rawMock.setManifestNdjsonStreamError(<String, Object?>{
        'type': 's3nomi:stream-error',
        'status': 500,
        'message': 'simulated ndjson fault',
      });

      final (ndStatus, ndHdrs, ndBody) = await getRaw(
        'format=ndjson&prefix=photos%2F',
        accept: 'application/x-ndjson',
      );
      expect(ndStatus, equals(200));
      expect(
        (ndHdrs['content-type'] ?? '').toLowerCase(),
        startsWith('application/x-ndjson'),
      );
      expect(ndHdrs['x-s3nomi-stream'], equals('ndjson'));
      final lines = ndBody
          .split('\n')
          .where((l) => l.trim().isNotEmpty)
          .map((l) => jsonDecode(l) as Map<String, Object?>)
          .toList();
      expect(lines.length, equals(2));
      expect(lines[0]['key'], equals('photos/p1.jpg'));
      expect(lines[1]['type'], equals('s3nomi:stream-error'));
      expect(lines[1]['status'], equals(500));
    });
  });
}
