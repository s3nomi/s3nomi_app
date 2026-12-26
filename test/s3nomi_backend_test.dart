@Tags(['live-daemon'])
@Timeout(Duration(minutes: 5))
library;

import 'dart:async' show unawaited;
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';

import 'support/s3_wire_contract_suite.dart';
import 'test_helpers/s3nomi_fixture.dart';
import 'test_helpers/test_rust_lib.dart';

const String _kLiveMetricsToken = 'live-s3nomi-metrics-secret-2026';

S3nomiTestFixture? _activeFixture;
S3nomiTestFixture get fixture => _activeFixture!;

String _liveCliBinaryName() =>
    Platform.isWindows ? 's3nomi-cli.exe' : 's3nomi-cli';

String _resolveLiveCargoTargetDir(String repoRoot) {
  final rawEnv = Platform.environment['CARGO_TARGET_DIR']?.trim();
  if (rawEnv != null && rawEnv.isNotEmpty) {
    final envDir = Directory(rawEnv);
    if (envDir.isAbsolute) return envDir.path;
    return Directory('$repoRoot/rust/$rawEnv').absolute.path;
  }
  return Directory('$repoRoot/rust/target').absolute.path;
}

Future<String> _resolveOrBuildLiveCliBinary() async {
  final explicit = Platform.environment['S3NOMI_CLI_BIN']?.trim();
  if (explicit != null && explicit.isNotEmpty && File(explicit).existsSync()) {
    return File(explicit).absolute.path;
  }
  final repoRoot = Directory.current.path;
  final debugPath =
      '${_resolveLiveCargoTargetDir(repoRoot)}/debug/${_liveCliBinaryName()}';
  final skipRaw = (Platform.environment['S3NOMI_SKIP_CARGO_BUILD'] ?? '')
      .trim()
      .toLowerCase();
  if ((skipRaw == '1' || skipRaw == 'true' || skipRaw == 'yes') &&
      File(debugPath).existsSync()) {
    return debugPath;
  }
  final env = Map<String, String>.from(Platform.environment)
    ..['S3NOMI_DIR'] = '/nonexistent/s3nomi';
  final res = await Process.run(
    'cargo',
    const <String>[
      'build',
      '--locked',
      '--manifest-path',
      'rust/Cargo.toml',
      '-p',
      's3nomi_cli',
    ],
    workingDirectory: repoRoot,
    environment: env,
  );
  if (res.exitCode != 0) {
    throw StateError(
      'Failed building s3nomi-cli for live-daemon test:\n${res.stdout}\n${res.stderr}',
    );
  }
  return debugPath;
}

Future<Map<String, dynamic>> _runLiveCliJson(
  String cliBin,
  List<String> args, {
  Map<String, String>? extraEnv,
}) async {
  final env = Map<String, String>.from(Platform.environment)
    ..['S3NOMI_DIR'] = '/nonexistent/s3nomi';
  if (extraEnv != null) env.addAll(extraEnv);
  final res = await Process.run(cliBin, args, environment: env);
  expect(
    res.exitCode,
    equals(0),
    reason:
        's3nomi-cli ${args.join(' ')} failed (${res.exitCode}):\n${res.stdout}\n${res.stderr}',
  );
  return (jsonDecode('${res.stdout}') as Map).cast<String, dynamic>();
}

List<String> _discoverLiveDevnetQuicSeeds(String runDirPath) {
  final customSeeds = <String>[];
  final homeDir = Platform.environment['HOME'] ?? '';
  final devnetManifestFile = File(
    '$homeDir/.local/share/autonomi/devnet-manifest.json',
  );
  if (devnetManifestFile.existsSync()) {
    final decoded = jsonDecode(
      devnetManifestFile.readAsStringSync(),
    ) as Map<String, dynamic>;
    final quicList =
        (decoded['quic'] ?? decoded['bootstrap'] ?? decoded['peers'])
            as List<dynamic>?;
    if (quicList != null) {
      for (final entry in quicList) {
        if (entry is String && entry.trim().isNotEmpty) {
          customSeeds.add(entry.trim());
        }
      }
    }
  }
  if (customSeeds.isEmpty) {
    final logFile = File('$runDirPath/s3nomi.log');
    if (logFile.existsSync()) {
      final matches = RegExp(
        r'/ip4/127\.0\.0\.1/udp/\d+/quic(?:-v1)?(?:/p2p/[A-Za-z0-9]+)?',
      ).allMatches(logFile.readAsStringSync());
      for (final m in matches) {
        final s = m.group(0)!;
        if (!customSeeds.contains(s)) customSeeds.add(s);
      }
    }
  }
  return customSeeds;
}

String? _resolveLiveSiteBinary() => S3nomiTestFixture.findBinary('s3nomi_site');

String _flipLastCrockfordChar(String code) {
  final last = code[code.length - 1];
  final replacement = last == 'A' ? 'B' : 'A';
  return '${code.substring(0, code.length - 1)}$replacement';
}

Future<void> _verifyOptionalLiveSitePairingRelay({
  required String siteBinPath,
  required S3NomiSession senderSession,
  required String claimKitJson,
  required String share1FridgeSvg,
  required List<int> share2KitBytes,
  required String? expectedGuardianFingerprint,
  required String bucket,
  required String logicalKey,
  required List<int> expectedPlaintext,
  required S3nomiCredentials guardianRotateTenant,
}) async {
  final sitePort = await S3nomiTestFixture.findAvailablePort();
  final siteOrigin = 'http://127.0.0.1:$sitePort';
  final siteTempDir = await Directory.systemTemp.createTemp(
    's3nomi_site_pair_live_',
  );
  final siteWorkDir =
      S3nomiTestFixture.resolveS3nomiSiteDir() ?? siteTempDir.path;

  final siteProc = await Process.start(
    siteBinPath,
    const <String>[],
    workingDirectory: siteWorkDir,
    environment: <String, String>{
      ...Platform.environment,
      'LEPTOS_SITE_ADDR': '127.0.0.1:$sitePort',
      'SITE_URL': siteOrigin,
      'S3NOMI_DEVNET': 'true',
      'ORDERS_FILE': '${siteTempDir.path}/orders.jsonl',
      'S3NOMI_ADMIN_URL': fixture.credentials.endpoint,
      'S3NOMI_ADMIN_TOKEN': S3nomiTestFixture.fixtureAdminToken,
      'S3NOMI_METRICS_TOKEN': _kLiveMetricsToken,
      'S3NOMI_PUBLIC_ENDPOINT': fixture.credentials.endpoint,
      'S3NOMI_ALLOW_DEV': '1',
      'LEPTOS_ENV': 'DEV',
    },
  );
  var siteExited = false;
  unawaited(siteProc.stdout.drain<void>());
  unawaited(siteProc.stderr.drain<void>());
  unawaited(
    siteProc.exitCode.then((_) {
      siteExited = true;
    }),
  );

  final httpClient = HttpClient()
    ..connectionTimeout = const Duration(seconds: 2);
  try {
    var healthy = false;
    final deadline = DateTime.now().add(const Duration(seconds: 10));
    while (DateTime.now().isBefore(deadline) && !siteExited) {
      try {
        final req = await httpClient.getUrl(Uri.parse('$siteOrigin/healthz'));
        final resp = await req.close();
        await resp.drain<void>();
        if (resp.statusCode == 200) {
          healthy = true;
          break;
        }
      } catch (_) {}
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    expect(
      healthy,
      isTrue,
      reason: 's3nomi_site failed /healthz check on $siteOrigin within 10s',
    );

    final probeReq = await httpClient.postUrl(
      Uri.parse('$siteOrigin/api/pair/init'),
    );
    probeReq.headers.contentType = ContentType.json;
    probeReq.write('{}');
    final probeResp = await probeReq.close();
    await probeResp.drain<void>();
    if (probeResp.statusCode == 404) {
      return;
    }

    final receiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
    try {
      final (pairHandle, pairInfo) = await receiver.startPairingCodeSession(
        siteOrigin: siteOrigin,
      );
      try {
        expect(
          RegExp(r'^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$')
              .hasMatch(pairInfo.formattedCode),
          isTrue,
        );

        await expectLater(
          () => senderSession.sealPayloadToRemotePairingCode(
            siteOrigin: siteOrigin,
            pairingCode: _flipLastCrockfordChar(pairInfo.formattedCode),
            payloadJson: utf8.encode(claimKitJson),
          ),
          throwsA(
            isA<S3nomiError>().having(
              (e) => e.code,
              'code',
              S3nomiErrorCode.pairingSasMismatch,
            ),
          ),
        );

        await senderSession.sealPayloadToRemotePairingCode(
          siteOrigin: siteOrigin,
          pairingCode: pairInfo.formattedCode,
          payloadJson: utf8.encode(claimKitJson),
        );

        final outcome = await receiver.pollAndApplyPairingCode(
          handle: pairHandle,
          posture: VaultUnlockPosture.ephemeralRamOnly,
        );
        expect(outcome, isNotNull);
        expect(outcome!.unlockedProfile, isNotNull);
        expect(receiver.hasVaultKey(), isTrue);
        expect(
          receiver.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        expect(
          receiver.visualVaultAndBuildFingerprint(),
          equals(senderSession.visualVaultAndBuildFingerprint()),
        );

        final pairedStatus = await receiver.verifyAndConnect();
        expect(pairedStatus.isConnected, isTrue);

        final pairedPayload = await receiver.downloadObjectToPayload(
          key: logicalKey,
          bucket: bucket,
        );
        try {
          expect(pairedPayload.intoBytes(), equals(expectedPlaintext));
        } finally {
          if (!pairedPayload.isDisposed) pairedPayload.dispose();
        }
      } finally {
        if (!pairHandle.isDisposed) pairHandle.close();
      }
    } finally {
      if (!receiver.isDisposed) receiver.dispose();
    }

    // Live loopback s3nomi_site Family Guardian "m": "guardian_share" roundtrip.
    final heldDir = Directory('${siteTempDir.path}/held_shares');
    final heldShare2 = await saveHeldGuardianShareBytes(
      nickname: 'Grandma Live',
      rawShareOrKitBytes: share2KitBytes,
      customDir: heldDir.path,
    );
    final helperSession = S3NomiSession(
      config: ConnectionConfig.defaultConfig(),
    );
    final receiver2 = S3NomiSession(config: ConnectionConfig.defaultConfig());
    try {
      expect(helperSession.hasVaultKey(), isFalse);
      final stage1 = await receiver2.stageGuardianShareOrUnlock(
        rawShareInput: utf8.encode(share1FridgeSvg),
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(stage1.unlockedProfile, isNull);
      expect(stage1.guardianQuorumProgress?.collectedShares, equals(1));

      final (pair2Handle, pair2Info) = await receiver2.startPairingCodeSession(
        siteOrigin: siteOrigin,
      );
      try {
        await helperSession.forwardHeldGuardianShareToPairingCode(
          shareId: heldShare2.shareId,
          pairingCode: pair2Info.formattedCode,
          siteOrigin: siteOrigin,
          customDir: heldDir.path,
        );
        expect(helperSession.hasVaultKey(), isFalse);

        final outcome2 = await receiver2.pollAndApplyPairingCode(
          handle: pair2Handle,
          posture: VaultUnlockPosture.ephemeralRamOnly,
        );
        expect(outcome2, isNotNull);
        expect(outcome2!.unlockedProfile, isNotNull);
        expect(receiver2.hasVaultKey(), isTrue);
        expect(
          receiver2.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        expect(
          receiver2.exportCachedVaultKeyHex(),
          equals(senderSession.exportCachedVaultKeyHex()),
        );
        expect(
          receiver2.visualVaultAndBuildFingerprint(),
          equals(expectedGuardianFingerprint),
        );

        final guardianStatus = await receiver2.verifyAndConnect();
        expect(guardianStatus.isConnected, isTrue);

        final guardianPayload = await receiver2.downloadObjectToPayload(
          key: logicalKey,
          bucket: bucket,
        );
        try {
          expect(guardianPayload.intoBytes(), equals(expectedPlaintext));
        } finally {
          if (!guardianPayload.isDisposed) guardianPayload.dispose();
        }
      } finally {
        if (!pair2Handle.isDisposed) pair2Handle.close();
      }
    } finally {
      if (!helperSession.isDisposed) helperSession.dispose();
      if (!receiver2.isDisposed) receiver2.dispose();
    }

    // End-to-end stolen-device POST /account/rotate-key against live s3nomi_site + s3nomi daemon
    // on a dedicated tenant so fixture.credentials remains unrotated for subsequent tests.
    const rotPassphrase = 'Guardian-Rotate-Live-Pass!2026';
    const rotLogicalKey = 'stolen-device/audit-secret.txt';
    final rotPlaintext = utf8.encode(
      'Live s3nomi_site stolen-device key rotation verification payload',
    );
    final rotOwner = S3NomiSession(
      config: ConnectionConfig(
        endpoint: guardianRotateTenant.endpoint,
        tenant: guardianRotateTenant.tenant,
        bucket: guardianRotateTenant.bucket,
        accessKey: guardianRotateTenant.accessKey,
        secretKey: guardianRotateTenant.secretKey,
        passphrase: rotPassphrase,
      ),
    );
    final rotHelper = S3NomiSession(config: ConnectionConfig.defaultConfig());
    final rotReceiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
    try {
      rotOwner.setObjectPathEncryptionMode(
        mode: ObjectPathEncryptionMode.encryptedSiv,
      );
      expect(
        await rotOwner.initializeBucketVaultCanary(
          bucket: guardianRotateTenant.bucket,
        ),
        isTrue,
      );
      expect((await rotOwner.verifyAndConnect()).isConnected, isTrue);
      await rotOwner.uploadObject(
        key: rotLogicalKey,
        rawBytes: rotPlaintext,
        bucket: guardianRotateTenant.bucket,
      );

      final (rotHandle, _) = await rotOwner.mintFamilyGuardianSet(
        threshold: 2,
        total: 3,
        includeManifestSnapshot: false,
      );
      late final List<int> rotShare1Bytes;
      late final List<int> rotShare2Bytes;
      try {
        rotShare1Bytes = await rotHandle.exportShareFileBytes(
          shareIndex: 1,
          includeManifestIfAvailable: false,
        );
        rotShare2Bytes = await rotHandle.exportShareFileBytes(
          shareIndex: 2,
          includeManifestIfAvailable: false,
        );
      } finally {
        if (!rotHandle.isDisposed) {
          rotHandle.close();
          rotHandle.dispose();
        }
      }

      final rotStage1 = await rotReceiver.stageGuardianShareOrUnlock(
        rawShareInput: rotShare1Bytes,
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(rotStage1.unlockedProfile, isNull);
      expect(rotStage1.guardianQuorumProgress?.collectedShares, equals(1));

      final (rotPairHandle, rotPairInfo) = await rotReceiver
          .startPairingCodeSession(siteOrigin: siteOrigin);
      try {
        await rotHelper.forwardGuardianShareBytesToPairingCode(
          rawShareOrKitBytes: rotShare2Bytes,
          pairingCode: rotPairInfo.formattedCode,
          siteOrigin: siteOrigin,
        );
        expect(rotHelper.hasVaultKey(), isFalse);

        final rotOutcome = await rotReceiver.pollAndApplyPairingCode(
          handle: rotPairHandle,
          posture: VaultUnlockPosture.ephemeralRamOnly,
        );
        expect(rotOutcome, isNotNull);
        expect(rotOutcome!.unlockedProfile, isNotNull);
        expect(rotReceiver.hasVaultKey(), isTrue);
      } finally {
        if (!rotPairHandle.isDisposed) rotPairHandle.close();
      }

      final oldAk = guardianRotateTenant.accessKey;
      final expectedVkHex = rotReceiver.exportCachedVaultKeyHex();
      final rotated = await rotReceiver.rotateS3CredentialsViaSite(
        siteOrigin: siteOrigin,
        lang: 'en',
      );
      expect(rotated.accessKey, isNotEmpty);
      expect(rotated.accessKey, isNot(equals(oldAk)));
      expect(rotated.tenant, equals(guardianRotateTenant.tenant));
      expect(rotReceiver.exportCachedVaultKeyHex(), equals(expectedVkHex));
      expect(
        rotReceiver.getObjectPathEncryptionMode(),
        equals(ObjectPathEncryptionMode.encryptedSiv),
      );
      expect((await rotReceiver.verifyAndConnect()).isConnected, isTrue);

      final rotPayload = await rotReceiver.downloadObjectToPayload(
        key: rotLogicalKey,
        bucket: guardianRotateTenant.bucket,
      );
      try {
        expect(rotPayload.intoBytes(), equals(rotPlaintext));
      } finally {
        if (!rotPayload.isDisposed) rotPayload.dispose();
      }

      final burnedSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: guardianRotateTenant.endpoint,
          tenant: guardianRotateTenant.tenant,
          bucket: guardianRotateTenant.bucket,
          accessKey: oldAk,
          secretKey: guardianRotateTenant.secretKey,
          passphrase: rotPassphrase,
        ),
      );
      try {
        var burnedRejected = false;
        try {
          final burnedStatus = await burnedSession.verifyAndConnect();
          burnedRejected = !burnedStatus.isConnected;
        } catch (_) {
          burnedRejected = true;
        }
        expect(
          burnedRejected,
          isTrue,
          reason:
              'Burned old access key $oldAk must fail verifyAndConnect() after rotation',
        );
      } finally {
        if (!burnedSession.isDisposed) burnedSession.dispose();
      }
    } finally {
      if (!rotOwner.isDisposed) rotOwner.dispose();
      if (!rotHelper.isDisposed) rotHelper.dispose();
      if (!rotReceiver.isDisposed) rotReceiver.dispose();
    }
  } finally {
    httpClient.close(force: true);
    if (!siteExited) {
      siteProc.kill(ProcessSignal.sigterm);
      try {
        await siteProc.exitCode.timeout(const Duration(seconds: 3));
      } catch (_) {
        siteProc.kill(ProcessSignal.sigkill);
        try {
          await siteProc.exitCode.timeout(const Duration(seconds: 1));
        } catch (_) {}
      }
    }
    if (siteTempDir.existsSync()) {
      siteTempDir.deleteSync(recursive: true);
    }
  }
}

void main() {
  final liveSkip = S3nomiTestFixture.liveDaemonSkipReason;
  late S3nomiCredentials secondTenant;
  late S3nomiCredentials onboardedUnderscore;
  late S3nomiCredentials guardianRotateTenant;
  late String cliBinPath;

  setUpAll(() async {
    await initTestRustLib();
    if (liveSkip == null) {
      cliBinPath = await _resolveOrBuildLiveCliBinary();
      final port = await S3nomiTestFixture.findAvailablePort();
      final f = S3nomiTestFixture(port: port, metricsToken: _kLiveMetricsToken);
      _activeFixture = f;
      // Batch all multi-tenant onboarding into the primary Fjall DB BEFORE booting
      // the 25-node `s3nomi --devnet` + `anvil` cluster once for the entire suite (30.4).
      secondTenant = await f.onboardTenant(
        'dynamic-tenant-2',
        'dynamic-bucket-2',
        quotaGb: 25,
      );
      onboardedUnderscore = await f.onboardTenant(
        'tenant_underscore',
        'vault.tenant-1',
        quotaGb: 10,
      );
      guardianRotateTenant = await f.onboardTenant(
        'guardian-rotate-tenant',
        'guardian-rotate-bkt',
        quotaGb: 10,
      );
      await f.start();
    }
  });

  tearDownAll(() async {
    await _activeFixture?.stop();
    _activeFixture = null;
  });

  group('Real s3nomi Backend Integration', skip: liveSkip, () {
    test('s3nomi daemon health metrics check and bearer-token gate', () async {
      final client = HttpClient();
      addTearDown(client.close);

      final unauthReq = await client.getUrl(
        Uri.parse('${fixture.credentials.endpoint}/metrics'),
      );
      final unauthResp = await unauthReq.close();
      expect(unauthResp.statusCode, equals(401));
      await unauthResp.drain<void>();

      final req = await client.getUrl(
        Uri.parse('${fixture.credentials.endpoint}/metrics'),
      );
      req.headers.set('Authorization', 'Bearer $_kLiveMetricsToken');
      final resp = await req.close();
      expect(resp.statusCode, equals(200));

      final body = await resp.transform(SystemEncoding().decoder).join();
      expect(body, contains('s3nomi_spool_max_bytes'));
      expect(body, contains('s3nomi_spool_used_bytes'));
    });

    test('tenant credentials provisioned correctly', () {
      expect(fixture.credentials.accessKey, isNotEmpty);
      expect(fixture.credentials.secretKey, isNotEmpty);
      expect(fixture.credentials.bucket, equals('test-bucket'));
      expect(fixture.credentials.tenant, equals('test-tenant'));
    });

    test('dynamic tenant onboarding within test framework', () async {
      expect(secondTenant.accessKey, isNotEmpty);
      expect(secondTenant.secretKey, isNotEmpty);
      expect(secondTenant.bucket, equals('dynamic-bucket-2'));
      expect(secondTenant.tenant, equals('dynamic-tenant-2'));
      expect(
        secondTenant.accessKey,
        isNot(equals(fixture.credentials.accessKey)),
      );

      // Verify onboardTenant persisted into the primary Fjall s3nomi.db rather than a separate unlocked directory
      expect(
        Directory('${fixture.runDir.path}/s3nomi.db').existsSync(),
        isTrue,
      );
      expect(
        Directory(
          '${fixture.runDir.path}/s3nomi_dynamic-tenant-2_dynamic-bucket-2.db',
        ).existsSync(),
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
      secondSession.setMetricsToken(token: _kLiveMetricsToken);
      final status = await secondSession.verifyAndConnect();
      expect(status.isConnected, isTrue);
      expect(
        secondSession.getQuotaInfo().totalBytes,
        equals(BigInt.from(25 * 1024 * 1024 * 1024)),
      );

      final tenant2Bytes = utf8.encode(
        'Dynamic tenant 2 live Fjall authentication and storage payload!',
      );
      final uploaded = await secondSession.uploadObject(
        key: 'tenant2/secret_record.bin',
        rawBytes: tenant2Bytes,
      );
      expect(uploaded.key, equals('tenant2/secret_record.bin'));
      expect(
        uploaded.dataMap,
        anyOf(
          equals('spooled'),
          predicate<String>(s3IsCommittedDatamap, 'committed Autonomi DataMap'),
        ),
      );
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
      secondSession.finishObjectSync(complete: true, streamCapped: false);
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
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('AccessDenied'),
          ),
        ),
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

      final originalData = utf8.encode(
        'Live encrypted Autonomi data storage verification!',
      );
      final meta = await session.uploadObject(
        key: 'reports/audit_2026.pdf',
        rawBytes: originalData,
      );

      expect(meta.key, equals('reports/audit_2026.pdf'));
      expect(
        meta.dataMap,
        anyOf(
          predicate<String>(s3IsCommittedDatamap, 'committed Autonomi DataMap'),
          equals('spooled'),
        ),
      );
      expect(meta.dataMap, isNot(startsWith('enc:')));
      expect(meta.dataMap, isNot(startsWith('raw:')));
      expect(meta.dataMap, isNot(startsWith('autonomi://datamap/')));
      expect(meta.dataMap, isNot(startsWith('autonomi://folder-marker/')));

      // Verify Fjall LSM-tree database directory (s3nomi.db) and gateway index persistence
      final dbDir = Directory('${fixture.runDir.path}/s3nomi.db');
      expect(
        dbDir.existsSync(),
        isTrue,
        reason: 'Fjall s3nomi.db directory must exist on disk',
      );
      final dbEntries = dbDir
          .listSync(recursive: true)
          .whereType<File>()
          .toList();
      expect(
        dbEntries,
        isNotEmpty,
        reason: 'Fjall journal/keyspace files must be present on disk',
      );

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
        reason:
            'Uploaded object key must be persisted in Fjall s3nomi.db storage!',
      );

      final syncedObjects = session.listObjects();
      expect(
        syncedObjects.any((o) => o.key == 'reports/audit_2026.pdf'),
        isTrue,
        reason: 'Uploaded object MUST be returned by live gateway Fjall index!',
      );

      final spoolFiles = Directory('${fixture.runDir.path}/spool').listSync();
      expect(spoolFiles.length + syncedObjects.length, greaterThan(0));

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

      expect(await session.addBucket(name: 'lazy-secondary-vault'), isTrue);
      expect(session.currentBucket(), equals('lazy-secondary-vault'));

      final initialSource = session.objectStreamSource();
      final List<List<ObjectMetadata>> initialPages;
      try {
        initialPages = await streamGatewayObjects(source: initialSource)
            .toList();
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
      session.finishObjectSync(complete: true, streamCapped: false);
      expect(streamedPages, equals(0));
      expect(session.listObjects(), isEmpty);

      final secretBytes = utf8.encode(
        'Lazy bucket provisioned on first PutObject!',
      );
      final uploaded = await session.uploadObject(
        key: 'nested/lazy_secret.txt',
        rawBytes: secretBytes,
      );
      expect(uploaded.key, equals('nested/lazy_secret.txt'));
      final secondUploaded = await session.uploadObject(
        key: 'nested/lazy_second.txt',
        rawBytes: utf8.encode(
          'Second object in lazy bucket to verify full deleteBucket purge',
        ),
      );
      expect(secondUploaded.key, equals('nested/lazy_second.txt'));

      final metaAfterUpload = await session.fetchGatewayMetadata();
      expect(metaAfterUpload.buckets, contains('lazy-secondary-vault'));

      final decPayload = await session.downloadObjectToPayload(
        key: 'nested/lazy_secret.txt',
      );
      addTearDown(decPayload.dispose);
      expect(decPayload.intoBytes(), equals(secretBytes));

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
      session.finishObjectSync(complete: true, streamCapped: false);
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
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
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
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('SignatureDoesNotMatch'),
          ),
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
      validLazySession.setMetricsToken(token: _kLiveMetricsToken);
      final status = await validLazySession.verifyAndConnect();
      expect(status.isConnected, isTrue);
      expect(status.spoolMaxBytes, greaterThan(BigInt.zero));
      expect(
        validLazySession.getQuotaInfo().totalBytes,
        greaterThan(BigInt.zero),
      );
      expect(
        validLazySession.currentBucket(),
        equals('brand-new-unmaterialized-bucket'),
      );

      expect(await validLazySession.addBucket(name: 'vault.1'), isTrue);
      expect(validLazySession.currentBucket(), equals('vault.1'));
      expect(onboardedUnderscore.bucket, equals('vault.tenant-1'));

      // 4. Live s3nomi is running with --metrics-token:
      //    - verifyAndConnect without a metrics token still succeeds after SigV4 S3 auth
      //      and reports restricted metrics telemetry.
      //    - verifyAndConnect with wrong metrics token reports restricted metrics telemetry.
      //    - verifyAndConnect with setMetricsToken(_kLiveMetricsToken) populates full spool + tenant quota metrics.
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
      final underscoreStatusRestricted = await underscoreSession
          .verifyAndConnect();
      expect(underscoreStatusRestricted.isConnected, isTrue);
      expect(
        underscoreStatusRestricted.message,
        contains('metrics telemetry restricted'),
      );

      underscoreSession.setMetricsToken(token: 'wrong-metrics-token');
      final underscoreStatusWrongToken = await underscoreSession
          .verifyAndConnect();
      expect(underscoreStatusWrongToken.isConnected, isTrue);
      expect(
        underscoreStatusWrongToken.message,
        contains('metrics telemetry restricted'),
      );

      underscoreSession.setMetricsToken(token: _kLiveMetricsToken);
      expect(underscoreSession.getMetricsToken(), equals(_kLiveMetricsToken));
      final underscoreStatus = await underscoreSession.verifyAndConnect();
      expect(underscoreStatus.isConnected, isTrue);
      expect(underscoreStatus.spoolMaxBytes, greaterThan(BigInt.zero));
      expect(
        underscoreSession.getQuotaInfo().totalBytes,
        equals(BigInt.from(10 * 1024 * 1024 * 1024)),
      );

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
      discoverySession.setMetricsToken(token: _kLiveMetricsToken);
      final discoveryStatus = await discoverySession.verifyAndConnect();
      expect(discoveryStatus.isConnected, isTrue);
      expect(discoverySession.listBuckets(), contains('b.test'));

      final snapshot = await discoverySession.fetchGatewayMetadata();
      expect(snapshot.buckets, contains('b.test'));
      discoverySession.applyGatewaySnapshot(snapshot: snapshot);
      expect(discoverySession.listBuckets(), contains('b.test'));

      // 5. Small 1..35 byte encrypted envelopes upload to live s3nomi and round-trip decrypt accurately
      final shortPlaintext = utf8.encode('TinyVaultKey#1');
      final shortPayload = S3NomiPayload(data: shortPlaintext);
      addTearDown(shortPayload.dispose);
      await shortPayload.encryptEnvelope(
        passphrase: 'MasterVaultPassphrase!2026',
        tenantId: fixture.credentials.tenant,
      );

      expect(
        validLazySession.selectBucket(name: fixture.credentials.bucket),
        isTrue,
      );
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

      // 6. Tenant quota metrics and multi-bucket usage aggregation on live s3nomi
      final quotaAfterShort = validLazySession.getQuotaInfo();
      expect(
        quotaAfterShort.totalBytes,
        equals(BigInt.from(10 * 1024 * 1024 * 1024)),
        reason: 'Fixture tenant is onboarded with --quota-gb 10 and synced from live /metrics',
      );
      expect(
        quotaAfterShort.monthlyTotalBytes,
        greaterThan(BigInt.zero),
        reason:
            'Live s3nomi /metrics exports s3nomi_tenant_monthly_quota_bytes',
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
      expect(
        metricsSnapshot.tenantQuotaBytes,
        equals(BigInt.from(10 * 1024 * 1024 * 1024)),
      );
      expect(
        metricsSnapshot.tenantUsedBytes,
        greaterThanOrEqualTo(BigInt.from(42)),
      );
      expect(metricsSnapshot.tenantMonthlyQuotaBytes, greaterThan(BigInt.zero));
      expect(
        metricsSnapshot.tenantMonthlyUsedBytes,
        greaterThanOrEqualTo(BigInt.from(42)),
      );
      validLazySession.applyGatewaySnapshot(snapshot: metricsSnapshot);
      final syncedQuota = validLazySession.getQuotaInfo();
      expect(
        syncedQuota.totalBytes,
        equals(BigInt.from(10 * 1024 * 1024 * 1024)),
      );
      expect(syncedQuota.usedBytes, greaterThanOrEqualTo(BigInt.from(42)));
      expect(
        syncedQuota.monthlyUsedBytes,
        greaterThanOrEqualTo(BigInt.from(42)),
      );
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

      expect(await session.createFolder(folderPath: 'manifest_dir'), isTrue);
      final folderInitial = session.listObjects().firstWhere(
        (o) => o.key == 'manifest_dir/',
      );
      expect(
        folderInitial.dataMap,
        isNot(startsWith('autonomi://folder-marker')),
      );
      expect(
        folderInitial.dataMap,
        anyOf(
          equals('spooled'),
          predicate<String>(s3IsCommittedDatamap, 'committed Autonomi DataMap'),
        ),
      );

      final fileA = await session.uploadObject(
        key: 'manifest_dir/item_a.bin',
        rawBytes: utf8.encode(
          'Manifest item A payload for batch datamap resolution',
        ),
      );
      final fileB = await session.uploadObject(
        key: 'manifest_dir/item_b.bin',
        rawBytes: utf8.encode(
          'Manifest item B payload for batch datamap resolution',
        ),
      );
      expect(fileA.key, equals('manifest_dir/item_a.bin'));
      expect(fileB.key, equals('manifest_dir/item_b.bin'));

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
            objs.every(
              (o) =>
                  s3IsCommittedDatamap(o.dataMap) &&
                  !o.dataMap.startsWith('autonomi://folder-marker'),
            )) {
          allCommitted = true;
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }

      expect(
        allCommitted,
        isTrue,
        reason: 'All spooled objects and folder markers must transition to real autonomi:// DataMaps via GET /_s3nomi/manifest/{bucket}',
      );

      final resolvedObjects = session.listObjects();
      for (final obj in resolvedObjects) {
        expect(s3IsCommittedDatamap(obj.dataMap), isTrue, reason: obj.dataMap);
        if (obj.dataMap.startsWith('autonomi://')) {
          final rawJson = obj.dataMap.substring('autonomi://'.length);
          final decoded = jsonDecode(rawJson);
          expect(decoded, isA<Map<String, dynamic>>());
        } else {
          expect(obj.dataMap, startsWith('autonomi-sealed://s3dm1:'));
        }
        expect(obj.batchOffset, greaterThanOrEqualTo(BigInt.zero));
        if (obj.key == 'manifest_dir/') {
          expect(obj.fileLength, equals(BigInt.zero));
        } else {
          expect(obj.fileLength, equals(obj.sizeBytes));
          expect(obj.fileLength, greaterThan(BigInt.from(48)));
        }
      }
      expect(
        resolvedObjects
            .where((o) => !o.isFolder())
            .any((o) => o.batchOffset > BigInt.zero),
        isTrue,
        reason: 'Batched files in the same commit window must record their non-zero batch_offset from GET /_s3nomi/manifest/{bucket}',
      );
    });

    test('gateway error propagation: removeObject, createFolder, deleteFolderRemote, deleteRemoteObjects, deleteBucket, and fetchGatewayMetadata surface live s3nomi errors without local state divergence', () async {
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
      expect(
        await failingSession.addBucket(name: 'secondary-err-bucket'),
        isTrue,
      );
      expect(
        failingSession.selectBucket(name: fixture.credentials.bucket),
        isTrue,
      );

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

      await expectLater(
        failingSession.fetchGatewayMetadata(),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
      );

      await expectLater(
        failingSession.createFolder(folderPath: 'new_remote_folder'),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
      );
      expect(failingSession.listObjects().length, equals(1));

      await expectLater(
        failingSession.removeObject(key: 'protected_dir/important.bin'),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
      );
      expect(failingSession.listObjects().length, equals(1));
      expect(
        failingSession.listObjects().first.key,
        equals('protected_dir/important.bin'),
      );

      await expectLater(
        failingSession.deleteFolder(folderPrefix: 'protected_dir/'),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
      );
      await expectLater(
        failingSession.deleteFolderRemote(folderPrefix: 'protected_dir/'),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
      );
      await expectLater(
        failingSession.deleteRemoteObjects(
          keys: const ['protected_dir/important.bin'],
        ),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
      );
      expect(failingSession.listObjects().length, equals(1));

      await expectLater(
        failingSession.deleteBucket(name: fixture.credentials.bucket),
        throwsA(
          predicate(
            (e) =>
                e.toString().contains('403') &&
                e.toString().contains('InvalidAccessKeyId'),
          ),
        ),
      );
      expect(
        failingSession.listBuckets(),
        contains(fixture.credentials.bucket),
      );
      expect(failingSession.listObjects().length, equals(1));
    });

    test(
      'Live End-to-End recursive folder download preserves directory tree',
      () async {
        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: fixture.credentials.endpoint,
            tenant: fixture.credentials.tenant,
            bucket: 'recursive-folder-dl-bucket',
            accessKey: fixture.credentials.accessKey,
            secretKey: fixture.credentials.secretKey,
            passphrase: 'TestVaultPassphrase!2026',
          ),
        );
        addTearDown(session.dispose);

        final file1Data = utf8.encode('File 1 content');
        final file2Data = utf8.encode('File 2 nested content');
        final file3Data = utf8.encode('File 3 deep content');

        await session.uploadObject(key: 'pkg/README.md', rawBytes: file1Data);
        await session.uploadObject(
          key: 'pkg/lib/index.js',
          rawBytes: file2Data,
        );
        await session.uploadObject(
          key: 'pkg/lib/src/util.js',
          rawBytes: file3Data,
        );

        final tempDest = Directory.systemTemp.createTempSync('s3nomi_e2e_dl_');
        addTearDown(() {
          if (tempDest.existsSync()) {
            tempDest.deleteSync(recursive: true);
          }
        });

        final target1 = '${tempDest.path}/pkg/README.md';
        final target2 = '${tempDest.path}/pkg/lib/index.js';
        final target3 = '${tempDest.path}/pkg/lib/src/util.js';

        await session.downloadObjectToPath(
          key: 'pkg/README.md',
          targetPath: target1,
          overwrite: false,
        );
        await session.downloadObjectToPath(
          key: 'pkg/lib/index.js',
          targetPath: target2,
          overwrite: false,
        );
        await session.downloadObjectToPath(
          key: 'pkg/lib/src/util.js',
          targetPath: target3,
          overwrite: false,
        );

        expect(File(target1).existsSync(), isTrue);
        expect(File(target1).readAsStringSync(), equals('File 1 content'));

        expect(File(target2).existsSync(), isTrue);
        expect(
          File(target2).readAsStringSync(),
          equals('File 2 nested content'),
        );

        expect(File(target3).existsSync(), isTrue);
        expect(File(target3).readAsStringSync(), equals('File 3 deep content'));
      },
    );

    test('Live s3nomi gateway rejects wrong-case/wrong-tenant manual entry against x-s3nomi-tenant-id and round-trips encryption between blank auto-discovery and canonical tenant', () async {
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
          predicate(
            (e) => e.toString().contains('Tenant ID capitalization mismatch'),
          ),
        ),
      );
      await expectLater(
        wrongCaseSession.verifyAndConnect(),
        throwsA(
          predicate(
            (e) => e.toString().contains('Tenant ID capitalization mismatch'),
          ),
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
      expect(
        autoTenantSession.getConfig().tenant,
        equals(fixture.credentials.tenant),
      );
      expect(
        await autoTenantSession.initializeBucketVaultCanary(
          bucket: 'live-29-6-vault',
        ),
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
      expect(
        (await explicitTenantSession.verifyAndConnect()).isConnected,
        isTrue,
      );
      final downloaded = await explicitTenantSession.downloadObjectToPayload(
        key: 'day1_auto_tenant.bin',
      );
      addTearDown(downloaded.dispose);
      expect(
        utf8.decode(downloaded.intoBytes()),
        equals('Live s3nomi canonical tenant roundtrip'),
      );
    });

    test('Live Out-of-Band P2P reads bypass gateway GetObject (0 HTTP GET /{bucket}/{key}) and recover after HTTP gateway is stopped', () async {
      // Front the live `s3nomi --devnet` daemon with a counting reverse proxy so we can assert
      // exact HTTP request counts AND cleanly sever HTTP gateway connectivity without killing the
      // local 25-node Autonomi devnet swarm!
      final upstreamUri = Uri.parse(fixture.credentials.endpoint);
      final proxyServer = await HttpServer.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      var proxyClosed = false;
      addTearDown(() async {
        if (!proxyClosed) {
          proxyClosed = true;
          await proxyServer.close(force: true);
        }
      });

      final recordedGetObjectPaths = <String>[];
      proxyServer.listen((HttpRequest incoming) async {
        if (incoming.method == 'GET' &&
            !incoming.uri.path.startsWith('/_s3nomi/') &&
            incoming.uri.path != '/metrics' &&
            incoming.uri.path != '/' &&
            incoming.uri.pathSegments.length >= 2) {
          recordedGetObjectPaths.add(incoming.uri.path);
        }
        final upstreamClient = HttpClient();
        try {
          final targetUri = upstreamUri.replace(
            path: incoming.uri.path,
            query: incoming.uri.hasQuery ? incoming.uri.query : null,
          );
          final outReq = await upstreamClient.openUrl(
            incoming.method,
            targetUri,
          );
          outReq.followRedirects = false;
          incoming.headers.forEach((name, values) {
            if (name.toLowerCase() == 'host') {
              outReq.headers.set(
                'host',
                '${upstreamUri.host}:${upstreamUri.port}',
              );
            } else {
              for (final v in values) {
                outReq.headers.add(name, v);
              }
            }
          });
          await outReq.addStream(incoming);
          final upResp = await outReq.close();
          incoming.response.statusCode = upResp.statusCode;
          upResp.headers.forEach((name, values) {
            if (name.toLowerCase() == 'transfer-encoding') return;
            for (final v in values) {
              incoming.response.headers.add(name, v);
            }
          });
          await incoming.response.addStream(upResp);
          await incoming.response.close();
        } finally {
          upstreamClient.close(force: false);
        }
      });

      final proxyEndpoint = 'http://127.0.0.1:${proxyServer.port}';
      const bucketName = 'live-oob-zero-egress';
      const pass = 'LiveOobSovereignPass!2026';

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: proxyEndpoint,
          tenant: fixture.credentials.tenant,
          bucket: bucketName,
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: pass,
        ),
      );
      addTearDown(session.dispose);
      expect((await session.verifyAndConnect()).isConnected, isTrue);

      final expectedPlain = utf8.encode(
        'Zero-egress live Autonomi P2P Out-of-Band payload verified without gateway GetObject!' *
            32,
      );
      var meta = await session.uploadObjectSync(
        key: 'oob/sovereign.bin',
        rawBytes: expectedPlain,
      );
      if (!s3IsCommittedDatamap(meta.dataMap)) {
        await fixture.triggerImmediateBatchFlush();
        for (var i = 0; i < 40 && !s3IsCommittedDatamap(meta.dataMap); i++) {
          await Future<void>.delayed(const Duration(seconds: 1));
          final updates = await session.fetchPendingDatamaps(
            bucket: bucketName,
          );
          session.applyDatamapUpdates(updates: updates, bucket: bucketName);
          final refreshed = session.getObjectMetadata(
            key: 'oob/sovereign.bin',
            bucket: bucketName,
          );
          if (refreshed != null) {
            meta = refreshed;
          }
        }
      }
      expect(s3IsCommittedDatamap(meta.dataMap), isTrue, reason: meta.dataMap);

      recordedGetObjectPaths.clear();
      session.resetOobReadTelemetry();

      // 1. Download while connected: must execute Out-of-Band with ZERO `GET /{bucket}/{key}` calls!
      final oobPayload = await session.downloadObjectToPayload(
        key: 'oob/sovereign.bin',
      );
      addTearDown(oobPayload.dispose);
      expect(oobPayload.intoBytes(), equals(expectedPlain));
      expect(
        recordedGetObjectPaths,
        isEmpty,
        reason: 'Committed download must issue 0 HTTP GetObject requests to the gateway',
      );
      expect(
        session.getOobReadTelemetry().oobReadsCompleted,
        greaterThanOrEqualTo(BigInt.one),
      );

      // 2. Export sealed `.s3nomi-manifest.v3` recovery archive, then STOP the HTTP gateway proxy!
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_live_oob_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });
      final manifestPath = '${tempDir.path}/$bucketName.s3nomi-manifest.v3';
      final exported = await session.exportBucketRecoveryManifestToPath(
        targetPath: manifestPath,
        format: RecoveryManifestExportFormat.sealedV3,
        overwrite: true,
        bucket: bucketName,
      );
      expect(exported.exportedEntries, greaterThanOrEqualTo(BigInt.one));

      // Extract active local devnet QUIC multiaddrs for offline bootstrap override.
      final customSeeds = _discoverLiveDevnetQuicSeeds(fixture.runDir.path);
      expect(
        customSeeds,
        isNotEmpty,
        reason: 'Expected active local devnet QUIC bootstrap multiaddrs',
      );

      // Shut down the HTTP gateway endpoint completely!
      proxyClosed = true;
      await proxyServer.close(force: true);

      // 3. Mount `.s3nomi-manifest.v3` on a brand-new offline session and recover straight from Autonomi!
      final offlineSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(offlineSession.dispose);
      offlineSession.setCustomOobBootstrapSeeds(seeds: customSeeds);
      final summary = await offlineSession.mountOfflineManifestRecoveryFromPath(
        archivePath: manifestPath,
        bucketName: bucketName,
        tenantId: fixture.credentials.tenant,
        passphrase: pass,
        rawCiphertextOnly: false,
      );
      expect(summary.objectCount, greaterThanOrEqualTo(BigInt.one));
      expect(offlineSession.isOobRecoveryOnly(), isTrue);

      final recoveredPath = '${tempDir.path}/recovered_sovereign.bin';
      await offlineSession.downloadObjectToPath(
        key: 'oob/sovereign.bin',
        targetPath: recoveredPath,
        overwrite: false,
      );
      expect(File(recoveredPath).readAsBytesSync(), equals(expectedPlain));
    });

    test('Live 35.3 E2E: standalone sync upload -> V3Subkey share link -> zero-browser QUIC P2P download -> revocation', () async {
      final bucketName = 'live-share-${DateTime.now().millisecondsSinceEpoch}';
      final pass = 'LiveSharePassphrase!2026';
      final recordedGetObjectPaths = <String>[];

      final upstreamUri = Uri.parse(fixture.credentials.endpoint);
      final client = HttpClient();
      final proxyServer = await HttpServer.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      addTearDown(() async {
        client.close(force: true);
        await proxyServer.close(force: true);
      });

      unawaited(() async {
        await for (final req in proxyServer) {
          final path = req.uri.path;
          final isShareRoute = path.startsWith('/_s3nomi/shares');
          if (req.method == 'GET' &&
              !isShareRoute &&
              path.startsWith('/$bucketName/') &&
              !req.uri.query.contains('list-type=2') &&
              !req.uri.query.contains('uploads')) {
            recordedGetObjectPaths.add('${req.method} $path?${req.uri.query}');
          }
          final bodyBytes = await req.fold<List<int>>(
            <int>[],
            (acc, chunk) => acc..addAll(chunk),
          );
          final targetUri = Uri(
            scheme: upstreamUri.scheme,
            host: upstreamUri.host,
            port: upstreamUri.port,
            path: req.uri.path,
            query: req.uri.hasQuery ? req.uri.query : null,
          );
          final upReq = await client.openUrl(req.method, targetUri);
          req.headers.forEach((k, vs) {
            if (k.toLowerCase() == 'host' ||
                k.toLowerCase() == 'content-length') {
              return;
            }
            for (final v in vs) {
              upReq.headers.add(k, v);
            }
          });
          if (bodyBytes.isNotEmpty) {
            upReq.add(bodyBytes);
          }
          final upResp = await upReq.close();
          req.response.statusCode = upResp.statusCode;
          upResp.headers.forEach((k, vs) {
            if (k.toLowerCase() == 'content-length' ||
                k.toLowerCase() == 'transfer-encoding') {
              return;
            }
            for (final v in vs) {
              req.response.headers.add(k, v);
            }
          });
          await upResp.pipe(req.response);
        }
      }());

      final proxyEndpoint =
          'http://${proxyServer.address.address}:${proxyServer.port}';
      final publisher = S3NomiSession(
        config: ConnectionConfig(
          endpoint: proxyEndpoint,
          tenant: fixture.credentials.tenant,
          bucket: bucketName,
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: pass,
        ),
      );
      addTearDown(publisher.dispose);
      expect((await publisher.verifyAndConnect()).isConnected, isTrue);

      final expectedPlain = utf8.encode(
        'Live devnet standalone share-link E2E payload verified without gateway GetObject!' *
            24,
      );
      var meta = await publisher.uploadObjectWithOptions(
        key: 'shared/live_e2e.txt',
        rawBytes: expectedPlain,
        isSync: true,
        standalone: true,
        bucket: bucketName,
      );
      expect(meta.isStandalone, isTrue);
      expect(meta.batchOffset, equals(BigInt.zero));
      if (!s3IsCommittedDatamap(meta.dataMap)) {
        await fixture.triggerImmediateBatchFlush();
        for (var i = 0; i < 40 && !s3IsCommittedDatamap(meta.dataMap); i++) {
          await Future<void>.delayed(const Duration(seconds: 1));
          final updates = await publisher.fetchPendingDatamaps(
            bucket: bucketName,
          );
          publisher.applyDatamapUpdates(updates: updates, bucket: bucketName);
          final refreshed = publisher.getObjectMetadata(
            key: 'shared/live_e2e.txt',
            bucket: bucketName,
          );
          if (refreshed != null) {
            meta = refreshed;
          }
        }
      }
      expect(s3IsCommittedDatamap(meta.dataMap), isTrue, reason: meta.dataMap);

      final customSeeds = _discoverLiveDevnetQuicSeeds(fixture.runDir.path);
      if (customSeeds.isNotEmpty) {
        publisher.setCustomOobBootstrapSeeds(seeds: customSeeds);
      }

      final created = await publisher.createObjectShareLink(
        key: 'shared/live_e2e.txt',
        bucket: bucketName,
        includeFilename: true,
        ttlSecs: BigInt.from(3600),
        maxOpens: BigInt.from(2),
        allowRawCiphertext: false,
      );
      expect(created.shareUrl, contains('#'));
      expect(created.isRawCiphertext, isFalse);
      expect(created.displayFilename, equals('live_e2e.txt'));

      final tempDl = Directory.systemTemp.createTempSync('s3nomi_live_share_');
      addTearDown(() {
        if (tempDl.existsSync()) tempDl.deleteSync(recursive: true);
      });

      recordedGetObjectPaths.clear();
      final receiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(receiver.dispose);
      receiver.setDownloadsDirOverride(path: tempDl.path);
      if (customSeeds.isNotEmpty) {
        receiver.setCustomOobBootstrapSeeds(seeds: customSeeds);
      }

      final opened = await receiver.openSharedLinkCapsule(
        shareUrl: created.shareUrl,
      );
      addTearDown(() {
        if (!opened.isDisposed) opened.close();
      });
      expect(opened.displayFilename(), equals('live_e2e.txt'));
      expect(opened.isRawCiphertext(), isFalse);

      final dlRes = await receiver.downloadOpenedShareToDownloadsDir(
        opened: opened,
      );
      expect(File(dlRes.savedPath).readAsBytesSync(), equals(expectedPlain));
      expect(
        recordedGetObjectPaths,
        isEmpty,
        reason:
            'Live share-link download must perform 0 gateway GetObject calls',
      );

      await publisher.revokeObjectShareLink(
        shareId: created.shareId,
        bucket: bucketName,
      );
      await expectLater(
        () => receiver.openSharedLinkCapsule(shareUrl: created.shareUrl),
        throwsA(anything),
      );
    });

    test('Live object-blind capability share lifecycle: mint, status probe, open download, revoke, overwrite cascade, and delete cascade', () async {
      final bucketName =
          'live-blind-share-${DateTime.now().millisecondsSinceEpoch}';
      const pass = 'LiveBlindSharePass!2026';
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: bucketName,
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: pass,
        ),
      );
      addTearDown(session.dispose);
      expect((await session.verifyAndConnect()).isConnected, isTrue);

      final customSeeds = _discoverLiveDevnetQuicSeeds(fixture.runDir.path);
      if (customSeeds.isNotEmpty) {
        session.setCustomOobBootstrapSeeds(seeds: customSeeds);
      }

      Future<ObjectMetadata> putAndAwaitStandaloneCommit(
        String key,
        List<int> body,
      ) async {
        var meta = await session.uploadObjectWithOptions(
          key: key,
          rawBytes: body,
          isSync: true,
          standalone: true,
          bucket: bucketName,
        );
        if (!s3IsCommittedDatamap(meta.dataMap)) {
          await fixture.triggerImmediateBatchFlush();
          for (var i = 0; i < 40 && !s3IsCommittedDatamap(meta.dataMap); i++) {
            await Future<void>.delayed(const Duration(seconds: 1));
            final updates = await session.fetchPendingDatamaps(
              bucket: bucketName,
            );
            session.applyDatamapUpdates(updates: updates, bucket: bucketName);
            final refreshed = session.getObjectMetadata(
              key: key,
              bucket: bucketName,
            );
            if (refreshed != null) {
              meta = refreshed;
            }
          }
        }
        expect(
          s3IsCommittedDatamap(meta.dataMap),
          isTrue,
          reason: meta.dataMap,
        );
        return meta;
      }

      final v1Plain = utf8.encode(
        'Object-blind capability share v1 payload for live daemon verification.' *
            16,
      );
      const targetKey = 'shared/blind_lifecycle.txt';
      await putAndAwaitStandaloneCommit(targetKey, v1Plain);

      final created = await session.createObjectShareLink(
        key: targetKey,
        bucket: bucketName,
        includeFilename: true,
        ttlSecs: BigInt.from(3600),
        maxOpens: BigInt.from(3),
        allowRawCiphertext: false,
      );
      expect(created.shareId, startsWith('sh_'));

      // Status probe discovers active share via deterministic capability slot.
      final listedBefore = await session.listObjectShareLinks(
        key: targetKey,
        bucket: bucketName,
      );
      expect(listedBefore.map((e) => e.shareId), contains(created.shareId));

      final tempDl = Directory.systemTemp.createTempSync(
        's3nomi_live_blind_share_',
      );
      addTearDown(() {
        if (tempDl.existsSync()) tempDl.deleteSync(recursive: true);
      });
      final receiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(receiver.dispose);
      receiver.setDownloadsDirOverride(path: tempDl.path);
      if (customSeeds.isNotEmpty) {
        receiver.setCustomOobBootstrapSeeds(seeds: customSeeds);
      }

      final opened = await receiver.openSharedLinkCapsule(
        shareUrl: created.shareUrl,
      );
      addTearDown(() {
        if (!opened.isDisposed) opened.close();
      });
      final dlRes = await receiver.downloadOpenedShareToDownloadsDir(
        opened: opened,
      );
      expect(File(dlRes.savedPath).readAsBytesSync(), equals(v1Plain));

      // Explicit capability revocation removes the link from /status and GET.
      await session.revokeObjectShareLink(
        shareId: created.shareId,
        bucket: bucketName,
      );
      final listedAfterRevoke = await session.listObjectShareLinks(
        key: targetKey,
        bucket: bucketName,
      );
      expect(
        listedAfterRevoke.map((e) => e.shareId),
        isNot(contains(created.shareId)),
      );
      await expectLater(
        () => receiver.openSharedLinkCapsule(shareUrl: created.shareUrl),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.shareLinkExpiredOrRevoked,
          ),
        ),
      );

      // Overwrite cascade revokes superseded share link minted against v1.
      final overwriteShare = await session.createObjectShareLink(
        key: targetKey,
        bucket: bucketName,
        includeFilename: false,
        ttlSecs: BigInt.from(3600),
        maxOpens: BigInt.from(2),
        allowRawCiphertext: false,
      );
      final listedBeforeOverwrite = await session.listObjectShareLinks(
        key: targetKey,
        bucket: bucketName,
      );
      expect(
        listedBeforeOverwrite.map((e) => e.shareId),
        contains(overwriteShare.shareId),
      );
      final v2Plain = utf8.encode(
        'Object-blind capability share v2 overwrite payload.' * 16,
      );
      await putAndAwaitStandaloneCommit(targetKey, v2Plain);
      final listedAfterOverwrite = await session.listObjectShareLinks(
        key: targetKey,
        bucket: bucketName,
      );
      expect(
        listedAfterOverwrite.map((e) => e.shareId),
        isNot(contains(overwriteShare.shareId)),
      );
      await expectLater(
        () => receiver.openSharedLinkCapsule(shareUrl: overwriteShare.shareUrl),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.shareLinkExpiredOrRevoked,
          ),
        ),
      );

      // Delete cascade revokes share link minted against v2.
      final deleteShare = await session.createObjectShareLink(
        key: targetKey,
        bucket: bucketName,
        includeFilename: false,
        ttlSecs: BigInt.from(3600),
        maxOpens: BigInt.from(2),
        allowRawCiphertext: false,
      );
      final listedBeforeDelete = await session.listObjectShareLinks(
        key: targetKey,
        bucket: bucketName,
      );
      expect(
        listedBeforeDelete.map((e) => e.shareId),
        contains(deleteShare.shareId),
      );
      await session.deleteRemoteObjects(
        keys: const <String>[targetKey],
        bucket: bucketName,
      );
      final listedAfterDelete = await session.listObjectShareLinks(
        key: targetKey,
        bucket: bucketName,
      );
      expect(
        listedAfterDelete.map((e) => e.shareId),
        isNot(contains(deleteShare.shareId)),
      );
      await expectLater(
        () => receiver.openSharedLinkCapsule(shareUrl: deleteShare.shareUrl),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.shareLinkExpiredOrRevoked,
          ),
        ),
      );
    });

    test('Live 39.1 CLI <-> GUI differential round-trip: s3nomi-cli put --standalone + cp + share create <-> S3nomiSession download / downloadOpenedShareToPath + open-share', () async {
      final bucketName =
          'live-cli-gui-${DateTime.now().millisecondsSinceEpoch}';
      const pass = '  LiveCliGui!2026  ';
      final tmp = Directory.systemTemp.createTempSync('s3nomi_live_cli_gui_');
      addTearDown(() {
        if (tmp.existsSync()) tmp.deleteSync(recursive: true);
      });
      final stateDir = '${tmp.path}/cli_state';
      final dlDir = Directory('${tmp.path}/downloads')..createSync();

      final customSeeds = _discoverLiveDevnetQuicSeeds(fixture.runDir.path);
      final seedArgs = <String>[
        for (final seed in customSeeds) ...<String>['--oob-seed', seed],
      ];

      final cliEnv = <String, String>{
        'S3NOMI_SECRET_KEY': fixture.credentials.secretKey,
        'S3NOMI_PASSPHRASE': pass,
      };
      final commonArgs = <String>[
        '--endpoint',
        fixture.credentials.endpoint,
        '--tenant',
        fixture.credentials.tenant,
        '--bucket',
        bucketName,
        '--access-key',
        fixture.credentials.accessKey,
        '--state-dir',
        stateDir,
        ...seedArgs,
        '--json',
      ];

      // 1. CLI put --standalone --sync
      final cliPlain = utf8.encode(
        'Live devnet 39.1 CLI->GUI standalone + cp + share differential round-trip! ' *
            64,
      );
      final cliInput = File('${tmp.path}/live_secret.bin')
        ..writeAsBytesSync(cliPlain);
      final putJson = await _runLiveCliJson(cliBinPath, <String>[
        ...commonArgs,
        'put',
        cliInput.path,
        's3://$bucketName/cli/live_secret.bin',
        '--standalone',
        '--sync',
      ], extraEnv: cliEnv);
      expect(putJson['is_standalone'], isTrue);

      // 2. Connect GUI S3NomiSession with identical verbatim whitespace passphrase
      final guiSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: fixture.credentials.endpoint,
          tenant: fixture.credentials.tenant,
          bucket: bucketName,
          accessKey: fixture.credentials.accessKey,
          secretKey: fixture.credentials.secretKey,
          passphrase: pass,
        ),
      );
      addTearDown(guiSession.dispose);
      guiSession.setDownloadsDirOverride(path: dlDir.path);
      if (customSeeds.isNotEmpty) {
        guiSession.setCustomOobBootstrapSeeds(seeds: customSeeds);
      }
      expect((await guiSession.verifyAndConnect()).isConnected, isTrue);

      if (!s3IsCommittedDatamap('${putJson['data_map']}')) {
        await fixture.triggerImmediateBatchFlush();
        for (var i = 0; i < 40; i++) {
          await Future<void>.delayed(const Duration(seconds: 1));
          final updates = await guiSession.fetchPendingDatamaps(
            bucket: bucketName,
          );
          guiSession.applyDatamapUpdates(updates: updates, bucket: bucketName);
          final meta = guiSession.getObjectMetadata(
            key: 'cli/live_secret.bin',
            bucket: bucketName,
          );
          if (meta != null && s3IsCommittedDatamap(meta.dataMap)) {
            break;
          }
        }
      }

      final guiDlCli = await guiSession.downloadObjectToPayload(
        key: 'cli/live_secret.bin',
        bucket: bucketName,
      );
      addTearDown(guiDlCli.dispose);
      expect(guiDlCli.intoBytes(), equals(cliPlain));

      // 3. CLI cp recomputing 38.1 x-amz-meta-s3n-bind -> GUI downloads copy cleanly
      final cpJson = await _runLiveCliJson(cliBinPath, <String>[
        ...commonArgs,
        'cp',
        's3://$bucketName/cli/live_secret.bin',
        's3://$bucketName/cli/copied_live_secret.bin',
      ], extraEnv: cliEnv);
      expect(cpJson['is_standalone'], isTrue);
      expect(
        RegExp(r'^[0-9a-f]{64}$').hasMatch('${cpJson['s3n_bind'] ?? ''}'),
        isTrue,
      );
      final guiDlCopy = await guiSession.downloadObjectToPayload(
        key: 'cli/copied_live_secret.bin',
        bucket: bucketName,
      );
      addTearDown(guiDlCopy.dispose);
      expect(guiDlCopy.intoBytes(), equals(cliPlain));

      // 4. CLI share create -> GUI openSharedLinkCapsule + downloadOpenedShareToPath
      final cliShareJson = await _runLiveCliJson(cliBinPath, <String>[
        ...commonArgs,
        'share',
        'create',
        's3://$bucketName/cli/live_secret.bin',
        '--ttl',
        '1h',
        '--max-opens',
        '5',
        '--include-filename',
      ], extraEnv: cliEnv);
      final cliShareId = cliShareJson['share_id'] as String;
      final cliShareUrl = cliShareJson['share_url'] as String;
      expect(cliShareUrl, contains('/s/sh_'));
      expect(cliShareUrl, contains('#'));
      expect(cliShareUrl, isNot(contains('X-Amz-Signature')));

      final receiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(receiver.dispose);
      if (customSeeds.isNotEmpty) {
        receiver.setCustomOobBootstrapSeeds(seeds: customSeeds);
      }
      final openedFromCli = await receiver.openSharedLinkCapsule(
        shareUrl: cliShareUrl,
      );
      addTearDown(() {
        if (!openedFromCli.isDisposed) openedFromCli.close();
      });
      final guiShareOut = '${tmp.path}/gui_from_cli_share.bin';
      final dlShareRes = await receiver.downloadOpenedShareToPath(
        opened: openedFromCli,
        targetPath: guiShareOut,
        overwrite: true,
      );
      expect(dlShareRes.displayFilename, equals('live_secret.bin'));
      expect(File(guiShareOut).readAsBytesSync(), equals(cliPlain));

      // 5. GUI standalone sync upload -> CLI get + GUI share create -> CLI open-share
      final guiPlain = utf8.encode(
        'Live devnet 39.1 GUI->CLI standalone round-trip verified via open-share! ' *
            48,
      );
      final guiPayload = S3NomiPayload.fromBytesChecked(data: guiPlain);
      addTearDown(guiPayload.dispose);
      var guiMeta = await guiSession.uploadPayloadWithOptions(
        key: 'gui/live_from_gui.bin',
        payload: guiPayload,
        isSync: true,
        standalone: true,
        bucket: bucketName,
      );
      if (!s3IsCommittedDatamap(guiMeta.dataMap)) {
        await fixture.triggerImmediateBatchFlush();
        for (var i = 0; i < 40 && !s3IsCommittedDatamap(guiMeta.dataMap); i++) {
          await Future<void>.delayed(const Duration(seconds: 1));
          final updates = await guiSession.fetchPendingDatamaps(
            bucket: bucketName,
          );
          guiSession.applyDatamapUpdates(updates: updates, bucket: bucketName);
          final refreshed = guiSession.getObjectMetadata(
            key: 'gui/live_from_gui.bin',
            bucket: bucketName,
          );
          if (refreshed != null) guiMeta = refreshed;
        }
      }
      expect(
        s3IsCommittedDatamap(guiMeta.dataMap),
        isTrue,
        reason: guiMeta.dataMap,
      );

      final cliGetOut = '${tmp.path}/cli_get_from_gui.bin';
      await _runLiveCliJson(cliBinPath, <String>[
        ...commonArgs,
        'get',
        's3://$bucketName/gui/live_from_gui.bin',
        '-o',
        cliGetOut,
      ], extraEnv: cliEnv);
      expect(File(cliGetOut).readAsBytesSync(), equals(guiPlain));

      final guiCreatedShare = await guiSession.createObjectShareLink(
        key: 'gui/live_from_gui.bin',
        bucket: bucketName,
        includeFilename: true,
        ttlSecs: BigInt.from(3600),
        maxOpens: BigInt.from(3),
        allowRawCiphertext: false,
      );
      final cliOpenShareOut = '${tmp.path}/cli_open_share_from_gui.bin';
      await _runLiveCliJson(cliBinPath, <String>[
        '--state-dir',
        stateDir,
        ...seedArgs,
        '--json',
        'open-share',
        guiCreatedShare.shareUrl,
        '-o',
        cliOpenShareOut,
      ]);
      expect(File(cliOpenShareOut).readAsBytesSync(), equals(guiPlain));

      // 6. CLI share revoke -> GUI fails to open revoked share
      await _runLiveCliJson(cliBinPath, <String>[
        ...commonArgs,
        'share',
        'revoke',
        cliShareId,
      ], extraEnv: cliEnv);
      await expectLater(
        () => receiver.openSharedLinkCapsule(shareUrl: cliShareUrl),
        throwsA(anything),
      );
    });

    test('keyless conn save-kit gate, split-brain canary rejection, credential rotation, prefix-preserving SIV path roundtrip, and optional loopback s3nomi_site pairing relay', () async {
      const connBucket = 'keyless-siv-live-vault';
      final connKitJson = jsonEncode(<String, Object?>{
        'v': 1,
        'm': 'conn',
        'ep': fixture.credentials.endpoint,
        'tid': fixture.credentials.tenant,
        'bkt': connBucket,
        'ak': fixture.credentials.accessKey,
        'sk': fixture.credentials.secretKey,
        'pm': 'siv',
      });

      // 1. Fresh empty live bucket + "m": "conn" activates save-kit gate and blocks uploads.
      final connSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(connSession.dispose);
      final connSummary = await connSession.importKitOrTokenFromBytes(
        kitBytes: utf8.encode(connKitJson),
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(connSummary.requiresRecoveryKitBackup, isTrue);
      expect(connSummary.pathMode, equals(KeylessPathMode.siv));
      expect(connSession.isRecoveryKitBackupRequired(), isTrue);
      expect(
        connSession.getObjectPathEncryptionMode(),
        equals(ObjectPathEncryptionMode.encryptedSiv),
      );

      await expectLater(
        () => connSession.uploadObject(
          key: 'nested/folder/blocked.txt',
          rawBytes: utf8.encode('blocked before kit backup'),
          bucket: connBucket,
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.recoveryKitBackupRequired,
          ),
        ),
      );

      final bundle = connSession.exportCompleteRecoveryKitBundle();
      expect(bundle.bip39Words.length, equals(24));
      expect(bundle.setupToken, startsWith('s3nomi-kit-v1:'));
      expect(bundle.claimQrUri, matches(RegExp(r'^[A-Z2-7]{128,}$')));
      final lowerClaimQr = bundle.claimQrUri.toLowerCase();
      for (final term in const [
        's3nomi',
        'claim',
        'guardian',
        'vault',
        'safe',
        '://',
      ]) {
        expect(lowerClaimQr, isNot(contains(term)));
      }
      final decodedClaim = jsonDecode(bundle.kitJson) as Map<String, dynamic>;
      expect(decodedClaim['m'], equals('claim'));
      expect(decodedClaim['pm'], equals('siv'));
      expect((decodedClaim['vk'] as String?)?.isNotEmpty, isTrue);

      connSession.confirmRecoveryKitBackupSaved();
      expect(connSession.isRecoveryKitBackupRequired(), isFalse);
      expect(
        await connSession.initializeBucketVaultCanary(bucket: connBucket),
        isTrue,
      );

      // 2. Second "m": "conn" import on a fresh session fails closed once canary exists.
      final splitBrainSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(splitBrainSession.dispose);
      await expectLater(
        () => splitBrainSession.importKitOrTokenFromBytes(
          kitBytes: utf8.encode(connKitJson),
          posture: VaultUnlockPosture.ephemeralRamOnly,
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.connKitCanaryAlreadyExists,
          ),
        ),
      );

      // 3. Complete "m": "claim" unlock + "m": "rotate" credential rotation preserving vault key and SIV mode.
      final claimSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(claimSession.dispose);
      final claimSummary = await claimSession.importKitOrTokenFromBytes(
        kitBytes: utf8.encode(bundle.kitJson),
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(claimSummary.requiresRecoveryKitBackup, isFalse);
      expect(claimSummary.pathMode, equals(KeylessPathMode.siv));
      expect(
        claimSession.getObjectPathEncryptionMode(),
        equals(ObjectPathEncryptionMode.encryptedSiv),
      );
      expect((await claimSession.verifyAndConnect()).isConnected, isTrue);

      final cachedKeyBeforeRotate = claimSession.exportCachedVaultKeyHex();
      expect(cachedKeyBeforeRotate, isNotNull);

      final rotatedSummary = await claimSession.importKitOrTokenFromBytes(
        kitBytes: utf8.encode(
          jsonEncode(<String, Object?>{
            'v': 1,
            'm': 'rotate',
            'ep': fixture.credentials.endpoint,
            'tid': fixture.credentials.tenant,
            'bkt': '',
            'ak': 'AKIA_LIVE_ROTATED_TEST',
            'sk': 'SK_LIVE_ROTATED_TEST',
          }),
        ),
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(rotatedSummary.accessKey, equals('AKIA_LIVE_ROTATED_TEST'));
      expect(rotatedSummary.bucket, equals(connBucket));
      expect(
        claimSession.exportCachedVaultKeyHex(),
        equals(cachedKeyBeforeRotate),
      );
      expect(
        claimSession.getObjectPathEncryptionMode(),
        equals(ObjectPathEncryptionMode.encryptedSiv),
      );

      await claimSession.importKitOrTokenFromBytes(
        kitBytes: utf8.encode(
          jsonEncode(<String, Object?>{
            'v': 1,
            'm': 'rotate',
            'ep': fixture.credentials.endpoint,
            'tid': fixture.credentials.tenant,
            'bkt': '',
            'ak': fixture.credentials.accessKey,
            'sk': fixture.credentials.secretKey,
          }),
        ),
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(
        claimSession.exportCachedVaultKeyHex(),
        equals(cachedKeyBeforeRotate),
      );
      expect((await claimSession.verifyAndConnect()).isConnected, isTrue);

      // 4. Prefix-preserving SIV upload, virtual folder listing, raw wire opacity check, and download.
      const logicalKey = 'nested/folder/confidential_report.pdf';
      final reportBytes = utf8.encode(
        'Confidential live-daemon SIV path encryption payload! ' * 16,
      );
      final expectedWireKey = claimSession.encodeWireObjectKey(
        key: logicalKey,
        bucket: connBucket,
      );
      expect(expectedWireKey, isNot(equals(logicalKey)));
      expect(expectedWireKey, isNot(contains('confidential_report')));
      expect(expectedWireKey, isNot(contains('.')));
      expect('/'.allMatches(expectedWireKey).length, equals(2));

      final uploadedMeta = await claimSession.uploadObject(
        key: logicalKey,
        rawBytes: reportBytes,
        bucket: connBucket,
      );
      expect(uploadedMeta.key, equals(logicalKey));

      claimSession.beginObjectSync();
      final sivSource = claimSession.objectStreamSource();
      final logicalListedKeys = <String>[];
      try {
        await for (final page in streamGatewayObjects(
          source: sivSource,
          prefix: 'nested/folder/',
        )) {
          claimSession.applyObjectPage(page: page);
          logicalListedKeys.addAll(page.map((m) => m.key));
        }
      } finally {
        sivSource.dispose();
      }
      claimSession.finishObjectSync(complete: true, streamCapped: false);
      expect(logicalListedKeys, equals(const <String>[logicalKey]));

      final rawSource = GatewayListSource(
        endpoint: fixture.credentials.endpoint,
        accessKey: fixture.credentials.accessKey,
        secretKey: fixture.credentials.secretKey,
        bucket: connBucket,
      );
      final rawWireKeys = <String>[];
      try {
        await for (final page in streamGatewayObjects(source: rawSource)) {
          rawWireKeys.addAll(page.map((m) => m.key));
        }
      } finally {
        rawSource.dispose();
      }
      expect(rawWireKeys, equals(<String>[expectedWireKey]));
      for (final wireKey in rawWireKeys) {
        expect(wireKey, isNot(contains('confidential_report.pdf')));
        expect(wireKey, isNot(contains('.')));
      }

      final decryptedPayload = await claimSession.downloadObjectToPayload(
        key: logicalKey,
        bucket: connBucket,
      );
      addTearDown(decryptedPayload.dispose);
      expect(decryptedPayload.intoBytes(), equals(reportBytes));

      // 5. Mint 2-of-3 Family Guardian set with K_rec-sealed manifest & verify offline + live restore.
      var committedMeta = uploadedMeta;
      if (!s3IsCommittedDatamap(committedMeta.dataMap)) {
        await fixture.triggerImmediateBatchFlush();
        for (
          var i = 0;
          i < 40 && !s3IsCommittedDatamap(committedMeta.dataMap);
          i++
        ) {
          await Future<void>.delayed(const Duration(seconds: 1));
          final updates = await claimSession.fetchPendingDatamaps(
            bucket: connBucket,
          );
          claimSession.applyDatamapUpdates(
            updates: updates,
            bucket: connBucket,
          );
          final refreshed = claimSession.getObjectMetadata(
            key: logicalKey,
            bucket: connBucket,
          );
          if (refreshed != null) committedMeta = refreshed;
        }
      }
      expect(
        s3IsCommittedDatamap(committedMeta.dataMap),
        isTrue,
        reason: committedMeta.dataMap,
      );

      final (guardianHandle, guardianSummary) = await claimSession
          .mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          );
      addTearDown(() {
        if (!guardianHandle.isDisposed) {
          guardianHandle.close();
          guardianHandle.dispose();
        }
      });
      expect(guardianSummary.threshold, equals(2));
      expect(guardianSummary.total, equals(3));
      expect(guardianSummary.includesManifestSnapshot, isTrue);
      expect(
        guardianSummary.manifestObjectCount,
        greaterThanOrEqualTo(BigInt.one),
      );

      final share1FridgeSvg = guardianHandle.renderShareFridgeSafetySheetSvg(
        shareIndex: 1,
      );
      expect(share1FridgeSvg, contains('Family Cloud Safety Card'));
      expect(share1FridgeSvg, isNot(contains(fixture.credentials.accessKey)));
      expect(share1FridgeSvg, isNot(contains(fixture.credentials.secretKey)));
      expect(share1FridgeSvg, isNot(contains(fixture.credentials.tenant)));
      expect(share1FridgeSvg, isNot(contains(connBucket)));

      final share2KitBytes = await guardianHandle.exportShareFileBytes(
        shareIndex: 2,
        includeManifestIfAvailable: true,
      );

      // 5a. Direct offline K_rec-sealed manifest restore via Share #1 Fridge SVG + Share #2 kit.
      final offlineGuardian = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(offlineGuardian.dispose);
      final offStage1 = await offlineGuardian.stageGuardianShareOrUnlock(
        rawShareInput: utf8.encode(share1FridgeSvg),
        posture: VaultUnlockPosture.coldKitOrGuardian,
      );
      expect(offStage1.unlockedProfile, isNull);
      expect(offStage1.guardianQuorumProgress?.collectedShares, equals(1));
      final offStage2 = await offlineGuardian.stageGuardianShareOrUnlock(
        rawShareInput: share2KitBytes,
        posture: VaultUnlockPosture.coldKitOrGuardian,
      );
      expect(offStage2.unlockedProfile, isNotNull);
      expect(offStage2.hasPendingOfflineManifest, isTrue);
      expect(offlineGuardian.hasPendingGuardianOfflineManifest(), isTrue);

      final customSeeds = _discoverLiveDevnetQuicSeeds(fixture.runDir.path);
      if (customSeeds.isNotEmpty) {
        offlineGuardian.setCustomOobBootstrapSeeds(seeds: customSeeds);
      }
      final mountSummary = await offlineGuardian
          .mountPendingGuardianOfflineManifest(rawCiphertextOnly: false);
      expect(offlineGuardian.isOobRecoveryOnly(), isTrue);
      expect(mountSummary.bucket, equals(connBucket));
      expect(mountSummary.objectCount, greaterThanOrEqualTo(BigInt.one));
      expect(
        offlineGuardian.listObjects().map((m) => m.key),
        contains(logicalKey),
      );
      final offlineP2pPayload = await offlineGuardian.downloadObjectToPayload(
        key: logicalKey,
        bucket: connBucket,
      );
      addTearDown(offlineP2pPayload.dispose);
      expect(offlineP2pPayload.intoBytes(), equals(reportBytes));

      // 5b. Direct live daemon restore via Share #1 Fridge SVG + Share #2 kit.
      final liveGuardian = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(liveGuardian.dispose);
      await liveGuardian.stageGuardianShareOrUnlock(
        rawShareInput: utf8.encode(share1FridgeSvg),
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      final liveStage2 = await liveGuardian.stageGuardianShareOrUnlock(
        rawShareInput: share2KitBytes,
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(liveStage2.unlockedProfile, isNotNull);
      expect(liveGuardian.hasVaultKey(), isTrue);
      expect(
        liveGuardian.getObjectPathEncryptionMode(),
        equals(ObjectPathEncryptionMode.encryptedSiv),
      );
      expect(
        liveGuardian.exportCachedVaultKeyHex(),
        equals(claimSession.exportCachedVaultKeyHex()),
      );
      final guardianFingerprint = liveGuardian.visualVaultAndBuildFingerprint();
      expect(guardianFingerprint, isNotNull);
      expect((await liveGuardian.verifyAndConnect()).isConnected, isTrue);
      liveGuardian.clearPendingGuardianOfflineManifest();
      final liveGuardianPayload = await liveGuardian.downloadObjectToPayload(
        key: logicalKey,
        bucket: connBucket,
      );
      addTearDown(liveGuardianPayload.dispose);
      expect(liveGuardianPayload.intoBytes(), equals(reportBytes));

      // 6. Optional live loopback s3nomi_site /api/pair/* hybrid X-Wing relay roundtrip (claim & guardian_share).
      final siteBinPath = _resolveLiveSiteBinary();
      if (siteBinPath != null) {
        await _verifyOptionalLiveSitePairingRelay(
          siteBinPath: siteBinPath,
          senderSession: claimSession,
          claimKitJson: bundle.kitJson,
          share1FridgeSvg: share1FridgeSvg,
          share2KitBytes: share2KitBytes,
          expectedGuardianFingerprint: guardianFingerprint,
          bucket: connBucket,
          logicalKey: logicalKey,
          expectedPlaintext: reportBytes,
          guardianRotateTenant: guardianRotateTenant,
        );
      }
    });

    runSharedS3nomiWireContractSuite(
      () async => S3WireContractTarget(
        endpoint: fixture.credentials.endpoint,
        accessKey: fixture.credentials.accessKey,
        secretKey: fixture.credentials.secretKey,
        tenant: fixture.credentials.tenant,
        bucket: fixture.credentials.bucket,
        metricsToken: _kLiveMetricsToken,
        adminToken: S3nomiTestFixture.fixtureAdminToken,
        isLiveDaemon: true,
        triggerImmediateBatchFlush: fixture.triggerImmediateBatchFlush,
      ),
      suiteLabel: 'Dual-Target Wire Contract Differential Audit (Live s3nomi)',
    );
  });
}
