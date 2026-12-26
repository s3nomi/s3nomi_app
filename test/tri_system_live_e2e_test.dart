@Tags(['live-daemon'])
@Timeout(Duration(minutes: 10))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';

import 'test_helpers/s3nomi_fixture.dart';
import 'test_helpers/test_rust_lib.dart';

String? _triSystemSkipReason() {
  final baseReason = S3nomiTestFixture.liveDaemonSkipReason;
  if (baseReason != null) {
    return baseReason;
  }
  final requireLive = Platform.environment['S3NOMI_REQUIRE_LIVE_DAEMON'];
  final mustRun = requireLive == '1' || requireLive?.toLowerCase() == 'true';
  if (!mustRun) {
    if (S3nomiTestFixture.findBinary('s3nomi_site') == null) {
      return 'Sibling ../s3nomi_site binary not present in standalone environment';
    }
    if (!File('/usr/bin/firefox').existsSync()) {
      return '/usr/bin/firefox not present for headless Marionette share verification';
    }
  }
  return null;
}

Future<Map<String, String>> _prepareIsolatedCliEnv(
  Directory baseDir, {
  Map<String, String>? extra,
}) async {
  final homeDir = Directory('${baseDir.path}/home')
    ..createSync(recursive: true);
  final xdgDataDir = Directory('${baseDir.path}/xdg_data')
    ..createSync(recursive: true);
  final xdgConfigDir = Directory('${baseDir.path}/xdg_config')
    ..createSync(recursive: true);
  final xdgCacheDir = Directory('${baseDir.path}/xdg_cache')
    ..createSync(recursive: true);
  if (!Platform.isWindows) {
    await Process.run('chmod', <String>[
      '700',
      baseDir.path,
      homeDir.path,
      xdgDataDir.path,
      xdgConfigDir.path,
      xdgCacheDir.path,
    ]);
  }
  return <String, String>{
    ...Platform.environment,
    'HOME': homeDir.path,
    'XDG_DATA_HOME': xdgDataDir.path,
    'XDG_CONFIG_HOME': xdgConfigDir.path,
    'XDG_CACHE_HOME': xdgCacheDir.path,
    ...?extra,
  };
}

String _resolveCargoTargetDir(String repoRoot) {
  final rawEnv = Platform.environment['CARGO_TARGET_DIR']?.trim();
  if (rawEnv != null && rawEnv.isNotEmpty) {
    final envDir = Directory(rawEnv);
    if (envDir.isAbsolute) return envDir.path;
    return Directory('$repoRoot/rust/$rawEnv').absolute.path;
  }
  return Directory('$repoRoot/rust/target').absolute.path;
}

Future<String> _resolveOrBuildDebugCli() async {
  final explicit = Platform.environment['S3NOMI_CLI_BIN']?.trim();
  if (explicit != null && explicit.isNotEmpty && File(explicit).existsSync()) {
    return File(explicit).absolute.path;
  }
  final repoRoot = Directory.current.path;
  final binName = Platform.isWindows ? 's3nomi-cli.exe' : 's3nomi-cli';
  final debugPath = '${_resolveCargoTargetDir(repoRoot)}/debug/$binName';
  if (File(debugPath).existsSync()) {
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
      'Failed building debug s3nomi-cli:\n${res.stdout}\n${res.stderr}',
    );
  }
  return debugPath;
}

List<String> _discoverDevnetQuicSeeds(String runDirPath) {
  final seeds = <String>[];
  void addSeed(String value) {
    final trimmed = value.trim();
    if (trimmed.isNotEmpty && !seeds.contains(trimmed)) {
      seeds.add(trimmed);
    }
  }

  for (final filePath in <String>[
    '$runDirPath/server.log',
    '$runDirPath/s3nomi.log',
  ]) {
    final logFile = File(filePath);
    if (!logFile.existsSync()) continue;
    final text = logFile.readAsStringSync();
    for (final m in RegExp(
      r'/ip4/127\.0\.0\.1/udp/\d+/quic(?:-v1)?(?:/p2p/[A-Za-z0-9]+)?',
    ).allMatches(text)) {
      addSeed(m.group(0)!);
    }
    for (final m in RegExp(r'Quic\(127\.0\.0\.1:(\d+)\)').allMatches(text)) {
      addSeed('/ip4/127.0.0.1/udp/${m.group(1)!}/quic');
    }
  }
  if (seeds.isEmpty) {
    final homeDir = Platform.environment['HOME'] ?? '';
    for (final manifestPath in <String>[
      '$homeDir/.local/share/ant/devnet-manifest.json',
      '$homeDir/.local/share/autonomi/devnet-manifest.json',
    ]) {
      final manifestFile = File(manifestPath);
      if (!manifestFile.existsSync()) continue;
      final decoded =
          jsonDecode(manifestFile.readAsStringSync()) as Map<String, dynamic>;
      final quicList =
          (decoded['quic'] ?? decoded['bootstrap'] ?? decoded['peers'])
              as List<dynamic>?;
      if (quicList != null) {
        for (final entry in quicList) {
          if (entry is String) addSeed(entry);
        }
      }
    }
  }
  return seeds;
}

Uint8List _generateDeterministicBytes(int length) {
  final data = Uint8List(length);
  var state = 0x9E3779B97F4A7C15;
  for (var i = 0; i < length; i++) {
    state ^= state << 13;
    state ^= (state >> 7) & 0x01FFFFFFFFFFFFFF;
    state ^= state << 17;
    data[i] = (state ^ i) & 0xFF;
  }
  return data;
}

bool _bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

Future<Map<String, dynamic>> _waitForProvisionedOrderResult({
  required String resultsPath,
  required int previousLineCount,
  Duration timeout = const Duration(seconds: 45),
}) async {
  final file = File(resultsPath);
  final deadline = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(deadline)) {
    if (file.existsSync()) {
      final lines = file
          .readAsLinesSync()
          .where((line) => line.trim().isNotEmpty)
          .toList();
      if (lines.length > previousLineCount) {
        for (var i = previousLineCount; i < lines.length; i++) {
          final parsed = jsonDecode(lines[i]) as Map<String, dynamic>;
          if (parsed['error'] != null) {
            throw StateError('onboard --watch-orders reported error: $parsed');
          }
          if (parsed['access_key'] != null) {
            return parsed;
          }
        }
      }
    }
    await Future<void>.delayed(const Duration(milliseconds: 250));
  }
  final tail = file.existsSync() ? file.readAsStringSync() : '<missing>';
  throw StateError(
    'Timed out waiting for provisioned record in $resultsPath. Contents:\n$tail',
  );
}

Future<({int statusCode, String body})> _postClaimSecret({
  required String siteOrigin,
  required String sessionId,
}) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
  try {
    final req = await client.postUrl(
      Uri.parse('$siteOrigin/welcome/claim-secret'),
    );
    req.followRedirects = false;
    req.headers.set('origin', siteOrigin);
    req.headers.set('sec-fetch-site', 'same-origin');
    req.headers.set('accept', 'application/json');
    req.headers.set(
      'content-type',
      'application/x-www-form-urlencoded; charset=utf-8',
    );
    req.write('session_id=${Uri.encodeQueryComponent(sessionId)}&format=json');
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();
    return (statusCode: resp.statusCode, body: body);
  } finally {
    client.close(force: true);
  }
}

Future<Map<String, dynamic>> _adminPostJson({
  required String endpoint,
  required String path,
  required String adminToken,
  required Map<String, dynamic> body,
}) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
  try {
    final req = await client.postUrl(Uri.parse('$endpoint$path'));
    req.headers.set('authorization', 'Bearer $adminToken');
    req.headers.set('content-type', 'application/json');
    req.write(jsonEncode(body));
    final resp = await req.close();
    final text = await resp.transform(utf8.decoder).join();
    expect(
      resp.statusCode,
      equals(200),
      reason: 'POST $path failed (${resp.statusCode}): $text',
    );
    return (jsonDecode(text) as Map).cast<String, dynamic>();
  } finally {
    client.close(force: true);
  }
}

Future<Map<String, dynamic>> _runFirefoxShareHarness({
  required String s3nomiUrl,
  required String shareUrl,
  required String expectState,
  String? expectRemainingOpens,
  String mode = 'head-only',
}) async {
  final uri = Uri.parse(shareUrl);
  final shareId = uri.pathSegments.last;
  final fragment = uri.fragment;
  final args = <String>[
    'test/web/live_share_drop_firefox_e2e.mjs',
    '--s3nomi-url=$s3nomiUrl',
    '--share-id=$shareId',
    '--fragment=$fragment',
    '--expect-state=$expectState',
    '--mode=$mode',
    if (expectRemainingOpens != null)
      '--expect-remaining-opens=$expectRemainingOpens',
  ];
  final res = await Process.run('node', args);
  expect(
    res.exitCode,
    equals(0),
    reason:
        'Firefox share harness failed (${res.exitCode}):\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}',
  );
  final lines = '${res.stdout}'
      .split('\n')
      .map((l) => l.trim())
      .where((l) => l.isNotEmpty)
      .toList();
  return (jsonDecode(lines.last) as Map).cast<String, dynamic>();
}

String _currentCliTargetKey() {
  if (Platform.isLinux) return 'linux-x86_64';
  if (Platform.isMacOS) return 'macos-universal';
  if (Platform.isWindows) return 'windows-x86_64';
  return 'linux-x86_64';
}

Future<void> _createTarGzWithSingleFile({
  required File outTarGz,
  required String entryName,
  required List<int> content,
}) async {
  final stageDir = await Directory.systemTemp.createTemp('s3nomi_targz_stage_');
  try {
    final targetFile = File('${stageDir.path}/$entryName');
    targetFile.parent.createSync(recursive: true);
    targetFile.writeAsBytesSync(content);
    if (!Platform.isWindows) {
      await Process.run('chmod', <String>['755', targetFile.path]);
    }
    final res = await Process.run('tar', <String>[
      '-C',
      stageDir.path,
      '-czf',
      outTarGz.path,
      entryName,
    ]);
    expect(
      res.exitCode,
      equals(0),
      reason: 'tar failed: ${res.stdout}\n${res.stderr}',
    );
  } finally {
    if (stageDir.existsSync()) {
      stageDir.deleteSync(recursive: true);
    }
  }
}

Future<HttpServer> _serveStaticDirectory(
  Directory root, {
  Map<String, String>? extraRoutes,
  Set<String> excludedPaths = const <String>{},
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((HttpRequest req) async {
    try {
      final pathname = req.uri.path;
      if (excludedPaths.contains(pathname)) {
        req.response.statusCode = HttpStatus.notFound;
        await req.response.close();
        return;
      }
      File? file;
      final rootResolved = root.resolveSymbolicLinksSync();
      final mapped = extraRoutes?[pathname];
      if (mapped != null) {
        final candidate = File('${root.path}/$mapped');
        if (candidate.existsSync()) {
          final resolved = candidate.resolveSymbolicLinksSync();
          if (resolved.startsWith('$rootResolved${Platform.pathSeparator}')) {
            file = candidate;
          }
        }
      } else {
        final segments = req.uri.pathSegments;
        final hasTraversal = segments.any(
          (s) => s == '..' || s == '.' || s.contains('\x00'),
        );
        if (!hasTraversal) {
          final rel = pathname == '/' ? 'index.html' : segments.join('/');
          final candidate = File('${root.path}/$rel');
          if (candidate.existsSync()) {
            final resolved = candidate.resolveSymbolicLinksSync();
            if (resolved.startsWith('$rootResolved${Platform.pathSeparator}')) {
              file = candidate;
            }
          }
        }
      }
      if (file == null || !file.existsSync()) {
        req.response.statusCode = HttpStatus.notFound;
        await req.response.close();
        return;
      }
      final p = file.path.toLowerCase();
      if (p.endsWith('.json')) {
        req.response.headers.contentType = ContentType.json;
      } else if (p.endsWith('.html')) {
        req.response.headers.contentType = ContentType.html;
      } else if (p.endsWith('.js') || p.endsWith('.mjs')) {
        req.response.headers.set(
          'content-type',
          'application/javascript; charset=utf-8',
        );
      } else if (p.endsWith('.wasm')) {
        req.response.headers.set('content-type', 'application/wasm');
      } else {
        req.response.headers.contentType = ContentType.binary;
      }
      req.response.headers.set('cache-control', 'no-store');
      if (req.method == 'HEAD') {
        req.response.contentLength = file.lengthSync();
        await req.response.close();
        return;
      }
      await req.response.addStream(file.openRead());
      await req.response.close();
    } catch (_) {
      req.response.statusCode = HttpStatus.internalServerError;
      await req.response.close();
    }
  });
  return server;
}

void main() {
  final liveSkip = _triSystemSkipReason();

  group('Live tri-system end-to-end verification against gateway, watcher, site, and Firefox', () {
    S3nomiTestFixture? fixture;
    late String siteOrigin;
    late String cliBin;
    Directory? tempDir;
    late Directory downloadsDir;
    late Directory cliEnvDir;
    late Map<String, String> isolatedCliEnv;
    late List<String> devnetSeeds;
    S3NomiSession? primarySession;
    late ExportedRecoveryKitBundle exportedKit;
    late String largeObjectKey;
    late Uint8List largeObjectPlaintext;
    late String originalVaultFingerprint;

    setUpAll(() async {
      if (liveSkip != null) return;
      await initTestRustLib();
      final activeTempDir = await Directory.systemTemp.createTemp(
        's3nomi_tri_sys_',
      );
      tempDir = activeTempDir;
      downloadsDir = Directory('${activeTempDir.path}/downloads')
        ..createSync(recursive: true);
      cliEnvDir = Directory('${activeTempDir.path}/cli_env')
        ..createSync(recursive: true);
      isolatedCliEnv = await _prepareIsolatedCliEnv(cliEnvDir);
      cliBin = await _resolveOrBuildDebugCli();
      final port = await S3nomiTestFixture.findAvailablePort();
      final activeFixture = S3nomiTestFixture(
        port: port,
        tenant: 'tri-sys-seed-tenant',
        bucket: 'tri-sys-seed-bucket',
      );
      fixture = activeFixture;
      siteOrigin = await activeFixture.startTriProcessStack();
      devnetSeeds = _discoverDevnetQuicSeeds(activeFixture.runDir.path);
      largeObjectKey = 'child-datamap/large-archive.bin';
      // 13 MiB + 4 KiB forces real self_encryption Child DataMap (> 3 chunks).
      largeObjectPlaintext = _generateDeterministicBytes(
        13 * 1024 * 1024 + 4096,
      );
    });

    tearDownAll(() async {
      if (liveSkip != null) return;
      try {
        primarySession?.dispose();
        primarySession = null;
      } catch (_) {}
      try {
        await fixture?.stop();
      } finally {
        final dir = tempDir;
        if (dir != null && dir.existsSync()) {
          dir.deleteSync(recursive: true);
        }
      }
    });

    test('provisions a paid order via watcher, enforces single-burn secret claim, seals profile, and pairs via X-Wing relay', () async {
      final activeFixture = fixture!;
      final activeTempDir = tempDir!;
      final ordersFile = File(activeFixture.ordersFilePath!);
      final resultsPath = activeFixture.ordersResultsFilePath!;
      final existingResults = File(resultsPath).existsSync()
          ? File(resultsPath)
                .readAsLinesSync()
                .where((l) => l.trim().isNotEmpty)
                .length
          : 0;
      final rawSessionId =
          'cs_tri_system_${DateTime.now().millisecondsSinceEpoch}';
      final orderLine = jsonEncode(<String, dynamic>{
        'event_id': 'evt_tri_system_${DateTime.now().microsecondsSinceEpoch}',
        'session_id': rawSessionId,
        'order_type': 'subscription',
        'customer': 'cus_tri_system_01',
        'quota_gb': 50,
        'monthly_quota_gb': 10,
      });
      await ordersFile.writeAsString(
        '$orderLine\n',
        mode: FileMode.append,
        flush: true,
      );

      final provisioned = await _waitForProvisionedOrderResult(
        resultsPath: resultsPath,
        previousLineCount: existingResults,
      );
      expect(provisioned['access_key'], isA<String>());

      final firstClaimResp = await _postClaimSecret(
        siteOrigin: siteOrigin,
        sessionId: rawSessionId,
      );
      expect(
        firstClaimResp.statusCode,
        equals(200),
        reason: 'First /welcome/claim-secret failed: ${firstClaimResp.body}',
      );
      final firstClaimJson =
          jsonDecode(firstClaimResp.body) as Map<String, dynamic>;

      // Second claim on the same session ID must fail closed (single-burn).
      final secondClaimResp = await _postClaimSecret(
        siteOrigin: siteOrigin,
        sessionId: rawSessionId,
      );
      expect(secondClaimResp.statusCode, equals(HttpStatus.gone));

      expect(firstClaimJson['status'], equals('claimed'));
      // Verify the connection-only kit from the claimed credentials requests vault setup,
      // then mint a client-side 256-bit keyless vault key (`vk`) to establish the Claim kit.
      final connKitPayload = jsonEncode(<String, dynamic>{
        'v': 1,
        'm': 'conn',
        'ep': firstClaimJson['endpoint_url'],
        'tid': firstClaimJson['tenant_id'],
        'bkt': firstClaimJson['bucket'],
        'ak': firstClaimJson['access_key'],
        'sk': firstClaimJson['secret_key'],
        'pm': 'siv',
      });
      final rng = Random.secure();
      final vaultKeyBytes = Uint8List.fromList(
        List<int>.generate(32, (_) => rng.nextInt(256)),
      );
      late final String vaultKeyB64;
      try {
        vaultKeyB64 = base64UrlEncode(vaultKeyBytes).replaceAll('=', '');
      } finally {
        vaultKeyBytes.fillRange(0, vaultKeyBytes.length, 0);
      }
      final claimKitPayload = jsonEncode(<String, dynamic>{
        'v': 1,
        'm': 'claim',
        'ep': firstClaimJson['endpoint_url'],
        'tid': firstClaimJson['tenant_id'],
        'bkt': firstClaimJson['bucket'],
        'ak': firstClaimJson['access_key'],
        'sk': firstClaimJson['secret_key'],
        'vk': vaultKeyB64,
        'pm': 'siv',
      });
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      primarySession = session;
      session.setDownloadsDirOverride(path: downloadsDir.path);
      if (devnetSeeds.isNotEmpty) {
        session.setCustomOobBootstrapSeeds(seeds: devnetSeeds);
      }

      final connKitBytes = Uint8List.fromList(utf8.encode(connKitPayload));
      final connImported = await () async {
        try {
          return await session.importKitOrTokenFromBytes(
            kitBytes: connKitBytes,
            posture: VaultUnlockPosture.sealedLocalProfile,
          );
        } finally {
          connKitBytes.fillRange(0, connKitBytes.length, 0);
        }
      }();
      expect(connImported.requiresVaultPassphrase, isTrue);

      final claimKitBytes = Uint8List.fromList(utf8.encode(claimKitPayload));
      final imported = await () async {
        try {
          return await session.importKitOrTokenFromBytes(
            kitBytes: claimKitBytes,
            posture: VaultUnlockPosture.sealedLocalProfile,
          );
        } finally {
          claimKitBytes.fillRange(0, claimKitBytes.length, 0);
        }
      }();
      expect(imported.requiresVaultPassphrase, isFalse);
      if (imported.requiresRecoveryKitBackup) {
        session.confirmRecoveryKitBackupSaved();
      }
      originalVaultFingerprint = imported.vaultFingerprint;
      exportedKit = session.exportCompleteRecoveryKitBundle();

      // Probe & initialize per-bucket vault canary.
      final status = await session.probeBucketVaultStatus();
      expect(status, isNotNull);
      await session.initializeBucketVaultCanary();

      // Seal durable .s3nomi-profile.v3 and unlock into a separate session.
      final profilePath = '${activeTempDir.path}/vault.s3nomi-profile.v3';
      const localPassphrase = 'Local-Unlock-Passphrase!2026#TriSystem';
      await session.saveSealedProfileToDisk(
        localPassphrase: localPassphrase,
        allowLowEntropyTabletPin: false,
        customPath: profilePath,
      );

      final unlockedSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      unlockedSession.setDownloadsDirOverride(path: downloadsDir.path);
      try {
        final unlocked = await unlockedSession.unlockFromNativeSealedProfile(
          localPassphrase: localPassphrase,
          tenantHint: imported.tenant,
          customPath: profilePath,
          verifyOnline: false,
        );
        expect(unlocked.vaultFingerprint, equals(originalVaultFingerprint));
        expect(unlocked.bucket, equals(imported.bucket));
      } finally {
        unlockedSession.dispose();
      }

      // Live X-Wing pairing relay through s3nomi_site /api/pair/*.
      final receiverSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      receiverSession.setDownloadsDirOverride(path: downloadsDir.path);
      try {
        final (pairHandle, pairInfo) = await receiverSession
            .startPairingCodeSession(siteOrigin: siteOrigin);
        Uint8List? kitPayloadBytes;
        try {
          kitPayloadBytes = Uint8List.fromList(
            utf8.encode(exportedKit.kitJson),
          );
          expect(pairInfo.formattedCode, isNotEmpty);
          await session.sealPayloadToRemotePairingCode(
            siteOrigin: siteOrigin,
            pairingCode: pairInfo.formattedCode,
            payloadJson: kitPayloadBytes,
          );
          final pairedOutcome = await receiverSession.pollAndApplyPairingCode(
            handle: pairHandle,
            posture: VaultUnlockPosture.ephemeralRamOnly,
          );
          expect(pairedOutcome, isNotNull);
          expect(pairedOutcome!.unlockedProfile, isNotNull);
          expect(
            pairedOutcome.unlockedProfile!.vaultFingerprint,
            equals(originalVaultFingerprint),
          );
        } finally {
          kitPayloadBytes?.fillRange(0, kitPayloadBytes.length, 0);
          pairHandle.dispose();
        }
      } finally {
        receiverSession.dispose();
      }
    });

    test('uploads a child-DataMap object with Verify-on-Commit, decrypts via QUIC OOB, and detects vault epoch rollback', () async {
      final session = primarySession!;
      session.resetOobReadTelemetry();
      final uploaded = await session.uploadObjectWithOptions(
        key: largeObjectKey,
        rawBytes: largeObjectPlaintext,
        isSync: true,
        standalone: true,
      );
      expect(uploaded.isStandalone, isTrue);
      expect(uploaded.batchOffset, equals(BigInt.zero));
      expect(
        s3IsCommittedDatamap(uploaded.dataMap),
        isTrue,
        reason: uploaded.dataMap,
      );
      if (uploaded.dataMap.startsWith('autonomi://')) {
        final decodedDataMap = jsonDecode(
          uploaded.dataMap.substring('autonomi://'.length),
        ) as Map<String, dynamic>;
        expect(decodedDataMap['child'], isA<int>());
        expect(decodedDataMap['child'] as int, greaterThanOrEqualTo(0));
        expect(decodedDataMap['chunk_identifiers'], isA<List<dynamic>>());
        expect(
          (decodedDataMap['chunk_identifiers'] as List<dynamic>).length,
          greaterThanOrEqualTo(3),
        );
      } else {
        expect(uploaded.dataMap, startsWith('autonomi-sealed://s3dm1:'));
        expect(
          uploaded.dataMap.length,
          greaterThan('autonomi-sealed://s3dm1:'.length),
        );
      }
      expect(uploaded.s3NBind, isNotNull);
      expect(uploaded.s3NBind!, isNotEmpty);
      expect(
        session.latestCommitVerificationDisposition(),
        equals(CommitVerificationDisposition.committedVerifiedP2P),
      );

      final destPath = '${downloadsDir.path}/large-archive-oob.bin';
      await session.downloadObjectToPathMode(
        key: largeObjectKey,
        targetPath: destPath,
        overwrite: true,
        rawCiphertext: false,
      );
      final downloadedBytes = File(destPath).readAsBytesSync();
      expect(_bytesEqual(downloadedBytes, largeObjectPlaintext), isTrue);
      expect(
        session.getOobReadTelemetry().oobReadsCompleted,
        greaterThanOrEqualTo(BigInt.one),
      );

      // Anti-rollback check: first verify the unmodified committed epoch succeeds,
      // then persist an epoch ahead of the gateway's committed clock (simulating a
      // server replaying a stale `.s3nomi-vault-epoch.v3`) and verify rejection.
      await session.advanceActiveBucketVaultEpoch();
      await session.verifyActiveBucketVaultEpoch();
      final currentEpochJson = jsonDecode(
        S3NomiSession.exportPersistedVaultEpochStateJson(),
      ) as Map<String, dynamic>;
      final clocks = (currentEpochJson['clocks'] as List<dynamic>)
          .cast<Map<String, dynamic>>();
      expect(clocks, isNotEmpty);
      final bumpedEpochJson = <String, dynamic>{
        ...currentEpochJson,
        'clocks': clocks
            .map(
              (entry) => <String, dynamic>{
                ...entry,
                'clock': (entry['clock'] as int) + 5,
              },
            )
            .toList(),
      };
      final clearEndpoint =
          (clocks.first['endpoint'] as String?) ??
          fixture!.credentials.endpoint;
      final restoreEpochJson = <String, dynamic>{
        ...currentEpochJson,
        'clear_endpoint': clearEndpoint,
      };
      S3NomiSession.restorePersistedVaultEpochStateJson(
        rawJson: jsonEncode(bumpedEpochJson),
      );
      try {
        await expectLater(
          session.verifyActiveBucketVaultEpoch(),
          throwsA(
            isA<S3nomiError>().having(
              (e) => e.code,
              'code',
              S3nomiErrorCode.serverRollbackDetected,
            ),
          ),
        );
      } finally {
        S3NomiSession.restorePersistedVaultEpochStateJson(
          rawJson: jsonEncode(restoreEpochJson),
        );
      }
      await session.verifyActiveBucketVaultEpoch();
    });

    test('serves non-burning HEAD for single-open shares in Firefox, decrypts via CLI, renders HTTP 451 takedown, and acknowledges notices', () async {
      final activeFixture = fixture!;
      final activeTempDir = tempDir!;
      final session = primarySession!;
      final endpoint = activeFixture.credentials.endpoint;
      final singleOpenShare = await session.createObjectShareLink(
        key: largeObjectKey,
        includeFilename: true,
        maxOpens: BigInt.one,
        allowRawCiphertext: false,
        shareOrigin: endpoint,
      );
      expect(singleOpenShare.maxOpens, equals(BigInt.one));

      final headCheck = await _runFirefoxShareHarness(
        s3nomiUrl: endpoint,
        shareUrl: singleOpenShare.shareUrl,
        expectState: 'ready',
        expectRemainingOpens: '1',
        mode: 'head-only',
      );
      expect(headCheck['ok'], isTrue);
      expect(headCheck['getCount'], equals(0));
      expect(headCheck['remainingOpens'], contains('1'));

      // CLI open-share decrypts the > 13 MiB Child-DataMap share end-to-end
      // with isolated --state-dir and HOME/XDG_* directories so host $HOME is untouched.
      final openShareStateDir = Directory(
        '${activeTempDir.path}/open_share_state',
      )..createSync(recursive: true);
      if (!Platform.isWindows) {
        await Process.run('chmod', <String>['700', openShareStateDir.path]);
      }
      final cliOutPath = '${activeTempDir.path}/cli-opened-large.bin';
      final openArgs = <String>[
        '--state-dir',
        openShareStateDir.path,
        for (final seed in devnetSeeds) ...<String>['--oob-seed', seed],
        'open-share',
        singleOpenShare.shareUrl,
        '--gateway-endpoint',
        endpoint,
        '-o',
        cliOutPath,
        '--overwrite',
      ];
      final openRes = await Process.run(
        cliBin,
        openArgs,
        environment: isolatedCliEnv,
      );
      expect(
        openRes.exitCode,
        equals(0),
        reason:
            's3nomi-cli open-share failed (${openRes.exitCode}):\n${openRes.stdout}\n${openRes.stderr}',
      );
      expect(
        _bytesEqual(File(cliOutPath).readAsBytesSync(), largeObjectPlaintext),
        isTrue,
      );

      // Takedown a fresh share and verify Firefox 451 + session notice fetch/ack.
      final takedownShare = await session.createObjectShareLink(
        key: largeObjectKey,
        includeFilename: true,
        maxOpens: BigInt.from(2),
        allowRawCiphertext: false,
        shareOrigin: endpoint,
      );
      await _adminPostJson(
        endpoint: endpoint,
        path: '/_s3nomi/admin/shares/${takedownShare.shareId}/takedown',
        adminToken: activeFixture.adminToken,
        body: <String, dynamic>{
          'reason': 'dmca',
          'notice_ref': 'DMCA-LOOPBACK-TEST-1',
          'tenant_id': session.getConfig().tenant,
          'bucket': session.currentBucket(),
        },
      );

      final takedownCheck = await _runFirefoxShareHarness(
        s3nomiUrl: endpoint,
        shareUrl: takedownShare.shareUrl,
        expectState: 'legal-takedown',
        mode: 'head-only',
      );
      expect(takedownCheck['ok'], isTrue);
      expect(takedownCheck['state'], equals('legal-takedown'));
      expect(takedownCheck['headStatuses'], contains(451));

      // Trigger a gateway request to pick up x-s3nomi-pending-notices.
      await session.fetchGatewayMetadata();
      final pendingBeforeAck = session.pendingAccountNoticesCount();
      expect(pendingBeforeAck, greaterThanOrEqualTo(1));
      final notices = await session.fetchAccountNotices();
      expect(notices, isNotEmpty);
      final targetNotice = notices.firstWhere(
        (n) => n.shareId == takedownShare.shareId,
      );
      expect(targetNotice.acknowledged, isFalse);
      await session.acknowledgeAccountNotice(noticeId: targetNotice.noticeId);
      final noticesAfterAck = await session.fetchAccountNotices();
      final ackedNotice = noticesAfterAck.firstWhere(
        (n) => n.noticeId == targetNotice.noticeId,
      );
      expect(ackedNotice.acknowledged, isTrue);
      expect(session.pendingAccountNoticesCount(), lessThan(pendingBeforeAck));
    });

    test('signs release artifacts, publishes live pointer witness, verifies P2P check and atomic CLI update, and audits web surfaces', () async {
      final activeFixture = fixture!;
      final activeTempDir = tempDir!;
      final session = primarySession!;
      final releaseDir = Directory('${activeTempDir.path}/release')
        ..createSync(recursive: true);
      final artifactsDir = Directory('${releaseDir.path}/artifacts')
        ..createSync(recursive: true);
      final outDir = Directory('${releaseDir.path}/out')
        ..createSync(recursive: true);
      final stateDir = Directory('${releaseDir.path}/cli_state')
        ..createSync(recursive: true);
      final stagingDir = Directory('${releaseDir.path}/staging')
        ..createSync(recursive: true);
      if (!Platform.isWindows) {
        await Process.run('chmod', <String>[
          '700',
          releaseDir.path,
          artifactsDir.path,
          outDir.path,
          stateDir.path,
          stagingDir.path,
        ]);
      }
      final keyFile = File('${releaseDir.path}/test-root-key.json');

      final keygenRes = await Process.run(cliBin, <String>[
        '--state-dir',
        stateDir.path,
        'sign-release',
        '--keygen',
        keyFile.path,
      ], environment: isolatedCliEnv);
      expect(
        keygenRes.exitCode,
        equals(0),
        reason:
            'sign-release --keygen failed: ${keygenRes.stdout}\n${keygenRes.stderr}',
      );
      final keyJson =
          jsonDecode(keyFile.readAsStringSync()) as Map<String, dynamic>;
      final debugRootEnv = jsonEncode(<String, String>{
        'ed25519_pubkey_hex': keyJson['ed25519_pubkey_hex'] as String,
        'ml_dsa_65_pubkey_hex': keyJson['ml_dsa_65_pubkey_hex'] as String,
      });

      // Use the repository's real web/ assets and web-assets-manifest.json for dual-surface audit-web.
      final webDir = Directory('${Directory.current.path}/web');
      final webManifestFile = File('${webDir.path}/web-assets-manifest.json');

      final upgradedCliBytes = utf8.encode(
        '#!/bin/sh\necho s3nomi-cli-tri-system-upgraded\n',
      );
      final archiveFile = File(
        '${artifactsDir.path}/s3nomi-cli-9.9.9-${_currentCliTargetKey()}.tar.gz',
      );
      await _createTarGzWithSingleFile(
        outTarGz: archiveFile,
        entryName: 'bin/s3nomi-cli',
        content: upgradedCliBytes,
      );

      final signRes = await Process.run(cliBin, <String>[
        '--state-dir',
        stateDir.path,
        'sign-release',
        '--version',
        '9.9.9',
        '--monotonic-seq',
        '999999',
        '--artifacts-dir',
        artifactsDir.path,
        '--web-assets-manifest',
        webManifestFile.path,
        '--signing-key-file',
        keyFile.path,
        '--out-dir',
        outDir.path,
      ], environment: isolatedCliEnv);
      expect(
        signRes.exitCode,
        equals(0),
        reason:
            'sign-release --artifacts-dir failed: ${signRes.stdout}\n${signRes.stderr}',
      );
      archiveFile.copySync(
        '${outDir.path}/${archiveFile.uri.pathSegments.last}',
      );

      // Publish pre-signed Autonomi ML-DSA-65 pointer witness via gateway admin API.
      final witnessBytes = File('${outDir.path}/autonomi-pointer-witness.bin')
          .readAsBytesSync();
      final witnessHex = witnessBytes
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join();
      await _adminPostJson(
        endpoint: activeFixture.credentials.endpoint,
        path: '/_s3nomi/admin/release-witness/publish',
        adminToken: activeFixture.adminToken,
        body: <String, dynamic>{
          'witness_hex': witnessHex,
          'ml_dsa_65_pubkey_hex': keyJson['ml_dsa_65_pubkey_hex'],
        },
      );

      HttpServer? releaseServer;
      HttpServer? vaultServer;
      HttpServer? shareServer;
      try {
        releaseServer = await _serveStaticDirectory(outDir);
        vaultServer = await _serveStaticDirectory(
          webDir,
          excludedPaths: const <String>{'/share.html', '/share.js'},
        );
        shareServer = await _serveStaticDirectory(
          webDir,
          extraRoutes: const <String, String>{'/': 'share.html'},
          excludedPaths: const <String>{
            '/index.html',
            '/web-assets-manifest.json',
          },
        );
        final manifestUrl =
            'http://127.0.0.1:${releaseServer.port}/release-manifest.v1.json';

        // App FFI checkForUpdates MUST stay pinned to compiled RELEASE_ROOT_PUBKEY.
        await expectLater(
          session.checkForUpdates(manifestUrlOverride: manifestUrl),
          throwsA(
            isA<S3nomiError>().having(
              (e) => e.code,
              'code',
              S3nomiErrorCode.updateSignatureInvalid,
            ),
          ),
        );

        // Debug s3nomi-cli verifies live P2P witness against ephemeral root.
        final cliEnv = <String, String>{
          ...isolatedCliEnv,
          'S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON': debugRootEnv,
        };
        final checkRes = await Process.run(cliBin, <String>[
          '--state-dir',
          stateDir.path,
          '--json',
          for (final seed in devnetSeeds) ...<String>['--oob-seed', seed],
          'update',
          '--manifest',
          manifestUrl,
          '--check-only',
          '--require-p2p-witness',
        ], environment: cliEnv);
        expect(
          checkRes.exitCode,
          equals(0),
          reason:
              's3nomi-cli update --check-only failed:\n${checkRes.stdout}\n${checkRes.stderr}',
        );
        final checkJson =
            jsonDecode('${checkRes.stdout}') as Map<String, dynamic>;
        expect(checkJson['witness_disposition'], equals('verified_p2p'));
        expect(
          checkJson['target_blake3_hex'],
          matches(RegExp(r'^[0-9a-f]{64}$')),
        );

        // Atomic replacement on a temporary copy of s3nomi-cli.
        final tempCliCopy = File('${releaseDir.path}/s3nomi-cli-copy')
          ..writeAsBytesSync(utf8.encode('old-cli-stub'));
        final applyRes = await Process.run(cliBin, <String>[
          '--state-dir',
          stateDir.path,
          for (final seed in devnetSeeds) ...<String>['--oob-seed', seed],
          'update',
          '--manifest',
          manifestUrl,
          '--staging-dir',
          stagingDir.path,
          '--apply',
          '--install-target',
          tempCliCopy.path,
          '--yes',
        ], environment: cliEnv);
        expect(
          applyRes.exitCode,
          equals(0),
          reason:
              's3nomi-cli update --apply failed:\n${applyRes.stdout}\n${applyRes.stderr}',
        );
        expect(tempCliCopy.readAsBytesSync(), equals(upgradedCliBytes));

        // Dual-surface audit-web on both vault and share surfaces.
        for (final pair in <(String, String)>[
          ('vault', 'http://127.0.0.1:${vaultServer.port}'),
          ('share', 'http://127.0.0.1:${shareServer.port}'),
        ]) {
          final auditRes = await Process.run(cliBin, <String>[
            '--state-dir',
            stateDir.path,
            for (final seed in devnetSeeds) ...<String>['--oob-seed', seed],
            'audit-web',
            pair.$2,
            '--manifest',
            manifestUrl,
            '--surface',
            pair.$1,
          ], environment: cliEnv);
          expect(
            auditRes.exitCode,
            equals(0),
            reason:
                'audit-web (${pair.$1}) failed:\n${auditRes.stdout}\n${auditRes.stderr}',
          );
        }
      } finally {
        await releaseServer?.close(force: true);
        await vaultServer?.close(force: true);
        await shareServer?.close(force: true);
      }
    });

    test('recovers a keyless vault via 2-of-3 S3G v1 Guardian shares relayed over s3nomi_site and re-exports recovery kit', () async {
      final session = primarySession!;
      final (guardianHandle, guardianSummary) = await session
          .mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: false,
          );
      expect(guardianSummary.threshold, equals(2));
      expect(guardianSummary.total, equals(3));

      Uint8List? share1Bytes;
      Uint8List? share2Bytes;
      try {
        try {
          share1Bytes = await guardianHandle.exportShareFileBytes(
            shareIndex: 1,
            includeManifestIfAvailable: false,
          );
          share2Bytes = await guardianHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          );
        } finally {
          guardianHandle.dispose();
        }

        final recoveredSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        try {
          recoveredSession.setDownloadsDirOverride(path: downloadsDir.path);
          if (devnetSeeds.isNotEmpty) {
            recoveredSession.setCustomOobBootstrapSeeds(seeds: devnetSeeds);
          }

          // Relay share 1 -> 1/2 staged, not unlocked yet.
          final (pair1, info1) = await recoveredSession.startPairingCodeSession(
            siteOrigin: siteOrigin,
          );
          try {
            await session.forwardGuardianShareBytesToPairingCode(
              rawShareOrKitBytes: share1Bytes,
              pairingCode: info1.formattedCode,
              siteOrigin: siteOrigin,
            );
            final outcome1 = await recoveredSession.pollAndApplyPairingCode(
              handle: pair1,
              posture: VaultUnlockPosture.ephemeralRamOnly,
            );
            expect(outcome1, isNotNull);
            expect(outcome1!.unlockedProfile, isNull);
            expect(outcome1.guardianQuorumProgress, isNotNull);
          } finally {
            pair1.dispose();
          }

          // Relay share 2 -> quorum met, session unlocked.
          final (pair2, info2) = await recoveredSession.startPairingCodeSession(
            siteOrigin: siteOrigin,
          );
          try {
            await session.forwardGuardianShareBytesToPairingCode(
              rawShareOrKitBytes: share2Bytes,
              pairingCode: info2.formattedCode,
              siteOrigin: siteOrigin,
            );
            final outcome2 = await recoveredSession.pollAndApplyPairingCode(
              handle: pair2,
              posture: VaultUnlockPosture.ephemeralRamOnly,
            );
            expect(outcome2, isNotNull);
            expect(outcome2!.unlockedProfile, isNotNull);
            expect(
              outcome2.unlockedProfile!.vaultFingerprint,
              equals(originalVaultFingerprint),
            );
          } finally {
            pair2.dispose();
          }

          final status = await recoveredSession.probeBucketVaultStatus();
          expect(status, isNotNull);

          final restoredPath = '${downloadsDir.path}/guardian-restored.bin';
          await recoveredSession.downloadObjectToPathMode(
            key: largeObjectKey,
            targetPath: restoredPath,
            overwrite: true,
            rawCiphertext: false,
          );
          expect(
            _bytesEqual(
              File(restoredPath).readAsBytesSync(),
              largeObjectPlaintext,
            ),
            isTrue,
          );

          final reExported = recoveredSession.exportCompleteRecoveryKitBundle();
          expect(reExported.vaultFingerprint, equals(originalVaultFingerprint));
          expect(reExported.bip39Words.length, equals(24));
        } finally {
          recoveredSession.dispose();
        }
      } finally {
        share1Bytes?.fillRange(0, share1Bytes.length, 0);
        share2Bytes?.fillRange(0, share2Bytes.length, 0);
      }
    });
  }, skip: liveSkip);
}
