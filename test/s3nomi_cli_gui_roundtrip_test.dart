@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_pkg;
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';

import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

const String _kCliTestAccessKey = 'AKIA_MOCK_CLI_GUI';
const String _kCliTestSecretKey = 'SECRET_MOCK_CLI_GUI_KEY';
const String _kCliTestTenant = 'test-tenant';
const String _kVerbatimPassphrase = '  CliGuiRoundTrip Pass!2026  ';

String _cliBinaryName() => Platform.isWindows ? 's3nomi-cli.exe' : 's3nomi-cli';

String _resolveCargoTargetDir(String repoRoot) {
  final rawEnv = Platform.environment['CARGO_TARGET_DIR']?.trim();
  if (rawEnv != null && rawEnv.isNotEmpty) {
    final envDir = Directory(rawEnv);
    if (envDir.isAbsolute) return envDir.path;
    return Directory('$repoRoot/rust/$rawEnv').absolute.path;
  }
  return Directory('$repoRoot/rust/target').absolute.path;
}

Future<String> _resolveOrBuildCliBinary() async {
  final explicit = Platform.environment['S3NOMI_CLI_BIN']?.trim();
  if (explicit != null && explicit.isNotEmpty && File(explicit).existsSync()) {
    return File(explicit).absolute.path;
  }

  final repoRoot = Directory.current.path;
  final targetDir = _resolveCargoTargetDir(repoRoot);
  final binName = _cliBinaryName();
  final debugPath = '$targetDir/debug/$binName';

  final skipBuildRaw = (Platform.environment['S3NOMI_SKIP_CARGO_BUILD'] ?? '')
      .trim()
      .toLowerCase();
  final skipBuild =
      skipBuildRaw == '1' || skipBuildRaw == 'true' || skipBuildRaw == 'yes';
  if (skipBuild && File(debugPath).existsSync()) {
    return debugPath;
  }

  // Also honor relative CARGO_TARGET_DIR anchored at repoRoot when skipping build.
  if (skipBuild) {
    final rawEnv = Platform.environment['CARGO_TARGET_DIR']?.trim();
    if (rawEnv != null && rawEnv.isNotEmpty && !Directory(rawEnv).isAbsolute) {
      final repoAnchored = '$repoRoot/$rawEnv/debug/$binName';
      if (File(repoAnchored).existsSync()) {
        return repoAnchored;
      }
    }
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
      'Failed building s3nomi-cli:\n${res.stdout}\n${res.stderr}',
    );
  }
  if (!File(debugPath).existsSync()) {
    throw StateError('Expected built s3nomi-cli binary at $debugPath');
  }
  return debugPath;
}

Future<void> _configureZeroKnowledgeMockServer(
  MockS3Server server, {
  required String tenant,
}) async {
  final client = HttpClient();
  try {
    final req = await client.postUrl(
      Uri.parse('${server.endpoint}/__test_control/configure_engine'),
    );
    req.headers.contentType = ContentType.json;
    req.write(
      jsonEncode(<String, Object?>{
        'enforceZeroKnowledgeInspection': true,
        'verifySigV4': true,
        'sharesEligible': true,
      }),
    );
    final resp = await req.close();
    await resp.drain<void>();
    if (resp.statusCode != 200) {
      throw StateError(
        'Failed configuring S3MockServer zero-knowledge mode: HTTP ${resp.statusCode}',
      );
    }
  } finally {
    client.close(force: true);
  }
  server.setGatewayTenantIdentity(tenantHeader: tenant);
  server.setSharesEligible(eligible: true);
}

Future<Map<String, dynamic>> _postMockControl(
  MockS3Server server,
  String action,
  Map<String, Object?> payload,
) async {
  final client = HttpClient();
  try {
    final req = await client.postUrl(
      Uri.parse('${server.endpoint}/__test_control/$action'),
    );
    req.headers.contentType = ContentType.json;
    req.write(jsonEncode(payload));
    final resp = await req.close();
    final body = await utf8.decodeStream(resp);
    if (resp.statusCode != 200) {
      throw StateError(
        'Mock control $action failed (HTTP ${resp.statusCode}): $body',
      );
    }
    return (jsonDecode(body) as Map).cast<String, dynamic>();
  } finally {
    client.close(force: true);
  }
}

Uint8List _deterministicBytes(int length, {int seed = 0x5A}) {
  final out = Uint8List(length);
  for (int i = 0; i < length; i++) {
    out[i] = ((i * 131 + seed) ^ (i >> 6) ^ (i & 0x3F)) & 0xFF;
  }
  return out;
}

String _sha256Hex(List<int> bytes) =>
    crypto_pkg.sha256.convert(bytes).toString();

String _blake3Hex(List<int> bytes) {
  final payload = S3NomiPayload.fromBytesChecked(data: bytes);
  try {
    return payload.blake3Digest();
  } finally {
    payload.dispose();
  }
}

Future<ProcessResult> _runCli(
  String cliBin,
  List<String> args, {
  Map<String, String>? extraEnv,
}) {
  final env = Map<String, String>.from(Platform.environment)
    ..['S3NOMI_DIR'] = '/nonexistent/s3nomi';
  if (extraEnv != null) {
    env.addAll(extraEnv);
  }
  return Process.run(cliBin, args, environment: env);
}

Map<String, dynamic> _decodeJsonStdout(ProcessResult res, String label) {
  expect(
    res.exitCode,
    equals(0),
    reason:
        '$label failed (exit ${res.exitCode}):\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}',
  );
  final decoded = jsonDecode('${res.stdout}');
  expect(
    decoded,
    isA<Map<String, dynamic>>(),
    reason: '$label stdout: ${res.stdout}',
  );
  return decoded as Map<String, dynamic>;
}

MockS3Server? _mockServerOrNull;
MockS3Server get mockServer => _mockServerOrNull!;

void main() {
  late String cliBinPath;

  setUpAll(() async {
    await initTestRustLib();
    cliBinPath = await _resolveOrBuildCliBinary();
    _mockServerOrNull = await MockS3Server.start(
      verifySigV4: true,
      sharesEligible: true,
    );
    await _configureZeroKnowledgeMockServer(
      mockServer,
      tenant: _kCliTestTenant,
    );
  });

  tearDownAll(() async {
    await _mockServerOrNull?.stop();
    _mockServerOrNull = null;
  });

  test('s3nomi-cli binary reports --version and contains zero frb_, allo_isolate, or secret_password_ symbols', () async {
    final ver = await _runCli(cliBinPath, const <String>['--version']);
    expect(ver.exitCode, equals(0), reason: '${ver.stderr}');
    expect('${ver.stdout}', contains('s3nomi-cli'));

    if (!Platform.isWindows) {
      const forbiddenTokens = <String>[
        'frb_',
        'allo_isolate',
        'secret_password_',
      ];
      final inspectedOutputs = <String>[];

      final nmWhich = await Process.run('sh', const <String>[
        '-c',
        'command -v nm',
      ]);
      if (nmWhich.exitCode == 0) {
        final nmAll = await Process.run('nm', <String>[cliBinPath]);
        if (nmAll.exitCode == 0) {
          inspectedOutputs.add('${nmAll.stdout}');
        }
        final nmDyn = await Process.run('nm', <String>['-D', cliBinPath]);
        if (nmDyn.exitCode == 0) {
          inspectedOutputs.add('${nmDyn.stdout}');
        }
      }

      final readelfWhich = await Process.run('sh', const <String>[
        '-c',
        'command -v readelf',
      ]);
      if (readelfWhich.exitCode == 0) {
        final reRes = await Process.run('readelf', <String>['-Ws', cliBinPath]);
        if (reRes.exitCode == 0) {
          inspectedOutputs.add('${reRes.stdout}');
        }
      }

      if (inspectedOutputs.isEmpty) {
        final rawLatin1 = latin1.decode(File(cliBinPath).readAsBytesSync());
        inspectedOutputs.add(rawLatin1);
      }

      for (final dump in inspectedOutputs) {
        for (final token in forbiddenTokens) {
          expect(
            dump,
            isNot(contains(token)),
            reason:
                's3nomi-cli binary must not embed or link forbidden symbol "$token"',
          );
        }
      }
    }
  });

  test('CLI put --standalone + cp <-> GUI S3NomiSession download & upload round-trip with verbatim whitespace passphrase', () async {
    final tmp = Directory.systemTemp.createTempSync('s3nomi_cli_gui_vault_');
    addTearDown(() {
      if (tmp.existsSync()) tmp.deleteSync(recursive: true);
    });
    final stateDir = '${tmp.path}/cli_state';
    final downloadsDir = Directory('${tmp.path}/gui_downloads')..createSync();
    final bucket = 'cli-gui-vault-${DateTime.now().millisecondsSinceEpoch}';

    final cfg = mockServer.config(
      bucket: bucket,
      tenant: _kCliTestTenant,
      accessKey: _kCliTestAccessKey,
      secretKey: _kCliTestSecretKey,
      passphrase: _kVerbatimPassphrase,
      reset: true,
    );
    mockServer.setGatewayTenantIdentity(tenantHeader: _kCliTestTenant);

    final cliSecretBytes = _deterministicBytes(64 * 1024 + 333, seed: 0x19);
    final cliInputFile = File('${tmp.path}/cli_secret.bin')
      ..writeAsBytesSync(cliSecretBytes);

    final cliEnv = <String, String>{
      'S3NOMI_SECRET_KEY': _kCliTestSecretKey,
      'S3NOMI_PASSPHRASE': _kVerbatimPassphrase,
    };

    final commonArgs = <String>[
      '--endpoint',
      mockServer.endpoint,
      '--tenant',
      _kCliTestTenant,
      '--bucket',
      bucket,
      '--access-key',
      _kCliTestAccessKey,
      '--state-dir',
      stateDir,
      '--json',
    ];

    // 1. CLI put --standalone --sync
    final putJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'put',
        cliInputFile.path,
        's3://$bucket/cli-doc.bin',
        '--standalone',
        '--sync',
      ], extraEnv: cliEnv),
      'cli put --standalone',
    );
    expect(putJson['bucket'], equals(bucket));
    expect(putJson['key'], equals('cli-doc.bin'));
    expect(putJson['is_standalone'], isTrue);
    expect(
      s3IsCommittedDatamap('${putJson['data_map']}'),
      isTrue,
      reason: '${putJson['data_map']}',
    );
    expect(putJson['file_length'], equals(cliSecretBytes.length + 48));
    expect(putJson['size_bytes'], equals(cliSecretBytes.length + 48));

    // 2. Verify trimmed passphrase fails canary check in GUI S3NomiSession (verbatim whitespace invariant)
    final trimmedSession = S3NomiSession(
      config: ConnectionConfig(
        endpoint: cfg.endpoint,
        tenant: cfg.tenant,
        bucket: cfg.bucket,
        accessKey: cfg.accessKey,
        secretKey: cfg.secretKey,
        passphrase: _kVerbatimPassphrase.trim(),
      ),
    );
    addTearDown(trimmedSession.dispose);
    await expectLater(
      trimmedSession.verifyAndConnect(),
      throwsA(anything),
      reason:
          'Trimmed passphrase must never decrypt verbatim-whitespace CLI vault',
    );

    // 3. GUI S3NomiSession connects with exact verbatim passphrase and downloads CLI object
    final guiSession = S3NomiSession(config: cfg);
    addTearDown(guiSession.dispose);
    guiSession.setDownloadsDirOverride(path: downloadsDir.path);
    expect((await guiSession.verifyAndConnect()).isConnected, isTrue);

    final downloadedFromCli = await guiSession.downloadObjectToPayload(
      key: 'cli-doc.bin',
      bucket: bucket,
    );
    addTearDown(downloadedFromCli.dispose);
    expect(downloadedFromCli.intoBytes(), equals(cliSecretBytes));

    // Confirm standalone metadata visible via GatewayListSource sync
    guiSession.beginObjectSync();
    final streamSrc = guiSession.objectStreamSource();
    try {
      await for (final page in streamGatewayObjects(source: streamSrc)) {
        guiSession.applyObjectPage(page: page);
      }
    } finally {
      streamSrc.dispose();
    }
    guiSession.finishObjectSync(complete: true, streamCapped: false);
    final manifestUpdates = await guiSession.fetchPendingDatamaps(
      bucket: bucket,
    );
    guiSession.applyDatamapUpdates(updates: manifestUpdates, bucket: bucket);
    final cliObjMeta = guiSession.getObjectMetadata(
      key: 'cli-doc.bin',
      bucket: bucket,
    );
    expect(cliObjMeta, isNotNull);
    expect(cliObjMeta!.isStandalone, isTrue);
    expect(
      s3IsCommittedDatamap(cliObjMeta.dataMap),
      isTrue,
      reason: cliObjMeta.dataMap,
    );

    // 4. CLI cp recomputes 38.1 x-amz-meta-s3n-bind without full download; GUI downloads copy cleanly
    mockServer.clearRecordedRequests();
    final cpJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'cp',
        's3://$bucket/cli-doc.bin',
        's3://$bucket/copied/cli-doc-copy.bin',
      ], extraEnv: cliEnv),
      'cli cp',
    );
    expect(cpJson['dst_key'], equals('copied/cli-doc-copy.bin'));
    expect(cpJson['is_standalone'], isTrue);
    expect(
      RegExp(r'^[0-9a-f]{64}$').hasMatch('${cpJson['s3n_bind'] ?? ''}'),
      isTrue,
    );

    final recordedAfterCp = await mockServer.getRecordedRequests();
    final fullGetsDuringCp = recordedAfterCp.where(
      (r) =>
          r.method == 'GET' &&
          r.path == '/$bucket/cli-doc.bin' &&
          !r.headers.entries.any((e) => e.key.toLowerCase() == 'range'),
    );
    expect(
      fullGetsDuringCp,
      isEmpty,
      reason: 's3nomi-cli cp must not download the full ciphertext object',
    );

    final downloadedCopy = await guiSession.downloadObjectToPayload(
      key: 'copied/cli-doc-copy.bin',
      bucket: bucket,
    );
    addTearDown(downloadedCopy.dispose);
    expect(downloadedCopy.intoBytes(), equals(cliSecretBytes));

    // 5. GUI uploadPayloadWithOptions(standalone: true) -> CLI ls & get via --passphrase-file
    final guiSecretBytes = _deterministicBytes(24 * 1024 + 77, seed: 0x73);
    final guiPayload = S3NomiPayload.fromBytesChecked(data: guiSecretBytes);
    addTearDown(guiPayload.dispose);
    final guiMeta = await guiSession.uploadPayloadWithOptions(
      key: 'gui/from-gui.bin',
      payload: guiPayload,
      isSync: true,
      standalone: true,
      bucket: bucket,
    );
    expect(guiMeta.isStandalone, isTrue);

    final passFile = File('${tmp.path}/passphrase.txt')
      ..writeAsStringSync('$_kVerbatimPassphrase\n');
    if (!Platform.isWindows) {
      await Process.run('chmod', <String>['0600', passFile.path]);
    }

    final lsJson = _decodeJsonStdout(
      await _runCli(
        cliBinPath,
        <String>[
          ...commonArgs,
          '--passphrase-file',
          passFile.path,
          'ls',
          's3://$bucket/gui/',
        ],
        extraEnv: <String, String>{'S3NOMI_SECRET_KEY': _kCliTestSecretKey},
      ),
      'cli ls',
    );
    final listedKeys = (lsJson['objects'] as List<dynamic>)
        .cast<Map<String, dynamic>>()
        .map((e) => e['key'] as String)
        .toList();
    expect(listedKeys, contains('gui/from-gui.bin'));

    final cliOutPath = '${tmp.path}/cli_downloaded_from_gui.bin';
    final getJson = _decodeJsonStdout(
      await _runCli(
        cliBinPath,
        <String>[
          ...commonArgs,
          '--passphrase-file',
          passFile.path,
          'get',
          's3://$bucket/gui/from-gui.bin',
          '-o',
          cliOutPath,
        ],
        extraEnv: <String, String>{'S3NOMI_SECRET_KEY': _kCliTestSecretKey},
      ),
      'cli get',
    );
    expect(getJson['key'], equals('gui/from-gui.bin'));
    expect(File(cliOutPath).readAsBytesSync(), equals(guiSecretBytes));
  });

  test('CLI share create | ls | revoke <-> GUI S3NomiSession parity and zero-presigned-URL invariant', () async {
    final tmp = Directory.systemTemp.createTempSync('s3nomi_cli_gui_share_');
    addTearDown(() {
      if (tmp.existsSync()) tmp.deleteSync(recursive: true);
    });
    final stateDir = '${tmp.path}/cli_state';
    final bucket = 'cli-gui-share-${DateTime.now().millisecondsSinceEpoch}';

    final cfg = mockServer.config(
      bucket: bucket,
      tenant: _kCliTestTenant,
      accessKey: _kCliTestAccessKey,
      secretKey: _kCliTestSecretKey,
      passphrase: _kVerbatimPassphrase,
      reset: true,
    );
    mockServer.setGatewayTenantIdentity(tenantHeader: _kCliTestTenant);

    final docFile = File('${tmp.path}/share_doc.bin')
      ..writeAsBytesSync(_deterministicBytes(16 * 1024 + 19, seed: 0x33));

    final cliEnv = <String, String>{
      'S3NOMI_SECRET_KEY': _kCliTestSecretKey,
      'S3NOMI_PASSPHRASE': _kVerbatimPassphrase,
    };
    final commonArgs = <String>[
      '--endpoint',
      mockServer.endpoint,
      '--tenant',
      _kCliTestTenant,
      '--bucket',
      bucket,
      '--access-key',
      _kCliTestAccessKey,
      '--state-dir',
      stateDir,
      '--json',
    ];

    _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'put',
        docFile.path,
        's3://$bucket/cli-doc.bin',
        '--standalone',
        '--sync',
      ], extraEnv: cliEnv),
      'cli put for share',
    );

    // 1. CLI share create -> assert URL format & zero X-Amz-Signature
    final shareJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'share',
        'create',
        's3://$bucket/cli-doc.bin',
        '--ttl',
        '1h',
        '--max-opens',
        '5',
        '--include-filename',
        '--web-origin',
        'https://app.s3nomi.net',
      ], extraEnv: cliEnv),
      'cli share create',
    );
    final shareId = shareJson['share_id'] as String;
    final shareUrl = shareJson['share_url'] as String;
    final deepLinkUrl = shareJson['deep_link_url'] as String;
    expect(
      RegExp(r'^https://[^/]+/s/sh_[A-Za-z0-9_-]+#[A-Za-z0-9_-]{43}$')
          .hasMatch(shareUrl),
      isTrue,
      reason: 'Unexpected share URL format: $shareUrl',
    );
    expect(
      RegExp(r'^s3nomi://share/sh_[A-Za-z0-9_-]+#[A-Za-z0-9_-]{43}$')
          .hasMatch(deepLinkUrl),
      isTrue,
      reason: 'Unexpected deep-link URL format: $deepLinkUrl',
    );
    expect(shareUrl, isNot(contains('X-Amz-Signature')));
    expect(shareUrl, isNot(contains('X-Amz-Credential')));
    expect(shareJson['display_filename'], equals('cli-doc.bin'));

    // 2. CLI share ls + GUI S3NomiSession openSharedLinkCapsule & listObjectShareLinks parity
    final guiSession = S3NomiSession(config: cfg);
    addTearDown(guiSession.dispose);
    expect((await guiSession.verifyAndConnect()).isConnected, isTrue);

    final receiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
    addTearDown(receiver.dispose);
    final opened = await receiver.openSharedLinkCapsule(
      shareUrl: deepLinkUrl,
      originOverride: mockServer.endpoint,
    );
    expect(opened.displayFilename(), equals('cli-doc.bin'));
    expect(opened.isRawCiphertext(), isFalse);
    opened.close();

    final cliShareLs = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'share',
        'ls',
        's3://$bucket/cli-doc.bin',
      ], extraEnv: cliEnv),
      'cli share ls',
    );
    final cliShares = (cliShareLs['shares'] as List<dynamic>)
        .cast<Map<String, dynamic>>();
    expect(cliShares.map((s) => s['share_id']), contains(shareId));

    final guiShares = await guiSession.listObjectShareLinks(
      key: 'cli-doc.bin',
      bucket: bucket,
    );
    expect(guiShares.length, equals(1));
    expect(guiShares.first.shareId, equals(shareId));
    expect(guiShares.first.bucket, equals(bucket));
    expect(guiShares.first.key, equals('cli-doc.bin'));
    expect(guiShares.first.maxOpens, equals(BigInt.from(5)));
    expect(guiShares.first.openCount, equals(BigInt.one));

    // 3. CLI share revoke -> GUI sees removal & capsule open fails
    final revokeJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'share',
        'revoke',
        shareId,
      ], extraEnv: cliEnv),
      'cli share revoke',
    );
    expect(revokeJson['revoked'], isTrue);
    expect(
      await guiSession.listObjectShareLinks(key: 'cli-doc.bin', bucket: bucket),
      isEmpty,
    );
    await expectLater(
      receiver.openSharedLinkCapsule(
        shareUrl: deepLinkUrl,
        originOverride: mockServer.endpoint,
      ),
      throwsA(anything),
    );

    // 4. GUI createObjectShareLink (loopback origin) -> visible in CLI share ls -> openable via share_url -> revocable by CLI
    final guiMinted = await guiSession.createObjectShareLink(
      key: 'cli-doc.bin',
      bucket: bucket,
      includeFilename: true,
      ttlSecs: BigInt.from(3600),
      maxOpens: BigInt.from(3),
      allowRawCiphertext: false,
    );
    expect(guiMinted.shareUrl, isNot(contains('X-Amz-Signature')));
    final openedGuiShare = await receiver.openSharedLinkCapsule(
      shareUrl: guiMinted.shareUrl,
    );
    expect(openedGuiShare.displayFilename(), equals('cli-doc.bin'));
    openedGuiShare.close();

    final cliShareLsAfterGui = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'share',
        'ls',
        's3://$bucket/cli-doc.bin',
      ], extraEnv: cliEnv),
      'cli share ls after GUI create',
    );
    final idsAfterGui = (cliShareLsAfterGui['shares'] as List<dynamic>)
        .cast<Map<String, dynamic>>()
        .map((s) => s['share_id'] as String)
        .toList();
    expect(idsAfterGui, contains(guiMinted.shareId));

    _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'share',
        'revoke',
        guiMinted.shareId,
      ], extraEnv: cliEnv),
      'cli revoke GUI share',
    );
    expect(
      await guiSession.listObjectShareLinks(key: 'cli-doc.bin', bucket: bucket),
      isEmpty,
    );
  });

  test('CLI versioning get|set, notices, status, doctor --offline, sign-release, self-verify --offline, and audit-web diff detection', () async {
    final tmp = Directory.systemTemp.createTempSync('s3nomi_cli_gui_ops_');
    addTearDown(() {
      if (tmp.existsSync()) tmp.deleteSync(recursive: true);
    });
    final stateDir = '${tmp.path}/cli_state';
    final bucket = 'cli-gui-ops-${DateTime.now().millisecondsSinceEpoch}';

    final cfg = mockServer.config(
      bucket: bucket,
      tenant: _kCliTestTenant,
      accessKey: _kCliTestAccessKey,
      secretKey: _kCliTestSecretKey,
      passphrase: _kVerbatimPassphrase,
      reset: true,
    );
    mockServer.setGatewayTenantIdentity(tenantHeader: _kCliTestTenant);

    final cliEnv = <String, String>{
      'S3NOMI_SECRET_KEY': _kCliTestSecretKey,
      'S3NOMI_PASSPHRASE': _kVerbatimPassphrase,
    };
    final commonArgs = <String>[
      '--endpoint',
      mockServer.endpoint,
      '--tenant',
      _kCliTestTenant,
      '--bucket',
      bucket,
      '--access-key',
      _kCliTestAccessKey,
      '--state-dir',
      stateDir,
      '--json',
    ];

    // 1. versioning set economic-coalesced -> versioning get & GUI parity
    final verSetJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'versioning',
        'set',
        'economic-coalesced',
        's3://$bucket',
      ], extraEnv: cliEnv),
      'cli versioning set',
    );
    expect(verSetJson['mode'], equals('economic-coalesced'));

    final verGetJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'versioning',
        'get',
        's3://$bucket',
      ], extraEnv: cliEnv),
      'cli versioning get',
    );
    expect(verGetJson['mode'], equals('economic-coalesced'));

    final guiSession = S3NomiSession(config: cfg);
    addTearDown(guiSession.dispose);
    expect((await guiSession.verifyAndConnect()).isConnected, isTrue);
    expect(
      await guiSession.getActiveBucketVersioning(),
      equals(BucketVersioningMode.economicCoalesced),
    );

    // 2. notices list & --ack
    await _postMockControl(
      mockServer,
      'seed_account_notices',
      <String, Object?>{
        'notices': <Map<String, Object?>>[
          <String, Object?>{
            'notice_id': 'ntc-cli-gui-01',
            'created_at_ms': 1776000000000,
            'kind': 'dmca_takedown',
            'share_id': 'sh_notice_test',
            'bucket': bucket,
            'reason_code': 'dmca_512c',
            'restore_eligible_after_ms': 1776864000000,
            'acknowledged': false,
          },
        ],
      },
    );
    final noticesJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'notices',
      ], extraEnv: cliEnv),
      'cli notices',
    );
    final noticeList = (noticesJson['notices'] as List<dynamic>)
        .cast<Map<String, dynamic>>();
    expect(noticeList.length, equals(1));
    expect(noticeList.first['notice_id'], equals('ntc-cli-gui-01'));
    expect(noticeList.first['acknowledged'], isFalse);

    final ackJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'notices',
        '--ack',
        'ntc-cli-gui-01',
      ], extraEnv: cliEnv),
      'cli notices --ack',
    );
    expect(ackJson['acknowledged_id'], equals('ntc-cli-gui-01'));
    final ackedList = (ackJson['notices'] as List<dynamic>)
        .cast<Map<String, dynamic>>();
    expect(ackedList.first['acknowledged'], isTrue);

    // 3. status & doctor --offline
    final statusJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        ...commonArgs,
        'status',
        's3://$bucket',
      ], extraEnv: cliEnv),
      'cli status',
    );
    expect(statusJson['connected'], isTrue);
    expect(statusJson['bucket'], equals(bucket));
    expect(
      statusJson['manifest_rescue_reserve_bytes'],
      equals(64 * 1024 * 1024),
    );
    expect('${statusJson['binary_fingerprint']}', isNotEmpty);
    expect('${statusJson['vault_fingerprint']}', isNotEmpty);

    final doctorJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        '--state-dir',
        stateDir,
        '--json',
        'doctor',
        '--offline',
      ]),
      'cli doctor --offline',
    );
    expect(doctorJson['offline'], isTrue);
    expect(doctorJson['healthy'], isTrue);

    // 4. End-to-end sign-release --keygen -> sign-release -> self-verify --offline -> audit-web + 1-byte tamper diff
    final keyFile = File('${tmp.path}/release_key.json');
    _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        '--state-dir',
        stateDir,
        '--json',
        'sign-release',
        '--keygen',
        keyFile.path,
      ]),
      'cli sign-release --keygen',
    );
    final keyDoc =
        jsonDecode(keyFile.readAsStringSync()) as Map<String, dynamic>;
    final debugRootJson = jsonEncode(<String, Object?>{
      'ed25519_pubkey_hex': keyDoc['ed25519_pubkey_hex'],
      'ml_dsa_65_pubkey_hex': keyDoc['ml_dsa_65_pubkey_hex'],
    });

    final webDir = Directory('${tmp.path}/web_root')..createSync();
    Directory('${webDir.path}/pkg').createSync();
    final indexBytes = utf8.encode(
      '<!doctype html><html><title>s3nomi</title></html>',
    );
    final wasmBytes = <int>[
      0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, //
      ...utf8.encode('s3nomi-wasm-payload-attestation-test'),
    ];
    File('${webDir.path}/index.html').writeAsBytesSync(indexBytes);
    final wasmFile = File('${webDir.path}/pkg/rust_lib_s3nomi_app_bg.wasm')
      ..writeAsBytesSync(wasmBytes);

    final webAssetsManifest = <String, Object?>{
      'schema': 's3nomi-web-assets-v1',
      'assets': <String, Object?>{
        'index.html': <String, Object?>{
          'size': indexBytes.length,
          'sha256': _sha256Hex(indexBytes),
          'blake3': _blake3Hex(indexBytes),
        },
        'pkg/rust_lib_s3nomi_app_bg.wasm': <String, Object?>{
          'size': wasmBytes.length,
          'sha256': _sha256Hex(wasmBytes),
          'blake3': _blake3Hex(wasmBytes),
        },
      },
    };
    final webManifestFile = File('${webDir.path}/web-assets-manifest.json')
      ..writeAsStringSync(jsonEncode(webAssetsManifest));

    final outDir = Directory('${tmp.path}/release_out')..createSync();
    final dummyArchive = File('${outDir.path}/s3nomi-linux-x86_64.tar.gz')
      ..writeAsBytesSync(gzip.encode(utf8.encode('s3nomi-release-archive')));
    final dummySo = File('${outDir.path}/librust_lib_s3nomi_app.so')
      ..writeAsBytesSync(utf8.encode('ELF-dummy-shared-lib-for-cli-test'));

    final compiledSeq = compiledReleaseAttestationInfo().compiledMonotonicSeq;
    final nextSeq = compiledSeq + BigInt.one;
    final signJson = _decodeJsonStdout(
      await _runCli(cliBinPath, <String>[
        '--state-dir',
        stateDir,
        '--json',
        'sign-release',
        '--version',
        '0.2.0',
        '--monotonic-seq',
        nextSeq.toString(),
        '--min-allowed-seq',
        compiledSeq.toString(),
        '--target',
        'linux-x86_64=${dummyArchive.path}',
        '--web-assets-manifest',
        webManifestFile.path,
        '--shared-lib',
        dummySo.path,
        '--signing-key-file',
        keyFile.path,
        '--out-dir',
        outDir.path,
      ]),
      'cli sign-release',
    );
    expect(signJson['version'], equals('0.2.0'));
    expect(signJson['monotonic_seq'], equals(nextSeq.toInt()));
    expect(signJson['min_allowed_seq'], equals(compiledSeq.toInt()));
    expect(signJson['web_asset_count'], equals(2));

    final verifyJson = _decodeJsonStdout(
      await _runCli(
        cliBinPath,
        <String>[
          '--state-dir',
          stateDir,
          '--json',
          'self-verify',
          '--offline',
          '--artifacts-dir',
          outDir.path,
        ],
        extraEnv: <String, String>{
          'S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON': debugRootJson,
        },
      ),
      'cli self-verify --offline',
    );
    expect(verifyJson['manifest_version'], equals('0.2.0'));
    expect(verifyJson['manifest_monotonic_seq'], equals(nextSeq.toInt()));
    expect(verifyJson['compiled_monotonic_seq'], equals(compiledSeq.toInt()));
    expect(verifyJson['shared_lib_verified'], isNotNull);

    final webServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => webServer.close(force: true));
    webServer.listen((HttpRequest req) async {
      final relPath = req.uri.path.replaceFirst(RegExp(r'^/+'), '');
      final target = File('${webDir.path}/$relPath');
      if (!target.existsSync()) {
        req.response.statusCode = HttpStatus.notFound;
        await req.response.close();
        return;
      }
      req.response.statusCode = HttpStatus.ok;
      req.response.add(target.readAsBytesSync());
      await req.response.close();
    });

    final webOrigin = 'http://127.0.0.1:${webServer.port}';
    final manifestPath = '${outDir.path}/release-manifest.v1.json';
    final auditOkJson = _decodeJsonStdout(
      await _runCli(
        cliBinPath,
        <String>[
          '--state-dir',
          stateDir,
          '--json',
          'audit-web',
          webOrigin,
          '--manifest',
          manifestPath,
          '--skip-p2p-witness',
        ],
        extraEnv: <String, String>{
          'S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON': debugRootJson,
        },
      ),
      'cli audit-web intact',
    );
    expect(auditOkJson['passed'], isTrue);
    expect(auditOkJson['verified_asset_count'], equals(2));
    expect(auditOkJson['diffs'], isEmpty);

    // Mutate 1 byte in served WASM asset -> audit-web must fail non-zero with exact diff diagnostics
    final tamperedWasm = Uint8List.fromList(wasmBytes);
    tamperedWasm[10] ^= 0x01;
    wasmFile.writeAsBytesSync(tamperedWasm);

    final auditBadRes = await _runCli(
      cliBinPath,
      <String>[
        '--state-dir',
        stateDir,
        '--json',
        'audit-web',
        webOrigin,
        '--manifest',
        manifestPath,
        '--skip-p2p-witness',
      ],
      extraEnv: <String, String>{
        'S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON': debugRootJson,
      },
    );
    expect(auditBadRes.exitCode, isNot(equals(0)));
    final auditBadJson =
        jsonDecode('${auditBadRes.stdout}') as Map<String, dynamic>;
    expect(auditBadJson['passed'], isFalse);
    final diffs = (auditBadJson['diffs'] as List<dynamic>)
        .cast<Map<String, dynamic>>();
    expect(diffs.length, equals(1));
    expect(diffs.first['path'], equals('pkg/rust_lib_s3nomi_app_bg.wasm'));
    expect('${diffs.first['reason']}', contains('served bytes mismatch'));
  });
}
