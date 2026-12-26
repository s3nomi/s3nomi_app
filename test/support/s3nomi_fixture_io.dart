import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

class S3nomiCredentials {
  final String accessKey;
  final String secretKey;
  final String endpoint;
  final String bucket;
  final String tenant;

  const S3nomiCredentials({
    required this.accessKey,
    required this.secretKey,
    required this.endpoint,
    required this.bucket,
    required this.tenant,
  });
}

class S3nomiTestFixture {
  static const String fixtureAdminToken = 's3nomi-test-fixture-admin-token';
  static const String _fixtureAdminToken = fixtureAdminToken;

  final int port;
  final String tenant;
  final String bucket;
  String? metricsToken;
  late final Directory runDir;
  Process? _serverProcess;
  Process? _orderWatcherProcess;
  Process? _siteProcess;
  int? _sitePort;
  String? _ordersFilePath;
  S3nomiCredentials? _credentials;
  RandomAccessFile? _devnetLock;
  bool _sandboxPrepared = false;

  S3nomiCredentials get credentials => _credentials!;
  String get adminToken => _fixtureAdminToken;
  int? get sitePort => _sitePort;
  String? get siteOrigin =>
      _sitePort == null ? null : 'http://127.0.0.1:$_sitePort';
  String? get ordersFilePath => _ordersFilePath;
  String? get ordersResultsFilePath =>
      _ordersFilePath == null ? null : '$_ordersFilePath.results.jsonl';

  S3nomiTestFixture({
    required this.port,
    this.tenant = 'test-tenant',
    this.bucket = 'test-bucket',
    this.metricsToken,
  }) {
    runDir = Directory('${Directory.systemTemp.path}/s3nomi_fixture_$port');
  }

  static Future<int> findAvailablePort() async {
    final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = socket.port;
    await socket.close();
    return port;
  }

  static List<String> _resolveRepoBaseDirs({
    required String envVarName,
    required List<String> fallbackRelativeDirs,
  }) {
    final envDir = Platform.environment[envVarName]?.trim();
    if (envDir != null && envDir.isNotEmpty && Directory(envDir).existsSync()) {
      return <String>[Directory(envDir).absolute.path];
    }
    return fallbackRelativeDirs;
  }

  static String? resolveS3nomiDir() {
    for (final base in _resolveRepoBaseDirs(
      envVarName: 'S3NOMI_DIR',
      fallbackRelativeDirs: const <String>['../s3nomi', '../../s3nomi'],
    )) {
      if (Directory(base).existsSync()) {
        return Directory(base).absolute.path;
      }
    }
    return null;
  }

  static String? resolveS3nomiSiteDir() {
    for (final base in _resolveRepoBaseDirs(
      envVarName: 'S3NOMI_SITE_DIR',
      fallbackRelativeDirs: const <String>[
        '../s3nomi_site',
        '../../s3nomi_site',
      ],
    )) {
      if (Directory(base).existsSync()) {
        return Directory(base).absolute.path;
      }
    }
    return null;
  }

  static String? findAnvilBinary() {
    final explicit = Platform.environment['ANVIL_BIN']?.trim();
    if (explicit != null &&
        explicit.isNotEmpty &&
        File(explicit).existsSync()) {
      return File(explicit).absolute.path;
    }
    final anvilName = Platform.isWindows ? 'anvil.exe' : 'anvil';
    final s3nomiBaseDirs = _resolveRepoBaseDirs(
      envVarName: 'S3NOMI_DIR',
      fallbackRelativeDirs: const <String>['../s3nomi', '../../s3nomi'],
    );
    for (final base in s3nomiBaseDirs) {
      for (final rel in <String>[
        '$base/target/release/$anvilName',
        '$base/target/debug/$anvilName',
      ]) {
        if (File(rel).existsSync()) {
          return File(rel).absolute.path;
        }
      }
    }
    final envPath = Platform.environment['PATH'] ?? '';
    final sep = Platform.isWindows ? ';' : ':';
    for (final dir in envPath.split(sep)) {
      if (dir.trim().isEmpty) continue;
      final candidate = Platform.isWindows
          ? '$dir\\$anvilName'
          : '$dir/$anvilName';
      if (File(candidate).existsSync()) {
        return File(candidate).absolute.path;
      }
    }
    final home = Platform.environment['HOME'];
    if (home != null && File('$home/.foundry/bin/$anvilName').existsSync()) {
      return File('$home/.foundry/bin/$anvilName').absolute.path;
    }
    return null;
  }

  static String? findBinary(String name) {
    if (name == 'anvil') {
      return findAnvilBinary();
    }
    final isSite = name == 's3nomi_site' || name == 's3nomi-site';
    final candidateNames = <String>[
      name,
      if (name == 'onboard') 's3nomi-onboard',
      if (isSite) 's3nomi_site',
    ];
    for (final binName in candidateNames) {
      final envOverride = Platform
          .environment['${binName.toUpperCase().replaceAll('-', '_')}_BIN'];
      if (envOverride != null &&
          envOverride.isNotEmpty &&
          File(envOverride).existsSync()) {
        return File(envOverride).absolute.path;
      }
    }
    final baseDirs = isSite
        ? _resolveRepoBaseDirs(
            envVarName: 'S3NOMI_SITE_DIR',
            fallbackRelativeDirs: const <String>[
              '../s3nomi_site',
              '../../s3nomi_site',
            ],
          )
        : _resolveRepoBaseDirs(
            envVarName: 'S3NOMI_DIR',
            fallbackRelativeDirs: const <String>['../s3nomi', '../../s3nomi'],
          );
    final suffix = Platform.isWindows ? '.exe' : '';
    final paths = <String>[
      for (final base in baseDirs)
        for (final binName in candidateNames) ...[
          '$base/target/release/$binName$suffix',
          '$base/target/debug/$binName$suffix',
        ],
    ];
    for (final p in paths) {
      if (File(p).existsSync()) {
        return File(p).absolute.path;
      }
    }
    return null;
  }

  static bool hasAnvilBinary() => findAnvilBinary() != null;

  static String? get liveDaemonSkipReason {
    final requireLive = Platform.environment['S3NOMI_REQUIRE_LIVE_DAEMON'];
    if (requireLive == '1' || requireLive?.toLowerCase() == 'true') {
      return null;
    }
    if (findBinary('onboard') == null || findBinary('s3nomi') == null) {
      return 'Sibling ../s3nomi binaries (onboard/s3nomi) not present in standalone environment';
    }
    if (!hasAnvilBinary()) {
      return 'Foundry anvil binary not present in ANVIL_BIN, ../s3nomi/target/{release,debug}, PATH, or ~/.foundry/bin for s3nomi --devnet';
    }
    return null;
  }

  Future<List<int>> _collectDescendantPids(int rootPid) async {
    final descendants = <int>[];
    final queue = <int>[rootPid];
    final visited = <int>{rootPid};
    while (queue.isNotEmpty) {
      final parent = queue.removeAt(0);
      try {
        final res = await Process.run('pgrep', ['-P', '$parent']);
        if (res.exitCode == 0) {
          final lines = res.stdout.toString().split('\n');
          for (final line in lines) {
            final childPid = int.tryParse(line.trim());
            if (childPid != null && visited.add(childPid)) {
              descendants.add(childPid);
              queue.add(childPid);
            }
          }
        }
      } catch (_) {}
    }
    return descendants;
  }

  Future<void> _stopManagedProcess(
    Process proc, {
    Duration postStopDelay = Duration.zero,
  }) async {
    final pid = proc.pid;
    final descendants = await _collectDescendantPids(pid);
    proc.kill(ProcessSignal.sigterm);
    for (final childPid in descendants.reversed) {
      try {
        Process.killPid(childPid, ProcessSignal.sigterm);
      } catch (_) {}
    }
    try {
      await proc.exitCode.timeout(const Duration(seconds: 5));
    } catch (_) {
      try {
        await Process.run('pkill', ['-TERM', '-P', '$pid']);
      } catch (_) {}
      try {
        await proc.exitCode.timeout(const Duration(seconds: 2));
      } catch (_) {
        for (final childPid in descendants.reversed) {
          try {
            Process.killPid(childPid, ProcessSignal.sigkill);
          } catch (_) {}
        }
        try {
          await Process.run('pkill', ['-KILL', '-P', '$pid']);
        } catch (_) {}
        proc.kill(ProcessSignal.sigkill);
        try {
          await proc.exitCode.timeout(const Duration(seconds: 1));
        } catch (_) {}
      }
    }
    for (final childPid in descendants.reversed) {
      try {
        Process.killPid(childPid, ProcessSignal.sigkill);
      } catch (_) {}
    }
    try {
      await Process.run('pkill', ['-KILL', '-P', '$pid']);
    } catch (_) {}
    if (postStopDelay > Duration.zero) {
      await Future.delayed(postStopDelay);
    }
  }

  Future<void> _stopServerProcess() async {
    if (_serverProcess != null) {
      final proc = _serverProcess!;
      _serverProcess = null;
      await _stopManagedProcess(
        proc,
        postStopDelay: const Duration(milliseconds: 600),
      );
    }
  }

  Future<void> stopOrderWatcher() async {
    if (_orderWatcherProcess != null) {
      final proc = _orderWatcherProcess!;
      _orderWatcherProcess = null;
      await _stopManagedProcess(proc);
    }
  }

  Future<void> stopSite() async {
    _sitePort = null;
    if (_siteProcess != null) {
      final proc = _siteProcess!;
      _siteProcess = null;
      await _stopManagedProcess(proc);
    }
  }

  static const List<String> _kChildEnvAllowlist = <String>[
    'PATH',
    'HOME',
    'TMPDIR',
    'LANG',
    'LC_ALL',
    'RUST_LOG',
    'USER',
  ];

  static Map<String, String> _buildIsolatedEnv({
    Map<String, String> extra = const <String, String>{},
    String? pathPrefix,
  }) {
    final env = <String, String>{};
    for (final key in _kChildEnvAllowlist) {
      final value = Platform.environment[key];
      if (value != null && value.isNotEmpty) {
        env[key] = value;
      }
    }
    if (pathPrefix != null && pathPrefix.isNotEmpty) {
      final sep = Platform.isWindows ? ';' : ':';
      final currentPath = env['PATH'] ?? '';
      env['PATH'] = currentPath.isEmpty
          ? pathPrefix
          : '$pathPrefix$sep$currentPath';
    }
    env.addAll(extra);
    return env;
  }

  Future<void> _spawnServerAndWaitForHealth(
    String s3nomiBin,
    String dbPath,
    String spoolPath,
    File logFile, {
    bool appendLog = false,
  }) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 2);
    var isHealthy = false;
    final redirectOp = appendLog ? '>>' : '>';

    final anvilBin = findAnvilBinary();
    final serverEnv = _buildIsolatedEnv(
      pathPrefix: anvilBin != null ? File(anvilBin).parent.path : null,
      extra: const <String, String>{
        'S3NOMI_ADMIN_TOKEN': _fixtureAdminToken,
        'S3NOMI_DEVNET_ALLOW_IMMEDIATE_SHARES': '1',
      },
    );

    for (var attempt = 1; attempt <= 3 && !isHealthy; attempt++) {
      var exitedEarly = false;
      _serverProcess = await Process.start('bash', [
        '-c',
        'log="\$1"; bin="\$2"; shift 2; exec "\$bin" "\$@" $redirectOp "\$log" 2>&1',
        '_',
        logFile.path,
        s3nomiBin,
        '--bind',
        '127.0.0.1:$port',
        '--db',
        dbPath,
        '--spool-dir',
        spoolPath,
        '--max-spool-gb',
        '20',
        '--upload-workers',
        '2',
        '--download-workers',
        '4',
        '--commit-batch-size',
        '5',
        '--commit-window-ms',
        '100',
        '--devnet',
        if (metricsToken != null && metricsToken!.isNotEmpty) ...[
          '--metrics-token',
          metricsToken!,
        ],
        '--log-level',
        's3nomi=debug,ant_core=info,s3s=info,warn',
      ], environment: serverEnv);
      unawaited(
        _serverProcess!.exitCode.then((_) {
          exitedEarly = true;
        }),
      );

      final start = DateTime.now();
      while (DateTime.now().difference(start).inSeconds < 90 && !exitedEarly) {
        try {
          final req = await client.getUrl(
            Uri.parse('http://127.0.0.1:$port/metrics'),
          );
          if (metricsToken != null && metricsToken!.isNotEmpty) {
            req.headers.set('Authorization', 'Bearer $metricsToken');
          }
          final resp = await req.close();
          if (resp.statusCode == 200) {
            final body = await resp.transform(utf8.decoder).join();
            if (body.contains('s3nomi_spool_max_bytes')) {
              isHealthy = true;
              break;
            }
          }
        } catch (_) {
          // Retry
        }
        await Future.delayed(const Duration(milliseconds: 300));
      }

      if (!isHealthy && attempt < 3) {
        await _stopServerProcess();
      }
    }
    client.close();

    if (!isHealthy) {
      final errLog = logFile.existsSync()
          ? logFile.readAsStringSync()
          : 'no log';
      await stop();
      throw StateError(
        's3nomi failed health check on port $port within 90s. Log:\n$errLog',
      );
    }

    // Allow Autonomi devnet P2P nodes to stabilize peer tables
    await Future.delayed(const Duration(seconds: 8));
  }

  /// Triggers `GET /_s3nomi/admin/vacant` so `s3nomi`'s `BatchCoordinator` immediately
  /// flushes sub-4-MiB `Waiting` spool items instead of waiting for the 15-minute
  /// `DEFAULT_SMALL_BATCH_DWELL_MS` trickle dwell window.
  Future<void> triggerImmediateBatchFlush() async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 2);
    try {
      final req = await client.getUrl(
        Uri.parse('http://127.0.0.1:$port/_s3nomi/admin/vacant'),
      );
      req.headers.set('Authorization', 'Bearer $_fixtureAdminToken');
      final resp = await req.close();
      await resp.drain<void>();
    } catch (_) {
      // Best-effort flush trigger; polling retries on subsequent iterations.
    } finally {
      client.close();
    }
  }

  Future<S3nomiCredentials> onboardTenant(
    String tenantName,
    String bucketName, {
    int quotaGb = 10,
    String? metricsToken,
  }) async {
    if (metricsToken != null) {
      this.metricsToken = metricsToken.isEmpty ? null : metricsToken;
    }
    final onboardBin = findBinary('onboard');
    if (onboardBin == null) {
      throw StateError('onboard binary not found');
    }
    final wasRunning = _serverProcess != null;
    final s3nomiBin = wasRunning ? findBinary('s3nomi') : null;
    if (wasRunning && s3nomiBin == null) {
      throw StateError('s3nomi binary not found');
    }

    if (!wasRunning && !_sandboxPrepared) {
      await _acquireDevnetLock();
      if (runDir.existsSync()) {
        runDir.deleteSync(recursive: true);
      }
      runDir.createSync(recursive: true);
      _sandboxPrepared = true;
    } else if (!runDir.existsSync()) {
      runDir.createSync(recursive: true);
    }
    final spoolDir = Directory('${runDir.path}/spool');
    if (!spoolDir.existsSync()) {
      spoolDir.createSync(recursive: true);
    }
    final dbPath = '${runDir.path}/s3nomi.db';
    final logFile = File('${runDir.path}/server.log');

    if (wasRunning) {
      await _stopServerProcess();
    }

    try {
      final res = await Process.run(onboardBin, [
        '--db',
        dbPath,
        '--tenant',
        tenantName,
        '--bucket',
        bucketName,
        '--quota-gb',
        '$quotaGb',
      ], environment: _buildIsolatedEnv());
      if (res.exitCode != 0) {
        throw StateError('Onboard failed: ${res.stderr}');
      }
      final stdoutStr = res.stdout.toString();
      final accessKeyMatch = RegExp(r'Access Key ID\s*:\s*([A-Za-z0-9]+)')
          .firstMatch(stdoutStr);
      final secretKeyMatch = RegExp(r'Secret Key\s*:\s*([A-Za-z0-9+/=]+)')
          .firstMatch(stdoutStr);

      if (accessKeyMatch == null || secretKeyMatch == null) {
        throw StateError('Failed to parse onboard credentials:\n$stdoutStr');
      }

      final creds = S3nomiCredentials(
        accessKey: accessKeyMatch.group(1)!,
        secretKey: secretKeyMatch.group(1)!,
        endpoint: 'http://127.0.0.1:$port',
        bucket: bucketName,
        tenant: tenantName,
      );

      if (wasRunning) {
        await _spawnServerAndWaitForHealth(
          s3nomiBin!,
          dbPath,
          spoolDir.path,
          logFile,
          appendLog: true,
        );
      }

      return creds;
    } catch (e) {
      if (wasRunning && _serverProcess == null && s3nomiBin != null) {
        try {
          await _spawnServerAndWaitForHealth(
            s3nomiBin,
            dbPath,
            spoolDir.path,
            logFile,
            appendLog: true,
          );
        } catch (_) {}
      } else if (!wasRunning) {
        await stop();
      }
      rethrow;
    }
  }

  Future<void> _acquireDevnetLock() async {
    if (_devnetLock != null) return;
    final lockFile = File(
      '${Directory.systemTemp.path}/s3nomi_fixture_devnet.lock',
    );
    if (!lockFile.existsSync()) {
      lockFile.createSync(recursive: true);
    }
    final raf = await lockFile.open(mode: FileMode.append);
    while (true) {
      try {
        await raf.lock(FileLock.exclusive);
        _devnetLock = raf;
        return;
      } catch (_) {
        await Future.delayed(const Duration(milliseconds: 250));
      }
    }
  }

  Future<void> _releaseDevnetLock() async {
    final lock = _devnetLock;
    _devnetLock = null;
    if (lock != null) {
      try {
        await lock.unlock();
      } catch (_) {}
      try {
        await lock.close();
      } catch (_) {}
    }
  }

  Future<void> start() async {
    try {
      final onboardBin = findBinary('onboard');
      final s3nomiBin = findBinary('s3nomi');

      if (onboardBin == null || s3nomiBin == null) {
        throw StateError(
          's3nomi or onboard binary not found. Build them in ../s3nomi first.',
        );
      }

      if (!_sandboxPrepared) {
        await _acquireDevnetLock();

        if (runDir.existsSync()) {
          runDir.deleteSync(recursive: true);
        }
        runDir.createSync(recursive: true);
        _sandboxPrepared = true;
      }

      final spoolDir = Directory('${runDir.path}/spool');
      if (!spoolDir.existsSync()) {
        spoolDir.createSync(recursive: true);
      }
      final dbPath = '${runDir.path}/s3nomi.db';

      // 1. Onboard tenant with the primary bucket once (modern onboard rejects duplicate tenant creation).
      final onboardRes = await Process.run(onboardBin, [
        '--db',
        dbPath,
        '--tenant',
        tenant,
        '--bucket',
        bucket,
        '--quota-gb',
        '10',
      ], environment: _buildIsolatedEnv());

      if (onboardRes.exitCode != 0) {
        throw StateError('Onboard failed: ${onboardRes.stderr}');
      }

      final stdoutStr = onboardRes.stdout.toString();
      final accessKeyMatch = RegExp(r'Access Key ID\s*:\s*([A-Za-z0-9]+)')
          .firstMatch(stdoutStr);
      final secretKeyMatch = RegExp(r'Secret Key\s*:\s*([A-Za-z0-9+/=]+)')
          .firstMatch(stdoutStr);

      if (accessKeyMatch == null || secretKeyMatch == null) {
        throw StateError('Failed to parse onboard credentials:\n$stdoutStr');
      }

      _credentials = S3nomiCredentials(
        accessKey: accessKeyMatch.group(1)!,
        secretKey: secretKeyMatch.group(1)!,
        endpoint: 'http://127.0.0.1:$port',
        bucket: bucket,
        tenant: tenant,
      );

      // 2. Launch s3nomi daemon with OS-level file redirection to eliminate pipe deadlocks
      //    (retry up to 3 times if LocalDevnet::start encounters a transient UDP port bind collision)
      final logFile = File('${runDir.path}/server.log');
      await _spawnServerAndWaitForHealth(
        s3nomiBin,
        dbPath,
        spoolDir.path,
        logFile,
        appendLog: false,
      );

      // 3. Provision the dotted secondary bucket 'b.test' via S3 CreateBucket when distinct from primary.
      if (bucket != 'b.test') {
        await _createSecondaryBucketSigV4(_credentials!, 'b.test');
      }
    } catch (_) {
      await stop();
      rethrow;
    }
  }

  Future<void> _createSecondaryBucketSigV4(
    S3nomiCredentials creds,
    String bucketName,
  ) async {
    final uri = Uri.parse('${creds.endpoint}/$bucketName');
    final now = DateTime.now().toUtc();
    String two(int n) => n.toString().padLeft(2, '0');
    final dateStamp =
        '${now.year.toString().padLeft(4, '0')}${two(now.month)}${two(now.day)}';
    final amzDate =
        '${dateStamp}T${two(now.hour)}${two(now.minute)}${two(now.second)}Z';
    const region = 'us-east-1';
    const service = 's3';
    final payloadHash = sha256.convert(const <int>[]).toString();
    final invocationId = 'fixture-create-${now.microsecondsSinceEpoch}';
    final hostHeader = '${uri.host}:${uri.port}';
    final headers = <String, String>{
      'amz-sdk-invocation-id': invocationId,
      'host': hostHeader,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
    };
    final sortedNames = headers.keys.toList()..sort();
    final signedHeaders = sortedNames.join(';');
    final canonicalHeaders = sortedNames
        .map((k) => '$k:${headers[k]!}\n')
        .join();
    final canonicalRequest =
        'PUT\n/$bucketName\n\n$canonicalHeaders\n$signedHeaders\n$payloadHash';
    final scope = '$dateStamp/$region/$service/aws4_request';
    final stringToSign =
        'AWS4-HMAC-SHA256\n$amzDate\n$scope\n'
        '${sha256.convert(utf8.encode(canonicalRequest))}';
    final kDate = Hmac(
      sha256,
      utf8.encode('AWS4${creds.secretKey}'),
    ).convert(utf8.encode(dateStamp)).bytes;
    final kRegion = Hmac(sha256, kDate).convert(utf8.encode(region)).bytes;
    final kService = Hmac(sha256, kRegion).convert(utf8.encode(service)).bytes;
    final kSigning = Hmac(
      sha256,
      kService,
    ).convert(utf8.encode('aws4_request')).bytes;
    final signature = Hmac(
      sha256,
      kSigning,
    ).convert(utf8.encode(stringToSign)).toString().toLowerCase();

    final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
    try {
      final req = await client.putUrl(uri);
      req.headers.set('amz-sdk-invocation-id', invocationId);
      req.headers.set('x-amz-content-sha256', payloadHash);
      req.headers.set('x-amz-date', amzDate);
      req.headers.set(
        'authorization',
        'AWS4-HMAC-SHA256 Credential=${creds.accessKey}/$scope, '
            'SignedHeaders=$signedHeaders, Signature=$signature',
      );
      final resp = await req.close();
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode != 200 && resp.statusCode != 409) {
        throw StateError(
          'CreateBucket $bucketName failed (${resp.statusCode}): $body',
        );
      }
    } finally {
      client.close(force: true);
    }
  }

  /// Starts `onboard --watch-orders <orders.jsonl>` pointing at this fixture's
  /// loopback `s3nomi` admin endpoint and devnet blind-index defaults.
  Future<String> startOrderWatcher({String? ordersPath}) async {
    final onboardBin = findBinary('onboard');
    if (onboardBin == null) {
      throw StateError('onboard binary not found for --watch-orders');
    }
    if (!runDir.existsSync()) {
      runDir.createSync(recursive: true);
    }
    final resolvedOrders = (ordersPath != null && ordersPath.trim().isNotEmpty)
        ? File(ordersPath.trim()).absolute.path
        : '${runDir.path}/orders.jsonl';
    final ordersFile = File(resolvedOrders);
    ordersFile.parent.createSync(recursive: true);
    if (!ordersFile.existsSync()) {
      ordersFile.createSync(recursive: true);
    }
    await stopOrderWatcher();
    _ordersFilePath = resolvedOrders;
    final watcherLog = File('${runDir.path}/onboard_watcher.log');
    final endpoint = 'http://127.0.0.1:$port';
    var exitedEarly = false;
    final proc = await Process.start(
      'bash',
      [
        '-c',
        'log="\$1"; bin="\$2"; shift 2; exec "\$bin" "\$@" > "\$log" 2>&1',
        '_',
        watcherLog.path,
        onboardBin,
        '--watch-orders',
        resolvedOrders,
        '--admin-url',
        endpoint,
        '--endpoint-url',
        endpoint,
        '--devnet',
      ],
      environment: _buildIsolatedEnv(
        extra: const <String, String>{'S3NOMI_ADMIN_TOKEN': _fixtureAdminToken},
      ),
    );
    _orderWatcherProcess = proc;
    unawaited(
      proc.exitCode.then((_) {
        exitedEarly = true;
      }),
    );
    await Future<void>.delayed(const Duration(milliseconds: 250));
    if (exitedEarly) {
      final errLog = watcherLog.existsSync()
          ? watcherLog.readAsStringSync()
          : 'no log';
      await stopOrderWatcher();
      throw StateError('onboard --watch-orders exited early. Log:\n$errLog');
    }
    return resolvedOrders;
  }

  /// Starts `s3nomi_site` on an ephemeral loopback port wired to the same
  /// `orders.jsonl` queue and loopback `s3nomi` admin endpoint as this fixture.
  Future<String> startSite({
    String? ordersPath,
    int? sitePort,
    String? siteWorkDir,
  }) async {
    final siteBin = findBinary('s3nomi_site');
    if (siteBin == null) {
      throw StateError(
        's3nomi_site binary not found. Build ../s3nomi_site or set S3NOMI_SITE_BIN.',
      );
    }
    if (!runDir.existsSync()) {
      runDir.createSync(recursive: true);
    }
    final resolvedOrders = (ordersPath != null && ordersPath.trim().isNotEmpty)
        ? File(ordersPath.trim()).absolute.path
        : (_ordersFilePath ?? '${runDir.path}/orders.jsonl');
    final ordersFile = File(resolvedOrders);
    ordersFile.parent.createSync(recursive: true);
    if (!ordersFile.existsSync()) {
      ordersFile.createSync(recursive: true);
    }
    _ordersFilePath = resolvedOrders;
    final resolvedSitePort = sitePort ?? await findAvailablePort();
    final origin = 'http://127.0.0.1:$resolvedSitePort';
    final resolvedSiteWorkDir =
        (siteWorkDir != null && Directory(siteWorkDir).existsSync())
        ? Directory(siteWorkDir).absolute.path
        : (resolveS3nomiSiteDir() ?? runDir.path);
    await stopSite();
    final siteLog = File('${runDir.path}/s3nomi_site.log');
    var exitedEarly = false;
    final proc = await Process.start(
      'bash',
      [
        '-c',
        'log="\$1"; bin="\$2"; shift 2; exec "\$bin" "\$@" > "\$log" 2>&1',
        '_',
        siteLog.path,
        siteBin,
      ],
      workingDirectory: resolvedSiteWorkDir,
      environment: _buildIsolatedEnv(
        extra: <String, String>{
          'LEPTOS_SITE_ADDR': '127.0.0.1:$resolvedSitePort',
          'SITE_URL': origin,
          'S3NOMI_DEVNET': 'true',
          'ORDERS_FILE': resolvedOrders,
          'S3NOMI_ADMIN_URL': 'http://127.0.0.1:$port',
          'S3NOMI_ADMIN_TOKEN': _fixtureAdminToken,
          if (metricsToken != null && metricsToken!.isNotEmpty)
            'S3NOMI_METRICS_TOKEN': metricsToken!,
          'S3NOMI_PUBLIC_ENDPOINT': 'http://127.0.0.1:$port',
          'S3NOMI_ALLOW_DEV': '1',
          'LEPTOS_ENV': 'DEV',
        },
      ),
    );
    _siteProcess = proc;
    _sitePort = resolvedSitePort;
    unawaited(
      proc.exitCode.then((_) {
        exitedEarly = true;
      }),
    );

    final httpClient = HttpClient()
      ..connectionTimeout = const Duration(seconds: 2);
    try {
      var healthy = false;
      final deadline = DateTime.now().add(const Duration(seconds: 10));
      while (DateTime.now().isBefore(deadline) && !exitedEarly) {
        try {
          final req = await httpClient.getUrl(Uri.parse('$origin/healthz'));
          final resp = await req.close();
          await resp.drain<void>();
          if (resp.statusCode == 200) {
            healthy = true;
            break;
          }
        } catch (_) {}
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }
      if (!healthy) {
        final errLog = siteLog.existsSync()
            ? siteLog.readAsStringSync()
            : 'no log';
        await stopSite();
        throw StateError(
          's3nomi_site failed /healthz check on $origin within 10s. Log:\n$errLog',
        );
      }
      return origin;
    } finally {
      httpClient.close(force: true);
    }
  }

  /// Starts the managed tri-process loopback stack (`s3nomi`,
  /// `onboard --watch-orders`, and `s3nomi_site`) sharing one `orders.jsonl`
  /// queue and admin bearer token, tearing down all children on failure.
  Future<String> startTriProcessStack({
    String? ordersPath,
    int? sitePort,
    String? siteWorkDir,
  }) async {
    try {
      await start();
      final resolvedOrders = await startOrderWatcher(ordersPath: ordersPath);
      return await startSite(
        ordersPath: resolvedOrders,
        sitePort: sitePort,
        siteWorkDir: siteWorkDir,
      );
    } catch (_) {
      await stop();
      rethrow;
    }
  }

  Future<void> stop() async {
    try {
      if (runDir.existsSync()) {
        final log = File('${runDir.path}/server.log');
        if (log.existsSync()) {
          try {
            log.copySync('${Directory.systemTemp.path}/s3nomi_last_test.log');
          } catch (_) {}
          final lines = log.readAsLinesSync();
          final relevant = lines
              .where(
                (l) =>
                    !l.contains('saorsa_transport') &&
                        !l.contains('saorsa_core') ||
                    l.contains('ERROR') ||
                    l.contains('WARN') ||
                    l.contains('s3nomi') ||
                    l.contains('PutObject') ||
                    l.contains('Upload') ||
                    l.contains('batch'),
              )
              .toList();
          final tail = relevant.length > 100
              ? relevant.sublist(relevant.length - 100)
              : relevant;
          // ignore: avoid_print
          print(
            '=== S3NOMI FILTERED LOG (COUNT: ${tail.length}) ===\n${tail.join('\n')}\n=== END SERVER LOG ===',
          );
        }
      }
      await stopSite();
      await stopOrderWatcher();
      await _stopServerProcess();
      if (runDir.existsSync()) {
        try {
          runDir.deleteSync(recursive: true);
        } catch (_) {}
      }
    } finally {
      _ordersFilePath = null;
      _sandboxPrepared = false;
      await _releaseDevnetLock();
    }
  }
}
