import 'dart:async';
import 'dart:convert';
import 'dart:io';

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
  static const String _fixtureAdminToken = 's3nomi-test-fixture-admin-token';

  final int port;
  final String tenant;
  final String bucket;
  String? metricsToken;
  late final Directory runDir;
  Process? _serverProcess;
  S3nomiCredentials? _credentials;
  RandomAccessFile? _devnetLock;
  bool _sandboxPrepared = false;

  S3nomiCredentials get credentials => _credentials!;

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

  static String? findBinary(String name) {
    final candidateNames = <String>[
      name,
      if (name == 'onboard') 's3nomi-onboard',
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
    final s3nomiDir = Platform.environment['S3NOMI_DIR']?.trim();
    final baseDirs = (s3nomiDir != null && s3nomiDir.isNotEmpty)
        ? <String>[s3nomiDir]
        : const <String>['../s3nomi', '../../s3nomi'];
    final paths = <String>[
      for (final base in baseDirs)
        for (final binName in candidateNames) ...[
          '$base/target/release/$binName',
          '$base/target/debug/$binName',
        ],
    ];
    for (final p in paths) {
      if (File(p).existsSync()) {
        return File(p).absolute.path;
      }
    }
    return null;
  }

  static bool hasAnvilBinary() {
    final envPath = Platform.environment['PATH'] ?? '';
    final sep = Platform.isWindows ? ';' : ':';
    for (final dir in envPath.split(sep)) {
      if (dir.trim().isEmpty) continue;
      final candidate = Platform.isWindows ? '$dir\\anvil.exe' : '$dir/anvil';
      if (File(candidate).existsSync()) {
        return true;
      }
    }
    final home = Platform.environment['HOME'];
    if (home != null && File('$home/.foundry/bin/anvil').existsSync()) {
      return true;
    }
    return false;
  }

  static String? get liveDaemonSkipReason {
    final requireLive = Platform.environment['S3NOMI_REQUIRE_LIVE_DAEMON'];
    if (requireLive == '1' || requireLive?.toLowerCase() == 'true') {
      return null;
    }
    if (findBinary('onboard') == null || findBinary('s3nomi') == null) {
      return 'Sibling ../s3nomi release binaries (onboard/s3nomi) not present in standalone environment';
    }
    if (!hasAnvilBinary()) {
      return 'Foundry anvil binary not present in PATH for s3nomi --devnet';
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

  Future<void> _stopServerProcess() async {
    if (_serverProcess != null) {
      final proc = _serverProcess!;
      _serverProcess = null;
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
      await Future.delayed(const Duration(milliseconds: 600));
    }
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

    for (var attempt = 1; attempt <= 3 && !isHealthy; attempt++) {
      var exitedEarly = false;
      _serverProcess = await Process.start(
        'bash',
        [
          '-c',
          'exec "\$0" "\$@" $redirectOp "${logFile.path}" 2>&1',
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
        ],
        environment: const <String, String>{
          'S3NOMI_ADMIN_TOKEN': _fixtureAdminToken,
          'S3NOMI_DEVNET_ALLOW_IMMEDIATE_SHARES': '1',
        },
      );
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
      ]);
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

      // 1. Onboard tenant (including a dotted s3nomi bucket 'b.test' and the primary bucket)
      final onboardSecondaryRes = await Process.run(onboardBin, [
        '--db',
        dbPath,
        '--tenant',
        tenant,
        '--bucket',
        'b.test',
        '--quota-gb',
        '10',
      ]);
      if (onboardSecondaryRes.exitCode != 0) {
        throw StateError(
          'Onboard b.test failed: ${onboardSecondaryRes.stderr}',
        );
      }

      final onboardRes = await Process.run(onboardBin, [
        '--db',
        dbPath,
        '--tenant',
        tenant,
        '--bucket',
        bucket,
        '--quota-gb',
        '10',
      ]);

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
      await _stopServerProcess();
      if (runDir.existsSync()) {
        try {
          runDir.deleteSync(recursive: true);
        } catch (_) {}
      }
    } finally {
      _sandboxPrepared = false;
      await _releaseDevnetLock();
    }
  }
}
