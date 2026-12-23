import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';

import 'support/s3nomi_fixture.dart';
import 'support/test_rust_lib.dart';

void main() {
  setUpAll(() async {
    await initTestRustLib();
  });

  group('Local s3nomi Daemon Lifecycle & Signal Grace Period Tests', () {
    test(
      'setSpawnedServer stops previously tracked server on PID or port change without leaving orphans',
      tags: const ['process-signal'],
      () async {
        final port1 = await S3nomiTestFixture.findAvailablePort();
        final port2 = await S3nomiTestFixture.findAvailablePort();

        final dir1 = Directory('${Directory.systemTemp.path}/s3nomi_srv_$port1')
          ..createSync(recursive: true);
        final dir2 = Directory('${Directory.systemTemp.path}/s3nomi_srv_$port2')
          ..createSync(recursive: true);
        File('${dir1.path}/s3nomi.db').writeAsStringSync('db1');
        File('${dir2.path}/s3nomi.db').writeAsStringSync('db2');

        final spawnedProcesses = <Process>[];
        addTearDown(() {
          for (final p in spawnedProcesses) {
            p.kill(ProcessSignal.sigkill);
          }
          if (dir1.existsSync()) dir1.deleteSync(recursive: true);
          if (dir2.existsSync()) dir2.deleteSync(recursive: true);
        });

        Future<int> spawnDummyDaemon(String tagPath) async {
          final proc = await Process.start('sh', [
            '-c',
            'sleep 60 # --db $tagPath',
          ]);
          spawnedProcesses.add(proc);
          return proc.pid;
        }

        bool isPidAlive(int pid) {
          final res = Process.runSync('kill', ['-0', '$pid']);
          return res.exitCode == 0;
        }

        final pid1 = await spawnDummyDaemon(dir1.path);
        expect(isPidAlive(pid1), isTrue);

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);
        final info1 = LocalServerInfo(
          pid: pid1,
          port: port1,
          endpoint: 'http://127.0.0.1:$port1',
          tenant: 't1',
          bucket: 'b1',
          accessKey: 'ak1',
          secretKey: 'sk1',
          isRunning: true,
          message: 'srv1',
        );
        session.setSpawnedServer(server: info1);
        expect(session.getSpawnedServer(), equals(info1));
        expect(isPidAlive(pid1), isTrue);

        session.setSpawnedServer(server: info1);
        expect(isPidAlive(pid1), isTrue);
        expect(dir1.existsSync(), isTrue);

        final pid2 = await spawnDummyDaemon(dir1.path);
        expect(isPidAlive(pid2), isTrue);
        final info1Respawned = LocalServerInfo(
          pid: pid2,
          port: port1,
          endpoint: 'http://127.0.0.1:$port1',
          tenant: 't1',
          bucket: 'b1',
          accessKey: 'ak1',
          secretKey: 'sk1',
          isRunning: true,
          message: 'srv1-respawned',
        );
        session.setSpawnedServer(server: info1Respawned);
        expect(isPidAlive(pid1), isFalse);
        expect(isPidAlive(pid2), isTrue);
        expect(dir1.existsSync(), isTrue);

        final pid3 = await spawnDummyDaemon(dir2.path);
        expect(isPidAlive(pid3), isTrue);
        final info2 = LocalServerInfo(
          pid: pid3,
          port: port2,
          endpoint: 'http://127.0.0.1:$port2',
          tenant: 't2',
          bucket: 'b2',
          accessKey: 'ak2',
          secretKey: 'sk2',
          isRunning: true,
          message: 'srv2',
        );
        session.setSpawnedServer(server: info2);
        expect(isPidAlive(pid2), isFalse);
        expect(dir1.existsSync(), isFalse);
        expect(isPidAlive(pid3), isTrue);
        expect(dir2.existsSync(), isTrue);

        session.setSpawnedServer(server: null);
        expect(isPidAlive(pid3), isFalse);
        expect(dir2.existsSync(), isFalse);
        expect(session.getSpawnedServer(), isNull);
      },
    );

    test(
      'stopLocalS3NomiGateway polls kill -0 every 50ms up to 3s grace period before SIGKILL',
      tags: const ['process-signal'],
      () async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_stop_grace_test_',
        );
        final spawnedProcesses = <Process>[];
        addTearDown(() {
          for (final p in spawnedProcesses) {
            p.kill(ProcessSignal.sigkill);
          }
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        bool isPidAlive(int pid) {
          final res = Process.runSync('kill', ['-0', '$pid']);
          return res.exitCode == 0;
        }

        final flushReadyFile = File('${tempDir.path}/fjall_flush_ready.pid');
        final flushMarker = File('${tempDir.path}/fjall_flush_marker.txt');
        final flushScript = File('${tempDir.path}/graceful_flush_daemon.sh')
          ..writeAsStringSync(
            '#!/bin/sh\n'
            'trap \'sleep 0.4 && printf "FJALL_JOURNAL_AND_SPOOL_FLUSHED" > "${flushMarker.path}"; exit 0\' TERM\n'
            'sleep 60 &\n'
            'CHILD_PID=\$!\n'
            'echo \$CHILD_PID > "${flushReadyFile.path}"\n'
            'wait \$CHILD_PID\n',
          );
        Process.runSync('chmod', ['+x', flushScript.path]);

        final flushProc = await Process.start(flushScript.path, []);
        spawnedProcesses.add(flushProc);
        for (var i = 0; i < 50; i++) {
          if (flushReadyFile.existsSync() &&
              int.tryParse(flushReadyFile.readAsStringSync().trim()) != null) {
            break;
          }
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect(isPidAlive(flushProc.pid), isTrue);

        final swFlush = Stopwatch()..start();
        final stoppedGracefully = stopLocalS3NomiGateway(pid: flushProc.pid);
        swFlush.stop();
        await flushProc.exitCode.timeout(const Duration(seconds: 1));

        expect(stoppedGracefully, isTrue);
        expect(isPidAlive(flushProc.pid), isFalse);
        expect(swFlush.elapsedMilliseconds, greaterThanOrEqualTo(350));
        expect(swFlush.elapsedMilliseconds, lessThan(2500));
        expect(flushMarker.existsSync(), isTrue);
        expect(
          flushMarker.readAsStringSync(),
          equals('FJALL_JOURNAL_AND_SPOOL_FLUSHED'),
        );

        final childPidFile = File('${tempDir.path}/stubborn_child.pid');
        final stubbornScript = File('${tempDir.path}/stubborn_daemon.sh')
          ..writeAsStringSync(
            '#!/bin/sh\n'
            'trap \'\' TERM\n'
            'sh -c "trap \'\' TERM; sleep 60" &\n'
            'echo \$! > "${childPidFile.path}"\n'
            'while :; do sleep 1; done\n',
          );
        Process.runSync('chmod', ['+x', stubbornScript.path]);

        final stubbornProc = await Process.start(stubbornScript.path, []);
        spawnedProcesses.add(stubbornProc);
        for (var i = 0; i < 50; i++) {
          if (childPidFile.existsSync() &&
              int.tryParse(childPidFile.readAsStringSync().trim()) != null) {
            break;
          }
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        final stubbornChildPid = int.parse(
          childPidFile.readAsStringSync().trim(),
        );
        expect(isPidAlive(stubbornProc.pid), isTrue);
        expect(isPidAlive(stubbornChildPid), isTrue);

        final swKill = Stopwatch()..start();
        final stoppedForced = stopLocalS3NomiGateway(pid: stubbornProc.pid);
        swKill.stop();
        await stubbornProc.exitCode.timeout(const Duration(seconds: 1));

        expect(stoppedForced, isTrue);
        expect(swKill.elapsedMilliseconds, greaterThanOrEqualTo(3000));
        expect(isPidAlive(stubbornProc.pid), isFalse);
        expect(isPidAlive(stubbornChildPid), isFalse);
      },
    );
  });
}
