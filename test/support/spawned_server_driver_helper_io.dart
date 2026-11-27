import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';

Future<void> verifySpawnedServerFlushAndCleanup(S3NomiSession session) async {
  final dummySock = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final dummyPort = dummySock.port;
  await dummySock.close();
  final dummyRunDir = Directory(
    '${Directory.systemTemp.path}/s3nomi_srv_$dummyPort',
  )..createSync(recursive: true);
  File('${dummyRunDir.path}/s3nomi.db').writeAsStringSync('driver_db');
  final driverFlushReady = File(
    '${Directory.systemTemp.path}/s3nomi_driver_ready_$dummyPort.pid',
  );
  final driverFlushMarker = File(
    '${Directory.systemTemp.path}/s3nomi_driver_flush_$dummyPort.txt',
  );
  if (driverFlushReady.existsSync()) {
    driverFlushReady.deleteSync();
  }
  if (driverFlushMarker.existsSync()) {
    driverFlushMarker.deleteSync();
  }
  final driverFlushScript =
      File(
        '${Directory.systemTemp.path}/s3nomi_driver_flush_$dummyPort.sh',
      )..writeAsStringSync(
        '#!/bin/sh\n'
        'trap \'sleep 0.4 && printf "DRIVER_FJALL_FLUSHED" > "${driverFlushMarker.path}"; exit 0\' TERM\n'
        'sleep 60 &\n'
        'CHILD_PID=\$!\n'
        'echo \$CHILD_PID > "${driverFlushReady.path}"\n'
        'wait \$CHILD_PID # --db ${dummyRunDir.path}\n',
      );
  Process.runSync('chmod', ['+x', driverFlushScript.path]);
  final dummyProc = await Process.start(driverFlushScript.path, []);
  for (var i = 0; i < 100; i++) {
    if (driverFlushReady.existsSync() &&
        int.tryParse(driverFlushReady.readAsStringSync().trim()) != null) {
      break;
    }
    sleep(const Duration(milliseconds: 20));
  }
  expect(driverFlushReady.existsSync(), isTrue);
  driverFlushReady.deleteSync();
  expect(
    Process.runSync('kill', ['-0', '${dummyProc.pid}']).exitCode,
    equals(0),
  );
  session.setSpawnedServer(
    server: LocalServerInfo(
      pid: dummyProc.pid,
      port: dummyPort,
      endpoint: 'http://127.0.0.1:$dummyPort',
      tenant: 'driver-tenant',
      bucket: 'driver-bucket',
      accessKey: 'AK_DRV',
      secretKey: 'SK_DRV',
      isRunning: true,
      message: 'driver-spawned',
    ),
  );
  final swDriverStop = Stopwatch()..start();
  session.setSpawnedServer(server: null);
  swDriverStop.stop();
  await dummyProc.exitCode.timeout(const Duration(seconds: 1));
  if (driverFlushScript.existsSync()) {
    driverFlushScript.deleteSync();
  }
  expect(
    Process.runSync('kill', ['-0', '${dummyProc.pid}']).exitCode,
    isNot(equals(0)),
  );
  expect(swDriverStop.elapsedMilliseconds, greaterThanOrEqualTo(350));
  expect(swDriverStop.elapsedMilliseconds, lessThan(2500));
  expect(driverFlushMarker.existsSync(), isTrue);
  expect(driverFlushMarker.readAsStringSync(), equals('DRIVER_FJALL_FLUSHED'));
  driverFlushMarker.deleteSync();
  expect(dummyRunDir.existsSync(), isFalse);
  expect(session.getSpawnedServer(), isNull);
}
