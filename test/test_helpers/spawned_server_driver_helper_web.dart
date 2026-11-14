import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';

Future<void> verifySpawnedServerFlushAndCleanup(S3NomiSession session) async {
  session.setSpawnedServer(
    server: const LocalServerInfo(
      pid: 12345,
      port: 39400,
      endpoint: 'http://127.0.0.1:39400',
      tenant: 'driver-tenant',
      bucket: 'driver-bucket',
      accessKey: 'AK_DRV',
      secretKey: 'SK_DRV',
      isRunning: true,
      message: 'driver-spawned',
    ),
  );
  expect(session.getSpawnedServer()?.port, equals(39400));
  session.setSpawnedServer(server: null);
  expect(session.getSpawnedServer(), isNull);
}
