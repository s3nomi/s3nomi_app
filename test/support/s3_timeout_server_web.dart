import 'package:s3nomi_app/src/utils/platform_io.dart';

import 'web_test_control_client.dart';

class MockS3TimeoutServer {
  final int port;

  const MockS3TimeoutServer({required this.port});

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3TimeoutServer> start() async {
    const port = 39200;
    await WebTestControlClient.waitForPortReady(port);
    WebTestControlClient.sendPortCommand(port, 'mode', const <String, Object?>{
      'timeout': true,
    });
    return const MockS3TimeoutServer(port: port);
  }

  void setMode({required bool timeout}) {
    WebTestControlClient.sendPortCommand(port, 'mode', <String, Object?>{
      'timeout': timeout,
    });
  }

  Future<void> stop() async {
    setMode(timeout: true);
  }

  static String prepareNoStdHttpDir() {
    const dirPath = '/tmp/no-std-http';
    createLocalDirectorySync(dirPath);
    createLocalDirectorySync('$dirPath/src');
    writeLocalFileStringSync(
      '$dirPath/Cargo.toml',
      '[package]\nname = "no-std-http"\nversion = "0.1.0"\n',
    );
    writeLocalFileStringSync('$dirPath/Cargo.lock', '# Lockfile\n');
    writeLocalFileStringSync('$dirPath/src/lib.rs', '//! no-std-http core\n');
    return dirPath;
  }
}
