import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';

class MockS3TimeoutServer {
  final int port;

  const MockS3TimeoutServer({required this.port});

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3TimeoutServer> start() async {
    try {
      validateEndpoint(endpoint: 'wasm-ctl://timeout/on');
    } catch (_) {}
    return const MockS3TimeoutServer(port: 39200);
  }

  void setMode({required bool timeout}) {
    try {
      validateEndpoint(
        endpoint: timeout ? 'wasm-ctl://timeout/on' : 'wasm-ctl://timeout/off',
      );
    } catch (_) {}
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
