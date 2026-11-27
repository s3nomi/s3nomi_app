import 'dart:io';

import 's3_mock_server_io.dart';

/// Thin `RequestTimeout` preset wrapper over [MockS3Server] (`S3MockEngine`).
class MockS3TimeoutServer {
  static final List<Directory> _ephemeralTempRoots = <Directory>[];

  final MockS3Server _server;

  const MockS3TimeoutServer._(this._server);

  int get port => _server.port;
  String get endpoint => _server.endpoint;

  static Future<MockS3TimeoutServer> start() async {
    final server = await MockS3Server.start(
      defaultPassphrase: '',
      initialPersistentBuckets: const <String>{'driver-bucket'},
      verifySigV4: false,
      syncCommitTimeoutMode: true,
      timeoutPresetServer: true,
    );
    return MockS3TimeoutServer._(server);
  }

  void setMode({required bool timeout}) {
    _server.setSyncCommitTimeoutMode(timeout: timeout);
  }

  Future<void> stop() async {
    await _server.stop();
    while (_ephemeralTempRoots.isNotEmpty) {
      final root = _ephemeralTempRoots.removeLast();
      try {
        if (root.existsSync()) {
          root.deleteSync(recursive: true);
        }
      } catch (_) {}
    }
  }

  static String prepareNoStdHttpDir() {
    final envDir = Platform.environment['NO_STD_HTTP_DIR'];
    if (envDir != null && envDir.isNotEmpty) {
      final candidate = Directory(envDir);
      if (candidate.existsSync()) {
        return candidate.path;
      }
    }
    final tempRoot = Directory.systemTemp.createTempSync('s3nomi_no_std_http_');
    _ephemeralTempRoots.add(tempRoot);
    final dir = Directory('${tempRoot.path}/no-std-http')
      ..createSync(recursive: true);
    File(
      '${dir.path}/Cargo.toml',
    ).writeAsStringSync('[package]\nname = "no-std-http"\nversion = "0.1.0"\n');
    File('${dir.path}/Cargo.lock').writeAsStringSync('# Lockfile\n');
    final srcDir = Directory('${dir.path}/src')..createSync(recursive: true);
    File('${srcDir.path}/lib.rs').writeAsStringSync('//! no-std-http core\n');
    return dir.path;
  }
}
