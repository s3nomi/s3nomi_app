import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'package:s3nomi_app/src/utils/platform_io.dart';

bool _sendTimeoutControlSync(int port, String action, Map<String, Object?> payload) {
  try {
    final xhrCtor = globalContext.getProperty<JSAny?>('XMLHttpRequest'.toJS);
    if (xhrCtor == null || !xhrCtor.isA<JSFunction>()) return false;
    final xhr = (xhrCtor as JSFunction).callAsConstructor<JSObject>();
    final url = 'http://127.0.0.1:$port/__test_control/$action';
    xhr.callMethodVarArgs<JSAny?>(
      'open'.toJS,
      <JSAny?>['POST'.toJS, url.toJS, false.toJS],
    );
    xhr.callMethodVarArgs<JSAny?>(
      'setRequestHeader'.toJS,
      <JSAny?>['Content-Type'.toJS, 'application/json'.toJS],
    );
    xhr.callMethodVarArgs<JSAny?>(
      'send'.toJS,
      <JSAny?>[jsonEncode(payload).toJS],
    );
    final status = xhr.getProperty<JSNumber?>('status'.toJS)?.toDartInt ?? 0;
    return status == 200;
  } catch (_) {
    return false;
  }
}

class MockS3TimeoutServer {
  final int port;

  const MockS3TimeoutServer({required this.port});

  String get endpoint => 'http://127.0.0.1:$port';

  static Future<MockS3TimeoutServer> start() async {
    const port = 39200;
    for (int i = 0; i < 50; i++) {
      if (_sendTimeoutControlSync(port, 'ping', const <String, Object?>{})) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    _sendTimeoutControlSync(port, 'mode', const <String, Object?>{'timeout': true});
    return const MockS3TimeoutServer(port: port);
  }

  void setMode({required bool timeout}) {
    _sendTimeoutControlSync(port, 'mode', <String, Object?>{'timeout': timeout});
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
