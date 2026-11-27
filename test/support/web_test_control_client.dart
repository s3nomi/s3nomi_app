import 'dart:convert';
import 'dart:js_interop';

@JS('XMLHttpRequest')
extension type _SyncTestXhr._(JSObject _) implements JSObject {
  external factory _SyncTestXhr();
  external void open(String method, String url, bool async);
  external void setRequestHeader(String name, String value);
  external void send([JSAny? body]);
  external int get status;
  external String get responseText;
}

/// Shared synchronous-XHR test control client used exclusively across `*_web.dart`
/// test helpers to coordinate with `test_driver/web_test_servers.dart`.
abstract final class WebTestControlClient {
  static bool sendPortCommand(
    int port,
    String action, [
    Map<String, Object?> payload = const <String, Object?>{},
  ]) {
    return sendEndpointCommand('http://127.0.0.1:$port', action, payload);
  }

  static bool sendEndpointCommand(
    String baseEndpoint,
    String action, [
    Map<String, Object?> payload = const <String, Object?>{},
  ]) {
    return sendEndpointQuery(baseEndpoint, action, payload) != null;
  }

  static Map<String, Object?>? sendPortQuery(
    int port,
    String action, [
    Map<String, Object?> payload = const <String, Object?>{},
  ]) {
    return sendEndpointQuery('http://127.0.0.1:$port', action, payload);
  }

  static Map<String, Object?>? sendEndpointQuery(
    String baseEndpoint,
    String action, [
    Map<String, Object?> payload = const <String, Object?>{},
  ]) {
    try {
      final xhr = _SyncTestXhr();
      final cleanBase = baseEndpoint.endsWith('/')
          ? baseEndpoint.substring(0, baseEndpoint.length - 1)
          : baseEndpoint;
      final url = '$cleanBase/__test_control/$action';
      xhr.open('POST', url, false);
      xhr.setRequestHeader('Content-Type', 'application/json');
      xhr.send(jsonEncode(payload).toJS);
      if (xhr.status != 200) {
        return null;
      }
      final text = xhr.responseText;
      if (text.isEmpty) {
        return const <String, Object?>{'ok': true};
      }
      final decoded = jsonDecode(text);
      if (decoded is Map<String, Object?>) {
        return decoded;
      }
      if (decoded is Map) {
        return decoded.map((k, v) => MapEntry('$k', v));
      }
      return const <String, Object?>{'ok': true};
    } catch (_) {
      return null;
    }
  }

  static Future<void> waitForPortReady(
    int port, {
    int maxAttempts = 50,
    Duration pollInterval = const Duration(milliseconds: 100),
  }) async {
    for (int i = 0; i < maxAttempts; i++) {
      if (sendPortCommand(port, 'ping')) {
        return;
      }
      await Future<void>.delayed(pollInterval);
    }
  }
}
