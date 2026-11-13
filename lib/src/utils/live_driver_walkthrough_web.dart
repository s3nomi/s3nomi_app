import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import '../rust/api/client.dart';
import 'live_driver_walkthrough.dart';

bool _sendWalkthroughControlSync(String baseEndpoint, String action, Map<String, Object?> payload) {
  try {
    final xhrCtor = globalContext.getProperty<JSAny?>('XMLHttpRequest'.toJS);
    if (xhrCtor == null || !xhrCtor.isA<JSFunction>()) return false;
    final xhr = (xhrCtor as JSFunction).callAsConstructor<JSObject>();
    final cleanBase = baseEndpoint.endsWith('/')
        ? baseEndpoint.substring(0, baseEndpoint.length - 1)
        : baseEndpoint;
    final url = '$cleanBase/__test_control/$action';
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

Future<WalkthroughGatewayHandle> startWalkthroughGateway({
  required S3NomiSession session,
}) async {
  const envEndpoint = String.fromEnvironment('S3NOMI_ENDPOINT');
  final candidates = <String>[
    if (envEndpoint.isNotEmpty) envEndpoint,
    'http://127.0.0.1:9000',
    'http://127.0.0.1:39100',
  ];
  String resolvedEndpoint = candidates.first;
  for (int i = 0; i < 30; i++) {
    bool connected = false;
    for (final candidate in candidates) {
      if (_sendWalkthroughControlSync(candidate, 'ping', const <String, Object?>{})) {
        _sendWalkthroughControlSync(candidate, 'reset', const <String, Object?>{});
        resolvedEndpoint = candidate;
        connected = true;
        break;
      }
    }
    if (connected) break;
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  return WalkthroughGatewayHandle(
    endpoint: resolvedEndpoint,
    stop: () async {},
  );
}

void registerWebDriverWalkthroughExtension(
  Future<Map<String, Object?>> Function(Map<String, String> parameters) handler,
) {
  globalContext.setProperty(r'$flutterDriverResult'.toJS, null);
  globalContext.setProperty(
    r'$flutterDriver'.toJS,
    ((JSAny message) {
      (() async {
        try {
          final decoded = jsonDecode((message as JSString).toDart) as Map<String, dynamic>;
          final params = decoded.map((k, v) => MapEntry(k, '$v'));
          final result = await handler(params);
          globalContext.setProperty(r'$flutterDriverResult'.toJS, jsonEncode(result).toJS);
        } catch (error, stackTrace) {
          globalContext.setProperty(
            r'$flutterDriverResult'.toJS,
            jsonEncode(<String, Object?>{
              'isError': true,
              'response': '$error\n$stackTrace',
            }).toJS,
          );
        }
      })();
    }).toJS,
  );
}
