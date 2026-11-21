export 'walkthrough_gateway_io.dart'
    if (dart.library.js_interop) 'walkthrough_gateway_web.dart';

class WalkthroughGatewayHandle {
  final String endpoint;
  final Future<void> Function() stop;

  const WalkthroughGatewayHandle({
    required this.endpoint,
    required this.stop,
  });
}
