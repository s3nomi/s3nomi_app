import 'dart:async';

import 'package:s3nomi_app/src/rust/api/client.dart';

import 'walkthrough_gateway.dart';
import 'web_test_control_client.dart';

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
      if (WebTestControlClient.sendEndpointCommand(candidate, 'ping')) {
        WebTestControlClient.sendEndpointCommand(candidate, 'reset');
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
