import '../rust/api/client.dart';
import 'live_driver_walkthrough.dart';

Future<WalkthroughGatewayHandle> startWalkthroughGateway({
  required S3NomiSession session,
}) async {
  const envEndpoint = String.fromEnvironment('S3NOMI_ENDPOINT');
  final sessionEndpoint = session.getConfig().endpoint.trim();
  final resolvedEndpoint = envEndpoint.isNotEmpty
      ? envEndpoint
      : (sessionEndpoint.isNotEmpty ? sessionEndpoint : 'http://127.0.0.1:9000');
  return WalkthroughGatewayHandle(
    endpoint: resolvedEndpoint,
    stop: () async {},
  );
}
