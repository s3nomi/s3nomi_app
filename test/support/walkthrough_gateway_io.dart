import 'package:s3nomi_app/src/rust/api/client.dart';

import 's3_mock_server_io.dart';
import 'walkthrough_gateway.dart';

Future<WalkthroughGatewayHandle> startWalkthroughGateway({
  required S3NomiSession session,
}) async {
  final server = await MockS3Server.start(
    defaultPassphrase: '',
    initialPersistentBuckets: const <String>{'zero-knowledge-vault'},
    verifySigV4: true,
    autoCommitSpooledOnManifest: true,
    enforceZeroKnowledgeInspection: true,
  );
  return WalkthroughGatewayHandle(endpoint: server.endpoint, stop: server.stop);
}
