import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import '../test/test_helpers/mock_s3_server.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  late MockS3Server mockServer;

  setUpAll(() async {
    await RustLib.init();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  testWidgets('App initializes with S3nomi Zero-Knowledge Vault', (WidgetTester tester) async {
    final session = S3NomiSession(config: mockServer.config());
    await tester.pumpWidget(S3nomiApp(session: session));
    await tester.pumpAndSettle();
    expect(find.textContaining('S3nomi Client'), findsOneWidget);
    expect(find.text('S3nomi Zero-Knowledge Vault'), findsOneWidget);
  });
}
