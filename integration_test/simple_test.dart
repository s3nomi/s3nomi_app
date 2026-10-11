import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/models/app_state.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async => await RustLib.init());
  testWidgets('App initializes with S3nomi Zero-Knowledge Vault', (WidgetTester tester) async {
    final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
    await tester.pumpWidget(S3nomiApp(session: session));
    await tester.pumpAndSettle();
    expect(find.textContaining('S3nomi Client'), findsOneWidget);
    expect(find.text('S3nomi Zero-Knowledge Vault'), findsOneWidget);
  });
}
