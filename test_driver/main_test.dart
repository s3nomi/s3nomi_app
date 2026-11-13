import 'package:integration_test/integration_test_driver.dart';
import 'web_test_servers.dart';

Future<void> main() async {
  final servers = await startWebTestServers();
  try {
    await integrationDriver();
  } finally {
    await servers.stop();
  }
}
