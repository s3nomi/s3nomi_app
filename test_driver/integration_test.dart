import 'dart:io';

import 'package:integration_test/integration_test_driver.dart';

import 'web_test_servers.dart';

Future<bool> _isPortAcceptingConnections(int port) async {
  try {
    final socket = await Socket.connect(
      InternetAddress.loopbackIPv4,
      port,
      timeout: const Duration(milliseconds: 250),
    );
    socket.destroy();
    return true;
  } catch (_) {
    return false;
  }
}

Future<bool> _areAllWebTestServersListening() async {
  return await _isPortAcceptingConnections(39100) &&
      await _isPortAcceptingConnections(39200) &&
      await _isPortAcceptingConnections(39300) &&
      await _isPortAcceptingConnections(9000);
}

Future<void> main() async {
  final externalServers =
      Platform.environment['S3NOMI_WEB_SERVERS_EXTERNAL'] == '1' ||
      await _areAllWebTestServersListening();
  final servers = externalServers ? null : await startWebTestServers();
  try {
    await integrationDriver();
  } finally {
    await servers?.stop();
  }
}
