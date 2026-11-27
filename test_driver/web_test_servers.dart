import 'dart:async';
import 'dart:io';

import '../test/support/s3_mock_engine.dart';

class WebTestServersHandle {
  final List<S3MockHttpServer> _servers;
  const WebTestServersHandle(this._servers);

  Future<void> stop() async {
    for (final s in _servers) {
      try {
        await s.close();
      } catch (_) {}
    }
  }
}

/// Starts all 4 Chrome Web driver test servers powered by [S3MockEngine].
/// Fails fast (closing any already-bound servers) if any required port is occupied.
Future<WebTestServersHandle> startWebTestServers({
  int mockPort = 39100,
  int timeoutPort = 39200,
  int fixturePort = 39300,
  int walkthroughPort = 9000,
}) async {
  final started = <S3MockHttpServer>[];
  try {
    started.add(
      await S3MockHttpServer.bind(
        port: mockPort,
        engine: S3MockEngine(),
        enableHttpControlEndpoint: true,
      ),
    );
    started.add(
      await S3MockHttpServer.bind(
        port: timeoutPort,
        engine: S3MockEngine(
          initialPersistentBuckets: const <String>{'driver-bucket'},
          verifySigV4: false,
          syncCommitTimeoutMode: true,
          timeoutPresetServer: true,
        ),
        enableHttpControlEndpoint: true,
      ),
    );
    started.add(
      await S3MockHttpServer.bind(
        port: fixturePort,
        engine: S3MockEngine(
          initialPersistentBuckets: const <String>{
            'b.test',
            'b_test',
            'driver-bucket',
            'shell-bucket',
            'test-bucket',
          },
        ),
        enableHttpControlEndpoint: true,
      ),
    );
    started.add(
      await S3MockHttpServer.bind(
        port: walkthroughPort,
        engine: S3MockEngine(
          initialPersistentBuckets: const <String>{'zero-knowledge-vault'},
          verifySigV4: true,
          autoCommitSpooledOnManifest: true,
        ),
        enableHttpControlEndpoint: true,
      ),
    );
    return WebTestServersHandle(started);
  } catch (_) {
    for (final s in started) {
      try {
        await s.close();
      } catch (_) {}
    }
    rethrow;
  }
}

Future<void> main() async {
  final handle = await startWebTestServers();
  final completer = Completer<void>();
  final sigintSub = ProcessSignal.sigint.watch().listen((_) {
    if (!completer.isCompleted) completer.complete();
  });
  StreamSubscription<ProcessSignal>? sigtermSub;
  if (!Platform.isWindows) {
    sigtermSub = ProcessSignal.sigterm.watch().listen((_) {
      if (!completer.isCompleted) completer.complete();
    });
  }
  await completer.future;
  await sigintSub.cancel();
  await sigtermSub?.cancel();
  await handle.stop();
  exit(0);
}
