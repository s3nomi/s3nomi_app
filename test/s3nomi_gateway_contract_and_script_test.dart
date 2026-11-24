import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'test_helpers/s3nomi_fixture.dart';
import 'test_helpers/test_rust_lib.dart';

Future<void> _samePidLockWorker(List<Object> msg) async {
  final sp = msg[0] as SendPort;
  final id = msg[1] as int;
  await withGlobalDownloadsOverrideLock(() async {
    sp.send('enter:$id');
    await Future<void>.delayed(const Duration(milliseconds: 60));
    sp.send('exit:$id');
  });
}

void main() {
  setUpAll(() async {
    await initTestRustLib();
  });

  group('S3nomi Gateway Contracts, Session Downloads Isolation & Standalone Launcher Script (30.4)', () {
    test('high entropy payload meets s3nomi zero-knowledge requirement', () {
      final payload = S3NomiPayload.randomBytes(len: BigInt.from(65536));
      addTearDown(payload.dispose);
      expect(payload.len(), BigInt.from(65536));

      expect(payload.isEntropyValid(), isTrue);
      expect(payload.computeEntropy(), greaterThan(7.9));

      final part1 = payload.sliceChunk(
        offset: BigInt.from(0),
        length: BigInt.from(16384),
      );
      addTearDown(part1.dispose);
      expect(part1.len(), BigInt.from(16384));
      expect(part1.isEntropyValid(), isTrue);

      final hash = payload.blake3Digest();
      expect(hash.length, equals(64));
    });

    test(
      'endpoint security, s3nomi bucket/key validation, small v3 envelope entropy bypass, default 100 GiB quota, and per-session downloads dir override',
      () async {
        // 1. Loopback IPv6 bracket enforcement
        expect(isEndpointSecure(endpoint: 'http://[::1]:8080'), isTrue);
        expect(isEndpointSecure(endpoint: 'http://::1:8080'), isFalse);
        expect(isEndpointSecure(endpoint: 'http://::1'), isFalse);

        // 2. Dotted/hyphenated s3nomi bucket names vs reserved names
        expect(() => validateBucketName(name: 'b.test'), returnsNormally);
        expect(() => validateBucketName(name: 'vault.1'), returnsNormally);
        expect(() => validateBucketName(name: '__batch__'), throwsA(anything));
        expect(() => validateBucketName(name: '__system__'), throwsA(anything));

        final localSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(localSession.dispose);
        expect(
          localSession.getQuotaInfo().totalBytes,
          equals(BigInt.from(100 * 1024 * 1024 * 1024)),
        );
        await expectLater(
          localSession.addBucket(name: '__batch__'),
          throwsA(anything),
        );
        await expectLater(
          localSession.addBucket(name: '__system__'),
          throwsA(anything),
        );
        expect(await localSession.addBucket(name: 'vault.1'), isTrue);
        expect(localSession.currentBucket(), equals('vault.1'));

        // 3. Object key validation aligned with s3nomi::gateway::validate_and_sanitize_s3_key
        expect(
          () => validateObjectKey(key: 'folder/report..v2.txt'),
          throwsA(anything),
        );
        expect(() => validateObjectKey(key: './evil.txt'), throwsA(anything));
        expect(
          () => validateObjectKey(key: 'folder/./evil.txt'),
          throwsA(anything),
        );
        expect(() => validateObjectKey(key: '...'), throwsA(anything));
        expect(() => validateObjectKey(key: '.'), throwsA(anything));
        expect(
          () => validateObjectKey(key: 'bad\x7fkey.txt'),
          throwsA(anything),
        );
        await expectLater(
          localSession.createFolder(folderPath: 'folder/report..v2/'),
          throwsA(anything),
        );
        await expectLater(
          localSession.createFolder(folderPath: 'folder/./sub/'),
          throwsA(anything),
        );
        await expectLater(
          localSession.createFolder(folderPath: '...'),
          throwsA(anything),
        );
        await expectLater(
          localSession.uploadObject(
            key: 'folder/report..v2.txt',
            rawBytes: utf8.encode('rejected before hitting s3nomi'),
          ),
          throwsA(anything),
        );
        expect(
          () => validateObjectKey(key: 'folder/report_v2.txt'),
          returnsNormally,
        );
        expect(
          () => validateObjectKey(key: 'docs/.gitignore'),
          returnsNormally,
        );

        // 4. Unencrypted ASCII fails entropy check while tiny v3 encrypted envelope passes
        final unencryptedAscii = S3NomiPayload(
          data: utf8.encode(
            'The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA-99.\n',
          ),
        );
        addTearDown(unencryptedAscii.dispose);
        expect(unencryptedAscii.computeEntropy(), lessThan(6.0));
        expect(unencryptedAscii.isEntropyValid(), isFalse);

        final shortPlaintext = utf8.encode('TinyVaultKey#1');
        final shortPayload = S3NomiPayload(data: shortPlaintext);
        addTearDown(shortPayload.dispose);
        expect(shortPayload.isEntropyValid(), isFalse);
        await shortPayload.encryptEnvelope(
          passphrase: 'MasterVaultPassphrase!2026',
          tenantId: 'test-tenant',
        );
        expect(shortPayload.len(), equals(BigInt.from(14 + 48)));
        expect(shortPayload.computeEntropy(), greaterThan(0.0));
        expect(shortPayload.computeEntropy(), lessThan(7.9));
        expect(shortPayload.isEntropyValid(), isTrue);

        // 5. Per-session downloads_dir_override isolates sessions without touching host ~/Downloads
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_session_dl_contract_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });
        final sessionADir = Directory('${tempDir.path}/a')..createSync();
        final sessionBDir = Directory('${tempDir.path}/b')..createSync();
        final sessionB = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(sessionB.dispose);

        localSession.setDownloadsDirOverride(path: sessionADir.path);
        sessionB.setDownloadsDirOverride(path: sessionBDir.path);
        expect(localSession.getDownloadsDir(), equals(sessionADir.path));
        expect(sessionB.getDownloadsDir(), equals(sessionBDir.path));
        expect(
          () => localSession.setDownloadsDirOverride(
            path: '${sessionADir.path}/../escape',
          ),
          throwsA(anything),
        );
        expect(localSession.getDownloadsDir(), equals(sessionADir.path));

        // 6. Per-open-file-description flock serializes concurrent Dart isolates inside the same OS PID
        final eventsPort = ReceivePort();
        addTearDown(eventsPort.close);
        Future<void> spawnLockWorker(int id) async {
          await Isolate.spawn(
            _samePidLockWorker,
            <Object>[eventsPort.sendPort, id],
          );
        }

        await Future.wait([spawnLockWorker(1), spawnLockWorker(2)]);
        final lockEvents = <String>[];
        await for (final ev in eventsPort) {
          lockEvents.add(ev as String);
          if (lockEvents.length == 4) break;
        }
        // Strict mutual exclusion inside one PID: enter:X must be followed immediately by exit:X!
        expect(
          lockEvents,
          anyOf(
            equals(const ['enter:1', 'exit:1', 'enter:2', 'exit:2']),
            equals(const ['enter:2', 'exit:2', 'enter:1', 'exit:1']),
          ),
        );
      },
    );

    test(
      'scripts/test_server.sh passes Fjall directory path (--db) without sqlite:// URI and stops existing server.pid before onboard',
      tags: const ['process-signal'],
      () async {
        final scriptPort = await S3nomiTestFixture.findAvailablePort();
        final scriptRunDir = Directory('/tmp/s3nomi_srv_$scriptPort');
        if (scriptRunDir.existsSync()) {
          scriptRunDir.deleteSync(recursive: true);
        }
        scriptRunDir.createSync(recursive: true);

        final mockBinDir = Directory.systemTemp.createTempSync(
          's3nomi_mock_test_server_bins_',
        );

        // Spawn a dummy process recorded in server.pid to verify test_server.sh stops it before onboarding
        final staleProc = await Process.start('sleep', const ['30']);
        File('${scriptRunDir.path}/server.pid')
            .writeAsStringSync('${staleProc.pid}\n');

        // Use real onboard binary when available locally; otherwise provide a hermetic mock onboard
        // so standalone CI without ../s3nomi still exercises scripts/test_server.sh end-to-end.
        final realOnboard = S3nomiTestFixture.findBinary('onboard');
        final String onboardBinPath;
        if (realOnboard != null) {
          onboardBinPath = realOnboard;
        } else {
          final mockOnboard = File('${mockBinDir.path}/mock_onboard.sh')
            ..writeAsStringSync('''#!/usr/bin/env bash
set -euo pipefail
DB_ARG=""
while [[ \$# -gt 0 ]]; do
  if [[ "\$1" == "--db" ]]; then
    DB_ARG="\$2"
    shift 2
  else
    shift
  fi
done
if [[ -z "\$DB_ARG" || "\$DB_ARG" == sqlite:* ]]; then
  echo "Invalid --db passed to onboard: \$DB_ARG" >&2
  exit 1
fi
mkdir -p "\$DB_ARG"
printf 'fjall-mock-v1\\n' > "\$DB_ARG/version"
echo "Access Key ID : AKIAMOCKONBOARDKEY2026"
echo "Secret Key    : SecretMockOnboardKeyValue2026=="
''');
          await Process.run('chmod', ['+x', mockOnboard.path]);
          onboardBinPath = mockOnboard.path;
        }

        final mockS3nomi = File('${mockBinDir.path}/mock_s3nomi.sh')
          ..writeAsStringSync('''#!/usr/bin/env bash
DB_ARG=""
PORT_ARG="$scriptPort"
while [[ \$# -gt 0 ]]; do
  if [[ "\$1" == "--db" ]]; then
    DB_ARG="\$2"
    shift 2
  elif [[ "\$1" == "--bind" ]]; then
    PORT_ARG="\${2#*:}"
    shift 2
  else
    shift
  fi
done
if [[ "\$DB_ARG" == sqlite:* ]]; then
  echo "Invalid sqlite URI passed to --db: \$DB_ARG" >&2
  exit 1
fi
exec python3 -c "from http.server import HTTPServer, BaseHTTPRequestHandler
import sys
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b's3nomi_spool_max_bytes 53687091200\\n')
    def log_message(self, format, *args):
        pass
HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()" "\$PORT_ARG"
''');
        await Process.run('chmod', ['+x', mockS3nomi.path]);

        try {
          final res = await Process.run(
            'bash',
            [
              'scripts/test_server.sh',
              '$scriptPort',
              'script-tenant',
              'script-bucket',
              '15',
            ],
            environment: {
              ...Platform.environment,
              'ONBOARD_BIN': onboardBinPath,
              'S3NOMI_BIN': mockS3nomi.path,
            },
          );
          expect(
            res.exitCode,
            equals(0),
            reason: 'test_server.sh failed: ${res.stdout}\n${res.stderr}',
          );

          expect(
            Process.runSync('kill', ['-0', '${staleProc.pid}']).exitCode,
            isNot(equals(0)),
            reason: 'scripts/test_server.sh must stop stale server.pid before onboarding',
          );
          expect(Directory('${scriptRunDir.path}/s3nomi.db').existsSync(), isTrue);
          expect(File('${scriptRunDir.path}/s3nomi.db/version').existsSync(), isTrue);
          expect(Directory('sqlite:').existsSync(), isFalse);

          final envContent = File(
            '${scriptRunDir.path}/credentials.env',
          ).readAsStringSync();
          expect(
            envContent,
            contains('export S3NOMI_TEST_BUCKET="script-bucket"'),
          );
          expect(
            envContent,
            contains('export S3NOMI_TEST_TENANT="script-tenant"'),
          );
        } finally {
          staleProc.kill(ProcessSignal.sigkill);
          final pidFile = File('${scriptRunDir.path}/server.pid');
          if (pidFile.existsSync()) {
            final pid = int.tryParse(pidFile.readAsStringSync().trim());
            if (pid != null && pid > 0) {
              stopLocalS3NomiGateway(pid: pid);
            }
          }
          if (mockBinDir.existsSync()) {
            mockBinDir.deleteSync(recursive: true);
          }
          if (scriptRunDir.existsSync()) {
            scriptRunDir.deleteSync(recursive: true);
          }
        }
      },
    );
  });
}
