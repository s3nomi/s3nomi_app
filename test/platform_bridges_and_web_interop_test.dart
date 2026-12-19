import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/models/web_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/streaming_download_pump.dart';

import 'support/web_fsa_mock_verifier.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    debugDefaultTargetPlatformOverride = null;
    await mockServer.stop();
  });

  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
  });

  group('Web DTOs & Conditional Test Verifier Runtime Behavior', () {
    test('Conditional Web FSA mock verifier resolves cleanly on Native VM and WebTransferModels construct accurately', () {
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
      expect(debugVerifyWebFileSystemAccessMocks(session), completion(isNull));

      const result = WebFolderDownloadResult(
        destinationLabel: 'Downloads/vault.zip',
        downloadedFiles: 3,
        failedFiles: 0,
        usedZipArchive: true,
      );
      expect(result.downloadedFiles, equals(3));
      expect(kWebStreamChunkBytes, equals(8 * 1024 * 1024));
      expect(kMaxWebBlobDownloadBytes, equals(1024 * 1024 * 1024));
    });
  });

  group('Shared pumpStreamingDownloadToSink & Zero-Fill Scrubbing', () {
    test('pumpStreamingDownloadToSink streams authenticated chunks and scrubs chunk buffers on completion/abort/error', () async {
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);

      // Upload a 9 MiB payload (2 v3 STREAM AEAD chunks: 8 MiB + 1 MiB) to exercise multi-chunk pumping.
      const totalLen = (8 * 1024 * 1024) + (1024 * 1024);
      final plaintext = Uint8List(totalLen);
      for (int i = 0; i < plaintext.length; i++) {
        plaintext[i] = (i * 31 + 17) & 0xFF;
      }
      final up = await session.beginStreamingUpload(
        key: 'pump/multi_chunk_9mib.bin',
        totalPlaintextBytes: BigInt.from(totalLen),
        isSync: false,
      );
      try {
        await session.uploadStreamingChunk(
          upload: up,
          plaintextChunk: Uint8List.fromList(
            plaintext.sublist(0, 8 * 1024 * 1024),
          ),
          isFinal: false,
        );
        await session.uploadStreamingChunk(
          upload: up,
          plaintextChunk: Uint8List.fromList(
            plaintext.sublist(8 * 1024 * 1024),
          ),
          isFinal: true,
        );
      } finally {
        up.dispose();
      }

      // 1. Happy path: reconstructs all 9 MiB across 2 chunks and zero-fills each passed Uint8List after onChunk returns.
      final dl1 = await session.beginStreamingDownload(
        key: 'pump/multi_chunk_9mib.bin',
      );
      final capturedRefs = <Uint8List>[];
      final seenIndices = <int>[];
      final rebuilt = BytesBuilder(copy: false);
      try {
        final written = await pumpStreamingDownloadToSink(
          session: session,
          download: dl1,
          onChunk: (idx, chunkBytes) {
            seenIndices.add(idx);
            capturedRefs.add(chunkBytes);
            rebuilt.add(Uint8List.fromList(chunkBytes));
          },
        );
        expect(written, equals(totalLen));
      } finally {
        dl1.dispose();
      }
      expect(seenIndices, equals(<int>[0, 1]));
      expect(rebuilt.takeBytes(), equals(plaintext));
      for (final buf in capturedRefs) {
        expect(
          buf.every((b) => b == 0),
          isTrue,
          reason: 'Passed chunk buffer must be zero-filled in finally',
        );
      }

      // 2. Mid-stream abort: throws TransferCancelledException after chunk 0 and scrubs chunk 0 buffer.
      final dl2 = await session.beginStreamingDownload(
        key: 'pump/multi_chunk_9mib.bin',
      );
      final abortRefs = <Uint8List>[];
      bool abortFlag = false;
      try {
        await expectLater(
          () => pumpStreamingDownloadToSink(
            session: session,
            download: dl2,
            shouldAbort: () => abortFlag,
            onChunk: (_, chunkBytes) {
              abortRefs.add(chunkBytes);
              abortFlag = true;
            },
          ),
          throwsA(isA<TransferCancelledException>()),
        );
      } finally {
        dl2.dispose();
      }
      expect(abortRefs, hasLength(1));
      expect(abortRefs.single.every((b) => b == 0), isTrue);

      // 3. Sink write exception: propagates error and still zero-fills the in-flight chunk buffer.
      final dl3 = await session.beginStreamingDownload(
        key: 'pump/multi_chunk_9mib.bin',
      );
      final errorRefs = <Uint8List>[];
      try {
        await expectLater(
          () => pumpStreamingDownloadToSink(
            session: session,
            download: dl3,
            onChunk: (_, chunkBytes) {
              errorRefs.add(chunkBytes);
              throw StateError('Simulated disk full on chunk write');
            },
          ),
          throwsA(isA<StateError>()),
        );
      } finally {
        dl3.dispose();
      }
      expect(errorRefs, hasLength(1));
      expect(errorRefs.single.every((b) => b == 0), isTrue);
    });
  });

  group('Darwin/Android Native Split Hygiene', () {
    test('AppPersistenceService is decoupled from storage bridges and legacy keychain scrubber is removed', () async {
      final appPersistenceSrc = File('lib/src/utils/app_persistence.dart')
          .readAsStringSync();

      expect(appPersistenceSrc, isNot(contains('android_saf_bridge.dart')));
      expect(appPersistenceSrc, isNot(contains('apple_storage_bridge.dart')));
      expect(appPersistenceSrc, isNot(contains('AndroidSafBridge')));
      expect(appPersistenceSrc, isNot(contains('AppleStorageBridge')));
      expect(appPersistenceSrc, isNot(contains('keychain_bridge.dart')));
      expect(File('lib/src/utils/keychain_bridge.dart').existsSync(), isFalse);
      expect(AppPersistenceService().isOsKeychainSupported(), isFalse);
    });
  });
}
