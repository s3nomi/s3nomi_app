import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/models/web_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/apple_storage_bridge.dart';
import 'package:s3nomi_app/src/utils/keychain_bridge.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/streaming_download_pump.dart';

import 'support/web_fsa_mock_verifier.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

class _RecordingKeychainBridge implements NativeKeychainBridge {
  @override
  bool get isSupported => false;
  @override
  final bool isScrubberSupported;
  final Map<String, String> store = <String, String>{};
  int writeCalls = 0;
  int readCalls = 0;
  int deleteCalls = 0;

  _RecordingKeychainBridge({this.isScrubberSupported = true});

  @override
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    writeCalls++;
    store.remove(account);
    throw UnsupportedError('OS Keychain secret storage is disabled (33.1)');
  }

  @override
  Future<String?> readSecret({required String account}) async {
    readCalls++;
    store.remove(account);
    return null;
  }

  @override
  Future<bool> deleteSecret({required String account}) async {
    deleteCalls++;
    return store.remove(account) != null;
  }
}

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
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          AndroidKeystoreChannelBridge.defaultChannel,
          null,
        );
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          AppleKeychainChannelBridge.defaultChannel,
          null,
        );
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

  group('NativeKeychainBridge Decoupling & Darwin/Android Native Split Hygiene', () {
    test('AppPersistenceService is decoupled from storage bridges and dispatches across NativeKeychainBridge implementations', () async {
      final appPersistenceSrc = File('lib/src/utils/app_persistence.dart')
          .readAsStringSync();
      final keychainBridgeSrc = File('lib/src/utils/keychain_bridge.dart')
          .readAsStringSync();

      expect(appPersistenceSrc, isNot(contains('android_saf_bridge.dart')));
      expect(appPersistenceSrc, isNot(contains('apple_storage_bridge.dart')));
      expect(appPersistenceSrc, isNot(contains('AndroidSafBridge')));
      expect(appPersistenceSrc, isNot(contains('AppleStorageBridge')));
      expect(appPersistenceSrc, contains("import 'keychain_bridge.dart';"));

      expect(keychainBridgeSrc, isNot(contains('file_picker')));
      expect(keychainBridgeSrc, isNot(contains('platform_io')));
      expect(keychainBridgeSrc, isNot(contains('android_saf_bridge')));
      expect(keychainBridgeSrc, isNot(contains('apple_storage_bridge')));

      // Verify PlatformOsKeychainBackend enforces storage-disabled + wipe-only legacy scrubbing across platforms.
      final androidRec = _RecordingKeychainBridge();
      final appleRec = _RecordingKeychainBridge();
      final desktopRec = _RecordingKeychainBridge();
      androidRec.store['acct_a'] = 'legacy_android';
      appleRec.store['acct_m'] = 'legacy_macos';
      desktopRec.store['acct_l'] = 'legacy_linux';

      final backend = PlatformOsKeychainBackend(
        androidBridge: androidRec,
        appleBridge: appleRec,
        desktopBridge: desktopRec,
      );
      expect(backend.isSupported, isFalse);

      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      expect(backend.isSupported, isFalse);
      expect(backend.isScrubberSupported, isTrue);
      await expectLater(
        () => backend.writeSecret('acct_a', 'secret'),
        throwsUnsupportedError,
      );
      expect(await backend.readSecret('acct_a'), isNull);
      androidRec.store['acct_a'] = 'legacy_android';
      expect(await backend.deleteSecret('acct_a'), isTrue);
      expect(androidRec.deleteCalls, equals(1));
      expect(appleRec.deleteCalls, equals(0));
      expect(desktopRec.deleteCalls, equals(0));

      debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
      expect(backend.isSupported, isFalse);
      expect(backend.isScrubberSupported, isTrue);
      await expectLater(
        () => backend.writeSecret('acct_m', 'secret'),
        throwsUnsupportedError,
      );
      expect(await backend.readSecret('acct_m'), isNull);
      appleRec.store['acct_m'] = 'legacy_macos';
      expect(await backend.deleteSecret('acct_m'), isTrue);
      expect(appleRec.deleteCalls, equals(1));

      debugDefaultTargetPlatformOverride = TargetPlatform.linux;
      expect(backend.isSupported, isFalse);
      expect(backend.isScrubberSupported, isTrue);
      await expectLater(
        () => backend.writeSecret('acct_l', 'secret'),
        throwsUnsupportedError,
      );
      expect(await backend.readSecret('acct_l'), isNull);
      desktopRec.store['acct_l'] = 'legacy_linux';
      expect(await backend.deleteSecret('acct_l'), isTrue);
      expect(desktopRec.deleteCalls, equals(1));

      final unsupportedDesktop = PlatformOsKeychainBackend(
        desktopBridge: _RecordingKeychainBridge(isScrubberSupported: false),
      );
      expect(unsupportedDesktop.isSupported, isFalse);
      expect(unsupportedDesktop.isScrubberSupported, isFalse);

      debugDefaultTargetPlatformOverride = TargetPlatform.fuchsia;
      expect(backend.isSupported, isFalse);
      expect(backend.isScrubberSupported, isFalse);
      await expectLater(
        () => backend.writeSecret('acct_f', 'x'),
        throwsUnsupportedError,
      );
      expect(await backend.readSecret('acct_f'), isNull);
      expect(await backend.deleteSecret('acct_f'), isFalse);

      // Verify AndroidKeystoreChannelBridge & AppleKeychainChannelBridge are wipe-only (never invoke *Write/*Read).
      final androidWire = <String, String>{
        'k1': 'legacy_v1',
        'k3': 'legacy_v3',
      };
      final appleWire = <String, String>{'k2': 'legacy_v2', 'k4': 'legacy_v4'};
      final androidInvokedMethods = <String>[];
      final appleInvokedMethods = <String>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            AndroidKeystoreChannelBridge.defaultChannel,
            (MethodCall call) async {
              androidInvokedMethods.add(call.method);
              final args = (call.arguments as Map).cast<String, Object?>();
              if (call.method == 'keystoreDelete') {
                return androidWire.remove(args['account']! as String) != null;
              }
              return null;
            },
          );
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AppleKeychainChannelBridge.defaultChannel, (
            MethodCall call,
          ) async {
            appleInvokedMethods.add(call.method);
            final args = (call.arguments as Map).cast<String, Object?>();
            if (call.method == 'keychainDelete') {
              return appleWire.remove(args['account']! as String) != null;
            }
            return null;
          });

      const androidChannelBridge = AndroidKeystoreChannelBridge();
      const appleChannelBridge = AppleKeychainChannelBridge();
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      expect(androidChannelBridge.isSupported, isFalse);
      expect(androidChannelBridge.isScrubberSupported, isTrue);
      await expectLater(
        () => androidChannelBridge.writeSecret(account: 'k1', value: 'v1'),
        throwsUnsupportedError,
      );
      expect(androidWire.containsKey('k1'), isFalse);
      androidWire['k1'] = 'legacy_reseeded';
      expect(await androidChannelBridge.readSecret(account: 'k1'), isNull);
      expect(androidWire.containsKey('k1'), isFalse);
      expect(await androidChannelBridge.deleteSecret(account: 'k1'), isFalse);

      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      expect(appleChannelBridge.isSupported, isFalse);
      expect(appleChannelBridge.isScrubberSupported, isTrue);
      await expectLater(
        () => appleChannelBridge.writeSecret(account: 'k2', value: 'v2'),
        throwsUnsupportedError,
      );
      expect(appleWire.containsKey('k2'), isFalse);
      appleWire['k2'] = 'legacy_reseeded';
      expect(await appleChannelBridge.readSecret(account: 'k2'), isNull);
      expect(appleWire.containsKey('k2'), isFalse);
      expect(await appleChannelBridge.deleteSecret(account: 'k2'), isFalse);

      // Static shims on AndroidSafBridge & AppleStorageBridge enforce wipe-only too.
      await expectLater(
        () => AndroidSafBridge.keystoreWrite(account: 'k3', value: 'v3'),
        throwsUnsupportedError,
      );
      expect(await AndroidSafBridge.keystoreRead(account: 'k3'), isNull);
      expect(await AndroidSafBridge.keystoreDelete(account: 'k3'), isFalse);
      await expectLater(
        () => AppleStorageBridge.keychainWrite(account: 'k4', value: 'v4'),
        throwsUnsupportedError,
      );
      expect(await AppleStorageBridge.keychainRead(account: 'k4'), isNull);
      expect(await AppleStorageBridge.keychainDelete(account: 'k4'), isFalse);

      expect(androidInvokedMethods, everyElement(equals('keystoreDelete')));
      expect(appleInvokedMethods, everyElement(equals('keychainDelete')));
      expect(androidWire, isEmpty);
      expect(appleWire, isEmpty);

      // Verify DesktopRustKeychainBridge is wipe-only (`isSupported == false`).
      debugDefaultTargetPlatformOverride = TargetPlatform.linux;
      const desktopBridge = DesktopRustKeychainBridge();
      expect(desktopBridge.isSupported, isFalse);
      await expectLater(
        () => desktopBridge.writeSecret(account: 'k_desk', value: 'x'),
        throwsUnsupportedError,
      );
      expect(await desktopBridge.readSecret(account: 'k_desk'), isNull);
    });
  });
}
