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
  final bool isSupported;
  final Map<String, String> store = <String, String>{};
  int writeCalls = 0;
  int readCalls = 0;
  int deleteCalls = 0;

  _RecordingKeychainBridge({this.isSupported = true});

  @override
  Future<void> writeSecret({
    required String account,
    required String value,
  }) async {
    writeCalls++;
    store[account] = value;
  }

  @override
  Future<String?> readSecret({required String account}) async {
    readCalls++;
    return store[account];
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

  group('30.19: Web Interop Modularity, Test Mock Relocation & Typed JS Bindings', () {
    test('Production lib/ contains zero debugVerifyWebFileSystemAccessMocks, zero dart:js_interop_unsafe, and canonical Web DTOs', () {
      final libDartFiles = Directory('lib')
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(libDartFiles, isNotEmpty);

      for (final file in libDartFiles) {
        final src = file.readAsStringSync();
        expect(
          src,
          isNot(contains('debugVerifyWebFileSystemAccessMocks')),
          reason:
              '${file.path} must not ship test-only FSA mock verifiers in lib/',
        );
        expect(
          src,
          isNot(contains('dart:js_interop_unsafe')),
          reason:
              '${file.path} must use typed dart:js_interop extension types instead of js_interop_unsafe',
        );
      }

      // Verify conditional test verifier resolves to a clean no-op on Native VM.
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
      expect(debugVerifyWebFileSystemAccessMocks(session), completion(isNull));
      expect(
        File('test/support/web_fsa_mock_verifier.dart').existsSync(),
        isTrue,
      );
      expect(
        File('test/support/web_fsa_mock_verifier_io.dart').existsSync(),
        isTrue,
      );
      expect(
        File('test/support/web_fsa_mock_verifier_web.dart').existsSync(),
        isTrue,
      );

      // Verify 5 shared Web DTOs live exclusively in web_transfer_models.dart.
      final modelsSrc = File('lib/src/models/web_transfer_models.dart')
          .readAsStringSync();
      for (final dto in <String>[
        'class WebDownloadObserver',
        'class WebFolderFileEntry',
        'class WebFolderDownloadResult',
        'class WebUploadFileSliceSource',
        'class WebPickedDirectoryForUpload',
      ]) {
        expect(modelsSrc, contains(dto));
        expect(
          File('lib/src/utils/platform_io_io.dart').readAsStringSync(),
          isNot(contains(dto)),
        );
        expect(
          File('lib/src/utils/platform_io_web.dart').readAsStringSync(),
          isNot(contains(dto)),
        );
      }

      // Verify platform_io_web.dart is a thin barrel over lib/src/utils/web/*.dart.
      final barrelLines = File('lib/src/utils/platform_io_web.dart')
          .readAsLinesSync();
      expect(barrelLines.length, lessThanOrEqualTo(15));
      for (final webModule in <String>[
        'lib/src/utils/web/fsa_dom_types.dart',
        'lib/src/utils/web/web_file_pickers.dart',
        'lib/src/utils/web/web_stream_downloads.dart',
        'lib/src/utils/web/web_staging_fs.dart',
      ]) {
        expect(
          File(webModule).existsSync(),
          isTrue,
          reason: 'Missing $webModule',
        );
      }

      // Verify _pickViaHtmlInputElement unifies file & webkitdirectory pickers with focus timer + listener cleanup.
      final pickersSrc = File('lib/src/utils/web/web_file_pickers.dart')
          .readAsStringSync();
      expect(
        '_pickViaHtmlInputElement<'.allMatches(pickersSrc).length,
        greaterThanOrEqualTo(3),
      );
      expect(
        pickersSrc,
        contains("input.removeEventListener('change', onChangeJs)"),
      );
      expect(
        pickersSrc,
        contains("input.removeEventListener('cancel', onCancelJs)"),
      );
      expect(
        pickersSrc,
        contains("jsWindowRemoveEventListener('focus', onWindowFocusJs)"),
      );

      // Verify WebTransferModels values construct cleanly.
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

  group('30.19: Shared pumpStreamingDownloadToSink & Zero-Fill Scrubbing', () {
    test('pumpStreamingDownloadToSink streams authenticated chunks, scrubs chunk buffers on completion/abort/error, and deduplicates bridges', () async {
      // Verify bridge files delegate chunk loops to pumpStreamingDownloadToSink.
      final androidBridgeSrc = File('lib/src/utils/android_saf_bridge.dart')
          .readAsStringSync();
      final appleBridgeSrc = File('lib/src/utils/apple_storage_bridge.dart')
          .readAsStringSync();
      final webDownloadsSrc = File(
        'lib/src/utils/web/web_stream_downloads.dart',
      ).readAsStringSync();
      expect(androidBridgeSrc, contains('pumpStreamingDownloadToSink('));
      expect(
        androidBridgeSrc,
        isNot(contains('readNextStreamingDownloadChunk')),
      );
      expect(appleBridgeSrc, contains('pumpStreamingDownloadToSink('));
      expect(appleBridgeSrc, isNot(contains('readNextStreamingDownloadChunk')));
      expect(
        'pumpStreamingDownloadToSink('.allMatches(webDownloadsSrc).length,
        equals(3),
      );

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

  group('30.19: NativeKeychainBridge Decoupling & Darwin/Android Native Split Hygiene', () {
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

      // Verify PlatformOsKeychainBackend routes per-platform to injected NativeKeychainBridge instances.
      final androidRec = _RecordingKeychainBridge();
      final appleRec = _RecordingKeychainBridge();
      final desktopRec = _RecordingKeychainBridge();
      final backend = PlatformOsKeychainBackend(
        androidBridge: androidRec,
        appleBridge: appleRec,
        desktopBridge: desktopRec,
      );

      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      expect(backend.isSupported, isTrue);
      await backend.writeSecret('acct_a', '  verbatim_secret_android  ');
      expect(
        await backend.readSecret('acct_a'),
        equals('  verbatim_secret_android  '),
      );
      expect(await backend.deleteSecret('acct_a'), isTrue);
      expect(androidRec.writeCalls, equals(1));
      expect(appleRec.writeCalls, equals(0));
      expect(desktopRec.writeCalls, equals(0));

      debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
      expect(backend.isSupported, isTrue);
      await backend.writeSecret('acct_m', '  verbatim_secret_macos  ');
      expect(
        await backend.readSecret('acct_m'),
        equals('  verbatim_secret_macos  '),
      );
      expect(await backend.deleteSecret('acct_m'), isTrue);
      expect(appleRec.writeCalls, equals(1));

      debugDefaultTargetPlatformOverride = TargetPlatform.linux;
      expect(backend.isSupported, isTrue);
      await backend.writeSecret('acct_l', '  verbatim_secret_linux  ');
      expect(
        await backend.readSecret('acct_l'),
        equals('  verbatim_secret_linux  '),
      );
      expect(await backend.deleteSecret('acct_l'), isTrue);
      expect(desktopRec.writeCalls, equals(1));

      final unsupportedDesktop = PlatformOsKeychainBackend(
        desktopBridge: _RecordingKeychainBridge(isSupported: false),
      );
      expect(unsupportedDesktop.isSupported, isFalse);

      debugDefaultTargetPlatformOverride = TargetPlatform.fuchsia;
      expect(backend.isSupported, isFalse);
      expect(() => backend.writeSecret('acct_f', 'x'), throwsUnsupportedError);
      expect(await backend.readSecret('acct_f'), isNull);
      expect(await backend.deleteSecret('acct_f'), isFalse);

      // Verify AndroidKeystoreChannelBridge & AppleKeychainChannelBridge direct wire roundtrip.
      final androidWire = <String, String>{};
      final appleWire = <String, String>{};
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            AndroidKeystoreChannelBridge.defaultChannel,
            (MethodCall call) async {
              final args = (call.arguments as Map).cast<String, Object?>();
              switch (call.method) {
                case 'keystoreWrite':
                  androidWire[args['account']! as String] =
                      args['value']! as String;
                  return true;
                case 'keystoreRead':
                  return androidWire[args['account']! as String];
                case 'keystoreDelete':
                  return androidWire.remove(args['account']! as String) != null;
                default:
                  return null;
              }
            },
          );
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AppleKeychainChannelBridge.defaultChannel, (
            MethodCall call,
          ) async {
            final args = (call.arguments as Map).cast<String, Object?>();
            switch (call.method) {
              case 'keychainWrite':
                appleWire[args['account']! as String] =
                    args['value']! as String;
                return true;
              case 'keychainRead':
                return appleWire[args['account']! as String];
              case 'keychainDelete':
                return appleWire.remove(args['account']! as String) != null;
              default:
                return null;
            }
          });

      const androidChannelBridge = AndroidKeystoreChannelBridge();
      const appleChannelBridge = AppleKeychainChannelBridge();
      await androidChannelBridge.writeSecret(account: 'k1', value: ' v1 ');
      expect(
        await androidChannelBridge.readSecret(account: 'k1'),
        equals(' v1 '),
      );
      expect(await androidChannelBridge.deleteSecret(account: 'k1'), isTrue);

      await appleChannelBridge.writeSecret(account: 'k2', value: ' v2 ');
      expect(
        await appleChannelBridge.readSecret(account: 'k2'),
        equals(' v2 '),
      );
      expect(await appleChannelBridge.deleteSecret(account: 'k2'), isTrue);

      // Backwards-compatible static shims on AndroidSafBridge & AppleStorageBridge still delegate cleanly.
      await AndroidSafBridge.keystoreWrite(account: 'k3', value: 'v3');
      expect(await AndroidSafBridge.keystoreRead(account: 'k3'), equals('v3'));
      await AppleStorageBridge.keychainWrite(account: 'k4', value: 'v4');
      expect(
        await AppleStorageBridge.keychainRead(account: 'k4'),
        equals('v4'),
      );
    });

    test('Darwin S3nomiKeychainHandler.swift and Android MainActivity/SafStorageHandler/AndroidKeystoreHandler satisfy 30.19 invariants', () {
      // 1. Unified Darwin S3nomiKeychainHandler.swift & Xcode project registration
      final swiftHandlerFile = File('ios/Runner/S3nomiKeychainHandler.swift');
      expect(swiftHandlerFile.existsSync(), isTrue);
      final swiftHandlerSrc = swiftHandlerFile.readAsStringSync();
      expect(swiftHandlerSrc, contains('com.s3nomi.app.keychain'));
      expect(swiftHandlerSrc, contains('queue.async'));
      expect(swiftHandlerSrc, contains('DispatchQueue.main.async'));
      expect(swiftHandlerSrc, contains('#if os(iOS)'));
      expect(
        swiftHandlerSrc,
        contains('kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly'),
      );
      expect(swiftHandlerSrc, contains('SecItemUpdate'));
      expect(swiftHandlerSrc, contains('SecItemAdd'));
      expect(swiftHandlerSrc, contains('SecItemCopyMatching'));
      expect(swiftHandlerSrc, contains('SecItemDelete'));

      final iosAppDelegate = File('ios/Runner/AppDelegate.swift')
          .readAsStringSync();
      final macWindow = File('macos/Runner/MainFlutterWindow.swift')
          .readAsStringSync();
      for (final (label, src) in <(String, String)>[
        ('ios/Runner/AppDelegate.swift', iosAppDelegate),
        ('macos/Runner/MainFlutterWindow.swift', macWindow),
      ]) {
        expect(src, contains('S3nomiKeychainHandler'), reason: label);
        expect(
          src,
          isNot(contains('SecItemCopyMatching')),
          reason: '$label must delegate SecItem* to S3nomiKeychainHandler',
        );
        expect(
          src,
          isNot(contains('SecItemAdd')),
          reason: '$label must delegate SecItem* to S3nomiKeychainHandler',
        );
        expect(
          src,
          isNot(contains('SecItemUpdate')),
          reason: '$label must delegate SecItem* to S3nomiKeychainHandler',
        );
        expect(
          src,
          isNot(contains('SecItemDelete')),
          reason: '$label must delegate SecItem* to S3nomiKeychainHandler',
        );
      }
      // Verify macOS MainFlutterWindow runs getAppDownloadsDir on background ioQueue (never main UI thread).
      expect(macWindow, contains('ioQueue.async'));
      expect(macWindow, contains('DispatchQueue.main.async'));

      final iosPbx = File('ios/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      final macPbx = File('macos/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      expect(iosPbx, contains('S3nomiKeychainHandler.swift in Sources'));
      expect(macPbx, contains('S3nomiKeychainHandler.swift in Sources'));
      expect(macPbx, contains('../../ios/Runner/S3nomiKeychainHandler.swift'));

      // 2. Split Android MainActivity.kt, SafStorageHandler.kt, and AndroidKeystoreHandler.kt
      final mainActivityLines = File(
        'android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt',
      ).readAsLinesSync();
      expect(mainActivityLines.length, lessThanOrEqualTo(160));
      final mainActivitySrc = mainActivityLines.join('\n');
      expect(mainActivitySrc, contains('FlutterFragmentActivity'));
      expect(
        mainActivitySrc,
        contains('ActivityResultContracts.StartActivityForResult'),
      );
      expect(mainActivitySrc, contains('registerForActivityResult'));
      expect(mainActivitySrc, isNot(contains('startActivityForResult')));
      expect(mainActivitySrc, isNot(contains('onActivityResult')));
      expect(mainActivitySrc, isNot(contains('DEPRECATION')));

      final safHandlerSrc = File(
        'android/app/src/main/kotlin/com/s3nomi/app/SafStorageHandler.kt',
      ).readAsStringSync();
      expect(safHandlerSrc, contains('directoryCache'));
      expect(safHandlerSrc, contains('queryDirectoryChildrenByName'));
      expect(safHandlerSrc, contains('byName.putIfAbsent'));

      final keystoreHandlerSrc = File(
        'android/app/src/main/kotlin/com/s3nomi/app/AndroidKeystoreHandler.kt',
      ).readAsStringSync();
      expect(keystoreHandlerSrc, contains('com.s3nomi.app.keystore_master_v1'));
      expect(keystoreHandlerSrc, contains('com.s3nomi.app.keystore_blobs_v1'));
      expect(keystoreHandlerSrc, contains('AES/GCM/NoPadding'));
      expect(keystoreHandlerSrc, contains('plain.fill(0)'));
    });
  });
}
