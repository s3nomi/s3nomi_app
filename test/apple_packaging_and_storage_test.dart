import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

// ignore: depend_on_referenced_packages
import 'package:file_picker_darwin/file_picker_darwin.dart';
// ignore: depend_on_referenced_packages
import 'package:file_picker_platform_interface/file_picker_platform_interface.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/apple_storage_bridge.dart';
import 'package:s3nomi_app/src/utils/background_transfer_keepalive.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

/// Deterministic simulation of `ios/Runner/AppDelegate.swift` (`S3nomiIosStorageBridge`)
/// and `macos/Runner/MainFlutterWindow.swift` on `MethodChannel('com.s3nomi.app/apple_storage')`.
class FakeAppleStorageProvider {
  String appDownloadsDir;
  bool cancelNextExport = false;
  bool cancelNextDirectoryPick = false;
  String? nextPickedDirectoryPath;
  String nextPickedDirectoryDisplayName = 'iCloudVault';

  int _nextHandle = 500;
  final Map<int, BytesBuilder> _openExports = <int, BytesBuilder>{};
  final Map<int, String> _openExportNames = <int, String>{};
  final Map<String, Uint8List> exportedFiles = <String, Uint8List>{};
  final Set<int> abortedHandles = <int>{};

  final Set<int> activeSecurityScopedHandles = <int>{};
  final List<int> acquiredSecurityScopedHandles = <int>[];
  final List<int> releasedSecurityScopedHandles = <int>[];
  final Set<int> activeBackgroundTasks = <int>{};
  int acquiredBackgroundTaskCount = 0;
  int endedBackgroundTaskCount = 0;
  int scrubPickerTempCalls = 0;

  FakeAppleStorageProvider({required this.appDownloadsDir});

  Future<Object?> handleMethodCall(MethodCall call) async {
    final args =
        (call.arguments as Map?)?.cast<String, Object?>() ??
        const <String, Object?>{};
    switch (call.method) {
      case 'getAppDownloadsDir':
        return appDownloadsDir;

      case 'openExportWriteStream':
        final fileName = (args['fileName'] as String?) ?? 'download.bin';
        final id = _nextHandle++;
        _openExports[id] = BytesBuilder(copy: false);
        _openExportNames[id] = fileName;
        return <String, Object?>{'handleId': id, 'fileName': fileName};

      case 'writeExportStreamChunk':
        final id = args['handleId'] as int;
        final bytes = args['bytes'] as Uint8List;
        final builder = _openExports[id];
        if (builder == null) {
          throw PlatformException(
            code: 'invalid_handle',
            message: 'No open iOS export stream $id',
          );
        }
        builder.add(Uint8List.fromList(bytes));
        return bytes.length;

      case 'finishAndPresentExportStream':
        final id = args['handleId'] as int;
        final builder = _openExports.remove(id);
        final fileName = _openExportNames.remove(id);
        if (builder == null || fileName == null) {
          throw PlatformException(
            code: 'invalid_handle',
            message: 'No open iOS export stream $id',
          );
        }
        if (cancelNextExport) {
          cancelNextExport = false;
          return null;
        }
        exportedFiles[fileName] = builder.takeBytes();
        return fileName;

      case 'abortExportWriteStream':
        final id = args['handleId'] as int?;
        if (id != null) {
          _openExports.remove(id);
          _openExportNames.remove(id);
          abortedHandles.add(id);
        }
        return true;

      case 'pickSecurityScopedDirectory':
        if (cancelNextDirectoryPick || nextPickedDirectoryPath == null) {
          cancelNextDirectoryPick = false;
          return null;
        }
        final id = _nextHandle++;
        activeSecurityScopedHandles.add(id);
        acquiredSecurityScopedHandles.add(id);
        return <String, Object?>{
          'handleId': id,
          'path': nextPickedDirectoryPath!,
          'displayName': nextPickedDirectoryDisplayName,
        };

      case 'releaseSecurityScopedDirectory':
        final id = args['handleId'] as int?;
        if (id != null && activeSecurityScopedHandles.remove(id)) {
          releasedSecurityScopedHandles.add(id);
        }
        return true;

      case 'scrubPickerTempFiles':
        scrubPickerTempCalls++;
        return true;

      case 'beginBackgroundTransferTask':
        final id = _nextHandle++;
        activeBackgroundTasks.add(id);
        acquiredBackgroundTaskCount++;
        return id;

      case 'endBackgroundTransferTask':
        final id = args['taskId'] as int?;
        if (id != null && activeBackgroundTasks.remove(id)) {
          endedBackgroundTaskCount++;
        }
        return true;

      default:
        throw MissingPluginException('Unhandled method ${call.method}');
    }
  }
}

Widget _wrapExplorer(S3NomiSession session) {
  return MaterialApp(
    localizationsDelegates: s3nomiLocalizationsDelegates,
    supportedLocales: AppLocalizations.supportedLocales,
    home: Scaffold(
      body: StorageExplorerView(session: session, onInspectDurability: (_) {}),
    ),
  );
}

Future<String> _copyBoundObjectAcrossMockServers({
  required String uploadEndpoint,
  required String downloadEndpoint,
  required String bucket,
  required String key,
}) {
  return Isolate.run(() async {
    final http = HttpClient()..findProxy = (_) => 'DIRECT';
    try {
      final getReq = await http.getUrl(
        Uri.parse('$uploadEndpoint/$bucket/$key'),
      );
      final getResp = await getReq.close();
      if (getResp.statusCode != 200) {
        throw StateError('GET failed: ${getResp.statusCode}');
      }
      final tag = getResp.headers.value('x-amz-meta-s3n-bind');
      if (tag == null || tag.length != 64) {
        throw StateError('Missing/invalid x-amz-meta-s3n-bind: $tag');
      }
      final builder = BytesBuilder(copy: false);
      await for (final chunk in getResp) {
        builder.add(chunk);
      }
      final wireBytes = builder.takeBytes();

      final putReq = await http.putUrl(
        Uri.parse('$downloadEndpoint/$bucket/$key'),
      );
      putReq.headers.set('x-amz-meta-s3n-bind', tag);
      putReq.contentLength = wireBytes.length;
      putReq.add(wireBytes);
      final putResp = await putReq.close();
      await putResp.drain<void>();
      if (putResp.statusCode != 200) {
        throw StateError('PUT failed: ${putResp.statusCode}');
      }
      return tag;
    } finally {
      http.close(force: true);
    }
  });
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
        .setMockMethodCallHandler(AppleStorageBridge.channel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('miguelruivo.flutter.plugins.filepicker'),
          null,
        );
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel('desktop_drop'), null);
  });

  group('iOS & macOS Storage Bridge, Streaming Export, Security Scope & Drop Cleanup', () {
    test('initAppleDownloadsDirBridge registers iOS Documents/ and macOS ~/Downloads for downloadObjectToDownloadsFolder', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_apple_bridge_dl_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final iosDocsDir = Directory('${tempDir.path}/Documents')
        ..createSync(recursive: true);
      final fakeApple = FakeAppleStorageProvider(
        appDownloadsDir: iosDocsDir.path,
      );
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            AppleStorageBridge.channel,
            fakeApple.handleMethodCall,
          );

      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);

      await withGlobalDownloadsOverrideLock(() async {
        try {
          final registeredIos =
              await AppleStorageBridge.initAppleDownloadsDirBridge();
          expect(registeredIos, equals(iosDocsDir.path));
          expect(getPlatformDownloadsDir(), equals(iosDocsDir.path));
          session.setDownloadsDirOverride(path: registeredIos!);
        } finally {
          setPlatformDownloadsDirOverride(path: null);
        }
      });

      final expectedBytes = Uint8List.fromList(
        utf8.encode('iOS Files-app Documents container download roundtrip'),
      );
      await session.uploadObject(
        key: 'ios/vault_doc.txt',
        rawBytes: expectedBytes,
      );

      final savedPath = await session.downloadObjectToDownloadsFolder(
        key: 'ios/vault_doc.txt',
      );
      expect(savedPath.startsWith(iosDocsDir.path), isTrue);
      expect(File(savedPath).readAsBytesSync(), equals(expectedBytes));
    });

    testWidgets(
      'iOS single-file download streams via UIDocumentPicker export sheet, handles cancel cleanly, and aborts on failure',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_ios_export_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakeApple = FakeAppleStorageProvider(
          appDownloadsDir: tempDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AppleStorageBridge.channel,
              fakeApple.handleMethodCall,
            );

        final baseCfg = mockServer.config();
        final session = S3NomiSession(config: baseCfg);
        final payloadBytes = Uint8List.fromList(
          List<int>.generate(96 * 1024, (i) => (i * 29 + 11) & 0xff),
        );
        await tester.runAsync(
          () => session.uploadObject(
            key: 'docs/quarterly_statement.pdf',
            rawBytes: payloadBytes,
          ),
        );
        session.selectBucket(name: baseCfg.bucket);

        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        // Navigate into docs/
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        // 1. User cancels iOS Save-to-Files sheet -> returns cleanly with zero error snackbar.
        fakeApple.cancelNextExport = true;
        await tester.tap(
          find.byKey(AppKeys.fileTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFile));
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 100)),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.snackbarDownloadFailed), findsNothing);
        expect(fakeApple.exportedFiles, isEmpty);

        // 2. User confirms iOS Save-to-Files sheet -> streams decrypted bytes and shows success snackbar.
        await tester.tap(
          find.byKey(AppKeys.fileTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFile));
        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.snackbarDownloadSuccess),
        );

        expect(find.byKey(AppKeys.snackbarDownloadSuccess), findsOneWidget);
        expect(
          fakeApple.exportedFiles['quarterly_statement.pdf'],
          equals(payloadBytes),
        );
        expect(fakeApple.acquiredBackgroundTaskCount, greaterThanOrEqualTo(1));
        expect(
          fakeApple.endedBackgroundTaskCount,
          equals(fakeApple.acquiredBackgroundTaskCount),
        );
        expect(fakeApple.activeBackgroundTasks, isEmpty);

        // 3. Wrong passphrase fails AEAD verification on Chunk 0 without leaving exported files.
        final wrongSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: baseCfg.endpoint,
            tenant: baseCfg.tenant,
            bucket: baseCfg.bucket,
            accessKey: baseCfg.accessKey,
            secretKey: baseCfg.secretKey,
            passphrase: 'WrongIOSPassphrase!MustFailAEAD',
          ),
        );
        await tester.runAsync(() async {
          await expectLater(
            () => AppleStorageBridge.streamDownloadObjectOnIOS(
              session: wrongSession,
              key: 'docs/quarterly_statement.pdf',
              suggestedFileName: 'bad_attempt.pdf',
              bucket: baseCfg.bucket,
            ),
            throwsA(anything),
          );
        });
        expect(fakeApple.exportedFiles.containsKey('bad_attempt.pdf'), isFalse);
      },
    );

    testWidgets(
      'iOS folder upload and folder download acquire and release security-scoped directory tokens across transfers',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_ios_scoped_folder_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final sourceFolder = Directory('${tempDir.path}/iCloudSource')
          ..createSync(recursive: true);
        Directory('${sourceFolder.path}/sub').createSync(recursive: true);
        Directory('${sourceFolder.path}/empty_notes')
            .createSync(recursive: true);
        final rootBytes = Uint8List.fromList(
          utf8.encode('iOS security-scoped folder root file'),
        );
        final subBytes = Uint8List.fromList(
          utf8.encode('iOS security-scoped nested file'),
        );
        File('${sourceFolder.path}/readme.txt').writeAsBytesSync(rootBytes);
        File('${sourceFolder.path}/sub/data.json').writeAsBytesSync(subBytes);

        final destParent = Directory('${tempDir.path}/iCloudDest')
          ..createSync(recursive: true);

        final fakeApple =
            FakeAppleStorageProvider(appDownloadsDir: tempDir.path)
              ..nextPickedDirectoryPath = sourceFolder.path
              ..nextPickedDirectoryDisplayName = 'iCloudSource';
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AppleStorageBridge.channel,
              fakeApple.handleMethodCall,
            );

        final session = S3NomiSession(config: mockServer.config());
        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        // 1. iOS folder upload via security-scoped directory picker.
        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnPickFolder));

        for (int i = 0; i < 60; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
          final keys = session.listObjects().map((o) => o.key).toSet();
          if (keys.contains('iCloudSource/readme.txt') &&
              keys.contains('iCloudSource/sub/data.json') &&
              keys.contains('iCloudSource/empty_notes/')) {
            break;
          }
        }
        await tester.pumpAndSettleAsync();

        expect(fakeApple.acquiredSecurityScopedHandles.length, equals(1));
        expect(fakeApple.releasedSecurityScopedHandles.length, equals(1));
        expect(fakeApple.activeSecurityScopedHandles, isEmpty);

        // 2. iOS folder download into security-scoped destination folder.
        fakeApple
          ..nextPickedDirectoryPath = destParent.path
          ..nextPickedDirectoryDisplayName = 'iCloudDest';
        ScaffoldMessenger.of(tester.element(find.byType(StorageExplorerView)))
            .clearSnackBars();
        await tester.pump();

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.snackbarDownloadFolderSuccess),
        );

        expect(
          File('${destParent.path}/iCloudSource/readme.txt').readAsBytesSync(),
          equals(rootBytes),
        );
        expect(
          File('${destParent.path}/iCloudSource/sub/data.json')
              .readAsBytesSync(),
          equals(subBytes),
        );
        expect(
          Directory('${destParent.path}/iCloudSource/empty_notes').existsSync(),
          isTrue,
        );
        expect(fakeApple.acquiredSecurityScopedHandles.length, equals(2));
        expect(fakeApple.releasedSecurityScopedHandles.length, equals(2));
        expect(fakeApple.activeSecurityScopedHandles, isEmpty);
        expect(fakeApple.acquiredBackgroundTaskCount, greaterThanOrEqualTo(2));
        expect(
          fakeApple.endedBackgroundTaskCount,
          equals(fakeApple.acquiredBackgroundTaskCount),
        );
        expect(fakeApple.activeBackgroundTasks, isEmpty);

        await tester.pump(const Duration(seconds: 3));
      },
    );

    testWidgets(
      'iOS FilePicker.pickFiles scrubs cleartext flutter_file_picker temporary copy and clears picker temp dirs',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_ios_picker_scrub_',
        );
        final previousPickerPlatform = FilePickerPlatform.instance;
        FilePickerDarwin.registerWith();
        addTearDown(() {
          FilePickerPlatform.instance = previousPickerPlatform;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakeApple = FakeAppleStorageProvider(
          appDownloadsDir: tempDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AppleStorageBridge.channel,
              fakeApple.handleMethodCall,
            );

        final fakeIosPickerDir = Directory(
          '${tempDir.path}/tmp/flutter_file_picker/uuid-ios-1',
        )..createSync(recursive: true);
        final cachedCleartextFile = File(
          '${fakeIosPickerDir.path}/confidential_key_backup.txt',
        );
        final sensitiveBytes = utf8.encode(
          'IOS_CLEARTEXT_TEMP_COPY_MUST_BE_SCRUBBED',
        );
        cachedCleartextFile.writeAsBytesSync(sensitiveBytes);

        int clearCalls = 0;
        const pickerChannel = MethodChannel(
          'miguelruivo.flutter.plugins.filepicker',
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(pickerChannel, (call) async {
              if (call.method == 'any') {
                return <Map<String, Object?>>[
                  <String, Object?>{
                    'path': cachedCleartextFile.path,
                    'name': 'confidential_key_backup.txt',
                    'size': sensitiveBytes.length,
                  },
                ];
              }
              if (call.method == 'clear') {
                clearCalls++;
                return null;
              }
              return null;
            });

        final session = S3NomiSession(config: mockServer.config());
        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnPickFiles));

        for (int i = 0; i < 40; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
          if (clearCalls > 0 && fakeApple.scrubPickerTempCalls > 0) break;
        }
        await tester.pumpAndSettleAsync();

        expect(cachedCleartextFile.existsSync(), isFalse);
        expect(clearCalls, greaterThanOrEqualTo(1));
        expect(fakeApple.scrubPickerTempCalls, greaterThanOrEqualTo(1));

        final roundTrip = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: 'confidential_key_backup.txt',
          ),
        );
        expect(
          roundTrip!.intoBytes(),
          equals(Uint8List.fromList(sensitiveBytes)),
        );
      },
    );

    testWidgets(
      'macOS sandboxed DropTarget acquires/releases extraAppleBookmark security scope and scrubs Drops/ promised files',
      variant: TargetPlatformVariant.only(TargetPlatform.macOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_macos_drop_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final droppedFolder = Directory('${tempDir.path}/FinderProject')
          ..createSync(recursive: true);
        final folderFileBytes = Uint8List.fromList(
          utf8.encode('Sandboxed Finder folder drop!'),
        );
        File('${droppedFolder.path}/main.rs').writeAsBytesSync(folderFileBytes);

        final promiseDir = Directory(
          '${tempDir.path}/Drops/20261121_120000_000Z',
        )..createSync(recursive: true);
        final promisedFile = File('${promiseDir.path}/mail_attachment.txt');
        final promisedBytes = Uint8List.fromList(
          utf8.encode('Promised file from macOS Mail!'),
        );
        promisedFile.writeAsBytesSync(promisedBytes);

        final fakeBookmark = Uint8List.fromList(<int>[
          0x62,
          0x6F,
          0x6F,
          0x6B,
          0x01,
          0x02,
        ]);
        int startBookmarkCalls = 0;
        int stopBookmarkCalls = 0;
        bool scopeCurrentlyOpen = false;

        const dropChannel = MethodChannel('desktop_drop');
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(dropChannel, (call) async {
              if (call.method == 'startAccessingSecurityScopedResource') {
                startBookmarkCalls++;
                scopeCurrentlyOpen = true;
                return true;
              }
              if (call.method == 'stopAccessingSecurityScopedResource') {
                stopBookmarkCalls++;
                scopeCurrentlyOpen = false;
                return true;
              }
              return null;
            });

        final session = S3NomiSession(config: mockServer.config());
        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        Future<void> sendNativeDropMsg(String method, Object? arguments) async {
          final encoded = const StandardMethodCodec().encodeMethodCall(
            MethodCall(method, arguments),
          );
          await TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .handlePlatformMessage('desktop_drop', encoded, (_) {});
        }

        // Simulate macOS native DropTarget drag enter + performOperation_macos
        await sendNativeDropMsg('entered', <double>[100.0, 100.0]);
        await tester.pump();
        await sendNativeDropMsg(
          'performOperation_macos',
          <Map<String, Object?>>[
            <String, Object?>{
              'path': droppedFolder.path,
              'apple-bookmark': fakeBookmark,
              'isDirectory': true,
              'fromPromise': false,
            },
            <String, Object?>{
              'path': promisedFile.path,
              'apple-bookmark': null,
              'isDirectory': false,
              'fromPromise': true,
            },
          ],
        );

        for (int i = 0; i < 60; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
          final keys = session.listObjects().map((o) => o.key).toSet();
          if (keys.contains('FinderProject/main.rs') &&
              keys.contains('mail_attachment.txt') &&
              stopBookmarkCalls >= 1 &&
              !promisedFile.existsSync()) {
            break;
          }
        }
        await tester.pumpAndSettleAsync();

        expect(startBookmarkCalls, equals(1));
        expect(stopBookmarkCalls, equals(1));
        expect(scopeCurrentlyOpen, isFalse);
        expect(promisedFile.existsSync(), isFalse);
        // Original Finder folder outside container MUST NOT be deleted!
        expect(File('${droppedFolder.path}/main.rs').existsSync(), isTrue);

        final pFolderFile = await tester.runAsync(
          () => session.downloadObjectToPayload(key: 'FinderProject/main.rs'),
        );
        expect(pFolderFile!.intoBytes(), equals(folderFileBytes));

        final pPromised = await tester.runAsync(
          () => session.downloadObjectToPayload(key: 'mail_attachment.txt'),
        );
        expect(pPromised!.intoBytes(), equals(promisedBytes));
      },
    );

    testWidgets(
      'Cupertino upload action sheet on narrow 375dp iPhone under 2.0x text scaling renders with zero RenderFlex overflow',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        tester.view.physicalSize = const Size(375 * 2.0, 812 * 2.0);
        tester.view.devicePixelRatio = 2.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(config: mockServer.config());
        await tester.pumpWidget(
          MediaQuery(
            data: const MediaQueryData(
              size: Size(375, 812),
              textScaler: TextScaler.linear(2.0),
            ),
            child: _wrapExplorer(session),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.sheetUploadPicker), findsOneWidget);
        expect(find.byKey(AppKeys.btnPickFiles), findsOneWidget);
        expect(find.byKey(AppKeys.btnPickFolder), findsOneWidget);
        expect(find.byKey(AppKeys.btnOpenCustomPayload), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'iOS UploadDialog Browse File scrubs cleartext flutter_file_picker copy and uploads round-trip',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_ios_studio_browse_',
        );
        final previousPickerPlatform = FilePickerPlatform.instance;
        FilePickerDarwin.registerWith();
        addTearDown(() {
          FilePickerPlatform.instance = previousPickerPlatform;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakeApple = FakeAppleStorageProvider(
          appDownloadsDir: tempDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AppleStorageBridge.channel,
              fakeApple.handleMethodCall,
            );

        final fakeIosPickerDir = Directory(
          '${tempDir.path}/tmp/flutter_file_picker/uuid-studio-ios',
        )..createSync(recursive: true);
        final cachedFile = File('${fakeIosPickerDir.path}/ios_vault_note.txt');
        final iosBytes = utf8.encode(
          'IOS_PAYLOAD_STUDIO_BROWSE_CLEARTEXT_SCRUB',
        );
        cachedFile.writeAsBytesSync(iosBytes);

        int clearCalls = 0;
        const pickerChannel = MethodChannel(
          'miguelruivo.flutter.plugins.filepicker',
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(pickerChannel, (call) async {
              if (call.method == 'any') {
                return <Map<String, Object?>>[
                  <String, Object?>{
                    'path': cachedFile.path,
                    'name': 'ios_vault_note.txt',
                    'size': iosBytes.length,
                  },
                ];
              }
              if (call.method == 'clear') {
                clearCalls++;
                return null;
              }
              return null;
            });

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
        final uploaded = <ObjectMetadata>[];

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: session.currentBucket(),
                prefix: 'ios_studio',
                session: session,
                onUploaded: uploaded.add,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.btnBrowseLocalFile));
        await tester.pumpAndSettleAsync();

        expect(cachedFile.existsSync(), isFalse);
        expect(clearCalls, greaterThanOrEqualTo(1));
        expect(fakeApple.scrubPickerTempCalls, greaterThanOrEqualTo(1));
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputLocalFilePath))
              .controller!
              .text,
          equals('ios_vault_note.txt'),
        );
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploaded.length, equals(1));
        final roundTrip = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: 'ios_studio/ios_vault_note.txt',
          ),
        );
        expect(roundTrip!.intoBytes(), equals(Uint8List.fromList(iosBytes)));
      },
    );

    test('iOS AppDelegate sweeps stale s3nomi_export staging dirs with zero-scrub, symlink guards, and active stream exclusion (31.6)', () {
      final swiftSource = File('ios/Runner/AppDelegate.swift')
          .readAsStringSync();

      expect(swiftSource, contains('sweepStaleExportStagingDirectories'));
      expect(swiftSource, contains('s3nomi_export'));
      expect(swiftSource, contains('isSymbolicLinkKey'));
      expect(swiftSource, contains('lstat('));
      expect(swiftSource, contains('O_NOFOLLOW'));
      expect(swiftSource, contains('Darwin.fsync'));
      expect(swiftSource, contains('activeExportDirectoryPathsSnapshot'));
      expect(swiftSource, contains('openExportStreams'));
      expect(swiftSource, contains('stateLock'));

      // Invoked both on startup (S3nomiIosStorageBridge.init / getAppDownloadsDir) and scrubPickerTempFiles
      final initBlockStart = swiftSource.indexOf(
        'init(registrar: FlutterPluginRegistrar)',
      );
      final deinitStart = swiftSource.indexOf('deinit {', initBlockStart);
      expect(initBlockStart, greaterThan(0));
      expect(deinitStart, greaterThan(initBlockStart));
      expect(
        swiftSource.substring(initBlockStart, deinitStart),
        contains('sweepStaleExportStagingDirectories()'),
      );

      final scrubStart = swiftSource.indexOf(
        'private func handleScrubPickerTempFiles',
      );
      final scrubEnd = swiftSource.indexOf('func documentPicker(', scrubStart);
      expect(scrubStart, greaterThan(0));
      expect(scrubEnd, greaterThan(scrubStart));
      expect(
        swiftSource.substring(scrubStart, scrubEnd),
        contains('sweepStaleExportStagingDirectories()'),
      );
    });

    testWidgets(
      'iOS background transfer task releases on wrong-passphrase AEAD failure and cancels active transfers on onBackgroundTransferExpiring',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_ios_bg_expire_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakeApple = FakeAppleStorageProvider(
          appDownloadsDir: tempDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AppleStorageBridge.channel,
              fakeApple.handleMethodCall,
            );

        final uploadServer = await tester.runAsync(
          () => MockS3Server.start(verifySigV4: false),
        );
        addTearDown(uploadServer!.stop);
        final downloadServer = await tester.runAsync(
          () => MockS3Server.start(verifySigV4: false),
        );
        addTearDown(downloadServer!.stop);

        final uploadCfg = uploadServer.config();
        final uploadSession = S3NomiSession(config: uploadCfg);
        addTearDown(uploadSession.dispose);
        final plaintext = Uint8List.fromList(
          utf8.encode('ENCRYPTED_IOS_BUDGET'),
        );
        await tester.runAsync(() async {
          await uploadSession.uploadObject(
            key: 'secrets/budget.pdf',
            rawBytes: plaintext,
          );
          final okPayload = await uploadSession.downloadObjectToPayload(
            key: 'secrets/budget.pdf',
          );
          try {
            expect(okPayload.intoBytes(), equals(plaintext));
          } finally {
            okPayload.dispose();
          }

          // Copy the genuine S3N\x03 ciphertext + genuine x-amz-meta-s3n-bind
          // tag onto a fresh isolated endpoint (no .s3nomi-vault-epoch.v3 and
          // local_clock == 0) so wrongSession mounts ExplorerView and fails on
          // the object download path specifically due to the wrong passphrase.
          // Run in a short-lived isolate so TestWidgetsFlutterBinding's mock
          // HttpOverrides (which returns 400 for Dart HttpClient) is bypassed.
          final wireBudgetKey = uploadSession.encodeWireObjectKey(
            key: 'secrets/budget.pdf',
            bucket: uploadCfg.bucket,
          );
          final bindTag = await _copyBoundObjectAcrossMockServers(
            uploadEndpoint: uploadServer.endpoint,
            downloadEndpoint: downloadServer.endpoint,
            bucket: uploadCfg.bucket,
            key: wireBudgetKey,
          );
          expect(bindTag, matches(RegExp(r'^[0-9a-f]{64}$')));

          // Prove the right passphrase still decrypts and verifies s3n-bind on downloadServer.
          final rightVerifySession = S3NomiSession(
            config: ConnectionConfig(
              endpoint: downloadServer.endpoint,
              tenant: uploadCfg.tenant,
              bucket: uploadCfg.bucket,
              accessKey: uploadCfg.accessKey,
              secretKey: uploadCfg.secretKey,
              passphrase: uploadCfg.passphrase,
            ),
          );
          try {
            final verifiedPayload = await rightVerifySession
                .downloadObjectToPayload(key: 'secrets/budget.pdf');
            try {
              expect(verifiedPayload.intoBytes(), equals(plaintext));
            } finally {
              verifiedPayload.dispose();
            }
          } finally {
            rightVerifySession.dispose();
          }
        });

        // 1. Wrong-passphrase download failure through SingleFileTransferService still releases background task.
        final wrongSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: downloadServer.endpoint,
            tenant: uploadCfg.tenant,
            bucket: uploadCfg.bucket,
            accessKey: uploadCfg.accessKey,
            secretKey: uploadCfg.secretKey,
            passphrase: 'WrongIOSPassphrase!MustFailAEAD',
          ),
        );
        addTearDown(wrongSession.dispose);
        wrongSession.selectBucket(name: uploadCfg.bucket);
        await tester.runAsync(() => wrongSession.warmVaultKey());

        await tester.pumpWidget(_wrapExplorer(wrongSession));
        await pumpUntilFound(tester, find.byKey(AppKeys.folderTile(0)));
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        await tester.tap(
          find.byKey(AppKeys.fileTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFile));
        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.snackbarDownloadFailed),
        );
        final snackTexts = tester
            .widgetList<Text>(
              find.descendant(
                of: find.byKey(AppKeys.snackbarDownloadFailed),
                matching: find.byType(Text),
              ),
            )
            .map((t) => t.data ?? '')
            .join(' ');
        expect(
          snackTexts,
          isNot(contains('Missing required x-amz-meta-s3n-bind')),
        );

        expect(fakeApple.acquiredBackgroundTaskCount, greaterThanOrEqualTo(1));
        expect(
          fakeApple.endedBackgroundTaskCount,
          equals(fakeApple.acquiredBackgroundTaskCount),
        );
        expect(fakeApple.activeBackgroundTasks, isEmpty);

        // 2. Active transfer registers expiration listener; iOS onBackgroundTransferExpiring cancels cleanly.
        final baseCfg = mockServer.config();
        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);
        final slowSession = S3NomiSession(config: baseCfg);
        addTearDown(slowSession.dispose);

        late BuildContext hostCtx;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Builder(
                builder: (ctx) {
                  hostCtx = ctx;
                  return const SizedBox.expand();
                },
              ),
            ),
          ),
        );

        final downloadStarted = Completer<void>();
        final downloadReleased = Completer<void>();
        bool cancelCallbackInvoked = false;
        ctrl.registerCancel(() {
          cancelCallbackInvoked = true;
          if (!downloadReleased.isCompleted) {
            downloadReleased.complete();
          }
        });

        final service = SingleFileTransferService(
          host: ExplorerTransferHost(
            getSession: () => slowSession,
            getBucketSwitchGeneration: () => 0,
            getCurrentPrefix: () => '',
            setCurrentPrefixRaw: (_) {},
            getSubfolders: () => const <String>[],
            getFastMode: () => true,
            getSyncInProgress: () => false,
            getMaxWorkers: () => 2,
            isMounted: () => true,
            isSameBucketSession: (_, _) => true,
            refreshLocalState: () {},
            loadStateFromRust: ({bool syncGateway = true}) async {},
            syncRemotePrefixIntoSession: (_, _) async {},
          ),
          controller: ctrl,
          downloadSaver:
              ({
                required session,
                required key,
                required leafName,
                required bucket,
              }) async {
                if (!downloadStarted.isCompleted) downloadStarted.complete();
                await downloadReleased.future;
                return null;
              },
        );

        final beforeAcquire = fakeApple.acquiredBackgroundTaskCount;
        var downloadDone = false;
        unawaited(
          service
              .downloadObject(hostCtx, 'secrets/budget.pdf')
              .then((_) => downloadDone = true),
        );
        for (
          int i = 0;
          i < 40 &&
              (!downloadStarted.isCompleted ||
                  fakeApple.activeBackgroundTasks.isEmpty);
          i++
        ) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 10)),
          );
          await tester.pump();
        }
        expect(downloadStarted.isCompleted, isTrue);
        expect(
          fakeApple.acquiredBackgroundTaskCount,
          greaterThan(beforeAcquire),
        );
        expect(fakeApple.activeBackgroundTasks, isNotEmpty);

        final activeTaskId = fakeApple.activeBackgroundTasks.first;
        final encoded = const StandardMethodCodec().encodeMethodCall(
          MethodCall('onBackgroundTransferExpiring', <String, Object?>{
            'taskId': activeTaskId,
          }),
        );
        await tester.runAsync(
          () => TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .handlePlatformMessage(
                AppleStorageBridge.channel.name,
                encoded,
                (_) {},
              ),
        );
        for (int i = 0; i < 40 && !downloadDone; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 10)),
          );
          await tester.pump();
        }
        await tester.runAsync(
          () => BackgroundTransferKeepalive.instance.debugPendingTransitions,
        );
        await tester.pump();

        expect(downloadDone, isTrue);
        expect(cancelCallbackInvoked, isTrue);
        expect(fakeApple.activeBackgroundTasks, isEmpty);
        expect(
          fakeApple.endedBackgroundTaskCount,
          equals(fakeApple.acquiredBackgroundTaskCount),
        );
      },
    );

    test('iOS AppDelegate exposes beginBackgroundTransferTask / endBackgroundTransferTask with main-thread safety, single-end lock, expiration callback, and deinit cleanup (31.8)', () {
      final swiftSource = File('ios/Runner/AppDelegate.swift')
          .readAsStringSync();

      expect(swiftSource, contains('activeBackgroundTasks'));
      expect(swiftSource, contains('case "beginBackgroundTransferTask":'));
      expect(swiftSource, contains('case "endBackgroundTransferTask":'));
      expect(
        swiftSource,
        contains('UIApplication.shared.beginBackgroundTask(withName:'),
      );
      expect(swiftSource, contains('UIApplication.shared.endBackgroundTask('));
      expect(swiftSource, contains('onBackgroundTransferExpiring'));
      expect(swiftSource, contains('Thread.isMainThread'));
      expect(swiftSource, contains('DispatchQueue.main.async'));

      final deinitStart = swiftSource.indexOf('deinit {');
      final handleStart = swiftSource.indexOf(
        'private func handle(_ call: FlutterMethodCall',
      );
      expect(deinitStart, greaterThan(0));
      expect(handleStart, greaterThan(deinitStart));
      final deinitBody = swiftSource.substring(deinitStart, handleStart);
      expect(deinitBody, contains('activeBackgroundTasks'));
      expect(deinitBody, contains('endBackgroundTask('));
    });
  });
}
