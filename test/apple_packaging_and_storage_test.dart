import 'dart:convert';
import 'dart:io';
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
import 'package:s3nomi_app/src/utils/apple_storage_bridge.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';
import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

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
  int scrubPickerTempCalls = 0;

  FakeAppleStorageProvider({required this.appDownloadsDir});

  Future<Object?> handleMethodCall(MethodCall call) async {
    final args =
        (call.arguments as Map?)?.cast<String, Object?>() ?? const <String, Object?>{};
    switch (call.method) {
      case 'getAppDownloadsDir':
        return appDownloadsDir;

      case 'openExportWriteStream':
        final fileName = (args['fileName'] as String?) ?? 'download.bin';
        final id = _nextHandle++;
        _openExports[id] = BytesBuilder(copy: false);
        _openExportNames[id] = fileName;
        return <String, Object?>{
          'handleId': id,
          'fileName': fileName,
        };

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

      default:
        throw MissingPluginException('Unhandled method ${call.method}');
    }
  }
}

Future<void> _pumpUntilFound(
  WidgetTester tester,
  Finder finder, {
  int maxIterations = 50,
}) async {
  for (int i = 0; i < maxIterations; i++) {
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
    await tester.pump(const Duration(milliseconds: 50));
    if (finder.evaluate().isNotEmpty) {
      return;
    }
  }
}

Widget _wrapExplorer(S3NomiSession session) {
  return MaterialApp(
    localizationsDelegates: s3nomiLocalizationsDelegates,
    supportedLocales: AppLocalizations.supportedLocales,
    home: Scaffold(
      body: StorageExplorerView(
        session: session,
        onInspectDurability: (_) {},
      ),
    ),
  );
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
        .setMockMethodCallHandler(
      const MethodChannel('desktop_drop'),
      null,
    );
  });

  group('29.2 / 29.21 / 29.22: macOS & iOS Entitlements, Bundle IDs, Plists, Privacy Manifests & Podspecs', () {
    test('macOS Release and DebugProfile entitlements grant outbound network, Downloads, and user-selected file access', () {
      final releaseEnt = File('macos/Runner/Release.entitlements').readAsStringSync();
      final debugEnt = File('macos/Runner/DebugProfile.entitlements').readAsStringSync();

      for (final ent in <String>[releaseEnt, debugEnt]) {
        expect(ent, contains('<key>com.apple.security.app-sandbox</key>'));
        expect(ent, contains('<key>com.apple.security.network.client</key>'));
        expect(ent, contains('<key>com.apple.security.files.downloads.read-write</key>'));
        expect(ent, contains('<key>com.apple.security.files.user-selected.read-write</key>'));
      }

      // Release builds must NOT retain JIT or inbound server entitlements.
      expect(releaseEnt, isNot(contains('com.apple.security.cs.allow-jit')));
      expect(releaseEnt, isNot(contains('com.apple.security.network.server')));

      // Debug/Profile builds keep JIT + VM service server for Flutter tooling.
      expect(debugEnt, contains('<key>com.apple.security.cs.allow-jit</key>'));
      expect(debugEnt, contains('<key>com.apple.security.network.server</key>'));
    });

    test('macOS and iOS Xcode configs use com.s3nomi.app, declare export/Files/ATS/Privacy manifests, and eliminate com.example and com.autonomi', () {
      final appInfo = File('macos/Runner/Configs/AppInfo.xcconfig').readAsStringSync();
      expect(appInfo, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app'));
      expect(appInfo, contains('S3nomi Contributors'));
      expect(appInfo, isNot(contains('com.example')));
      expect(appInfo, isNot(contains('com.autonomi')));
      expect(appInfo, isNot(contains('s3nomiApp')));

      final macPbx = File('macos/Runner.xcodeproj/project.pbxproj').readAsStringSync();
      expect(macPbx, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app.RunnerTests;'));
      expect(macPbx, contains('ORGANIZATIONNAME = "S3nomi";'));
      expect(macPbx, contains('PrivacyInfo.xcprivacy in Resources'));
      expect(macPbx, isNot(contains('com.example')));
      expect(macPbx, isNot(contains('com.autonomi')));
      expect(macPbx, isNot(contains('ORGANIZATIONNAME = "Autonomi"')));
      expect(macPbx, isNot(contains('s3nomiApp')));

      final iosPbx = File('ios/Runner.xcodeproj/project.pbxproj').readAsStringSync();
      expect(iosPbx, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app;'));
      expect(iosPbx, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app.RunnerTests;'));
      expect(iosPbx, contains('ORGANIZATIONNAME = "S3nomi";'));
      expect(iosPbx, contains('PrivacyInfo.xcprivacy in Resources'));
      expect(iosPbx, isNot(contains('com.example')));
      expect(iosPbx, isNot(contains('com.autonomi')));
      expect(iosPbx, isNot(contains('ORGANIZATIONNAME = "Autonomi"')));
      expect(iosPbx, isNot(contains('s3nomiApp')));

      final iosPlist = File('ios/Runner/Info.plist').readAsStringSync();
      expect(iosPlist, contains('<string>S3nomi</string>'));
      expect(
        RegExp(r'<key>ITSAppUsesNonExemptEncryption</key>\s*<false/>').hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>UIFileSharingEnabled</key>\s*<true/>').hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>LSSupportsOpeningDocumentsInPlace</key>\s*<true/>').hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsArbitraryLoads</key>\s*<false/>').hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsLocalNetworking</key>\s*<true/>').hasMatch(iosPlist),
        isTrue,
      );

      final macPlist = File('macos/Runner/Info.plist').readAsStringSync();
      expect(macPlist, contains('<string>S3nomi</string>'));
      expect(
        RegExp(r'<key>ITSAppUsesNonExemptEncryption</key>\s*<false/>').hasMatch(macPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsLocalNetworking</key>\s*<true/>').hasMatch(macPlist),
        isTrue,
      );

      for (final privacyPath in <String>[
        'ios/Runner/PrivacyInfo.xcprivacy',
        'macos/Runner/PrivacyInfo.xcprivacy',
      ]) {
        final privacy = File(privacyPath).readAsStringSync();
        expect(
          RegExp(r'<key>NSPrivacyTracking</key>\s*<false/>').hasMatch(privacy),
          isTrue,
        );
        expect(privacy, contains('NSPrivacyAccessedAPICategoryFileTimestamp'));
        expect(privacy, contains('C617.1'));
        expect(privacy, contains('NSPrivacyAccessedAPICategorySystemBootTime'));
        expect(privacy, contains('35F9.1'));
        expect(privacy, contains('NSPrivacyAccessedAPICategoryUserDefaults'));
        expect(privacy, contains('CA92.1'));
        expect(privacy, isNot(contains('<string>NSPrivacyAccessedAPICategorySystemBootTime</key>')));
        final openStrings = '<string>'.allMatches(privacy).length;
        final closeStrings = '</string>'.allMatches(privacy).length;
        final openKeys = '<key>'.allMatches(privacy).length;
        final closeKeys = '</key>'.allMatches(privacy).length;
        expect(openStrings, equals(closeStrings), reason: '$privacyPath must have balanced <string> tags');
        expect(openKeys, equals(closeKeys), reason: '$privacyPath must have balanced <key> tags');
      }

      final iosAppDelegate = File('ios/Runner/AppDelegate.swift').readAsStringSync();
      expect(iosAppDelegate, contains('com.s3nomi.app/apple_storage'));
      expect(iosAppDelegate, contains('UIDocumentPickerViewController'));
      expect(iosAppDelegate, contains('startAccessingSecurityScopedResource'));
      expect(iosAppDelegate, contains('stopAccessingSecurityScopedResource'));

      final macWindow = File('macos/Runner/MainFlutterWindow.swift').readAsStringSync();
      expect(macWindow, contains('com.s3nomi.app/apple_storage'));
      expect(macWindow, contains('resolvingSymlinksInPath'));

      // Verify zero com.example or com.autonomi occurrences across the entire macos/ and ios/ trees.
      for (final dirName in <String>['macos', 'ios']) {
        for (final entity in Directory(dirName).listSync(recursive: true, followLinks: false)) {
          if (entity is File &&
              (entity.path.endsWith('.plist') ||
                  entity.path.endsWith('.entitlements') ||
                  entity.path.endsWith('.xcconfig') ||
                  entity.path.endsWith('.pbxproj') ||
                  entity.path.endsWith('.swift') ||
                  entity.path.endsWith('.xcprivacy'))) {
            final src = entity.readAsStringSync();
            expect(
              src,
              isNot(contains('com.example')),
              reason: 'Found forbidden com.example identifier in ${entity.path}',
            );
            expect(
              src,
              isNot(contains('com.autonomi')),
              reason: 'Found third-party com.autonomi identifier in ${entity.path}',
            );
          }
        }
      }
    });

    test('rust_builder Darwin podspecs and Cargokit build_pod.sh pass POSIX sh validation, align OS targets, and do not leak env', () {
      final macPodspec = File('rust_builder/macos/rust_lib_s3nomi_app.podspec').readAsStringSync();
      final iosPodspec = File('rust_builder/ios/rust_lib_s3nomi_app.podspec').readAsStringSync();

      expect(macPodspec, contains("s.platform = :osx, '12.0'"));
      expect(iosPodspec, contains("s.platform = :ios, '15.0'"));
      expect(File('rust_builder/cargokit/LICENSE').existsSync(), isTrue);

      for (final podspec in <String>[macPodspec, iosPodspec]) {
        expect(podspec, contains("s.license          = { :file => '../cargokit/LICENSE' }"));
        expect(podspec, isNot(contains('example.com')));
        expect(podspec, isNot(contains('autonomi.com')));
        expect(podspec, isNot(contains('Your Company')));
        expect(
          's.pod_target_xcconfig'.allMatches(podspec).length,
          equals(1),
          reason: 'pod_target_xcconfig must not be assigned twice and silently overwritten',
        );
      }

      final buildPodSh = File('rust_builder/cargokit/build_pod.sh').readAsStringSync();
      expect(
        RegExp(r'^\s*env\s*$', multiLine: true).hasMatch(buildPodSh),
        isFalse,
        reason: 'build_pod.sh must not dump secret CI/host environment variables via bare env',
      );
      expect(buildPodSh, contains('MACOSX_DEPLOYMENT_TARGET'));
      expect(buildPodSh, contains('IPHONEOS_DEPLOYMENT_TARGET'));

      final shCheck = Process.runSync('sh', <String>['-n', 'rust_builder/cargokit/build_pod.sh']);
      expect(
        shCheck.exitCode,
        equals(0),
        reason: 'build_pod.sh is invoked via POSIX sh and must parse cleanly: ${shCheck.stderr}',
      );

      final builderDart =
          File('rust_builder/cargokit/build_tool/lib/src/builder.dart').readAsStringSync();
      expect(builderDart, contains('_buildDarwinEnv'));
      expect(builderDart, contains('MACOSX_DEPLOYMENT_TARGET'));
      expect(builderDart, contains('IPHONEOS_DEPLOYMENT_TARGET'));
    });
  });

  group('29.2 / 29.18 / 29.19 / 29.20: iOS & macOS Storage Bridge, Streaming Export, Security Scope & Drop Cleanup', () {
    test('initAppleDownloadsDirBridge registers iOS Documents/ and macOS ~/Downloads for downloadObjectToDownloadsFolder', () async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_apple_bridge_dl_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final iosDocsDir = Directory('${tempDir.path}/Documents')..createSync(recursive: true);
      final fakeApple = FakeAppleStorageProvider(appDownloadsDir: iosDocsDir.path);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AppleStorageBridge.channel, fakeApple.handleMethodCall);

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
      await session.uploadObject(key: 'ios/vault_doc.txt', rawBytes: expectedBytes);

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
        final tempDir = Directory.systemTemp.createTempSync('s3nomi_ios_export_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakeApple = FakeAppleStorageProvider(appDownloadsDir: tempDir.path);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AppleStorageBridge.channel, fakeApple.handleMethodCall);

        final baseCfg = mockServer.config();
        final session = S3NomiSession(config: baseCfg);
        final payloadBytes = Uint8List.fromList(
          List<int>.generate(96 * 1024, (i) => (i * 29 + 11) & 0xff),
        );
        await tester.runAsync(
          () => session.uploadObject(key: 'docs/quarterly_statement.pdf', rawBytes: payloadBytes),
        );
        session.selectBucket(name: baseCfg.bucket);

        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        // Navigate into docs/
        await tester.tap(find.byKey(const Key('tile_folder_0')));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(const Key('tile_object_0')), findsOneWidget);

        // 1. User cancels iOS Save-to-Files sheet -> returns cleanly with zero error snackbar.
        fakeApple.cancelNextExport = true;
        await tester.tap(find.byKey(const Key('tile_object_0')), buttons: kSecondaryMouseButton);
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('menu_item_download_file')));
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 100)));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(const Key('snackbar_download_failed')), findsNothing);
        expect(fakeApple.exportedFiles, isEmpty);

        // 2. User confirms iOS Save-to-Files sheet -> streams decrypted bytes and shows success snackbar.
        await tester.tap(find.byKey(const Key('tile_object_0')), buttons: kSecondaryMouseButton);
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('menu_item_download_file')));
        await _pumpUntilFound(tester, find.byKey(const Key('snackbar_download_success')));

        expect(find.byKey(const Key('snackbar_download_success')), findsOneWidget);
        expect(fakeApple.exportedFiles['quarterly_statement.pdf'], equals(payloadBytes));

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
        final tempDir = Directory.systemTemp.createTempSync('s3nomi_ios_scoped_folder_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final sourceFolder = Directory('${tempDir.path}/iCloudSource')..createSync(recursive: true);
        Directory('${sourceFolder.path}/sub').createSync(recursive: true);
        Directory('${sourceFolder.path}/empty_notes').createSync(recursive: true);
        final rootBytes = Uint8List.fromList(utf8.encode('iOS security-scoped folder root file'));
        final subBytes = Uint8List.fromList(utf8.encode('iOS security-scoped nested file'));
        File('${sourceFolder.path}/readme.txt').writeAsBytesSync(rootBytes);
        File('${sourceFolder.path}/sub/data.json').writeAsBytesSync(subBytes);

        final destParent = Directory('${tempDir.path}/iCloudDest')..createSync(recursive: true);

        final fakeApple = FakeAppleStorageProvider(appDownloadsDir: tempDir.path)
          ..nextPickedDirectoryPath = sourceFolder.path
          ..nextPickedDirectoryDisplayName = 'iCloudSource';
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AppleStorageBridge.channel, fakeApple.handleMethodCall);

        final session = S3NomiSession(config: mockServer.config());
        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        // 1. iOS folder upload via security-scoped directory picker.
        await tester.tap(find.byKey(const Key('fab_upload')));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('btn_pick_folder')));

        for (int i = 0; i < 60; i++) {
          await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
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
        ScaffoldMessenger.of(tester.element(find.byType(StorageExplorerView))).clearSnackBars();
        await tester.pump();

        expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);
        await tester.tap(find.byKey(const Key('tile_folder_0')), buttons: kSecondaryMouseButton);
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('menu_item_download_folder')));
        await _pumpUntilFound(tester, find.byKey(const Key('snackbar_download_folder_success')));

        expect(
          File('${destParent.path}/iCloudSource/readme.txt').readAsBytesSync(),
          equals(rootBytes),
        );
        expect(
          File('${destParent.path}/iCloudSource/sub/data.json').readAsBytesSync(),
          equals(subBytes),
        );
        expect(Directory('${destParent.path}/iCloudSource/empty_notes').existsSync(), isTrue);
        expect(fakeApple.acquiredSecurityScopedHandles.length, equals(2));
        expect(fakeApple.releasedSecurityScopedHandles.length, equals(2));
        expect(fakeApple.activeSecurityScopedHandles, isEmpty);

        await tester.pump(const Duration(seconds: 3));
      },
    );

    testWidgets(
      'iOS FilePicker.pickFiles scrubs cleartext flutter_file_picker temporary copy and clears picker temp dirs',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync('s3nomi_ios_picker_scrub_');
        final previousPickerPlatform = FilePickerPlatform.instance;
        FilePickerDarwin.registerWith();
        addTearDown(() {
          FilePickerPlatform.instance = previousPickerPlatform;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakeApple = FakeAppleStorageProvider(appDownloadsDir: tempDir.path);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AppleStorageBridge.channel, fakeApple.handleMethodCall);

        final fakeIosPickerDir = Directory('${tempDir.path}/tmp/flutter_file_picker/uuid-ios-1')
          ..createSync(recursive: true);
        final cachedCleartextFile = File('${fakeIosPickerDir.path}/confidential_key_backup.txt');
        final sensitiveBytes = utf8.encode('IOS_CLEARTEXT_TEMP_COPY_MUST_BE_SCRUBBED');
        cachedCleartextFile.writeAsBytesSync(sensitiveBytes);

        int clearCalls = 0;
        const pickerChannel = MethodChannel('miguelruivo.flutter.plugins.filepicker');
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

        await tester.tap(find.byKey(const Key('fab_upload')));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('btn_pick_files')));

        for (int i = 0; i < 40; i++) {
          await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
          await tester.pump(const Duration(milliseconds: 50));
          if (clearCalls > 0 && fakeApple.scrubPickerTempCalls > 0) break;
        }
        await tester.pumpAndSettleAsync();

        expect(cachedCleartextFile.existsSync(), isFalse);
        expect(clearCalls, greaterThanOrEqualTo(1));
        expect(fakeApple.scrubPickerTempCalls, greaterThanOrEqualTo(1));

        final roundTrip = await tester.runAsync(
          () => session.downloadObjectToPayload(key: 'confidential_key_backup.txt'),
        );
        expect(roundTrip!.intoBytes(), equals(Uint8List.fromList(sensitiveBytes)));
      },
    );

    testWidgets(
      'macOS sandboxed DropTarget acquires/releases extraAppleBookmark security scope and scrubs Drops/ promised files',
      variant: TargetPlatformVariant.only(TargetPlatform.macOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync('s3nomi_macos_drop_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final droppedFolder = Directory('${tempDir.path}/FinderProject')
          ..createSync(recursive: true);
        final folderFileBytes = Uint8List.fromList(utf8.encode('Sandboxed Finder folder drop!'));
        File('${droppedFolder.path}/main.rs').writeAsBytesSync(folderFileBytes);

        final promiseDir = Directory('${tempDir.path}/Drops/20261121_120000_000Z')
          ..createSync(recursive: true);
        final promisedFile = File('${promiseDir.path}/mail_attachment.txt');
        final promisedBytes = Uint8List.fromList(utf8.encode('Promised file from macOS Mail!'));
        promisedFile.writeAsBytesSync(promisedBytes);

        final fakeBookmark = Uint8List.fromList(<int>[0x62, 0x6F, 0x6F, 0x6B, 0x01, 0x02]);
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
          await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .handlePlatformMessage('desktop_drop', encoded, (_) {});
        }

        // Simulate macOS native DropTarget drag enter + performOperation_macos
        await sendNativeDropMsg('entered', <double>[100.0, 100.0]);
        await tester.pump();
        await sendNativeDropMsg('performOperation_macos', <Map<String, Object?>>[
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
        ]);

        for (int i = 0; i < 60; i++) {
          await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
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
      'Cupertino upload action sheet on narrow 375dp iPhone under 2.0x text scaling renders with zero RenderFlex overflow (29.24)',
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

        await tester.tap(find.byKey(const Key('fab_upload')));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(const Key('sheet_upload_picker')), findsOneWidget);
        expect(find.byKey(const Key('btn_pick_files')), findsOneWidget);
        expect(find.byKey(const Key('btn_pick_folder')), findsOneWidget);
        expect(find.byKey(const Key('btn_open_custom_payload')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'iOS UploadDialog Browse File scrubs cleartext flutter_file_picker copy and uploads round-trip (29.23)',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync('s3nomi_ios_studio_browse_');
        final previousPickerPlatform = FilePickerPlatform.instance;
        FilePickerDarwin.registerWith();
        addTearDown(() {
          FilePickerPlatform.instance = previousPickerPlatform;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakeApple = FakeAppleStorageProvider(appDownloadsDir: tempDir.path);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AppleStorageBridge.channel, fakeApple.handleMethodCall);

        final fakeIosPickerDir = Directory('${tempDir.path}/tmp/flutter_file_picker/uuid-studio-ios')
          ..createSync(recursive: true);
        final cachedFile = File('${fakeIosPickerDir.path}/ios_vault_note.txt');
        final iosBytes = utf8.encode('IOS_PAYLOAD_STUDIO_BROWSE_CLEARTEXT_SCRUB');
        cachedFile.writeAsBytesSync(iosBytes);

        int clearCalls = 0;
        const pickerChannel = MethodChannel('miguelruivo.flutter.plugins.filepicker');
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

        await tester.tap(find.byKey(const Key('btn_browse_local_file')));
        await tester.pumpAndSettleAsync();

        expect(cachedFile.existsSync(), isFalse);
        expect(clearCalls, greaterThanOrEqualTo(1));
        expect(fakeApple.scrubPickerTempCalls, greaterThanOrEqualTo(1));
        expect(
          tester.widget<TextField>(find.byKey(const Key('input_local_file_path'))).controller!.text,
          equals('ios_vault_note.txt'),
        );
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog))).clearSnackBars();
        await tester.pumpAndSettle();

        final encryptBtn = find.byKey(const Key('btn_encrypt'));
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(const Key('btn_submit_upload'));
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploaded.length, equals(1));
        final roundTrip = await tester.runAsync(
          () => session.downloadObjectToPayload(key: 'ios_studio/ios_vault_note.txt'),
        );
        expect(roundTrip!.intoBytes(), equals(Uint8List.fromList(iosBytes)));
      },
    );
  });
}
