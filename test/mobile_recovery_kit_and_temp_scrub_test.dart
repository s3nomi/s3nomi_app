@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data' show BytesBuilder;

// ignore: depend_on_referenced_packages
import 'package:cross_file/cross_file.dart';
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/apple_storage_bridge.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/connection/offline_oob_recovery_card.dart';
import 'package:s3nomi_app/src/views/connection/open_shared_link_card.dart';
import 'package:s3nomi_app/src/views/connection/vault_posture_panels.dart';
import 'package:s3nomi_app/src/views/settings/guardian_safety_net_wizard.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

final class _SpyFilePickerPlatform extends FilePickerPlatform {
  int saveFileCallCount = 0;
  int clearTemporaryFilesCallCount = 0;
  Future<PlatformFile?> Function()? onPickFile;
  Future<List<PlatformFile>> Function()? onPickFiles;

  @override
  Future<PlatformFile?> pickFile({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    final handler = onPickFile;
    if (handler != null) return handler();
    return null;
  }

  @override
  Future<List<PlatformFile>> pickFiles({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    final handler = onPickFiles;
    if (handler != null) return handler();
    return const <PlatformFile>[];
  }

  @override
  Future<void> clearTemporaryFiles() async {
    clearTemporaryFilesCallCount++;
  }

  @override
  Future<Uri?> saveFile({
    required String fileName,
    required Uint8List bytes,
    required String mimeType,
    String? dialogTitle,
    String? initialDirectory,
    Function(FilePickerStatus)? onFileSaving,
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    saveFileCallCount++;
    throw StateError('FilePicker.saveFile must not be called on mobile');
  }
}

final class _FakePlatformFile extends PlatformFile {
  @override
  final String name;
  @override
  final Uri uri;
  final String? _path;
  final Stream<Uint8List> Function()? _streamFactory;

  _FakePlatformFile({required this.name, String? path, this._streamFactory})
    : _path = path,
      uri = path != null ? Uri.file(path) : Uri.parse('content://test/$name');

  @override
  String? get path => _path;

  @override
  XFile get xFile => XFile(_path ?? uri.toString(), name: name);

  @override
  int? lengthSync() => null;

  @override
  Future<int?> length() async => null;

  @override
  Future<Uint8List> readAsBytes() async {
    final builder = BytesBuilder(copy: false);
    await for (final chunk in readAsByteStream()) {
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  @override
  Stream<Uint8List> readAsByteStream() {
    final factory = _streamFactory;
    if (factory != null) return factory();
    return Stream<Uint8List>.error(const FileSystemException('read failed'));
  }
}

Widget _wrapInShell({
  required AppDesignSystem designSystem,
  required Widget child,
}) {
  final lightTheme = ThemeColors.buildMaterialTheme(
    getPresetDetails(preset: AppColorPreset.oceanBlue),
    Brightness.light,
  );
  return switch (designSystem) {
    AppDesignSystem.cupertino => cupertino.CupertinoApp(
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      home: cupertino.CupertinoPageScaffold(
        child: SafeArea(child: SingleChildScrollView(child: child)),
      ),
    ),
    AppDesignSystem.fluent => fluent.FluentApp(
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      home: fluent.ScaffoldPage(content: SingleChildScrollView(child: child)),
    ),
    _ => MaterialApp(
      theme: lightTheme,
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      home: Scaffold(body: SingleChildScrollView(child: child)),
    ),
  };
}

Future<S3NomiSession> _connectMockVaultSession({
  required MockS3Server mockServer,
  required String bucket,
  required String downloadsDir,
}) async {
  mockServer.registerKey('AKIA_TEST_MOBILE', 'SK_TEST_MOBILE');
  final session = S3NomiSession(
    config: ConnectionConfig(
      endpoint: mockServer.endpoint,
      tenant: 'mobile-test-tenant',
      bucket: bucket,
      accessKey: 'AKIA_TEST_MOBILE',
      secretKey: 'SK_TEST_MOBILE',
      passphrase: '',
    ),
  );
  session.setDownloadsDirOverride(path: downloadsDir);
  final words = encodeVaultKeyBip39Words(
    vaultKeyHex:
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  );
  await session.unlockWithBip39Phrase(
    endpoint: mockServer.endpoint,
    tenant: 'mobile-test-tenant',
    bucket: bucket,
    accessKey: 'AKIA_TEST_MOBILE',
    secretKey: 'SK_TEST_MOBILE',
    bip39Phrase: words.join(' '),
    posture: VaultUnlockPosture.coldKitOrGuardian,
  );
  session.setObjectPathEncryptionMode(
    mode: ObjectPathEncryptionMode.encryptedSiv,
  );
  await session.initializeBucketVaultCanary(bucket: bucket);
  return session;
}

List<String> _nonPrivacyMethods(List<MethodCall> calls) => calls
    .map((c) => c.method)
    .where((m) => m != 'setSecretScreenProtection')
    .toList(growable: false);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late MockS3Server mockServer;
  late Directory tempRoot;
  late FilePickerPlatform originalPicker;
  late _SpyFilePickerPlatform spyPicker;
  late List<MethodCall> appleCalls;
  late List<MethodCall> androidCalls;

  Future<Object?>? Function(MethodCall call)? onAppleCall;
  Future<Object?>? Function(MethodCall call)? onAndroidCall;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() {
    mockServer.reset();
    mockServer.setSharesEligible(eligible: true);
    tempRoot = Directory.systemTemp.createTempSync('s3nomi_mobile_scrub_');
    originalPicker = FilePickerPlatform.instance;
    spyPicker = _SpyFilePickerPlatform();
    FilePickerPlatform.instance = spyPicker;
    appleCalls = <MethodCall>[];
    androidCalls = <MethodCall>[];
    onAppleCall = null;
    onAndroidCall = null;
    debugDefaultTargetPlatformOverride = null;
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
    SaveCompleteRecoveryKitGateCard.debugNonPersistentAclVolumeOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride = null;
    GuardianSetupWizardDialog.debugNonPersistentAclVolumeOverride = null;
    OfflineOobRecoveryCard.debugArchivePickerOverride = null;
    OfflineOobRecoveryCard.debugKitPickerOverride = null;
    OfflineOobRecoveryCard.debugSealedProfilePickerOverride = null;
    OfflineOobRecoveryCard.debugGuardianSharesPickerOverride = null;
    OpenSharedLinkCard.debugSaveFilePathOverride = null;
    OpenSharedLinkCard.debugInitialShareLinkOverride = null;

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(AppleStorageBridge.channel, (call) async {
          appleCalls.add(call);
          final handler = onAppleCall;
          if (handler != null) return handler(call);
          return null;
        });

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(AndroidSafBridge.channel, (call) async {
          androidCalls.add(call);
          final handler = onAndroidCall;
          if (handler != null) return handler(call);
          return null;
        });
  });

  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    FilePickerPlatform.instance = originalPicker;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(AppleStorageBridge.channel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(AndroidSafBridge.channel, null);
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
    SaveCompleteRecoveryKitGateCard.debugNonPersistentAclVolumeOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride = null;
    GuardianSetupWizardDialog.debugNonPersistentAclVolumeOverride = null;
    OfflineOobRecoveryCard.debugArchivePickerOverride = null;
    OfflineOobRecoveryCard.debugKitPickerOverride = null;
    OfflineOobRecoveryCard.debugSealedProfilePickerOverride = null;
    OfflineOobRecoveryCard.debugGuardianSharesPickerOverride = null;
    OpenSharedLinkCard.debugSaveFilePathOverride = null;
    OpenSharedLinkCard.debugInitialShareLinkOverride = null;
    if (tempRoot.existsSync()) {
      tempRoot.deleteSync(recursive: true);
    }
  });

  group('Local temp file scrubbing without following symbolic links', () {
    test(
      'unlinks a symbolic link while leaving the target file bytes intact',
      () {
        final target = File('${tempRoot.path}/target_secret.bin');
        final sentinel = utf8.encode('DO-NOT-SCRUB-TARGET-BYTES-1234567890');
        target.writeAsBytesSync(sentinel);
        final linkPath = '${tempRoot.path}/temp_link.bin';
        Link(linkPath).createSync(target.path);

        scrubAndDeleteLocalTempFileSync(linkPath);

        expect(
          FileSystemEntity.typeSync(linkPath, followLinks: false),
          equals(FileSystemEntityType.notFound),
        );
        expect(target.existsSync(), isTrue);
        expect(target.readAsBytesSync(), equals(sentinel));
      },
    );

    test('unlinks a dangling symbolic link without throwing', () {
      final linkPath = '${tempRoot.path}/dangling_link.bin';
      Link(linkPath).createSync('${tempRoot.path}/missing_target.bin');

      scrubAndDeleteLocalTempFileSync(linkPath);

      expect(
        FileSystemEntity.typeSync(linkPath, followLinks: false),
        equals(FileSystemEntityType.notFound),
      );
    });

    test('zero-scrubs and deletes a regular file', () {
      final tempFile = File('${tempRoot.path}/cache_copy.s3nomi-kit');
      tempFile.writeAsBytesSync(List<int>.filled(4096, 0x5A));

      scrubAndDeleteLocalTempFileSync(tempFile.path);

      expect(
        FileSystemEntity.typeSync(tempFile.path, followLinks: false),
        equals(FileSystemEntityType.notFound),
      );
    });

    test('leaves directories and missing paths untouched', () {
      final subDir = Directory('${tempRoot.path}/nested_dir')..createSync();
      final missingPath = '${tempRoot.path}/does_not_exist.bin';

      scrubAndDeleteLocalTempFileSync(subDir.path);
      scrubAndDeleteLocalTempFileSync(missingPath);
      scrubAndDeleteLocalTempFileSync('');

      expect(subDir.existsSync(), isTrue);
    });
  });

  group('AppleStorageBridge and AndroidSafBridge byte stream helpers', () {
    test('AppleStorageBridge.exportBytesOnIOS streams bytes and zeroes buffer on success', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      final secret = Uint8List.fromList(utf8.encode('secret-kit-payload'));
      final writtenChunks = <Uint8List>[];
      onAppleCall = (call) async {
        return switch (call.method) {
          'openExportWriteStream' => <String, Object?>{'handleId': 42},
          'writeExportStreamChunk' => () {
            final args = call.arguments as Map;
            final chunk = args['bytes'] as Uint8List;
            writtenChunks.add(Uint8List.fromList(chunk));
            return chunk.length;
          }(),
          'finishAndPresentExportStream' => 'exported.s3nomi-kit',
          _ => null,
        };
      };

      final saved = await AppleStorageBridge.exportBytesOnIOS(
        suggestedFileName: 'vault.complete.s3nomi-kit',
        bytes: secret,
      );

      expect(saved, equals('exported.s3nomi-kit'));
      expect(
        appleCalls.map((c) => c.method).toList(),
        equals(const <String>[
          'openExportWriteStream',
          'writeExportStreamChunk',
          'finishAndPresentExportStream',
        ]),
      );
      expect(utf8.decode(writtenChunks.single), equals('secret-kit-payload'));
      expect(secret.every((b) => b == 0), isTrue);
      expect(spyPicker.saveFileCallCount, equals(0));
    });

    test('AppleStorageBridge.exportBytesOnIOS returns null and zeroes buffer on cancel', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      final secret = Uint8List.fromList(utf8.encode('cancel-kit-payload'));
      onAppleCall = (call) async {
        return switch (call.method) {
          'openExportWriteStream' => <String, Object?>{'handleId': 7},
          'writeExportStreamChunk' => secret.length,
          'finishAndPresentExportStream' => null,
          _ => null,
        };
      };

      final saved = await AppleStorageBridge.exportBytesOnIOS(
        suggestedFileName: 'vault.complete.s3nomi-kit',
        bytes: secret,
      );

      expect(saved, isNull);
      expect(secret.every((b) => b == 0), isTrue);
      expect(spyPicker.saveFileCallCount, equals(0));
    });

    test('AppleStorageBridge.exportBytesOnIOS aborts stream and zeroes buffer on write failure', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      final secret = Uint8List.fromList(utf8.encode('error-kit-payload'));
      onAppleCall = (call) async {
        return switch (call.method) {
          'openExportWriteStream' => <String, Object?>{'handleId': 99},
          'writeExportStreamChunk' => throw PlatformException(
            code: 'io_error',
            message: 'disk full',
          ),
          'abortExportWriteStream' => true,
          _ => null,
        };
      };

      await expectLater(
        AppleStorageBridge.exportBytesOnIOS(
          suggestedFileName: 'vault.complete.s3nomi-kit',
          bytes: secret,
        ),
        throwsA(isA<PlatformException>()),
      );

      expect(
        appleCalls.map((c) => c.method).toList(),
        equals(const <String>[
          'openExportWriteStream',
          'writeExportStreamChunk',
          'abortExportWriteStream',
        ]),
      );
      expect(secret.every((b) => b == 0), isTrue);
    });

    test('AndroidSafBridge.saveBytesViaSafDocument zeroes buffer on cancel without opening stream', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      final secret = Uint8List.fromList(utf8.encode('android-cancel-kit'));
      onAndroidCall = (call) async {
        if (call.method == 'createDocument') return null;
        return null;
      };

      final saved = await AndroidSafBridge.saveBytesViaSafDocument(
        suggestedFileName: 'vault.complete.s3nomi-kit',
        bytes: secret,
      );

      expect(saved, isNull);
      expect(
        androidCalls.map((c) => c.method).toList(),
        equals(const <String>['createDocument']),
      );
      expect(secret.every((b) => b == 0), isTrue);
      expect(spyPicker.saveFileCallCount, equals(0));
    });

    test('AndroidSafBridge.streamProducedLocalFileToSafDocument streams chunks and scrubs staged file', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      final staged = File('${tempRoot.path}/share_staged.bin');
      final payload = utf8.encode('streamed-share-bytes-0123456789');
      staged.writeAsBytesSync(payload);
      final streamed = BytesBuilder(copy: false);

      onAndroidCall = (call) async {
        return switch (call.method) {
          'openDocumentWriteStream' => 11,
          'writeDocumentStreamChunk' => () {
            final args = call.arguments as Map;
            final chunk = args['bytes'] as Uint8List;
            streamed.add(chunk);
            return chunk.length;
          }(),
          'closeDocumentWriteStream' => true,
          _ => null,
        };
      };

      final savedName =
          await AndroidSafBridge.streamProducedLocalFileToSafDocument(
            picked: const AndroidSafPickedDocument(
              uri: 'content://doc/11',
              displayName: 'shared.bin',
            ),
            produceLocalPath: () async => staged.path,
          );

      expect(savedName, equals('shared.bin'));
      expect(streamed.takeBytes(), equals(payload));
      expect(staged.existsSync(), isFalse);
      expect(
        androidCalls.map((c) => c.method).toList(),
        equals(const <String>[
          'openDocumentWriteStream',
          'writeDocumentStreamChunk',
          'closeDocumentWriteStream',
        ]),
      );
    });

    test('AndroidSafBridge.streamProducedLocalFileToSafDocument aborts with deleteDocument when producer fails', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      onAndroidCall = (call) async {
        if (call.method == 'abortDocumentWriteStream') return true;
        return null;
      };

      await expectLater(
        AndroidSafBridge.streamProducedLocalFileToSafDocument(
          picked: const AndroidSafPickedDocument(
            uri: 'content://doc/55',
            displayName: 'failed.bin',
          ),
          produceLocalPath: () async => throw StateError('download failed'),
        ),
        throwsA(isA<StateError>()),
      );

      expect(androidCalls.length, equals(1));
      expect(androidCalls.single.method, equals('abortDocumentWriteStream'));
      final args = androidCalls.single.arguments as Map;
      expect(args['uri'], equals('content://doc/55'));
      expect(args['deleteDocument'], isTrue);
    });
  });

  group('SaveCompleteRecoveryKitGateCard mobile streaming across all shells', () {
    for (final designSystem in const <AppDesignSystem>[
      AppDesignSystem.material,
      AppDesignSystem.cupertino,
      AppDesignSystem.fluent,
    ]) {
      testWidgets(
        'streams recovery kit on iOS via AppleStorageBridge and handles cancel without FilePicker.saveFile (${designSystem.name})',
        (tester) async {
          debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
          var cancelNext = false;
          onAppleCall = (call) async {
            return switch (call.method) {
              'openExportWriteStream' => <String, Object?>{'handleId': 5},
              'writeExportStreamChunk' => () {
                final args = call.arguments as Map;
                return (args['bytes'] as Uint8List).length;
              }(),
              'finishAndPresentExportStream' =>
                cancelNext ? null : 'saved-ios.s3nomi-kit',
              _ => null,
            };
          };

          final session = await tester.runAsync(
            () => _connectMockVaultSession(
              mockServer: mockServer,
              bucket: 'ios-kit-gate-${designSystem.name}',
              downloadsDir: tempRoot.path,
            ),
          );
          addTearDown(session!.dispose);
          session.setDesignSystem(system: designSystem);

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: designSystem,
              child: SaveCompleteRecoveryKitGateCard(
                session: session,
                isBusy: false,
                onConfirmAndUnlock: () async {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(AppKeys.btnDownloadCompleteRecoveryKit));
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(appleCalls),
            equals(const <String>[
              'openExportWriteStream',
              'writeExportStreamChunk',
              'finishAndPresentExportStream',
            ]),
          );
          expect(find.textContaining('saved-ios.s3nomi-kit'), findsOneWidget);

          appleCalls.clear();
          cancelNext = true;
          await tester.tap(find.byKey(AppKeys.btnDownloadCompleteRecoveryKit));
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(appleCalls),
            equals(const <String>[
              'openExportWriteStream',
              'writeExportStreamChunk',
              'finishAndPresentExportStream',
            ]),
          );
          expect(find.textContaining('saved-ios.s3nomi-kit'), findsNothing);
          debugDefaultTargetPlatformOverride = null;
        },
      );

      testWidgets(
        'streams recovery kit on Android via SAF and aborts cleanly on cancel without FilePicker.saveFile (${designSystem.name})',
        (tester) async {
          debugDefaultTargetPlatformOverride = TargetPlatform.android;
          var cancelNext = false;
          onAndroidCall = (call) async {
            return switch (call.method) {
              'createDocument' =>
                cancelNext
                    ? null
                    : <String, Object?>{
                        'uri': 'content://doc/kit',
                        'displayName': 'saved-android.s3nomi-kit',
                      },
              'openDocumentWriteStream' => 12,
              'writeDocumentStreamChunk' => () {
                final args = call.arguments as Map;
                return (args['bytes'] as Uint8List).length;
              }(),
              'closeDocumentWriteStream' => true,
              _ => null,
            };
          };

          final session = await tester.runAsync(
            () => _connectMockVaultSession(
              mockServer: mockServer,
              bucket: 'android-kit-gate-${designSystem.name}',
              downloadsDir: tempRoot.path,
            ),
          );
          addTearDown(session!.dispose);
          session.setDesignSystem(system: designSystem);

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: designSystem,
              child: SaveCompleteRecoveryKitGateCard(
                session: session,
                isBusy: false,
                onConfirmAndUnlock: () async {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(AppKeys.btnDownloadCompleteRecoveryKit));
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(androidCalls),
            equals(const <String>[
              'createDocument',
              'openDocumentWriteStream',
              'writeDocumentStreamChunk',
              'closeDocumentWriteStream',
            ]),
          );
          expect(
            find.textContaining('saved-android.s3nomi-kit'),
            findsOneWidget,
          );

          androidCalls.clear();
          cancelNext = true;
          await tester.tap(find.byKey(AppKeys.btnDownloadCompleteRecoveryKit));
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(androidCalls),
            equals(const <String>['createDocument']),
          );
          expect(find.textContaining('saved-android.s3nomi-kit'), findsNothing);
          debugDefaultTargetPlatformOverride = null;
        },
      );
    }

    testWidgets(
      'falls back to atomic downloads path only when native storage channel throws MissingPluginException',
      (tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        onAppleCall = (_) async =>
            throw MissingPluginException('channel unregistered');

        final dlDir = Directory('${tempRoot.path}/headless_dl')..createSync();
        final session = await tester.runAsync(
          () => _connectMockVaultSession(
            mockServer: mockServer,
            bucket: 'headless-kit-gate',
            downloadsDir: dlDir.path,
          ),
        );
        addTearDown(session!.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: SaveCompleteRecoveryKitGateCard(
              session: session,
              isBusy: false,
              onConfirmAndUnlock: () async {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.btnDownloadCompleteRecoveryKit));
        await tester.pumpAndSettleAsync();

        expect(spyPicker.saveFileCallCount, equals(0));
        expect(
          dlDir.listSync().whereType<File>().map((f) => f.path).toList(),
          hasLength(1),
        );
        debugDefaultTargetPlatformOverride = null;
      },
    );
  });

  group('GuardianSetupWizardDialog mobile streaming across all shells', () {
    for (final designSystem in const <AppDesignSystem>[
      AppDesignSystem.material,
      AppDesignSystem.cupertino,
      AppDesignSystem.fluent,
    ]) {
      testWidgets(
        'exports guardian share and fridge sheet via AppleStorageBridge on iOS without FilePicker.saveFile (${designSystem.name})',
        (tester) async {
          await tester.binding.setSurfaceSize(const Size(900, 1200));
          addTearDown(() => tester.binding.setSurfaceSize(null));
          debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
          var cancelNext = false;
          onAppleCall = (call) async {
            return switch (call.method) {
              'openExportWriteStream' => <String, Object?>{'handleId': 21},
              'writeExportStreamChunk' => () {
                final args = call.arguments as Map;
                return (args['bytes'] as Uint8List).length;
              }(),
              'finishAndPresentExportStream' =>
                cancelNext ? null : 'guardian-exported',
              _ => null,
            };
          };

          final heldDir = Directory(
            '${tempRoot.path}/held_${designSystem.name}',
          )..createSync();
          GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride =
              heldDir.path;

          final session = await tester.runAsync(
            () => _connectMockVaultSession(
              mockServer: mockServer,
              bucket: 'ios-guardian-${designSystem.name}',
              downloadsDir: tempRoot.path,
            ),
          );
          addTearDown(session!.dispose);
          session.setDesignSystem(system: designSystem);

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: designSystem,
              child: GuardianSetupWizardDialog(
                session: session,
                isCupertino: designSystem == AppDesignSystem.cupertino,
                isFluent: designSystem == AppDesignSystem.fluent,
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnMintFamilyGuardianSet),
          );
          await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
          );
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
          );
          await tester.tap(
            find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
          );
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(appleCalls),
            equals(const <String>[
              'openExportWriteStream',
              'writeExportStreamChunk',
              'finishAndPresentExportStream',
            ]),
          );
          expect(find.textContaining('guardian-exported'), findsOneWidget);

          appleCalls.clear();
          cancelNext = true;
          await tester.ensureVisible(
            find.byKey(AppKeys.btnExportGuardianShareFile(1)),
          );
          await tester.tap(find.byKey(AppKeys.btnExportGuardianShareFile(1)));
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(appleCalls),
            equals(const <String>[
              'openExportWriteStream',
              'writeExportStreamChunk',
              'finishAndPresentExportStream',
            ]),
          );
          expect(find.textContaining('guardian-exported'), findsNothing);
          debugDefaultTargetPlatformOverride = null;
        },
      );

      testWidgets(
        'exports guardian share and fridge sheet via Android SAF without FilePicker.saveFile (${designSystem.name})',
        (tester) async {
          await tester.binding.setSurfaceSize(const Size(900, 1200));
          addTearDown(() => tester.binding.setSurfaceSize(null));
          debugDefaultTargetPlatformOverride = TargetPlatform.android;
          var cancelNext = false;
          onAndroidCall = (call) async {
            return switch (call.method) {
              'createDocument' =>
                cancelNext
                    ? null
                    : <String, Object?>{
                        'uri': 'content://doc/guardian',
                        'displayName': 'guardian-saf-saved',
                      },
              'openDocumentWriteStream' => 31,
              'writeDocumentStreamChunk' => () {
                final args = call.arguments as Map;
                return (args['bytes'] as Uint8List).length;
              }(),
              'closeDocumentWriteStream' => true,
              _ => null,
            };
          };

          final heldDir = Directory(
            '${tempRoot.path}/held_and_${designSystem.name}',
          )..createSync();
          GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride =
              heldDir.path;

          final session = await tester.runAsync(
            () => _connectMockVaultSession(
              mockServer: mockServer,
              bucket: 'android-guardian-${designSystem.name}',
              downloadsDir: tempRoot.path,
            ),
          );
          addTearDown(session!.dispose);
          session.setDesignSystem(system: designSystem);

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: designSystem,
              child: GuardianSetupWizardDialog(
                session: session,
                isCupertino: designSystem == AppDesignSystem.cupertino,
                isFluent: designSystem == AppDesignSystem.fluent,
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnMintFamilyGuardianSet),
          );
          await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
          );
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
          );
          await tester.tap(
            find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
          );
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(androidCalls),
            equals(const <String>[
              'createDocument',
              'openDocumentWriteStream',
              'writeDocumentStreamChunk',
              'closeDocumentWriteStream',
            ]),
          );
          expect(find.textContaining('guardian-saf-saved'), findsOneWidget);

          androidCalls.clear();
          cancelNext = true;
          await tester.ensureVisible(
            find.byKey(AppKeys.btnExportGuardianShareFile(1)),
          );
          await tester.tap(find.byKey(AppKeys.btnExportGuardianShareFile(1)));
          await tester.pumpAndSettleAsync();

          expect(spyPicker.saveFileCallCount, equals(0));
          expect(
            _nonPrivacyMethods(androidCalls),
            equals(const <String>['createDocument']),
          );
          expect(find.textContaining('guardian-saf-saved'), findsNothing);
          debugDefaultTargetPlatformOverride = null;
        },
      );
    }
  });

  group('OfflineOobRecoveryCard picker cache scrubbing on read failures', () {
    testWidgets(
      'invokes iOS scrubPickerTempFiles and removes temp copy when single-file read throws',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(900, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;

        final pickerDir = Directory('${tempRoot.path}/flutter_file_picker/u1')
          ..createSync(recursive: true);
        final cachedFile = File('${pickerDir.path}/corrupt.s3nomi-kit')
          ..writeAsBytesSync(List<int>.filled(256, 0x42));
        spyPicker.onPickFile = () async => _FakePlatformFile(
          name: 'corrupt.s3nomi-kit',
          path: cachedFile.path,
        );
        onAppleCall = (call) async {
          if (call.method == 'scrubPickerTempFiles') return true;
          return null;
        };

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: OfflineOobRecoveryCard(
              session: session,
              isBusy: false,
              hasSavedSealedProfile: false,
              onRecoveryMounted: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnPickOfflineRecoveryKit),
        );
        await tester.tap(find.byKey(AppKeys.btnPickOfflineRecoveryKit));
        await tester.pumpAndSettleAsync();

        expect(
          appleCalls.any((c) => c.method == 'scrubPickerTempFiles'),
          isTrue,
        );
        expect(spyPicker.clearTemporaryFilesCallCount, greaterThanOrEqualTo(1));
        debugDefaultTargetPlatformOverride = null;
      },
    );

    testWidgets(
      'scrubs Android file_picker cache files when multi-file guardian read fails',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(900, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        debugDefaultTargetPlatformOverride = TargetPlatform.android;

        final pickerDir = Directory('${tempRoot.path}/file_picker/g1')
          ..createSync(recursive: true);
        final cachedFile = File('${pickerDir.path}/oversized.s3nomi-guardian')
          ..writeAsBytesSync(List<int>.filled(2 * 1024 * 1024, 0x33));
        spyPicker.onPickFiles = () async => <PlatformFile>[
          _FakePlatformFile(
            name: 'oversized.s3nomi-guardian',
            path: cachedFile.path,
          ),
        ];

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: OfflineOobRecoveryCard(
              session: session,
              isBusy: false,
              hasSavedSealedProfile: false,
              onRecoveryMounted: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOfflineMethodGuardian),
        );
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodGuardian));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnPickOfflineRecoveryGuardianShares),
        );
        await tester.tap(
          find.byKey(AppKeys.btnPickOfflineRecoveryGuardianShares),
        );
        await tester.pumpAndSettleAsync();

        expect(cachedFile.existsSync(), isFalse);
        expect(spyPicker.clearTemporaryFilesCallCount, greaterThanOrEqualTo(1));
        debugDefaultTargetPlatformOverride = null;
      },
    );

    testWidgets(
      'scrubs iOS flutter_file_picker cache file even when picked file path triggers stream error',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(900, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;

        final brokenFile = _FakePlatformFile(
          name: 'bad.s3nomi-manifest.v3',
          streamFactory: () => Stream<Uint8List>.error(
            const FileSystemException('corrupt stream'),
          ),
        );
        spyPicker.onPickFile = () async => brokenFile;
        onAppleCall = (call) async {
          if (call.method == 'scrubPickerTempFiles') return true;
          return null;
        };

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: OfflineOobRecoveryCard(
              session: session,
              isBusy: false,
              hasSavedSealedProfile: false,
              onRecoveryMounted: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodKit));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnPickOfflineRecoveryKit),
        );
        await tester.tap(find.byKey(AppKeys.btnPickOfflineRecoveryKit));
        await tester.pumpAndSettleAsync();

        expect(
          appleCalls.any((c) => c.method == 'scrubPickerTempFiles'),
          isTrue,
        );
        expect(find.byKey(AppKeys.btnPickOfflineRecoveryKit), findsOneWidget);
        debugDefaultTargetPlatformOverride = null;
      },
    );
  });

  group('Android OpenSharedLinkCard pre-download SAF prompt', () {
    Future<String> createSharedUrl(String bucket) async {
      final publisher = await _connectMockVaultSession(
        mockServer: mockServer,
        bucket: bucket,
        downloadsDir: tempRoot.path,
      );
      try {
        final item = await publisher.uploadObjectWithOptions(
          key: 'shared-report.txt',
          rawBytes: Uint8List.fromList(utf8.encode('confidential report')),
          isSync: false,
          standalone: true,
        );
        final wireKey = publisher.encodeWireObjectKey(
          key: item.key,
          bucket: bucket,
        );
        mockServer.updateObjectMetadata(
          bucket: bucket,
          key: wireKey,
          dataMap: 'autonomi://{"chunks":["c-android-saf"]}',
          batchOffset: 0,
          fileLength: item.sizeBytes.toInt(),
          standalone: true,
        );
        final created = await publisher.createObjectShareLink(
          key: item.key,
          includeFilename: true,
          allowRawCiphertext: false,
        );
        return created.shareUrl;
      } finally {
        publisher.dispose();
      }
    }

    testWidgets(
      'skips download and aborts cleanly when user cancels SAF createDocument',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(900, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        debugDefaultTargetPlatformOverride = TargetPlatform.android;

        final shareUrl = await tester.runAsync(
          () => createSharedUrl('android-saf-cancel-bkt'),
        );
        final requestsBeforeTap = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!.length;
        onAndroidCall = (call) async {
          if (call.method == 'createDocument') return null;
          return null;
        };

        final receiver = S3NomiSession(
          config: mockServer.config(
            bucket: 'android-saf-cancel-bkt',
            reset: false,
          ),
        );
        addTearDown(receiver.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: OpenSharedLinkCard(session: receiver, isBusy: false),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.tap(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputOpenShareUrl),
          shareUrl!,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnFetchSharedLinkCapsule),
        );
        await tester.tap(find.byKey(AppKeys.btnFetchSharedLinkCapsule));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnDownloadOpenedShare),
        );
        await tester.pumpAndSettleAsync();

        final requestsAfterOpen = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!.length;
        expect(requestsAfterOpen, greaterThanOrEqualTo(requestsBeforeTap));

        await tester.ensureVisible(find.byKey(AppKeys.btnDownloadOpenedShare));
        await tester.tap(find.byKey(AppKeys.btnDownloadOpenedShare));
        await tester.pumpAndSettleAsync();

        expect(
          _nonPrivacyMethods(androidCalls),
          equals(const <String>['createDocument']),
        );
        final requestsAfterCancel = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!.length;
        expect(requestsAfterCancel, equals(requestsAfterOpen));
        expect(find.byKey(AppKeys.bannerOpenShareError), findsNothing);
        debugDefaultTargetPlatformOverride = null;
      },
    );

    testWidgets(
      'prompts createDocument before downloading and aborts SAF document with deleteDocument on failure',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(900, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        debugDefaultTargetPlatformOverride = TargetPlatform.android;

        final shareUrl = await tester.runAsync(
          () => createSharedUrl('android-saf-abort-bkt'),
        );
        onAndroidCall = (call) async {
          return switch (call.method) {
            'createDocument' => <String, Object?>{
              'uri': 'content://doc/share-abort',
              'displayName': 'shared-report.txt',
            },
            'beginBackgroundTransfer' => 1,
            'endBackgroundTransfer' => true,
            'abortDocumentWriteStream' => true,
            _ => null,
          };
        };

        final receiver = S3NomiSession(
          config: mockServer.config(
            bucket: 'android-saf-abort-bkt',
            reset: false,
          ),
        );
        addTearDown(receiver.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: OpenSharedLinkCard(session: receiver, isBusy: false),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.tap(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputOpenShareUrl),
          shareUrl!,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnFetchSharedLinkCapsule),
        );
        await tester.tap(find.byKey(AppKeys.btnFetchSharedLinkCapsule));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnDownloadOpenedShare),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.btnDownloadOpenedShare));
        await tester.tap(find.byKey(AppKeys.btnDownloadOpenedShare));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerOpenShareError),
        );
        await tester.pumpAndSettleAsync();

        expect(
          _nonPrivacyMethods(androidCalls).first,
          equals('createDocument'),
        );
        final abortCalls = androidCalls
            .where((c) => c.method == 'abortDocumentWriteStream')
            .toList();
        expect(abortCalls, hasLength(1));
        final abortArgs = abortCalls.single.arguments as Map;
        expect(abortArgs['uri'], equals('content://doc/share-abort'));
        expect(abortArgs['deleteDocument'], isTrue);
        debugDefaultTargetPlatformOverride = null;
      },
    );
  });
}
