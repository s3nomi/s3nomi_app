import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
// ignore: depend_on_referenced_packages
import 'package:android_file_picker/android_file_picker.dart';
// ignore: depend_on_referenced_packages
import 'package:file_picker_platform_interface/file_picker_platform_interface.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';
import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

/// In-memory simulation of Android's Storage Access Framework (`MainActivity.kt`
/// `com.s3nomi.app/storage` `MethodChannel`) for deterministic end-to-end tests.
class FakeAndroidSafProvider {
  String appDownloadsDir;
  bool cancelNextCreateDocument = false;
  bool cancelNextTreePick = false;
  String nextPickedTreeUri = 'content://com.android.externalstorage.documents/tree/primary%3ADocuments';
  String nextPickedTreeDisplayName = 'Documents';

  int _nextHandle = 100;
  final Map<int, BytesBuilder> _openWrites = <int, BytesBuilder>{};
  final Map<int, String> _openWriteUris = <int, String>{};
  final Map<int, ({Uint8List data, int offset})> _openReads =
      <int, ({Uint8List data, int offset})>{};

  final Map<String, Uint8List> savedDocuments = <String, Uint8List>{};
  final Set<String> deletedDocumentUris = <String>{};
  final Set<String> ensuredDirectories = <String>{};

  /// Tree files exposed for `listTreeDocuments` + `openDocumentReadStream`.
  final Map<String, Uint8List> sourceTreeFiles = <String, Uint8List>{};
  final List<String> sourceTreeEmptyDirs = <String>[];

  FakeAndroidSafProvider({required this.appDownloadsDir});

  Future<Object?> handleMethodCall(MethodCall call) async {
    final args = (call.arguments as Map?)?.cast<String, Object?>() ?? const <String, Object?>{};
    switch (call.method) {
      case 'getAppDownloadsDir':
        return appDownloadsDir;

      case 'createDocument':
        if (cancelNextCreateDocument) {
          cancelNextCreateDocument = false;
          return null;
        }
        final fileName = (args['fileName'] as String?) ?? 'download.bin';
        final uri = 'content://com.android.providers.downloads.documents/document/$fileName';
        savedDocuments[uri] = Uint8List(0);
        return <String, Object?>{
          'uri': uri,
          'displayName': fileName,
        };

      case 'openDocumentWriteStream':
        final uri = args['uri'] as String;
        final id = _nextHandle++;
        _openWrites[id] = BytesBuilder(copy: false);
        _openWriteUris[id] = uri;
        return id;

      case 'writeDocumentStreamChunk':
        final id = args['handleId'] as int;
        final bytes = args['bytes'] as Uint8List;
        final builder = _openWrites[id];
        if (builder == null) {
          throw PlatformException(code: 'invalid_handle', message: 'No open write stream $id');
        }
        builder.add(Uint8List.fromList(bytes));
        return bytes.length;

      case 'closeDocumentWriteStream':
        final id = args['handleId'] as int;
        final builder = _openWrites.remove(id);
        final uri = _openWriteUris.remove(id);
        if (builder == null || uri == null) {
          throw PlatformException(code: 'invalid_handle', message: 'No open write stream $id');
        }
        savedDocuments[uri] = builder.takeBytes();
        return true;

      case 'abortDocumentWriteStream':
        final id = args['handleId'] as int?;
        final uri = (args['uri'] as String?) ?? (id != null ? _openWriteUris[id] : null);
        final deleteDoc = args['deleteDocument'] as bool? ?? true;
        if (id != null) {
          _openWrites.remove(id);
          _openWriteUris.remove(id);
        }
        if (deleteDoc && uri != null) {
          savedDocuments.remove(uri);
          deletedDocumentUris.add(uri);
        }
        return true;

      case 'pickDocumentTree':
        if (cancelNextTreePick) {
          cancelNextTreePick = false;
          return null;
        }
        return <String, Object?>{
          'treeUri': nextPickedTreeUri,
          'displayName': nextPickedTreeDisplayName,
        };

      case 'checkTreeConflicts':
        final folderDirName = (args['folderDirName'] as String?) ?? '';
        final relPaths = (args['relPaths'] as List?)?.cast<String>() ?? const <String>[];
        final prefix = folderDirName.isEmpty ? '' : '$folderDirName/';
        final folderExists = ensuredDirectories.contains(folderDirName) ||
            savedDocuments.keys.any((u) => u.contains('/tree_doc/$prefix'));
        final conflicts = <String>[];
        for (final rel in relPaths) {
          final docUri = 'content://saf.test/tree_doc/$prefix$rel';
          if (savedDocuments.containsKey(docUri)) {
            conflicts.add(rel);
          }
        }
        return <String, Object?>{
          'folderExists': folderExists,
          'conflicts': conflicts,
        };

      case 'ensureTreeSubdirectories':
        final folderDirName = (args['folderDirName'] as String?) ?? '';
        final subdirs = (args['subdirs'] as List?)?.cast<String>() ?? const <String>[];
        if (folderDirName.isNotEmpty) {
          ensuredDirectories.add(folderDirName);
        }
        for (final sub in subdirs) {
          final clean = sub.replaceAll(RegExp(r'/+$'), '');
          ensuredDirectories.add(
            folderDirName.isEmpty ? clean : '$folderDirName/$clean',
          );
        }
        final displayPath = folderDirName.isEmpty
            ? nextPickedTreeDisplayName
            : '$nextPickedTreeDisplayName/$folderDirName';
        return <String, Object?>{
          'folderUri': '$nextPickedTreeUri/$folderDirName',
          'displayPath': displayPath,
        };

      case 'openTreeFileWriteStream':
        final folderDirName = (args['folderDirName'] as String?) ?? '';
        final relPath = args['relPath'] as String;
        final overwrite = args['overwrite'] as bool? ?? false;
        final prefix = folderDirName.isEmpty ? '' : '$folderDirName/';
        final docUri = 'content://saf.test/tree_doc/$prefix$relPath';
        final exists = savedDocuments.containsKey(docUri);
        if (exists && !overwrite) {
          throw PlatformException(
            code: 'io_error',
            message: 'Refusing to overwrite existing file: $relPath',
          );
        }
        final id = _nextHandle++;
        _openWrites[id] = BytesBuilder(copy: false);
        _openWriteUris[id] = docUri;
        return <String, Object?>{
          'handleId': id,
          'uri': docUri,
          'createdNew': !exists,
        };

      case 'listTreeDocuments':
        final files = <Map<String, Object?>>[];
        final sortedKeys = sourceTreeFiles.keys.toList()..sort();
        for (final rel in sortedKeys) {
          final data = sourceTreeFiles[rel]!;
          files.add(<String, Object?>{
            'uri': 'content://saf.test/source/$rel',
            'relPath': rel,
            'size': data.length,
          });
        }
        return <String, Object?>{
          'treeName': nextPickedTreeDisplayName,
          'files': files,
          'emptyDirs': List<String>.from(sourceTreeEmptyDirs),
        };

      case 'openDocumentReadStream':
        final uri = args['uri'] as String;
        const prefix = 'content://saf.test/source/';
        if (!uri.startsWith(prefix)) {
          throw PlatformException(code: 'io_error', message: 'Unknown source URI: $uri');
        }
        final rel = uri.substring(prefix.length);
        final bytes = sourceTreeFiles[rel];
        if (bytes == null) {
          throw PlatformException(code: 'io_error', message: 'Missing source file: $rel');
        }
        final id = _nextHandle++;
        _openReads[id] = (data: bytes, offset: 0);
        return id;

      case 'readDocumentStreamChunk':
        final id = args['handleId'] as int;
        final maxBytes = args['maxBytes'] as int;
        final entry = _openReads[id];
        if (entry == null) {
          throw PlatformException(code: 'invalid_handle', message: 'No open read stream $id');
        }
        if (entry.offset >= entry.data.length) {
          return null;
        }
        final end = (entry.offset + maxBytes) < entry.data.length
            ? (entry.offset + maxBytes)
            : entry.data.length;
        final slice = Uint8List.fromList(entry.data.sublist(entry.offset, end));
        _openReads[id] = (data: entry.data, offset: end);
        return slice;

      case 'closeDocumentReadStream':
        final id = args['handleId'] as int;
        _openReads.remove(id);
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
        .setMockMethodCallHandler(AndroidSafBridge.channel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
      const MethodChannel('miguelruivo.flutter.plugins.filepicker'),
      null,
    );
  });

  group('29.1 / 29.13 / 29.15: Android Packaging, Manifest, Signing & AGP 9 Hardening', () {
    test('Main AndroidManifest declares INTERNET permission, disables backup/D2D extraction, and configures loopback network security', () {
      final manifest = File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
      expect(
        manifest,
        contains('<uses-permission android:name="android.permission.INTERNET"'),
        reason: 'Release builds strip debug/AndroidManifest.xml and require INTERNET in main/AndroidManifest.xml',
      );
      expect(manifest, contains('android:allowBackup="false"'));
      expect(manifest, contains('android:fullBackupContent="false"'));
      expect(manifest, contains('android:dataExtractionRules="@xml/data_extraction_rules"'));
      expect(manifest, contains('android:networkSecurityConfig="@xml/network_security_config"'));
      expect(manifest, contains('android:label="S3nomi"'));
      expect(manifest, contains('android.intent.action.OPEN_DOCUMENT_TREE'));
      expect(manifest, contains('android.intent.action.CREATE_DOCUMENT'));

      final netSec = File('android/app/src/main/res/xml/network_security_config.xml').readAsStringSync();
      expect(netSec, contains('cleartextTrafficPermitted="false"'));
      expect(netSec, contains('<domain includeSubdomains="false">127.0.0.1</domain>'));
      expect(netSec, contains('<domain includeSubdomains="false">localhost</domain>'));

      final extractionRules =
          File('android/app/src/main/res/xml/data_extraction_rules.xml').readAsStringSync();
      expect(extractionRules, contains('<cloud-backup>'));
      expect(extractionRules, contains('<device-transfer>'));
    });

    test('Android Gradle config uses com.s3nomi.app, keystore release signing, R8 rules, and zero com.example or com.autonomi references', () {
      final gradleKts = File('android/app/build.gradle.kts').readAsStringSync();
      expect(gradleKts, isNot(contains('com.example')));
      expect(gradleKts, isNot(contains('com.autonomi')));
      expect(gradleKts, contains('namespace = "com.s3nomi.app"'));
      expect(gradleKts, contains('applicationId = "com.s3nomi.app"'));
      expect(gradleKts, contains('S3NOMI_ANDROID_KEYSTORE_PATH'));
      expect(gradleKts, contains('S3NOMI_REQUIRE_RELEASE_KEYSTORE'));
      expect(gradleKts, contains('signingConfigs.getByName("release")'));
      expect(gradleKts, contains('proguard-rules.pro'));

      expect(File('android/app/proguard-rules.pro').existsSync(), isTrue);
      expect(File('android/key.properties.example').existsSync(), isTrue);
      expect(Directory('android/app/src/main/kotlin/com/example').existsSync(), isFalse);
      expect(Directory('android/app/src/main/kotlin/com/autonomi').existsSync(), isFalse);

      final mainActivityFile =
          File('android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt');
      expect(mainActivityFile.existsSync(), isTrue);
      final mainActivitySrc = mainActivityFile.readAsStringSync();
      expect(mainActivitySrc, contains('package com.s3nomi.app'));
      expect(mainActivitySrc, contains('com.s3nomi.app/storage'));
      expect(mainActivitySrc, isNot(contains('com.autonomi')));
      expect(mainActivitySrc, contains('Intent.ACTION_CREATE_DOCUMENT'));
      expect(mainActivitySrc, contains('Intent.ACTION_OPEN_DOCUMENT_TREE'));

      // Verify zero com.example or com.autonomi occurrences across the entire android/ tree.
      for (final entity in Directory('android').listSync(recursive: true, followLinks: false)) {
        if (entity is File &&
            (entity.path.endsWith('.kt') ||
                entity.path.endsWith('.kts') ||
                entity.path.endsWith('.xml') ||
                entity.path.endsWith('.pro'))) {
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

      // Verify rust_builder & Cargokit AGP 9 compatibility fixes.
      final rustBuilderGradle = File('rust_builder/android/build.gradle').readAsStringSync();
      expect(rustBuilderGradle, contains('minSdkVersion 24'));
      expect(rustBuilderGradle, contains('JavaVersion.VERSION_17'));
      final cargokitPlugin = File('rust_builder/cargokit/gradle/plugin.gradle').readAsStringSync();
      expect(cargokitPlugin, isNot(contains('compileSdkVersion.substring(8)')));
    });
  });

  group('29.1 / 29.13: Android SAF Streaming Downloads, Uploads & App-Scoped Bridge', () {
    test('initAndroidDownloadsDirBridge registers writable app-scoped directory for downloadObjectToDownloadsFolder', () async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_android_bridge_dl_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AndroidSafBridge.channel, saf.handleMethodCall);
      debugDefaultTargetPlatformOverride = TargetPlatform.android;

      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);

      await withGlobalDownloadsOverrideLock(() async {
        try {
          final registered =
              await AndroidSafBridge.initAndroidDownloadsDirBridge();
          expect(registered, equals(tempDir.path));
          expect(getPlatformDownloadsDir(), equals(tempDir.path));
          session.setDownloadsDirOverride(path: registered!);
        } finally {
          setPlatformDownloadsDirOverride(path: null);
        }
      });

      final expectedBytes = Uint8List.fromList(utf8.encode('Android app-scoped downloads fallback test'));
      await session.uploadObject(key: 'scoped/fallback_note.txt', rawBytes: expectedBytes);

      final savedPath = await session.downloadObjectToDownloadsFolder(
        key: 'scoped/fallback_note.txt',
      );
      expect(savedPath.startsWith(tempDir.path), isTrue);
      expect(File(savedPath).readAsBytesSync(), equals(expectedBytes));
    });

    testWidgets(
      'Android single-file download streams via SAF createDocument, handles user cancel cleanly, and deletes partial doc on failure',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_saf_single_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AndroidSafBridge.channel, saf.handleMethodCall);

      final baseCfg = mockServer.config();
      final session = S3NomiSession(config: baseCfg);
      final payloadBytes = Uint8List.fromList(
        List<int>.generate(128 * 1024, (i) => (i * 31 + 7) & 0xff),
      );
      await tester.runAsync(
        () => session.uploadObject(key: 'vault/report_v3.bin', rawBytes: payloadBytes),
      );
      session.selectBucket(name: baseCfg.bucket);

      await tester.pumpWidget(_wrapExplorer(session));
      await tester.pumpAndSettleAsync();

      // Navigate into vault/
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pumpAndSettleAsync();
      expect(find.byKey(const Key('tile_object_0')), findsOneWidget);

      // 1. User cancels SAF save dialog -> returns cleanly with zero error snackbar and zero saved files.
      saf.cancelNextCreateDocument = true;
      await tester.tap(find.byKey(const Key('tile_object_0')), buttons: kSecondaryMouseButton);
      await tester.pumpAndSettleAsync();
      await tester.tap(find.byKey(const Key('menu_item_download_file')));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 100)));
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('snackbar_download_failed')), findsNothing);
      expect(saf.savedDocuments, isEmpty);

      // 2. User confirms SAF save dialog -> streams decrypted bytes into SAF URI and shows success snackbar.
      await tester.tap(find.byKey(const Key('tile_object_0')), buttons: kSecondaryMouseButton);
      await tester.pumpAndSettleAsync();
      await tester.tap(find.byKey(const Key('menu_item_download_file')));
      await _pumpUntilFound(tester, find.byKey(const Key('snackbar_download_success')));

      expect(find.byKey(const Key('snackbar_download_success')), findsOneWidget);
      const expectedUri =
          'content://com.android.providers.downloads.documents/document/report_v3.bin';
      expect(saf.savedDocuments[expectedUri], equals(payloadBytes));

      // 3. Wrong passphrase / decryption error deletes the newly created SAF document via abortDocumentWriteStream.
      final wrongCfg = ConnectionConfig(
        endpoint: baseCfg.endpoint,
        tenant: baseCfg.tenant,
        bucket: baseCfg.bucket,
        accessKey: baseCfg.accessKey,
        secretKey: baseCfg.secretKey,
        passphrase: 'WrongPassphrase!MustFailAEAD',
      );
      final wrongSession = S3NomiSession(config: wrongCfg);
      await tester.runAsync(() async {
        await expectLater(
          () => AndroidSafBridge.streamDownloadObjectOnAndroid(
            session: wrongSession,
            key: 'vault/report_v3.bin',
            suggestedFileName: 'corrupt_attempt.bin',
            bucket: baseCfg.bucket,
          ),
          throwsA(anything),
        );
      });
      const failedUri =
          'content://com.android.providers.downloads.documents/document/corrupt_attempt.bin';
      expect(saf.savedDocuments.containsKey(failedUri), isFalse);
      expect(saf.deletedDocumentUris.contains(failedUri), isTrue);
    });

    testWidgets(
      'Android folder download uses SAF DocumentTree, preserves nested hierarchy & empty dirs, and prompts before overwrite',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_saf_folder_dl_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AndroidSafBridge.channel, saf.handleMethodCall);

      final session = S3NomiSession(config: mockServer.config());
      final readmeBytes = Uint8List.fromList(utf8.encode('# S3nomi Android SAF Folder\n'));
      final nestedBytes = Uint8List.fromList(utf8.encode('export const ok = true;\n'));
      await tester.runAsync(() async {
        await session.uploadObject(key: 'project/README.md', rawBytes: readmeBytes);
        await session.uploadObject(key: 'project/src/index.ts', rawBytes: nestedBytes);
        await session.createFolder(folderPath: 'project/empty_dir/');
      });

      await tester.pumpWidget(_wrapExplorer(session));
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('tile_folder_0')), findsOneWidget);

      // 1. Initial SAF folder download succeeds, preserving nested paths and empty subdirectories.
      await tester.tap(find.byKey(const Key('tile_folder_0')), buttons: kSecondaryMouseButton);
      await tester.pumpAndSettleAsync();
      await tester.tap(find.byKey(const Key('menu_item_download_folder')));
      await _pumpUntilFound(tester, find.byKey(const Key('snackbar_download_folder_success')));

      expect(
        saf.savedDocuments['content://saf.test/tree_doc/project/README.md'],
        equals(readmeBytes),
      );
      expect(
        saf.savedDocuments['content://saf.test/tree_doc/project/src/index.ts'],
        equals(nestedBytes),
      );
      expect(saf.ensuredDirectories, contains('project/empty_dir'));

      // Advance past the 2.5s completedDownloadItem cleanup timer.
      await tester.pump(const Duration(seconds: 3));

      // 2. Downloading again into the same SAF tree detects conflicts and shows confirmOverwriteFilesDialog.
      saf.savedDocuments['content://saf.test/tree_doc/project/README.md'] =
          Uint8List.fromList(utf8.encode('LOCALLY_MODIFIED'));
      ScaffoldMessenger.of(tester.element(find.byType(StorageExplorerView))).clearSnackBars();
      await tester.pump();

      await tester.tap(find.byKey(const Key('tile_folder_0')), buttons: kSecondaryMouseButton);
      await tester.pumpAndSettleAsync();
      await tester.tap(find.byKey(const Key('menu_item_download_folder')));
      await _pumpUntilFound(tester, find.byKey(const Key('dialog_confirm_overwrite')));

      // Cancel overwrite -> existing file in SAF tree remains untouched!
      await tester.tap(find.byKey(const Key('btn_overwrite_cancel')));
      await tester.pumpAndSettleAsync();
      expect(
        utf8.decode(saf.savedDocuments['content://saf.test/tree_doc/project/README.md']!),
        equals('LOCALLY_MODIFIED'),
      );

      // Confirm overwrite -> overwrites SAF file with authentic decrypted gateway object!
      await tester.tap(find.byKey(const Key('tile_folder_0')), buttons: kSecondaryMouseButton);
      await tester.pumpAndSettleAsync();
      await tester.tap(find.byKey(const Key('menu_item_download_folder')));
      await _pumpUntilFound(tester, find.byKey(const Key('dialog_confirm_overwrite')));
      await tester.tap(find.byKey(const Key('btn_overwrite_confirm')));
      await _pumpUntilFound(tester, find.byKey(const Key('snackbar_download_folder_success')));

      expect(
        saf.savedDocuments['content://saf.test/tree_doc/project/README.md'],
        equals(readmeBytes),
      );
      await tester.pump(const Duration(seconds: 3));
    });

    testWidgets(
      'Android folder upload enumerates SAF DocumentTree and streams 0B, small, and multi-chunk files + empty dirs',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_saf_folder_up_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path)
        ..nextPickedTreeDisplayName = 'mobile_vault';
      final emptyFileBytes = Uint8List(0);
      final smallFileBytes = Uint8List.fromList(utf8.encode('Zero-knowledge Android SAF upload!'));
      // > 8 MiB file exercises 1-chunk lookahead + S3 Multipart Upload across multiple 8 MiB frames!
      final multiChunkBytes = Uint8List.fromList(
        List<int>.generate((8 * 1024 * 1024) + 16384, (i) => (i * 17 + 3) & 0xff),
      );
      saf.sourceTreeFiles['empty.txt'] = emptyFileBytes;
      saf.sourceTreeFiles['notes/secret.txt'] = smallFileBytes;
      saf.sourceTreeFiles['media/large_clip.bin'] = multiChunkBytes;
      saf.sourceTreeEmptyDirs.add('notes/archive/');

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(AndroidSafBridge.channel, saf.handleMethodCall);

      final session = S3NomiSession(config: mockServer.config());
      await tester.pumpWidget(_wrapExplorer(session));
      await tester.pumpAndSettleAsync();

      // Open upload sheet via FAB and tap Upload Folder (`btn_pick_folder`).
      await tester.tap(find.byKey(const Key('fab_upload')));
      await tester.pumpAndSettleAsync();
      await tester.tap(find.byKey(const Key('btn_pick_folder')));

      for (int i = 0; i < 80; i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
        await tester.pump(const Duration(milliseconds: 50));
        final keys = session.listObjects().map((o) => o.key).toSet();
        if (keys.contains('mobile_vault/empty.txt') &&
            keys.contains('mobile_vault/notes/secret.txt') &&
            keys.contains('mobile_vault/media/large_clip.bin') &&
            keys.contains('mobile_vault/notes/archive/')) {
          break;
        }
      }
      await tester.pumpAndSettleAsync();

      final verifyTarget = File('${tempDir.path}/verify_large_clip.bin');
      await tester.runAsync(() async {
        final pEmpty = await session.downloadObjectToPayload(key: 'mobile_vault/empty.txt');
        expect(pEmpty.intoBytes(), isEmpty);

        final pSmall = await session.downloadObjectToPayload(key: 'mobile_vault/notes/secret.txt');
        expect(pSmall.intoBytes(), equals(smallFileBytes));

        await session.downloadObjectToPath(
          key: 'mobile_vault/media/large_clip.bin',
          targetPath: verifyTarget.path,
          overwrite: true,
        );
      });
      expect(verifyTarget.readAsBytesSync(), equals(multiChunkBytes));
      expect(
        session.listObjects().any((o) => o.key == 'mobile_vault/notes/archive/'),
        isTrue,
      );
    });

    testWidgets(
      'Android FilePicker.pickFiles scrubs cleartext file_picker cache copy and invokes clearTemporaryFiles',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_picker_scrub_');
      final previousPickerPlatform = FilePickerPlatform.instance;
      FilePickerAndroid.registerWith();
      addTearDown(() {
        FilePickerPlatform.instance = previousPickerPlatform;
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final fakePickerCacheDir = Directory('${tempDir.path}/cache/file_picker/uuid-1')
        ..createSync(recursive: true);
      final cachedCleartextFile = File('${fakePickerCacheDir.path}/sensitive_patient_note.txt');
      final sensitiveBytes = utf8.encode('TOP_SECRET_CLEARTEXT_IN_CACHE');
      cachedCleartextFile.writeAsBytesSync(sensitiveBytes);

      int clearCalls = 0;
      const pickerChannel = MethodChannel('miguelruivo.flutter.plugins.filepicker');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(pickerChannel, (call) async {
        if (call.method == 'any') {
          return <Map<String, Object?>>[
            <String, Object?>{
              'path': cachedCleartextFile.path,
              'name': 'sensitive_patient_note.txt',
              'size': sensitiveBytes.length,
            },
          ];
        }
        if (call.method == 'clear') {
          clearCalls++;
          return true;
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
        if (clearCalls > 0) break;
      }
      await tester.pumpAndSettleAsync();

      expect(cachedCleartextFile.existsSync(), isFalse);
      expect(clearCalls, greaterThanOrEqualTo(1));
      final roundTrip = await tester.runAsync(
        () => session.downloadObjectToPayload(key: 'sensitive_patient_note.txt'),
      );
      expect(roundTrip!.intoBytes(), equals(Uint8List.fromList(sensitiveBytes)));
    });

    testWidgets(
      'Android UploadDialog Browse File scrubs cleartext file_picker cache copy on both >64 MiB rejection and valid load/upload (29.23)',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync('s3nomi_android_studio_browse_');
        final previousPickerPlatform = FilePickerPlatform.instance;
        FilePickerAndroid.registerWith();
        addTearDown(() {
          FilePickerPlatform.instance = previousPickerPlatform;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakePickerCacheDir = Directory('${tempDir.path}/cache/file_picker/uuid-studio')
          ..createSync(recursive: true);
        final oversizedCacheCopy = File('${fakePickerCacheDir.path}/oversized_68mb.bin')
          ..writeAsBytesSync(utf8.encode('STAGED_CACHE_COPY_THAT_MUST_STILL_BE_SCRUBBED'));
        final validCacheCopy = File('${fakePickerCacheDir.path}/android_studio_secret.txt');
        final secretBytes = utf8.encode('ANDROID_PAYLOAD_STUDIO_ZERO_KNOWLEDGE_DOC');
        validCacheCopy.writeAsBytesSync(secretBytes);

        int pickStep = 0;
        int clearCalls = 0;
        const pickerChannel = MethodChannel('miguelruivo.flutter.plugins.filepicker');
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(pickerChannel, (call) async {
          if (call.method == 'any') {
            pickStep++;
            if (pickStep == 1) {
              return <Map<String, Object?>>[
                <String, Object?>{
                  'path': oversizedCacheCopy.path,
                  'name': 'oversized_68mb.bin',
                  'size': 68 * 1024 * 1024,
                },
              ];
            }
            return <Map<String, Object?>>[
              <String, Object?>{
                'path': validCacheCopy.path,
                'name': 'android_studio_secret.txt',
                'size': secretBytes.length,
              },
            ];
          }
          if (call.method == 'clear') {
            clearCalls++;
            return true;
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
                prefix: 'android_studio',
                session: session,
                onUploaded: uploaded.add,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Step 1: Oversized >64 MiB pick rejects before reading AND scrubs the temp cache copy
        await tester.tap(find.byKey(const Key('btn_browse_local_file')));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(const Key('snackbar_local_file_error')), findsOneWidget);
        expect(oversizedCacheCopy.existsSync(), isFalse);
        expect(clearCalls, equals(1));
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog))).clearSnackBars();
        await tester.pumpAndSettle();

        // Step 2: Valid pick loads into S3NomiPayload, scrubs cache copy immediately, displays clean file name, and uploads
        await tester.tap(find.byKey(const Key('btn_browse_local_file')));
        await tester.pumpAndSettleAsync();
        expect(validCacheCopy.existsSync(), isFalse);
        expect(clearCalls, equals(2));
        expect(
          tester.widget<TextField>(find.byKey(const Key('input_local_file_path'))).controller!.text,
          equals('android_studio_secret.txt'),
        );
        expect(
          tester.widget<TextField>(find.byKey(const Key('input_object_name'))).controller!.text,
          equals('android_studio/android_studio_secret.txt'),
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
          () => session.downloadObjectToPayload(
            key: 'android_studio/android_studio_secret.txt',
          ),
        );
        expect(roundTrip!.intoBytes(), equals(Uint8List.fromList(secretBytes)));
      },
    );
  });
}
