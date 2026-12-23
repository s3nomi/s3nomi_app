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
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

/// In-memory simulation of Android's Storage Access Framework (`MainActivity.kt`
/// `com.s3nomi.app/storage` `MethodChannel`) for deterministic end-to-end tests.
class FakeAndroidSafProvider {
  String appDownloadsDir;
  bool cancelNextCreateDocument = false;
  bool cancelNextTreePick = false;
  bool simulateStartNotAllowed = false;
  bool throwPlatformOnStartNotAllowed = false;
  String nextPickedTreeUri =
      'content://com.android.externalstorage.documents/tree/primary%3ADocuments';
  String nextPickedTreeDisplayName = 'Documents';

  int _nextHandle = 100;
  final Set<int> activeForegroundTokens = <int>{};
  int beginForegroundCount = 0;
  int endForegroundCount = 0;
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
    final args =
        (call.arguments as Map?)?.cast<String, Object?>() ??
        const <String, Object?>{};
    switch (call.method) {
      case 'getAppDownloadsDir':
        return appDownloadsDir;

      case 'createDocument':
        if (cancelNextCreateDocument) {
          cancelNextCreateDocument = false;
          return null;
        }
        final fileName = (args['fileName'] as String?) ?? 'download.bin';
        final uri =
            'content://com.android.providers.downloads.documents/document/$fileName';
        savedDocuments[uri] = Uint8List(0);
        return <String, Object?>{'uri': uri, 'displayName': fileName};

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
          throw PlatformException(
            code: 'invalid_handle',
            message: 'No open write stream $id',
          );
        }
        builder.add(Uint8List.fromList(bytes));
        return bytes.length;

      case 'closeDocumentWriteStream':
        final id = args['handleId'] as int;
        final builder = _openWrites.remove(id);
        final uri = _openWriteUris.remove(id);
        if (builder == null || uri == null) {
          throw PlatformException(
            code: 'invalid_handle',
            message: 'No open write stream $id',
          );
        }
        savedDocuments[uri] = builder.takeBytes();
        return true;

      case 'abortDocumentWriteStream':
        final id = args['handleId'] as int?;
        final uri =
            (args['uri'] as String?) ??
            (id != null ? _openWriteUris[id] : null);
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
        final relPaths =
            (args['relPaths'] as List?)?.cast<String>() ?? const <String>[];
        final prefix = folderDirName.isEmpty ? '' : '$folderDirName/';
        final folderExists =
            ensuredDirectories.contains(folderDirName) ||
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
        final subdirs =
            (args['subdirs'] as List?)?.cast<String>() ?? const <String>[];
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
          throw PlatformException(
            code: 'io_error',
            message: 'Unknown source URI: $uri',
          );
        }
        final rel = uri.substring(prefix.length);
        final bytes = sourceTreeFiles[rel];
        if (bytes == null) {
          throw PlatformException(
            code: 'io_error',
            message: 'Missing source file: $rel',
          );
        }
        final id = _nextHandle++;
        _openReads[id] = (data: bytes, offset: 0);
        return id;

      case 'readDocumentStreamChunk':
        final id = args['handleId'] as int;
        final maxBytes = args['maxBytes'] as int;
        final entry = _openReads[id];
        if (entry == null) {
          throw PlatformException(
            code: 'invalid_handle',
            message: 'No open read stream $id',
          );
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

      case 'beginBackgroundTransfer':
        if (simulateStartNotAllowed) {
          if (throwPlatformOnStartNotAllowed) {
            throw PlatformException(
              code: 'foreground_start_not_allowed',
              message: 'ForegroundServiceStartNotAllowedException simulated',
            );
          }
          return null;
        }
        final id = _nextHandle++;
        activeForegroundTokens.add(id);
        beginForegroundCount++;
        return id;

      case 'endBackgroundTransfer':
        final id = args['tokenId'] as int?;
        if (id != null && activeForegroundTokens.remove(id)) {
          endForegroundCount++;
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

  group('Android SAF Streaming Downloads, Uploads & App-Scoped Bridge', () {
    test('initAndroidDownloadsDirBridge registers writable app-scoped directory for downloadObjectToDownloadsFolder', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_android_bridge_dl_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            AndroidSafBridge.channel,
            saf.handleMethodCall,
          );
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

      final expectedBytes = Uint8List.fromList(
        utf8.encode('Android app-scoped downloads fallback test'),
      );
      await session.uploadObject(
        key: 'scoped/fallback_note.txt',
        rawBytes: expectedBytes,
      );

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
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_saf_single_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              saf.handleMethodCall,
            );

        final baseCfg = mockServer.config();
        final session = S3NomiSession(config: baseCfg);
        final payloadBytes = Uint8List.fromList(
          List<int>.generate(128 * 1024, (i) => (i * 31 + 7) & 0xff),
        );
        await tester.runAsync(
          () => session.uploadObject(
            key: 'vault/report_v3.bin',
            rawBytes: payloadBytes,
          ),
        );
        session.selectBucket(name: baseCfg.bucket);

        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        // Navigate into vault/
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        // 1. User cancels SAF save dialog -> returns cleanly with zero error snackbar and zero saved files.
        saf.cancelNextCreateDocument = true;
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
        expect(saf.savedDocuments, isEmpty);

        // 2. User confirms SAF save dialog -> streams decrypted bytes into SAF URI and shows success snackbar.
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
        const expectedUri =
            'content://com.android.providers.downloads.documents/document/report_v3.bin';
        expect(saf.savedDocuments[expectedUri], equals(payloadBytes));
        expect(saf.beginForegroundCount, greaterThanOrEqualTo(1));
        expect(saf.endForegroundCount, equals(saf.beginForegroundCount));
        expect(saf.activeForegroundTokens, isEmpty);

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
      },
    );

    testWidgets(
      'Android folder download uses SAF DocumentTree, preserves nested hierarchy & empty dirs, and prompts before overwrite',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_saf_folder_dl_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              saf.handleMethodCall,
            );

        final session = S3NomiSession(config: mockServer.config());
        final readmeBytes = Uint8List.fromList(
          utf8.encode('# s3nomi Android SAF Folder\n'),
        );
        final nestedBytes = Uint8List.fromList(
          utf8.encode('export const ok = true;\n'),
        );
        await tester.runAsync(() async {
          await session.uploadObject(
            key: 'project/README.md',
            rawBytes: readmeBytes,
          );
          await session.uploadObject(
            key: 'project/src/index.ts',
            rawBytes: nestedBytes,
          );
          await session.createFolder(folderPath: 'project/empty_dir/');
        });

        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.folderTile(0)), findsOneWidget);

        // 1. Initial SAF folder download succeeds, preserving nested paths and empty subdirectories.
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
        ScaffoldMessenger.of(tester.element(find.byType(StorageExplorerView)))
            .clearSnackBars();
        await tester.pump();

        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.dialogConfirmOverwrite),
        );

        // Cancel overwrite -> existing file in SAF tree remains untouched!
        await tester.tap(find.byKey(AppKeys.btnOverwriteCancel));
        await tester.pumpAndSettleAsync();
        expect(
          utf8.decode(
            saf.savedDocuments['content://saf.test/tree_doc/project/README.md']!,
          ),
          equals('LOCALLY_MODIFIED'),
        );

        // Confirm overwrite -> overwrites SAF file with authentic decrypted gateway object!
        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.menuItemDownloadFolder));
        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.dialogConfirmOverwrite),
        );
        await tester.tap(find.byKey(AppKeys.btnOverwriteConfirm));
        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.snackbarDownloadFolderSuccess),
        );

        expect(
          saf.savedDocuments['content://saf.test/tree_doc/project/README.md'],
          equals(readmeBytes),
        );
        expect(saf.beginForegroundCount, greaterThanOrEqualTo(1));
        expect(saf.endForegroundCount, equals(saf.beginForegroundCount));
        expect(saf.activeForegroundTokens, isEmpty);
        await tester.pump(const Duration(seconds: 3));
      },
    );

    testWidgets(
      'Android folder upload enumerates SAF DocumentTree and streams 0B, small, and multi-chunk files + empty dirs',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_saf_folder_up_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path)
          ..nextPickedTreeDisplayName = 'mobile_vault';
        final emptyFileBytes = Uint8List(0);
        final smallFileBytes = Uint8List.fromList(
          utf8.encode('Zero-knowledge Android SAF upload!'),
        );
        // > 8 MiB file exercises 1-chunk lookahead + S3 Multipart Upload across multiple 8 MiB frames!
        final multiChunkBytes = Uint8List.fromList(
          List<int>.generate(
            (8 * 1024 * 1024) + 16384,
            (i) => (i * 17 + 3) & 0xff,
          ),
        );
        saf.sourceTreeFiles['empty.txt'] = emptyFileBytes;
        saf.sourceTreeFiles['notes/secret.txt'] = smallFileBytes;
        saf.sourceTreeFiles['media/large_clip.bin'] = multiChunkBytes;
        saf.sourceTreeEmptyDirs.add('notes/archive/');

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              saf.handleMethodCall,
            );

        final session = S3NomiSession(config: mockServer.config());
        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();

        // Open upload sheet via FAB and tap Upload Folder (`btn_pick_folder`).
        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnPickFolder));

        for (int i = 0; i < 80; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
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
          final pEmpty = await session.downloadObjectToPayload(
            key: 'mobile_vault/empty.txt',
          );
          expect(pEmpty.intoBytes(), isEmpty);

          final pSmall = await session.downloadObjectToPayload(
            key: 'mobile_vault/notes/secret.txt',
          );
          expect(pSmall.intoBytes(), equals(smallFileBytes));

          await session.downloadObjectToPath(
            key: 'mobile_vault/media/large_clip.bin',
            targetPath: verifyTarget.path,
            overwrite: true,
          );
        });
        expect(verifyTarget.readAsBytesSync(), equals(multiChunkBytes));
        expect(
          session.listObjects().any(
            (o) => o.key == 'mobile_vault/notes/archive/',
          ),
          isTrue,
        );
        expect(saf.beginForegroundCount, greaterThanOrEqualTo(1));
        expect(saf.endForegroundCount, equals(saf.beginForegroundCount));
        expect(saf.activeForegroundTokens, isEmpty);
      },
    );

    testWidgets(
      'Android FilePicker.pickFiles scrubs cleartext file_picker cache copy and invokes clearTemporaryFiles',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_picker_scrub_',
        );
        final previousPickerPlatform = FilePickerPlatform.instance;
        FilePickerAndroid.registerWith();
        addTearDown(() {
          FilePickerPlatform.instance = previousPickerPlatform;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakePickerCacheDir = Directory(
          '${tempDir.path}/cache/file_picker/uuid-1',
        )..createSync(recursive: true);
        final cachedCleartextFile = File(
          '${fakePickerCacheDir.path}/sensitive_patient_note.txt',
        );
        final sensitiveBytes = utf8.encode('TOP_SECRET_CLEARTEXT_IN_CACHE');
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

        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnPickFiles));

        for (int i = 0; i < 40; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
          if (clearCalls > 0) break;
        }
        await tester.pumpAndSettleAsync();

        expect(cachedCleartextFile.existsSync(), isFalse);
        expect(clearCalls, greaterThanOrEqualTo(1));
        final roundTrip = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: 'sensitive_patient_note.txt',
          ),
        );
        expect(
          roundTrip!.intoBytes(),
          equals(Uint8List.fromList(sensitiveBytes)),
        );
      },
    );

    testWidgets(
      'Android UploadDialog Browse File scrubs cleartext file_picker cache copy on both >64 MiB rejection and valid load/upload',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_android_studio_browse_',
        );
        final previousPickerPlatform = FilePickerPlatform.instance;
        FilePickerAndroid.registerWith();
        addTearDown(() {
          FilePickerPlatform.instance = previousPickerPlatform;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final fakePickerCacheDir = Directory(
          '${tempDir.path}/cache/file_picker/uuid-studio',
        )..createSync(recursive: true);
        final oversizedCacheCopy =
            File('${fakePickerCacheDir.path}/oversized_68mb.bin')
              ..writeAsBytesSync(
                utf8.encode('STAGED_CACHE_COPY_THAT_MUST_STILL_BE_SCRUBBED'),
              );
        final validCacheCopy = File(
          '${fakePickerCacheDir.path}/android_studio_secret.txt',
        );
        final secretBytes = utf8.encode(
          'ANDROID_PAYLOAD_STUDIO_ZERO_KNOWLEDGE_DOC',
        );
        validCacheCopy.writeAsBytesSync(secretBytes);

        int pickStep = 0;
        int clearCalls = 0;
        const pickerChannel = MethodChannel(
          'miguelruivo.flutter.plugins.filepicker',
        );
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
        await tester.tap(find.byKey(AppKeys.btnBrowseLocalFile));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);
        expect(oversizedCacheCopy.existsSync(), isFalse);
        expect(clearCalls, equals(1));
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        // Step 2: Valid pick loads into S3NomiPayload, scrubs cache copy immediately, displays clean file name, and uploads
        await tester.tap(find.byKey(AppKeys.btnBrowseLocalFile));
        await tester.pumpAndSettleAsync();
        expect(validCacheCopy.existsSync(), isFalse);
        expect(clearCalls, equals(2));
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputLocalFilePath))
              .controller!
              .text,
          equals('android_studio_secret.txt'),
        );
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputObjectName))
              .controller!
              .text,
          equals('android_studio/android_studio_secret.txt'),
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
            key: 'android_studio/android_studio_secret.txt',
          ),
        );
        expect(roundTrip!.intoBytes(), equals(Uint8List.fromList(secretBytes)));
      },
    );

    test('Android SafStorageHandler enforces 15-minute monotonic idle stream reaper and MainActivity cleans up on engine detach (31.6)', () {
      final safHandlerSource = File(
        'android/app/src/main/kotlin/com/s3nomi/app/SafStorageHandler.kt',
      ).readAsStringSync();
      final mainActivitySource = File(
        'android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt',
      ).readAsStringSync();

      expect(safHandlerSource, contains('SystemClock.elapsedRealtime()'));
      expect(
        safHandlerSource,
        contains('STALE_STREAM_IDLE_TIMEOUT_MS = 15L * 60L * 1000L'),
      );
      expect(safHandlerSource, contains('reapStaleStreams'));
      expect(safHandlerSource, contains('lastActivityMs'));

      final reapStartIdx = safHandlerSource.indexOf('fun reapStaleStreams(');
      final reapDueIdx = safHandlerSource.indexOf(
        'private fun reapStaleStreamsIfDue(',
      );
      expect(reapStartIdx, greaterThan(0));
      expect(reapDueIdx, greaterThan(reapStartIdx));
      final reapBody = safHandlerSource.substring(reapStartIdx, reapDueIdx);
      expect(
        reapBody,
        matches(
          RegExp(
            r'if\s*\(shouldDeleteAndRemove\)\s*\{\s*if\s*\(entry\.createdNew\)\s*\{[\s\S]*?DocumentsContract\.deleteDocument\(contentResolver,\s*entry\.uri\)[\s\S]*?\}\s*openWriteStreams\.remove\(handleId,\s*entry\)',
          ),
        ),
        reason:
            'reapStaleStreams must guard DocumentsContract.deleteDocument behind '
            'entry.createdNew so idle overwrite streams preserve pre-existing files',
      );
      expect(safHandlerSource, contains('fun closeAllStreams('));
      expect(safHandlerSource, contains('fun cleanupOnEngineDetach()'));

      final cleanUpIdx = mainActivitySource.indexOf(
        'override fun cleanUpFlutterEngine(',
      );
      final onDestroyIdx = mainActivitySource.indexOf(
        'override fun onDestroy()',
      );
      expect(cleanUpIdx, greaterThan(0));
      expect(onDestroyIdx, greaterThan(cleanUpIdx));
      expect(
        mainActivitySource.substring(cleanUpIdx, onDestroyIdx),
        contains('safHandler.cleanupOnEngineDetach()'),
      );
    });

    testWidgets(
      'Android foreground transfer lease survives ForegroundServiceStartNotAllowedException, MissingPluginException, and download errors',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_android_fg_resilience_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });

        final saf = FakeAndroidSafProvider(appDownloadsDir: tempDir.path)
          ..simulateStartNotAllowed = true
          ..throwPlatformOnStartNotAllowed = true;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              saf.handleMethodCall,
            );

        final baseCfg = mockServer.config();
        final session = S3NomiSession(config: baseCfg);
        addTearDown(session.dispose);
        final payloadBytes = Uint8List.fromList(
          utf8.encode('ANDROID_FG_RESILIENCE_V3_PAYLOAD'),
        );
        await tester.runAsync(
          () => session.uploadObject(
            key: 'resilience/note.txt',
            rawBytes: payloadBytes,
          ),
        );
        session.selectBucket(name: baseCfg.bucket);

        await tester.pumpWidget(_wrapExplorer(session));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();

        // 1. OS rejects foreground start with PlatformException -> SAF download still succeeds.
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
        expect(
          saf.savedDocuments['content://com.android.providers.downloads.documents/document/note.txt'],
          equals(payloadBytes),
        );
        expect(saf.activeForegroundTokens, isEmpty);

        // 2. MethodChannel throws MissingPluginException for begin/endBackgroundTransfer -> still succeeds.
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AndroidSafBridge.channel, (call) async {
              if (call.method == 'beginBackgroundTransfer' ||
                  call.method == 'endBackgroundTransfer') {
                throw MissingPluginException('Missing ${call.method}');
              }
              return saf.handleMethodCall(call);
            });
        ScaffoldMessenger.of(tester.element(find.byType(StorageExplorerView)))
            .clearSnackBars();
        await tester.pump();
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
        expect(saf.activeForegroundTokens, isEmpty);

        // 3. Failing download with active foreground lease releases lease cleanly in finally.
        saf.simulateStartNotAllowed = false;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              saf.handleMethodCall,
            );
        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);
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
        final service = SingleFileTransferService(
          host: ExplorerTransferHost(
            getSession: () => session,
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
                throw StateError('Simulated Android SAF failure');
              },
        );
        await service.downloadObject(hostCtx, 'resilience/note.txt');
        await tester.pump();
        expect(saf.beginForegroundCount, greaterThanOrEqualTo(1));
        expect(saf.endForegroundCount, equals(saf.beginForegroundCount));
        expect(saf.activeForegroundTokens, isEmpty);
      },
    );

    test('AndroidManifest.xml, TransferForegroundService.kt, and MainActivity.kt satisfy dataSync foreground service and <= 160-line contracts (31.8)', () {
      final manifestSource = File('android/app/src/main/AndroidManifest.xml')
          .readAsStringSync();
      expect(manifestSource, contains('android.permission.FOREGROUND_SERVICE'));
      expect(
        manifestSource,
        contains('android.permission.FOREGROUND_SERVICE_DATA_SYNC'),
      );
      expect(manifestSource, contains('android.permission.POST_NOTIFICATIONS'));
      expect(
        manifestSource,
        contains('android:name=".TransferForegroundService"'),
      );
      expect(manifestSource, contains('android:exported="false"'));
      expect(
        manifestSource,
        contains('android:foregroundServiceType="dataSync"'),
      );

      final fgServiceSource = File(
        'android/app/src/main/kotlin/com/s3nomi/app/TransferForegroundService.kt',
      ).readAsStringSync();
      expect(fgServiceSource, contains('NotificationChannel'));
      expect(fgServiceSource, contains('NotificationManager.IMPORTANCE_LOW'));
      expect(
        fgServiceSource,
        contains('ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC'),
      );
      expect(
        fgServiceSource,
        contains('ForegroundServiceStartNotAllowedException'),
      );
      expect(fgServiceSource, contains('STOP_FOREGROUND_REMOVE'));
      expect(fgServiceSource, contains('onTaskRemoved'));
      expect(fgServiceSource, contains('class TransferKeepaliveBridge'));

      // Android 15+ (API 35+) dataSync 6h/24h quota onTimeout handling (32.2).
      expect(fgServiceSource, contains('override fun onTimeout(startId: Int)'));
      expect(
        fgServiceSource,
        contains('override fun onTimeout(startId: Int, fgsType: Int)'),
      );
      // The two-argument onTimeout overload was introduced in API 35
      // (VANILLA_ICE_CREAM), NOT API 34 (UPSIDE_DOWN_CAKE); every @TargetApi /
      // @RequiresApi must name the exact level that introduced the API.
      final twoArgTimeoutIdx = fgServiceSource.indexOf(
        'override fun onTimeout(startId: Int, fgsType: Int)',
      );
      expect(
        fgServiceSource.substring(0, twoArgTimeoutIdx),
        contains('Build.VERSION_CODES.VANILLA_ICE_CREAM'),
      );
      expect(fgServiceSource, isNot(contains('UPSIDE_DOWN_CAKE')));
      // FOREGROUND_SERVICE_TYPE_NONE is prohibited for API 34+ FGS and must never
      // be used as a placeholder sentinel.
      expect(fgServiceSource, isNot(contains('FOREGROUND_SERVICE_TYPE_NONE')));
      // Every startForeground(...) promotion (including the unconditional one at
      // the top of onStartCommand) must handle ForegroundServiceStartNotAllowedException
      // and route it through the quota-expiration path instead of crashing. The catch
      // clause itself must live ONLY inside a @TargetApi(Build.VERSION_CODES.S) helper:
      // the class exists on API 31+ while minSdk is 24, so catching it directly in
      // onStartCommand is a class-verification hazard / lint NewApi error.
      final onStartCommandBody = fgServiceSource.substring(
        fgServiceSource.indexOf('override fun onStartCommand('),
        fgServiceSource.indexOf('private fun promoteToForeground('),
      );
      expect(onStartCommandBody, contains('promoteToForeground('));
      expect(
        onStartCommandBody,
        isNot(contains('catch (e: ForegroundServiceStartNotAllowedException)')),
      );
      expect(onStartCommandBody, contains('handleDataSyncTimeout('));
      final promoteHelperIdx = fgServiceSource.indexOf(
        'private fun promoteToForeground(',
      );
      expect(promoteHelperIdx, greaterThan(0));
      final api31HelperIdx = fgServiceSource.indexOf(
        'private fun promoteWithFgsTypeApi31(',
      );
      expect(api31HelperIdx, greaterThan(promoteHelperIdx));
      expect(
        fgServiceSource.substring(0, api31HelperIdx),
        contains('@TargetApi(Build.VERSION_CODES.S)'),
      );
      final api31HelperBody = fgServiceSource.substring(
        api31HelperIdx,
        fgServiceSource.indexOf('override fun onTaskRemoved('),
      );
      expect(
        api31HelperBody,
        contains('catch (e: ForegroundServiceStartNotAllowedException)'),
      );
      expect(fgServiceSource, contains('handleDataSyncTimeout'));
      expect(fgServiceSource, contains('enterDataSyncQuotaCooldown'));
      expect(fgServiceSource, contains('dataSyncQuotaCooldownActive'));
      expect(fgServiceSource, contains('expirationNotifier'));
      expect(fgServiceSource, contains('Handler(Looper.getMainLooper())'));
      expect(fgServiceSource, contains('stopSelf(startId)'));
      final acquireBody = fgServiceSource.substring(
        fgServiceSource.indexOf('fun acquire(reason: String?): Int?'),
        fgServiceSource.indexOf('fun release(tokenId: Int?): Boolean'),
      );
      expect(acquireBody, contains('dataSyncQuotaCooldownActive'));

      final mainActivityLines = File(
        'android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt',
      ).readAsLinesSync();
      expect(mainActivityLines.length, lessThanOrEqualTo(160));
      final mainActivitySource = mainActivityLines.join('\n');
      expect(mainActivitySource, isNot(contains('DEPRECATION')));
      expect(mainActivitySource, contains('"beginBackgroundTransfer"'));
      expect(mainActivitySource, contains('"endBackgroundTransfer"'));
      expect(mainActivitySource, contains('transferKeepalive.releaseAll()'));

      // Android 15+ dataSync quota timeout -> Dart onBackgroundTransferExpiring (32.2).
      expect(
        mainActivitySource,
        contains('channel.invokeMethod("onBackgroundTransferExpiring", null)'),
      );
      expect(
        mainActivitySource,
        contains('TransferForegroundService.expirationNotifier = {'),
      );
      expect(mainActivitySource, contains('override fun onResume()'));
      expect(
        mainActivitySource,
        contains('TransferForegroundService.clearDataSyncQuotaCooldown()'),
      );
      // Owner-checked clear (`32.11`): the ONLY `expirationNotifier = null`
      // assignment lives inside a helper guarded by `=== mine`, and BOTH
      // teardown paths (cleanUpFlutterEngine + onDestroy) route through it,
      // so oldActivity.onDestroy can never erase newActivity's notifier.
      expect(
        mainActivitySource
                .split('TransferForegroundService.expirationNotifier = null')
                .length -
            1,
        equals(1),
        reason:
            'Nulling must occur exactly once, inside the owner-check helper',
      );
      expect(
        mainActivitySource,
        contains('if (TransferForegroundService.expirationNotifier === mine)'),
      );
      final clearHelperIdx = mainActivitySource.indexOf(
        'private fun clearExpirationNotifierIfOwned()',
      );
      expect(clearHelperIdx, greaterThan(0));
      expect(
        mainActivitySource.split('clearExpirationNotifierIfOwned()').length - 1,
        greaterThanOrEqualTo(3),
        reason: 'Helper definition + both teardown call sites',
      );

      final cleanUpIdx = mainActivitySource.indexOf(
        'override fun cleanUpFlutterEngine(',
      );
      final onDestroyIdx = mainActivitySource.indexOf(
        'override fun onDestroy()',
      );
      final handleIdx = mainActivitySource.indexOf(
        'private fun handleMethodCall(',
      );
      expect(cleanUpIdx, greaterThan(0));
      expect(onDestroyIdx, greaterThan(cleanUpIdx));
      expect(handleIdx, greaterThan(onDestroyIdx));
      expect(
        mainActivitySource.substring(cleanUpIdx, onDestroyIdx),
        contains('transferKeepalive.releaseAll()'),
      );
      expect(
        mainActivitySource.substring(onDestroyIdx, handleIdx),
        contains('transferKeepalive.releaseAll()'),
      );
    });

    testWidgets(
      'AndroidSafBridge.registerBackgroundExpirationListener dispatches incoming onBackgroundTransferExpiring without clobbering outgoing storage calls (32.2)',
      (tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        final saf = FakeAndroidSafProvider(
          appDownloadsDir: Directory.systemTemp.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              saf.handleMethodCall,
            );

        int expirationCount = 0;
        final unsubscribe =
            AndroidSafBridge.registerBackgroundExpirationListener(
              () => expirationCount++,
            );
        addTearDown(unsubscribe);

        // Outgoing beginBackgroundTransfer still works (handler not clobbered).
        final tokenId = await AndroidSafBridge.beginBackgroundTransfer(
          reason: 'quota_sim',
        );
        expect(tokenId, isNotNull);
        expect(saf.activeForegroundTokens, contains(tokenId));

        // Simulate MainActivity dispatching the Android 15+ dataSync quota
        // onTimeout callback onto the com.s3nomi.app/storage channel.
        final encoded = const StandardMethodCodec().encodeMethodCall(
          const MethodCall('onBackgroundTransferExpiring'),
        );
        await tester.runAsync(
          () => TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .handlePlatformMessage(
                AndroidSafBridge.channel.name,
                encoded,
                (_) {},
              ),
        );
        expect(expirationCount, equals(1));

        // Unsubscribing is idempotent and stops further dispatches.
        unsubscribe();
        await tester.runAsync(
          () => TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .handlePlatformMessage(
                AndroidSafBridge.channel.name,
                encoded,
                (_) {},
              ),
        );
        expect(expirationCount, equals(1));

        await AndroidSafBridge.endBackgroundTransfer(tokenId);
        expect(saf.activeForegroundTokens, isEmpty);
        debugDefaultTargetPlatformOverride = null;
      },
    );

    testWidgets(
      'AndroidSafBridge re-binds the incoming handler after engine detach/reattach instead of a one-way latch (32.11)',
      (tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        final saf = FakeAndroidSafProvider(
          appDownloadsDir: Directory.systemTemp.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              saf.handleMethodCall,
            );

        Future<void> dispatchExpiring() {
          final encoded = const StandardMethodCodec().encodeMethodCall(
            const MethodCall('onBackgroundTransferExpiring'),
          );
          return tester.runAsync(
            () => TestDefaultBinaryMessengerBinding
                .instance
                .defaultBinaryMessenger
                .handlePlatformMessage(
                  AndroidSafBridge.channel.name,
                  encoded,
                  (_) {},
                ),
          );
        }

        int firstCount = 0;
        final unsubscribeFirst =
            AndroidSafBridge.registerBackgroundExpirationListener(
              () => firstCount++,
            );
        await dispatchExpiring();
        expect(firstCount, equals(1));

        // Last listener unregisters: the bridge must release the channel
        // handler slot (owner-checked teardown on the Dart side).
        unsubscribeFirst();

        // Simulate an engine detach/reattach cycle dropping the platform-side
        // binding, then a new widget registering a fresh listener. With the
        // retired one-way `_incomingMethodHandlerRegistered` latch the
        // handler would never re-bind and this dispatch would be lost.
        AndroidSafBridge.channel.setMethodCallHandler(null);
        int secondCount = 0;
        final unsubscribeSecond =
            AndroidSafBridge.registerBackgroundExpirationListener(
              () => secondCount++,
            );
        addTearDown(unsubscribeSecond);

        await dispatchExpiring();
        expect(
          secondCount,
          equals(1),
          reason:
              'setMethodCallHandler must idempotently re-bind whenever '
              'listeners are active after detach/reattach',
        );
        expect(firstCount, equals(1), reason: 'Stale listener stays detached');

        debugDefaultTargetPlatformOverride = null;
      },
    );
  });
}
