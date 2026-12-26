@Timeout(Duration(minutes: 2))
library;

import 'dart:async' show unawaited;
import 'dart:io';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_drop_handler.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

class _BookmarkedDropFile extends DropItemFile {
  _BookmarkedDropFile(super.path, String name, {super.extraAppleBookmark})
    : super(name: name);
}

class _BookmarkedDropDirectory extends DropItemDirectory {
  _BookmarkedDropDirectory(
    super.path,
    super.children, {
    required super.name,
    super.extraAppleBookmark,
  });
}

void main() {
  setUpAll(() async {
    await initTestRustLib();
  });

  Future<void> pumpUntilDone(
    WidgetTester tester,
    Future<void> future, {
    int maxIterations = 120,
  }) async {
    var done = false;
    unawaited(future.whenComplete(() => done = true));
    for (var i = 0; i < maxIterations && !done; i++) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await tester.pump(const Duration(milliseconds: 50));
    }
    await future;
  }

  group('ExplorerDropHandler macOS security-scoped bookmark lifecycle', () {
    late Directory tempDir;
    late File sampleFileA;
    late File sampleFileB;
    late Directory sampleSubDir;
    late File sampleNestedFile;
    late MockS3Server mockServer;
    late S3NomiSession eligibleSession;
    late InMemoryPreferencesBackend prefsBackend;

    setUp(() async {
      tempDir = Directory.systemTemp.createTempSync('s3nomi_bm_scope_');
      sampleFileA = File('${tempDir.path}/alpha.txt')
        ..writeAsStringSync('alpha payload bytes');
      sampleFileB = File('${tempDir.path}/beta.txt')
        ..writeAsStringSync('beta payload bytes');
      sampleSubDir = Directory('${tempDir.path}/folder_one')..createSync();
      sampleNestedFile = File('${sampleSubDir.path}/nested.txt')
        ..writeAsStringSync('nested payload bytes');

      prefsBackend = InMemoryPreferencesBackend();
      AppPersistenceService.debugSetInstance(
        AppPersistenceService(prefs: prefsBackend),
      );
      mockServer = await MockS3Server.start(sharesEligible: true);
      eligibleSession = S3NomiSession(
        config: mockServer.config(
          bucket: 'bm-scope-bkt',
          passphrase: 'BookmarkScopePass!2026',
        ),
      );
      await eligibleSession.verifyAndConnect();
      expect(eligibleSession.isSharesEligible(), isTrue);
    });

    tearDown(() async {
      eligibleSession.dispose();
      await mockServer.stop();
      AppPersistenceService.debugSetInstance(null);
      if (tempDir.existsSync()) {
        tempDir.deleteSync(recursive: true);
      }
    });

    Widget wrapHost(void Function(BuildContext context) captureContext) {
      return MaterialApp(
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: Scaffold(
          body: Builder(
            builder: (context) {
              captureContext(context);
              return const SizedBox.shrink();
            },
          ),
        ),
      );
    }

    testWidgets(
      'starts all macOS bookmarks before shareable preflight probes and stops them once when prompt is cancelled',
      (tester) async {
        final events = <String>[];
        final started = <List<int>>[];
        final stopped = <List<int>>[];
        var uploadCalls = 0;

        late BuildContext hostContext;
        await tester.pumpWidget(wrapHost((ctx) => hostContext = ctx));

        final bmFile = Uint8List.fromList([0x11, 0x22]);
        final bmDir = Uint8List.fromList([0x33, 0x44]);

        final handler = ExplorerDropHandler(
          getSession: () => eligibleSession,
          isMounted: () => true,
          isSameBucketSession: (_, _) => true,
          uploadDirectoryRecursive:
              (
                _,
                _, {
                required bucket,
                required prefix,
                required syncGatewayOnComplete,
              }) async {
                uploadCalls++;
                return (uploadedCount: 1, errorCount: 0);
              },
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (_, _, {required isSync, required bucket}) async {
            uploadCalls++;
          },
          uploadBytes: (_, _, {required isSync, required bucket}) async {
            uploadCalls++;
          },
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
          directoryExistsSync: (path) {
            events.add('dirExists:$path');
            return Directory(path).existsSync();
          },
          listDirectoryFilesSync: (path) {
            events.add('listDir:$path');
            return [sampleNestedFile.path];
          },
          fileExistsSync: (path) {
            events.add('fileExists:$path');
            return File(path).existsSync();
          },
          startAccessingBookmark: (bm) async {
            events.add('start:${bm.first.toRadixString(16)}');
            started.add(bm.toList());
            return true;
          },
          stopAccessingBookmark: (bm) async {
            events.add('stop:${bm.first.toRadixString(16)}');
            stopped.add(bm.toList());
          },
          isWeb: false,
          isMacOSOverride: true,
        );

        final dropFuture = handler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              _BookmarkedDropFile(
                sampleFileA.path,
                'alpha.txt',
                extraAppleBookmark: bmFile,
              ),
              _BookmarkedDropDirectory(
                sampleSubDir.path,
                const [],
                name: 'folder_one',
                extraAppleBookmark: bmDir,
              ),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'bm-scope-bkt',
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );

        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.btnCancelShareablePrompt),
        );

        // Every bookmark must be started before any filesystem probe runs.
        final firstProbeIdx = events.indexWhere(
          (e) =>
              e.startsWith('dirExists:') ||
              e.startsWith('listDir:') ||
              e.startsWith('fileExists:'),
        );
        expect(firstProbeIdx, greaterThanOrEqualTo(2));
        expect(events.sublist(0, 2), equals(['start:11', 'start:33']));
        expect(stopped, isEmpty);

        // Cancelling the shareability dialog must stop every started bookmark once.
        await tester.tap(find.byKey(AppKeys.btnCancelShareablePrompt));
        await tester.pump();
        await pumpUntilDone(tester, dropFuture);
        await tester.pump();

        expect(uploadCalls, equals(0));
        expect(started, equals([bmFile.toList(), bmDir.toList()]));
        expect(stopped, equals([bmFile.toList(), bmDir.toList()]));
      },
    );

    testWidgets(
      'starts bookmarks once across preflight and upload and stops each bookmark exactly once after upload completes',
      (tester) async {
        final started = <List<int>>[];
        final stopped = <List<int>>[];
        final events = <String>[];
        final uploadedKeys = <String>[];

        late BuildContext hostContext;
        await tester.pumpWidget(wrapHost((ctx) => hostContext = ctx));

        final bmA = Uint8List.fromList([0x51, 0x52]);
        final bmB = Uint8List.fromList([0x61, 0x62]);

        final handler = ExplorerDropHandler(
          getSession: () => eligibleSession,
          isMounted: () => true,
          isSameBucketSession: (_, _) => true,
          uploadDirectoryRecursive: (
            _,
            _, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (key, _, {required isSync, required bucket}) async {
            events.add('upload:$key');
            uploadedKeys.add(key);
          },
          uploadBytes: (_, _, {required isSync, required bucket}) async {},
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
          directoryExistsSync: (path) {
            events.add('dirExists:$path');
            return false;
          },
          fileExistsSync: (path) {
            events.add('fileExists:$path');
            return true;
          },
          startAccessingBookmark: (bm) async {
            events.add('start:${bm.first.toRadixString(16)}');
            started.add(bm.toList());
            return true;
          },
          stopAccessingBookmark: (bm) async {
            events.add('stop:${bm.first.toRadixString(16)}');
            stopped.add(bm.toList());
          },
          isWeb: false,
          isMacOSOverride: true,
        );

        final dropFuture = handler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              _BookmarkedDropFile(
                sampleFileA.path,
                'alpha.txt',
                extraAppleBookmark: bmA,
              ),
              _BookmarkedDropFile(
                sampleFileB.path,
                'beta.txt',
                extraAppleBookmark: bmB,
              ),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'bm-scope-bkt',
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );

        await pumpUntilFound(tester, find.byKey(AppKeys.btnUploadStandardFast));
        await tester.tap(find.byKey(AppKeys.btnUploadStandardFast));
        await tester.pump();
        await pumpUntilDone(tester, dropFuture);
        await tester.pump();

        expect(uploadedKeys, equals(['alpha.txt', 'beta.txt']));
        expect(started, equals([bmA.toList(), bmB.toList()]));
        expect(stopped, equals([bmA.toList(), bmB.toList()]));
        final firstProbeIdx = events.indexWhere(
          (e) => e.startsWith('dirExists:') || e.startsWith('fileExists:'),
        );
        expect(firstProbeIdx, greaterThanOrEqualTo(2));
      },
    );

    testWidgets(
      'stops all started bookmarks when preflight directory probe throws an exception',
      (tester) async {
        final started = <List<int>>[];
        final stopped = <List<int>>[];

        late BuildContext hostContext;
        await tester.pumpWidget(wrapHost((ctx) => hostContext = ctx));

        final bmA = Uint8List.fromList([0x71]);
        final bmB = Uint8List.fromList([0x72]);

        final handler = ExplorerDropHandler(
          getSession: () => eligibleSession,
          isMounted: () => true,
          isSameBucketSession: (_, _) => true,
          uploadDirectoryRecursive: (
            _,
            _, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (_, _, {required isSync, required bucket}) async {},
          uploadBytes: (_, _, {required isSync, required bucket}) async {},
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
          directoryExistsSync: (_) => throw StateError('preflight io failure'),
          fileExistsSync: (_) => true,
          startAccessingBookmark: (bm) async {
            started.add(bm.toList());
            return true;
          },
          stopAccessingBookmark: (bm) async {
            stopped.add(bm.toList());
          },
          isWeb: false,
          isMacOSOverride: true,
        );

        await expectLater(
          handler.handleDropDone(
            context: hostContext,
            detail: DropDoneDetails(
              files: [
                _BookmarkedDropFile(
                  sampleFileA.path,
                  'alpha.txt',
                  extraAppleBookmark: bmA,
                ),
                _BookmarkedDropFile(
                  sampleFileB.path,
                  'beta.txt',
                  extraAppleBookmark: bmB,
                ),
              ],
              localPosition: Offset.zero,
              globalPosition: Offset.zero,
            ),
            isActive: true,
            initialBucket: 'bm-scope-bkt',
            initialBucketGen: 0,
            initialPrefix: '',
            fastMode: true,
          ),
          throwsA(isA<StateError>()),
        );

        expect(started, equals([bmA.toList(), bmB.toList()]));
        expect(stopped, equals([bmA.toList(), bmB.toList()]));
      },
    );

    testWidgets(
      'ignores missing plugin errors and logs unexpected bookmark failures while still releasing started bookmarks',
      (tester) async {
        final started = <List<int>>[];
        final stopped = <List<int>>[];
        AppDiagnosticLogger.instance.clear();

        late BuildContext hostContext;
        await tester.pumpWidget(wrapHost((ctx) => hostContext = ctx));

        final bmMissing = Uint8List.fromList([0x81]);
        final bmUnexpected = Uint8List.fromList([0x82]);
        final bmValid = Uint8List.fromList([0x83]);

        final handler = ExplorerDropHandler(
          getSession: () => eligibleSession,
          isMounted: () => true,
          isSameBucketSession: (_, _) => true,
          uploadDirectoryRecursive: (
            _,
            _, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (_, _, {required isSync, required bucket}) async {},
          uploadBytes: (_, _, {required isSync, required bucket}) async {},
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
          directoryExistsSync: (_) => false,
          fileExistsSync: (_) => true,
          startAccessingBookmark: (bm) async {
            if (bm.first == 0x81) {
              throw MissingPluginException('not registered');
            }
            if (bm.first == 0x82) {
              throw StateError('bookmark denied secret=s3nomi://share/x#abc');
            }
            started.add(bm.toList());
            return true;
          },
          stopAccessingBookmark: (bm) async {
            stopped.add(bm.toList());
            throw StateError('stop failed');
          },
          isWeb: false,
          isMacOSOverride: true,
        );

        final dropFuture = handler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              _BookmarkedDropFile(
                sampleFileA.path,
                'alpha.txt',
                extraAppleBookmark: bmMissing,
              ),
              _BookmarkedDropFile(
                sampleFileB.path,
                'beta.txt',
                extraAppleBookmark: bmUnexpected,
              ),
              _BookmarkedDropFile(
                sampleFileA.path,
                'gamma.txt',
                extraAppleBookmark: bmValid,
              ),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'bm-scope-bkt',
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );

        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.btnCancelShareablePrompt),
        );
        await tester.tap(find.byKey(AppKeys.btnCancelShareablePrompt));
        await tester.pump();
        await pumpUntilDone(tester, dropFuture);
        await tester.pump();

        expect(started, equals([bmValid.toList()]));
        expect(stopped, equals([bmValid.toList()]));
        final logged = AppDiagnosticLogger.instance.listEntries();
        final bookmarkEntries = logged
            .where((r) => r.source == 'explorer.macos_security_bookmark')
            .toList();
        expect(bookmarkEntries.length, equals(2));
        for (final entry in bookmarkEntries) {
          expect(entry.summary, isNot(contains('#abc')));
          expect(entry.details, isNot(contains('#abc')));
        }
        expect(
          bookmarkEntries.any((entry) => entry.summary.contains('#[REDACTED]')),
          isTrue,
        );
      },
    );

    testWidgets('stops all started bookmarks when upload fails mid-batch', (
      tester,
    ) async {
      final started = <List<int>>[];
      final stopped = <List<int>>[];
      var uploadAttempt = 0;

      late BuildContext hostContext;
      await tester.pumpWidget(wrapHost((ctx) => hostContext = ctx));

      final bmA = Uint8List.fromList([0x91]);
      final bmB = Uint8List.fromList([0x92]);

      final handler = ExplorerDropHandler(
        getSession: () => eligibleSession,
        isMounted: () => true,
        isSameBucketSession: (_, _) => true,
        uploadDirectoryRecursive: (
          _,
          _, {
          required bucket,
          required prefix,
          required syncGatewayOnComplete,
        }) async => (uploadedCount: 0, errorCount: 0),
        uploadWebSliceEntriesRecursive: ({
          required picked,
          required bucket,
          required prefix,
          required emitCompletionSnackbars,
        }) async => (uploadedCount: 0, errorCount: 0),
        uploadFile: (_, _, {required isSync, required bucket}) async {
          uploadAttempt++;
          if (uploadAttempt == 1) {
            throw StateError('simulated upload error');
          }
        },
        uploadBytes: (_, _, {required isSync, required bucket}) async {},
        refreshLocalState: () {},
        syncGatewayAfterDrop: () async {},
        directoryExistsSync: (_) => false,
        fileExistsSync: (_) => true,
        startAccessingBookmark: (bm) async {
          started.add(bm.toList());
          return true;
        },
        stopAccessingBookmark: (bm) async {
          stopped.add(bm.toList());
        },
        isWeb: false,
        isMacOSOverride: true,
      );

      final dropFuture = handler.handleDropDone(
        context: hostContext,
        detail: DropDoneDetails(
          files: [
            _BookmarkedDropFile(
              sampleFileA.path,
              'alpha.txt',
              extraAppleBookmark: bmA,
            ),
            _BookmarkedDropFile(
              sampleFileB.path,
              'beta.txt',
              extraAppleBookmark: bmB,
            ),
          ],
          localPosition: Offset.zero,
          globalPosition: Offset.zero,
        ),
        isActive: true,
        initialBucket: 'bm-scope-bkt',
        initialBucketGen: 0,
        initialPrefix: '',
        fastMode: true,
      );

      await pumpUntilFound(tester, find.byKey(AppKeys.btnUploadStandardFast));
      await tester.tap(find.byKey(AppKeys.btnUploadStandardFast));
      await tester.pump();
      await pumpUntilDone(tester, dropFuture);
      await tester.pump();

      expect(uploadAttempt, equals(2));
      expect(started, equals([bmA.toList(), bmB.toList()]));
      expect(stopped, equals([bmA.toList(), bmB.toList()]));
    });

    testWidgets(
      'skips vault epoch advancement on replacement account when session switches mid-drop after first file',
      (tester) async {
        late BuildContext hostContext;
        await tester.pumpWidget(wrapHost((ctx) => hostContext = ctx));

        const sharedBucket = 'bm-scope-bkt';
        const accountBK = 'AKIA_DROP_SWITCH_B';
        const accountBSK = 'SECRET_DROP_SWITCH_KEY_B_2026';

        var sessionStillOriginal = true;
        var uploadCalls = 0;

        final handler = ExplorerDropHandler(
          getSession: () => eligibleSession,
          isMounted: () => true,
          isSameBucketSession: (_, _) => sessionStillOriginal,
          uploadDirectoryRecursive: (
            _,
            _, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (_, _, {required isSync, required bucket}) async {
            uploadCalls++;
            if (uploadCalls == 1) {
              // Simulate Account A -> Account B switch on the same bucket name
              // right as file 1 finishes uploading.
              sessionStillOriginal = false;
              eligibleSession.updateConfig(
                config: ConnectionConfig(
                  endpoint: mockServer.endpoint,
                  tenant: 'tenant-drop-b',
                  bucket: sharedBucket,
                  accessKey: accountBK,
                  secretKey: accountBSK,
                  passphrase: 'AccountBDropPassphrase!2026',
                ),
              );
              await eligibleSession.warmVaultKey();
            }
          },
          uploadBytes: (_, _, {required isSync, required bucket}) async {},
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
          directoryExistsSync: (_) => false,
          fileExistsSync: (_) => true,
          isWeb: false,
          isMacOSOverride: true,
        );

        final beforeRequests = (await tester.runAsync(
          () => mockServer.getRecordedRequests(),
        ))!.length;
        final dropFuture = handler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              _BookmarkedDropFile(sampleFileA.path, 'alpha.txt'),
              _BookmarkedDropFile(sampleFileB.path, 'beta.txt'),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: sharedBucket,
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );

        await pumpUntilFound(tester, find.byKey(AppKeys.btnUploadStandardFast));
        await tester.tap(find.byKey(AppKeys.btnUploadStandardFast));
        await tester.pump();
        await pumpUntilDone(tester, dropFuture);
        await tester.pump();

        expect(uploadCalls, equals(1));
        final afterRequests = (await tester.runAsync(
          () => mockServer.getRecordedRequests(),
        ))!;
        final postSwitchPuts = afterRequests
            .skip(beforeRequests)
            .where(
              (r) =>
                  r.method == 'PUT' &&
                  (r.headers['authorization'] ?? '').contains(accountBK),
            )
            .toList();
        expect(postSwitchPuts, isEmpty);
      },
    );
  });
}
