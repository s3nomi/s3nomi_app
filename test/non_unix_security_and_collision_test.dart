import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/folder_download_coordinator.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/apple_storage_bridge.dart';
import 'package:s3nomi_app/src/utils/path_collision_guard.dart';
import 'package:s3nomi_app/src/utils/secret_screen_protection.dart';
import 'package:s3nomi_app/src/views/connection/connection_auth_controller.dart';
import 'package:s3nomi_app/src/views/connection/connection_view.dart';
import 'package:s3nomi_app/src/views/connection/guardian_recovery_sheet.dart';
import 'package:s3nomi_app/src/views/connection/keyless_onboarding_card.dart';
import 'package:s3nomi_app/src/views/connection/vault_posture_panels.dart';
import 'package:s3nomi_app/src/views/settings/guardian_safety_net_wizard.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

class _LocalizedScaffoldHost extends StatelessWidget {
  final Widget Function(BuildContext context) builder;

  const _LocalizedScaffoldHost({required this.builder});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      home: Scaffold(body: Builder(builder: builder)),
    );
  }
}

ExplorerTransferHost _makeTransferHost({
  required S3NomiSession Function() getSession,
  String prefix = '',
}) {
  return ExplorerTransferHost(
    getSession: getSession,
    getBucketSwitchGeneration: () => 0,
    getCurrentPrefix: () => prefix,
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
    await mockServer.stop();
  });

  setUp(() {
    PathCollisionGuard.debugForceCaseInsensitiveOverride = null;
    PathCollisionGuard.debugProbeDirectoryCaseInsensitiveOverride = null;
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
    SaveCompleteRecoveryKitGateCard.debugNonPersistentAclVolumeOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    GuardianSetupWizardDialog.debugNonPersistentAclVolumeOverride = null;
    SecretScreenProtection.debugResetForTest();
    debugDefaultTargetPlatformOverride = null;
  });

  tearDown(() {
    PathCollisionGuard.debugForceCaseInsensitiveOverride = null;
    PathCollisionGuard.debugProbeDirectoryCaseInsensitiveOverride = null;
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
    SaveCompleteRecoveryKitGateCard.debugNonPersistentAclVolumeOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    GuardianSetupWizardDialog.debugNonPersistentAclVolumeOverride = null;
    SecretScreenProtection.debugResetForTest();
    debugDefaultTargetPlatformOverride = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(AndroidSafBridge.channel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(AppleStorageBridge.channel, null);
  });

  group('Unicode NFC/NFD & Case-Folding Download Path Collision Guard', () {
    test('detects default case-insensitivity across Windows, Apple, Android, Web, and Linux platforms', () {
      expect(
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.windows,
          isWebOverride: false,
        ),
        isTrue,
      );
      expect(
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.macOS,
          isWebOverride: false,
        ),
        isTrue,
      );
      expect(
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.iOS,
          isWebOverride: false,
        ),
        isTrue,
      );
      expect(
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.android,
          isWebOverride: false,
        ),
        isTrue,
      );
      expect(
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.linux,
          isWebOverride: true,
        ),
        isTrue,
      );
      expect(
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.linux,
          isWebOverride: false,
        ),
        isFalse,
      );
      expect(
        PathCollisionGuard.isDefaultCaseInsensitivePlatform(
          platformOverride: TargetPlatform.fuchsia,
          isWebOverride: false,
        ),
        isFalse,
      );

      PathCollisionGuard.debugForceCaseInsensitiveOverride = true;
      expect(PathCollisionGuard.isDefaultCaseInsensitivePlatform(), isTrue);
      PathCollisionGuard.debugForceCaseInsensitiveOverride = false;
      expect(PathCollisionGuard.isDefaultCaseInsensitivePlatform(), isFalse);
    });

    test('catches ASCII case collisions, nested folder case collapses, and directory-vs-file prefix conflicts', () {
      final asciiPair = PathCollisionGuard.findBatchRelativePathCollision(
        const <String>['Report.pdf', 'report.pdf'],
        caseInsensitive: true,
      );
      expect(asciiPair, isNotNull);
      expect(asciiPair!.firstKey, equals('Report.pdf'));
      expect(asciiPair.secondKey, equals('report.pdf'));
      expect(asciiPair.isDirectoryPrefixCollision, isFalse);

      final nestedPair = PathCollisionGuard.findBatchRelativePathCollision(
        const <String>['Docs/a.txt', 'docs/A.txt'],
        caseInsensitive: true,
      );
      expect(nestedPair, isNotNull);
      expect(nestedPair!.firstKey, equals('Docs/a.txt'));
      expect(nestedPair.secondKey, equals('docs/A.txt'));

      final dirCollapse = PathCollisionGuard.findBatchRelativePathCollision(
        const <String>['Docs/a.txt', 'docs/b.txt'],
        caseInsensitive: true,
      );
      expect(dirCollapse, isNotNull);
      expect(dirCollapse!.isDirectoryPrefixCollision, isTrue);

      final slashNormCollapse =
          PathCollisionGuard.findBatchRelativePathCollision(const <String>[
            r'Docs\sub\a.txt',
            'docs/SUB/b.txt',
          ], caseInsensitive: true);
      expect(slashNormCollapse, isNotNull);
      expect(slashNormCollapse!.isDirectoryPrefixCollision, isTrue);

      final fileBeforeDir = PathCollisionGuard.findBatchRelativePathCollision(
        const <String>['report', 'Report/sub.txt'],
        caseInsensitive: true,
      );
      expect(fileBeforeDir, isNotNull);
      expect(fileBeforeDir!.isDirectoryPrefixCollision, isTrue);

      final dirBeforeFile = PathCollisionGuard.findBatchRelativePathCollision(
        const <String>['Report/sub.txt', 'report'],
        caseInsensitive: true,
      );
      expect(dirBeforeFile, isNotNull);
      expect(dirBeforeFile!.isDirectoryPrefixCollision, isTrue);

      // Distinct sibling names and shared directory spellings must pass cleanly.
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          'Docs/a.txt',
          'Docs/b.txt',
          'a',
          'a-b',
          'ab/c',
        ], caseInsensitive: true),
        isNull,
      );
    });

    test('canonicalizes German sharp S, Turkish dotted I, Greek sigma, Cyrillic, Hangul Jamo, and APFS NFD/NFC marks', () {
      // German sharp S (`ß` / `ẞ` -> `ss`)
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          'straße.txt',
          'STRASSE.txt',
        ], caseInsensitive: true),
        isNotNull,
      );
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          'STRAẞE.txt',
          'strasse.txt',
        ], caseInsensitive: true),
        isNotNull,
      );

      // Turkish dotted capital I (`İ` and `I + U+0307` -> `i\u0307`) and long S / final sigma
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          '\u0130stanbul.txt',
          'I\u0307stanbul.txt',
        ], caseInsensitive: true),
        isNotNull,
      );
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          'I\u0307stanbul.txt',
          'i\u0307stanbul.txt',
        ], caseInsensitive: true),
        isNotNull,
      );
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          '\u017f.txt',
          'S.txt',
        ], caseInsensitive: true),
        isNotNull,
      );
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          '\u03c2.txt',
          '\u03a3.txt',
        ], caseInsensitive: true),
        isNotNull,
      );

      // Cyrillic case + NFD/NFC (`Й` == `И + U+0306` == `й`)
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          '\u0418\u0306.txt',
          '\u0439.txt',
        ], caseInsensitive: true),
        isNotNull,
      );

      // Hangul Jamo algorithmic composition (`한글` U+D55C U+AE00 vs NFD Jamo)
      expect(
        PathCollisionGuard.toNfc('\u1112\u1161\u11ab\u1100\u1173\u11af.txt'),
        equals('\ud55c\uae00.txt'),
      );
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          '\ud55c\uae00.txt',
          '\u1112\u1161\u11ab\u1100\u1173\u11af.txt',
        ], caseInsensitive: true),
        isNotNull,
      );
      // Combining mark between L and V blocks Hangul composition per UAX #15.
      expect(
        PathCollisionGuard.toNfc('\u1100\u0301\u1161'),
        equals('\u1100\u0301\u1161'),
      );

      // macOS / iOS APFS NFD vs NFC sequences + CCC reordering
      expect(
        PathCollisionGuard.toNfc('cafe\u0301.txt'),
        equals('caf\u00e9.txt'),
      );
      expect(PathCollisionGuard.toNfc('a\u0308'), equals('\u00e4'));
      expect(PathCollisionGuard.toNfc('n\u0303'), equals('\u00f1'));
      expect(PathCollisionGuard.toNfc('c\u0327'), equals('\u00e7'));
      expect(PathCollisionGuard.toNfc('A\u030a'), equals('\u00c5'));
      expect(PathCollisionGuard.toNfc('\u212b'), equals('\u00c5'));
      expect(
        PathCollisionGuard.toNfc('e\u0301\u0323.txt'),
        equals(PathCollisionGuard.toNfc('\u00e9\u0323.txt')),
      );
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          'caf\u00e9.txt',
          'cafe\u0301.txt',
        ], caseInsensitive: true),
        isNotNull,
      );
    });

    test('permits case-only differences on case-sensitive Linux while still flagging NFC/NFD collisions and throwing structured filesystemSecurity errors', () {
      expect(
        PathCollisionGuard.findBatchRelativePathCollision(const <String>[
          'Report.pdf',
          'report.pdf',
          'Docs/a.txt',
          'docs/A.txt',
          'Docs/b.txt',
          'report',
          'Report/sub.txt',
        ], caseInsensitive: false),
        isNull,
      );

      // NFC vs NFD equivalence (`café.txt` vs `cafe\u0301.txt`) still flags when NFC-normalized.
      final nfdCollision = PathCollisionGuard.findBatchRelativePathCollision(
        const <String>['caf\u00e9.txt', 'cafe\u0301.txt'],
        caseInsensitive: false,
      );
      expect(nfdCollision, isNotNull);

      expect(
        () => PathCollisionGuard.ensureNoBatchDownloadCollisions(const <String>[
          'Reports/Q4.pdf',
          'reports/q4.pdf',
        ], caseInsensitive: true),
        throwsA(
          isA<S3nomiError>()
              .having((e) => e.code, 'code', S3nomiErrorCode.filesystemSecurity)
              .having((e) => e.message, 'message', contains('Reports/Q4.pdf'))
              .having((e) => e.message, 'message', contains('reports/q4.pdf')),
        ),
      );
    });
  });

  group(
    'FolderDownloadCoordinator Pre-Flight Collision Abort & Platform Sinks',
    () {
      testWidgets(
        'aborts colliding case-variant and APFS NFD/NFC folder download batches before writing any file or prompting overwrite',
        (tester) async {
          PathCollisionGuard.debugForceCaseInsensitiveOverride = true;
          final cfg = mockServer.config(bucket: 'collision-abort-bucket');
          final session = S3NomiSession(config: cfg);
          addTearDown(session.dispose);

          await tester.runAsync(() async {
            await session.createFolder(folderPath: 'case_pkg/');
            await session.uploadObject(
              key: 'case_pkg/Report.pdf',
              rawBytes: utf8.encode('Upper report payload'),
            );
            await session.uploadObject(
              key: 'case_pkg/report.pdf',
              rawBytes: utf8.encode('Lower report payload'),
            );

            await session.createFolder(folderPath: 'nfd_pkg/');
            await session.uploadObject(
              key: 'nfd_pkg/caf\u00e9.txt',
              rawBytes: utf8.encode('NFC cafe payload'),
            );
            await session.uploadObject(
              key: 'nfd_pkg/cafe\u0301.txt',
              rawBytes: utf8.encode('NFD cafe payload'),
            );
          });

          final tempDestDir = Directory.systemTemp.createTempSync(
            's3nomi_collision_abort_',
          );
          addTearDown(() {
            if (tempDestDir.existsSync()) {
              tempDestDir.deleteSync(recursive: true);
            }
          });

          final ctrl = ExplorerTransferController();
          addTearDown(ctrl.dispose);
          final host = _makeTransferHost(getSession: () => session);
          final coordinator = FolderDownloadCoordinator(
            host: host,
            controller: ctrl,
          );

          late BuildContext hostCtx;
          await tester.pumpWidget(
            _LocalizedScaffoldHost(
              builder: (ctx) {
                hostCtx = ctx;
                return const SizedBox.expand();
              },
            ),
          );

          int overwritePrompts = 0;

          // 1. ASCII case collision (`Report.pdf` vs `report.pdf`)
          await tester.runAsync(
            () => coordinator.downloadFolder(
              context: hostCtx,
              folderPrefix: 'case_pkg/',
              onPickDirectory: () async => tempDestDir.path,
              confirmOverwrite:
                  ({required conflictCount, required targetBaseDirPath}) async {
                    overwritePrompts++;
                    return true;
                  },
            ),
          );
          await tester.pump();
          expect(overwritePrompts, equals(0));
          expect(tempDestDir.listSync(), isEmpty);
          expect(ctrl.inFlightDownloadKeys, isEmpty);
          expect(ctrl.reservedDownloadTargetDirs, isEmpty);
          expect(
            find.byKey(AppKeys.snackbarDownloadFolderFailed),
            findsOneWidget,
          );
          final caseSnackText = tester
              .widget<Text>(
                find.descendant(
                  of: find.byKey(AppKeys.snackbarDownloadFolderFailed),
                  matching: find.byType(Text),
                ),
              )
              .data!;
          expect(caseSnackText, contains('case_pkg/Report.pdf'));
          expect(caseSnackText, contains('case_pkg/report.pdf'));

          ScaffoldMessenger.of(hostCtx).clearSnackBars();
          await tester.pump();

          // 2. NFD vs NFC collision (`café.txt` vs `cafe\u0301.txt`)
          await tester.runAsync(
            () => coordinator.downloadFolder(
              context: hostCtx,
              folderPrefix: 'nfd_pkg/',
              onPickDirectory: () async => tempDestDir.path,
              confirmOverwrite:
                  ({required conflictCount, required targetBaseDirPath}) async {
                    overwritePrompts++;
                    return true;
                  },
            ),
          );
          await tester.pump();
          expect(overwritePrompts, equals(0));
          expect(tempDestDir.listSync(), isEmpty);
          expect(ctrl.inFlightDownloadKeys, isEmpty);
          expect(
            find.byKey(AppKeys.snackbarDownloadFolderFailed),
            findsOneWidget,
          );
          final nfdSnackText = tester
              .widget<Text>(
                find.descendant(
                  of: find.byKey(AppKeys.snackbarDownloadFolderFailed),
                  matching: find.byType(Text),
                ),
              )
              .data!;
          expect(nfdSnackText, contains('nfd_pkg/caf\u00e9.txt'));
          expect(nfdSnackText, contains('nfd_pkg/cafe\u0301.txt'));
        },
      );

      testWidgets(
        'allows case-distinct files on Linux when case-insensitive override is false and pre-aborts SAF and Web sinks before native I/O',
        (tester) async {
          final cfg = mockServer.config(bucket: 'linux-and-sink-preflight');
          final session = S3NomiSession(config: cfg);
          addTearDown(session.dispose);

          await tester.runAsync(() async {
            await session.createFolder(folderPath: 'linux_pkg/');
            await session.uploadObject(
              key: 'linux_pkg/Report.pdf',
              rawBytes: utf8.encode('Upper Linux file'),
            );
            await session.uploadObject(
              key: 'linux_pkg/report.pdf',
              rawBytes: utf8.encode('Lower Linux file'),
            );
          });

          final tempDestDir = Directory.systemTemp.createTempSync(
            's3nomi_linux_case_pass_',
          );
          addTearDown(() {
            if (tempDestDir.existsSync()) {
              tempDestDir.deleteSync(recursive: true);
            }
          });

          final ctrl = ExplorerTransferController();
          addTearDown(ctrl.dispose);
          final host = _makeTransferHost(getSession: () => session);
          final coordinator = FolderDownloadCoordinator(
            host: host,
            controller: ctrl,
          );

          late BuildContext hostCtx;
          await tester.pumpWidget(
            _LocalizedScaffoldHost(
              builder: (ctx) {
                hostCtx = ctx;
                return const SizedBox.expand();
              },
            ),
          );

          PathCollisionGuard.debugForceCaseInsensitiveOverride = false;
          await tester.runAsync(
            () => coordinator.downloadFolder(
              context: hostCtx,
              folderPrefix: 'linux_pkg/',
              onPickDirectory: () async => tempDestDir.path,
              confirmOverwrite: ({
                required conflictCount,
                required targetBaseDirPath,
              }) async => false,
            ),
          );
          await tester.pump();
          expect(
            File('${tempDestDir.path}/linux_pkg/Report.pdf').readAsStringSync(),
            equals('Upper Linux file'),
          );
          expect(
            File('${tempDestDir.path}/linux_pkg/report.pdf').readAsStringSync(),
            equals('Lower Linux file'),
          );
          PathCollisionGuard.debugForceCaseInsensitiveOverride = null;

          // Real Rust filesystem probe reports standard Linux temp directory as case-sensitive (`false`),
          // while a Linux-mounted FAT32/exFAT directory probed as case-insensitive (`true`) aborts pre-flight!
          final probedTempCaseInsensitive = await tester.runAsync(
            () => S3NomiSession.probeLocalDirectoryCaseInsensitive(
              dirPath: tempDestDir.path,
            ),
          );
          expect(probedTempCaseInsensitive, isFalse);

          final fatMountDestDir = Directory.systemTemp.createTempSync(
            's3nomi_linux_fat_probe_',
          );
          addTearDown(() {
            if (fatMountDestDir.existsSync()) {
              fatMountDestDir.deleteSync(recursive: true);
            }
          });
          final fatCtrl = ExplorerTransferController();
          addTearDown(fatCtrl.dispose);
          final fatCoordinator = FolderDownloadCoordinator(
            host: host,
            controller: fatCtrl,
          );
          String? probedPath;
          debugDefaultTargetPlatformOverride = TargetPlatform.linux;
          try {
            PathCollisionGuard.debugProbeDirectoryCaseInsensitiveOverride =
                (dirPath) async {
                  probedPath = dirPath;
                  return true;
                };
            await tester.runAsync(
              () => fatCoordinator.downloadFolder(
                context: hostCtx,
                folderPrefix: 'linux_pkg/',
                onPickDirectory: () async => fatMountDestDir.path,
                confirmOverwrite: ({
                  required conflictCount,
                  required targetBaseDirPath,
                }) async => false,
              ),
            );
            await tester.pump();
          } finally {
            debugDefaultTargetPlatformOverride = null;
            PathCollisionGuard.debugProbeDirectoryCaseInsensitiveOverride =
                null;
          }
          expect(probedPath, equals(fatMountDestDir.path));
          expect(fatMountDestDir.listSync(), isEmpty);
          expect(
            find.byKey(AppKeys.snackbarDownloadFolderFailed),
            findsOneWidget,
          );

          // Android SAF sink aborts before checkTreeConflicts / ensureTreeSubdirectories.
          final safMethods = <String>[];
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(AndroidSafBridge.channel, (call) async {
                safMethods.add(call.method);
                if (call.method == 'pickDocumentTree') {
                  return <String, Object?>{
                    'treeUri': 'content://saf.test/tree/1',
                    'displayName': 'Vault',
                  };
                }
                return null;
              });

          const safSink = AndroidSafTreeDownloadSink(
            normalizedPrefix: 'linux_pkg/',
          );
          Object? safErr;
          await tester.runAsync(() async {
            try {
              await safSink.execute(
                FolderDownloadExecutionContext(
                  host: host,
                  controller: ctrl,
                  bucket: cfg.bucket,
                  bucketGen: 0,
                  discoverObjects: () async => DiscoveredFolderDownloadObjects(
                    normalizedPrefix: 'linux_pkg/',
                    rawFolderDirName: 'linux_pkg',
                    filesToDownload: <ObjectMetadata>[
                      ObjectMetadata(
                        key: 'linux_pkg/Report.pdf',
                        sizeBytes: BigInt.from(16),
                        lastModifiedEpochMs: 1700000000000,
                        dataMap: 'spooled',
                        batchOffset: BigInt.zero,
                        fileLength: BigInt.from(16),
                      ),
                      ObjectMetadata(
                        key: 'linux_pkg/report.pdf',
                        sizeBytes: BigInt.from(16),
                        lastModifiedEpochMs: 1700000000000,
                        dataMap: 'spooled',
                        batchOffset: BigInt.zero,
                        fileLength: BigInt.from(16),
                      ),
                    ],
                    emptySubdirs: const <String>[],
                  ),
                  confirmOverwrite: ({
                    required conflictCount,
                    required targetBaseDirPath,
                  }) async => false,
                ),
              );
            } catch (e) {
              safErr = e;
            }
          });
          expect(
            safErr,
            isA<S3nomiError>().having(
              (e) => e.code,
              'code',
              S3nomiErrorCode.filesystemSecurity,
            ),
          );
          expect(safMethods, equals(const <String>['pickDocumentTree']));

          // Web sink aborts before invoking Web stream/directory downloaders.
          const webSink = WebDirectoryOrZipDownloadSink(
            normalizedPrefix: 'nfd_pkg/',
          );
          Object? webErr;
          await tester.runAsync(() async {
            try {
              await webSink.execute(
                FolderDownloadExecutionContext(
                  host: host,
                  controller: ctrl,
                  bucket: cfg.bucket,
                  bucketGen: 0,
                  discoverObjects: () async => DiscoveredFolderDownloadObjects(
                    normalizedPrefix: 'nfd_pkg/',
                    rawFolderDirName: 'nfd_pkg',
                    filesToDownload: <ObjectMetadata>[
                      ObjectMetadata(
                        key: 'nfd_pkg/caf\u00e9.txt',
                        sizeBytes: BigInt.from(8),
                        lastModifiedEpochMs: 1700000000000,
                        dataMap: 'spooled',
                        batchOffset: BigInt.zero,
                        fileLength: BigInt.from(8),
                      ),
                      ObjectMetadata(
                        key: 'nfd_pkg/cafe\u0301.txt',
                        sizeBytes: BigInt.from(8),
                        lastModifiedEpochMs: 1700000000000,
                        dataMap: 'spooled',
                        batchOffset: BigInt.zero,
                        fileLength: BigInt.from(8),
                      ),
                    ],
                    emptySubdirs: const <String>[],
                  ),
                  confirmOverwrite: ({
                    required conflictCount,
                    required targetBaseDirPath,
                  }) async => false,
                ),
              );
            } catch (e) {
              webErr = e;
            }
          });
          expect(
            webErr,
            isA<S3nomiError>().having(
              (e) => e.code,
              'code',
              S3nomiErrorCode.filesystemSecurity,
            ),
          );
        },
      );
    },
  );

  group('SecretScreenProtectionScope Ref-Counting & Secret Screen Lifecycle', () {
    testWidgets(
      'reference-counts nested scopes 0 -> 1 -> 2 -> 1 -> 0 across Android, iOS, and macOS channels and ignores missing/platform errors',
      (tester) async {
        for (final (platform, channel) in <(TargetPlatform, MethodChannel)>[
          (TargetPlatform.android, SecretScreenProtection.androidChannel),
          (TargetPlatform.iOS, SecretScreenProtection.appleChannel),
          (TargetPlatform.macOS, SecretScreenProtection.appleChannel),
        ]) {
          SecretScreenProtection.debugResetForTest();
          final recorded = <bool>[];
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(channel, (call) async {
                if (call.method ==
                    SecretScreenProtection.methodSetSecretScreenProtection) {
                  final args = call.arguments as Map<Object?, Object?>;
                  recorded.add(args['enabled'] as bool);
                  return true;
                }
                return null;
              });

          debugDefaultTargetPlatformOverride = platform;
          try {
            await tester.pumpWidget(
              const SecretScreenProtectionScope(
                enabled: true,
                child: SecretScreenProtectionScope(
                  enabled: true,
                  child: SizedBox.shrink(),
                ),
              ),
            );
            await tester.runAsync(
              () => SecretScreenProtection.debugPendingTransitions,
            );
            expect(SecretScreenProtection.activeCount, equals(2));
            expect(recorded, equals(const <bool>[true]));

            // Drop inner scope (`2 -> 1`): channel must stay engaged with no new IPC call.
            await tester.pumpWidget(
              const SecretScreenProtectionScope(
                enabled: true,
                child: SizedBox.shrink(),
              ),
            );
            await tester.runAsync(
              () => SecretScreenProtection.debugPendingTransitions,
            );
            expect(SecretScreenProtection.activeCount, equals(1));
            expect(recorded, equals(const <bool>[true]));

            // Disable outer scope (`1 -> 0`): sends `{'enabled': false}` on the same channel.
            await tester.pumpWidget(
              const SecretScreenProtectionScope(
                enabled: false,
                child: SizedBox.shrink(),
              ),
            );
            await tester.runAsync(
              () => SecretScreenProtection.debugPendingTransitions,
            );
            expect(SecretScreenProtection.activeCount, equals(0));
            expect(recorded, equals(const <bool>[true, false]));

            // Re-enable (`0 -> 1`) and dispose by removing widget (`1 -> 0`).
            await tester.pumpWidget(
              const SecretScreenProtectionScope(
                enabled: true,
                child: SizedBox.shrink(),
              ),
            );
            await tester.runAsync(
              () => SecretScreenProtection.debugPendingTransitions,
            );
            await tester.pumpWidget(const SizedBox.shrink());
            await tester.runAsync(
              () => SecretScreenProtection.debugPendingTransitions,
            );
            expect(SecretScreenProtection.activeCount, equals(0));
            expect(recorded, equals(const <bool>[true, false, true, false]));
          } finally {
            debugDefaultTargetPlatformOverride = null;
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
                .setMockMethodCallHandler(channel, null);
          }
        }

        // Graceful MissingPluginException & PlatformException handling + Linux/Windows no-op.
        try {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SecretScreenProtection.androidChannel, (
                _,
              ) async {
                throw PlatformException(
                  code: 'unavailable',
                  message: 'no window',
                );
              });
          debugDefaultTargetPlatformOverride = TargetPlatform.android;
          await tester.runAsync(() async {
            await SecretScreenProtection.acquire();
            await SecretScreenProtection.release();
          });

          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(
                SecretScreenProtection.androidChannel,
                null,
              );
          await tester.runAsync(() async {
            await SecretScreenProtection.acquire();
            await SecretScreenProtection.release();
          });

          debugDefaultTargetPlatformOverride = TargetPlatform.linux;
          await tester.runAsync(() async {
            await SecretScreenProtection.acquire();
            expect(SecretScreenProtection.activeCount, equals(1));
            await SecretScreenProtection.release();
            expect(SecretScreenProtection.activeCount, equals(0));
          });
        } finally {
          debugDefaultTargetPlatformOverride = null;
        }
      },
    );

    testWidgets(
      'SaveCompleteRecoveryKitGateCard engages Android FLAG_SECURE on mount and releases on unmount',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        final androidCalls = <bool>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SecretScreenProtection.androidChannel, (
              call,
            ) async {
              if (call.method ==
                  SecretScreenProtection.methodSetSecretScreenProtection) {
                final args = call.arguments as Map<Object?, Object?>;
                androidCalls.add(args['enabled'] as bool);
                return true;
              }
              return null;
            });

        await tester.pumpWidget(
          _LocalizedScaffoldHost(
            builder: (_) => SaveCompleteRecoveryKitGateCard(
              session: session,
              isBusy: false,
              onConfirmAndUnlock: () async {},
            ),
          ),
        );
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(androidCalls, equals(const <bool>[true]));

        await tester.pumpWidget(const SizedBox.shrink());
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(androidCalls, equals(const <bool>[true, false]));
      },
    );

    testWidgets(
      'GuardianSetupWizardDialog engages Apple screen protection upon minting, preserves refcount across QR preview dialog, and releases on close',
      variant: TargetPlatformVariant.only(TargetPlatform.iOS),
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
        await tester.runAsync(() => session.warmVaultKey());

        final appleCalls = <bool>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SecretScreenProtection.appleChannel, (
              call,
            ) async {
              if (call.method ==
                  SecretScreenProtection.methodSetSecretScreenProtection) {
                final args = call.arguments as Map<Object?, Object?>;
                appleCalls.add(args['enabled'] as bool);
                return true;
              }
              return null;
            });

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: GuardianSetupWizardDialog(session: session)),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Pre-mint configuration view keeps refcount at 0.
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(appleCalls, isEmpty);

        // Mint 2-of-3 Guardian cards -> engages screen protection (0 -> 1).
        await tester.ensureVisible(
          find.byKey(AppKeys.btnMintFamilyGuardianSet),
        );
        await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnPreviewGuardianShareQr(2)),
        );
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(appleCalls, equals(const <bool>[true]));

        // Open QR share preview modal -> nested refcount (1 -> 2), no redundant IPC.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnPreviewGuardianShareQr(2)),
        );
        await tester.tap(find.byKey(AppKeys.btnPreviewGuardianShareQr(2)));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(2));
        expect(appleCalls, equals(const <bool>[true]));

        // Close QR share preview modal -> refcount returns 2 -> 1, still protected.
        await tester.tap(
          find.byTooltip(AppLocalizationsEn().closeDialogTooltip).last,
        );
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(appleCalls, equals(const <bool>[true]));

        // Unmount wizard -> refcount returns 1 -> 0 and sends `enabled: false`.
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(appleCalls, equals(const <bool>[true, false]));
      },
    );

    testWidgets(
      'KeylessOnboardingCard engages macOS window protection for active SLOT4-SAS4-PIN4 pairing codes and BIP-39 / token entry tabs',
      variant: TargetPlatformVariant.only(TargetPlatform.macOS),
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        final macCalls = <bool>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SecretScreenProtection.appleChannel, (
              call,
            ) async {
              if (call.method ==
                  SecretScreenProtection.methodSetSecretScreenProtection) {
                final args = call.arguments as Map<Object?, Object?>;
                macCalls.add(args['enabled'] as bool);
                return true;
              }
              return null;
            });

        Widget buildCard(StartedPairingCodeInfo? pairingInfo) {
          return _LocalizedScaffoldHost(
            builder: (_) => SingleChildScrollView(
              child: KeylessOnboardingCard(
                session: session,
                isBusy: false,
                isStartingPairing: false,
                isPollingPairing: false,
                activePairingInfo: pairingInfo,
                pairingRemainingSeconds: 120,
                clipboardScrubbedNoticeVisible: false,
                onImportClaimQr: (_) async {},
                onImportKitPath: (_) async {},
                onImportKitBytes: (_) async {},
                onUnlockWithBip39: (_) async {},
                onStartPairingSession: (_) async {},
                onPollPairingNow: () async {},
                onCancelPairingSession: () {},
                onClipboardScrubbed: () {},
                onLocalError: (_) {},
              ),
            ),
          );
        }

        // Desktop defaults to BIP-39 / Cold Recovery Kit token entry tab -> engaged initially (1).
        await tester.pumpWidget(buildCard(null));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(macCalls, equals(const <bool>[true]));

        // Switch to idle Scan QR tab -> releases (1 -> 0).
        await tester.ensureVisible(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(macCalls, equals(const <bool>[true, false]));

        // Switch back to BIP-39 / Cold Recovery Kit token entry tab -> engages (0 -> 1).
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(macCalls, equals(const <bool>[true, false, true]));

        // Switch back to idle Scan QR tab -> releases (1 -> 0).
        await tester.ensureVisible(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(macCalls, equals(const <bool>[true, false, true, false]));

        // Active SLOT4-SAS4-PIN4 pairing code displayed -> engages (0 -> 1).
        await tester.pumpWidget(
          buildCard(
            StartedPairingCodeInfo(
              formattedCode: 'ABCD-1234-5678',
              slotId: 'ABCD',
              expiresInSecs: BigInt.from(120),
              siteOrigin: 'https://s3nomi.net',
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(macCalls, equals(const <bool>[true, false, true, false, true]));

        // Clearing active pairing session -> releases (1 -> 0).
        await tester.pumpWidget(buildCard(null));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(
          macCalls,
          equals(const <bool>[true, false, true, false, true, false]),
        );
      },
    );

    testWidgets(
      'ConnectionView, GuardianRecoverySheet, and OfflineOobRecoveryCard engage screen protection for revealed secrets and recovery codes',
      variant: TargetPlatformVariant.only(TargetPlatform.android),
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        final androidCalls = <bool>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SecretScreenProtection.androidChannel, (
              call,
            ) async {
              if (call.method ==
                  SecretScreenProtection.methodSetSecretScreenProtection) {
                final args = call.arguments as Map<Object?, Object?>;
                androidCalls.add(args['enabled'] as bool);
                return true;
              }
              return null;
            });

        // 1. ConnectionView manual secret reveal toggle engages (0 -> 1) and hiding releases (1 -> 0).
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                onConnected: () {},
                initialAdvancedManualExpanded: true,
                enableAutoPairingPollTimer: false,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(SecretScreenProtection.activeCount, equals(0));

        await tester.ensureVisible(
          find.byKey(AppKeys.btnToggleSecretKeyVisibility),
        );
        await tester.tap(find.byKey(AppKeys.btnToggleSecretKeyVisibility));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(androidCalls, equals(const <bool>[true]));

        await tester.tap(find.byKey(AppKeys.btnToggleSecretKeyVisibility));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(androidCalls, equals(const <bool>[true, false]));

        // 2. OfflineOobRecoveryCard dialog engages when revealing passphrase / BIP-39 / Kit / Guardian methods.
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
        await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();
        // Default passphrase method is obscured -> refcount stays 0.
        expect(SecretScreenProtection.activeCount, equals(0));

        await tester.ensureVisible(
          find.byKey(AppKeys.btnToggleOfflineRecoveryPassphraseVisibility),
        );
        await tester.tap(
          find.byKey(AppKeys.btnToggleOfflineRecoveryPassphraseVisibility),
        );
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));
        expect(androidCalls, equals(const <bool>[true, false, true]));

        await tester.tap(find.byKey(AppKeys.btnCancelOfflineOobRecovery));
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(androidCalls, equals(const <bool>[true, false, true, false]));

        // 3. GuardianRecoverySheet engages on mount and releases on unmount.
        final controller = ConnectionAuthController(
          session: session,
          enableAutoPairingPollTimer: false,
        );
        addTearDown(controller.dispose);
        final tempHeldDir = Directory.systemTemp.createTempSync(
          's3nomi_held_screen_guard_',
        );
        addTearDown(() {
          if (tempHeldDir.existsSync()) {
            tempHeldDir.deleteSync(recursive: true);
          }
        });

        await tester.pumpWidget(
          _LocalizedScaffoldHost(
            builder: (_) => GuardianRecoverySheet(
              session: session,
              controller: controller,
              onConnected: () {},
              heldSharesCustomDirOverride: tempHeldDir.path,
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(1));

        await tester.pumpWidget(const SizedBox.shrink());
        await tester.runAsync(
          () => SecretScreenProtection.debugPendingTransitions,
        );
        expect(SecretScreenProtection.activeCount, equals(0));
        expect(
          androidCalls,
          equals(const <bool>[true, false, true, false, true, false]),
        );
      },
    );

    testWidgets(
      'SaveCompleteRecoveryKitGateCard and GuardianSetupWizardDialog surface non-persistent ACL volume warnings on FAT32/exFAT exports',
      (tester) async {
        final baseCfg = mockServer.config(bucket: 'non-acl-warn-bucket');
        final session = S3NomiSession(config: baseCfg);
        addTearDown(session.dispose);
        final claimKitBytes = utf8.encode(
          jsonEncode(<String, Object?>{
            'v': 1,
            'm': 'claim',
            'ep': baseCfg.endpoint,
            'tid': baseCfg.tenant,
            'bkt': baseCfg.bucket,
            'ak': baseCfg.accessKey,
            'sk': baseCfg.secretKey,
            'vk': base64UrlEncode(List<int>.filled(32, 0x42))
                .replaceAll('=', ''),
            'pm': 'siv',
          }),
        );
        await tester.runAsync(
          () => session.importKitOrTokenFromBytes(
            kitBytes: claimKitBytes,
            posture: VaultUnlockPosture.coldKitOrGuardian,
          ),
        );

        final tempExportDir = Directory.systemTemp.createTempSync(
          's3nomi_non_acl_warn_',
        );
        addTearDown(() {
          if (tempExportDir.existsSync()) {
            tempExportDir.deleteSync(recursive: true);
          }
        });

        SaveCompleteRecoveryKitGateCard.debugNonPersistentAclVolumeOverride =
            true;
        await tester.pumpWidget(
          _LocalizedScaffoldHost(
            builder: (_) => SaveCompleteRecoveryKitGateCard(
              session: session,
              isBusy: false,
              savePathOverride: (name) async => '${tempExportDir.path}/$name',
              onConfirmAndUnlock: () async {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.bannerNonPersistentAclWarning), findsNothing);

        await tester.ensureVisible(
          find.byKey(AppKeys.btnDownloadCompleteRecoveryKit),
        );
        await tester.tap(find.byKey(AppKeys.btnDownloadCompleteRecoveryKit));
        // Pump to process async save completion.
        for (int i = 0; i < 20; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 10)),
          );
          await tester.pump();
          if (find
              .byKey(AppKeys.bannerNonPersistentAclWarning)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }
        expect(
          find.byKey(AppKeys.bannerNonPersistentAclWarning),
          findsOneWidget,
        );

        // GuardianSetupWizardDialog non-persistent ACL warning banner on share file export.
        GuardianSetupWizardDialog.debugNonPersistentAclVolumeOverride = true;
        GuardianSetupWizardDialog.debugSaveExportedBytesOverride = (
          _,
          _,
        ) async {};
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: GuardianSetupWizardDialog(session: session)),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnMintFamilyGuardianSet),
        );
        await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnExportGuardianShareFile(2)),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnExportGuardianShareFile(2)),
        );
        await tester.tap(find.byKey(AppKeys.btnExportGuardianShareFile(2)));
        for (int i = 0; i < 20; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 10)),
          );
          await tester.pump();
          if (find
              .byKey(AppKeys.bannerNonPersistentAclWarning)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }
        expect(
          find.byKey(AppKeys.bannerNonPersistentAclWarning),
          findsOneWidget,
        );
      },
    );
  });
}
