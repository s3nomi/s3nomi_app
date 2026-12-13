import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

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

  group('Windows Drive-Prefix, NTFS ADS, Wildcard & DOS Device Download Sanitization', () {
    test('sanitizeDownloadPathForOs neutralizes Win32 drive-prefix traversal, NTFS ADS colons, wildcards, trailing dots, and DOS devices on Windows while preserving valid Linux paths', () {
      expect(
        sanitizeDownloadPathForOs(relPath: 'D:escape.exe', osName: 'windows'),
        equals('D_escape.exe'),
      );
      expect(
        sanitizeDownloadPathForOs(
          relPath: 'logs:2026/2026-11-22T10:00:00Z.json',
          osName: 'windows',
        ),
        equals('logs_2026/2026-11-22T10_00_00Z.json'),
      );
      expect(
        sanitizeDownloadPathForOs(relPath: 'docs/NUL.txt', osName: 'windows'),
        equals('docs/_NUL.txt'),
      );
      expect(
        sanitizeDownloadPathForOs(
          relPath: 'docs/aux.tar.gz',
          osName: 'windows',
        ),
        equals('docs/_aux.tar.gz'),
      );
      expect(
        sanitizeDownloadPathForOs(
          relPath: 'docs/console.txt',
          osName: 'windows',
        ),
        equals('docs/console.txt'),
      );
      expect(
        sanitizeDownloadPathForOs(
          relPath: 'docs/trailing. .',
          osName: 'windows',
        ),
        equals('docs/trailing'),
      );
      expect(
        sanitizeDownloadPathForOs(
          relPath: 'logs:2026/2026-11-22T10:00:00Z.json',
          osName: 'linux',
        ),
        equals('logs:2026/2026-11-22T10:00:00Z.json'),
      );

      // 30.8: Pure-Rust FFI filename, folder-prefix, upload-key, and datamap validators
      expect(sanitizeDownloadFilename(key: 'docs/NUL.txt'), equals('_NUL.txt'));
      expect(sanitizeDownloadFilename(key: 'D:evil.exe'), equals('D_evil.exe'));
      expect(sanitizeDownloadFilename(key: '///'), equals('downloaded_object'));

      expect(normalizeS3FolderPrefix(prefix: ''), isEmpty);
      expect(normalizeS3FolderPrefix(prefix: '   ///   '), isEmpty);
      expect(
        normalizeS3FolderPrefix(prefix: '///team/docs'),
        equals('team/docs/'),
      );
      expect(
        normalizeS3FolderPrefix(prefix: 'team/docs/'),
        equals('team/docs/'),
      );

      expect(
        validateUploadFileKey(key: '///vault/report.pdf'),
        equals('vault/report.pdf'),
      );
      expect(
        () => validateUploadFileKey(key: 'vault/folder/'),
        throwsA(isA<S3nomiError>()),
      );
      expect(
        () => validateUploadFileKey(key: '.s3nomi-vault-canary.v3'),
        throwsA(isA<S3nomiError>()),
      );

      expect(
        isCommittedDatamap(datamap: 'autonomi://{"chunks":["c1"]}'),
        isTrue,
      );
      expect(isCommittedDatamap(datamap: 'spooled'), isFalse);
      expect(isCommittedDatamap(datamap: 'autonomi://'), isFalse);
      expect(isCommittedDatamap(datamap: 'autonomi://datamap/legacy'), isFalse);
      expect(
        isCommittedDatamap(datamap: 'autonomi://folder-marker/legacy'),
        isFalse,
      );

      expect(
        sanitizeBridgeDownloadFilename(
          pathOrName: r'C:\Users\Alice\Downloads\report.pdf',
          fallback: 'download.bin',
        ),
        equals('report.pdf'),
      );
      expect(
        sanitizeBridgeDownloadFilename(
          pathOrName: r'sub\NUL.txt',
          fallback: 'download.bin',
        ),
        equals('_NUL.txt'),
      );
      for (final emptyLike in const ['', '///', r'\\', '.', '..', '...']) {
        expect(
          sanitizeBridgeDownloadFilename(
            pathOrName: emptyLike,
            fallback: 'download.bin',
          ),
          equals('download.bin'),
        );
      }
      expect(
        sanitizeLocalPathSegment(segment: 'unnamed.', fallback: 'folder'),
        equals('unnamed'),
      );
      expect(
        sanitizeLocalPathSegment(segment: '...', fallback: 'folder'),
        equals('folder'),
      );
    });

    test('s3nomi_ffi_validators & prefix helpers run without StateError in uninitialized isolates with 100% Rust FFI parity', () async {
      expect(isRustFfiReady, isTrue);

      final loneHighSurrogate = String.fromCharCodes(<int>[
        0x64,
        0x6F,
        0x63,
        0x5F,
        0xD800,
        0x2E,
        0x62,
        0x69,
        0x6E,
      ]);
      final loneLowSurrogate = String.fromCharCodes(<int>[
        0xDC00,
        0x5F,
        0x74,
        0x61,
        0x69,
        0x6C,
      ]);

      final datamapVectors = <String>[
        '',
        'spooled',
        'autonomi://',
        'autonomi://{"chunks":["c1"]}',
        '  autonomi://{"chunks":["c2"]}  ',
        '\u3000autonomi://{"chunks":["c3"]}\u00A0',
        '\uFEFFautonomi://{"chunks":["c1"]}',
        'autonomi://\uFEFF',
        'autonomi://$loneHighSurrogate',
        'autonomi://datamap/legacy',
        'autonomi://folder-marker/legacy',
        'enc:deadbeef',
      ];
      final prefixVectors = <String>[
        '',
        '   ',
        '\u3000\u00A0',
        '///',
        '   ///   ',
        '\uFEFF',
        '/\uFEFF/',
        '/docs/reports',
        'docs/reports/',
        '  docs/reports  ',
        'docs/$loneHighSurrogate',
      ];
      final goodKeyVectors = <String>[
        '///vault/docs/report.pdf',
        '  spaced file.bin ',
        'nested/.s3nomi-vault-canary.v3',
        'vault/$loneHighSurrogate',
        'vault/$loneLowSurrogate',
      ];
      const badKeyVectors = <String>[
        '',
        '///',
        '\u3000///\u00A0',
        '\uFEFF',
        '///\uFEFF',
        'vault/\uFEFFreport.pdf',
        'vault/bin/',
        '.s3nomi-vault-canary.v3',
        '///.s3nomi-vault-canary.v3',
        'vault/../escape.bin',
        'bad\x00null.bin',
        'bad\x07ctrl.bin',
        '...',
      ];
      final bridgeNameVectors = <String>[
        r'C:\Users\Alice\Downloads\report.pdf',
        r'sub\NUL.txt',
        'D:evil.exe',
        'secret_parent/   ',
        'dir/\uFEFF',
        'dir/$loneHighSurrogate',
        '',
        '///',
        '.',
        '..',
        '...',
      ];
      final segmentVectors = <String>[
        'unnamed.',
        'unnamed',
        '...',
        'CON',
        'NUL\uFEFF.txt',
        '\uFEFFreport.pdf',
        'COM\u00B9.log',
        'normal_folder',
        loneHighSurrogate,
        loneLowSurrogate,
      ];

      final ffiSnapshot = <String, Object>{
        'datamaps': datamapVectors.map(s3IsCommittedDatamap).toList(),
        'prefixes': prefixVectors.map(s3NormalizeFolderPrefix).toList(),
        'goodKeys': goodKeyVectors.map(s3ValidateUploadFileKey).toList(),
        'badKeyCodes': badKeyVectors.map((k) {
          try {
            s3ValidateUploadFileKey(k);
            return 'OK';
          } on S3nomiError catch (e) {
            return '${e.code.name}:${e.message}';
          }
        }).toList(),
        'bridgeNames': bridgeNameVectors.map(s3SanitizeBridgeFilename).toList(),
        'segments': segmentVectors.map(s3SanitizeLocalSegment).toList(),
        'overlap': <bool>[
          doTransferPrefixesOverlap('/project', 'project/sub'),
          doTransferPrefixesOverlap('///', 'project/'),
          doesKeyFallUnderPrefix('/docs/a.txt', '/docs'),
          doesKeyFallUnderPrefix('docs_v2/a.txt', '/docs'),
        ],
      };

      final uninitializedIsolateSnapshot =
          await Isolate.run<Map<String, Object>>(() {
            if (isRustFfiReady) {
              throw StateError(
                'Expected fresh Isolate.run worker to have uninitialized RustLib',
              );
            }
            return <String, Object>{
              'datamaps': datamapVectors.map(s3IsCommittedDatamap).toList(),
              'prefixes': prefixVectors.map(s3NormalizeFolderPrefix).toList(),
              'goodKeys': goodKeyVectors.map(s3ValidateUploadFileKey).toList(),
              'badKeyCodes': badKeyVectors.map((k) {
                try {
                  s3ValidateUploadFileKey(k);
                  return 'OK';
                } on S3nomiError catch (e) {
                  return '${e.code.name}:${e.message}';
                }
              }).toList(),
              'bridgeNames': bridgeNameVectors
                  .map(s3SanitizeBridgeFilename)
                  .toList(),
              'segments': segmentVectors.map(s3SanitizeLocalSegment).toList(),
              'overlap': <bool>[
                doTransferPrefixesOverlap('/project', 'project/sub'),
                doTransferPrefixesOverlap('///', 'project/'),
                doesKeyFallUnderPrefix('/docs/a.txt', '/docs'),
                doesKeyFallUnderPrefix('docs_v2/a.txt', '/docs'),
              ],
            };
          });

      expect(uninitializedIsolateSnapshot, equals(ffiSnapshot));
    });

    testWidgets(
      'DurabilityInspectorView renders committed autonomi:// vs spooled and legacy DataMaps accurately',
      (tester) async {
        Widget wrapInspector(String dataMap) {
          return MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: DurabilityInspectorView(
                item: ObjectMetadata(
                  key: 'doc.pdf',
                  sizeBytes: BigInt.from(128),
                  lastModifiedEpochMs: 0,
                  dataMap: dataMap,
                  batchOffset: BigInt.zero,
                  fileLength: BigInt.from(128),
                ),
                onBack: () {},
              ),
            ),
          );
        }

        await tester.pumpWidget(wrapInspector('autonomi://{"chunks":["c1"]}'));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.bannerSwarmVerified), findsOneWidget);
        expect(find.byKey(AppKeys.bannerSwarmPending), findsNothing);

        await tester.pumpWidget(wrapInspector('spooled'));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.bannerSwarmPending), findsOneWidget);
        expect(find.byKey(AppKeys.bannerSwarmVerified), findsNothing);

        await tester.pumpWidget(wrapInspector('autonomi://datamap/legacy'));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.bannerSwarmPending), findsOneWidget);
        expect(find.byKey(AppKeys.bannerSwarmVerified), findsNothing);
      },
    );

    testWidgets(
      'Windows single-file and folder downloads sanitize colon/ADS/device names, disambiguate case/sanitized collisions, and verify decrypted bytes',
      variant: TargetPlatformVariant.only(TargetPlatform.windows),
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_windows_dl_test_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        final dlDir = Directory('${tempDir.path}/Downloads')..createSync();
        final pickedDest = Directory('${tempDir.path}/PickedExport')
          ..createSync();

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
        session.setDownloadsDirOverride(path: dlDir.path);

        final drivePrefixedBytes = Uint8List.fromList(
          utf8.encode('Prevent D: drive-prefix escape!'),
        );
        final tsColonBytes = Uint8List.fromList(
          utf8.encode('ISO-8601 colon log #1'),
        );
        final tsCollisionBytes = Uint8List.fromList(
          utf8.encode('Pre-sanitized underscore log #2'),
        );
        final nulDeviceBytes = Uint8List.fromList(
          utf8.encode('DOS NUL device stem payload'),
        );

        await tester.runAsync(() async {
          await session.uploadObject(
            key: 'D:escape_attempt.txt',
            rawBytes: drivePrefixedBytes,
          );
          await session.uploadObject(
            key: 'exports:2026/10:00.log',
            rawBytes: tsColonBytes,
          );
          await session.uploadObject(
            key: 'exports:2026/10_00.log',
            rawBytes: tsCollisionBytes,
          );
          await session.uploadObject(
            key: 'exports:2026/NUL.txt',
            rawBytes: nulDeviceBytes,
          );
          await session.createFolder(folderPath: 'exports:2026/sub:empty/');
        });

        // 1. Single-file download to Downloads folder neutralizes `D:` drive prefix inside Downloads
        final savedSingle = await tester.runAsync(
          () => session.downloadObjectToDownloadsFolder(
            key: 'D:escape_attempt.txt',
          ),
        );
        expect(savedSingle, isNotNull);
        expect(savedSingle!.startsWith(dlDir.path), isTrue);
        expect(savedSingle.endsWith('/D_escape_attempt.txt'), isTrue);
        expect(File(savedSingle).readAsBytesSync(), equals(drivePrefixedBytes));

        // 2. Folder download on TargetPlatform.windows (Fluent UI shell default) sanitizes folder name,
        //    subfolders, colon/DOS-device filenames, and disambiguates `10:00.log` vs `10_00.log`!
        final fluentTheme = ThemeColors.buildFluentTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: const [
              fluent.FluentLocalizations.delegate,
              ...s3nomiLocalizationsDelegates,
            ],
            supportedLocales: AppLocalizations.supportedLocales,
            home: fluent.FluentTheme(
              data: fluentTheme,
              child: Scaffold(
                body: StorageExplorerView(
                  session: session,
                  onInspectDurability: (_) {},
                  onPickDirectory: () async => pickedDest.path,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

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

        final outFolder = Directory('${pickedDest.path}/exports_2026');
        expect(outFolder.existsSync(), isTrue);
        expect(Directory('${outFolder.path}/sub_empty').existsSync(), isTrue);
        expect(
          File('${outFolder.path}/10_00.log').readAsBytesSync(),
          equals(tsColonBytes),
        );
        expect(
          File('${outFolder.path}/10_00 (1).log').readAsBytesSync(),
          equals(tsCollisionBytes),
        );
        expect(
          File('${outFolder.path}/_NUL.txt').readAsBytesSync(),
          equals(nulDeviceBytes),
        );

        await tester.pump(const Duration(seconds: 3));
      },
    );

    test(
      'Linux debug bundle builds cleanly and executes --s3nomi-self-test headlessly while failing when librust_lib_s3nomi_app.so is absent or corrupt',
      tags: const ['build-smoke'],
      () async {
        if (!Platform.isLinux) return;

        String resolveFlutterBinary() {
          final envRoot = Platform.environment['FLUTTER_ROOT']?.trim();
          if (envRoot != null && envRoot.isNotEmpty) {
            final candidate = '$envRoot/bin/flutter';
            if (File(candidate).existsSync()) return candidate;
          }
          var cur = File(Platform.resolvedExecutable).parent;
          for (int i = 0; i < 8; i++) {
            final candidate = '${cur.path}/bin/flutter';
            if (File(candidate).existsSync()) return candidate;
            final parent = cur.parent;
            if (parent.path == cur.path) break;
            cur = parent;
          }
          return 'flutter';
        }

        final buildEnv = Map<String, String>.from(Platform.environment)
          ..['S3NOMI_DIR'] = '/nonexistent/s3nomi';
        final buildRes = await Process.run(resolveFlutterBinary(), const [
          'build',
          'linux',
          '--debug',
        ], environment: buildEnv);
        expect(
          buildRes.exitCode,
          equals(0),
          reason:
              'flutter build linux --debug failed:\n${buildRes.stdout}\n${buildRes.stderr}',
        );

        final linuxBuildRoot = Directory('build/linux');
        expect(linuxBuildRoot.existsSync(), isTrue);
        Directory? bundleDir;
        for (final entity in linuxBuildRoot.listSync()) {
          if (entity is! Directory) continue;
          final candidate = Directory('${entity.path}/debug/bundle');
          if (File('${candidate.path}/s3nomi_app').existsSync()) {
            bundleDir = candidate;
            break;
          }
        }
        expect(
          bundleDir,
          isNotNull,
          reason:
              'Expected built Linux bundle under build/linux/*/debug/bundle',
        );
        final resolvedBundle = bundleDir!;
        final runnerExe = File('${resolvedBundle.path}/s3nomi_app');
        final rustLib = File(
          '${resolvedBundle.path}/lib/librust_lib_s3nomi_app.so',
        );
        final flutterLib = File(
          '${resolvedBundle.path}/lib/libflutter_linux_gtk.so',
        );
        final dataDir = Directory('${resolvedBundle.path}/data');
        expect(runnerExe.existsSync(), isTrue);
        expect(rustLib.existsSync(), isTrue);
        expect(flutterLib.existsSync(), isTrue);
        expect(dataDir.existsSync(), isTrue);
        expect(File('${dataDir.path}/icudtl.dat').existsSync(), isTrue);
        expect(
          Directory('${dataDir.path}/flutter_assets').existsSync(),
          isTrue,
        );

        final headlessEnv = Map<String, String>.from(Platform.environment)
          ..remove('DISPLAY')
          ..remove('WAYLAND_DISPLAY')
          ..remove('GDK_BACKEND');
        final selfTestRes = await Process.run(runnerExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(
          selfTestRes.exitCode,
          equals(0),
          reason:
              'Headless s3nomi_app --s3nomi-self-test failed:\n${selfTestRes.stdout}\n${selfTestRes.stderr}',
        );
        expect(
          selfTestRes.stdout.toString(),
          contains('librust_lib_s3nomi_app.so'),
        );

        final tempCopy = Directory.systemTemp.createTempSync(
          's3nomi_linux_bundle_copy_',
        );
        addTearDown(() {
          if (tempCopy.existsSync()) {
            tempCopy.deleteSync(recursive: true);
          }
        });
        final copyRes = await Process.run('cp', <String>[
          '-a',
          '${resolvedBundle.path}/.',
          tempCopy.path,
        ]);
        expect(copyRes.exitCode, equals(0));

        final copiedExe = File('${tempCopy.path}/s3nomi_app');
        final copiedSo = File('${tempCopy.path}/lib/librust_lib_s3nomi_app.so');
        expect(copiedSo.existsSync(), isTrue);

        final intactCopyRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(intactCopyRes.exitCode, equals(0));

        // Missing librust_lib_s3nomi_app.so must fail non-zero.
        copiedSo.deleteSync();
        final missingSoRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(missingSoRes.exitCode, isNot(equals(0)));

        // Corrupt non-ELF librust_lib_s3nomi_app.so must also fail non-zero.
        copiedSo.writeAsBytesSync(
          utf8.encode('not-a-valid-elf-shared-library'),
        );
        final corruptSoRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(corruptSoRes.exitCode, isNot(equals(0)));
      },
    );
  });
}
