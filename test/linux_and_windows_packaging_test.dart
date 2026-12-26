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
      timeout: const Timeout(Duration(minutes: 20)),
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
          ..remove('S3NOMI_DIR');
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

        // Verify ELF DT_NEEDED & DT_SONAME invariants (`39.2`):
        // 1) `s3nomi_app` must have ZERO `DT_NEEDED` entry for `librust_lib_s3nomi_app.so`
        //    so ld-linux.so never maps it before `main()` verifies it.
        // 2) `librust_lib_s3nomi_app.so` must advertise `(SONAME) [librust_lib_s3nomi_app.so]`
        //    so `dlopen("/proc/self/fd/<N>", RTLD_GLOBAL | RTLD_NODELETE)` populates
        //    Dart & worker Isolate `DynamicLibrary.open('librust_lib_s3nomi_app.so')` in memory.
        final exeReadelf = await Process.run('readelf', <String>[
          '-d',
          runnerExe.path,
        ]);
        expect(
          exeReadelf.exitCode,
          equals(0),
          reason: 'readelf -d on s3nomi_app failed: ${exeReadelf.stderr}',
        );
        final exeNeededLines = exeReadelf.stdout
            .toString()
            .split('\n')
            .where((line) => line.contains('(NEEDED)'))
            .toList();
        expect(exeNeededLines, isNotEmpty);
        expect(
          exeNeededLines.any(
            (line) => line.contains('librust_lib_s3nomi_app.so'),
          ),
          isFalse,
          reason:
              's3nomi_app must NOT have DT_NEEDED for librust_lib_s3nomi_app.so:\n${exeNeededLines.join('\n')}',
        );

        final soReadelf = await Process.run('readelf', <String>[
          '-d',
          rustLib.path,
        ]);
        expect(
          soReadelf.exitCode,
          equals(0),
          reason:
              'readelf -d on librust_lib_s3nomi_app.so failed: ${soReadelf.stderr}',
        );
        expect(
          RegExp(
            r'\(SONAME\)\s+Library soname:\s+\[librust_lib_s3nomi_app\.so\]',
          ).hasMatch(soReadelf.stdout.toString()),
          isTrue,
          reason:
              'Expected DT_SONAME [librust_lib_s3nomi_app.so] in readelf -d:\n${soReadelf.stdout}',
        );

        final headlessEnv = Map<String, String>.from(Platform.environment)
          ..remove('DISPLAY')
          ..remove('WAYLAND_DISPLAY')
          ..remove('GDK_BACKEND')
          ..remove('S3NOMI_REQUIRE_SIGNED_LIBS')
          ..remove('S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON');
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
        expect(selfTestRes.stdout.toString(), contains('soname_noload=ok'));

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
        final copiedLibDir = Directory('${tempCopy.path}/lib');
        final copiedSo = File('${copiedLibDir.path}/librust_lib_s3nomi_app.so');
        final copiedSig = File(
          '${copiedLibDir.path}/librust_lib_s3nomi_app.so.sig',
        );
        expect(copiedSo.existsSync(), isTrue);
        if (copiedSig.existsSync()) {
          copiedSig.deleteSync();
        }
        // Pin safe directory/file modes deterministically regardless of host umask.
        expect(
          Process.runSync('chmod', <String>[
            '0755',
            copiedLibDir.path,
          ]).exitCode,
          equals(0),
        );
        expect(
          Process.runSync('chmod', <String>['0644', copiedSo.path]).exitCode,
          equals(0),
        );

        // Fixture 1: Unsigned bundle (no .so.sig, S3NOMI_REQUIRE_SIGNED_LIBS unset) -> pass + soname_noload=ok.
        final intactCopyRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(
          intactCopyRes.exitCode,
          equals(0),
          reason:
              'Unsigned bundle self-test failed:\n${intactCopyRes.stdout}\n${intactCopyRes.stderr}',
        );
        expect(intactCopyRes.stdout.toString(), contains('soname_noload=ok'));

        // Fixture 2: Unsigned bundle + S3NOMI_REQUIRE_SIGNED_LIBS=1 -> fail closed.
        final requireSignedMissingSigEnv = Map<String, String>.from(headlessEnv)
          ..['S3NOMI_REQUIRE_SIGNED_LIBS'] = '1';
        final missingSigStrictRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: requireSignedMissingSigEnv);
        expect(missingSigStrictRes.exitCode, isNot(equals(0)));

        // Fixture 3: Real 2-of-2 Ed25519 + FIPS 204 ML-DSA-65 `.so.sig` + S3NOMI_REQUIRE_SIGNED_LIBS=1 -> pass,
        //            and flipping 1 byte in `.so.sig` OR `.so` fails closed!
        final debugRootFile = File('${tempCopy.path}/debug_root_pubkey.json');
        final mintEnv = Map<String, String>.from(Platform.environment)
          ..remove('S3NOMI_DIR');
        final mintRes = await Process.run('cargo', <String>[
          'run',
          '--locked',
          '--manifest-path',
          'rust/Cargo.toml',
          '-p',
          's3nomi_loader_verify',
          '--example',
          'mint_debug_sig',
          '--',
          copiedSo.path,
          copiedSig.path,
          debugRootFile.path,
        ], environment: mintEnv);
        expect(
          mintRes.exitCode,
          equals(0),
          reason:
              'mint_debug_sig failed:\n${mintRes.stdout}\n${mintRes.stderr}',
        );
        expect(copiedSig.existsSync(), isTrue);
        expect(debugRootFile.existsSync(), isTrue);
        expect(
          Process.runSync('chmod', <String>['0644', copiedSig.path]).exitCode,
          equals(0),
        );
        final debugRootJson = debugRootFile.readAsStringSync().trim();
        final signedValidEnv = Map<String, String>.from(
          requireSignedMissingSigEnv,
        )..['S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON'] = debugRootJson;

        final validSignedRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: signedValidEnv);
        expect(
          validSignedRes.exitCode,
          equals(0),
          reason:
              'Valid 2-of-2 signed bundle self-test failed:\n${validSignedRes.stdout}\n${validSignedRes.stderr}',
        );
        expect(validSignedRes.stdout.toString(), contains('soname_noload=ok'));

        // Flip 1 byte inside `.so.sig` -> must fail closed!
        final originalSigBytes = copiedSig.readAsBytesSync();
        final tamperedSigBytes = Uint8List.fromList(originalSigBytes);
        final sigHexIdx = tamperedSigBytes.length ~/ 2;
        tamperedSigBytes[sigHexIdx] = tamperedSigBytes[sigHexIdx] == 0x61
            ? 0x62
            : 0x61;
        copiedSig.writeAsBytesSync(tamperedSigBytes);
        expect(
          Process.runSync('chmod', <String>['0644', copiedSig.path]).exitCode,
          equals(0),
        );
        final tamperedSigRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: signedValidEnv);
        expect(tamperedSigRes.exitCode, isNot(equals(0)));

        // Restore valid `.so.sig` and flip 1 byte inside `.so` -> must fail closed!
        copiedSig.writeAsBytesSync(originalSigBytes);
        expect(
          Process.runSync('chmod', <String>['0644', copiedSig.path]).exitCode,
          equals(0),
        );
        final flipSoRes = await Process.run('python3', <String>[
          '-c',
          "import sys; f=open(sys.argv[1],'r+b'); b=f.read(1); f.seek(0); f.write(bytes([b[0]^0xff]))",
          copiedSo.path,
        ]);
        expect(flipSoRes.exitCode, equals(0));
        final tamperedSoRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: signedValidEnv);
        expect(tamperedSoRes.exitCode, isNot(equals(0)));

        // Flip the 1 byte back in `.so` and remove `.so.sig` for subsequent fixtures.
        final unflipSoRes = await Process.run('python3', <String>[
          '-c',
          "import sys; f=open(sys.argv[1],'r+b'); b=f.read(1); f.seek(0); f.write(bytes([b[0]^0xff]))",
          copiedSo.path,
        ]);
        expect(unflipSoRes.exitCode, equals(0));
        copiedSig.deleteSync();

        // Fixture 4: Symlink `librust_lib_s3nomi_app.so` -> must fail closed (`O_NOFOLLOW`).
        final relocatedSo = File('${tempCopy.path}/real_rust_lib.so');
        copiedSo.renameSync(relocatedSo.path);
        Link(copiedSo.path).createSync(relocatedSo.path);
        final symlinkSoRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(symlinkSoRes.exitCode, isNot(equals(0)));
        Link(copiedSo.path).deleteSync();
        relocatedSo.renameSync(copiedSo.path);
        expect(
          Process.runSync('chmod', <String>['0644', copiedSo.path]).exitCode,
          equals(0),
        );

        // Fixture 5: World-writable `chmod 0777` `librust_lib_s3nomi_app.so` -> must fail closed.
        expect(
          Process.runSync('chmod', <String>['0777', copiedSo.path]).exitCode,
          equals(0),
        );
        final writableSoRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(writableSoRes.exitCode, isNot(equals(0)));
        expect(
          Process.runSync('chmod', <String>['0644', copiedSo.path]).exitCode,
          equals(0),
        );

        // Fixture 6: Named FIFO (`mkfifo`) replacing `.so.sig` or `.so` -> must fail closed immediately without hanging (`O_NONBLOCK`).
        expect(
          Process.runSync('mkfifo', <String>[copiedSig.path]).exitCode,
          equals(0),
        );
        final fifoSigRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv).timeout(const Duration(seconds: 5));
        expect(fifoSigRes.exitCode, isNot(equals(0)));
        copiedSig.deleteSync();

        final savedRealSo = File('${tempCopy.path}/saved_real.so');
        copiedSo.renameSync(savedRealSo.path);
        expect(
          Process.runSync('mkfifo', <String>[copiedSo.path]).exitCode,
          equals(0),
        );
        final fifoSoRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv).timeout(const Duration(seconds: 5));
        expect(fifoSoRes.exitCode, isNot(equals(0)));
        copiedSo.deleteSync();
        savedRealSo.renameSync(copiedSo.path);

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
        expect(
          Process.runSync('chmod', <String>['0644', copiedSo.path]).exitCode,
          equals(0),
        );
        final corruptSoRes = await Process.run(copiedExe.path, const [
          '--s3nomi-self-test',
        ], environment: headlessEnv);
        expect(corruptSoRes.exitCode, isNot(equals(0)));
      },
    );

    test('linux and windows CMake propagate S3NOMI_OFFICIAL_SIGNED_RELEASE env and reserve 8 MiB Win32 stack', () {
      for (final relPath in <String>[
        'linux/CMakeLists.txt',
        'windows/CMakeLists.txt',
      ]) {
        final cmake = File(relPath).readAsStringSync();
        expect(
          cmake,
          contains(r'DEFINED ENV{S3NOMI_OFFICIAL_SIGNED_RELEASE}'),
          reason: '$relPath must inspect S3NOMI_OFFICIAL_SIGNED_RELEASE env',
        );
        expect(
          cmake,
          contains(r'string(TOUPPER "$ENV{S3NOMI_OFFICIAL_SIGNED_RELEASE}"'),
          reason: '$relPath must compare env value case-insensitively',
        );
        expect(cmake, contains('STREQUAL "1"'));
        expect(cmake, contains('STREQUAL "ON"'));
        expect(cmake, contains('STREQUAL "TRUE"'));
        expect(
          cmake,
          isNot(
            contains(
              'set(S3NOMI_OFFICIAL_SIGNED_RELEASE ON CACHE BOOL "" FORCE)',
            ),
          ),
          reason:
              '$relPath must still honor explicit -DS3NOMI_OFFICIAL_SIGNED_RELEASE=... overrides',
        );
      }

      final winRunnerCmake = File('windows/runner/CMakeLists.txt')
          .readAsStringSync();
      expect(winRunnerCmake, contains('if(MSVC)'));
      expect(
        winRunnerCmake,
        contains(
          r'target_link_options(${BINARY_NAME} PRIVATE "/STACK:8388608")',
        ),
      );
    });

    test('appimage packager enforces detached FFI signature when --require-ffi-sig or env is set', () {
      final tmp = Directory.systemTemp.createTempSync('s3nomi_appimage_sig_');
      addTearDown(() => tmp.deleteSync(recursive: true));

      final bundleDir = Directory('${tmp.path}/bundle')..createSync();
      final libDir = Directory('${bundleDir.path}/lib')..createSync();
      final exeFile = File('${bundleDir.path}/s3nomi_app')
        ..writeAsBytesSync(utf8.encode('fake-elf-exe'));
      Process.runSync('chmod', <String>['0755', exeFile.path]);
      final soFile = File('${libDir.path}/librust_lib_s3nomi_app.so')
        ..writeAsBytesSync(utf8.encode('fake-elf-so'));
      final sigFile = File('${libDir.path}/librust_lib_s3nomi_app.so.sig');
      final outImage = File('${tmp.path}/out.AppImage');

      // Missing .so.sig with explicit --require-ffi-sig fails closed.
      final missingRes = Process.runSync('python3', <String>[
        'tool/package_linux_appimage.py',
        '--bundle-dir',
        bundleDir.path,
        '--output',
        outImage.path,
        '--require-ffi-sig',
      ]);
      expect(missingRes.exitCode, isNot(equals(0)));
      expect(outImage.existsSync(), isFalse);

      // Missing .so.sig with S3NOMI_OFFICIAL_SIGNED_RELEASE=true also fails closed.
      final envRes = Process.runSync(
        'python3',
        <String>[
          'tool/package_linux_appimage.py',
          '--bundle-dir',
          bundleDir.path,
          '--output',
          outImage.path,
        ],
        environment: <String, String>{
          ...Platform.environment,
          'S3NOMI_OFFICIAL_SIGNED_RELEASE': 'true',
        },
      );
      expect(envRes.exitCode, isNot(equals(0)));
      expect(outImage.existsSync(), isFalse);

      // Empty .so.sig fails closed.
      sigFile.writeAsBytesSync(const <int>[]);
      final emptyRes = Process.runSync('python3', <String>[
        'tool/package_linux_appimage.py',
        '--bundle-dir',
        bundleDir.path,
        '--output',
        outImage.path,
        '--require-ffi-sig',
      ]);
      expect(emptyRes.exitCode, isNot(equals(0)));

      // Symlinked .so.sig fails closed.
      sigFile.deleteSync();
      final outsideSig = File('${tmp.path}/outside.sig')
        ..writeAsBytesSync(utf8.encode('{"schema":"s3nomi-lib-sig-v1"}'));
      Link(sigFile.path).createSync(outsideSig.path);
      final symlinkRes = Process.runSync('python3', <String>[
        'tool/package_linux_appimage.py',
        '--bundle-dir',
        bundleDir.path,
        '--output',
        outImage.path,
        '--require-ffi-sig',
      ]);
      expect(symlinkRes.exitCode, isNot(equals(0)));

      // Valid regular non-empty .so.sig is accepted and preserved inside AppDir/usr/bundle/lib/.
      sigFile.deleteSync();
      sigFile.writeAsBytesSync(utf8.encode('{"schema":"s3nomi-lib-sig-v1"}'));
      expect(soFile.existsSync(), isTrue);
      final appDirCheck = Process.runSync('python3', <String>[
        '-c',
        '''
import pathlib, sys
sys.path.insert(0, "tool")
import package_linux_appimage as pkg
appdir = pathlib.Path(sys.argv[2])
pkg._populate_appdir(pathlib.Path(sys.argv[1]), appdir, require_ffi_sig=True)
sig = appdir / "usr/bundle/lib/librust_lib_s3nomi_app.so.sig"
assert sig.is_file() and not sig.is_symlink() and sig.stat().st_size > 0
''',
        bundleDir.path,
        '${tmp.path}/appdir',
      ]);
      expect(
        appDirCheck.exitCode,
        equals(0),
        reason: '${appDirCheck.stdout}\n${appDirCheck.stderr}',
      );
    });
  });
}
