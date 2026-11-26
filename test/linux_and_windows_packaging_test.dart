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

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

Future<void> _pumpUntilFound(
  WidgetTester tester,
  Finder finder, {
  int maxIterations = 60,
}) async {
  for (int i = 0; i < maxIterations; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump(const Duration(milliseconds: 50));
    if (finder.evaluate().isNotEmpty) {
      return;
    }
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
  });

  group('29.16, 29.60 & 29.64: Linux GTK Packaging, Application ID, Desktop Entry & Bundled Icon', () {
    test('linux/CMakeLists.txt, my_application.cc, .desktop launcher, and PNG icon use com.s3nomi.app and S3nomi with zero com.example or com.autonomi', () {
      final linuxCmake = File('linux/CMakeLists.txt').readAsStringSync();
      expect(linuxCmake, contains('set(BINARY_NAME "s3nomi_app")'));
      expect(linuxCmake, contains('set(APPLICATION_ID "com.s3nomi.app")'));
      expect(linuxCmake, isNot(contains('com.example')));
      expect(linuxCmake, isNot(contains('com.autonomi')));
      expect(
        linuxCmake,
        contains('install(FILES "runner/com.s3nomi.app.desktop"'),
      );
      expect(linuxCmake, contains('install(FILES "runner/com.s3nomi.app.png"'));

      final myAppCc = File('linux/runner/my_application.cc').readAsStringSync();
      expect(myAppCc, contains('gtk_window_set_title(window, "S3nomi");'));
      expect(
        myAppCc,
        isNot(contains('gtk_window_set_title(window, "s3nomi_app")')),
      );
      expect(myAppCc, contains('g_set_prgname(APPLICATION_ID);'));
      expect(myAppCc, contains('g_set_application_name("S3nomi");'));
      expect(
        myAppCc,
        contains('gtk_window_set_default_icon_name(APPLICATION_ID);'),
      );
      expect(myAppCc, contains('gtk_window_set_icon_from_file'));

      final desktopFile = File('linux/runner/com.s3nomi.app.desktop');
      expect(desktopFile.existsSync(), isTrue);
      final desktopContent = desktopFile.readAsStringSync();
      expect(desktopContent, contains('[Desktop Entry]'));
      expect(desktopContent, contains('Type=Application'));
      expect(desktopContent, contains('Name=S3nomi'));
      expect(desktopContent, contains('Exec=s3nomi_app'));
      expect(desktopContent, contains('Icon=com.s3nomi.app'));
      expect(desktopContent, contains('StartupWMClass=com.s3nomi.app'));
      expect(desktopContent, contains('Terminal=false'));
      expect(desktopContent, isNot(contains('com.example')));
      expect(desktopContent, isNot(contains('com.autonomi')));

      // If `desktop-file-validate` is installed on the host Linux system, validate syntax strictly.
      if (Platform.isLinux) {
        final whichRes = Process.runSync('sh', <String>[
          '-c',
          'command -v desktop-file-validate',
        ]);
        if (whichRes.exitCode == 0) {
          final validateRes = Process.runSync('desktop-file-validate', <String>[
            desktopFile.path,
          ]);
          expect(
            validateRes.exitCode,
            equals(0),
            reason:
                'desktop-file-validate rejected com.s3nomi.app.desktop:\n${validateRes.stdout}\n${validateRes.stderr}',
          );
        }
      }

      final iconFile = File('linux/runner/com.s3nomi.app.png');
      expect(iconFile.existsSync(), isTrue);
      final iconBytes = iconFile.readAsBytesSync();
      expect(iconBytes.length, greaterThan(1024));
      // Standard 8-byte PNG signature: 89 50 4E 47 0D 0A 1A 0A
      expect(
        iconBytes.sublist(0, 8),
        equals(<int>[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
      );

      for (final entity in Directory(
        'linux',
      ).listSync(recursive: true, followLinks: false)) {
        if (entity is File &&
            !entity.path.contains('/ephemeral/') &&
            (entity.path.endsWith('.cmake') ||
                entity.path.endsWith('CMakeLists.txt') ||
                entity.path.endsWith('.cc') ||
                entity.path.endsWith('.h') ||
                entity.path.endsWith('.desktop'))) {
          final src = entity.readAsStringSync();
          expect(
            src,
            isNot(contains('com.example')),
            reason: 'Found forbidden com.example identifier in ${entity.path}',
          );
          expect(
            src,
            isNot(contains('com.autonomi')),
            reason:
                'Found third-party com.autonomi identifier in ${entity.path}',
          );
        }
      }
    });
  });

  group('29.16, 29.62 & 29.64: Windows Win32 Runner.rc, Window Title, Manifest, Theme, Signal & Cross-Repo Publisher Guards', () {
    test('windows/runner/Runner.rc, main.cpp, win32_window.cpp, runner.exe.manifest, Keychain, and LICENSE use S3nomi / com.s3nomi.app metadata with zero third-party publisher claims', () {
      final runnerRc = File('windows/runner/Runner.rc').readAsStringSync();
      expect(runnerRc, isNot(contains('com.example')));
      expect(runnerRc, isNot(contains('Autonomi')));
      expect(runnerRc, contains('VALUE "CompanyName", "S3nomi" "\\0"'));
      expect(
        runnerRc,
        contains(
          'VALUE "FileDescription", "S3nomi Zero-Knowledge Client" "\\0"',
        ),
      );
      expect(
        runnerRc,
        contains(
          'VALUE "LegalCopyright", "Copyright (C) 2026 S3nomi Contributors. All rights reserved." "\\0"',
        ),
      );
      expect(runnerRc, contains('VALUE "ProductName", "S3nomi" "\\0"'));
      expect(
        runnerRc,
        contains('VALUE "OriginalFilename", "s3nomi_app.exe" "\\0"'),
      );
      expect(runnerRc, isNot(contains('VALUE "ProductName", "s3nomi_app"')));
      expect(
        runnerRc,
        isNot(contains('VALUE "FileDescription", "s3nomi_app"')),
      );

      final winMain = File('windows/runner/main.cpp').readAsStringSync();
      expect(winMain, contains('window.Create(L"S3nomi", origin, size)'));
      expect(winMain, isNot(contains('window.Create(L"s3nomi_app"')));

      final win32Window = File('windows/runner/win32_window.cpp')
          .readAsStringSync();
      expect(win32Window, contains('case WM_SETTINGCHANGE:'));
      expect(win32Window, contains('L"ImmersiveColorSet"'));
      expect(win32Window, contains('UpdateTheme(hwnd);'));

      final manifest = File('windows/runner/runner.exe.manifest')
          .readAsStringSync();
      expect(manifest, contains('>PerMonitorV2</dpiAwareness>'));
      expect(manifest, contains('>true</longPathAware>'));
      expect(manifest, contains('>UTF-8</activeCodePage>'));

      final icoFile = File('windows/runner/resources/app_icon.ico');
      expect(icoFile.existsSync(), isTrue);
      final icoBytes = icoFile.readAsBytesSync();
      expect(icoBytes.sublist(0, 4), equals(<int>[0x00, 0x00, 0x01, 0x00]));

      for (final entity in Directory(
        'windows',
      ).listSync(recursive: true, followLinks: false)) {
        if (entity is File &&
            !entity.path.contains('/ephemeral/') &&
            (entity.path.endsWith('.cmake') ||
                entity.path.endsWith('CMakeLists.txt') ||
                entity.path.endsWith('.cpp') ||
                entity.path.endsWith('.h') ||
                entity.path.endsWith('.rc') ||
                entity.path.endsWith('.manifest'))) {
          final src = entity.readAsStringSync();
          expect(
            src,
            isNot(contains('com.example')),
            reason: 'Found forbidden com.example identifier in ${entity.path}',
          );
          expect(
            src,
            isNot(contains('com.autonomi')),
            reason:
                'Found third-party com.autonomi identifier in ${entity.path}',
          );
        }
      }

      // Guard against unsupported ProcessSignal.sigterm.watch() on Windows (29.62)
      final platformIoSrc = File('lib/src/utils/platform_io_io.dart')
          .readAsStringSync();
      expect(platformIoSrc, contains('if (!Platform.isWindows)'));

      // Verify Keychain, MethodChannels, and LICENSE-MIT use com.s3nomi.app / S3nomi Contributors (29.64)
      final keychainRs = File('rust/src/api/client/keychain.rs')
          .readAsStringSync();
      expect(keychainRs, contains('com.s3nomi.app.Secret'));
      expect(keychainRs, contains('com.s3nomi.app:{clean}'));
      expect(keychainRs, isNot(contains('com.autonomi')));

      final licenseMit = File('LICENSE-MIT').readAsStringSync();
      expect(licenseMit, contains('Copyright (c) 2026 S3nomi Contributors'));
      expect(licenseMit, isNot(contains('Autonomi')));

      final securityMd = File('SECURITY.md').readAsStringSync();
      expect(securityMd, isNot(contains('autonomi.com')));
    });
  });

  group('29.61: rust_builder & Cargokit Windows/Linux CMake & Batch Script Hardening', () {
    test('rust_builder CMakeLists, cargokit.cmake, resolve_symlinks.ps1, and run_build_tool.cmd handle symlinks, host arch fallbacks, and clean builds', () async {
      final winPluginCmake = File('rust_builder/windows/CMakeLists.txt')
          .readAsStringSync();
      final linuxPluginCmake = File('rust_builder/linux/CMakeLists.txt')
          .readAsStringSync();
      expect(winPluginCmake, contains('S3NOMI_RUST_MANIFEST_DIR'));
      expect(winPluginCmake, contains('file(REAL_PATH'));
      expect(linuxPluginCmake, contains('S3NOMI_RUST_MANIFEST_DIR'));
      expect(linuxPluginCmake, contains('file(REAL_PATH'));

      final cargokitCmake = File('rust_builder/cargokit/cmake/cargokit.cmake')
          .readAsStringSync();
      expect(
        cargokitCmake,
        contains(r'file(REAL_PATH "${cargokit_cmake_root}"'),
      );
      expect(cargokitCmake, contains('RESULT_VARIABLE _cargokit_ps_res'));
      expect(cargokitCmake, contains(r'if (IS_ABSOLUTE "${manifest_dir}")'));
      expect(
        cargokitCmake,
        contains('set(CARGOKIT_TARGET_PLATFORM "windows-arm64")'),
      );
      expect(
        cargokitCmake,
        contains('set(CARGOKIT_TARGET_PLATFORM "linux-arm64")'),
      );
      expect(
        cargokitCmake,
        contains('set(CARGOKIT_TARGET_PLATFORM "linux-x64")'),
      );

      final resolvePs1 = File(
        'rust_builder/cargokit/cmake/resolve_symlinks.ps1',
      ).readAsStringSync();
      expect(resolvePs1, contains(r'-LiteralPath $realPath -Force'));
      expect(resolvePs1, contains("Properties['LinkTarget']"));
      expect(resolvePs1, contains("Properties['Target']"));
      expect(resolvePs1, contains('IsPathRooted'));

      final runCmd = File('rust_builder/cargokit/run_build_tool.cmd')
          .readAsStringSync();
      expect(runCmd, contains('if "%FLUTTER_ROOT%"==""'));
      expect(runCmd, contains('mkdir ".dart_tool"'));
      expect(runCmd, contains("path: '!BUILD_TOOL_PKG_DIR_YAML!'"));
      expect(
        'if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!'.allMatches(runCmd).length,
        greaterThanOrEqualTo(4),
        reason: 'run_build_tool.cmd must check !ERRORLEVEL! after mkdir/cd/pub get/compile kernel',
      );

      // Verify via real `cmake` configure on Linux that omitting FLUTTER_TARGET_PLATFORM
      // resolves a Linux target platform (and absolute manifest_dir) rather than "windows-x64".
      if (Platform.isLinux) {
        final cmakeWhich = Process.runSync('sh', <String>[
          '-c',
          'command -v cmake',
        ]);
        if (cmakeWhich.exitCode == 0) {
          final probeDir = Directory.systemTemp.createTempSync(
            's3nomi_cargokit_cmake_probe_',
          );
          addTearDown(() {
            if (probeDir.existsSync()) {
              probeDir.deleteSync(recursive: true);
            }
          });
          final srcDir = Directory('${probeDir.path}/src')..createSync();
          final buildDir = Directory('${probeDir.path}/build')..createSync();
          final repoRoot = Directory.current.path.replaceAll('\\', '/');
          File('${srcDir.path}/CMakeLists.txt').writeAsStringSync('''
cmake_minimum_required(VERSION 3.14)
project(cargokit_probe LANGUAGES NONE)
set(BINARY_NAME "probe_bin")
include("$repoRoot/rust_builder/cargokit/cmake/cargokit.cmake")
apply_cargokit(probe_plugin "$repoRoot/rust" rust_lib_s3nomi_app "")
''');
          final cfgRes = await Process.run('cmake', <String>[
            '-S',
            srcDir.path,
            '-B',
            buildDir.path,
          ]);
          expect(
            cfgRes.exitCode,
            equals(0),
            reason:
                'Standalone CMake configure failed:\n${cfgRes.stdout}\n${cfgRes.stderr}',
          );
          // Inspect generated Makefile / build.ninja custom command environment
          final generatedFiles = buildDir
              .listSync(recursive: true)
              .whereType<File>()
              .where(
                (f) =>
                    f.path.endsWith('build.make') ||
                    f.path.endsWith('build.ninja'),
              )
              .toList();
          expect(generatedFiles, isNotEmpty);
          final combinedRules = generatedFiles
              .map((f) => f.readAsStringSync())
              .join('\n');
          expect(combinedRules, contains('CARGOKIT_TARGET_PLATFORM=linux-'));
          expect(
            combinedRules,
            isNot(contains('CARGOKIT_TARGET_PLATFORM=windows-x64')),
          );
          expect(
            combinedRules,
            contains('CARGOKIT_MANIFEST_DIR=$repoRoot/rust'),
          );
          expect(
            combinedRules,
            isNot(contains('${srcDir.path}/$repoRoot/rust')),
            reason: 'Absolute manifest_dir must not be prefixed with CMAKE_CURRENT_SOURCE_DIR',
          );
        }
      }
    });
  });

  group('29.63: Windows Drive-Prefix, NTFS ADS, Wildcard & DOS Device Download Sanitization', () {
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

    test('s3nomi_ffi_validators & prefix helpers run without StateError in uninitialized isolates with 100% Rust FFI parity (30.8)', () async {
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
      'DurabilityInspectorView renders committed autonomi:// vs spooled and legacy DataMaps accurately (30.8)',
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
        await _pumpUntilFound(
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
  });
}
