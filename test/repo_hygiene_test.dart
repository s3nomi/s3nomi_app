import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:yaml/yaml.dart';
import 'package:s3nomi_app/src/utils/web_runtime_config.dart';

import 'support/s3_mock_models.dart';

/// Parses the WASM binary Import Section (`sectionId == 2`) to extract the imported
/// shared `WebAssembly.Memory` `(flags, initialPages, maxPages)` limits directly from
/// `web/pkg/rust_lib_s3nomi_app_bg.wasm`.
({int flags, int initialPages, int? maxPages})? _readWasmImportedMemoryLimits(
  Uint8List wasmBytes,
) {
  if (wasmBytes.length < 8) return null;
  if (wasmBytes[0] != 0x00 ||
      wasmBytes[1] != 0x61 ||
      wasmBytes[2] != 0x73 ||
      wasmBytes[3] != 0x6D) {
    return null;
  }

  int offset = 8;
  int readUleb128() {
    int result = 0;
    int shift = 0;
    while (offset < wasmBytes.length) {
      final byte = wasmBytes[offset++];
      result |= (byte & 0x7F) << shift;
      if ((byte & 0x80) == 0) break;
      shift += 7;
    }
    return result;
  }

  String readName() {
    final len = readUleb128();
    final str = utf8.decode(wasmBytes.sublist(offset, offset + len));
    offset += len;
    return str;
  }

  while (offset < wasmBytes.length) {
    final sectionId = wasmBytes[offset++];
    final sectionSize = readUleb128();
    final sectionEnd = offset + sectionSize;
    if (sectionId == 2) {
      final importCount = readUleb128();
      for (int i = 0; i < importCount; i++) {
        readName();
        final fieldName = readName();
        final descKind = wasmBytes[offset++];
        if (descKind == 0x02) {
          final flags = readUleb128();
          final initial = readUleb128();
          final hasMax = (flags & 0x01) != 0;
          final max = hasMax ? readUleb128() : null;
          if (fieldName == 'memory') {
            return (flags: flags, initialPages: initial, maxPages: max);
          }
        } else if (descKind == 0x00) {
          readUleb128();
        } else if (descKind == 0x01) {
          offset++;
          final tFlags = readUleb128();
          readUleb128();
          if ((tFlags & 0x01) != 0) readUleb128();
        } else if (descKind == 0x03) {
          offset += 2;
        }
      }
    }
    offset = sectionEnd;
  }
  return null;
}

typedef _NamedConf = (String, String);

void main() {
  group('Build, FRB Codegen, SDK/Import Rules & CI/CD Hygiene', () {
    test('1. Hermetic rust/build.rs, tool/generate_frb.sh, opaque GatewayListSource, WASM exports, and dart_test.yaml satisfy repo contracts', () async {
      final buildRs = File('rust/build.rs').readAsStringSync();
      expect(buildRs, isNot(contains('src/frb_generated.rs')));
      expect(buildRs, isNot(contains('.frb_generated.rs.tmp')));
      expect(buildRs, isNot(contains('SseEncode')));
      expect(buildRs, isNot(contains('IntoDart')));
      expect(
        buildRs,
        isNot(contains('S3NOMI_ALLOW_FALLBACK_VAULT=1 to override')),
        reason: 'rust/build.rs must fall back hermetically instead of panicking when ../../s3nomi is absent',
      );

      final genScript = File('tool/generate_frb.sh');
      expect(genScript.existsSync(), isTrue);
      final genScriptRaw = genScript.readAsStringSync();
      expect(genScriptRaw, contains('flutter_rust_bridge_codegen generate'));
      expect(genScriptRaw, isNot(contains('zeroize_types')));
      expect(
        genScriptRaw,
        isNot(contains('src.replace(default_handler, custom_handler)')),
      );
      expect(genScriptRaw, isNot(contains("export 'client/diagnostics.dart'")));
      expect(genScriptRaw, contains('std::mem::take(&mut self.'));

      final transfersDartRaw = File('lib/src/rust/api/client/transfers.dart')
          .readAsStringSync();
      expect(
        transfersDartRaw,
        contains(
          'abstract class GatewayListSource implements RustOpaqueInterface',
        ),
      );
      expect(transfersDartRaw, isNot(contains('final String secretKey')));
      expect(transfersDartRaw, isNot(contains('get secretKey')));
      expect(transfersDartRaw, isNot(contains('secretKey(')));

      final selfTestRes = await Process.run('./tool/generate_frb.sh', const [
        '--self-test',
      ]);
      expect(
        selfTestRes.exitCode,
        equals(0),
        reason:
            'generate_frb.sh --self-test failed:\n${selfTestRes.stdout}\n${selfTestRes.stderr}',
      );

      final webFrbRaw = File('lib/src/rust/frb_generated.web.dart')
          .readAsStringSync();
      final webPkgJsRaw = File('web/pkg/rust_lib_s3nomi_app.js')
          .readAsStringSync();
      final arcSymbols = RegExp(
        r'\brust_arc_(?:increment|decrement)_strong_count_RustOpaque_[A-Za-z0-9_]+\b',
      ).allMatches(webFrbRaw).map((m) => m.group(0)!).toSet();
      expect(arcSymbols, isNotEmpty);
      for (final sym in arcSymbols) {
        expect(
          webPkgJsRaw,
          contains(sym),
          reason:
              'Tracked web/pkg/rust_lib_s3nomi_app.js is missing WASM export $sym (re-run ./tool/build_web_wasm.sh)',
        );
      }

      final cargoTomlRaw = File('rust/Cargo.toml').readAsStringSync();
      expect(cargoTomlRaw, contains('[profile.dev-ffi]'));
      expect(cargoTomlRaw, contains('inherits = "dev"'));
      expect(cargoTomlRaw, contains('lto = false'));

      final dartTestDoc =
          loadYaml(File('dart_test.yaml').readAsStringSync()) as YamlMap;
      final declaredTags = dartTestDoc['tags'] as YamlMap;
      expect(declaredTags.containsKey('live-daemon'), isTrue);
      expect(declaredTags.containsKey('build-smoke'), isTrue);
      expect(declaredTags.containsKey('process-signal'), isTrue);
      final presets = dartTestDoc['presets'] as YamlMap;
      expect((presets['live-daemon'] as YamlMap)['concurrency'], equals(1));
    });

    test(
      '1b. Standalone cargo check --lib compiles hermetically without ../../s3nomi or S3NOMI_ALLOW_FALLBACK_VAULT and never mutates frb_generated.rs',
      tags: const ['build-smoke'],
      () async {
        final isolatedTarget = Directory.systemTemp.createTempSync(
          's3nomi_hermetic_build_',
        );
        addTearDown(() {
          if (isolatedTarget.existsSync()) {
            isolatedTarget.deleteSync(recursive: true);
          }
        });

        final env = Map<String, String>.from(Platform.environment)
          ..['S3NOMI_DIR'] = '${isolatedTarget.path}/missing_s3nomi_repo'
          ..remove('S3NOMI_ALLOW_FALLBACK_VAULT');

        final frbBefore = File('rust/src/frb_generated.rs').readAsStringSync();
        final res = await Process.run(
          'cargo',
          [
            'check',
            '--lib',
            '--locked',
            '--target-dir',
            '${isolatedTarget.path}/target',
          ],
          workingDirectory: '${Directory.current.path}/rust',
          environment: env,
        );
        expect(
          res.exitCode,
          equals(0),
          reason:
              'Hermetic standalone cargo check failed:\n${res.stdout}\n${res.stderr}',
        );
        final frbAfter = File('rust/src/frb_generated.rs').readAsStringSync();
        expect(
          frbAfter,
          equals(frbBefore),
          reason:
              'cargo check must never mutate tracked rust/src/frb_generated.rs',
        );
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );

    test('2. pubspec.yaml targets stable SDK, pins collection/material_ui/cupertino_ui, analysis_options.yaml avoids blanket deprecation suppression, and decoupled UI imports are enforced everywhere', () {
      final pubspecDoc =
          loadYaml(File('pubspec.yaml').readAsStringSync()) as YamlMap;
      final description = (pubspecDoc['description'] as String?) ?? '';
      expect(description, isNotEmpty);
      expect(description, isNot(equals('A new Flutter project.')));
      expect(description.toLowerCase(), contains('s3nomi'));

      final env = pubspecDoc['environment'] as YamlMap;
      final sdkConstraint = env['sdk'] as String;
      expect(sdkConstraint, isNot(contains('beta')));
      expect(sdkConstraint, isNot(contains('dev')));
      expect(sdkConstraint, isNot(contains('alpha')));
      expect(env['flutter'], isNotNull);

      final deps = pubspecDoc['dependencies'] as YamlMap;
      for (final entry in deps.entries) {
        final name = '${entry.key}';
        final val = entry.value;
        if (val is String) {
          expect(
            val.trim(),
            isNot(equals('any')),
            reason:
                'Dependency "$name" in pubspec.yaml must not use unpinned "any"',
          );
        }
      }
      expect('${deps['collection']}', startsWith('^'));
      expect('${deps['material_ui']}', startsWith('^'));
      expect('${deps['cupertino_ui']}', startsWith('^'));

      final analysisRaw = File('analysis_options.yaml').readAsStringSync();
      expect(
        analysisRaw,
        isNot(contains('deprecated_member_use')),
        reason: 'analysis_options.yaml must not suppress deprecated_member_use globally',
      );

      final forbiddenMaterialDirective = RegExp(
        r'''^\s*(?:import|export)\s+['"]package:flutter/material\.dart['"]''',
        multiLine: true,
      );
      final forbiddenCupertinoDirective = RegExp(
        r'''^\s*(?:import|export)\s+['"]package:flutter/cupertino\.dart['"]''',
        multiLine: true,
      );
      for (final dirName in [
        'lib',
        'test',
        'integration_test',
        'test_driver',
      ]) {
        for (final entity in Directory(dirName).listSync(recursive: true)) {
          if (entity is! File || !entity.path.endsWith('.dart')) continue;
          if (entity.path.contains('lib/src/rust/') ||
              entity.path.contains('lib/src/l10n/app_localizations')) {
            continue;
          }
          final content = entity.readAsStringSync();
          expect(
            forbiddenMaterialDirective.hasMatch(content),
            isFalse,
            reason:
                '${entity.path} must import package:material_ui/material_ui.dart',
          );
          expect(
            forbiddenCupertinoDirective.hasMatch(content),
            isFalse,
            reason:
                '${entity.path} must import package:cupertino_ui/cupertino_ui.dart',
          );
        }
      }
    });

    test('3. GitHub Actions CI workflow (.github/workflows/ci.yml) and tool/dev.sh enforce Rust, WASM, Dart, caching, freshness gates, and all 6 release targets', () async {
      final ciFile = File('.github/workflows/ci.yml');
      expect(ciFile.existsSync(), isTrue);
      final raw = ciFile.readAsStringSync();
      final ciDoc = loadYaml(raw) as YamlMap;

      expect(ciDoc['permissions'], isA<YamlMap>());
      expect((ciDoc['permissions'] as YamlMap)['contents'], equals('read'));

      final jobs = ciDoc['jobs'] as YamlMap;
      expect(jobs.containsKey('rust-checks'), isTrue);
      expect(jobs.containsKey('wasm-verification'), isTrue);
      expect(jobs.containsKey('dart-analyze-and-test'), isTrue);
      expect(jobs.containsKey('release-smoke-builds'), isTrue);

      expect(raw, contains('cargo test'));
      expect(raw, contains('cargo clippy'));
      expect(raw, contains('cargo audit'));
      expect(raw, contains('./tool/build_web_wasm.sh'));
      expect(raw, contains('./tool/generate_frb.sh'));
      expect(raw, contains('flutter analyze'));
      expect(raw, contains('flutter test'));

      expect(raw, contains('flutter build apk --release'));
      expect(raw, contains('flutter build linux --release'));
      expect(raw, contains('flutter build windows --release'));
      expect(raw, contains('flutter build macos --release'));
      expect(raw, contains('flutter build ios --release --no-codesign'));
      expect(raw, contains('flutter build web --release'));

      expect(raw, contains('taiki-e/install-action@v2'));
      expect(raw, isNot(contains('cargo install --locked cargo-audit')));
      expect(raw, isNot(contains('cargo install --locked wasm-pack')));
      expect(raw, contains('git diff --exit-code lib/src/l10n/'));
      expect(raw, contains('git diff --exit-code web/pkg/package.json'));
      expect(raw, contains('./tool/dev.sh verify-web-pkg'));

      final wasmSteps =
          ((jobs['wasm-verification'] as YamlMap)['steps'] as YamlList)
              .cast<YamlMap>();
      final wasmCacheStep = wasmSteps.firstWhere(
        (s) => s['uses'] == 'Swatinem/rust-cache@v2',
        orElse: () => YamlMap(),
      );
      expect(
        wasmCacheStep.isNotEmpty,
        isTrue,
        reason: 'wasm-verification must cache Cargo artifacts via Swatinem/rust-cache@v2',
      );
      final wasmCacheWith = wasmCacheStep['with'] as YamlMap?;
      expect(
        '${wasmCacheWith?['key'] ?? ''}',
        contains('nightly_hash'),
        reason: 'wasm-verification Swatinem/rust-cache@v2 must key on rustc +nightly -vV',
      );
      expect(
        wasmSteps.any((s) => s['uses'] == 'actions/cache@v4'),
        isTrue,
        reason:
            'wasm-verification must cache flutter_rust_bridge_codegen binary',
      );
      expect(
        wasmSteps.any((s) => s['uses'] == 'actions/upload-artifact@v4'),
        isTrue,
        reason: 'wasm-verification must upload verified web/pkg artifact',
      );

      final dartSteps =
          ((jobs['dart-analyze-and-test'] as YamlMap)['steps'] as YamlList)
              .cast<YamlMap>();
      final dartTestStep = dartSteps.firstWhere(
        (s) => '${s['run'] ?? ''}'.contains('flutter test'),
      );
      final dartTestEnv = dartTestStep['env'] as YamlMap?;
      expect('${dartTestEnv?['S3NOMI_SKIP_CARGO_BUILD']}', equals('1'));
      expect(
        '${dartTestEnv?['S3NOMI_TEST_FFI_LIB_PATH'] ?? ''}',
        contains('rust/target/dev-ffi/librust_lib_s3nomi_app.so'),
      );

      final smokeJob = jobs['release-smoke-builds'] as YamlMap;
      final smokeNeeds = (smokeJob['needs'] as YamlList).cast<String>();
      expect(
        smokeNeeds,
        containsAll(<String>[
          'rust-checks',
          'wasm-verification',
          'dart-analyze-and-test',
        ]),
      );
      final smokeSteps = (smokeJob['steps'] as YamlList).cast<YamlMap>();
      final smokeCacheStep = smokeSteps.firstWhere(
        (s) => s['uses'] == 'Swatinem/rust-cache@v2',
        orElse: () => YamlMap(),
      );
      expect(smokeCacheStep.isNotEmpty, isTrue);
      expect(
        '${(smokeCacheStep['with'] as YamlMap?)?['key'] ?? ''}',
        contains('matrix.target'),
        reason: 'release-smoke-builds Swatinem/rust-cache@v2 must key on matrix.target',
      );
      expect(
        smokeSteps.any((s) => s['uses'] == 'actions/download-artifact@v4'),
        isTrue,
        reason: 'release-smoke-builds (web) must download verified web-wasm-pkg artifact',
      );

      final devScript = File('tool/dev.sh');
      expect(devScript.existsSync(), isTrue);
      final devScriptRaw = devScript.readAsStringSync();
      expect(
        devScriptRaw,
        contains('from __future__ import annotations'),
        reason: 'tool/dev.sh Python helper must support macOS Python 3.9+',
      );
      if (!Platform.isWindows) {
        expect(
          devScript.statSync().mode & 0x49,
          isNonZero,
          reason: 'tool/dev.sh must have executable permission bits set',
        );

        final helpRes = await Process.run('./tool/dev.sh', const ['--help']);
        expect(helpRes.exitCode, equals(0));
        final helpOut = '${helpRes.stdout}';
        for (final subcmd in const <String>[
          'quick',
          'rust',
          'codegen',
          'wasm',
          'verify-web-pkg',
          'fmt',
          'ci',
          '--self-test',
        ]) {
          expect(helpOut, contains(subcmd));
        }

        final noArgRes = await Process.run('./tool/dev.sh', const <String>[]);
        expect(noArgRes.exitCode, equals(2));

        final badCmdRes = await Process.run('./tool/dev.sh', const <String>[
          'nonexistent-subcmd',
        ]);
        expect(badCmdRes.exitCode, equals(2));

        final devSelfTestRes = await Process.run(
          './tool/dev.sh',
          const <String>['--self-test'],
        );
        expect(
          devSelfTestRes.exitCode,
          equals(0),
          reason:
              'tool/dev.sh --self-test failed:\n${devSelfTestRes.stdout}\n${devSelfTestRes.stderr}',
        );

        final verifyWebRes = await Process.run('./tool/dev.sh', const <String>[
          'verify-web-pkg',
        ]);
        expect(
          verifyWebRes.exitCode,
          equals(0),
          reason:
              'tool/dev.sh verify-web-pkg failed:\n${verifyWebRes.stdout}\n${verifyWebRes.stderr}',
        );
      }
    });
  });

  group('Web COI, 256 MiB Shared WASM & Reverse-Proxy CORS Hygiene', () {
    test('web/mini-coi.js, web/flutter_service_worker.js, web/index.html, and web/manifest.json prevent SW eviction & premature boot', () {
      final indexHtml = File('web/index.html').readAsStringSync();
      final miniCoi = File('web/mini-coi.js').readAsStringSync();
      final customFlutterSw = File('web/flutter_service_worker.js')
          .readAsStringSync();
      final manifestJson = jsonDecode(
        File('web/manifest.json').readAsStringSync(),
      ) as Map<String, dynamic>;

      expect(customFlutterSw, contains("importScripts('mini-coi.js')"));
      expect(customFlutterSw.contains('registration.unregister'), isFalse);

      expect(miniCoi, contains('flutter-app-manifest'));
      expect(miniCoi, contains('flutter-temp-cache'));
      expect(miniCoi, contains('flutter-app-cache'));
      expect(miniCoi.contains('registration.unregister'), isFalse);
      expect(miniCoi, contains("'Cross-Origin-Opener-Policy', 'same-origin'"));
      expect(
        miniCoi,
        contains("'Cross-Origin-Embedder-Policy', 'require-corp'"),
      );
      expect(
        miniCoi,
        contains('reqUrl.origin !== globalScope.location.origin'),
      );

      expect(
        indexHtml.contains('navigator.serviceWorker.controller != null'),
        isFalse,
      );
      expect(
        indexHtml,
        contains(
          'if (window.crossOriginIsolated || !navigator.serviceWorker || coiReloadAttempted)',
        ),
      );

      expect(indexHtml, contains('<title>S3nomi</title>'));
      expect(indexHtml, contains('content="S3nomi"'));
      expect(indexHtml.contains('A new Flutter project.'), isFalse);
      expect(manifestJson['name'], equals('S3nomi'));
      expect(manifestJson['short_name'], equals('S3nomi'));
      expect(
        '${manifestJson['description']}'.contains('A new Flutter project'),
        isFalse,
      );
    });

    test('Shared WebAssembly.Memory is bounded to 4096 pages (256 MiB) in both JS glue and compiled .wasm binary', () {
      final buildScript = File('tool/build_web_wasm.sh');
      expect(buildScript.existsSync(), isTrue);
      final buildScriptSrc = buildScript.readAsStringSync();
      expect(buildScriptSrc, contains('MAX_WASM_MEMORY_BYTES=268435456'));
      expect(
        buildScriptSrc,
        contains('--max-memory=\${MAX_WASM_MEMORY_BYTES}'),
      );

      final syntaxCheck = Process.runSync('bash', <String>[
        '-n',
        'tool/build_web_wasm.sh',
      ]);
      expect(syntaxCheck.exitCode, equals(0), reason: '${syntaxCheck.stderr}');
      final driveSyntax = Process.runSync('bash', <String>[
        '-n',
        'tool/drive_chrome.sh',
      ]);
      expect(driveSyntax.exitCode, equals(0), reason: '${driveSyntax.stderr}');

      final wasmJs = File('web/pkg/rust_lib_s3nomi_app.js').readAsStringSync();
      expect(wasmJs.contains('maximum:16384'), isFalse);
      expect(
        RegExp(
          r'new WebAssembly\.Memory\(\{[^}]*maximum:\s*4096\b[^}]*shared:\s*true',
        ).hasMatch(wasmJs),
        isTrue,
        reason: 'web/pkg/rust_lib_s3nomi_app.js must cap shared WebAssembly.Memory to 4096 pages (256 MiB)',
      );

      final wasmBytes = File('web/pkg/rust_lib_s3nomi_app_bg.wasm')
          .readAsBytesSync();
      final memLimits = _readWasmImportedMemoryLimits(wasmBytes);
      expect(
        memLimits,
        isNotNull,
        reason: 'Expected imported shared memory in .wasm binary',
      );
      expect(memLimits!.flags & 0x03, equals(0x03));
      expect(memLimits.maxPages, equals(kExpectedSharedWasmMaxPages));
    });

    test('Production Nginx, Caddy, and S3MockEngine expose all required S3nomi CORS headers without x-s3nomi-* wildcards', () {
      final nginxConf = File('deploy/nginx/s3nomi.conf').readAsStringSync();
      final caddyConf = File('deploy/caddy/Caddyfile').readAsStringSync();

      const requiredExposedHeaders = <String>[
        'etag',
        'content-range',
        'accept-ranges',
        'content-length',
        'x-amz-request-id',
        'x-amz-meta-datamap',
        'x-amz-meta-batch-offset',
        'x-amz-meta-file-length',
        'x-s3nomi-tenant-id',
        'x-s3nomi-tenant-used-bytes',
        'x-s3nomi-tenant-quota-bytes',
        'x-s3nomi-tenant-monthly-used-bytes',
        'x-s3nomi-tenant-monthly-quota-bytes',
      ];

      for (final (label, conf) in <_NamedConf>[
        ('deploy/nginx/s3nomi.conf', nginxConf),
        ('deploy/caddy/Caddyfile', caddyConf),
      ]) {
        final lower = conf.toLowerCase();
        expect(lower, contains('cross-origin-opener-policy'), reason: label);
        expect(lower, contains('same-origin'), reason: label);
        expect(lower, contains('cross-origin-embedder-policy'), reason: label);
        expect(lower, contains('require-corp'), reason: label);
        expect(lower, contains('cross-origin-resource-policy'), reason: label);
        expect(lower, contains('cross-origin'), reason: label);
        expect(lower, contains('cache-control'), reason: label);
        expect(lower, contains('access-control-expose-headers'), reason: label);
        for (final line in conf.split('\n')) {
          final trimmed = line.trim();
          if (trimmed.startsWith('#')) continue;
          expect(
            trimmed.toLowerCase().contains('x-s3nomi-*'),
            isFalse,
            reason:
                '$label must enumerate x-s3nomi-tenant-* headers explicitly instead of x-s3nomi-*',
          );
        }
        for (final h in requiredExposedHeaders) {
          expect(
            lower,
            contains(h),
            reason: '$label missing exposed header $h',
          );
        }
      }

      expect(
        kS3MockCorsExposedHeaders.map((h) => h.toLowerCase()).toSet(),
        containsAll(requiredExposedHeaders),
        reason: 'S3MockEngine CORS exposed headers must stay in lockstep with reverse-proxy configs',
      );
    });
  });

  group('Native Platform Packaging, Manifests & Cargokit Hygiene', () {
    test('Linux GTK & Windows Win32 runners, manifests, icons, Keychain, and Cargokit scripts use com.s3nomi.app and pass CMake configure', () async {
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
      expect(
        iconBytes.sublist(0, 8),
        equals(<int>[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
      );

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
      expect(
        icoFile.readAsBytesSync().sublist(0, 4),
        equals(<int>[0x00, 0x00, 0x01, 0x00]),
      );

      for (final dirName in <String>['linux', 'windows']) {
        for (final entity in Directory(
          dirName,
        ).listSync(recursive: true, followLinks: false)) {
          if (entity is File &&
              !entity.path.contains('/ephemeral/') &&
              (entity.path.endsWith('.cmake') ||
                  entity.path.endsWith('CMakeLists.txt') ||
                  entity.path.endsWith('.cc') ||
                  entity.path.endsWith('.cpp') ||
                  entity.path.endsWith('.h') ||
                  entity.path.endsWith('.rc') ||
                  entity.path.endsWith('.manifest') ||
                  entity.path.endsWith('.desktop'))) {
            final src = entity.readAsStringSync();
            expect(
              src,
              isNot(contains('com.example')),
              reason:
                  'Found forbidden com.example identifier in ${entity.path}',
            );
            expect(
              src,
              isNot(contains('com.autonomi')),
              reason:
                  'Found third-party com.autonomi identifier in ${entity.path}',
            );
          }
        }
      }

      final platformIoSrc = File('lib/src/utils/platform_io_io.dart')
          .readAsStringSync();
      expect(platformIoSrc, contains('if (!Platform.isWindows)'));
      final webTestServersSrc = File('test_driver/web_test_servers.dart')
          .readAsStringSync();
      expect(webTestServersSrc, contains('if (!Platform.isWindows)'));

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
      );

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
          );
        }
      }
    });

    test('macOS, iOS, and Android manifests, entitlements, Xcode/Gradle configs, and native bridges use com.s3nomi.app', () {
      final releaseEnt = File('macos/Runner/Release.entitlements')
          .readAsStringSync();
      final debugEnt = File('macos/Runner/DebugProfile.entitlements')
          .readAsStringSync();
      for (final ent in <String>[releaseEnt, debugEnt]) {
        expect(ent, contains('<key>com.apple.security.app-sandbox</key>'));
        expect(ent, contains('<key>com.apple.security.network.client</key>'));
        expect(
          ent,
          contains('<key>com.apple.security.files.downloads.read-write</key>'),
        );
        expect(
          ent,
          contains(
            '<key>com.apple.security.files.user-selected.read-write</key>',
          ),
        );
      }
      expect(releaseEnt, isNot(contains('com.apple.security.cs.allow-jit')));
      expect(releaseEnt, isNot(contains('com.apple.security.network.server')));
      expect(debugEnt, contains('<key>com.apple.security.cs.allow-jit</key>'));
      expect(
        debugEnt,
        contains('<key>com.apple.security.network.server</key>'),
      );

      final appInfo = File('macos/Runner/Configs/AppInfo.xcconfig')
          .readAsStringSync();
      expect(appInfo, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app'));
      expect(appInfo, contains('S3nomi Contributors'));
      expect(appInfo, isNot(contains('com.example')));
      expect(appInfo, isNot(contains('com.autonomi')));
      expect(appInfo, isNot(contains('s3nomiApp')));

      final macPbx = File('macos/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      final iosPbx = File('ios/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      expect(
        macPbx,
        contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app.RunnerTests;'),
      );
      expect(macPbx, contains('ORGANIZATIONNAME = "S3nomi";'));
      expect(macPbx, isNot(contains('ORGANIZATIONNAME = "Autonomi"')));
      expect(macPbx, isNot(contains('s3nomiApp')));
      expect(iosPbx, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app;'));
      expect(
        iosPbx,
        contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app.RunnerTests;'),
      );
      expect(iosPbx, contains('ORGANIZATIONNAME = "S3nomi";'));
      expect(iosPbx, isNot(contains('ORGANIZATIONNAME = "Autonomi"')));
      expect(iosPbx, isNot(contains('s3nomiApp')));
      expect(macPbx, contains('PrivacyInfo.xcprivacy in Resources'));
      expect(iosPbx, contains('PrivacyInfo.xcprivacy in Resources'));
      expect(macPbx, contains('S3nomiKeychainHandler.swift in Sources'));
      expect(iosPbx, contains('S3nomiKeychainHandler.swift in Sources'));
      expect(macPbx, contains('../../ios/Runner/S3nomiKeychainHandler.swift'));

      final iosPlist = File('ios/Runner/Info.plist').readAsStringSync();
      final macPlist = File('macos/Runner/Info.plist').readAsStringSync();
      expect(iosPlist, contains('<string>S3nomi</string>'));
      expect(macPlist, contains('<string>S3nomi</string>'));
      expect(
        RegExp(r'<key>ITSAppUsesNonExemptEncryption</key>\s*<false/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>ITSAppUsesNonExemptEncryption</key>\s*<false/>')
            .hasMatch(macPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>UIFileSharingEnabled</key>\s*<true/>').hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>LSSupportsOpeningDocumentsInPlace</key>\s*<true/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsArbitraryLoads</key>\s*<false/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsLocalNetworking</key>\s*<true/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsLocalNetworking</key>\s*<true/>')
            .hasMatch(macPlist),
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
        expect(
          privacy,
          isNot(
            contains(
              '<string>NSPrivacyAccessedAPICategorySystemBootTime</key>',
            ),
          ),
        );
        expect(
          '<string>'.allMatches(privacy).length,
          equals('</string>'.allMatches(privacy).length),
        );
        expect(
          '<key>'.allMatches(privacy).length,
          equals('</key>'.allMatches(privacy).length),
        );
      }

      final macPodspec = File('rust_builder/macos/rust_lib_s3nomi_app.podspec')
          .readAsStringSync();
      final iosPodspec = File('rust_builder/ios/rust_lib_s3nomi_app.podspec')
          .readAsStringSync();
      expect(macPodspec, contains("s.platform = :osx, '12.0'"));
      expect(iosPodspec, contains("s.platform = :ios, '15.0'"));
      expect(File('rust_builder/cargokit/LICENSE').existsSync(), isTrue);
      for (final podspec in <String>[macPodspec, iosPodspec]) {
        expect(
          podspec,
          contains("s.license          = { :file => '../cargokit/LICENSE' }"),
        );
        expect(podspec, isNot(contains('example.com')));
        expect(podspec, isNot(contains('autonomi.com')));
        expect(podspec, isNot(contains('Your Company')));
        expect('s.pod_target_xcconfig'.allMatches(podspec).length, equals(1));
      }

      final buildPodSh = File('rust_builder/cargokit/build_pod.sh')
          .readAsStringSync();
      expect(
        RegExp(r'^\s*env\s*$', multiLine: true).hasMatch(buildPodSh),
        isFalse,
      );
      expect(buildPodSh, contains('MACOSX_DEPLOYMENT_TARGET'));
      expect(buildPodSh, contains('IPHONEOS_DEPLOYMENT_TARGET'));
      expect(
        Process.runSync('sh', <String>[
          '-n',
          'rust_builder/cargokit/build_pod.sh',
        ]).exitCode,
        equals(0),
      );

      final builderDart = File(
        'rust_builder/cargokit/build_tool/lib/src/builder.dart',
      ).readAsStringSync();
      expect(builderDart, contains('_buildDarwinEnv'));
      expect(builderDart, contains('MACOSX_DEPLOYMENT_TARGET'));
      expect(builderDart, contains('IPHONEOS_DEPLOYMENT_TARGET'));

      // Android Manifest, Network Security, Backup, Gradle & AGP 9
      final androidManifest = File('android/app/src/main/AndroidManifest.xml')
          .readAsStringSync();
      expect(
        androidManifest,
        contains('<uses-permission android:name="android.permission.INTERNET"'),
      );
      expect(androidManifest, contains('android:allowBackup="false"'));
      expect(androidManifest, contains('android:fullBackupContent="false"'));
      expect(
        androidManifest,
        contains('android:dataExtractionRules="@xml/data_extraction_rules"'),
      );
      expect(
        androidManifest,
        contains(
          'android:networkSecurityConfig="@xml/network_security_config"',
        ),
      );
      expect(androidManifest, contains('android:label="S3nomi"'));
      expect(
        androidManifest,
        contains('android.intent.action.OPEN_DOCUMENT_TREE'),
      );
      expect(
        androidManifest,
        contains('android.intent.action.CREATE_DOCUMENT'),
      );

      final netSec = File(
        'android/app/src/main/res/xml/network_security_config.xml',
      ).readAsStringSync();
      expect(netSec, contains('cleartextTrafficPermitted="false"'));
      expect(
        netSec,
        contains('<domain includeSubdomains="false">127.0.0.1</domain>'),
      );
      expect(
        netSec,
        contains('<domain includeSubdomains="false">localhost</domain>'),
      );

      final extractionRules = File(
        'android/app/src/main/res/xml/data_extraction_rules.xml',
      ).readAsStringSync();
      expect(extractionRules, contains('<cloud-backup>'));
      expect(extractionRules, contains('<device-transfer>'));

      final gradleKts = File('android/app/build.gradle.kts').readAsStringSync();
      expect(gradleKts, contains('namespace = "com.s3nomi.app"'));
      expect(gradleKts, contains('applicationId = "com.s3nomi.app"'));
      expect(gradleKts, contains('S3NOMI_ANDROID_KEYSTORE_PATH'));
      expect(gradleKts, contains('S3NOMI_REQUIRE_RELEASE_KEYSTORE'));
      expect(gradleKts, contains('signingConfigs.getByName("release")'));
      expect(gradleKts, contains('proguard-rules.pro'));
      expect(File('android/app/proguard-rules.pro').existsSync(), isTrue);
      expect(File('android/key.properties.example').existsSync(), isTrue);
      expect(
        Directory('android/app/src/main/kotlin/com/example').existsSync(),
        isFalse,
      );
      expect(
        Directory('android/app/src/main/kotlin/com/autonomi').existsSync(),
        isFalse,
      );

      for (final dirName in <String>['macos', 'ios', 'android']) {
        for (final entity in Directory(
          dirName,
        ).listSync(recursive: true, followLinks: false)) {
          if (entity is File &&
              (entity.path.endsWith('.plist') ||
                  entity.path.endsWith('.entitlements') ||
                  entity.path.endsWith('.xcconfig') ||
                  entity.path.endsWith('.pbxproj') ||
                  entity.path.endsWith('.swift') ||
                  entity.path.endsWith('.xcprivacy') ||
                  entity.path.endsWith('.kt') ||
                  entity.path.endsWith('.kts') ||
                  entity.path.endsWith('.xml') ||
                  entity.path.endsWith('.pro'))) {
            final src = entity.readAsStringSync();
            expect(
              src,
              isNot(contains('com.example')),
              reason:
                  'Found forbidden com.example identifier in ${entity.path}',
            );
            expect(
              src,
              isNot(contains('com.autonomi')),
              reason:
                  'Found third-party com.autonomi identifier in ${entity.path}',
            );
          }
        }
      }

      final rustBuilderGradle = File('rust_builder/android/build.gradle')
          .readAsStringSync();
      expect(rustBuilderGradle, contains('minSdkVersion 24'));
      expect(rustBuilderGradle, contains('JavaVersion.VERSION_17'));
      final cargokitPlugin = File('rust_builder/cargokit/gradle/plugin.gradle')
          .readAsStringSync();
      expect(cargokitPlugin, isNot(contains('compileSdkVersion.substring(8)')));
    });
  });

  group('Module Boundaries, Bridges, DRM Surface & Security Documentation Hygiene', () {
    test('Web interop, storage/keychain bridges, and test/support ownership preserve modular boundaries', () {
      final libDartFiles = Directory('lib')
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(libDartFiles, isNotEmpty);

      for (final file in libDartFiles) {
        final src = file.readAsStringSync();
        expect(
          src,
          isNot(contains('debugVerifyWebFileSystemAccessMocks')),
          reason:
              '${file.path} must not ship test-only FSA mock verifiers in lib/',
        );
        expect(
          src,
          isNot(contains('dart:js_interop_unsafe')),
          reason:
              '${file.path} must use typed dart:js_interop extension types instead of js_interop_unsafe',
        );
      }

      final modelsSrc = File('lib/src/models/web_transfer_models.dart')
          .readAsStringSync();
      for (final dto in <String>[
        'class WebDownloadObserver',
        'class WebFolderFileEntry',
        'class WebFolderDownloadResult',
        'class WebUploadFileSliceSource',
        'class WebPickedDirectoryForUpload',
      ]) {
        expect(modelsSrc, contains(dto));
        expect(
          File('lib/src/utils/platform_io_io.dart').readAsStringSync(),
          isNot(contains(dto)),
        );
        expect(
          File('lib/src/utils/platform_io_web.dart').readAsStringSync(),
          isNot(contains(dto)),
        );
      }

      expect(
        File('lib/src/utils/platform_io_web.dart').readAsLinesSync().length,
        lessThanOrEqualTo(15),
      );
      for (final requiredPath in <String>[
        'lib/src/utils/web/fsa_dom_types.dart',
        'lib/src/utils/web/web_file_pickers.dart',
        'lib/src/utils/web/web_stream_downloads.dart',
        'lib/src/utils/web/web_staging_fs.dart',
        'test/support/s3_mock_engine.dart',
        'test/support/s3_mock_server.dart',
        'test/support/async_pump.dart',
        'test/support/s3nomi_fixture.dart',
        'test/support/web_fsa_mock_verifier.dart',
        'test/support/web_fsa_mock_verifier_io.dart',
        'test/support/web_fsa_mock_verifier_web.dart',
      ]) {
        expect(
          File(requiredPath).existsSync(),
          isTrue,
          reason: 'Missing canonical module $requiredPath',
        );
      }

      expect(modelsSrc, contains('kWebStreamChunkBytes'));
      expect(modelsSrc, contains('kMaxWebBlobDownloadBytes'));

      final pickersSrc = File('lib/src/utils/web/web_file_pickers.dart')
          .readAsStringSync();
      expect(
        pickersSrc,
        contains("input.removeEventListener('change', onChangeJs)"),
      );
      expect(
        pickersSrc,
        contains("input.removeEventListener('cancel', onCancelJs)"),
      );
      expect(
        pickersSrc,
        contains("jsWindowRemoveEventListener('focus', onWindowFocusJs)"),
      );

      // Verify test/test_helpers/ never imports upward from ../../integration_test/
      for (final entity in Directory('test/test_helpers').listSync()) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        expect(
          entity.readAsStringSync(),
          isNot(contains('integration_test/')),
          reason:
              '${entity.path} must re-export from ../support/ rather than ../../integration_test/',
        );
      }

      // Verify storage bridges & all 3 Web download sinks delegate streaming chunk pumps to pumpStreamingDownloadToSink
      for (final bridgePath in <String>[
        'lib/src/utils/android_saf_bridge.dart',
        'lib/src/utils/apple_storage_bridge.dart',
      ]) {
        final src = File(bridgePath).readAsStringSync();
        expect(src, contains('pumpStreamingDownloadToSink('));
        expect(src, isNot(contains('readNextStreamingDownloadChunk')));
      }
      final webDownloadsSrc = File(
        'lib/src/utils/web/web_stream_downloads.dart',
      ).readAsStringSync();
      expect(
        'pumpStreamingDownloadToSink('.allMatches(webDownloadsSrc).length,
        equals(3),
      );

      // Verify Darwin S3nomiKeychainHandler, Apple storage bridges, & Android ActivityResultContracts/SAF/Keystore boundaries
      final swiftHandlerSrc = File('ios/Runner/S3nomiKeychainHandler.swift')
          .readAsStringSync();
      expect(swiftHandlerSrc, contains('com.s3nomi.app.keychain'));
      expect(swiftHandlerSrc, contains('queue.async'));
      expect(swiftHandlerSrc, contains('DispatchQueue.main.async'));
      expect(swiftHandlerSrc, contains('#if os(iOS)'));
      expect(
        swiftHandlerSrc,
        contains('kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly'),
      );
      expect(swiftHandlerSrc, contains('SecItemUpdate'));
      expect(swiftHandlerSrc, contains('SecItemAdd'));
      expect(swiftHandlerSrc, contains('SecItemCopyMatching'));
      expect(swiftHandlerSrc, contains('SecItemDelete'));

      final iosAppDelegate = File('ios/Runner/AppDelegate.swift')
          .readAsStringSync();
      expect(iosAppDelegate, contains('com.s3nomi.app/apple_storage'));
      expect(iosAppDelegate, contains('UIDocumentPickerViewController'));
      expect(iosAppDelegate, contains('startAccessingSecurityScopedResource'));
      expect(iosAppDelegate, contains('stopAccessingSecurityScopedResource'));

      final macWindow = File('macos/Runner/MainFlutterWindow.swift')
          .readAsStringSync();
      expect(macWindow, contains('com.s3nomi.app/apple_storage'));
      expect(macWindow, contains('resolvingSymlinksInPath'));
      expect(macWindow, contains('ioQueue.async'));
      expect(macWindow, contains('DispatchQueue.main.async'));

      for (final (darwinRunner, src) in <(String, String)>[
        ('ios/Runner/AppDelegate.swift', iosAppDelegate),
        ('macos/Runner/MainFlutterWindow.swift', macWindow),
      ]) {
        expect(src, contains('S3nomiKeychainHandler'), reason: darwinRunner);
        for (final secCall in <String>[
          'SecItemCopyMatching',
          'SecItemAdd',
          'SecItemUpdate',
          'SecItemDelete',
        ]) {
          expect(
            src,
            isNot(contains(secCall)),
            reason:
                '$darwinRunner must delegate $secCall to S3nomiKeychainHandler',
          );
        }
      }

      final mainActivityLines = File(
        'android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt',
      ).readAsLinesSync();
      expect(mainActivityLines.length, lessThanOrEqualTo(160));
      final mainActivitySrc = mainActivityLines.join('\n');
      expect(mainActivitySrc, contains('package com.s3nomi.app'));
      expect(mainActivitySrc, contains('com.s3nomi.app/storage'));
      expect(mainActivitySrc, contains('FlutterFragmentActivity'));
      expect(
        mainActivitySrc,
        contains('ActivityResultContracts.StartActivityForResult'),
      );
      expect(mainActivitySrc, contains('registerForActivityResult'));
      expect(mainActivitySrc, contains('Intent.ACTION_CREATE_DOCUMENT'));
      expect(mainActivitySrc, contains('Intent.ACTION_OPEN_DOCUMENT_TREE'));
      expect(mainActivitySrc, isNot(contains('startActivityForResult')));
      expect(mainActivitySrc, isNot(contains('onActivityResult')));
      expect(mainActivitySrc, isNot(contains('DEPRECATION')));

      final safHandlerSrc = File(
        'android/app/src/main/kotlin/com/s3nomi/app/SafStorageHandler.kt',
      ).readAsStringSync();
      expect(safHandlerSrc, contains('package com.s3nomi.app'));
      expect(safHandlerSrc, contains('directoryCache'));
      expect(safHandlerSrc, contains('queryDirectoryChildrenByName'));
      expect(safHandlerSrc, contains('putIfAbsent'));

      final keystoreHandlerSrc = File(
        'android/app/src/main/kotlin/com/s3nomi/app/AndroidKeystoreHandler.kt',
      ).readAsStringSync();
      expect(keystoreHandlerSrc, contains('package com.s3nomi.app'));
      expect(keystoreHandlerSrc, contains('com.s3nomi.app.keystore_master_v1'));
      expect(keystoreHandlerSrc, contains('com.s3nomi.app.keystore_blobs_v1'));
      expect(keystoreHandlerSrc, contains('AES/GCM/NoPadding'));
      expect(keystoreHandlerSrc, contains('plain.fill(0)'));
    });

    test('Legacy template shims, SQLite docs, removed FFI/offline-sandbox APIs, and unencrypted vault keys are absent', () {
      expect(File('rust/src/api/simple.rs').existsSync(), isFalse);
      expect(File('lib/src/rust/api/simple.dart').existsSync(), isFalse);
      expect(File('lib/src/models/app_state.dart').existsSync(), isFalse);

      for (final docPath in [
        'rust/build.rs',
        'AGENT.md',
        'README.md',
        'SETUP.md',
      ]) {
        final content = File(docPath).readAsStringSync();
        expect(
          content.toLowerCase(),
          isNot(contains('sqlite')),
          reason: '$docPath must not reference SQLite',
        );
        expect(content, isNot(contains('.sqlx')), reason: docPath);
        expect(content, isNot(contains('migrations/')), reason: docPath);
        expect(content, isNot(contains('init_db.sh')), reason: docPath);
      }

      // Public FFI surface contracts (no raw String DRM code input or legacy backdoors)
      final drmFfiSource = File('lib/src/rust/api/drm.dart').readAsStringSync();
      expect(drmFfiSource, isNot(contains('renderDrmViewportFromCode')));
      expect(drmFfiSource, contains('renderDrmViewportFromPayload'));
      expect(drmFfiSource, contains('renderDrmViewportFromS3Object'));

      final secureCodeDir = Directory('lib/src/views/secure_code');
      expect(secureCodeDir.existsSync(), isTrue);
      final secureCodeFiles = secureCodeDir
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(secureCodeFiles.length, greaterThanOrEqualTo(4));
      for (final file in <File>[
        File('lib/src/views/secure_code_view.dart'),
        ...secureCodeFiles,
      ]) {
        final secureSrc = file.readAsStringSync();
        expect(
          secureSrc,
          isNot(contains('renderDrmViewportFromCode')),
          reason: '${file.path} must not call renderDrmViewportFromCode',
        );
        expect(
          secureSrc,
          isNot(contains('initialCode')),
          reason: '${file.path} must not accept plaintext initialCode',
        );
      }

      final clientFfiSource = File('lib/src/rust/api/client.dart')
          .readAsStringSync();
      expect(clientFfiSource, isNot(contains('putObjectSync')));
      expect(clientFfiSource, isNot(contains('createObjectFromPayload')));
      expect(clientFfiSource, isNot(contains('autofillTestCredentials')));

      final widgetKeysSource = File('lib/src/constants/widget_keys.dart')
          .readAsStringSync();
      expect(widgetKeysSource, isNot(contains('btn_offline_demo')));

      final connectionDir = Directory('lib/src/views/connection');
      expect(connectionDir.existsSync(), isTrue);
      final connectionFiles = connectionDir
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(connectionFiles.length, greaterThanOrEqualTo(5));
      for (final file in <File>[
        File('lib/src/views/connection_view.dart'),
        ...connectionFiles,
      ]) {
        final connSrc = file.readAsStringSync();
        expect(
          connSrc,
          isNot(contains('btn_offline_demo')),
          reason: '${file.path} must not expose offline demo sandbox controls',
        );
        expect(
          connSrc,
          isNot(contains('autofillTestCredentials')),
          reason: '${file.path} must not call autofillTestCredentials',
        );
      }

      final folderModelsSource = File(
        'lib/src/models/folder_transfer_models.dart',
      ).readAsStringSync();
      expect(folderModelsSource, contains('final Uint8List? derivedKey'));
      expect(folderModelsSource, isNot(contains('passphrase')));

      final uploadStudioDir = Directory('lib/src/views/upload_studio');
      expect(uploadStudioDir.existsSync(), isTrue);
      final uploadStudioFiles = uploadStudioDir
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(uploadStudioFiles.length, greaterThanOrEqualTo(3));
      for (final file in <File>[
        File('lib/src/views/upload_dialog.dart'),
        ...uploadStudioFiles,
      ]) {
        final dialogSrc = file.readAsStringSync();
        expect(
          dialogSrc,
          isNot(contains('final String? passphrase')),
          reason: '${file.path} must not store nullable cleartext passphrase',
        );
        expect(
          dialogSrc,
          isNot(contains('final String passphrase')),
          reason: '${file.path} must not store cleartext passphrase',
        );
      }

      // Compile-time split-XOR vault shares & runtime integrity entry points in Rust
      final buildRsSource = File('rust/build.rs').readAsStringSync();
      expect(
        buildRsSource,
        isNot(contains('S3NOMI_DRM_PROTECTED_VAULT_KEY__')),
      );
      expect(buildRsSource, isNot(contains('s3nomi-drm-vault-aead-v1:')));
      expect(buildRsSource, contains('vault_key_share_1'));
      expect(buildRsSource, contains('vault_key_share_2'));
      expect(buildRsSource, contains('vault_key_share_3'));
      expect(buildRsSource, contains('vault_key_share_4'));
      expect(buildRsSource, contains('pub nonce: [u8; 12]'));
      expect(buildRsSource, contains('#[inline(never)]'));
      expect(buildRsSource, contains('std::hint::black_box'));

      final vaultRsSource = File('rust/src/drm/vault.rs').readAsStringSync();
      expect(
        vaultRsSource,
        isNot(contains('S3NOMI_DRM_PROTECTED_VAULT_KEY__')),
      );
      expect(vaultRsSource, isNot(contains('s3nomi-drm-vault-aead-v1:')));
      expect(vaultRsSource, contains('verify_runtime_integrity'));
      expect(vaultRsSource, contains('check_proc_status_tracer_pid'));
      expect(vaultRsSource, contains('check_preload_env_vars'));
    });

    test('29.11 & 29.52: SECURITY.md, PRIVACY.md, COMPLIANCE.md, THREAT_MODEL.md, DISCLAIMER.md, ACCESSIBILITY.md, README.md, and AGENT.md enforce v3 crypto, cleartext metadata disclosure, qualified HIPAA/SOC2/DRM scope, and ExcludeSemantics documentation', () {
      final securityDoc = File('SECURITY.md').readAsStringSync();
      final privacyDoc = File('PRIVACY.md').readAsStringSync();
      final complianceDoc = File('COMPLIANCE.md').readAsStringSync();
      final threatDoc = File('THREAT_MODEL.md').readAsStringSync();
      final disclaimerDoc = File('DISCLAIMER.md').readAsStringSync();
      final accessDoc = File('ACCESSIBILITY.md').readAsStringSync();
      final readmeDoc = File('README.md').readAsStringSync();
      final agentDoc = File('AGENT.md').readAsStringSync();

      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'THREAT_MODEL.md': threatDoc,
        'DISCLAIMER.md': disclaimerDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value,
          isNot(contains('m=4096')),
          reason: '${entry.key} must not reference retired 4 MiB v2 Argon2id',
        );
        expect(
          entry.value,
          isNot(contains('s3nomi-v2-master')),
          reason: '${entry.key} must not reference retired global v2 salt',
        );
        expect(
          entry.value,
          isNot(contains('s3nomi-v2-envelope-subkey')),
          reason: '${entry.key} must not reference retired v2 subkey domain',
        );
        expect(
          entry.value,
          isNot(contains('[16B Salt][12B Nonce]')),
          reason: '${entry.key} must not reference retired 44-byte v2 envelope',
        );
      }

      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value,
          contains('65,536 KiB'),
          reason: '${entry.key} must document 64 MiB (65,536 KiB) Argon2id',
        );
        expect(
          entry.value,
          contains('s3nomi-v3-argon2id-tenant-salt'),
          reason: '${entry.key} must document per-tenant Argon2id salt',
        );
        expect(
          entry.value,
          contains('s3nomi-v3-envelope-subkey:'),
          reason: '${entry.key} must document v3 BLAKE3 subkey PRF',
        );
        expect(
          entry.value,
          contains(r'S3N\x03'),
          reason: '${entry.key} must document S3N\\x03 v3 STREAM header',
        );
      }

      expect(
        securityDoc.toLowerCase(),
        isNot(contains('or unencrypted metadata')),
      );
      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'THREAT_MODEL.md': threatDoc,
        'DISCLAIMER.md': disclaimerDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value.toLowerCase(),
          contains('cleartext'),
          reason: '${entry.key} must disclose cleartext S3 metadata',
        );
        expect(
          entry.value.toLowerCase(),
          contains('filename'),
          reason: '${entry.key} must warn about filenames / object keys',
        );
        expect(
          entry.value,
          contains('ePHI'),
          reason: '${entry.key} must warn against ePHI in filenames/keys',
        );
      }
      expect(securityDoc, contains('plaintext_len + 48'));
      expect(threatDoc, contains('Threat I4'));

      expect(complianceDoc, isNot(contains('Safe Harbor Exempt')));
      expect(complianceDoc, isNot(contains('| **SOC 2 Type II** |')));
      expect(readmeDoc, isNot(contains('HIPAA Safe Harbor')));
      expect(complianceDoc, contains('Not Standalone HIPAA Certification'));
      expect(complianceDoc, contains('Not SOC 2 Audited'));
      expect(
        disclaimerDoc,
        contains('No Standalone HIPAA / SOC 2 Certification'),
      );

      expect(complianceDoc, contains('ExcludeSemantics(excluding: true)'));
      expect(
        complianceDoc,
        contains('Supports with Documented DRM Security Exception'),
      );
      expect(accessDoc, contains('ExcludeSemantics(excluding: true)'));
      expect(accessDoc, contains('drm_viewport_semantics'));
      expect(accessDoc, isNot(contains('fixedSize: Size.fromHeight(48)')));
      expect(privacyDoc, contains('AppPersistenceService'));
      expect(privacyDoc, contains('CA92.1'));
      expect(agentDoc, isNot(contains('maximum: 16384` WASM pages')));
      expect(agentDoc, contains('`maximum: 4096` WASM pages = `256 MiB`'));
    });
  });
}
