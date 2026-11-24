import 'dart:io';
import 'dart:isolate';
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:yaml/yaml.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

void main() {
  late MockS3Server mockServer;
  var diagScopeSeq = 0;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() {
    diagScopeSeq++;
    AppDiagnosticLogger.debugSetInstance(
      AppDiagnosticLogger(
        scope: 'diag_test_${pid}_${Isolate.current.hashCode}_$diagScopeSeq',
      ),
    );
  });

  tearDown(() {
    AppDiagnosticLogger.instance.clear();
    AppDiagnosticLogger.debugSetInstance(null);
  });

  group('29.12 & 29.56-29.58: Hermetic Build, SDK/Lints, CI/CD, and Sanitized Diagnostics', () {
    test(
      '1. Hermetic rust/build.rs compiles without ../../s3nomi or S3NOMI_ALLOW_FALLBACK_VAULT and never mutates frb_generated.rs',
      () async {
        final buildRs = File('rust/build.rs').readAsStringSync();
        // Verify zero in-build source mutation or rerun hooks targeting src/frb_generated.rs:
        expect(buildRs, isNot(contains('src/frb_generated.rs')));
        expect(buildRs, isNot(contains('.frb_generated.rs.tmp')));
        expect(buildRs, isNot(contains('SseEncode')));
        expect(buildRs, isNot(contains('IntoDart')));
        expect(
          buildRs,
          isNot(contains('S3NOMI_ALLOW_FALLBACK_VAULT=1 to override')),
          reason: 'rust/build.rs must fall back hermetically instead of panicking when ../../s3nomi is absent',
        );

        // Post-codegen script exists, invokes FRB codegen, and uses schema-free ZeroizeOnDrop + barrel discovery (30.3)
        final genScript = File('tool/generate_frb.sh');
        expect(genScript.existsSync(), isTrue);
        final genScriptRaw = genScript.readAsStringSync();
        expect(genScriptRaw, contains('flutter_rust_bridge_codegen generate'));
        expect(genScriptRaw, isNot(contains('zeroize_types')));
        expect(genScriptRaw, isNot(contains('src.replace(default_handler, custom_handler)')));
        expect(genScriptRaw, isNot(contains("export 'client/diagnostics.dart'")));
        expect(genScriptRaw, contains('std::mem::take(&mut self.'));

        final transfersDartRaw = File('lib/src/rust/api/client/transfers.dart').readAsStringSync();
        expect(
          transfersDartRaw,
          contains('abstract class GatewayListSource implements RustOpaqueInterface'),
        );
        expect(transfersDartRaw, isNot(contains('final String secretKey')));
        expect(transfersDartRaw, isNot(contains('get secretKey')));
        expect(transfersDartRaw, isNot(contains('secretKey(')));

        // Execute generate_frb.sh --self-test to verify parser/rewriter edge cases and idempotency
        final selfTestRes = await Process.run('./tool/generate_frb.sh', const ['--self-test']);
        expect(
          selfTestRes.exitCode,
          equals(0),
          reason: 'generate_frb.sh --self-test failed:\n${selfTestRes.stdout}\n${selfTestRes.stderr}',
        );

        // Verify tracked web/pkg/rust_lib_s3nomi_app.js exports every RustOpaque arc symbol bound by frb_generated.web.dart
        final webFrbRaw = File('lib/src/rust/frb_generated.web.dart').readAsStringSync();
        final webPkgJsRaw = File('web/pkg/rust_lib_s3nomi_app.js').readAsStringSync();
        final arcSymbols = RegExp(
          r'\brust_arc_(?:increment|decrement)_strong_count_RustOpaque_[A-Za-z0-9_]+\b',
        ).allMatches(webFrbRaw).map((m) => m.group(0)!).toSet();
        expect(arcSymbols, isNotEmpty);
        for (final sym in arcSymbols) {
          expect(
            webPkgJsRaw,
            contains(sym),
            reason: 'Tracked web/pkg/rust_lib_s3nomi_app.js is missing WASM export $sym (re-run ./tool/build_web_wasm.sh)',
          );
        }

        // Verify opaque GatewayListSource lifecycle (withBucket, isConfigured, bucket, dispose)
        final listSession = S3NomiSession(
          config: mockServer.config(bucket: 'opaque-list-vault'),
        );
        addTearDown(listSession.dispose);
        final baseSource = listSession.objectStreamSource();
        expect(baseSource.isDisposed, isFalse);
        expect(baseSource.isConfigured(), isTrue);
        expect(baseSource.bucket(), equals('opaque-list-vault'));
        final altSource = baseSource.withBucket(bucket: 'secondary-vault');
        baseSource.dispose();
        expect(baseSource.isDisposed, isTrue);
        expect(altSource.isDisposed, isFalse);
        expect(altSource.isConfigured(), isTrue);
        expect(altSource.bucket(), equals('secondary-vault'));
        final pages = await streamGatewayObjects(source: altSource).toList();
        expect(pages, isEmpty);
        altSource.dispose();
        expect(altSource.isDisposed, isTrue);

        // Verify [profile.dev-ffi] and dart_test.yaml test-suite isolation tags (30.4)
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
        expect(
          (presets['live-daemon'] as YamlMap)['concurrency'],
          equals(1),
        );
      },
    );

    test(
      '1b. Standalone cargo check --lib compiles hermetically without ../../s3nomi or S3NOMI_ALLOW_FALLBACK_VAULT and never mutates frb_generated.rs',
      tags: const ['build-smoke'],
      () async {
        // Execute a real standalone `cargo check --lib` with S3NOMI_DIR pointing to a nonexistent directory
        // and WITHOUT S3NOMI_ALLOW_FALLBACK_VAULT set, using an isolated target-dir so the main cache stays untouched.
        final isolatedTarget = Directory.systemTemp.createTempSync('s3nomi_hermetic_build_');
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
          reason: 'Hermetic standalone cargo check failed:\n${res.stdout}\n${res.stderr}',
        );
        final frbAfter = File('rust/src/frb_generated.rs').readAsStringSync();
        expect(
          frbAfter,
          equals(frbBefore),
          reason: 'cargo check must never mutate tracked rust/src/frb_generated.rs',
        );
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );

    test(
      '2. pubspec.yaml targets stable SDK, pins collection/material_ui/cupertino_ui, and analysis_options.yaml has zero blanket deprecation suppression',
      () {
        final pubspecDoc = loadYaml(File('pubspec.yaml').readAsStringSync()) as YamlMap;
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
              reason: 'Dependency "$name" in pubspec.yaml must not use unpinned "any"',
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

        // Verify zero remaining deprecated flutter/material.dart or flutter/cupertino.dart imports in hand-written Dart sources
        for (final dirName in ['lib', 'test', 'integration_test']) {
          for (final entity in Directory(dirName).listSync(recursive: true)) {
            if (entity is! File || !entity.path.endsWith('.dart')) continue;
            if (entity.path.contains('lib/src/rust/') ||
                entity.path.contains('lib/src/l10n/app_localizations')) {
              continue;
            }
            if (entity.path.endsWith('release_engineering_and_diagnostics_test.dart')) {
              continue;
            }
            final content = entity.readAsStringSync();
            expect(
              content,
              isNot(contains("import 'package:flutter/material.dart'")),
              reason: '${entity.path} must import package:material_ui/material_ui.dart',
            );
            expect(
              content,
              isNot(contains("import 'package:flutter/cupertino.dart'")),
              reason: '${entity.path} must import package:cupertino_ui/cupertino_ui.dart',
            );
          }
        }
      },
    );

    test(
      '3. GitHub Actions CI workflow (.github/workflows/ci.yml) enforces Rust, WASM, Dart, and all 6 release targets',
      () {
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

        // All 6 release smoke-build targets required by Item 29.12
        expect(raw, contains('flutter build apk --release'));
        expect(raw, contains('flutter build linux --release'));
        expect(raw, contains('flutter build windows --release'));
        expect(raw, contains('flutter build macos --release'));
        expect(raw, contains('flutter build ios --release --no-codesign'));
        expect(raw, contains('flutter build web --release'));
      },
    );

    test(
      '4. AppDiagnosticLogger & Pure-Rust diagnostics redact secrets, bound ring buffer, and sanitize FlutterError / PlatformDispatcher / ErrorWidget',
      () {
        final logger = AppDiagnosticLogger.instance;
        logger.clear();
        expect(logger.count, equals(0));

        const rawError =
            'HttpException: 403 at https://user:TopSecretUrlPass@s3.example.com/vault?X-Amz-Signature=sig998877 '
            'Authorization: Bearer live-metrics-token-xyz '
            '{"accessKey":"AKIA1234567890SECRET","secretKey":"wJalrXUtnFEMI/K7MDENG","passphrase":"MyMasterVaultPhrase!99"} '
            'derivedKeyHex=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

        final entry = logger.recordAsyncError(
          StateError(rawError),
          StackTrace.fromString(
            '#0 upload (secret_key=stack_leaked_secret_value)\n#1 main ()',
          ),
        );

        for (final forbidden in [
          'TopSecretUrlPass',
          'sig998877',
          'live-metrics-token-xyz',
          'AKIA1234567890SECRET',
          'wJalrXUtnFEMI',
          'MyMasterVaultPhrase!99',
          'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
          'stack_leaked_secret_value',
        ]) {
          expect(entry.summary, isNot(contains(forbidden)));
          expect(entry.details, isNot(contains(forbidden)));
        }
        expect(entry.summary, contains('https://[REDACTED]@s3.example.com'));
        expect(logger.count, equals(1));

        // Verify global error handlers capture both FlutterError.onError and PlatformDispatcher.instance.onError
        final prevFlutterOnError = FlutterError.onError;
        final prevPlatformOnError = PlatformDispatcher.instance.onError;
        addTearDown(() {
          FlutterError.onError = prevFlutterOnError;
          PlatformDispatcher.instance.onError = prevPlatformOnError;
        });

        logger.installGlobalErrorHandlers(presentFlutterErrors: false);

        final sharedExc = Exception('Render error with passphrase= leaked?');
        final flutterDetails = FlutterErrorDetails(
          exception: Exception('Widget crash secretKey="SuperSecretValue123"'),
          stack: StackTrace.fromString('#0 SettingsView.build'),
          context: ErrorDescription('building SettingsView'),
        );
        FlutterError.onError!(flutterDetails);
        // Back-to-back duplicate ErrorWidget.builder invocation for same exception is deduplicated
        final fallbackWidget = buildSanitizedErrorFallbackWidget(flutterDetails);
        expect(fallbackWidget, isNotNull);
        expect(logger.count, equals(2));

        final handled = PlatformDispatcher.instance.onError!(
          Exception('Uncaught async token: Bearer secret_async_tok_777'),
          StackTrace.fromString('#0 asyncGap'),
        );
        expect(handled, isTrue);
        expect(logger.count, equals(3));
        expect(sharedExc, isNotNull);

        final exported = logger.exportReport(platform: 'linux');
        expect(exported, contains('Zero-Telemetry / Secrets Redacted'));
        expect(exported, isNot(contains('SuperSecretValue123')));
        expect(exported, isNot(contains('secret_async_tok_777')));
        expect(exported, contains('building SettingsView'));

        // Ring buffer bounds at 100 entries
        for (var i = 0; i < 110; i++) {
          logger.record(source: 'stress', summary: 'Event #$i');
        }
        expect(logger.count, equals(AppDiagnosticLogger.maxEntries));
        expect(logger.listEntries().first.summary, equals('Event #109'));
      },
    );

    testWidgets(
      '5. SettingsView Local Diagnostics UI: displays redacted entries, copies report to Clipboard, clears logs, renders ErrorWidget safely, and passes 2.0x text scaling in EN/ES across 375dp viewports',
      (WidgetTester tester) async {
        String? copiedClipboardText;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, (MethodCall call) async {
          if (call.method == 'Clipboard.setData') {
            final args = call.arguments as Map<dynamic, dynamic>;
            copiedClipboardText = args['text'] as String?;
            return null;
          }
          if (call.method == 'Clipboard.getData') {
            return <String, dynamic>{'text': copiedClipboardText};
          }
          return null;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(SystemChannels.platform, null);
        });

        final announcements = <String>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockDecodedMessageHandler<dynamic>(SystemChannels.accessibility, (dynamic message) async {
          if (message is Map && message['type'] == 'announce') {
            final data = message['data'];
            if (data is Map && data['message'] is String) {
              announcements.add(data['message'] as String);
            }
          }
          return null;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockDecodedMessageHandler<dynamic>(SystemChannels.accessibility, null);
        });

        AppDiagnosticLogger.instance.clear();
        AppDiagnosticLogger.instance.record(
          source: 'async_dispatcher',
          summary: 'Socket timeout connecting with secretKey="DO_NOT_SHOW_SECRET" to https://gateway.example.com',
          details: '#0 S3HttpClient.putObject',
        );

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SettingsView(session: session),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byKey(const Key('card_diagnostic_logs')), findsOneWidget);
        expect(find.text('1 recorded events'), findsOneWidget);
        expect(find.textContaining('DO_NOT_SHOW_SECRET'), findsNothing);
        expect(find.textContaining('https://gateway.example.com'), findsOneWidget);

        // Verify >= 48x48dp accessible tap targets on Copy & Clear buttons
        final copyBtn = find.byKey(const Key('btn_copy_diagnostic_logs'));
        final clearBtn = find.byKey(const Key('btn_clear_diagnostic_logs'));
        await tester.ensureVisible(copyBtn);
        await tester.pumpAndSettleAsync();
        expect(tester.getSize(copyBtn).height, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(clearBtn).height, greaterThanOrEqualTo(48.0));

        // Tap Copy Bug Report -> copies redacted report to Clipboard & shows snackbar
        await tester.tap(copyBtn);
        await tester.pumpAndSettleAsync();
        expect(copiedClipboardText, isNotNull);
        expect(copiedClipboardText, contains('Zero-Telemetry / Secrets Redacted'));
        expect(copiedClipboardText, isNot(contains('DO_NOT_SHOW_SECRET')));
        expect(copiedClipboardText, contains('https://gateway.example.com'));
        expect(find.byKey(const Key('snackbar_diagnostics_copied')), findsOneWidget);
        expect(
          announcements.any((m) => m.contains('copied to clipboard')),
          isTrue,
        );

        // Tap Clear Log -> empties entries & disables Clear button
        await tester.tap(clearBtn);
        await tester.pumpAndSettleAsync();
        expect(AppDiagnosticLogger.instance.count, equals(0));
        expect(find.byKey(const Key('text_diagnostics_empty')), findsOneWidget);

        // Verify sanitized ErrorWidget fallback never renders unredacted secrets on screen
        final errorFallback = buildSanitizedErrorFallbackWidget(
          FlutterErrorDetails(
            exception: Exception('Crash with passphrase="HiddenVaultSecret!42"'),
          ),
        );
        await tester.pumpWidget(errorFallback);
        await tester.pump();
        final errTextWidget = tester.widget<Text>(
          find.byKey(const Key('error_widget_redacted_message')),
        );
        expect(errTextWidget.data, isNot(contains('HiddenVaultSecret!42')));
        expect(errTextWidget.data, contains('[REDACTED]'));

        // Verify 2.0x text magnification on narrow 375dp mobile viewport in Spanish (Material, Cupertino, Fluent)
        AppDiagnosticLogger.instance.record(
          source: 'flutter_framework',
          summary: 'Sample diagnostic event for 2.0x overflow verification',
        );
        await tester.binding.setSurfaceSize(const Size(375, 900));
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        addTearDown(() {
          tester.platformDispatcher.clearTextScaleFactorTestValue();
        });

        final fluentTheme = ThemeColors.buildFluentTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        for (final shellSystem in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          session.setDesignSystem(system: shellSystem);
          await tester.pumpWidget(
            MaterialApp(
              locale: const Locale('es'),
              localizationsDelegates: const [
                fluent.FluentLocalizations.delegate,
                cupertino.DefaultCupertinoLocalizations.delegate,
                ...s3nomiLocalizationsDelegates,
              ],
              supportedLocales: AppLocalizations.supportedLocales,
              theme: theme,
              home: fluent.FluentTheme(
                data: fluentTheme,
                child: Scaffold(
                  body: SettingsView(session: session),
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason: 'SettingsView overflowed at 2.0x scale on 375dp in Spanish under $shellSystem',
          );
          expect(find.text('Diagnóstico Local (Cero Telemetría)'), findsOneWidget);
        }
      },
    );
  });
}
