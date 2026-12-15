@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

Future<void> _expandAdvancedManualEntry(WidgetTester tester) async {
  if (find.byKey(AppKeys.btnConnect).evaluate().isEmpty) {
    await tester.ensureVisible(
      find.byKey(AppKeys.connectionTabAdvanced),
    );
    await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
    await tester.pumpAndSettleAsync();
  }
}

void main() {
  setUpAll(() async {
    await initTestRustLib();
  });

  setUp(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    AppPersistenceService.debugSetInstance(
      AppPersistenceService(
        prefs: InMemoryPreferencesBackend(),
        keychain: InMemoryKeychainBackend(isSupported: false),
      ),
    );
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    AppPersistenceService.debugSetInstance(null);
  });

  group('Local Dev Server Sandbox Gating & Fjall Database Persistence', () {
    test('resolveShowDevLocalServerLauncher strictly blocks Web, mobile, and end-user releases', () {
      // 1. Web is ALWAYS false regardless of flags, overrides, or debug mode
      for (final p in TargetPlatform.values) {
        expect(
          ConnectionView.resolveShowDevLocalServerLauncher(
            isWeb: true,
            platform: p,
            isDebugMode: true,
            hasEnvFlag: true,
            envFlagValue: true,
            binariesAvailable: true,
            override: true,
          ),
          isFalse,
          reason: 'Web ($p) must never render btn_start_local_server',
        );
      }

      // 2. Mobile / non-desktop OSes (Android, iOS, Fuchsia) are ALWAYS false
      for (final mobile in [
        TargetPlatform.android,
        TargetPlatform.iOS,
        TargetPlatform.fuchsia,
      ]) {
        expect(
          ConnectionView.resolveShowDevLocalServerLauncher(
            isWeb: false,
            platform: mobile,
            isDebugMode: true,
            hasEnvFlag: true,
            envFlagValue: true,
            binariesAvailable: true,
            override: true,
          ),
          isFalse,
          reason: '$mobile must never render btn_start_local_server',
        );
      }

      // 3. Desktop platforms (Linux, macOS, Windows)
      for (final desktop in [
        TargetPlatform.linux,
        TargetPlatform.macOS,
        TargetPlatform.windows,
      ]) {
        // Production release without S3NOMI_ENABLE_DEV_SERVER -> false even if binaries exist
        expect(
          ConnectionView.resolveShowDevLocalServerLauncher(
            isWeb: false,
            platform: desktop,
            isDebugMode: false,
            hasEnvFlag: false,
            envFlagValue: false,
            binariesAvailable: true,
          ),
          isFalse,
        );

        // Production/sandbox build with --dart-define=S3NOMI_ENABLE_DEV_SERVER=true -> true
        expect(
          ConnectionView.resolveShowDevLocalServerLauncher(
            isWeb: false,
            platform: desktop,
            isDebugMode: false,
            hasEnvFlag: true,
            envFlagValue: true,
            binariesAvailable: false,
          ),
          isTrue,
        );

        // Desktop debug without local binaries -> false
        expect(
          ConnectionView.resolveShowDevLocalServerLauncher(
            isWeb: false,
            platform: desktop,
            isDebugMode: true,
            hasEnvFlag: false,
            envFlagValue: false,
            binariesAvailable: false,
          ),
          isFalse,
        );

        // Desktop debug with local binaries detected -> true
        expect(
          ConnectionView.resolveShowDevLocalServerLauncher(
            isWeb: false,
            platform: desktop,
            isDebugMode: true,
            hasEnvFlag: false,
            envFlagValue: false,
            binariesAvailable: true,
          ),
          isTrue,
        );

        // Desktop debug explicitly disabled via --dart-define=S3NOMI_ENABLE_DEV_SERVER=false -> false
        expect(
          ConnectionView.resolveShowDevLocalServerLauncher(
            isWeb: false,
            platform: desktop,
            isDebugMode: true,
            hasEnvFlag: true,
            envFlagValue: false,
            binariesAvailable: true,
          ),
          isFalse,
        );
      }
    });

    testWidgets(
      'Mobile platforms (Android & iOS) never render btn_start_local_server even with override enabled',
      (tester) async {
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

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
              body: ConnectionView(
                session: session,
                onConnected: () {},
                enableDevServerOverride: true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnConnect), findsNothing);
        await _expandAdvancedManualEntry(tester);
        expect(find.byKey(AppKeys.btnConnect), findsOneWidget);
        expect(find.byKey(AppKeys.btnStartLocalServer), findsNothing);
        expect(find.byKey(AppKeys.cardDevLocalServerSandbox), findsNothing);
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{
        TargetPlatform.android,
        TargetPlatform.iOS,
      }),
    );

    testWidgets(
      'Desktop ConnectionView hides btn_start_local_server in production and renders accessible sandbox card at 2.0x scale in EN & ES',
      (tester) async {
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        // 1. Production desktop mode (override: false): hidden
        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                onConnected: () {},
                enableDevServerOverride: false,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnConnect), findsNothing);
        await _expandAdvancedManualEntry(tester);
        expect(find.byKey(AppKeys.btnConnect), findsOneWidget);
        expect(find.byKey(AppKeys.btnStartLocalServer), findsNothing);
        expect(find.byKey(AppKeys.cardDevLocalServerSandbox), findsNothing);

        // 2. Desktop developer sandbox mode at 375dp width & 2.0x WCAG AAA text scale (EN & ES)
        await tester.binding.setSurfaceSize(const Size(375, 900));
        addTearDown(() async {
          await tester.binding.setSurfaceSize(null);
        });

        session.setSpawnedServer(
          server: const LocalServerInfo(
            pid: 0,
            port: 59991,
            endpoint: 'http://127.0.0.1:59991',
            tenant: 'dev-tenant',
            bucket: 'dev-bucket',
            accessKey: 'AK_SANDBOX',
            secretKey: 'SK_SANDBOX',
            isRunning: true,
            message: 'active',
          ),
        );

        for (final locale in const [Locale('en'), Locale('es')]) {
          await tester.pumpWidget(
            MediaQuery(
              data: const MediaQueryData(
                size: Size(375, 900),
                textScaler: TextScaler.linear(2.0),
              ),
              child: MaterialApp(
                locale: locale,
                theme: theme,
                localizationsDelegates: s3nomiLocalizationsDelegates,
                supportedLocales: AppLocalizations.supportedLocales,
                home: Scaffold(
                  body: ConnectionView(
                    key: ValueKey('conn_dev_${locale.languageCode}'),
                    session: session,
                    onConnected: () {},
                    enableDevServerOverride: true,
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          await _expandAdvancedManualEntry(tester);
          expect(tester.takeException(), isNull);
          expect(find.byKey(AppKeys.cardDevLocalServerSandbox), findsOneWidget);
          expect(find.byKey(AppKeys.noticeDevServerSandbox), findsOneWidget);
          expect(find.byKey(AppKeys.btnStartLocalServer), findsOneWidget);
          expect(find.byKey(AppKeys.btnResetLocalDevSandbox), findsOneWidget);
          expect(
            tester.getSize(find.byKey(AppKeys.btnStartLocalServer)).height,
            greaterThanOrEqualTo(48.0),
          );
          expect(
            tester.getSize(find.byKey(AppKeys.btnResetLocalDevSandbox)).height,
            greaterThanOrEqualTo(48.0),
          );
          await _expandAdvancedManualEntry(tester);
          // Connect button appears above the developer sandbox card
          final connectDy = tester
              .getTopLeft(find.byKey(AppKeys.btnConnect))
              .dy;
          final devCardDy = tester
              .getTopLeft(find.byKey(AppKeys.cardDevLocalServerSandbox))
              .dy;
          expect(connectDy, lessThan(devCardDy));
        }

        session.stopSpawnedServer();
      },
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
    );

    testWidgets(
      'S3nomiApp exit/dispose/session-swap stops spawned daemon cleanly while preserving s3nomi.db & spool/, and explicit Reset Dev Sandbox DB requires confirmation',
      (tester) async {
        late final int port;
        late final Directory runDir;
        late final Directory dbDir;
        late final Directory spoolDir;
        final spawnedProcs = <Process>[];

        addTearDown(() {
          for (final p in spawnedProcs) {
            p.kill(ProcessSignal.sigkill);
          }
          if (runDir.existsSync()) {
            runDir.deleteSync(recursive: true);
          }
        });

        final proc = await tester.runAsync(() async {
          final sock = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          port = sock.port;
          await sock.close();

          runDir = Directory('${Directory.systemTemp.path}/s3nomi_srv_$port')
            ..createSync(recursive: true);
          dbDir = Directory('${runDir.path}/s3nomi.db')
            ..createSync(recursive: true);
          spoolDir = Directory('${runDir.path}/spool')
            ..createSync(recursive: true);
          File('${dbDir.path}/version').writeAsStringSync('2\n');
          File('${spoolDir.path}/important_spooled_chunk.bin')
              .writeAsBytesSync(const <int>[10, 20, 30, 40, 50]);

          final p = await Process.start('sh', [
            '-c',
            'sleep 60 # --db ${runDir.path}',
          ]);
          spawnedProcs.add(p);
          File('${runDir.path}/server.pid').writeAsStringSync('${p.pid}\n');
          return p;
        });
        expect(proc, isNotNull);
        final daemonPid = proc!.pid;
        expect(
          Process.runSync('kill', ['-0', '$daemonPid']).exitCode,
          equals(0),
        );

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        session.setSpawnedServer(
          server: LocalServerInfo(
            pid: daemonPid,
            port: port,
            endpoint: 'http://127.0.0.1:$port',
            tenant: 'dev-tenant',
            bucket: 'dev-bucket',
            accessKey: 'AK_EXIT_PERSIST',
            secretKey: 'SK_EXIT_PERSIST',
            isRunning: true,
            message: 'running',
          ),
        );

        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettleAsync();

        // Unmount S3nomiApp (simulating window close / app exit)
        await tester.runAsync(() async {
          await tester.pumpWidget(const SizedBox.shrink());
        });
        await tester.pumpAndSettleAsync();

        // Daemon must be stopped, server.pid removed, AND s3nomi.db + spool/ MUST survive!
        expect(
          Process.runSync('kill', ['-0', '$daemonPid']).exitCode,
          isNot(equals(0)),
        );
        expect(session.getSpawnedServer(), isNull);
        expect(File('${runDir.path}/server.pid').existsSync(), isFalse);
        expect(File('${dbDir.path}/version').existsSync(), isTrue);
        expect(
          File('${spoolDir.path}/important_spooled_chunk.bin')
              .readAsBytesSync(),
          equals(const <int>[10, 20, 30, 40, 50]),
        );

        // Verify forgetCredentials scrubs spawned_server accessKey & secretKey while retaining pid/port (29.69)
        session.setSpawnedServer(
          server: LocalServerInfo(
            pid: 0,
            port: port,
            endpoint: 'http://127.0.0.1:$port',
            tenant: 'dev-tenant',
            bucket: 'dev-bucket',
            accessKey: 'AK_SHOULD_BE_SCRUBBED',
            secretKey: 'SK_SHOULD_BE_SCRUBBED',
            isRunning: true,
            message: 'active',
          ),
        );
        session.forgetCredentials();
        final scrubbed = session.getSpawnedServer();
        expect(scrubbed, isNotNull);
        expect(scrubbed!.port, equals(port));
        expect(scrubbed.accessKey, isEmpty);
        expect(scrubbed.secretKey, isEmpty);
        session.stopSpawnedServer();

        // Also verify unmounting S3nomiApp after session.dispose() never throws StateError (29.69)
        final disposedSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        await tester.pumpWidget(S3nomiApp(session: disposedSession));
        await tester.pumpAndSettleAsync();
        disposedSession.dispose();
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);

        // Verify error path in ConnectionView._startLocalServer (invalid port 99999) preserves s3nomi.db & spool/ (29.68)
        ConnectionView.debugDevServerEnabledOverride = true;
        session.setSpawnedServer(
          server: LocalServerInfo(
            pid: 0,
            port: port,
            endpoint: 'http://127.0.0.1:$port',
            tenant: 'dev-tenant',
            bucket: 'dev-bucket',
            accessKey: 'AK_EXIT_PERSIST',
            secretKey: 'SK_EXIT_PERSIST',
            isRunning: true,
            message: 'stopped-earlier',
          ),
        );
        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettleAsync();
        await _expandAdvancedManualEntry(tester);

        final passField = find.byKey(AppKeys.inputPassphrase);
        await tester.ensureVisible(passField);
        await tester.enterText(passField, 'StrongVaultPassphrase!2026');
        final epField = find.byKey(AppKeys.inputEndpoint);
        await tester.ensureVisible(epField);
        await tester.enterText(epField, 'http://127.0.0.1:99999');
        await tester.pumpAndSettleAsync();

        final startBtn = find.byKey(AppKeys.btnStartLocalServer);
        await tester.ensureVisible(startBtn);
        await tester.tap(startBtn);
        await tester.pumpAndSettleAsync();

        expect(find.textContaining('Invalid port 99999'), findsOneWidget);
        expect(
          File('${dbDir.path}/version').existsSync(),
          isTrue,
          reason: 'Startup validation/launch error must not wipe existing s3nomi.db',
        );
        expect(
          File('${spoolDir.path}/important_spooled_chunk.bin').existsSync(),
          isTrue,
          reason:
              'Startup validation/launch error must not wipe existing spool/',
        );

        // Verify explicit Reset Dev Sandbox DB button cancels safely, then deletes only upon confirmation
        session.setSpawnedServer(
          server: LocalServerInfo(
            pid: 0,
            port: port,
            endpoint: 'http://127.0.0.1:$port',
            tenant: 'dev-tenant',
            bucket: 'dev-bucket',
            accessKey: 'AK_EXIT_PERSIST',
            secretKey: 'SK_EXIT_PERSIST',
            isRunning: true,
            message: 'active',
          ),
        );
        await tester.ensureVisible(epField);
        await tester.enterText(epField, 'http://127.0.0.1:$port');
        await tester.pumpAndSettleAsync();

        final resetBtn = find.byKey(AppKeys.btnResetLocalDevSandbox);
        await tester.ensureVisible(resetBtn);
        await tester.tap(resetBtn);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogResetLocalDevSandbox), findsOneWidget);

        // Cancel preserves database
        await tester.tap(find.byKey(AppKeys.btnCancelResetDevSandbox));
        await tester.pumpAndSettleAsync();
        expect(File('${dbDir.path}/version').existsSync(), isTrue);

        // Confirm purges temporary sandbox directory
        await tester.ensureVisible(resetBtn);
        await tester.tap(resetBtn);
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnConfirmResetDevSandbox));
        await tester.pumpAndSettleAsync();
        expect(runDir.existsSync(), isFalse);
        expect(session.getSpawnedServer(), isNull);

        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettleAsync();
        session.dispose();
      },
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
    );
  });
}
