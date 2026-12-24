import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/utils/qr_camera_bridge.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/connection/keyless_onboarding_card.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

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

  group('Opaque GatewayListSource & Sanitized Local Diagnostics', () {
    test('Opaque GatewayListSource lifecycle (withBucket, isConfigured, bucket, dispose) operates without leaking secretKey to Dart', () async {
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
    });

    test('AppDiagnosticLogger & Pure-Rust diagnostics redact secrets, bound ring buffer, and sanitize FlutterError / PlatformDispatcher / ErrorWidget', () {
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

      for (var i = 0; i < 110; i++) {
        logger.record(source: 'stress', summary: 'Event #$i');
      }
      expect(logger.count, equals(AppDiagnosticLogger.maxEntries));
      expect(logger.listEntries().first.summary, equals('Event #109'));
    });

    testWidgets(
      'SettingsView Local Diagnostics UI: displays redacted entries, copies report to Clipboard, clears logs, renders ErrorWidget safely, and passes 2.0x text scaling in EN/ES across 375dp viewports',
      (WidgetTester tester) async {
        String? copiedClipboardText;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, (
              MethodCall call,
            ) async {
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
            .setMockDecodedMessageHandler<dynamic>(
              SystemChannels.accessibility,
              (dynamic message) async {
                if (message is Map && message['type'] == 'announce') {
                  final data = message['data'];
                  if (data is Map && data['message'] is String) {
                    announcements.add(data['message'] as String);
                  }
                }
                return null;
              },
            );
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockDecodedMessageHandler<dynamic>(
                SystemChannels.accessibility,
                null,
              );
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
            home: Scaffold(body: SettingsView(session: session)),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.settingsCategoryDiagnostics));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.cardDiagnosticLogs), findsOneWidget);
        expect(find.text('1 recorded events'), findsOneWidget);
        expect(find.textContaining('DO_NOT_SHOW_SECRET'), findsNothing);
        expect(
          find.textContaining('https://gateway.example.com'),
          findsOneWidget,
        );

        final copyBtn = find.byKey(AppKeys.btnCopyDiagnosticLogs);
        final clearBtn = find.byKey(AppKeys.btnClearDiagnosticLogs);
        await tester.ensureVisible(copyBtn);
        await tester.pumpAndSettleAsync();
        expect(tester.getSize(copyBtn).height, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(clearBtn).height, greaterThanOrEqualTo(48.0));

        await tester.tap(copyBtn);
        await tester.pumpAndSettleAsync();
        expect(copiedClipboardText, isNotNull);
        expect(
          copiedClipboardText,
          contains('Zero-Telemetry / Secrets Redacted'),
        );
        expect(copiedClipboardText, isNot(contains('DO_NOT_SHOW_SECRET')));
        expect(copiedClipboardText, contains('https://gateway.example.com'));
        expect(find.byKey(AppKeys.snackbarDiagnosticsCopied), findsOneWidget);
        expect(
          announcements.any((m) => m.contains('copied to clipboard')),
          isTrue,
        );

        await tester.tap(clearBtn);
        await tester.pumpAndSettleAsync();
        expect(AppDiagnosticLogger.instance.count, equals(0));
        expect(find.byKey(AppKeys.textDiagnosticsEmpty), findsOneWidget);

        final errorFallback = buildSanitizedErrorFallbackWidget(
          FlutterErrorDetails(
            exception: Exception(
              'Crash with passphrase="HiddenVaultSecret!42"',
            ),
          ),
        );
        await tester.pumpWidget(errorFallback);
        await tester.pump();
        final errTextWidget = tester.widget<Text>(
          find.byKey(AppKeys.errorWidgetRedactedMessage),
        );
        expect(errTextWidget.data, isNot(contains('HiddenVaultSecret!42')));
        expect(errTextWidget.data, contains('[REDACTED]'));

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
                child: Scaffold(body: SettingsView(session: session)),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          final diagTab = find.byKey(AppKeys.settingsCategoryDiagnostics);
          await tester.ensureVisible(diagTab);
          await tester.pumpAndSettleAsync();
          await tester.tap(diagTab);
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'SettingsView overflowed at 2.0x scale on 375dp in Spanish under $shellSystem',
          );
          expect(
            find.text('Diagnóstico Local (Cero Telemetría)'),
            findsOneWidget,
          );
        }
      },
    );

    test('AppDiagnosticLogger suppresses user cancellations and deduplicates rapid duplicate operational errors', () {
      final logger = AppDiagnosticLogger.instance;
      logger.clear();

      expect(
        logger.recordOperationalError(
          const QrCameraException(
            QrCameraFailureKind.cancelled,
            'User cancelled camera',
          ),
          source: 'qr_camera',
        ),
        isNull,
      );
      expect(
        logger.recordOperationalError(
          const TransferCancelledException('Transfer cancelled by user'),
          source: 'file_upload',
        ),
        isNull,
      );
      expect(
        logger.recordOperationalError(
          const S3nomiError(
            code: S3nomiErrorCode.cancelled,
            message: 'Cancelled',
          ),
          source: 'object_delete',
        ),
        isNull,
      );
      expect(logger.count, equals(0));

      final first = logger.recordOperationalError(
        const S3nomiError(
          code: S3nomiErrorCode.authFailed,
          message: 'DeleteObject 403 AccessDenied accessKey=AKIAIOSFODNN7EXAMPLE secretKey=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        ),
        source: 'object_delete',
      );
      final duplicate = logger.recordOperationalError(
        const S3nomiError(
          code: S3nomiErrorCode.authFailed,
          message: 'DeleteObject 403 AccessDenied accessKey=AKIAIOSFODNN7EXAMPLE secretKey=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        ),
        source: 'object_delete',
      );
      expect(first, isNotNull);
      expect(duplicate, isNull);
      expect(logger.count, equals(1));
      expect(first!.summary, isNot(contains('AKIAIOSFODNN7EXAMPLE')));
      expect(first.summary, isNot(contains('wJalrXUtnFEMI')));
      expect(first.details, contains('[code=authFailed]'));
    });

    testWidgets(
      'Caught QR camera failure and S3 deleteObject 403 AccessDenied are recorded with secrets redacted and displayed in SettingsView Diagnostics',
      (WidgetTester tester) async {
        final logger = AppDiagnosticLogger.instance;
        logger.clear();

        // 1. Trigger a caught QR camera permissionDenied failure in KeylessOnboardingCard.
        QrCameraBridge.debugIsSupportedOverride = true;
        addTearDown(() {
          QrCameraBridge.debugIsSupportedOverride = null;
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(QrCameraBridge.channel, null);
        });
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
              throw PlatformException(
                code: 'camera_permission_denied',
                message: 'Camera denied for key=AKIA9988776655DENIED',
              );
            });

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'diag-ops-bucket'),
        );
        addTearDown(session.dispose);

        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: KeylessOnboardingCard(
                  session: session,
                  isBusy: false,
                  isStartingPairing: false,
                  isPollingPairing: false,
                  activePairingInfo: null,
                  pairingRemainingSeconds: 0,
                  clipboardScrubbedNoticeVisible: false,
                  onClipboardScrubbed: () {},
                  onImportClaimQr: (_) async {},
                  onImportClaimQrLumaFrame: (_) async {},
                  onImportKitPath: (_) async {},
                  onImportKitBytes: (_) async {},
                  onUnlockWithBip39: (_) async {},
                  onStartPairingSession: (_) async {},
                  onPollPairingNow: () async {},
                  onCancelPairingSession: () {},
                  onLocalError: (_) {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnScanOnboardingQrCamera),
        );
        await tester.tap(find.byKey(AppKeys.btnScanOnboardingQrCamera));
        await tester.pumpAndSettleAsync();

        // 2. Trigger a caught S3 deleteObject 403 AccessDenied error via SingleFileTransferService
        //    using MockS3Server + S3MockFaultRule.
        final denyConfig = mockServer.config(
          bucket: 'diag-ops-bucket',
          accessKey: 'AKIA9988776655DELETE',
          secretKey: 'wJalrXUtnFEMI/K7MDENG/secret',
          passphrase: 'DiagTestPassphrase!99',
          reset: false,
        );
        mockServer.addFaultRule(
          S3MockFaultRule(
            method: 'DELETE',
            pathPrefix: '/diag-ops-bucket/',
            statusCode: HttpStatus.forbidden,
            s3ErrorCode: 'AccessDenied',
            s3ErrorMessage:
                'Delete forbidden for accessKey=AKIA9988776655DELETE',
          ),
        );
        addTearDown(mockServer.clearFaultRules);
        final denySession = S3NomiSession(config: denyConfig);
        addTearDown(denySession.dispose);
        await tester.runAsync(() async {
          final status = await denySession.verifyAndConnect();
          expect(status.isConnected, isTrue);
          mockServer.seedObject(
            denySession,
            ObjectMetadata(
              key: 'secret-report.txt',
              sizeBytes: BigInt.from(12),
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(12),
              dataMap: 'spooled',
              lastModifiedEpochMs: 1700000000000,
            ),
            bucket: 'diag-ops-bucket',
          );
        });

        final host = ExplorerTransferHost(
          getSession: () => denySession,
          getBucketSwitchGeneration: () => 0,
          getCurrentPrefix: () => '',
          setCurrentPrefixRaw: (_) {},
          getSubfolders: () => const <String>[],
          getFastMode: () => false,
          getSyncInProgress: () => false,
          getMaxWorkers: () => 1,
          isMounted: () => true,
          isSameBucketSession: (b, g) => b == 'diag-ops-bucket' && g == 0,
          refreshLocalState: () {},
          loadStateFromRust: ({bool syncGateway = false}) async {},
          syncRemotePrefixIntoSession: (_, _) async {},
        );
        final controller = ExplorerTransferController();
        addTearDown(controller.dispose);
        final transferService = SingleFileTransferService(
          host: host,
          controller: controller,
        );

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Builder(
                builder: (ctx) => ElevatedButton(
                  key: const Key('trigger_delete_403'),
                  onPressed: () {
                    unawaited(
                      transferService.deleteObject(
                        ctx,
                        'secret-report.txt',
                        bucket: 'diag-ops-bucket',
                      ),
                    );
                  },
                  child: const Text('Delete'),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('trigger_delete_403')));
        await tester.runAsync(() async {
          for (var i = 0; i < 40 && logger.count < 2; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        final entries = logger.listEntries();
        expect(entries.length, equals(2));
        expect(entries.any((e) => e.source == 'qr_camera'), isTrue);
        expect(entries.any((e) => e.source == 'object_delete'), isTrue);
        for (final entry in entries) {
          expect(entry.summary, isNot(contains('AKIA9988776655DENIED')));
          expect(entry.summary, isNot(contains('AKIA9988776655DELETE')));
        }

        // 3. Open SettingsView -> Diagnostics and confirm both entries render.
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SettingsView(session: session)),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.settingsCategoryDiagnostics));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.cardDiagnosticLogs), findsOneWidget);
        expect(find.text('2 recorded events'), findsOneWidget);
        expect(find.textContaining('qr_camera'), findsWidgets);
        expect(find.textContaining('object_delete'), findsWidgets);
        expect(find.textContaining('AKIA9988776655DENIED'), findsNothing);
      },
    );
  });
}
