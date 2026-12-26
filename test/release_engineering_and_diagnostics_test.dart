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
import 'package:s3nomi_app/src/views/connection/open_shared_link_card.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_catalog_controller.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:s3nomi_app/src/views/upload_studio/payload_studio_controller.dart';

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

    test('Share link fragments, guardian URIs, recovery tokens, and credentials are redacted across operational error sources and exported reports', () {
      final logger = AppDiagnosticLogger.instance;
      logger.clear();

      final secretSamples = <String>[
        'SECRET_CAPSULE_KEY_1234567890',
        'short=val+with/punct.123',
        'SECRET_GUARDIAN_SHARE_PAYLOAD',
        'SECRET_CLAIM_TOKEN_XYZ',
        'SECRET_KIT_TOKEN_ABC',
        'AKIAIOSFODNN7EXAMPLE',
        'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        'MySecretVaultPassphrase!',
      ];

      final redactedHttps = logger.redact(
        'Failed opening https://s3nomi.link/s/sh_abc#SECRET_CAPSULE_KEY_1234567890',
      );
      final redactedScheme = logger.redact(
        'Failed opening s3nomi://share/sh_abc#SECRET_CAPSULE_KEY_1234567890',
      );
      final redactedPunct = logger.redact(
        'Failed opening https://s3nomi.link/s/sh_abc#short=val+with/punct.123',
      );
      final redactedGuardian = logger.redact(
        'Bad QR s3nomi://guardian/v1/SECRET_GUARDIAN_SHARE_PAYLOAD',
      );
      final redactedClaim = logger.redact(
        'Bad claim s3nomi://claim/v1#SECRET_CLAIM_TOKEN_XYZ',
      );
      final redactedKit = logger.redact(
        'Bad kit s3nomi-kit-v1:SECRET_KIT_TOKEN_ABC',
      );

      expect(redactedHttps, contains('#[REDACTED]'));
      expect(redactedScheme, contains('#[REDACTED]'));
      expect(redactedPunct, contains('#[REDACTED]'));
      expect(redactedGuardian, contains('[REDACTED]'));
      expect(redactedClaim, contains('#[REDACTED]'));
      expect(redactedKit, contains('[REDACTED]'));
      for (final secret in secretSamples) {
        expect(redactedHttps, isNot(contains(secret)));
        expect(redactedScheme, isNot(contains(secret)));
        expect(redactedPunct, isNot(contains(secret)));
        expect(redactedGuardian, isNot(contains(secret)));
        expect(redactedClaim, isNot(contains(secret)));
        expect(redactedKit, isNot(contains(secret)));
      }

      final operationalCases = <(String, Object)>[
        (
          'open_shared_link',
          const S3nomiError(
            code: S3nomiErrorCode.shareCapsuleInvalid,
            message: 'Cannot open https://s3nomi.link/s/sh_abc#SECRET_CAPSULE_KEY_1234567890',
          ),
        ),
        (
          'open_shared_link',
          const S3nomiError(
            code: S3nomiErrorCode.streamInterrupted,
            message: 'Cannot open s3nomi://share/sh_abc#SECRET_CAPSULE_KEY_1234567890',
          ),
        ),
        (
          'explorer_gateway_sync',
          const S3nomiError(
            code: S3nomiErrorCode.authFailed,
            message: 'ListObjectsV2 failed accessKey=AKIAIOSFODNN7EXAMPLE secretKey=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
          ),
        ),
        (
          'payload_studio',
          const S3nomiError(
            code: S3nomiErrorCode.aeadDecryptionFailed,
            message: 'Encrypt failed passphrase=MySecretVaultPassphrase!',
          ),
        ),
        (
          'offline_oob_recovery',
          const S3nomiError(
            code: S3nomiErrorCode.vaultPassphraseMismatch,
            message:
                'Manifest unlock failed passphrase=MySecretVaultPassphrase!',
          ),
        ),
        (
          'guardian_setup_wizard',
          const S3nomiError(
            code: S3nomiErrorCode.guardianShareCorrupt,
            message: 'Mint failed s3nomi://guardian/v1/SECRET_GUARDIAN_SHARE_PAYLOAD',
          ),
        ),
      ];

      for (final (source, err) in operationalCases) {
        expect(
          logger.recordOperationalError(err, source: source),
          isNotNull,
          reason: 'Expected operational error for $source to be recorded',
        );
      }

      // Benign cancellations across these sources must record zero entries.
      for (final source in <String>[
        'explorer_gateway_sync',
        'open_shared_link',
        'offline_oob_recovery',
        'payload_studio',
        'guardian_setup_wizard',
      ]) {
        expect(
          logger.recordOperationalError(
            const S3nomiError(
              code: S3nomiErrorCode.cancelled,
              message: 'User cancelled',
            ),
            source: source,
          ),
          isNull,
        );
        expect(
          logger.recordOperationalError(
            const QrCameraException(
              QrCameraFailureKind.cancelled,
              'User cancelled camera',
            ),
            source: source,
          ),
          isNull,
        );
      }

      final entries = logger.listEntries();
      expect(entries.length, equals(operationalCases.length));
      final report = logger.exportReport();
      for (final (source, err) in operationalCases) {
        expect(report, contains(source));
        final code = S3nomiErrorFormatter.codeOf(err);
        expect(report, contains('[code=${code!.name}]'));
      }
      for (final secret in secretSamples) {
        for (final entry in entries) {
          expect(entry.summary, isNot(contains(secret)));
          expect(entry.details, isNot(contains(secret)));
        }
        expect(report, isNot(contains(secret)));
      }
    });

    test('Explorer gateway sync failure and Payload Studio load failure record redacted diagnostic events', () async {
      final logger = AppDiagnosticLogger.instance;
      logger.clear();

      final config = mockServer.config(
        bucket: 'diag-sync-bucket',
        accessKey: 'AKIA77665544SYNC',
        secretKey: 'wJalrXUtnFEMI/K7MDENG/syncsecret',
        passphrase: 'DiagSyncPassphrase!2026',
        reset: false,
      );
      final session = S3NomiSession(config: config);
      addTearDown(session.dispose);

      mockServer.addFaultRule(
        S3MockFaultRule(
          method: 'GET',
          pathPrefix: '/diag-sync-bucket',
          statusCode: HttpStatus.internalServerError,
          s3ErrorCode: 'InternalError',
          s3ErrorMessage: 'Sync exploded for accessKey=AKIA77665544SYNC',
        ),
      );
      addTearDown(mockServer.clearFaultRules);

      final catalog = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: 'diag-sync-bucket',
      );
      addTearDown(catalog.dispose);

      await catalog.loadStateFromRust(
        syncGateway: true,
        showSyncErrorSnackBar: true,
      );

      final studio = PayloadStudioController(
        session: session,
        bucket: 'diag-sync-bucket',
      );
      addTearDown(studio.dispose);
      final missingResult = studio.loadLocalFileFromPath(
        '/home/alice_medical_user/AKIA77665544STUDIO/patient_john_doe_report.pdf',
      );
      expect(missingResult, isA<PayloadStudioFileNotFound>());

      final piiEntriesAfterMissing = logger.listEntries();
      for (final item in piiEntriesAfterMissing) {
        expect(item.summary, isNot(contains('alice_medical_user')));
        expect(item.summary, isNot(contains('patient_john_doe_report.pdf')));
        expect(item.details, isNot(contains('alice_medical_user')));
        expect(item.details, isNot(contains('patient_john_doe_report.pdf')));
      }

      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_diag_sym_');
      addTearDown(() {
        if (tmpDir.existsSync()) tmpDir.deleteSync(recursive: true);
      });
      final targetFile = File('${tmpDir.path}/real.bin')
        ..writeAsBytesSync(<int>[1, 2, 3, 4]);
      final symLink = Link('${tmpDir.path}/patient_john_doe_symlink_chart.pdf')
        ..createSync(targetFile.path);
      final symlinkResult = studio.loadLocalFileFromPath(symLink.path);
      expect(symlinkResult, isA<PayloadStudioLoadFailed>());

      logger.recordOperationalError(
        const S3nomiError(
          code: S3nomiErrorCode.filesystemSecurity,
          message: r'Rejected path: C:\Users\dr_smith_clinic\My Medical Records\patient john record.pdf',
        ),
        source: 'folder_download',
      );

      final fallbackPreInit = AppDiagnosticLogger.debugFallbackRedactForTest(
        'pair=K7M4-9R2W-T8X3 {"vk_b64":"TopSecretVkBase64Value==","bip39_words":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"} '
        'path:/Volumes/Clinic_External_Drive/frank_patient/mri_scan.dcm',
      );
      expect(fallbackPreInit, isNot(contains('K7M4-9R2W-T8X3')));
      expect(fallbackPreInit, isNot(contains('TopSecretVkBase64Value')));
      expect(fallbackPreInit, isNot(contains('abandon abandon')));
      expect(fallbackPreInit, isNot(contains('Clinic_External_Drive')));
      expect(fallbackPreInit, isNot(contains('mri_scan.dcm')));

      final entries = logger.listEntries();
      expect(entries.any((e) => e.source == 'explorer_gateway_sync'), isTrue);
      expect(entries.any((e) => e.source == 'payload_studio'), isTrue);
      expect(entries.any((e) => e.source == 'folder_download'), isTrue);

      final report = logger.exportReport();
      expect(report, contains('explorer_gateway_sync'));
      expect(report, contains('payload_studio'));
      expect(report, contains('folder_download'));
      expect(report, isNot(contains('AKIA77665544SYNC')));
      expect(report, isNot(contains('AKIA77665544STUDIO')));
      expect(report, isNot(contains('syncsecret')));
      expect(report, isNot(contains(tmpDir.path)));
      expect(report, isNot(contains('patient_john_doe_symlink_chart.pdf')));
      expect(report, isNot(contains('alice_medical_user')));
      expect(report, isNot(contains('patient_john_doe_report.pdf')));
      expect(report, isNot(contains('dr_smith_clinic')));
      expect(report, isNot(contains('My Medical Records')));
      expect(report, isNot(contains('patient john record.pdf')));
      expect(report, isNot(contains('john record.pdf')));
    });

    testWidgets(
      'Open Shared Link fetch failure records a redacted diagnostic event without leaking URL fragment capsule key',
      (WidgetTester tester) async {
        final logger = AppDiagnosticLogger.instance;
        logger.clear();

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'diag-share-bucket'),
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
                child: OpenSharedLinkCard(
                  session: session,
                  isBusy: false,
                  initialShareLink: 'https://s3nomi.link/s/sh_abc#SECRET_CAPSULE_KEY_1234567890',
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnFetchSharedLinkCapsule),
        );
        await tester.tap(find.byKey(AppKeys.btnFetchSharedLinkCapsule));
        await tester.runAsync(() async {
          for (var i = 0; i < 40 && logger.count == 0; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        final entries = logger.listEntries();
        expect(entries.any((e) => e.source == 'open_shared_link'), isTrue);
        final report = logger.exportReport();
        expect(report, contains('open_shared_link'));
        expect(report, isNot(contains('SECRET_CAPSULE_KEY_1234567890')));
      },
    );

    test('Local filesystem path redaction scrubs Windows, UNC, file URI, POSIX, apostrophe, and multi-word paths individually while preserving prose and non-path URIs', () {
      final logger = AppDiagnosticLogger.instance;
      logger.clear();

      final redactCases = <({String input, List<String> forbidden, List<String> expected})>[
        (
          input: r'\\?\UNC\server\Clinic Share\Patient Records\jane_roe.pdf',
          forbidden: [
            'server',
            'Clinic Share',
            'Patient Records',
            'jane_roe.pdf',
          ],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: r'\\?\C:\Users\alice\My Documents\file.pdf',
          forbidden: ['alice', 'My Documents', 'file.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: r'\\server\Clinic Share\file.pdf',
          forbidden: ['server', 'Clinic Share', 'file.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input:
              r'C:\Users\dr_smith\My Medical Records\patient john record.pdf',
          forbidden: [
            'dr_smith',
            'My Medical Records',
            'patient john record.pdf',
            'record.pdf',
          ],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: 'D:/Users/alice/secret.pdf',
          forbidden: ['alice', 'secret.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input:
              r'"C:\Users\dr_smith\My Medical Records\patient john record.pdf"',
          forbidden: [
            'dr_smith',
            'My Medical Records',
            'patient john record.pdf',
          ],
          expected: ['"[REDACTED_PATH]"'],
        ),
        (
          input: r"'C:\Users\alice\My Documents\file.pdf'",
          forbidden: ['alice', 'My Documents', 'file.pdf'],
          expected: ["'[REDACTED_PATH]'"],
        ),
        (
          input: 'file:///home/alice/secret.pdf',
          forbidden: ['alice', 'secret.pdf'],
          expected: ['file:///[REDACTED_PATH]'],
        ),
        (
          input: 'file://localhost/home/bob/My Lab Results/lab.pdf',
          forbidden: ['localhost', 'bob', 'My Lab Results', 'lab.pdf'],
          expected: ['file:///[REDACTED_PATH]'],
        ),
        (
          input: 'file:/home/carol/xray.png',
          forbidden: ['carol', 'xray.png'],
          expected: ['file:///[REDACTED_PATH]'],
        ),
        (
          input: 'file:///C:/Users/alice/tax.pdf',
          forbidden: ['alice', 'tax.pdf'],
          expected: ['file:///[REDACTED_PATH]'],
        ),
        (
          input: '/users/alice/doc.pdf',
          forbidden: ['alice', 'doc.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/HOME/alice/doc.pdf',
          forbidden: ['alice', 'doc.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/volumes/drive/doc.pdf',
          forbidden: ['drive', 'doc.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/Volumes/Clinic_External_Drive/frank_patient/mri_scan.dcm',
          forbidden: ['Clinic_External_Drive', 'frank_patient', 'mri_scan.dcm'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/Applications/SecretApp.app/Contents/file.bin',
          forbidden: ['SecretApp', 'file.bin'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/Library/Application Support/vault.bin',
          forbidden: ['Application Support', 'vault.bin'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/tmp/alice_tmp.bin',
          forbidden: ['alice_tmp.bin'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/var/log/alice_audit.log',
          forbidden: ['alice_audit.log'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/private/var/alice_secret.bin',
          forbidden: ['alice_secret.bin'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/data/user/0/alice_vault.db',
          forbidden: ['alice_vault.db'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/storage/emulated/0/alice_scan.pdf',
          forbidden: ['alice_scan.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/sdcard/alice_photo.jpg',
          forbidden: ['alice_photo.jpg'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/mnt/usb/alice_backup.tar',
          forbidden: ['alice_backup.tar'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/media/usb/alice_video.mp4',
          forbidden: ['alice_video.mp4'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/run/user/1000/alice.sock',
          forbidden: ['alice.sock'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/opt/clinic/alice_config.dat',
          forbidden: ['alice_config.dat'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/etc/clinic/secret.conf',
          forbidden: ['secret.conf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/root/secret.key',
          forbidden: ['secret.key'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/proc/1234/environ',
          forbidden: ['1234', 'environ'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/sys/devices/secret_node',
          forbidden: ['secret_node'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/dev/disk/by-id/alice_drive',
          forbidden: ['alice_drive'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/srv/clinic/alice_archive.zip',
          forbidden: ['alice_archive.zip'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: 'path:/home/eve/chart.pdf',
          forbidden: ['eve', 'chart.pdf'],
          expected: ['path:[REDACTED_PATH]'],
        ),
        (
          input: "'/home/alice/Dr O'Brien/obrien_chart.pdf'",
          forbidden: ['alice', 'Brien', 'obrien_chart.pdf'],
          expected: ["'[REDACTED_PATH]'"],
        ),
        (
          input: "'/home/alice/Patients' Records/chart.pdf'",
          forbidden: ['alice', 'Patients', 'Records', 'chart.pdf'],
          expected: ["'[REDACTED_PATH]'"],
        ),
        (
          input: "'/home/alice/Kids'/chart.pdf'",
          forbidden: ['alice', 'Kids', 'chart.pdf'],
          expected: ["'[REDACTED_PATH]'"],
        ),
        (
          input: "'/home/alice/a.pdf' and 'other'",
          forbidden: ['alice', 'a.pdf'],
          expected: ["'[REDACTED_PATH]' and 'other'"],
        ),
        (
          input: "'/home/alice/a.pdf' and '/home/bob/b.pdf'",
          forbidden: ['alice', 'a.pdf', 'bob', 'b.pdf'],
          expected: ["'[REDACTED_PATH]' and '[REDACTED_PATH]'"],
        ),
        (
          input: "'/home/alice/notes' and 'other'",
          forbidden: ['alice', 'notes'],
          expected: ["'[REDACTED_PATH]' and 'other'"],
        ),
        (
          input: "/home/alice/Dr O'Brien/obrien_chart.pdf",
          forbidden: ['alice', 'Brien', 'obrien_chart.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: "/home/alice/Patients' Records/chart.pdf",
          forbidden: ['alice', 'Patients', 'Records', 'chart.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/Dr. John Doe scan.pdf',
          forbidden: ['alice', 'Dr.', 'John', 'Doe', 'scan.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/one two three four five six seven eight nine ten report.pdf',
          forbidden: ['alice', 'one', 'five', 'eight', 'report.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: 'Refusing to overwrite existing file: /home/alice/My Medical Records/patient john doe',
          forbidden: ['alice', 'My Medical Records', 'patient', 'john', 'doe'],
          expected: ['Refusing to overwrite existing file: [REDACTED_PATH]'],
        ),
        (
          input: 'Refusing to overwrite existing file: /home/alice/My Medical Records/patient john doe\n#0 FileWriter.write',
          forbidden: ['alice', 'My Medical Records', 'patient', 'john', 'doe'],
          expected: [
            'Refusing to overwrite existing file: [REDACTED_PATH]\n#0 FileWriter.write',
          ],
        ),
        (
          input: '/home/alice/a.txt failed with application/json',
          forbidden: ['alice', 'a.txt'],
          expected: ['[REDACTED_PATH] failed with application/json'],
        ),
        (
          input: '/home/alice/a.txt at https://example.com/api',
          forbidden: ['alice', 'a.txt'],
          expected: ['[REDACTED_PATH] at https://example.com/api'],
        ),
        (
          input: '/home/alice/a.txt to /home/bob/b.txt',
          forbidden: ['alice', 'a.txt', 'bob', 'b.txt'],
          expected: ['[REDACTED_PATH] to [REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/a.txt from /home/bob/b.txt',
          forbidden: ['alice', 'a.txt', 'bob', 'b.txt'],
          expected: ['[REDACTED_PATH] from [REDACTED_PATH]'],
        ),
        (
          input: '/home\u200b/dave_zero_width/secret_notes.txt',
          forbidden: ['dave_zero_width', 'secret_notes.txt'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: 's3nomi://claim/v1?token=SECRET_CLAIM_QUERY_PARITY',
          forbidden: ['SECRET_CLAIM_QUERY_PARITY'],
          expected: ['s3nomi://claim/v1?[REDACTED]'],
        ),
        (
          input: 's3nomi://guardian/v1?share=SECRET_GUARDIAN_QUERY_PARITY',
          forbidden: ['SECRET_GUARDIAN_QUERY_PARITY'],
          expected: ['s3nomi://guardian/v1?[REDACTED]'],
        ),
        (
          input: '~/Documents/secret.pdf',
          forbidden: ['Documents', 'secret.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: r'~\Documents\secret.pdf',
          forbidden: ['Documents', 'secret.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: 'path=~/My Docs/patient john doe',
          forbidden: ['My Docs', 'patient john doe'],
          expected: ['path=[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/My Records/patient_report (final, signed).pdf',
          forbidden: [
            'alice',
            'My Records',
            'patient_report',
            'final',
            'signed',
          ],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/My Docs AKIAIOSFODNN7EXAMPLE patient.pdf',
          forbidden: [
            'alice',
            'My Docs',
            'AKIAIOSFODNN7EXAMPLE',
            'patient.pdf',
          ],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/My Docs/pH=7.4/report.pdf',
          forbidden: ['alice', 'My Docs', 'pH=7.4', 'report.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/Documents/notes and scans/patient_john_doe.pdf',
          forbidden: [
            'alice',
            'Documents',
            'notes and scans',
            'patient_john_doe.pdf',
          ],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/project.v1a backup/secret.pdf',
          forbidden: ['alice', 'project.v1a', 'backup', 'secret.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: "'/home/alice/James' note on surgery.pdf'",
          forbidden: ['alice', 'James', 'surgery.pdf'],
          expected: ["'[REDACTED_PATH]'"],
        ),
        (
          input: "'/home/alice/Patients' very long medical summary report.pdf'",
          forbidden: ['alice', 'Patients', 'medical summary', 'report.pdf'],
          expected: ["'[REDACTED_PATH]'"],
        ),
        (
          input: 'path=/home/alice/My Docs/patient john doe',
          forbidden: ['alice', 'My Docs', 'patient john doe'],
          expected: ['path=[REDACTED_PATH]'],
        ),
        (
          input: 'Open /home/alice/secret.pdf (endpoint=/api/v1/users)',
          forbidden: ['alice', 'secret.pdf'],
          expected: ['Open [REDACTED_PATH] (endpoint=/api/v1/users)'],
        ),
        (
          input: 'Failed /home/alice/secret.pdf on /_s3nomi/manifest',
          forbidden: ['alice', 'secret.pdf'],
          expected: ['Failed [REDACTED_PATH] on /_s3nomi/manifest'],
        ),
        (
          input: 'Failed /home/alice/secret.pdf returned /s/sh_abc',
          forbidden: ['alice', 'secret.pdf'],
          expected: ['Failed [REDACTED_PATH] returned /s/sh_abc'],
        ),
        (
          input: "'/home/alice/Files' with 'other/dir'",
          forbidden: ['alice', 'Files'],
          expected: ["'[REDACTED_PATH]' with 'other/dir'"],
        ),
        (
          input: 'passphrase=abandon ability able about above absent absorb abstract absurd abuse access accident',
          forbidden: ['abandon', 'ability', 'accident'],
          expected: ['passphrase=[REDACTED]'],
        ),
        (
          input: 'https://s3nomi.link/s/sh_abc#[unclosedSECRET_KEY next=1',
          forbidden: ['unclosedSECRET_KEY'],
          expected: ['https://s3nomi.link/s/sh_abc#[REDACTED] next=1'],
        ),
        (
          input: 'https://s3nomi.link/s/sh_abc#pre[unclosedSECRET next=1',
          forbidden: ['unclosedSECRET'],
          expected: ['https://s3nomi.link/s/sh_abc#[REDACTED] next=1'],
        ),
        (
          input: 'https://s3nomi.link/s/sh_abc#[a b]SECRET_KEY',
          forbidden: ['SECRET_KEY', 'a b'],
          expected: ['https://s3nomi.link/s/sh_abc#[REDACTED]'],
        ),
        (
          input: 's3nomi://claim/v1?[unclosedSECRET_TOK next=1',
          forbidden: ['unclosedSECRET_TOK'],
          expected: ['s3nomi://claim/v1?[REDACTED] next=1'],
        ),
        (
          input: 's3nomi://claim/v1?[a,b]SECRET_TOK',
          forbidden: ['SECRET_TOK', 'a,b'],
          expected: ['s3nomi://claim/v1?[REDACTED]'],
        ),
        (
          input: 'secret_access_key=SAK_1 secret-access-key=SAK_2',
          forbidden: ['SAK_1', 'SAK_2'],
          expected: ['secret_access_key=[REDACTED]'],
        ),
        (
          input: 'secret-access-key=SAK_2 next=1',
          forbidden: ['SAK_2'],
          expected: ['secret-access-key=[REDACTED] next=1'],
        ),
        (
          input: "passphrase='don't_leak' next=1",
          forbidden: ['don', 't_leak'],
          expected: ["passphrase='[REDACTED]' next=1"],
        ),
        (
          input: "authorization='Bearer don't_leak' next=1",
          forbidden: ['don', 't_leak'],
          expected: ["authorization='[REDACTED]' next=1"],
        ),
        (
          input: 'https://s3nomi.link/s/sh_abc#[REDACTED]&k=SECRET_CAPSULE_KEY',
          forbidden: ['SECRET_CAPSULE_KEY'],
          expected: ['https://s3nomi.link/s/sh_abc#[REDACTED]'],
        ),
        (
          input: 's3nomi://claim/v1?[REDACTED]&token=SECRET_CLAIM_QUERY_TOK',
          forbidden: ['SECRET_CLAIM_QUERY_TOK'],
          expected: ['s3nomi://claim/v1?[REDACTED]'],
        ),
        (
          input:
              's3nomi://guardian/v1?[REDACTED]&share=SECRET_GUARDIAN_QUERY_TOK',
          forbidden: ['SECRET_GUARDIAN_QUERY_TOK'],
          expected: ['s3nomi://guardian/v1?[REDACTED]'],
        ),
        (
          input: 's3nomi://guardian/v1/[REDACTED]&share=SECRET_GUARDIAN_TOK',
          forbidden: ['SECRET_GUARDIAN_TOK'],
          expected: ['s3nomi://guardian/v1/[REDACTED]'],
        ),
        (
          input: 'file:///[REDACTED_PATH]My Docs/secret.pdf',
          forbidden: ['My Docs', 'Docs', 'secret.pdf'],
          expected: ['file:///[REDACTED_PATH]'],
        ),
        (
          input: '/home/alice/[REDACTED_PATH]My Docs/secret.pdf',
          forbidden: ['alice', 'My Docs', 'Docs', 'secret.pdf'],
          expected: ['[REDACTED_PATH]'],
        ),
        (
          input: 'passphrase=prefix[a]SECRET_TAIL next=ok',
          forbidden: ['prefix', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: 'passphrase=prefix[REDACTED]SECRET_TAIL next=ok',
          forbidden: ['prefix', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: "passphrase='my''secret' next=1",
          forbidden: ['my', 'secret'],
          expected: ["passphrase='[REDACTED]' next=1"],
        ),
        (
          input: "authorization='Bearer my''tok' next=1",
          forbidden: ['my', 'tok'],
          expected: ["authorization='[REDACTED]' next=1"],
        ),
        (
          input: 'https://admin:my,secret;pass@s3.example.com/bucket',
          forbidden: ['admin', 'my,secret;pass', 'secret'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'token: Bearer TOP_SECRET_BEARER_123 next=1',
          forbidden: ['TOP_SECRET_BEARER_123', '[REDACTED]]'],
          expected: ['token: Bearer [REDACTED] next=1'],
        ),
        (
          input: 'token: Bearer [REDACTED]SECRET_TAIL next=1',
          forbidden: ['SECRET_TAIL', '[REDACTED]]'],
          expected: ['token: Bearer [REDACTED] next=1'],
        ),
        (
          input: 'https://admin:my,secret;pass=1@s3.example.com/bucket',
          forbidden: ['admin', 'my,secret;pass=1', 'pass=1'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'https://user:tok,AAAA==@s3.example.com/bucket',
          forbidden: ['user:tok', 'AAAA=='],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'https://user:p;k=v@s3.example.com/bucket',
          forbidden: ['user:p', 'k=v'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'authorization="Bearer SECRET_A,SECRET_B',
          forbidden: ['SECRET_A', 'SECRET_B'],
          expected: ['authorization="[REDACTED]'],
        ),
        (
          input: "authorization='Basic abc;def",
          forbidden: ['abc', 'def'],
          expected: ["authorization='[REDACTED]"],
        ),
        (
          input: "passphrase=prefix[a'b]SECRET_TAIL next=ok",
          forbidden: ['prefix', "a'b", 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: 'passphrase=prefix[a"b]SECRET_TAIL next=ok',
          forbidden: ['prefix', 'a"b', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: "https://s3nomi.link/s/sh_abc#[a'b]SECRET_KEY",
          forbidden: ["a'b", 'SECRET_KEY'],
          expected: ['https://s3nomi.link/s/sh_abc#[REDACTED]'],
        ),
        (
          input: "Bearer [a'b]SECRET_TOKEN next=1",
          forbidden: ["a'b", 'SECRET_TOKEN'],
          expected: ['Bearer [REDACTED] next=1'],
        ),
        (
          input: 'Bearer "MY_QUOTED_BEARER_TOKEN" next=1',
          forbidden: ['MY_QUOTED_BEARER_TOKEN'],
          expected: ['Bearer "[REDACTED]" next=1'],
        ),
        (
          input:
              'x__a__m__z__s__e__c__u__r__i__t__y__t__o__k__e__n=PADDED_TOK_1',
          forbidden: ['PADDED_TOK_1'],
          expected: [
            'x__a__m__z__s__e__c__u__r__i__t__y__t__o__k__e__n=[REDACTED]',
          ],
        ),
        (
          input: r'"/home/alice/a\"b.pdf" next=1',
          forbidden: ['alice', 'b.pdf'],
          expected: ['"[REDACTED_PATH]" next=1'],
        ),
        (
          input: 'Authorization: Bearer "SECRET_SCHEME_QUOTED" next=1',
          forbidden: ['SECRET_SCHEME_QUOTED'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: "Authorization: Bearer 'SECRET_SINGLE_QUOTED' next=1",
          forbidden: ['SECRET_SINGLE_QUOTED'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Basic "SECRET_BASIC_B64" next=1',
          forbidden: ['SECRET_BASIC_B64'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization=Bearer "don\'t_leak" next=1',
          forbidden: ['don', 't_leak'],
          expected: ['Authorization=[REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Digest username="alice", response="SECRET_DIGEST_99" next=1',
          forbidden: ['SECRET_DIGEST_99'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'bip39_words=["unclosed_seed\nnext_line=safe "x"]',
          forbidden: ['unclosed_seed'],
          expected: ['next_line=safe "x"]'],
        ),
        (
          input: "secretKey=['don't_array_secret'], next=ok",
          forbidden: ['don', 't_array_secret'],
          expected: ['secretKey=[REDACTED], next=ok'],
        ),
        (
          input: 'passphrase=[a}SECRET_AFTER_BRACE',
          forbidden: ['SECRET_AFTER_BRACE'],
          expected: ['passphrase=[REDACTED]'],
        ),
        (
          input: 'https://alice.bob:1234,tok=MY_SECRET@s3.example.com/bucket',
          forbidden: ['alice.bob', '1234', 'MY_SECRET'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'https://localhost:8080,x=MY_SECRET@s3.example.com/bucket',
          forbidden: ['8080', 'MY_SECRET'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input:
              'https://alice.bob:1234,email=SECRET_PASS@s3.example.com/bucket',
          forbidden: ['alice.bob', '1234', 'SECRET_PASS'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'https://localhost:8080;contact=MY_PASS@s3.example.com/bucket',
          forbidden: ['8080', 'MY_PASS'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'https://user:pass_secret@host.example.com,email=alice@example.com',
          forbidden: ['user:pass_secret', 'pass_secret'],
          expected: [
            'https://[REDACTED]@host.example.com,email=alice@example.com',
          ],
        ),
        (
          input: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261226/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date;x-amz-content-sha256, Signature=abcdef0123456789 next=1',
          forbidden: [
            'AKIAIOSFODNN7EXAMPLE',
            'x-amz-content-sha256',
            'abcdef0123456789',
          ],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Custom tok=SECRET_ONE;tail=SECRET_TWO next=1',
          forbidden: ['SECRET_ONE', 'SECRET_TWO'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: r'"C:\Users\alice\" and "keep_me"',
          forbidden: ['alice'],
          expected: ['"[REDACTED_PATH]" and "keep_me"'],
        ),
        (
          input: 'https://user@host.com,tok=MY_SECRET,email=MY_PASS@s3.example.com/bucket',
          forbidden: ['MY_SECRET', 'MY_PASS'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'url=https://a.b,tok=SECRET,email=MY_PASS@s3.example.com',
          forbidden: ['SECRET', 'MY_PASS'],
          expected: ['url=https://[REDACTED]@s3.example.com'],
        ),
        (
          input: 'passphrase=[REDACTED][a b]SECRET_TAIL next=ok',
          forbidden: ['a b', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: 'passphrase=[a][b c]SECRET_TAIL next=ok',
          forbidden: ['b c', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: "Authorization: Bearer don't_leak_tok next=1",
          forbidden: ['don', 't_leak_tok'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: "Authorization: Bearer tok'SECRET_TAIL next=1",
          forbidden: ['SECRET_TAIL'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: r'{"path": "C:\\Users\\alice\\secret \"patient\" record.pdf", "ok": 1}',
          forbidden: ['alice', 'patient', 'record.pdf'],
          expected: ['{"path": "[REDACTED_PATH]", "ok": 1}'],
        ),
        (
          input: r'{"path": "\\\\server\\share\\secret \"patient\" record.pdf", "ok": 1}',
          forbidden: ['server', 'share', 'patient', 'record.pdf'],
          expected: ['{"path": "[REDACTED_PATH]", "ok": 1}'],
        ),
        (
          input: r'{"path": "\\\\?\\C:\\Users\\alice\\secret \"patient\" record.pdf", "ok": 1}',
          forbidden: ['Users', 'alice', 'patient', 'record.pdf'],
          expected: ['{"path": "[REDACTED_PATH]", "ok": 1}'],
        ),
        (
          input: r'{"path": "\\\\?\\UNC\\server\\share\\patient.pdf", "ok": 1}',
          forbidden: ['server', 'share', 'patient.pdf'],
          expected: ['{"path": "[REDACTED_PATH]", "ok": 1}'],
        ),
        (
          input: r'path=\\\\server\\share\\patient.pdf next=1',
          forbidden: ['server', 'share', 'patient.pdf'],
          expected: ['path=[REDACTED_PATH] next=1'],
        ),
        (
          input: "'/home/alice/O''Brien/chart.pdf' next=1",
          forbidden: ['alice', 'Brien', 'chart.pdf'],
          expected: ["'[REDACTED_PATH]' next=1"],
        ),
        (
          input: 'https://user:sec&ret@s3.example.com/bucket',
          forbidden: ['user:sec&ret', 'sec&ret'],
          expected: ['https://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'url=https://s3.example.com&email=alice@example.com',
          forbidden: ['[REDACTED]@'],
          expected: ['url=https://s3.example.com&email=alice@example.com'],
        ),
        (
          input: '\u0130 Authorization: Bearer SUPER_SECRET_UNICODE next=1',
          forbidden: ['SUPER_SECRET_UNICODE'],
          expected: ['\u0130 Authorization: [REDACTED] next=1'],
        ),
        (
          input: '\u0130 Bearer SUPER_BEARER_UNICODE next=1',
          forbidden: ['SUPER_BEARER_UNICODE'],
          expected: ['\u0130 Bearer [REDACTED] next=1'],
        ),
        (
          input: '\u0130 s3nomi://claim/v1?token=SUPER_CLAIM_UNICODE next=1',
          forbidden: ['SUPER_CLAIM_UNICODE'],
          expected: ['\u0130 s3nomi://claim/v1?[REDACTED] next=1'],
        ),
        (
          input: '\u0130 s3nomi-kit-v1:SUPER_KIT_UNICODE next=1',
          forbidden: ['SUPER_KIT_UNICODE'],
          expected: ['\u0130 s3nomi-kit-v1:[REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Digest username="alice" response="SECRET_DIGEST_99" next=1',
          forbidden: ['SECRET_DIGEST_99'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Failed /home/alice/secret.pdf returned (/api)',
          forbidden: ['alice', 'secret.pdf'],
          expected: ['Failed [REDACTED_PATH] returned (/api)'],
        ),
        (
          input: 'Authorization: Hawk id="dh37fgj492je", ts="1353832234", nonce="j4h3g2", mac="SECRET_MAC" next=1',
          forbidden: ['dh37fgj492je', '1353832234', 'j4h3g2', 'SECRET_MAC'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: OAuth oauth_consumer_key="ck", oauth_token="SECRET_OT", oauth_signature="SECRET_SIG" next=1',
          forbidden: ['SECRET_OT', 'SECRET_SIG'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Digest username="alice", response="SECRET_R", custom="SECRET_C" next=1',
          forbidden: ['SECRET_R', 'SECRET_C'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Custom tok=SECRET_ONE; tail=SECRET_TWO next=1',
          forbidden: ['SECRET_ONE', 'SECRET_TWO'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Custom tok=SECRET_ONE tail=SECRET_TWO next=1',
          forbidden: ['SECRET_ONE', 'SECRET_TWO'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input:
              'Authorization: Custom tok="SECRET_ONE" tail="SECRET_TWO" next=1',
          forbidden: ['SECRET_ONE', 'SECRET_TWO'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'https://s3nomi.link/s/sh_abc#[unclosed,SECRET_KEY',
          forbidden: ['unclosed', 'SECRET_KEY'],
          expected: ['https://s3nomi.link/s/sh_abc#[REDACTED]'],
        ),
        (
          input: 'https://s3nomi.link/s/sh_abc#[[unclosed]SECRET_KEY',
          forbidden: ['unclosed', 'SECRET_KEY'],
          expected: ['https://s3nomi.link/s/sh_abc#[REDACTED]'],
        ),
        (
          input: 's3nomi://claim/v1?[unclosed;SECRET_TOK',
          forbidden: ['unclosed', 'SECRET_TOK'],
          expected: ['s3nomi://claim/v1?[REDACTED]'],
        ),
        (
          input: 's3nomi://claim/v1?[[unclosed]SECRET_TOK',
          forbidden: ['unclosed', 'SECRET_TOK'],
          expected: ['s3nomi://claim/v1?[REDACTED]'],
        ),
        (
          input: 'passphrase=prefix[unclosed,SECRET_TAIL next=ok',
          forbidden: ['prefix', 'unclosed', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: 'passphrase=prefix[unclosed"SECRET_TAIL next=ok',
          forbidden: ['prefix', 'unclosed', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: 'passphrase=prefix[[unclosed]SECRET_TAIL next=ok',
          forbidden: ['prefix', 'unclosed', 'SECRET_TAIL'],
          expected: ['passphrase=[REDACTED] next=ok'],
        ),
        (
          input: 'Bearer [unclosed,SECRET_TOK next=1',
          forbidden: ['unclosed', 'SECRET_TOK'],
          expected: ['Bearer [REDACTED] next=1'],
        ),
        (
          input: 'Bearer [[unclosed]SECRET_TOK next=1',
          forbidden: ['unclosed', 'SECRET_TOK'],
          expected: ['Bearer [REDACTED] next=1'],
        ),
        (
          input: '://user:pass_schemeless@s3.example.com/bucket',
          forbidden: ['user:pass_schemeless', 'pass_schemeless'],
          expected: ['://[REDACTED]@s3.example.com/bucket'],
        ),
        (
          input: 'Authorization: Bearer [unclosed,SECRET_TOK next=1',
          forbidden: ['unclosed', 'SECRET_TOK'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Bearer [a b]SECRET_TOK next=1',
          forbidden: ['a b', 'SECRET_TOK'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Bearer [unclosed;SECRET_TOK next=1',
          forbidden: ['unclosed', 'SECRET_TOK'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Custom tok=[unclosed,SECRET_TOK next=1',
          forbidden: ['unclosed', 'SECRET_TOK'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Bearer tok;sig=SECRET_TWO next=1',
          forbidden: ['tok', 'SECRET_TWO'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Custom primary_tok, tok=SECRET_TWO, next=1',
          forbidden: ['primary_tok', 'SECRET_TWO'],
          expected: ['Authorization: [REDACTED], next=1'],
        ),
        (
          input: 'Authorization: [REDACTED], sig=SECRET_TWO next=1',
          forbidden: ['SECRET_TWO'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: [REDACTED]; sig=SECRET_TWO next=1',
          forbidden: ['SECRET_TWO'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Authorization: Bearer tok"SECRET_TAIL next=1',
          forbidden: ['tok', 'SECRET_TAIL'],
          expected: ['Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'Proxy-Authorization: Basic dXNlcjpwYXNz next=1',
          forbidden: ['dXNlcjpwYXNz'],
          expected: ['Proxy-Authorization: [REDACTED] next=1'],
        ),
        (
          input: 'proxyAuthorization=Bearer SECRET_PROXY_TOK next=1',
          forbidden: ['SECRET_PROXY_TOK'],
          expected: ['proxyAuthorization=[REDACTED] next=1'],
        ),
        (
          input: 'proxyAuthorization: Basic dXNlcjpwYXNz next=1',
          forbidden: ['dXNlcjpwYXNz'],
          expected: ['proxyAuthorization: [REDACTED] next=1'],
        ),
        (
          input: 'ProxyAuthorization: Digest username="alice", response="SECRET_DIGEST_99" next=1',
          forbidden: ['alice', 'SECRET_DIGEST_99'],
          expected: ['ProxyAuthorization: [REDACTED] next=1'],
        ),
        (
          input: 'proxyAuthorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef next=1',
          forbidden: ['AKIAIOSFODNN7EXAMPLE', '0123456789abcdef'],
          expected: ['proxyAuthorization: [REDACTED] next=1'],
        ),
        (
          input: 'rel=/S/sh_99#short_key next=1',
          forbidden: ['short_key'],
          expected: ['rel=/S/sh_99#[REDACTED] next=1'],
        ),
        (
          input: 'autonomi://x raw=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
          forbidden: [
            '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
          ],
          expected: ['autonomi://x raw=[REDACTED_HEX_KEY]'],
        ),
        (
          input: 'X-Proxy-Authorization: Bearer SECRET_X_PROXY next=1',
          forbidden: ['SECRET_X_PROXY'],
          expected: ['X-Proxy-Authorization: [REDACTED] next=1'],
        ),
        (
          input:
              's3nomi://claim/v1?passphrase="x"&token=SECRET_CLAIM_TOK next=1',
          forbidden: ['passphrase', 'SECRET_CLAIM_TOK'],
          expected: ['s3nomi://claim/v1?[REDACTED] next=1'],
        ),
        (
          input: "s3nomi://guardian/v1?passphrase='x'&share=SECRET_SHARE_TOK next=1",
          forbidden: ['passphrase', 'SECRET_SHARE_TOK'],
          expected: ['s3nomi://guardian/v1?[REDACTED] next=1'],
        ),
        (
          input: 's3nomi-kit-v1:passphrase="x"&k=SECRET_KIT_TOK next=1',
          forbidden: ['passphrase', 'SECRET_KIT_TOK'],
          expected: ['s3nomi-kit-v1:[REDACTED] next=1'],
        ),
        (
          input: 'msg="failed at s3nomi://claim/v1?passphrase=\'x\'&k=SECRET_CLAIM_TOK", next=1',
          forbidden: ['passphrase', 'SECRET_CLAIM_TOK'],
          expected: ['msg="failed at s3nomi://claim/v1?[REDACTED]", next=1'],
        ),
        (
          input: 'Bearer tok"SECRET_TAIL next=1',
          forbidden: ['tok', 'SECRET_TAIL'],
          expected: ['Bearer [REDACTED] next=1'],
        ),
        (
          input: "Bearer tok'SECRET_TAIL next=1",
          forbidden: ['tok', 'SECRET_TAIL'],
          expected: ['Bearer [REDACTED] next=1'],
        ),
        (
          input: 'req-AKIAIOSFODNN7EXAMPLE next=1',
          forbidden: ['AKIAIOSFODNN7EXAMPLE'],
          expected: ['req-[REDACTED_ACCESS_KEY] next=1'],
        ),
        (
          input: 'AKIAIOSFODNN7EXAMPLEx next=1',
          forbidden: ['AKIAIOSFODNN7EXAMPLE'],
          expected: ['[REDACTED_ACCESS_KEY]x next=1'],
        ),
        (
          input: 'key_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef next=1',
          forbidden: [
            '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
          ],
          expected: ['key_[REDACTED_HEX_KEY] next=1'],
        ),
      ];

      for (final c in redactCases) {
        final rustResult = logger.redact(c.input);
        final fallbackResult = AppDiagnosticLogger.debugFallbackRedactForTest(
          c.input,
        );
        expect(
          logger.redact(rustResult),
          equals(rustResult),
          reason: 'Rust idempotency failed for: ${c.input}',
        );
        expect(
          AppDiagnosticLogger.debugFallbackRedactForTest(fallbackResult),
          equals(fallbackResult),
          reason: 'Fallback idempotency failed for: ${c.input}',
        );
        for (final result in [rustResult, fallbackResult]) {
          for (final bad in c.forbidden) {
            expect(result, isNot(contains(bad)), reason: 'Input: ${c.input}');
          }
          for (final good in c.expected) {
            expect(result, contains(good), reason: 'Input: ${c.input}');
          }
        }
      }

      const untouchedSamples = <String>[
        'https://s3.example.com/home/alice/object',
        'http://[::1]/home/alice/object',
        'http://localhost:8080/tmp/status',
        's3nomi://share/sh_abc',
        'autonomi://0123456789abcdef',
        'wss://s3.example.com/var/stream',
        '/_s3nomi/shares/abc123',
        '/api/v1/users',
        '/s/sh_abc',
        'application/json',
        'foo~/bar',
        'https://s3.example.com?email=alice@example.com',
        'url="https://s3.example.com",email="alice@example.com"',
        'url=https://s3.example.com,email=alice@example.com',
        'file:///[REDACTED_PATH] uploaded logo.png',
      ];
      for (final sample in untouchedSamples) {
        expect(logger.redact(sample), equals(sample));
        expect(
          AppDiagnosticLogger.debugFallbackRedactForTest(sample),
          equals(sample),
        );
      }
      expect(
        logger.redact('https://s3.example.com#tok@host'),
        equals('https://s3.example.com#[REDACTED]'),
      );
      expect(
        AppDiagnosticLogger.debugFallbackRedactForTest(
          'https://s3.example.com#tok@host',
        ),
        equals('https://s3.example.com#[REDACTED]'),
      );

      final recordedMultiline = logger.record(
        source: 'folder_download',
        summary: 'Failed at /home/alice/a.txt\nNext line context',
        details: 'Refusing to overwrite existing file: /home/bob/My Docs/patient record\n#0 main()',
      );
      expect(recordedMultiline.summary, isNot(contains('alice')));
      expect(recordedMultiline.summary, isNot(contains('a.txt')));
      expect(recordedMultiline.summary, contains('[REDACTED_PATH]'));
      expect(recordedMultiline.summary, contains('Next line context'));
      expect(recordedMultiline.details, isNot(contains('bob')));
      expect(recordedMultiline.details, isNot(contains('My Docs')));
      expect(recordedMultiline.details, isNot(contains('patient record')));
      expect(recordedMultiline.details, contains('#0 main()'));
    });

    test('Pre-init fallback redactor scrubs generalized URL userinfo, query claim URIs, escaped quoted secrets, interior apostrophes, and lowercase pairing codes', () {
      final cases =
          <({String input, List<String> forbidden, List<String> expected})>[
            (
              input: 'wss://user:p:a:s:s@ws.example.com/stream',
              forbidden: ['user:p:a:s:s', 'p:a:s:s'],
              expected: ['wss://[REDACTED]@ws.example.com/stream'],
            ),
            (
              input: 'ftp://alice:ftpsecret@ftp.example.com/pub',
              forbidden: ['alice:ftpsecret', 'ftpsecret'],
              expected: ['ftp://[REDACTED]@ftp.example.com/pub'],
            ),
            (
              input: 'https://TOKEN_ONLY_SECRET@s3.example.com/api',
              forbidden: ['TOKEN_ONLY_SECRET'],
              expected: ['https://[REDACTED]@s3.example.com/api'],
            ),
            (
              input: 's3nomi://claim/v1?token=SECRET_CLAIM_QUERY',
              forbidden: ['SECRET_CLAIM_QUERY'],
              expected: ['s3nomi://claim/v1?[REDACTED]'],
            ),
            (
              input: 's3nomi://guardian/v1?share=SECRET_GUARDIAN_QUERY',
              forbidden: ['SECRET_GUARDIAN_QUERY'],
              expected: ['s3nomi://guardian/v1?[REDACTED]'],
            ),
            (
              input: r'passphrase="my\"escaped\"secret"',
              forbidden: ['escaped', 'secret'],
              expected: ['passphrase="[REDACTED]"'],
            ),
            (
              input: r"passphrase='my\'escaped\'secret'",
              forbidden: ['escaped', 'secret'],
              expected: ["passphrase='[REDACTED]'"],
            ),
            (
              input: "passphrase='don't_leak'",
              forbidden: ['don', 't_leak'],
              expected: ["passphrase='[REDACTED]'"],
            ),
            (
              input: r'authorization="Bearer tok\"en"',
              forbidden: ['Bearer tok', 'tok'],
              expected: ['authorization="[REDACTED]"'],
            ),
            (
              input: "authorization='Bearer don't_leak'",
              forbidden: ['Bearer don', 't_leak'],
              expected: ["authorization='[REDACTED]'"],
            ),
            (
              input: 'pair=k7m4-9r2w-t8x3',
              forbidden: ['k7m4-9r2w-t8x3'],
              expected: ['pair=[REDACTED_PAIRING_CODE]'],
            ),
            (
              input: 'pair=A0B1-C2D3-E4F5',
              forbidden: ['A0B1-C2D3-E4F5'],
              expected: ['pair=[REDACTED_PAIRING_CODE]'],
            ),
            (
              input: 'pair=k7m4-0r1w-t8x3',
              forbidden: ['k7m4-0r1w-t8x3'],
              expected: ['pair=[REDACTED_PAIRING_CODE]'],
            ),
            (
              input: 'pair=ABCD-EFGH-JKMN',
              forbidden: ['ABCD-EFGH-JKMN'],
              expected: ['pair=[REDACTED_PAIRING_CODE]'],
            ),
            (
              input: 'note=well-made-plan',
              forbidden: ['[REDACTED_PAIRING_CODE]'],
              expected: ['note=well-made-plan'],
            ),
            (
              input: 'note=high-risk-area',
              forbidden: ['[REDACTED_PAIRING_CODE]'],
              expected: ['note=high-risk-area'],
            ),
            (
              input: 'note=foo-A0B1-C2D3-E4F5',
              forbidden: ['[REDACTED_PAIRING_CODE]'],
              expected: ['note=foo-A0B1-C2D3-E4F5'],
            ),
            (
              input: 'passphrase=[REDACTED]MySuperSecretPassword',
              forbidden: ['MySuperSecretPassword'],
              expected: ['passphrase=[REDACTED]'],
            ),
            (
              input: 'passphrase=[REDACTED_FAKE]MySuperSecretPassword',
              forbidden: ['MySuperSecretPassword'],
              expected: ['passphrase=[REDACTED]'],
            ),
            (
              input:
                  'https://s3nomi.link/s/sh_abc#[REDACTED]SECRET_CAPSULE_KEY',
              forbidden: ['SECRET_CAPSULE_KEY'],
              expected: ['https://s3nomi.link/s/sh_abc#[REDACTED]'],
            ),
            (
              input: 's3nomi://claim/v1?[REDACTED]SECRET_TOKEN',
              forbidden: ['SECRET_TOKEN'],
              expected: ['s3nomi://claim/v1?[REDACTED]'],
            ),
            (
              input: 's3nomi://guardian/v1/[REDACTED]SECRET_SHARE',
              forbidden: ['SECRET_SHARE'],
              expected: ['s3nomi://guardian/v1/[REDACTED]'],
            ),
            (
              input: 'ZOO zone zero ZEBRA youth young you yellow year yard wrong write',
              forbidden: ['ZOO', 'ZEBRA', 'wrong write'],
              expected: ['[REDACTED_BIP39_MNEMONIC]'],
            ),
            (
              input: 'ABANDON ABILITY ABLE ABOUT ABOVE ABSENT ABSORB ABSTRACT ABSURD ABUSE ACCESS ACCIDENT',
              forbidden: ['ABANDON', 'ABILITY', 'ACCIDENT'],
              expected: ['[REDACTED_BIP39_MNEMONIC]'],
            ),
            (
              input: 'passphrase=abandon ability able about above absent absorb abstract absurd abuse access accident',
              forbidden: ['abandon', 'ability', 'accident'],
              expected: ['passphrase=[REDACTED]'],
            ),
            (
              input:
                  'x_amz_signature=SIG_SECRET_99 xamzcredential=CRED_SECRET_88',
              forbidden: ['SIG_SECRET_99', 'CRED_SECRET_88'],
              expected: [
                'x_amz_signature=[REDACTED]',
                'xamzcredential=[REDACTED]',
              ],
            ),
            (
              input: '{"bip39_words":["abandon","ability","able"]}',
              forbidden: ['abandon', 'ability', 'able'],
              expected: ['{"bip39_words":[REDACTED]}'],
            ),
            (
              input: '{"bip39_words":["abandon","ability',
              forbidden: ['abandon', 'ability'],
              expected: ['{"bip39_words":[REDACTED]'],
            ),
            (
              input: 'passphrase="my secret passphrase',
              forbidden: ['my secret passphrase', '"[REDACTED]"'],
              expected: ['passphrase="[REDACTED]'],
            ),
            (
              input: "passphrase='my secret passphrase",
              forbidden: ['my secret passphrase', "'[REDACTED]'"],
              expected: ["passphrase='[REDACTED]"],
            ),
            (
              input: 'abandon ability able about above absent absorb abstract absurd abuse access accident',
              forbidden: ['abandon ability', 'access accident'],
              expected: ['[REDACTED_BIP39_MNEMONIC]'],
            ),
            (
              input: 'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual',
              forbidden: ['abandon ability', 'actress actual'],
              expected: ['[REDACTED_BIP39_MNEMONIC]'],
            ),
            (
              input: 'unknown_arr:["maple","marble","march","margin","marine","market","marriage","mask","mass","master","match","material"]',
              forbidden: ['maple', 'material'],
              expected: ['unknown_arr:["[REDACTED_BIP39_MNEMONIC]"]'],
            ),
            (
              input: 'failed the check and could not open the bucket from remote host',
              forbidden: ['[REDACTED_BIP39_MNEMONIC]'],
              expected: [
                'failed the check and could not open the bucket from remote host',
              ],
            ),
            (
              input: 'https://s3.example.com?email=alice@example.com',
              forbidden: ['[REDACTED]@'],
              expected: ['https://s3.example.com?email=alice@example.com'],
            ),
            (
              input: 'url="https://s3.example.com",email="alice@example.com"',
              forbidden: ['[REDACTED]@'],
              expected: [
                'url="https://s3.example.com",email="alice@example.com"',
              ],
            ),
            (
              input: 'https://s3.example.com#tok@host',
              forbidden: ['[REDACTED]@', 'tok@host'],
              expected: ['https://s3.example.com#[REDACTED]'],
            ),
          ];

      for (final c in cases) {
        final actual = AppDiagnosticLogger.debugFallbackRedactForTest(c.input);
        expect(
          AppDiagnosticLogger.debugFallbackRedactForTest(actual),
          equals(actual),
          reason: 'Fallback idempotency failed for: ${c.input}',
        );
        for (final bad in c.forbidden) {
          expect(actual, isNot(contains(bad)), reason: 'Input: ${c.input}');
        }
        for (final good in c.expected) {
          expect(actual, contains(good), reason: 'Input: ${c.input}');
        }
      }

      final collapsedAfterPathScrub =
          AppDiagnosticLogger.debugFallbackRedactForTest(
            'Open /home/alice/secret.pdf\nNext line detail',
            singleLine: true,
          );
      expect(collapsedAfterPathScrub, isNot(contains('alice')));
      expect(collapsedAfterPathScrub, isNot(contains('secret.pdf')));
      expect(
        collapsedAfterPathScrub,
        equals('Open [REDACTED_PATH] Next line detail'),
      );
    });

    test('Operational error deduplication keys on source, code, and summary across interleaved bursts while retaining distinct error codes', () {
      final logger = AppDiagnosticLogger.instance;
      logger.clear();

      const errAuth = S3nomiError(
        code: S3nomiErrorCode.authFailed,
        message: 'Request failed',
      );
      const errTimeout = S3nomiError(
        code: S3nomiErrorCode.streamInterrupted,
        message: 'Request failed',
      );

      final firstAuth = logger.recordOperationalError(
        errAuth,
        source: 'object_delete',
      );
      final firstTimeout = logger.recordOperationalError(
        errTimeout,
        source: 'object_delete',
      );
      final interleavedAuth = logger.recordOperationalError(
        errAuth,
        source: 'object_delete',
      );
      final interleavedTimeout = logger.recordOperationalError(
        errTimeout,
        source: 'object_delete',
      );

      expect(firstAuth, isNotNull);
      expect(firstTimeout, isNotNull);
      expect(interleavedAuth, isNull);
      expect(interleavedTimeout, isNull);
      expect(logger.count, equals(2));

      final camDenied = logger.recordOperationalError(
        const QrCameraException(
          QrCameraFailureKind.permissionDenied,
          'Camera unavailable',
        ),
        source: 'qr_camera',
      );
      final camUnsupported = logger.recordOperationalError(
        const QrCameraException(
          QrCameraFailureKind.unavailable,
          'Camera unavailable',
        ),
        source: 'qr_camera',
      );
      final camDeniedDup = logger.recordOperationalError(
        const QrCameraException(
          QrCameraFailureKind.permissionDenied,
          'Camera unavailable',
        ),
        source: 'qr_camera',
      );

      expect(camDenied, isNotNull);
      expect(camUnsupported, isNotNull);
      expect(camDeniedDup, isNull);
      expect(logger.count, equals(4));

      // Direct Rust-recorded ring-buffer entries (such as datamap_sync) also
      // scrub local filesystem paths on listEntries() and exportReport().
      recordDiagnosticErrorScoped(
        source: 'datamap_sync',
        summary: 'Failed checking /home/alice/private_vault/chart.pdf',
        details: r'at C:\Users\alice\Documents\secret.pdf',
        scope: logger.scope,
      );
      final entries = logger.listEntries();
      expect(entries.first.summary, isNot(contains('alice')));
      expect(entries.first.summary, contains('[REDACTED_PATH]'));
      expect(entries.first.details, isNot(contains('alice')));
      expect(entries.first.details, contains('[REDACTED_PATH]'));
      final exported = logger.exportReport(platform: 'linux');
      expect(exported, isNot(contains('alice')));
      expect(exported, contains('[REDACTED_PATH]'));
    });
  });
}
