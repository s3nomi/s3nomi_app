import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart'
    show debugDefaultTargetPlatformOverride;
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/shells/material_shell.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/deep_link_bridge.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/utils/folder_transfer_workers_io.dart';
import 'package:s3nomi_app/src/utils/qr_camera_bridge.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/connection/keyless_onboarding_card.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

class _PairingSlotRecord {
  final String slotId;
  final String consumeToken;
  final String appX25519Pk;
  final String appMlkem768Ek;
  final int expiresIn;
  Map<String, Object?>? sealedPayload;
  bool consumed = false;

  _PairingSlotRecord({
    required this.slotId,
    required this.consumeToken,
    required this.appX25519Pk,
    required this.appMlkem768Ek,
    required this.expiresIn,
  });
}

/// Lightweight loopback HTTP relay implementing the `SLOT4-SAS4-PIN4`
/// `/api/pair/{init,lookup,seal,consume}` protocol (`33.2.2`, `40.2.2`).
class _LoopbackPairingRelayServer {
  final HttpServer _server;
  final Map<String, _PairingSlotRecord> _slots = <String, _PairingSlotRecord>{};
  int _counter = 0;
  int defaultExpiresInSecs = 120;
  bool forceNextConsumeExpired = false;

  _LoopbackPairingRelayServer._(this._server) {
    _server.listen(_handleRequest);
  }

  String get origin => 'http://127.0.0.1:${_server.port}';

  static Future<_LoopbackPairingRelayServer> start() async {
    final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    return _LoopbackPairingRelayServer._(srv);
  }

  Future<void> stop() => _server.close(force: true);

  String _nextCrockfordSlot() {
    const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    final n = _counter++;
    final c0 = alphabet[(n >> 15) & 0x1F];
    final c1 = alphabet[(n >> 10) & 0x1F];
    final c2 = alphabet[(n >> 5) & 0x1F];
    final c3 = alphabet[n & 0x1F];
    return '$c0$c1$c2$c3';
  }

  void injectForgedSeal({
    required String slotId,
    required String senderX25519PkB64,
    required String mlkem768CtB64,
    required String ciphertextB64,
  }) {
    final rec = _slots[slotId];
    if (rec == null) {
      throw StateError('Unknown pairing slot $slotId');
    }
    rec.sealedPayload = <String, Object?>{
      'sender_x25519_pk': senderX25519PkB64,
      'mlkem768_ct': mlkem768CtB64,
      'ciphertext': ciphertextB64,
    };
  }

  Future<void> _sendJson(
    HttpResponse resp,
    int statusCode,
    Map<String, Object?> body,
  ) async {
    resp.statusCode = statusCode;
    resp.headers.contentType = ContentType.json;
    resp.write(jsonEncode(body));
    await resp.close();
  }

  Future<void> _handleRequest(HttpRequest req) async {
    final path = req.uri.path;
    final bodyStr = await utf8.decoder.bind(req).join();
    if (req.method == 'POST' && path == '/api/pair/init') {
      if (req.headers.value('x-s3nomi-claim') != '1') {
        await _sendJson(req.response, HttpStatus.badRequest, <String, Object?>{
          'error': 'missing x-s3nomi-claim header',
        });
        return;
      }
      final parsed = jsonDecode(bodyStr) as Map<String, dynamic>;
      final slotId = _nextCrockfordSlot();
      final token = 'tok_${slotId}_$_counter';
      _slots[slotId] = _PairingSlotRecord(
        slotId: slotId,
        consumeToken: token,
        appX25519Pk: parsed['app_x25519_pk'] as String,
        appMlkem768Ek: parsed['app_mlkem768_ek'] as String,
        expiresIn: defaultExpiresInSecs,
      );
      await _sendJson(req.response, HttpStatus.ok, <String, Object?>{
        'slot_id': slotId,
        'consume_token': token,
        'expires_in': defaultExpiresInSecs,
      });
      return;
    }

    if (req.method == 'GET' && path == '/api/pair/lookup') {
      final slotId = (req.uri.queryParameters['slot'] ?? '').toUpperCase();
      final rec = _slots[slotId];
      if (rec == null || rec.consumed) {
        await _sendJson(req.response, HttpStatus.gone, <String, Object?>{
          'error': 'slot expired or missing',
        });
        return;
      }
      if (rec.sealedPayload != null) {
        await _sendJson(req.response, HttpStatus.conflict, <String, Object?>{
          'error': 'slot already sealed',
        });
        return;
      }
      await _sendJson(req.response, HttpStatus.ok, <String, Object?>{
        'slot_id': rec.slotId,
        'app_x25519_pk': rec.appX25519Pk,
        'app_mlkem768_ek': rec.appMlkem768Ek,
      });
      return;
    }

    if (req.method == 'POST' && path == '/api/pair/seal') {
      final parsed = jsonDecode(bodyStr) as Map<String, dynamic>;
      final slotId = (parsed['slot_id'] as String? ?? '').toUpperCase();
      final rec = _slots[slotId];
      if (rec == null || rec.consumed) {
        await _sendJson(req.response, HttpStatus.gone, <String, Object?>{
          'error': 'slot expired or missing',
        });
        return;
      }
      if (rec.sealedPayload != null) {
        await _sendJson(req.response, HttpStatus.conflict, <String, Object?>{
          'error': 'slot already sealed',
        });
        return;
      }
      rec.sealedPayload = <String, Object?>{
        'sender_x25519_pk': parsed['sender_x25519_pk'] as String,
        'mlkem768_ct': parsed['mlkem768_ct'] as String,
        'ciphertext': parsed['ciphertext'] as String,
      };
      await _sendJson(req.response, HttpStatus.ok, <String, Object?>{
        'ok': true,
      });
      return;
    }

    if (req.method == 'POST' && path == '/api/pair/consume') {
      if (forceNextConsumeExpired) {
        forceNextConsumeExpired = false;
        await _sendJson(req.response, HttpStatus.gone, <String, Object?>{
          'error': 'slot expired',
        });
        return;
      }
      final parsed = jsonDecode(bodyStr) as Map<String, dynamic>;
      if (parsed.containsKey('consume_token')) {
        await _sendJson(req.response, HttpStatus.badRequest, <String, Object?>{
          'error': 'consume_token must not be in request body',
        });
        return;
      }
      final slotId = (parsed['slot_id'] as String? ?? '').toUpperCase();
      final authHeader = req.headers.value('authorization') ?? '';
      final rec = _slots[slotId];
      if (rec == null || rec.consumed) {
        await _sendJson(req.response, HttpStatus.gone, <String, Object?>{
          'error': 'slot expired or already consumed',
        });
        return;
      }
      if (authHeader != 'Bearer ${rec.consumeToken}') {
        await _sendJson(req.response, HttpStatus.forbidden, <String, Object?>{
          'error': 'invalid consume token',
        });
        return;
      }
      final sealed = rec.sealedPayload;
      if (sealed == null) {
        await _sendJson(req.response, HttpStatus.accepted, <String, Object?>{
          'status': 'pending',
        });
        return;
      }
      rec.consumed = true;
      await _sendJson(req.response, HttpStatus.ok, sealed);
      return;
    }

    await _sendJson(req.response, HttpStatus.notFound, <String, Object?>{
      'error': 'not found',
    });
  }
}

List<LocaleStringAttribute> _collectSemanticsLocaleAttributes(
  SemanticsNode root,
) {
  final results = <LocaleStringAttribute>[];
  void visit(SemanticsNode node) {
    final data = node.getSemanticsData();
    for (final attrStr in <AttributedString>[
      data.attributedLabel,
      data.attributedValue,
      data.attributedHint,
    ]) {
      for (final attr in attrStr.attributes) {
        if (attr is LocaleStringAttribute) {
          results.add(attr);
        }
      }
    }
    node.visitChildren((child) {
      visit(child);
      return true;
    });
  }

  visit(root);
  return results;
}

String _flipLastCrockfordChar(String code) {
  final last = code[code.length - 1];
  final replacement = last == 'A' ? 'B' : 'A';
  return '${code.substring(0, code.length - 1)}$replacement';
}

Future<S3NomiSession> _createSeededKeylessClaimSession(
  MockS3Server mockServer, {
  required String bucket,
  String tenant = 'keyless-e2e-tenant',
  String accessKey = 'AKIA_KEYLESS_PRIMARY',
  String secretKey = 'SK_KEYLESS_PRIMARY',
  String pathMode = 'siv',
}) async {
  mockServer.registerKey(accessKey, secretKey);
  final seedPhrase = List<String>.filled(24, 'abandon');
  // Use a deterministic valid 24-word English BIP-39 phrase generated by Rust.
  final temp = S3NomiSession(
    config: ConnectionConfig(
      endpoint: mockServer.endpoint,
      tenant: tenant,
      bucket: bucket,
      accessKey: accessKey,
      secretKey: secretKey,
      passphrase: '',
    ),
  );
  // Build deterministic non-zero 32-byte vault key via known valid BIP-39 words.
  final words = encodeVaultKeyBip39Words(
    vaultKeyHex:
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  );
  expect(seedPhrase.length, equals(24));
  await temp.unlockWithBip39Phrase(
    endpoint: mockServer.endpoint,
    tenant: tenant,
    bucket: bucket,
    accessKey: accessKey,
    secretKey: secretKey,
    bip39Phrase: words.join(' '),
    posture: VaultUnlockPosture.coldKitOrGuardian,
  );
  temp.setObjectPathEncryptionMode(
    mode: pathMode == 'cleartext'
        ? ObjectPathEncryptionMode.cleartext
        : ObjectPathEncryptionMode.encryptedSiv,
  );
  await temp.initializeBucketVaultCanary(bucket: bucket);
  return temp;
}

void main() {
  late MockS3Server mockServer;
  late _LoopbackPairingRelayServer relayServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
    relayServer = await _LoopbackPairingRelayServer.start();
  });

  tearDownAll(() async {
    await relayServer.stop();
    await mockServer.stop();
  });

  setUp(() {
    SharedPreferences.setMockInitialValues(<String, Object>{});
    AppPersistenceService.debugResetDefaultInstance();
    AppPersistenceService.debugSetInstance(null);
    ConnectionView.debugDevServerEnabledOverride = false;
    ConnectionAuthController.debugCustomSealedProfilePathOverride = null;
    ConnectionAuthController.debugDisableAutoPairingTimers = false;
    KeylessOnboardingCard.debugQrFilePickerOverride = null;
    KeylessOnboardingCard.debugKitFilePickerOverride = null;
    KeylessOnboardingCard.debugClipboardReadOverride = null;
    KeylessOnboardingCard.debugClipboardWriteOverride = null;
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
    relayServer.defaultExpiresInSecs = 120;
    relayServer.forceNextConsumeExpired = false;
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    ConnectionAuthController.debugCustomSealedProfilePathOverride = null;
    ConnectionAuthController.debugDisableAutoPairingTimers = false;
    KeylessOnboardingCard.debugQrFilePickerOverride = null;
    KeylessOnboardingCard.debugKitFilePickerOverride = null;
    KeylessOnboardingCard.debugClipboardReadOverride = null;
    KeylessOnboardingCard.debugClipboardWriteOverride = null;
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
  });

  group('Keyless Onboarding, SLOT4-SAS4-PIN4 Pairing & SIV Path Mode', () {
    testWidgets(
      '3-Way KeylessOnboardingCard + collapsible Advanced Manual card render overflow-free across Material, Cupertino & Fluent at 375dp / 2.0x in EN & AR RTL',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final semanticsHandle = tester.ensureSemantics();
        try {
          for (final locale in const [Locale('en'), Locale('ar')]) {
            for (final designSystem in const [
              AppDesignSystem.material,
              AppDesignSystem.cupertino,
              AppDesignSystem.fluent,
            ]) {
              final session = S3NomiSession(
                config: ConnectionConfig.defaultConfig(),
              );
              addTearDown(session.dispose);
              session.setDesignSystem(system: designSystem);
              session.setLanguagePreference(
                preference: locale.languageCode == 'ar'
                    ? AppLanguagePreference.ar
                    : AppLanguagePreference.en,
              );

              Widget buildShell() {
                return switch (designSystem) {
                  AppDesignSystem.cupertino => CupertinoShell(
                    key: UniqueKey(),
                    session: session,
                    locale: locale,
                    onThemeChanged: () {},
                  ),
                  AppDesignSystem.fluent => FluentShell(
                    key: UniqueKey(),
                    session: session,
                    locale: locale,
                    onThemeChanged: () {},
                  ),
                  _ => MaterialShell(
                    key: UniqueKey(),
                    session: session,
                    locale: locale,
                    onThemeChanged: () {},
                  ),
                };
              }

              await tester.pumpWidget(
                MediaQuery(
                  data: const MediaQueryData(
                    size: Size(375, 900),
                    textScaler: TextScaler.linear(2.0),
                  ),
                  child: buildShell(),
                ),
              );
              await tester.runAsync(
                () => Future<void>.delayed(const Duration(milliseconds: 60)),
              );
              await tester.pumpAndSettleAsync();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'Zero RenderFlex overflows at 375dp / 2.0x for ${designSystem.name} (${locale.languageCode})',
              );

              expect(find.byKey(AppKeys.cardKeylessOnboarding), findsOneWidget);
              expect(find.byKey(AppKeys.connectionTabSignIn), findsOneWidget);
              expect(find.byKey(AppKeys.connectionTabAdvanced), findsOneWidget);
              // Unconfigured defaultConfig() launches start on Sign In tab across all 3 shells.
              expect(find.byKey(AppKeys.inputEndpoint), findsNothing);
              expect(find.byKey(AppKeys.btnConnect), findsNothing);

              // Tap targets >= 48x48 dp across all 3 onboarding tabs & connection tabs.
              for (final key in const [
                AppKeys.btnOnboardingTabScanQr,
                AppKeys.btnOnboardingTabImportKit,
                AppKeys.btnOnboardingTabPairCode,
                AppKeys.connectionTabSignIn,
                AppKeys.connectionTabAdvanced,
                AppKeys.connectionTabRecovery,
              ]) {
                final sz = tester.getSize(find.byKey(key));
                expect(
                  sz.width,
                  greaterThanOrEqualTo(48.0),
                  reason: '$key width >= 48dp in ${designSystem.name}',
                );
                expect(
                  sz.height,
                  greaterThanOrEqualTo(48.0),
                  reason: '$key height >= 48dp in ${designSystem.name}',
                );
              }

              // Switch through all 3 onboarding tabs at 375dp / 2.0x and verify zero overflows.
              await tester.ensureVisible(
                find.byKey(AppKeys.btnOnboardingTabImportKit),
              );
              await tester.ensureVisible(
                find.byKey(AppKeys.btnOnboardingTabImportKit),
              );
              await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
              await tester.pumpAndSettleAsync();
              expect(tester.takeException(), isNull);
              expect(
                find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
                findsOneWidget,
              );

              await tester.ensureVisible(
                find.byKey(AppKeys.btnOnboardingTabPairCode),
              );
              await tester.tap(find.byKey(AppKeys.btnOnboardingTabPairCode));
              await tester.pumpAndSettleAsync();
              expect(tester.takeException(), isNull);
              expect(
                find.byKey(AppKeys.inputPairRelaySiteOrigin),
                findsOneWidget,
              );
              expect(
                find.byKey(AppKeys.btnStartPairingCodeSession),
                findsOneWidget,
              );

              await tester.ensureVisible(
                find.byKey(AppKeys.btnOnboardingTabScanQr),
              );
              await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
              await tester.pumpAndSettleAsync();
              expect(tester.takeException(), isNull);

              // Verify Semantics LocaleStringAttribute matches locale on ConnectionView.
              final connSem = tester.getSemantics(find.byType(ConnectionView));
              final attrs = _collectSemanticsLocaleAttributes(connSem);
              expect(attrs, isNotEmpty);
              expect(
                attrs.every(
                  (a) => a.locale.languageCode == locale.languageCode,
                ),
                isTrue,
                reason:
                    'All ConnectionView Semantics LocaleStringAttributes must match ${locale.languageCode} on ${designSystem.name}',
              );
            }
          }

          // Also verify es, zh, ru, hi locales render overflow-free at 375dp / 2.0x across all 3 tabs!
          for (final entry in const <(Locale, AppLanguagePreference)>[
            (Locale('es'), AppLanguagePreference.es),
            (Locale('zh'), AppLanguagePreference.zh),
            (Locale('ru'), AppLanguagePreference.ru),
            (Locale('hi'), AppLanguagePreference.hi),
          ]) {
            final localeSess = S3NomiSession(
              config: ConnectionConfig.defaultConfig(),
            );
            addTearDown(localeSess.dispose);
            localeSess.setLanguagePreference(preference: entry.$2);
            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 900),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: MaterialShell(
                  key: UniqueKey(),
                  session: localeSess,
                  locale: entry.$1,
                  onThemeChanged: () {},
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Zero RenderFlex overflows at 375dp / 2.0x for ${entry.$1.languageCode}',
            );
            for (final tabKey in const [
              AppKeys.btnOnboardingTabImportKit,
              AppKeys.btnOnboardingTabPairCode,
              AppKeys.btnOnboardingTabScanQr,
            ]) {
              await tester.ensureVisible(find.byKey(tabKey));
              await tester.tap(find.byKey(tabKey));
              await tester.pumpAndSettleAsync();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'Zero RenderFlex overflows on $tabKey for ${entry.$1.languageCode}',
              );
            }
          }

          // Verify collapsible disclosure behavior when initialAdvancedManualExpanded: false
          final collapsedSess = S3NomiSession(
            config: ConnectionConfig.defaultConfig(),
          );
          addTearDown(collapsedSess.dispose);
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
                  session: collapsedSess,
                  initialAdvancedManualExpanded: false,
                  onConnected: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          expect(find.byKey(AppKeys.cardKeylessOnboarding), findsOneWidget);
          expect(find.byKey(AppKeys.inputEndpoint), findsNothing);
          expect(find.byKey(AppKeys.btnConnect), findsNothing);

          // Switch to Advanced tab -> manual fields, path encryption selector & btnConnect appear.
          await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
          await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.selectorConnectionPathEncryptionMode),
            findsOneWidget,
          );
          expect(find.byKey(AppKeys.cardAdvancedManualEntry), findsOneWidget);
          expect(find.byKey(AppKeys.inputEndpoint), findsOneWidget);
          expect(find.byKey(AppKeys.inputPassphrase), findsOneWidget);
          expect(find.byKey(AppKeys.btnConnect), findsOneWidget);

          // Switch back to Sign In tab -> manual fields hidden cleanly.
          await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
          await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.inputEndpoint), findsNothing);
        } finally {
          semanticsHandle.dispose();
        }
      },
    );

    testWidgets(
      'Option A (QR URI & SVG file), Option B (Paste Setup Token & Scrub Clipboard), "m": "conn" split-brain & save gate, and "m": "rotate" re-seal prompt under Posture 2',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const claimBucket = 'keyless-claim-e2e-bkt';
        final sender = await tester.runAsync(
          () =>
              _createSeededKeylessClaimSession(mockServer, bucket: claimBucket),
        );
        addTearDown(sender!.dispose);
        final senderFp = sender.visualVaultAndBuildFingerprint()!;
        expect(senderFp.split('-').length, equals(3));

        final bundle = sender.exportCompleteRecoveryKitBundle();
        final qrSvg = sender.renderActiveClaimQrSvg();
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        // 1. Option A: Unlock from s3nomi://claim/v1# QR URI text -> defaults to sealedLocalProfile
        //    and prompts to seal .s3nomi-profile.v3 before connecting!
        final qrSealTmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_qr_initial_seal_'),
        );
        final prevProfileOverride =
            ConnectionAuthController.debugCustomSealedProfilePathOverride;
        final qrSealedPath = '${qrSealTmpDir!.path}/qr_vault.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            qrSealedPath;
        addTearDown(() {
          ConnectionAuthController.debugCustomSealedProfilePathOverride =
              prevProfileOverride;
          if (qrSealTmpDir.existsSync()) {
            qrSealTmpDir.deleteSync(recursive: true);
          }
        });

        final qrTextSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(qrTextSession.dispose);
        var qrTextConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: qrTextSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => qrTextConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final qrPayloadTmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_qr_uri_file_'),
        );
        addTearDown(() async {
          if (qrPayloadTmpDir != null && qrPayloadTmpDir.existsSync()) {
            qrPayloadTmpDir.deleteSync(recursive: true);
          }
        });
        final qrPayloadFile = File('${qrPayloadTmpDir!.path}/claim_qr.txt')
          ..writeAsStringSync(bundle.claimQrUri);
        final prevQrPicker = KeylessOnboardingCard.debugQrFilePickerOverride;
        KeylessOnboardingCard.debugQrFilePickerOverride = () async =>
            qrPayloadFile.path;
        addTearDown(() {
          KeylessOnboardingCard.debugQrFilePickerOverride = prevQrPicker;
        });

        await tester.ensureVisible(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.inputOnboardingQrPayload), findsNothing);
        expect(find.byKey(AppKeys.btnSubmitOnboardingQr), findsNothing);
        await tester.ensureVisible(find.byKey(AppKeys.btnPickOnboardingQrFile));
        await tester.tap(find.byKey(AppKeys.btnPickOnboardingQrFile));
        await tester.pumpAndSettleAsync();

        expect(qrTextConnected, equals(0));
        expect(qrTextSession.hasVaultKey(), isTrue);
        expect(
          qrTextSession.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(
          qrTextSession.visualVaultAndBuildFingerprint(),
          equals(senderFp),
        );
        expect(find.byKey(AppKeys.badgeVisualVaultFingerprint), findsOneWidget);
        expect(find.textContaining(senderFp), findsOneWidget);
        expect(
          find.byKey(AppKeys.bannerRecoveryKitPlaintextNotice),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsOneWidget,
        );
        const qrLocalPass = 'Qr-Initial-Seal-Pass!2026';
        await tester.enterText(
          find.byKey(AppKeys.inputInitialProfileSealPassphrase),
          qrLocalPass,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnConfirmInitialProfileSeal),
        );
        await tester.tap(find.byKey(AppKeys.btnConfirmInitialProfileSeal));
        await tester.pumpAndSettleAsync();
        expect(qrTextConnected, equals(1));
        expect(File(qrSealedPath).existsSync(), isTrue);
        // Verify the sealed file actually survives closing & reopening into a fresh session.
        final reopenedSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(reopenedSession.dispose);
        await tester.runAsync(
          () => reopenedSession.unlockFromNativeSealedProfile(
            localPassphrase: qrLocalPass,
            tenantHint: 'keyless-e2e-tenant',
            customPath: qrSealedPath,
            verifyOnline: false,
          ),
        );
        expect(reopenedSession.hasVaultKey(), isTrue);
        expect(
          reopenedSession.visualVaultAndBuildFingerprint(),
          equals(senderFp),
        );

        // 2. Option A: Unlock from picked QR SVG file via readVerifiedLocalSecretFile
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_33_2_qr_svg_'),
        );
        addTearDown(() async {
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        final svgFile = File('${tmpDir!.path}/claim_qr.svg')
          ..writeAsStringSync(qrSvg);
        KeylessOnboardingCard.debugQrFilePickerOverride = () async =>
            svgFile.path;

        final qrSvgSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(qrSvgSession.dispose);
        var qrSvgConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: qrSvgSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => qrSvgConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.btnPickOnboardingQrFile));
        await tester.tap(find.byKey(AppKeys.btnPickOnboardingQrFile));
        await tester.pumpAndSettleAsync();
        expect(qrSvgConnected, equals(0));
        expect(
          qrSvgSession.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsOneWidget,
        );
        expect(qrSvgSession.visualVaultAndBuildFingerprint(), equals(senderFp));
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSkipInitialProfileSeal),
        );
        await tester.tap(find.byKey(AppKeys.btnSkipInitialProfileSeal));
        await tester.pumpAndSettleAsync();
        expect(qrSvgConnected, equals(1));
        expect(
          qrSvgSession.getUnlockPosture(),
          equals(VaultUnlockPosture.ephemeralRamOnly),
        );

        // 3. Option B: 1-click Paste Setup Token & Scrub Clipboard (immediate overwrite with '')
        final writtenClipboard = <String>[];
        String mockClipboard = bundle.setupToken;
        KeylessOnboardingCard.debugClipboardReadOverride = () async =>
            mockClipboard;
        KeylessOnboardingCard.debugClipboardWriteOverride = (text) async {
          mockClipboard = text;
          writtenClipboard.add(text);
        };

        final clipSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(clipSession.dispose);
        var clipConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: clipSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => clipConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
        );
        await tester.tap(
          find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
        );
        await tester.pumpAndSettleAsync();

        expect(writtenClipboard, equals(const <String>['']));
        expect(mockClipboard, isEmpty);
        expect(
          find.byKey(AppKeys.bannerClipboardScrubbedNotice),
          findsOneWidget,
        );
        expect(clipConnected, equals(0));
        expect(clipSession.hasVaultKey(), isTrue);
        expect(
          clipSession.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsOneWidget,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSkipInitialProfileSeal),
        );
        await tester.tap(find.byKey(AppKeys.btnSkipInitialProfileSeal));
        await tester.pumpAndSettleAsync();
        expect(clipConnected, equals(1));

        // 4. "m": "conn" split-brain canary rejection via Option B clipboard paste
        final splitBrainConnJson = jsonEncode(<String, Object?>{
          'v': 1,
          'm': 'conn',
          'ep': mockServer.endpoint,
          'tid': 'keyless-e2e-tenant',
          'bkt': claimBucket,
          'ak': 'AKIA_KEYLESS_PRIMARY',
          'sk': 'SK_KEYLESS_PRIMARY',
          'pm': 'siv',
        });
        mockClipboard = splitBrainConnJson;
        writtenClipboard.clear();
        final connSplitSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(connSplitSession.dispose);
        var connSplitConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: connSplitSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => connSplitConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();
        await tester.tap(
          find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
        );
        await tester.pumpAndSettleAsync();

        expect(writtenClipboard, equals(const <String>['']));
        expect(connSplitConnected, equals(0));
        expect(connSplitSession.hasVaultKey(), isFalse);
        expect(
          find.byKey(AppKeys.cardSaveCompleteRecoveryKitGate),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.cardConnVaultPassphraseSetup),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          findsNothing,
        );

        // 5. "m": "conn" on fresh empty account/bucket -> inline Vault Passphrase setup with confirm + auto profile seal
        final freshConnServer = await tester.runAsync(
          () => MockS3Server.start(),
        );
        freshConnServer!.registerKey(
          'AKIA_KEYLESS_PRIMARY',
          'SK_KEYLESS_PRIMARY',
        );
        addTearDown(freshConnServer.stop);
        const freshConnBucket = 'fresh-33-2-conn-gate-bkt';
        mockClipboard = jsonEncode(<String, Object?>{
          'v': 1,
          'm': 'conn',
          'ep': freshConnServer.endpoint,
          'tid': 'keyless-e2e-tenant',
          'bkt': freshConnBucket,
          'ak': 'AKIA_KEYLESS_PRIMARY',
          'sk': 'SK_KEYLESS_PRIMARY',
          'pm': 'siv',
        });
        final connGateProfilePath =
            '${tmpDir.path}/conn-setup-auto.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            connGateProfilePath;
        final connGateSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(connGateSession.dispose);
        var connGateConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: connGateSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => connGateConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();
        await tester.tap(
          find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
        );
        await tester.pumpAndSettleAsync();

        expect(connGateConnected, equals(0));
        expect(connGateSession.isRecoveryKitBackupRequired(), isFalse);
        expect(
          find.byKey(AppKeys.cardSaveCompleteRecoveryKitGate),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.cardConnVaultPassphraseSetup),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          findsOneWidget,
        );

        const freshConnPassphrase = 'Amber-Bridge-Timber-Compass-84!';
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultPassphrase),
          freshConnPassphrase,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          freshConnPassphrase,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSubmitConnVaultPassphrase),
        );
        await tester.tap(find.byKey(AppKeys.btnSubmitConnVaultPassphrase));
        await tester.pumpAndSettleAsync();

        expect(connGateConnected, equals(1));
        expect(connGateSession.isRecoveryKitBackupRequired(), isFalse);
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsNothing,
        );
        expect(File(connGateProfilePath).existsSync(), isTrue);
        expect(
          await freshConnServer.getStoredObjectBytes(
            freshConnBucket,
            '.s3nomi-vault-canary.v3',
          ),
          isNotNull,
        );

        // 6. "m": "rotate" under Posture 2 (SealedLocalProfile) preserves derived_key & active bucket
        //    and triggers 1-tap Re-Seal Prompt updating .s3nomi-profile.v3 on disk!
        final sealedProfilePath = '${tmpDir.path}/vault.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            sealedProfilePath;
        const localPass = 'Local-Sealed-Pass!2026';

        final rotSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(rotSession.dispose);
        await tester.runAsync(() async {
          await rotSession.importKitOrTokenFromBytes(
            kitBytes: utf8.encode(bundle.kitJson),
            posture: VaultUnlockPosture.sealedLocalProfile,
          );
          rotSession.applyGatewaySnapshot(
            snapshot: const GatewaySnapshot(
              buckets: <String>[claimBucket, 'active-rotated-bucket'],
              objects: <ObjectMetadata>[],
              objectsListed: false,
              datamapUpdates: <ObjectMetadata>[],
            ),
          );
          expect(
            rotSession.selectBucket(name: 'active-rotated-bucket'),
            isTrue,
          );
          await rotSession.saveSealedProfileToDisk(
            localPassphrase: localPass,
            allowLowEntropyTabletPin: false,
            customPath: sealedProfilePath,
          );
        });
        final keyHexBeforeRotate = rotSession.exportCachedVaultKeyHex();
        expect(keyHexBeforeRotate, isNotNull);

        const rotatedAk = 'AKIA_ROTATED_2';
        const rotatedSk = 'SK_ROTATED_2';
        mockServer.registerKey(rotatedAk, rotatedSk);

        var rotConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: rotSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => rotConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        mockClipboard = jsonEncode(<String, Object?>{
          'v': 1,
          'm': 'rotate',
          'ep': mockServer.endpoint,
          'tid': 'keyless-e2e-tenant',
          'bkt': '',
          'ak': rotatedAk,
          'sk': rotatedSk,
          'pm': 'siv',
        });
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();
        await tester.tap(
          find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
        );
        await tester.pumpAndSettleAsync();

        // Derived key & active bucket preserved; prompt surfaced before navigating away!
        expect(
          rotSession.exportCachedVaultKeyHex(),
          equals(keyHexBeforeRotate),
        );
        expect(rotSession.currentBucket(), equals('active-rotated-bucket'));
        expect(rotSession.getConfig().accessKey, equals(rotatedAk));
        expect(rotConnected, equals(0));
        expect(
          find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.btnConfirmResealProfileAfterRotation),
          findsOneWidget,
        );

        final resealPassField = find.descendant(
          of: find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
          matching: find.byType(TextField),
        );
        await tester.enterText(resealPassField, localPass);
        await tester.ensureVisible(
          find.byKey(AppKeys.btnConfirmResealProfileAfterRotation),
        );
        await tester.tap(
          find.byKey(AppKeys.btnConfirmResealProfileAfterRotation),
        );
        await tester.pumpAndSettleAsync();

        expect(rotConnected, equals(1));
        expect(
          find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
          findsNothing,
        );

        // Fresh session unsealing .s3nomi-profile.v3 from disk sees rotated AK/SK & preserved bucket!
        final reloaded = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(reloaded.dispose);
        final unsealed = await tester.runAsync(
          () => reloaded.unlockFromNativeSealedProfile(
            localPassphrase: localPass,
            tenantHint: 'keyless-e2e-tenant',
            customPath: sealedProfilePath,
            verifyOnline: false,
          ),
        );
        expect(unsealed!.accessKey, equals(rotatedAk));
        expect(unsealed.bucket, equals('active-rotated-bucket'));
        expect(reloaded.getConfig().secretKey, equals(rotatedSk));
        expect(reloaded.exportCachedVaultKeyHex(), equals(keyHexBeforeRotate));
      },
    );

    testWidgets(
      'Option C (Pair via 12-Character SLOT4-SAS4-PIN4 Code): live loopback HTTP relay E2E unlock + Visual Fingerprint + wrong-PIN4 honeypot fails closed with errorPairingSasMismatch + clean cancel/expiry',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const pairBucket = 'pair-code-e2e-bkt';
        final sender = await tester.runAsync(
          () =>
              _createSeededKeylessClaimSession(mockServer, bucket: pairBucket),
        );
        addTearDown(sender!.dispose);
        final senderFp = sender.visualVaultAndBuildFingerprint()!;
        final bundle = sender.exportCompleteRecoveryKitBundle();

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        // 1. Live loopback HTTP relay E2E claim pairing
        final receiver = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(receiver.dispose);
        var pairConnected = 0;

        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: receiver,
                enableAutoPairingPollTimer: false,
                onConnected: () => pairConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabPairCode),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabPairCode));
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputPairRelaySiteOrigin),
          relayServer.origin,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnStartPairingCodeSession),
        );
        await tester.tap(find.byKey(AppKeys.btnStartPairingCodeSession));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textActivePairingCode),
        );
        await tester.pumpAndSettleAsync();

        final codeText = tester
            .widget<Text>(find.byKey(AppKeys.textActivePairingCode))
            .data!;
        expect(
          RegExp(r'^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$').hasMatch(codeText),
          isTrue,
        );
        expect(
          Directionality.of(
            tester.element(find.byKey(AppKeys.textActivePairingCode)),
          ),
          equals(TextDirection.ltr),
        );
        expect(find.byKey(AppKeys.textPairingCountdown), findsOneWidget);

        // Poll while unsealed (202 Accepted) -> stays open cleanly
        await tester.ensureVisible(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.tap(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.pumpAndSettleAsync();
        expect(pairConnected, equals(0));
        expect(find.byKey(AppKeys.textActivePairingCode), findsOneWidget);

        // Wrong-PIN4 fails closed on sender before encapsulation with pairingSasMismatch!
        final tamperedPinCode = _flipLastCrockfordChar(codeText);
        Object? sasMismatchErr;
        await tester.runAsync(() async {
          try {
            await sender.sealPayloadToRemotePairingCode(
              siteOrigin: relayServer.origin,
              pairingCode: tamperedPinCode,
              payloadJson: utf8.encode(bundle.kitJson),
            );
          } catch (e) {
            sasMismatchErr = e;
          }
        });
        expect(
          sasMismatchErr,
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.pairingSasMismatch,
          ),
        );

        // Legitimate sender seals "m": "claim" to real 12-char code -> receiver polls & unlocks!
        await tester.runAsync(
          () => sender.sealPayloadToRemotePairingCode(
            siteOrigin: relayServer.origin,
            pairingCode: codeText,
            payloadJson: utf8.encode(bundle.kitJson),
          ),
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.tap(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.pumpAndSettleAsync();

        expect(pairConnected, equals(1));
        expect(receiver.hasVaultKey(), isTrue);
        expect(receiver.visualVaultAndBuildFingerprint(), equals(senderFp));
        expect(find.byKey(AppKeys.badgeVisualVaultFingerprint), findsOneWidget);
        expect(find.textContaining(senderFp), findsOneWidget);
        expect(find.byKey(AppKeys.textActivePairingCode), findsNothing);

        // 2. Rogue relay / forged honeypot ciphertext injection fails closed with localized errorPairingSasMismatch!
        final honeypotTarget = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(honeypotTarget.dispose);
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: honeypotTarget,
                enableAutoPairingPollTimer: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabPairCode),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabPairCode));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputPairRelaySiteOrigin),
          relayServer.origin,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnStartPairingCodeSession),
        );
        await tester.tap(find.byKey(AppKeys.btnStartPairingCodeSession));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textActivePairingCode),
        );
        await tester.pumpAndSettleAsync();

        final hpCode = tester
            .widget<Text>(find.byKey(AppKeys.textActivePairingCode))
            .data!;
        final slotId = hpCode.split('-').first;
        // Inject forged non-zero X25519 pk (basepoint 9) + 1088-byte ct + bogus ciphertext into relay!
        final fakeX25519 = List<int>.filled(32, 0)..[0] = 9;
        final fakeCt = List<int>.filled(1088, 0x42);
        final fakeAead = List<int>.filled(64, 0x77);
        String b64u(List<int> b) => base64UrlEncode(b).replaceAll('=', '');
        relayServer.injectForgedSeal(
          slotId: slotId,
          senderX25519PkB64: b64u(fakeX25519),
          mlkem768CtB64: b64u(fakeCt),
          ciphertextB64: b64u(fakeAead),
        );

        await tester.ensureVisible(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.tap(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.pumpAndSettleAsync();

        expect(honeypotTarget.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.textActivePairingCode), findsNothing);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining('PIN/SAS mismatch'),
          ),
          findsOneWidget,
        );

        // 3. Cancel active pairing slot cleanly & test 410 expired slot error formatting
        await tester.ensureVisible(
          find.byKey(AppKeys.btnStartPairingCodeSession),
        );
        await tester.tap(find.byKey(AppKeys.btnStartPairingCodeSession));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textActivePairingCode),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnCancelPairingCodeSession),
        );
        await tester.tap(find.byKey(AppKeys.btnCancelPairingCodeSession));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.textActivePairingCode), findsNothing);

        await tester.ensureVisible(
          find.byKey(AppKeys.btnStartPairingCodeSession),
        );
        await tester.tap(find.byKey(AppKeys.btnStartPairingCodeSession));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textActivePairingCode),
        );
        await tester.pumpAndSettleAsync();
        relayServer.forceNextConsumeExpired = true;
        await tester.ensureVisible(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.tap(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.textActivePairingCode), findsNothing);
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining(
              'Pairing slot expired or already consumed',
            ),
          ),
          findsOneWidget,
        );

        // 4. Non-English locale (`es`) leads with localized S3nomiErrorFormatter summaries
        final esSess = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(esSess.dispose);
        esSess.setLanguagePreference(preference: AppLanguagePreference.es);
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            locale: const Locale('es'),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: esSess,
                enableAutoPairingPollTimer: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabPairCode),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabPairCode));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputPairRelaySiteOrigin),
          relayServer.origin,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnStartPairingCodeSession),
        );
        await tester.tap(find.byKey(AppKeys.btnStartPairingCodeSession));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textActivePairingCode),
        );
        await tester.pumpAndSettleAsync();
        final esCode = tester
            .widget<Text>(find.byKey(AppKeys.textActivePairingCode))
            .data!;
        final esSlotId = esCode.split('-').first;
        relayServer.injectForgedSeal(
          slotId: esSlotId,
          senderX25519PkB64: b64u(fakeX25519),
          mlkem768CtB64: b64u(fakeCt),
          ciphertextB64: b64u(fakeAead),
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.tap(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.pumpAndSettleAsync();
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining(
              AppLocalizationsEs().errorPairingSasMismatch,
            ),
          ),
          findsOneWidget,
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnStartPairingCodeSession),
        );
        await tester.tap(find.byKey(AppKeys.btnStartPairingCodeSession));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textActivePairingCode),
        );
        await tester.pumpAndSettleAsync();
        relayServer.forceNextConsumeExpired = true;
        await tester.ensureVisible(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.tap(find.byKey(AppKeys.btnPollPairingSlotNow));
        await tester.pumpAndSettleAsync();
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining(
              AppLocalizationsEs().errorPairingSlotExpired,
            ),
          ),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'ObjectPathEncryptionMode EncryptedSiv vs Cleartext selector (ConnectionView & SettingsView), AppPersistenceService, Isolate Worker SIV propagation, virtual folders, decryption & Sealed Share Capsule display_filename',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        // 1. AppPersistenceService leaves unset S3NomiSession constructor defaults untouched!
        final prefs = InMemoryPreferencesBackend();
        final persistence = AppPersistenceService(prefs: prefs);
        AppPersistenceService.debugSetInstance(persistence);

        final unsetDefaultKeyless = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(unsetDefaultKeyless.dispose);
        expect(
          unsetDefaultKeyless.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        final unsetDefaultManual = S3NomiSession(
          config: mockServer.config(passphrase: 'ManualPassphrase!2026'),
        );
        addTearDown(unsetDefaultManual.dispose);
        expect(
          unsetDefaultManual.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );

        // When prefKeyObjectPathEncryptionMode is absent in SharedPreferences,
        // restorePreferencesIntoSession leaves both default EncryptedSiv sessions
        // and an explicit Cleartext session untouched.
        final explicitCleartextManual = S3NomiSession(
          config: mockServer.config(passphrase: 'ManualPassphrase!2026'),
        );
        addTearDown(explicitCleartextManual.dispose);
        explicitCleartextManual.setObjectPathEncryptionMode(
          mode: ObjectPathEncryptionMode.cleartext,
        );
        await tester.runAsync(() async {
          await persistence.restorePreferencesIntoSession(unsetDefaultKeyless);
          await persistence.restorePreferencesIntoSession(unsetDefaultManual);
          await persistence.restorePreferencesIntoSession(
            explicitCleartextManual,
          );
        });
        expect(
          unsetDefaultKeyless.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        expect(
          unsetDefaultManual.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        expect(
          explicitCleartextManual.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.cleartext),
        );

        // 2. Toggle ObjectPathEncryptionMode in ConnectionView and SettingsView
        const sivBucket = 'siv-e2e-upload-bkt';
        final session = await tester.runAsync(
          () => _createSeededKeylessClaimSession(mockServer, bucket: sivBucket),
        );
        addTearDown(session!.dispose);
        mockServer.setSharesEligible(eligible: true);
        addTearDown(() => mockServer.setSharesEligible(eligible: false));
        await tester.runAsync(() => session.verifyAndConnect());

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                enableAutoPairingPollTimer: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnConnectionPathModeCleartext),
        );
        await tester.tap(find.byKey(AppKeys.btnConnectionPathModeCleartext));
        await tester.pumpAndSettleAsync();
        expect(
          session.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.cleartext),
        );
        expect(
          prefs.debugEntries[AppPersistenceService
              .prefKeyObjectPathEncryptionMode],
          equals('cleartext'),
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnConnectionPathModeSiv),
        );
        await tester.tap(find.byKey(AppKeys.btnConnectionPathModeSiv));
        await tester.pumpAndSettleAsync();
        expect(
          session.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        expect(
          prefs.debugEntries[AppPersistenceService
              .prefKeyObjectPathEncryptionMode],
          equals('siv'),
        );

        // Now verify SettingsView selector + VisualVaultFingerprintBadge
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(body: SettingsView(session: session)),
          ),
        );
        await tester.pumpAndSettleAsync();
        final securityTab = find.byKey(AppKeys.settingsCategorySecurity);
        await tester.ensureVisible(securityTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(securityTab);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.badgeVisualVaultFingerprint), findsOneWidget);
        expect(
          find.byKey(AppKeys.selectorSettingsPathEncryptionMode),
          findsOneWidget,
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnSettingsPathModeCleartext),
        );
        await tester.tap(find.byKey(AppKeys.btnSettingsPathModeCleartext));
        await tester.pumpAndSettleAsync();
        expect(
          session.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.cleartext),
        );

        await tester.ensureVisible(find.byKey(AppKeys.btnSettingsPathModeSiv));
        await tester.tap(find.byKey(AppKeys.btnSettingsPathModeSiv));
        await tester.pumpAndSettleAsync();
        expect(
          session.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );

        // Persisted 'cleartext' and 'siv' override session defaults on restorePreferencesIntoSession.
        await tester.runAsync(
          () => persistence.persistObjectPathEncryptionMode(
            ObjectPathEncryptionMode.cleartext,
          ),
        );
        final restoredCleartextSession = S3NomiSession(
          config: mockServer.config(
            bucket: sivBucket,
            passphrase: 'ManualPassphrase!2026',
            reset: false,
          ),
        );
        addTearDown(restoredCleartextSession.dispose);
        await tester.runAsync(
          () => persistence.restorePreferencesIntoSession(
            restoredCleartextSession,
          ),
        );
        expect(
          restoredCleartextSession.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.cleartext),
        );

        await tester.runAsync(
          () => persistence.persistObjectPathEncryptionMode(
            ObjectPathEncryptionMode.encryptedSiv,
          ),
        );
        final restoredSivSession = S3NomiSession(
          config: mockServer.config(
            bucket: sivBucket,
            passphrase: 'ManualPassphrase!2026',
            reset: false,
          ),
        );
        addTearDown(restoredSivSession.dispose);
        restoredSivSession.setObjectPathEncryptionMode(
          mode: ObjectPathEncryptionMode.cleartext,
        );
        await tester.runAsync(
          () => persistence.restorePreferencesIntoSession(restoredSivSession),
        );
        expect(
          restoredSivSession.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );

        // 3. EncryptedSiv upload onto MockS3Server: zero '.' on wire, canary unencrypted,
        //    virtual folder listing, decrypted download, and 35.3 share display_filename!
        mockServer.clearRecordedRequests();
        const logicalKey = 'docs/2026/secret_plan.pdf';
        final plainBytes = utf8.encode('Top secret 2026 PDF payload bytes');
        final expectedWireKey = session.encodeWireObjectKey(
          key: logicalKey,
          bucket: sivBucket,
        );
        expect(expectedWireKey, isNot(equals(logicalKey)));
        expect(expectedWireKey, isNot(contains('docs')));
        expect(expectedWireKey, isNot(contains('2026')));
        expect(expectedWireKey, isNot(contains('secret_plan')));
        expect(expectedWireKey, isNot(contains('.')));
        expect('/'.allMatches(expectedWireKey).length, equals(2));

        final meta = await tester.runAsync(
          () => session.uploadObjectWithOptions(
            key: logicalKey,
            rawBytes: plainBytes,
            isSync: true,
            standalone: true,
            bucket: sivBucket,
          ),
        );
        expect(meta!.key, equals(logicalKey));

        final reqs = await tester.runAsync(mockServer.getRecordedRequests);
        final putPaths = reqs!
            .where((r) => r.method == 'PUT')
            .map((r) => r.path)
            .toList();
        expect(
          putPaths.any((p) => p == '/$sivBucket/$expectedWireKey'),
          isTrue,
          reason: 'Wire PUT must target encrypted SIV object path',
        );
        expect(
          putPaths.any((p) => p.contains('secret_plan') || p.contains('.pdf')),
          isFalse,
        );
        expect(
          await mockServer.getStoredObjectBytes(
            sivBucket,
            '.s3nomi-vault-canary.v3',
          ),
          isNotNull,
          reason: '.s3nomi-vault-canary.v3 must remain an unencrypted sentinel',
        );

        // Virtual folder listing works seamlessly via BucketCatalogStore
        final rootListing = session.listFoldersAndFiles(prefix: '');
        expect(rootListing.subfolders, contains('docs/'));
        final docsListing = session.listFoldersAndFiles(prefix: 'docs/');
        expect(docsListing.subfolders, contains('docs/2026/'));
        final leafListing = session.listFoldersAndFiles(prefix: 'docs/2026/');
        expect(leafListing.files.map((f) => f.key), contains(logicalKey));

        // Download & decrypt logical key seamlessly
        final dlPayload = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: logicalKey,
            bucket: sivBucket,
          ),
        );
        addTearDown(dlPayload!.dispose);
        expect(dlPayload.intoBytes(), equals(plainBytes));

        // 35.3 standalone share capsule preserves decrypted display_filename ("secret_plan.pdf")!
        final createdShare = await tester.runAsync(
          () => session.createObjectShareLink(
            key: logicalKey,
            bucket: sivBucket,
            includeFilename: true,
            ttlSecs: BigInt.from(3600),
            maxOpens: BigInt.from(3),
            allowRawCiphertext: false,
          ),
        );
        final shareReceiver = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(shareReceiver.dispose);
        final openedShare = await tester.runAsync(
          () => shareReceiver.openSharedLinkCapsule(
            shareUrl: createdShare!.shareUrl,
          ),
        );
        addTearDown(() {
          if (!openedShare!.isDisposed) openedShare.close();
        });
        expect(openedShare!.displayFilename(), equals('secret_plan.pdf'));

        // 4. Background Isolate worker propagation (encryptedSivPaths: true)
        final workerDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_33_2_worker_siv_'),
        );
        addTearDown(() async {
          if (workerDir != null && workerDir.existsSync()) {
            workerDir.deleteSync(recursive: true);
          }
        });
        final workerFile = File('${workerDir!.path}/alpha_note.txt')
          ..writeAsStringSync('Encrypted isolate SIV upload payload');
        final derivedKeyCopy = Uint8List.fromList(session.deriveVaultKey());
        final cfg = session.getConfig();
        const workerLogicalKey = 'nested/alpha_note.txt';
        final expectedWorkerWireKey = session.encodeWireObjectKey(
          key: workerLogicalKey,
          bucket: sivBucket,
        );
        expect(expectedWorkerWireKey, isNot(contains('alpha_note')));
        expect(expectedWorkerWireKey, isNot(contains('.')));

        mockServer.clearRecordedRequests();
        final receivePort = ReceivePort();
        final errorPort = ReceivePort();
        addTearDown(() {
          receivePort.close();
          errorPort.close();
        });
        final workerArgs = DirectoryUploadWorkerArgs(
          sendPort: receivePort.sendPort,
          endpoint: cfg.endpoint,
          tenant: cfg.tenant,
          bucket: sivBucket,
          accessKey: cfg.accessKey,
          secretKey: cfg.secretKey,
          derivedKey: derivedKeyCopy,
          filePaths: <String>[workerFile.path],
          fileKeys: const <String>[workerLogicalKey],
          isFastMode: false,
          encryptedSivPaths: true,
        );
        final iso = await tester.runAsync(
          () => Isolate.spawn(
            directoryUploadWorkerEntryPoint,
            workerArgs,
            onError: errorPort.sendPort,
          ),
        );
        final workerMsgs = <Map>[];
        await tester.runAsync(() async {
          await for (final msg in receivePort) {
            if (msg is Map) {
              workerMsgs.add(msg);
              if (msg['type'] == 'done' || msg['type'] == 'fatal_error') {
                break;
              }
            }
          }
        });
        iso!.kill(priority: Isolate.immediate);
        derivedKeyCopy.fillRange(0, derivedKeyCopy.length, 0);

        final doneMsg = workerMsgs.firstWhere((m) => m['type'] == 'done');
        expect(doneMsg['uploadedCount'], equals(1));

        final workerReqs = await tester.runAsync(
          mockServer.getRecordedRequests,
        );
        final workerPutPaths = workerReqs!
            .where((r) => r.method == 'PUT')
            .map((r) => r.path)
            .toList();
        expect(
          workerPutPaths.any((p) => p == '/$sivBucket/$expectedWorkerWireKey'),
          isTrue,
          reason: 'Background isolate must upload with SIV-encrypted wire key',
        );
        expect(workerPutPaths.any((p) => p.contains('alpha_note')), isFalse);

        // Parent session refreshes via Gateway ListObjectsV2 and downloads worker-uploaded SIV object seamlessly
        await tester.runAsync(() async {
          session.beginObjectSync();
          final src = session.objectStreamSource();
          try {
            await for (final page in streamGatewayObjects(source: src)) {
              session.applyObjectPage(page: page);
            }
          } finally {
            if (!src.isDisposed) src.dispose();
          }
          session.finishObjectSync(complete: true, streamCapped: false);
        });
        final dlWorkerPayload = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: workerLogicalKey,
            bucket: sivBucket,
          ),
        );
        addTearDown(dlWorkerPayload!.dispose);
        expect(
          utf8.decode(dlWorkerPayload.intoBytes()),
          equals('Encrypted isolate SIV upload payload'),
        );
      },
    );

    testWidgets(
      'Manual ConnectionView connect with defaultConfig() starts collapsed, preserves displayed EncryptedSiv default without touching selector, and uploads SIV-encrypted objects',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const manualBucket = 'manual-siv-default-bkt';
        const ak = 'AKIA_MANUAL_SIV_DEFAULT';
        const sk = 'SK_MANUAL_SIV_DEFAULT';
        const pass = 'Manual-Siv-Default-Pass!2026';
        mockServer.registerKey(ak, sk);

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);
        expect(
          session.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );

        var connectedCount = 0;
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
                enableDevServerOverride: false,
                enableAutoPairingPollTimer: false,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Fresh defaultConfig() session starts with Advanced Manual Entry collapsed.
        expect(find.byKey(AppKeys.inputEndpoint), findsNothing);
        expect(find.byKey(AppKeys.btnConnect), findsNothing);

        // Switch to Advanced tab WITHOUT touching selectorConnectionPathEncryptionMode.
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'test-tenant');
        await tester.enterText(find.byKey(AppKeys.inputBucket), manualBucket);
        await tester.enterText(find.byKey(AppKeys.inputAccessKey), ak);
        await tester.enterText(find.byKey(AppKeys.inputSecretKey), sk);
        await tester.enterText(find.byKey(AppKeys.inputPassphrase), pass);
        await tester.pumpAndSettleAsync();

        // First Connect tap prompts for new-vault canary confirmation.
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.inputConfirmPassphrase),
        );
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputConfirmPassphrase),
          pass,
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.runAsync(() async {
          for (var i = 0; i < 60 && connectedCount == 0; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();

        expect(connectedCount, equals(1));
        expect(session.isGatewaySessionActive(), isTrue);
        expect(
          session.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );

        // Uploaded object must be SIV-encrypted on mockServer!
        mockServer.clearRecordedRequests();
        const logicalKey = 'manual_docs/q4_budget.pdf';
        final plainBytes = utf8.encode('Manual connect default SIV payload');
        final expectedWireKey = session.encodeWireObjectKey(
          key: logicalKey,
          bucket: manualBucket,
        );
        expect(expectedWireKey, isNot(equals(logicalKey)));
        expect(expectedWireKey, isNot(contains('manual_docs')));
        expect(expectedWireKey, isNot(contains('q4_budget')));

        await tester.runAsync(
          () => session.uploadObjectWithOptions(
            key: logicalKey,
            rawBytes: plainBytes,
            isSync: true,
            standalone: true,
            bucket: manualBucket,
          ),
        );
        final reqs = await tester.runAsync(mockServer.getRecordedRequests);
        final putPaths = reqs!
            .where((r) => r.method == 'PUT')
            .map((r) => r.path)
            .toList();
        expect(
          putPaths.any((p) => p == '/$manualBucket/$expectedWireKey'),
          isTrue,
        );
        expect(
          putPaths.any((p) => p.contains('q4_budget') || p.contains('.pdf')),
          isFalse,
        );

        final dl = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: logicalKey,
            bucket: manualBucket,
          ),
        );
        addTearDown(dl!.dispose);
        expect(dl.intoBytes(), equals(plainBytes));
      },
    );

    testWidgets(
      'VisualVaultFingerprintBadge isolates 3-word token in LTR while preserving Arabic RTL label layout, and ConnectionView defaults to Sign In even with a pre-populated manual ConnectionConfig',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const words = 'alpha-bravo-charlie';
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('ar'),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            builder: (ctx, child) => MediaQuery(
              data: MediaQuery.of(ctx)
                  .copyWith(textScaler: const TextScaler.linear(2.0)),
              child: child!,
            ),
            home: Scaffold(
              body: Builder(
                builder: (ctx) => Padding(
                  padding: const EdgeInsets.all(16),
                  child: VisualVaultFingerprintBadge(
                    words: words,
                    style: AdaptiveShellStyle.of(ctx),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.badgeVisualVaultFingerprint), findsOneWidget);
        expect(find.textContaining(words), findsOneWidget);
        expect(
          Directionality.of(
            tester.element(find.textContaining('بصمة الخزينة')),
          ),
          equals(TextDirection.rtl),
        );
        expect(
          Directionality.of(tester.element(find.textContaining(words))),
          equals(TextDirection.ltr),
        );

        // Both unconfigured and pre-populated manual sessions default to Sign In (not Advanced)
        // unless the user explicitly switches to Advanced or passes initialTab / initialAdvancedManualExpanded.
        final emptySession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(emptySession.dispose);
        final manualSession = S3NomiSession(
          config: mockServer.config(
            bucket: 'prepop-expand-bkt',
            passphrase: 'PrepopulatedManual!2026',
          ),
        );
        addTearDown(manualSession.dispose);

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: emptySession,
                enableDevServerOverride: false,
                enableAutoPairingPollTimer: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.cardKeylessOnboarding), findsOneWidget);
        expect(find.byKey(AppKeys.inputEndpoint), findsNothing);
        expect(find.byKey(AppKeys.btnConnect), findsNothing);

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: manualSession,
                enableDevServerOverride: false,
                enableAutoPairingPollTimer: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.cardKeylessOnboarding), findsOneWidget);
        expect(find.byKey(AppKeys.inputEndpoint), findsNothing);
        expect(find.byKey(AppKeys.btnConnect), findsNothing);

        // Switching to Advanced manually reveals the pre-populated fields.
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.inputEndpoint), findsOneWidget);
        expect(find.byKey(AppKeys.btnConnect), findsOneWidget);
      },
    );

    testWidgets(
      'Option A on-demand camera QR scan requests camera strictly on tap, surfaces permission-denied guidance, decodes grayscale frame in Rust, and scrubs Dart luma buffer',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(900, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        // Seed a real keyless vault and render its single-<path> QR SVG to rasterize as a grayscale camera frame.
        const bucket = 'camera-qr-claim-bkt';
        final seedSess = await tester.runAsync(
          () => _createSeededKeylessClaimSession(mockServer, bucket: bucket),
        );
        addTearDown(seedSess!.dispose);
        final svg = seedSess.renderActiveClaimQrSvg();
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        // Rasterize the SVG viewBox & horizontal-run path `M<gx> <gy>h<run>v1h-<run>z` into an 8-bit grayscale frame.
        final vbMatch = RegExp(r'viewBox="0 0 (\d+) (\d+)"').firstMatch(svg)!;
        final totalMods = int.parse(vbMatch.group(1)!);
        const scale = 6;
        final frameW = totalMods * scale;
        final frameH = totalMods * scale;
        final sourceLuma = Uint8List(frameW * frameH)
          ..fillRange(0, frameW * frameH, 236);
        final dMatch = RegExp(r'\bd="([^"]+)"').firstMatch(svg)!;
        for (final runMatch in RegExp(
          r'M(\d+)\s+(\d+)h(\d+)v1h-\d+z',
        ).allMatches(dMatch.group(1)!)) {
          final gx = int.parse(runMatch.group(1)!);
          final gy = int.parse(runMatch.group(2)!);
          final run = int.parse(runMatch.group(3)!);
          for (var py = gy * scale; py < (gy + 1) * scale; py++) {
            for (var px = gx * scale; px < (gx + run) * scale; px++) {
              sourceLuma[py * frameW + px] = 18;
            }
          }
        }

        QrCameraBridge.debugIsSupportedOverride = true;
        addTearDown(() {
          QrCameraBridge.debugIsSupportedOverride = null;
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(QrCameraBridge.channel, null);
        });

        var cameraCalls = 0;
        var denyNext = true;
        Uint8List? deliveredLuma;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
              if (call.method == 'stopQrScanSession') return true;
              expect(call.method, equals('startQrScanSession'));
              cameraCalls++;
              if (denyNext) {
                throw PlatformException(
                  code: 'camera_permission_denied',
                  message: 'Denied by user',
                );
              }
              deliveredLuma = Uint8List.fromList(sourceLuma);
              unawaited(
                Future<void>.microtask(() async {
                  const codec = StandardMethodCodec();
                  final data = codec.encodeMethodCall(
                    MethodCall('onQrLumaFrame', <String, Object>{
                      'luma': deliveredLuma!,
                      'width': frameW,
                      'height': frameH,
                    }),
                  );
                  final replyCompleter = Completer<Object?>();
                  unawaited(
                    TestDefaultBinaryMessengerBinding
                        .instance
                        .defaultBinaryMessenger
                        .handlePlatformMessage(
                          QrCameraBridge.channel.name,
                          data,
                          (ByteData? reply) {
                            replyCompleter.complete(
                              reply == null
                                  ? null
                                  : codec.decodeEnvelope(reply),
                            );
                          },
                        ),
                  );
                  final accepted = await replyCompleter.future;
                  expect(accepted, isTrue);
                }),
              );
              return true;
            });

        final targetSess = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(targetSess.dispose);
        var connected = false;

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: targetSess,
                enableDevServerOverride: false,
                enableAutoPairingPollTimer: false,
                onConnected: () => connected = true,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Strictly on-demand: mounting ConnectionView must NEVER touch the camera channel.
        expect(cameraCalls, equals(0));
        await tester.ensureVisible(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnScanOnboardingQrCamera), findsOneWidget);

        // 1. User denies camera permission -> localized permission guidance surfaces.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnScanOnboardingQrCamera),
        );
        await tester.tap(find.byKey(AppKeys.btnScanOnboardingQrCamera));
        await tester.pumpAndSettleAsync();
        expect(cameraCalls, equals(1));
        expect(connected, isFalse);
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining(
              AppLocalizationsEn().errorCameraPermissionDenied,
            ),
          ),
          findsOneWidget,
        );

        // 2. User grants camera permission -> grayscale frame decoded in Rust Zeroizing RAM, defaults to sealedLocalProfile + initial seal prompt, and connects after skip/confirm.
        denyNext = false;
        await tester.ensureVisible(
          find.byKey(AppKeys.btnScanOnboardingQrCamera),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnScanOnboardingQrCamera));
        await tester.pumpAndSettleAsync();
        expect(cameraCalls, equals(2));
        expect(connected, isFalse);
        expect(
          targetSess.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsOneWidget,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSkipInitialProfileSeal),
        );
        await tester.tap(find.byKey(AppKeys.btnSkipInitialProfileSeal));
        await tester.pumpAndSettleAsync();
        expect(connected, isTrue);
        expect(targetSess.currentBucket(), equals(bucket));
        expect(targetSess.hasVaultKey(), isTrue);
        expect(deliveredLuma, isNotNull);

        // 3. Direct receiver-side QrLumaFrame passed into ConnectionAuthController is zero-scrubbed in-place in `finally`.
        final scrubSess = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(scrubSess.dispose);
        final authCtrl = ConnectionAuthController(
          session: scrubSess,
          areDevBinariesAvailableOverride: () => false,
          enableAutoPairingPollTimer: false,
        );
        addTearDown(authCtrl.dispose);
        final receiverLuma = Uint8List.fromList(sourceLuma);
        expect(receiverLuma.any((b) => b != 0), isTrue);
        var scrubConnected = false;
        await tester.runAsync(
          () => authCtrl.importOnboardingClaimQrLumaFrame(
            frame: QrLumaFrame(
              luma: receiverLuma,
              width: frameW,
              height: frameH,
            ),
            resolveL10n: () => AppLocalizationsEn(),
            isMounted: () => true,
            announce: (_) {},
            onConnected: () => scrubConnected = true,
          ),
        );
        expect(scrubConnected, isFalse);
        expect(authCtrl.awaitingInitialProfileSeal, isTrue);
        expect(
          scrubSess.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(receiverLuma.every((b) => b == 0), isTrue);
        await tester.runAsync(
          () => authCtrl.skipInitialProfileSealAndConnect(
            resolveL10n: () => AppLocalizationsEn(),
            isMounted: () => true,
            announce: (_) {},
            onConnected: () => scrubConnected = true,
          ),
        );
        expect(scrubConnected, isTrue);
      },
    );

    testWidgets(
      'default onboarding tab selects Import Kit on desktop and web and Scan Pairing QR on native mobile',
      (tester) async {
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.linux,
            isWeb: false,
          ),
          equals(KeylessOnboardingOption.importKit),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.macOS,
            isWeb: false,
          ),
          equals(KeylessOnboardingOption.importKit),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.windows,
            isWeb: false,
          ),
          equals(KeylessOnboardingOption.importKit),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.linux,
            isWeb: true,
          ),
          equals(KeylessOnboardingOption.importKit),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.android,
            isWeb: false,
          ),
          equals(KeylessOnboardingOption.scanQr),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.iOS,
            isWeb: false,
          ),
          equals(KeylessOnboardingOption.scanQr),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.android,
            isWeb: true,
          ),
          equals(KeylessOnboardingOption.importKit),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.iOS,
            isWeb: true,
          ),
          equals(KeylessOnboardingOption.importKit),
        );
        expect(
          KeylessOnboardingCard.resolveDefaultOnboardingOption(
            platform: TargetPlatform.macOS,
            isWeb: true,
            maxTouchPoints: 5,
          ),
          equals(KeylessOnboardingOption.importKit),
        );

        final prevPlatform = debugDefaultTargetPlatformOverride;
        try {
          debugDefaultTargetPlatformOverride = TargetPlatform.linux;
          final desktopSess = S3NomiSession(
            config: ConnectionConfig.defaultConfig(),
          );
          addTearDown(desktopSess.dispose);
          await tester.pumpWidget(
            MaterialApp(
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: Scaffold(
                body: ConnectionView(
                  session: desktopSess,
                  enableDevServerOverride: false,
                  enableAutoPairingPollTimer: false,
                  onConnected: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
            findsOneWidget,
          );
          expect(find.byKey(AppKeys.inputOnboardingQrPayload), findsNothing);
          expect(find.byKey(AppKeys.btnSubmitOnboardingQr), findsNothing);

          debugDefaultTargetPlatformOverride = TargetPlatform.android;
          final mobileSess = S3NomiSession(
            config: ConnectionConfig.defaultConfig(),
          );
          addTearDown(mobileSess.dispose);
          await tester.pumpWidget(
            MaterialApp(
              key: UniqueKey(),
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: Scaffold(
                body: ConnectionView(
                  session: mobileSess,
                  enableDevServerOverride: false,
                  enableAutoPairingPollTimer: false,
                  onConnected: () {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.inputOnboardingQrPayload), findsNothing);
          expect(find.byKey(AppKeys.btnSubmitOnboardingQr), findsNothing);
          expect(find.byKey(AppKeys.btnPickOnboardingQrFile), findsOneWidget);
          expect(find.byKey(AppKeys.btnScanOnboardingQrCamera), findsOneWidget);
          expect(
            find.byKey(AppKeys.btnPasteSetupTokenAndScrubClipboard),
            findsNothing,
          );
        } finally {
          debugDefaultTargetPlatformOverride = prevPlatform;
        }
      },
    );

    testWidgets(
      'picking a recovery kit file respects sealedLocalProfile default and shows initial seal prompt',
      (tester) async {
        const kitBucket = 'picked-kit-cold-posture-bkt';
        final sender = await tester.runAsync(
          () => _createSeededKeylessClaimSession(mockServer, bucket: kitBucket),
        );
        addTearDown(sender!.dispose);
        final bundle = sender.exportCompleteRecoveryKitBundle();
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_kit_file_posture_'),
        );
        final kitFile = File('${tmpDir!.path}/vault.s3nomi-kit')
          ..writeAsStringSync(bundle.kitJson);
        final prevKitPicker = KeylessOnboardingCard.debugKitFilePickerOverride;
        KeylessOnboardingCard.debugKitFilePickerOverride = () async =>
            PickedColdRecoveryKitFile(
              fileName: 'vault.s3nomi-kit',
              filePath: kitFile.path,
            );
        addTearDown(() {
          KeylessOnboardingCard.debugKitFilePickerOverride = prevKitPicker;
          if (tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });

        final kitSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(kitSession.dispose);
        var connectedCount = 0;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: kitSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();
        // Trigger file picker by tapping the Import Setup Token or Kit button with empty text field.
        await tester.ensureVisible(find.text('Import Setup Token or Kit').last);
        await tester.tap(find.text('Import Setup Token or Kit').last);
        await tester.pumpAndSettleAsync();

        expect(connectedCount, equals(0));
        expect(kitSession.hasVaultKey(), isTrue);
        expect(
          kitSession.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(
          find.byKey(AppKeys.bannerRecoveryKitPlaintextNotice),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsOneWidget,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSkipInitialProfileSeal),
        );
        await tester.tap(find.byKey(AppKeys.btnSkipInitialProfileSeal));
        await tester.pumpAndSettleAsync();
        expect(connectedCount, equals(1));
      },
    );

    testWidgets(
      'manual credential entry on Advanced tab defaults to ephemeral RAM-only posture without writing a local profile',
      (tester) async {
        const manualBucket = 'manual-ephemeral-posture-bkt';
        mockServer.registerKey('AKIA_MANUAL_EPHEM', 'SK_MANUAL_EPHEM');
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_manual_ephem_'),
        );
        final prevOverride =
            ConnectionAuthController.debugCustomSealedProfilePathOverride;
        final unusedProfilePath =
            '${tmpDir!.path}/should_not_exist.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            unusedProfilePath;
        addTearDown(() {
          ConnectionAuthController.debugCustomSealedProfilePathOverride =
              prevOverride;
          if (tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });

        // Pre-seed bucket canary via setup session.
        final setup = S3NomiSession(
          config: mockServer.config(
            bucket: manualBucket,
            tenant: 'manual-tenant',
            accessKey: 'AKIA_MANUAL_EPHEM',
            secretKey: 'SK_MANUAL_EPHEM',
            passphrase: 'Manual-Ephemeral-Pass!2026',
          ),
        );
        addTearDown(setup.dispose);
        await tester.runAsync(() async {
          await setup.verifyAndConnect();
          await setup.initializeBucketVaultCanary(bucket: manualBucket);
        });

        final manualSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(manualSession.dispose);
        var connectedCount = 0;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: manualSession,
                enableAutoPairingPollTimer: false,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputTenant),
          'manual-tenant',
        );
        await tester.enterText(find.byKey(AppKeys.inputBucket), manualBucket);
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MANUAL_EPHEM',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SK_MANUAL_EPHEM',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'Manual-Ephemeral-Pass!2026',
        );
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettleAsync();

        expect(connectedCount, equals(1));
        expect(
          manualSession.getUnlockPosture(),
          equals(VaultUnlockPosture.ephemeralRamOnly),
        );
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsNothing,
        );
        expect(File(unusedProfilePath).existsSync(), isFalse);
      },
    );

    test('QR camera bridge returns mutable zeroizable frame and ignores unmodifiable buffer scrub', () async {
      const width = 4;
      const height = 4;
      final sourceView = Uint8List.fromList(
        List<int>.generate(width * height, (i) => 17 + i),
      ).asUnmodifiableView();

      // Direct scrub on an unmodifiable view must be a safe no-op.
      final emptyFrame = QrLumaFrame(luma: Uint8List(0), width: 0, height: 0);
      emptyFrame.scrub();
      QrLumaFrame(luma: sourceView, width: width, height: height).scrub();
      expect(sourceView.first, equals(17));

      QrCameraBridge.debugIsSupportedOverride = true;
      addTearDown(() {
        QrCameraBridge.debugIsSupportedOverride = null;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(QrCameraBridge.channel, null);
      });

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            expect(call.method, equals('captureQrLumaFrame'));
            return <String, Object>{
              'luma': sourceView,
              'width': width,
              'height': height,
            };
          });

      final frame = await QrCameraBridge.captureQrLumaFrame();
      expect(frame, isNotNull);
      expect(frame!.luma, equals(sourceView));
      expect(identical(frame.luma, sourceView), isFalse);
      frame.scrub();
      expect(frame.luma.every((b) => b == 0), isTrue);

      // Invalid dimensions paired with an unmodifiable view must throw QrCameraException, not UnsupportedError.
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            return <String, Object>{
              'luma': sourceView,
              'width': width + 1,
              'height': height,
            };
          });
      await expectLater(
        QrCameraBridge.captureQrLumaFrame(),
        throwsA(
          isA<QrCameraException>().having(
            (e) => e.kind,
            'kind',
            equals(QrCameraFailureKind.unavailable),
          ),
        ),
      );
    });

    testWidgets(
      'KeylessOnboardingCard scans an unmodifiable camera frame on Android without throwing UnsupportedError',
      (WidgetTester tester) async {
        final prevPlatform = debugDefaultTargetPlatformOverride;
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        QrCameraBridge.debugIsSupportedOverride = null;
        addTearDown(() {
          debugDefaultTargetPlatformOverride = prevPlatform;
          QrCameraBridge.debugIsSupportedOverride = null;
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(QrCameraBridge.channel, null);
        });

        final unmodifiableFrameBytes = Uint8List.fromList(
          List<int>.filled(64, 180),
        ).asUnmodifiableView();
        QrLumaFrame? receivedFrame;
        String? localError;

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
              if (call.method == 'stopQrScanSession') return true;
              expect(call.method, equals('startQrScanSession'));
              unawaited(
                Future<void>.microtask(() async {
                  const codec = StandardMethodCodec();
                  final data = codec.encodeMethodCall(
                    MethodCall('onQrLumaFrame', <String, Object>{
                      'luma': unmodifiableFrameBytes,
                      'width': 8,
                      'height': 8,
                    }),
                  );
                  unawaited(
                    TestDefaultBinaryMessengerBinding
                        .instance
                        .defaultBinaryMessenger
                        .handlePlatformMessage(
                          QrCameraBridge.channel.name,
                          data,
                          (_) {},
                        ),
                  );
                }),
              );
              return true;
            });

        final sess = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(sess.dispose);

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: KeylessOnboardingCard(
                  session: sess,
                  isBusy: false,
                  isStartingPairing: false,
                  isPollingPairing: false,
                  activePairingInfo: null,
                  pairingRemainingSeconds: 0,
                  clipboardScrubbedNoticeVisible: false,
                  onClipboardScrubbed: () {},
                  onImportClaimQr: (_) async {},
                  onImportClaimQrLumaFrame: (frame) async {
                    receivedFrame = frame;
                  },
                  onImportKitPath: (_) async {},
                  onImportKitBytes: (_) async {},
                  onUnlockWithBip39: (_) async {},
                  onStartPairingSession: (_) async {},
                  onPollPairingNow: () async {},
                  onCancelPairingSession: () {},
                  onLocalError: (msg) => localError = msg,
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

        expect(localError, isNull);
        expect(receivedFrame, isNotNull);
        expect(receivedFrame!.luma.every((b) => b == 0), isTrue);
        expect(tester.takeException(), isNull);
      },
    );

    test('live camera viewfinder streams empty frame then accepts valid frame and treats user cancel without error', () async {
      QrCameraBridge.debugIsSupportedOverride = true;
      addTearDown(() {
        QrCameraBridge.debugIsSupportedOverride = null;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(QrCameraBridge.channel, null);
      });

      Future<Object?> sendNative(String method, Object? args) async {
        const codec = StandardMethodCodec();
        final data = codec.encodeMethodCall(MethodCall(method, args));
        final completer = Completer<Object?>();
        unawaited(
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .handlePlatformMessage(QrCameraBridge.channel.name, data, (
                ByteData? reply,
              ) {
                if (reply == null) {
                  completer.complete(null);
                  return;
                }
                completer.complete(codec.decodeEnvelope(reply));
              }),
        );
        return completer.future;
      }

      var stopCalls = 0;
      final frameReplies = <Object?>[];
      final framesObserved = <QrLumaFrame>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') {
              stopCalls++;
              return true;
            }
            expect(call.method, equals('startQrScanSession'));
            unawaited(
              Future<void>.microtask(() async {
                final f1 = Uint8List.fromList(List<int>.filled(16, 128));
                final r1 = await sendNative('onQrLumaFrame', <String, Object>{
                  'luma': f1,
                  'width': 4,
                  'height': 4,
                });
                frameReplies.add(r1);
                final f2 = Uint8List.fromList(List<int>.filled(16, 64));
                final r2 = await sendNative('onQrLumaFrame', <String, Object>{
                  'luma': f2,
                  'width': 4,
                  'height': 4,
                });
                frameReplies.add(r2);
              }),
            );
            return true;
          });

      var callIdx = 0;
      final accepted = await QrCameraBridge.scanQrWithLiveViewfinder(
        onFrame: (frame) async {
          framesObserved.add(frame);
          callIdx++;
          return callIdx == 2;
        },
      );
      expect(accepted, isTrue);
      expect(frameReplies, equals(<Object?>[false, true]));
      expect(framesObserved.length, equals(2));
      for (final f in framesObserved) {
        expect(f.luma.every((b) => b == 0), isTrue);
      }
      expect(stopCalls, equals(1));

      // User cancellation closes cleanly with false and zero diagnostic errors.
      AppDiagnosticLogger.instance.clear();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') return true;
            unawaited(
              Future<void>.microtask(() async {
                await sendNative('onQrScanClosed', <String, Object>{
                  'reason': 'cancelled',
                });
              }),
            );
            return true;
          });
      final cancelledResult = await QrCameraBridge.scanQrWithLiveViewfinder(
        onFrame: (_) async => false,
      );
      expect(cancelledResult, isFalse);
      expect(AppDiagnosticLogger.instance.listEntries(), isEmpty);

      // Error thrown by onFrame stops the session and propagates cleanly.
      stopCalls = 0;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') {
              stopCalls++;
              return true;
            }
            unawaited(
              Future<void>.microtask(() async {
                await sendNative('onQrLumaFrame', <String, Object>{
                  'luma': Uint8List.fromList(List<int>.filled(16, 42)),
                  'width': 4,
                  'height': 4,
                });
              }),
            );
            return true;
          });
      await expectLater(
        QrCameraBridge.scanQrWithLiveViewfinder(
          onFrame: (_) async => throw const FormatException('not s3nomi'),
        ),
        throwsA(isA<FormatException>()),
      );
      expect(stopCalls, equals(1));

      // Concurrent second scan fails cleanly without disrupting the active scan.
      stopCalls = 0;
      final scanStarted = Completer<void>();
      final allowFrameDelivery = Completer<void>();
      final frameReplyCompleter = Completer<Object?>();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') {
              stopCalls++;
              return true;
            }
            expect(call.method, equals('startQrScanSession'));
            final args = call.arguments as Map;
            expect(args['promptText'], equals('Align QR code inside frame'));
            expect(args['cancelLabel'], equals('Cancel'));
            if (!scanStarted.isCompleted) {
              scanStarted.complete();
            }
            unawaited(
              allowFrameDelivery.future.then((_) async {
                final r = await sendNative('onQrLumaFrame', <String, Object>{
                  'luma': Uint8List.fromList(List<int>.filled(16, 99)),
                  'width': 4,
                  'height': 4,
                });
                frameReplyCompleter.complete(r);
              }),
            );
            return true;
          });

      final firstScan = QrCameraBridge.scanQrWithLiveViewfinder(
        onFrame: (_) async => true,
      );
      await scanStarted.future;

      await expectLater(
        QrCameraBridge.scanQrWithLiveViewfinder(onFrame: (_) async => false),
        throwsA(
          isA<QrCameraException>().having(
            (e) => e.kind,
            'kind',
            QrCameraFailureKind.unavailable,
          ),
        ),
      );
      expect(stopCalls, equals(0));

      allowFrameDelivery.complete();
      expect(await frameReplyCompleter.future, isTrue);
      expect(await firstScan, isTrue);
      expect(stopCalls, equals(1));

      // Cancelling while onFrame is suspended marks cancelToken cancelled,
      // keeps concurrent scans blocked until in-flight decode settles, and
      // suppresses post-cancel completion callbacks.
      final cancelToken = QrScanCancellationToken();
      final frameEntered = Completer<void>();
      final frameDecodeGate = Completer<void>();
      var postCancelConnected = false;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') return true;
            unawaited(
              Future<void>.microtask(() async {
                unawaited(
                  sendNative('onQrLumaFrame', <String, Object>{
                    'luma': Uint8List.fromList(List<int>.filled(16, 77)),
                    'width': 4,
                    'height': 4,
                  }),
                );
                await frameEntered.future;
                await sendNative('onQrScanClosed', <String, Object>{
                  'reason': 'cancelled',
                });
              }),
            );
            return true;
          });

      final cancelledScan = QrCameraBridge.scanQrWithLiveViewfinder(
        cancelToken: cancelToken,
        onFrame: (_) async {
          if (!frameEntered.isCompleted) {
            frameEntered.complete();
          }
          await frameDecodeGate.future;
          if (!cancelToken.isCancelled) {
            postCancelConnected = true;
            return true;
          }
          return false;
        },
      );
      await frameEntered.future;
      // Give onQrScanClosed('cancelled') a microtask to flip cancelToken.
      await Future<void>.delayed(Duration.zero);
      expect(cancelToken.isCancelled, isTrue);

      // Concurrent scan MUST remain blocked until frameDecodeGate completes.
      await expectLater(
        QrCameraBridge.scanQrWithLiveViewfinder(onFrame: (_) async => false),
        throwsA(
          isA<QrCameraException>().having(
            (e) => e.kind,
            'kind',
            QrCameraFailureKind.unavailable,
          ),
        ),
      );

      frameDecodeGate.complete();
      expect(await cancelledScan, isFalse);
      expect(postCancelConnected, isFalse);

      // Once in-flight frame settles, lock is released for a fresh scan.
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') return true;
            unawaited(
              Future<void>.microtask(() async {
                await sendNative('onQrScanClosed', <String, Object>{
                  'reason': 'cancelled',
                });
              }),
            );
            return true;
          });
      expect(
        await QrCameraBridge.scanQrWithLiveViewfinder(
          onFrame: (_) async => false,
        ),
        isFalse,
      );

      // Native camera_busy rejection must NOT stop another active native session.
      stopCalls = 0;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') {
              stopCalls++;
              return true;
            }
            throw PlatformException(
              code: 'camera_busy',
              message: 'Another camera session is active',
            );
          });
      await expectLater(
        QrCameraBridge.scanQrWithLiveViewfinder(onFrame: (_) async => false),
        throwsA(
          isA<QrCameraException>().having(
            (e) => e.kind,
            'kind',
            QrCameraFailureKind.unavailable,
          ),
        ),
      );
      expect(stopCalls, equals(0));
    });

    test('tryImportOnboardingClaimQrLumaFrame returns true before remote vault probe finishes and clears probing state when done', () async {
      final probeGate = Completer<BucketVaultStatus>();
      final session = _PendingProbeConnSession(probeGate: probeGate);
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final frame = QrLumaFrame(
        luma: Uint8List.fromList(List<int>.filled(16, 128)),
        width: 4,
        height: 4,
      );
      final accepted = await controller.tryImportOnboardingClaimQrLumaFrame(
        frame: frame,
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () {},
      );

      // Must resolve true immediately while probeBucketVaultStatus() is pending.
      expect(accepted, isTrue);
      expect(controller.awaitingConnVaultPassphrase, isTrue);
      expect(controller.isProbingConnVaultStatus, isTrue);

      probeGate.complete(BucketVaultStatus.verifiedExistingVault);
      await Future<void>.delayed(Duration.zero);
      await Future<void>.delayed(Duration.zero);
      expect(controller.isProbingConnVaultStatus, isFalse);
      expect(
        controller.connVaultProbeStatus,
        equals(BucketVaultStatus.verifiedExistingVault),
      );
    });

    test('tryImportOnboardingClaimQrLumaFrame keeps controller busy while ephemeral claim verifyAndConnect runs', () async {
      final prevInstance = AppPersistenceService.instance;
      AppPersistenceService.debugSetInstance(
        AppPersistenceService(
          prefs: InMemoryPreferencesBackend(),
          forceWebMode: false,
        ),
      );
      addTearDown(() => AppPersistenceService.debugSetInstance(prevInstance));

      final verifyGate = Completer<ConnectionStatus>();
      final session = _EphemeralClaimBusySession(verifyGate: verifyGate);
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);
      controller.setUnlockPosture(VaultUnlockPosture.ephemeralRamOnly);

      var connectedCalls = 0;
      final frame = QrLumaFrame(
        luma: Uint8List.fromList(List<int>.filled(16, 44)),
        width: 4,
        height: 4,
      );
      final accepted = await controller.tryImportOnboardingClaimQrLumaFrame(
        frame: frame,
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCalls++,
      );

      expect(accepted, isTrue);
      expect(controller.isBusy, isTrue);
      expect(connectedCalls, equals(0));

      verifyGate.complete(
        const ConnectionStatus(isConnected: true, message: 'ok'),
      );
      for (var i = 0; i < 6 && controller.isBusy; i++) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(controller.isBusy, isFalse);
      expect(connectedCalls, equals(1));
    });

    test('cancelling live claim QR decode while already unlocked restores prior session config and derived key', () async {
      final decodeGate = Completer<void>();
      final priorKeyHex = List<String>.filled(64, 'a').join();
      final session = _UnlockedRollbackSession(
        priorKeyHex: priorKeyHex,
        decodeGate: decodeGate,
      );
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      var cancelled = false;
      final frame = QrLumaFrame(
        luma: Uint8List.fromList(List<int>.filled(16, 55)),
        width: 4,
        height: 4,
      );
      final importFuture = controller.tryImportOnboardingClaimQrLumaFrame(
        frame: frame,
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () {},
        isCancelled: () => cancelled,
      );

      // Simulate user cancelling while Rust decode overwrote session config & key.
      await session.decodeEntered.future;
      cancelled = true;
      decodeGate.complete();

      final accepted = await importFuture;
      expect(accepted, isFalse);
      expect(session.stashCalls, equals(1));
      expect(session.lastCheckpointRestore, isTrue);
      expect(session.config.accessKey, equals('AKIA_PRIOR'));
      expect(session.config.tenant, equals('prior-tenant'));
      expect(session.config.bucket, equals('prior-bucket'));
      expect(session.currentKeyHex, equals(priorKeyHex));
      expect(session.hasKey, isTrue);
    });

    test(
      'DeepLinkBridge accepts guardian share deep links case-insensitively',
      () {
        expect(
          DeepLinkBridge.isSupportedS3nomiDeepLink('s3nomi://guardian/v1#abc'),
          isTrue,
        );
        expect(
          DeepLinkBridge.isSupportedS3nomiDeepLink('S3NOMI://GUARDIAN/V1/xyz'),
          isTrue,
        );
        expect(
          DeepLinkBridge.isSupportedS3nomiDeepLink(
            'https://evil.example/guardian',
          ),
          isFalse,
        );
      },
    );

    testWidgets(
      'inline vault passphrase setup card renders without overflow across all three shells at 375x812 and 2x text scale',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
        final shellSystems = <AppDesignSystem>[
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ];
        for (final locale in const [Locale('en'), Locale('ar')]) {
          for (final system in shellSystems) {
            for (final brightness in Brightness.values) {
              final sess = S3NomiSession(
                config: ConnectionConfig.defaultConfig(),
              );
              sess.setDesignSystem(system: system);
              sess.setThemeMode(
                mode: brightness == Brightness.dark
                    ? AppThemeMode.dark
                    : AppThemeMode.light,
              );
              addTearDown(sess.dispose);

              final theme = ThemeColors.buildMaterialTheme(preset, brightness);
              final fluentTheme = ThemeColors.buildFluentTheme(
                preset,
                brightness,
              );

              final card = ConnVaultPassphraseSetupCard(
                session: sess,
                bucket: 'family-photos',
                endpoint: 'https://s3.example.test',
                unlockPosture: VaultUnlockPosture.sealedLocalProfile,
                allowLowEntropyTabletPin: false,
                saveProfile: true,
                isProbing: false,
                probeStatus: BucketVaultStatus.uninitializedEmptyVault,
                probeFailed: false,
                isBusy: false,
                onAllowLowEntropyTabletPinChanged: (_) {},
                onSaveProfileChanged: (_) {},
                onSubmit: (_, _) async => true,
                onCancel: () {},
              );

              await tester.pumpWidget(
                MediaQuery(
                  data: const MediaQueryData(
                    size: Size(375, 812),
                    textScaler: TextScaler.linear(2.0),
                  ),
                  child: MaterialApp(
                    key: UniqueKey(),
                    locale: locale,
                    theme: theme,
                    localizationsDelegates: const [
                      fluent.FluentLocalizations.delegate,
                      cupertino.DefaultCupertinoLocalizations.delegate,
                      ...s3nomiLocalizationsDelegates,
                    ],
                    supportedLocales: AppLocalizations.supportedLocales,
                    home: fluent.FluentTheme(
                      data: fluentTheme,
                      child: Scaffold(body: SingleChildScrollView(child: card)),
                    ),
                  ),
                ),
              );
              await tester.pumpAndSettleAsync();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'ConnVaultPassphraseSetupCard overflowed on ${locale.languageCode}/${system.name}/${brightness.name}',
              );
              expect(
                find.byKey(AppKeys.cardConnVaultPassphraseSetup),
                findsOneWidget,
              );
              expect(
                find.byKey(AppKeys.inputConnVaultPassphrase),
                findsOneWidget,
              );
              expect(
                find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
                findsOneWidget,
              );
              expect(
                find.byKey(AppKeys.switchConnVaultSaveProfile),
                findsOneWidget,
              );
              expect(
                find.byKey(AppKeys.switchConnVaultLowEntropyPin),
                findsOneWidget,
              );
              expect(
                find.byKey(AppKeys.btnSubmitConnVaultPassphrase),
                findsOneWidget,
              );
              expect(
                find.byKey(AppKeys.btnCancelConnVaultPassphrase),
                findsOneWidget,
              );
            }
          }
        }
      },
    );

    testWidgets(
      'passphrase setup card defaults to Save Profile and click-warns before switching to Ephemeral across all three shells',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
        for (final locale in const [Locale('en'), Locale('ar')]) {
          for (final system in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            final sess = S3NomiSession(
              config: ConnectionConfig.defaultConfig(),
            );
            sess.setDesignSystem(system: system);
            addTearDown(sess.dispose);
            var saveProfile = true;
            final theme = ThemeColors.buildMaterialTheme(
              preset,
              Brightness.light,
            );
            final fluentTheme = ThemeColors.buildFluentTheme(
              preset,
              Brightness.light,
            );

            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 812),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: MaterialApp(
                  key: UniqueKey(),
                  locale: locale,
                  theme: theme,
                  localizationsDelegates: const [
                    fluent.FluentLocalizations.delegate,
                    cupertino.DefaultCupertinoLocalizations.delegate,
                    ...s3nomiLocalizationsDelegates,
                  ],
                  supportedLocales: AppLocalizations.supportedLocales,
                  home: StatefulBuilder(
                    builder: (context, setLocalState) => fluent.FluentTheme(
                      data: fluentTheme,
                      child: Scaffold(
                        body: SingleChildScrollView(
                          child: ConnVaultPassphraseSetupCard(
                            session: sess,
                            bucket: 'family-vault',
                            endpoint: 'https://s3.example.test',
                            unlockPosture: saveProfile
                                ? VaultUnlockPosture.sealedLocalProfile
                                : VaultUnlockPosture.ephemeralRamOnly,
                            allowLowEntropyTabletPin: false,
                            saveProfile: saveProfile,
                            isProbing: false,
                            probeStatus:
                                BucketVaultStatus.verifiedExistingVault,
                            probeFailed: false,
                            isBusy: false,
                            onAllowLowEntropyTabletPinChanged: (_) {},
                            onSaveProfileChanged: (next) =>
                                setLocalState(() => saveProfile = next),
                            onSubmit: (_, _) async => true,
                            onCancel: () {},
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            expect(saveProfile, isTrue);
            expect(
              find.byKey(AppKeys.switchConnVaultLowEntropyPin),
              findsOneWidget,
            );

            // Toggle Save Profile -> Ephemeral: must show warning dialog first.
            final toggle = find.byKey(AppKeys.switchConnVaultSaveProfile);
            await tester.ensureVisible(toggle);
            await tester.tap(toggle);
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Ephemeral click-warn dialog overflowed on ${locale.languageCode}/${system.name}',
            );
            expect(
              find.byKey(AppKeys.dialogConfirmConnEphemeralMode),
              findsOneWidget,
            );

            // Cancel preserves Save Profile = true.
            final cancelBtn = find.byKey(AppKeys.btnCancelConnEphemeralMode);
            await tester.ensureVisible(cancelBtn);
            await tester.pumpAndSettleAsync();
            await tester.tap(cancelBtn);
            await tester.pumpAndSettleAsync();
            expect(saveProfile, isTrue);
            expect(
              find.byKey(AppKeys.switchConnVaultLowEntropyPin),
              findsOneWidget,
            );

            // Toggle again and Confirm -> switches to Ephemeral and hides PIN toggle.
            await tester.ensureVisible(toggle);
            await tester.tap(toggle);
            await tester.pumpAndSettleAsync();
            final confirmBtn = find.byKey(AppKeys.btnConfirmConnEphemeralMode);
            await tester.ensureVisible(confirmBtn);
            await tester.pumpAndSettleAsync();
            await tester.tap(confirmBtn);
            await tester.pumpAndSettleAsync();
            expect(saveProfile, isFalse);
            expect(
              find.byKey(AppKeys.switchConnVaultLowEntropyPin),
              findsNothing,
            );

            // Toggling back Ephemeral -> Save Profile requires no warning dialog.
            await tester.ensureVisible(toggle);
            await tester.tap(toggle);
            await tester.pumpAndSettleAsync();
            expect(
              find.byKey(AppKeys.dialogConfirmConnEphemeralMode),
              findsNothing,
            );
            expect(saveProfile, isTrue);
          }
        }
      },
    );

    test('submitConnVaultPassphraseSetup persists Web consent and saves sealed profile when Save Profile is enabled on Web', () async {
      final prevInstance = AppPersistenceService.instance;
      final webPrefs = InMemoryPreferencesBackend();
      final webService = AppPersistenceService(
        prefs: webPrefs,
        forceWebMode: true,
      );
      AppPersistenceService.debugSetInstance(webService);
      addTearDown(() => AppPersistenceService.debugSetInstance(prevInstance));

      final session = _WebConnSealSession();
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);
      expect(controller.connSaveProfile, isTrue);

      var connectedCalls = 0;
      final ok = await controller.submitConnVaultPassphraseSetup(
        passphrase: 'Strong-Web-Save-Profile-Passphrase!2026',
        confirmPassphrase: '',
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCalls++,
      );

      expect(ok, isTrue);
      expect(connectedCalls, equals(1));
      expect(controller.hasAuthenticatedGatewaySession, isTrue);
      expect(await webService.loadWebOptInSealedProfileBytes(), isNotNull);
      expect(
        await webPrefs.getBool(
          AppPersistenceService.prefKeyWebSealedProfileConsent,
        ),
        isTrue,
      );
    });

    test('submitConnVaultPassphraseSetup leaves Web sealed-profile consent unset when verifyAndConnect fails', () async {
      final prevInstance = AppPersistenceService.instance;
      final webPrefs = InMemoryPreferencesBackend();
      final webService = AppPersistenceService(
        prefs: webPrefs,
        forceWebMode: true,
      );
      AppPersistenceService.debugSetInstance(webService);
      addTearDown(() => AppPersistenceService.debugSetInstance(prevInstance));

      final session = _WebConnSealSession(
        connectStatus: const ConnectionStatus(
          isConnected: false,
          message: 'authentication failed',
        ),
      );
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);
      expect(controller.connSaveProfile, isTrue);

      var connectedCalls = 0;
      final ok = await controller.submitConnVaultPassphraseSetup(
        passphrase: 'Strong-Web-Save-Profile-Passphrase!2026',
        confirmPassphrase: '',
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCalls++,
      );

      expect(ok, isFalse);
      expect(connectedCalls, equals(0));
      expect(controller.hasAuthenticatedGatewaySession, isFalse);
      expect(await webService.loadWebOptInSealedProfileBytes(), isNull);
      expect(
        await webPrefs.getBool(
          AppPersistenceService.prefKeyWebSealedProfileConsent,
        ),
        isNot(isTrue),
      );
    });
  });
}

class _PendingProbeConnSession implements S3NomiSession {
  final Completer<BucketVaultStatus> probeGate;
  ConnectionConfig config = const ConnectionConfig(
    endpoint: 'https://s3.example.test',
    tenant: 'probe-tenant',
    bucket: 'probe-bucket',
    accessKey: 'AKIA_PROBE',
    secretKey: 'SECRET_PROBE',
    passphrase: '',
  );

  _PendingProbeConnSession({required this.probeGate});

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => config;

  @override
  String currentBucket() => config.bucket;

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  bool hasVaultKey() => false;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  VaultUnlockPosture getUnlockPosture() => VaultUnlockPosture.ephemeralRamOnly;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {}

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  void setObjectPathEncryptionMode({required ObjectPathEncryptionMode mode}) {}

  @override
  void updateConfig({required ConnectionConfig config}) {
    this.config = config;
  }

  @override
  Future<UnlockedProfileSummary?> tryImportClaimQrLumaFrame({
    required List<int> luma,
    required int width,
    required int height,
    required VaultUnlockPosture posture,
  }) async => UnlockedProfileSummary(
    endpoint: config.endpoint,
    tenant: config.tenant,
    bucket: config.bucket,
    accessKey: config.accessKey,
    pathMode: KeylessPathMode.siv,
    posture: posture,
    requiresRecoveryKitBackup: false,
    requiresVaultPassphrase: true,
    vaultFingerprint: 'fp-probe',
    upgradedSecurityEpoch: false,
    lowEntropyPinWarning: false,
  );

  @override
  Future<BucketVaultStatus> probeBucketVaultStatus() => probeGate.future;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _WebConnSealSession implements S3NomiSession {
  final ConnectionStatus connectStatus;
  ConnectionConfig config = const ConnectionConfig(
    endpoint: 'https://web.example.test',
    tenant: 'web-tenant',
    bucket: 'web-bucket',
    accessKey: 'AKIA_WEB',
    secretKey: 'SECRET_WEB',
    passphrase: '',
  );
  bool hasKey = false;
  VaultUnlockPosture posture = VaultUnlockPosture.ephemeralRamOnly;

  _WebConnSealSession({
    this.connectStatus = const ConnectionStatus(
      isConnected: true,
      message: 'ok',
    ),
  });

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => config;

  @override
  String currentBucket() => config.bucket;

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  bool hasVaultKey() => hasKey;

  @override
  bool isGatewaySessionActive() => hasKey;

  @override
  bool isOobRecoveryOnly() => false;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  VaultUnlockPosture getUnlockPosture() => posture;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {
    this.posture = posture;
  }

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  void setObjectPathEncryptionMode({required ObjectPathEncryptionMode mode}) {}

  @override
  AppDesignSystem getDesignSystem() => AppDesignSystem.material;

  @override
  AppThemeMode getThemeMode() => AppThemeMode.system;

  @override
  AppColorPreset getColorPreset() => AppColorPreset.oceanBlue;

  @override
  AppScreenLayoutPreference getScreenLayoutPreference() =>
      AppScreenLayoutPreference.auto;

  @override
  bool isFastMode() => false;

  @override
  bool allowEnterpriseOsRoots() => false;

  @override
  bool privacyProxyRead() => false;

  @override
  void updateConfig({required ConnectionConfig config}) {
    this.config = config;
  }

  @override
  Future<BucketVaultStatus> probeBucketVaultStatus() async =>
      BucketVaultStatus.verifiedExistingVault;

  @override
  Future<U8Array32> warmVaultKey() async {
    hasKey = true;
    return U8Array32(Uint8List(32));
  }

  @override
  Future<ConnectionStatus> verifyAndConnect() async {
    hasKey = connectStatus.isConnected;
    return connectStatus;
  }

  @override
  Future<Uint8List> sealSessionToProfileBytes({
    required String localPassphrase,
    required bool allowLowEntropyTabletPin,
    int? minSecurityEpoch,
  }) async {
    final buf = Uint8List(69);
    buf.setRange(
      0,
      AppPersistenceService.sealedProfileMagic.length,
      AppPersistenceService.sealedProfileMagic,
    );
    return buf;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _EphemeralClaimBusySession implements S3NomiSession {
  final Completer<ConnectionStatus> verifyGate;
  ConnectionConfig config = const ConnectionConfig(
    endpoint: 'https://s3.example.test',
    tenant: 'claim-tenant',
    bucket: 'claim-bucket',
    accessKey: 'AKIA_CLAIM',
    secretKey: 'SECRET_CLAIM',
    passphrase: '',
  );

  _EphemeralClaimBusySession({required this.verifyGate});

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => config;

  @override
  String currentBucket() => config.bucket;

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  bool hasVaultKey() => false;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  VaultUnlockPosture getUnlockPosture() => VaultUnlockPosture.ephemeralRamOnly;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {}

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  void setObjectPathEncryptionMode({required ObjectPathEncryptionMode mode}) {}

  @override
  void updateConfig({required ConnectionConfig config}) {
    this.config = config;
  }

  @override
  Future<UnlockedProfileSummary?> tryImportClaimQrLumaFrame({
    required List<int> luma,
    required int width,
    required int height,
    required VaultUnlockPosture posture,
  }) async => UnlockedProfileSummary(
    endpoint: config.endpoint,
    tenant: config.tenant,
    bucket: config.bucket,
    accessKey: config.accessKey,
    pathMode: KeylessPathMode.siv,
    posture: posture,
    requiresRecoveryKitBackup: false,
    requiresVaultPassphrase: false,
    vaultFingerprint: 'fp-claim',
    upgradedSecurityEpoch: false,
    lowEntropyPinWarning: false,
  );

  @override
  AppDesignSystem getDesignSystem() => AppDesignSystem.material;

  @override
  AppThemeMode getThemeMode() => AppThemeMode.system;

  @override
  AppColorPreset getColorPreset() => AppColorPreset.oceanBlue;

  @override
  AppScreenLayoutPreference getScreenLayoutPreference() =>
      AppScreenLayoutPreference.auto;

  @override
  bool isFastMode() => false;

  @override
  bool allowEnterpriseOsRoots() => false;

  @override
  bool privacyProxyRead() => false;

  @override
  void stashQrScanRollbackCheckpoint() {}

  @override
  void restoreOrDiscardQrScanRollbackCheckpoint({required bool restore}) {}

  @override
  Future<ConnectionStatus> verifyAndConnect() => verifyGate.future;

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _UnlockedRollbackSession implements S3NomiSession {
  final String priorKeyHex;
  final Completer<void> decodeEntered = Completer<void>();
  final Completer<void> decodeGate;
  ConnectionConfig config = const ConnectionConfig(
    endpoint: 'https://prior.example.test',
    tenant: 'prior-tenant',
    bucket: 'prior-bucket',
    accessKey: 'AKIA_PRIOR',
    secretKey: 'SECRET_PRIOR',
    passphrase: '',
  );
  bool hasKey = true;
  late String currentKeyHex = priorKeyHex;
  ConnectionConfig? _stashedConfig;
  bool? _stashedHasKey;
  String? _stashedKeyHex;
  int stashCalls = 0;
  bool? lastCheckpointRestore;

  _UnlockedRollbackSession({
    required this.priorKeyHex,
    required this.decodeGate,
  });

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => config;

  @override
  String currentBucket() => config.bucket;

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  bool hasVaultKey() => hasKey;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  VaultUnlockPosture getUnlockPosture() => VaultUnlockPosture.ephemeralRamOnly;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {}

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  void setObjectPathEncryptionMode({required ObjectPathEncryptionMode mode}) {}

  @override
  void stashQrScanRollbackCheckpoint() {
    stashCalls++;
    _stashedConfig = config;
    _stashedHasKey = hasKey;
    _stashedKeyHex = currentKeyHex;
  }

  @override
  void restoreOrDiscardQrScanRollbackCheckpoint({required bool restore}) {
    lastCheckpointRestore = restore;
    if (restore && _stashedConfig != null) {
      config = _stashedConfig!;
      hasKey = _stashedHasKey ?? false;
      currentKeyHex = _stashedKeyHex ?? '';
    }
    _stashedConfig = null;
    _stashedHasKey = null;
    _stashedKeyHex = null;
  }

  @override
  void updateConfig({required ConnectionConfig config}) {
    this.config = config;
  }

  @override
  Future<UnlockedProfileSummary?> tryImportClaimQrLumaFrame({
    required List<int> luma,
    required int width,
    required int height,
    required VaultUnlockPosture posture,
  }) async {
    if (!decodeEntered.isCompleted) {
      decodeEntered.complete();
    }
    await decodeGate.future;
    // Simulate Rust overwriting config & vault key before cancellation check.
    config = const ConnectionConfig(
      endpoint: 'https://intruder.example.test',
      tenant: 'intruder-tenant',
      bucket: 'intruder-bucket',
      accessKey: 'AKIA_INTRUDER',
      secretKey: 'SECRET_INTRUDER',
      passphrase: '',
    );
    hasKey = true;
    currentKeyHex = List<String>.filled(64, 'b').join();
    return UnlockedProfileSummary(
      endpoint: config.endpoint,
      tenant: config.tenant,
      bucket: config.bucket,
      accessKey: config.accessKey,
      pathMode: KeylessPathMode.siv,
      posture: posture,
      requiresRecoveryKitBackup: false,
      requiresVaultPassphrase: false,
      vaultFingerprint: 'fp-intruder',
      upgradedSecurityEpoch: false,
      lowEntropyPinWarning: false,
    );
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
