import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/shells/material_shell.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/qr_camera_bridge.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

class _GuardianPairingSlotRecord {
  final String slotId;
  final String consumeToken;
  final String appX25519Pk;
  final String appMlkem768Ek;
  final int expiresIn;
  Map<String, Object?>? sealedPayload;
  bool consumed = false;

  _GuardianPairingSlotRecord({
    required this.slotId,
    required this.consumeToken,
    required this.appX25519Pk,
    required this.appMlkem768Ek,
    required this.expiresIn,
  });
}

/// Loopback HTTP relay supporting `SLOT4-SAS4-PIN4` `/api/pair/{init,lookup,seal,consume}`
/// AND `POST /account/rotate-key` for stolen-device credential deactivation.
class _LoopbackGuardianRelayServer {
  final HttpServer _server;
  final Map<String, _GuardianPairingSlotRecord> _slots =
      <String, _GuardianPairingSlotRecord>{};
  final List<Map<String, dynamic>> rotateKeyRequests = <Map<String, dynamic>>[];

  int _counter = 0;
  int defaultExpiresInSecs = 120;
  String? expectedCurrentAk;
  String? expectedCurrentSk;
  String rotateTenantId = 'guardian-family-tenant';
  String rotateEndpointUrl = 'https://s3.s3nomi.example';
  String rotatedAccessKey = 'AKIA_ROTATED_AFTER_THEFT';
  String rotatedSecretKey = 'SK_ROTATED_AFTER_THEFT';
  void Function(String newAk, String newSk)? onRotateRegisterCredentials;

  _LoopbackGuardianRelayServer._(this._server) {
    _server.listen(_handleRequest);
  }

  String get origin => 'http://127.0.0.1:${_server.port}';

  static Future<_LoopbackGuardianRelayServer> start() async {
    final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    return _LoopbackGuardianRelayServer._(srv);
  }

  Future<void> stop() => _server.close(force: true);

  void resetState() {
    _slots.clear();
    rotateKeyRequests.clear();
    _counter = 0;
    defaultExpiresInSecs = 120;
    expectedCurrentAk = null;
    expectedCurrentSk = null;
    rotateTenantId = 'guardian-family-tenant';
    rotateEndpointUrl = 'https://s3.s3nomi.example';
    rotatedAccessKey = 'AKIA_ROTATED_AFTER_THEFT';
    rotatedSecretKey = 'SK_ROTATED_AFTER_THEFT';
    onRotateRegisterCredentials = null;
  }

  String _nextCrockfordSlot() {
    const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    final n = _counter++;
    final c0 = alphabet[(n >> 15) & 0x1F];
    final c1 = alphabet[(n >> 10) & 0x1F];
    final c2 = alphabet[(n >> 5) & 0x1F];
    final c3 = alphabet[n & 0x1F];
    return '$c0$c1$c2$c3';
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
      _slots[slotId] = _GuardianPairingSlotRecord(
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

    if (req.method == 'POST' && path == '/account/rotate-key') {
      if (req.headers.value('x-s3nomi-claim') != '1') {
        await _sendJson(req.response, HttpStatus.badRequest, <String, Object?>{
          'error': 'missing x-s3nomi-claim header',
        });
        return;
      }
      final parsed = jsonDecode(bodyStr) as Map<String, dynamic>;
      rotateKeyRequests.add(parsed);
      final incomingAk = parsed['access_key_id'] as String? ?? '';
      final incomingSk = parsed['secret_access_key'] as String? ?? '';
      final confirmRotate = parsed['confirm_rotate'] as String? ?? '';
      final format = parsed['format'] as String? ?? '';
      if (confirmRotate != '1' || format != 'json') {
        await _sendJson(req.response, HttpStatus.badRequest, <String, Object?>{
          'error': 'invalid rotation confirmation flags',
        });
        return;
      }
      if ((expectedCurrentAk != null && incomingAk != expectedCurrentAk) ||
          (expectedCurrentSk != null && incomingSk != expectedCurrentSk)) {
        await _sendJson(
          req.response,
          HttpStatus.unauthorized,
          <String, Object?>{'error': 'stale or invalid S3 credentials'},
        );
        return;
      }
      onRotateRegisterCredentials?.call(rotatedAccessKey, rotatedSecretKey);
      await _sendJson(req.response, HttpStatus.ok, <String, Object?>{
        'v': 1,
        'm': 'rotate',
        'ep': rotateEndpointUrl,
        'tid': rotateTenantId,
        'bkt': '',
        'ak': rotatedAccessKey,
        'sk': rotatedSecretKey,
        'tenant_id': rotateTenantId,
        'bucket': '',
        'access_key': rotatedAccessKey,
        'secret_key': rotatedSecretKey,
        'endpoint_url': rotateEndpointUrl,
      });
      return;
    }

    await _sendJson(req.response, HttpStatus.notFound, <String, Object?>{
      'error': 'not found',
    });
  }
}

({Uint8List luma, int width, int height}) _rasterizeQrSvgToGrayscaleLuma(
  String svg, {
  int scale = 6,
}) {
  final vbMatch = RegExp(r'viewBox="0 0 (\d+) (\d+)"').firstMatch(svg)!;
  final totalMods = int.parse(vbMatch.group(1)!);
  final frameW = totalMods * scale;
  final frameH = totalMods * scale;
  final luma = Uint8List(frameW * frameH)..fillRange(0, frameW * frameH, 236);
  final dMatch = RegExp(r'\bd="([^"]+)"').firstMatch(svg)!;
  for (final runMatch in RegExp(
    r'M(\d+)\s+(\d+)h(\d+)v1h-\d+z',
  ).allMatches(dMatch.group(1)!)) {
    final gx = int.parse(runMatch.group(1)!);
    final gy = int.parse(runMatch.group(2)!);
    final run = int.parse(runMatch.group(3)!);
    for (var py = gy * scale; py < (gy + 1) * scale; py++) {
      for (var px = gx * scale; px < (gx + run) * scale; px++) {
        luma[py * frameW + px] = 18;
      }
    }
  }
  return (luma: luma, width: frameW, height: frameH);
}

Future<S3NomiSession> _createSeededSivGuardianSession(
  MockS3Server mockServer, {
  required String bucket,
  String tenant = 'guardian-family-tenant',
  String accessKey = 'AKIA_GUARDIAN_PRIMARY',
  String secretKey = 'SK_GUARDIAN_PRIMARY',
  String passphrase = 'Guardian-Vault-Pass!2026',
  String? seedLogicalKey,
  List<int>? seedPlainBytes,
}) async {
  mockServer.registerKey(accessKey, secretKey);
  final session = S3NomiSession(
    config: ConnectionConfig(
      endpoint: mockServer.endpoint,
      tenant: tenant,
      bucket: bucket,
      accessKey: accessKey,
      secretKey: secretKey,
      passphrase: passphrase,
    ),
  );
  session.setObjectPathEncryptionMode(
    mode: ObjectPathEncryptionMode.encryptedSiv,
  );
  await session.initializeBucketVaultCanary(bucket: bucket);
  final status = await session.verifyAndConnect();
  expect(status.isConnected, isTrue);

  if (seedLogicalKey != null && seedPlainBytes != null) {
    final wireKey = session.encodeWireObjectKey(
      key: seedLogicalKey,
      bucket: bucket,
    );
    expect(wireKey, isNot(equals(seedLogicalKey)));
    expect(wireKey, isNot(contains('.')));
    await session.uploadObjectWithOptions(
      key: seedLogicalKey,
      rawBytes: seedPlainBytes,
      isSync: true,
      standalone: true,
      bucket: bucket,
    );
    mockServer.updateObjectMetadata(
      bucket: bucket,
      key: wireKey,
      dataMap: 'autonomi://{"chunks":["guardian-oob-chunk-1"]}',
      batchOffset: 0,
      fileLength: seedPlainBytes.length + 48,
      standalone: false,
    );
  }
  return session;
}

Widget _buildAdaptiveShell({
  required AppDesignSystem designSystem,
  required S3NomiSession session,
  required Locale locale,
}) {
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

void _expectMinTouchTargetHeights(
  WidgetTester tester,
  Iterable<Key> keys, {
  required String contextLabel,
}) {
  for (final key in keys) {
    final finder = find.byKey(key);
    expect(finder, findsOneWidget, reason: 'Missing $key in $contextLabel');
    final sz = tester.getSize(finder);
    expect(
      sz.width,
      greaterThanOrEqualTo(48.0),
      reason: '$key width >= 48dp in $contextLabel',
    );
    expect(
      sz.height,
      greaterThanOrEqualTo(48.0),
      reason: '$key height >= 48dp in $contextLabel',
    );
  }
}

void main() {
  late MockS3Server mockServer;
  late _LoopbackGuardianRelayServer relayServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
    relayServer = await _LoopbackGuardianRelayServer.start();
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
    ConnectionAuthController.debugDisableAutoPairingTimers = true;
    GuardianRecoverySheet.debugGuardianFilePickerOverride = null;
    GuardianRecoverySheet.debugHeldSharesCustomDirOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    GuardianSetupWizardDialog.debugPickHeldShareBytesOverride = null;
    GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride = null;
    QrCameraBridge.debugIsSupportedOverride = null;
    mockServer.reset();
    relayServer.resetState();
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    ConnectionAuthController.debugCustomSealedProfilePathOverride = null;
    ConnectionAuthController.debugDisableAutoPairingTimers = false;
    GuardianRecoverySheet.debugGuardianFilePickerOverride = null;
    GuardianRecoverySheet.debugHeldSharesCustomDirOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    GuardianSetupWizardDialog.debugPickHeldShareBytesOverride = null;
    GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride = null;
    QrCameraBridge.debugIsSupportedOverride = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(QrCameraBridge.channel, null);
  });

  group('Family Guardian Shamir Recovery, Safety Net Wizard & Stolen Device Rotation', () {
    testWidgets(
      'GuardianRecoverySheet renders overflow-free with >= 48dp targets across Material, Cupertino, and Fluent shells at 375dp / 2.0x in all 6 locales and isolates #XXXX & SLOT4-SAS4-PIN4 tokens in Arabic RTL',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 840));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final heldDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_held_trishell_'),
        );
        addTearDown(() async {
          if (heldDir != null && heldDir.existsSync()) {
            heldDir.deleteSync(recursive: true);
          }
        });

        final seedOwner = await tester.runAsync(
          () => _createSeededSivGuardianSession(
            mockServer,
            bucket: 'trishell-guardian-bkt',
          ),
        );
        addTearDown(seedOwner!.dispose);
        final (mintHandle, mintSummary) = (await tester.runAsync(
          () => seedOwner.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: false,
          ),
        ))!;
        final share1Svg = mintHandle.renderShareFridgeSafetySheetSvg(
          shareIndex: 1,
        );
        final share2Wire = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          ),
        ))!;
        final setBadge = mintSummary.setBadge;
        mintHandle.close();
        mintHandle.dispose();

        await tester.runAsync(
          () => saveHeldGuardianShareBytes(
            nickname: 'Grandma Rose',
            rawShareOrKitBytes: share2Wire,
            customDir: heldDir!.path,
          ),
        );
        GuardianRecoverySheet.debugHeldSharesCustomDirOverride = heldDir!.path;
        QrCameraBridge.debugIsSupportedOverride = true;

        const locales = <(Locale, AppLanguagePreference)>[
          (Locale('en'), AppLanguagePreference.en),
          (Locale('es'), AppLanguagePreference.es),
          (Locale('ar'), AppLanguagePreference.ar),
          (Locale('zh'), AppLanguagePreference.zh),
          (Locale('ru'), AppLanguagePreference.ru),
          (Locale('hi'), AppLanguagePreference.hi),
        ];

        for (final (locale, langPref) in locales) {
          for (final designSystem in const [
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
            AppDesignSystem.material,
          ]) {
            final session = S3NomiSession(
              config: ConnectionConfig.defaultConfig(),
            );
            addTearDown(session.dispose);
            session.setDesignSystem(system: designSystem);
            session.setLanguagePreference(preference: langPref);

            await tester.pumpWidget(
              MediaQuery(
                key: UniqueKey(),
                data: const MediaQueryData(
                  size: Size(375, 840),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: _buildAdaptiveShell(
                  designSystem: designSystem,
                  session: session,
                  locale: locale,
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'ConnectionView zero overflow at 375dp/2.0x (${designSystem.name}, ${locale.languageCode})',
            );

            await tester.ensureVisible(
              find.byKey(AppKeys.connectionTabRecovery),
            );
            await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
            await tester.pumpAndSettleAsync();

            final openBtn = find.byKey(AppKeys.btnOpenGuardianRecoverySheet);
            await tester.ensureVisible(openBtn);
            _expectMinTouchTargetHeights(tester, const [
              AppKeys.btnOpenGuardianRecoverySheet,
              AppKeys.btnOpenGuardianHelperSheet,
            ], contextLabel: '${designSystem.name}/${locale.languageCode}');
            await tester.tap(openBtn);
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.sheetGuardianRecovery),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'GuardianRecoverySheet open zero overflow (${designSystem.name}, ${locale.languageCode})',
            );

            _expectMinTouchTargetHeights(
              tester,
              const [
                AppKeys.btnCloseGuardianRecoverySheet,
                AppKeys.btnGuardianWorkflowPhoneCall,
                AppKeys.btnGuardianWorkflowOfflineScan,
                AppKeys.btnGuardianWorkflowHelperSend,
                AppKeys.btnGuardianScanLocalCardCamera,
                AppKeys.btnGuardianPickLocalCardFile,
                AppKeys.btnGuardianStageManualShare,
                AppKeys.btnGuardianStartRescueCode,
              ],
              contextLabel:
                  'PhoneCall ${designSystem.name}/${locale.languageCode}',
            );

            // In Arabic RTL across all 3 shells, stage Share #1 + start a live SLOT4-SAS4-PIN4
            // code to verify both #XXXX badge and rescue code LTR isolation and zero overflow.
            if (locale.languageCode == 'ar') {
              expect(
                Directionality.of(
                  tester.element(find.byKey(AppKeys.sheetGuardianRecovery)),
                ),
                equals(TextDirection.rtl),
              );

              await tester.ensureVisible(
                find.byKey(AppKeys.inputGuardianManualShareUri),
              );
              await tester.enterText(
                find.byKey(AppKeys.inputGuardianManualShareUri),
                share1Svg,
              );
              await tester.ensureVisible(
                find.byKey(AppKeys.btnGuardianStageManualShare),
              );
              await tester.tap(find.byKey(AppKeys.btnGuardianStageManualShare));
              await tester.pumpAndSettleAsync();
              expect(tester.takeException(), isNull);
              expect(
                find.byKey(AppKeys.badgeGuardianQuorumProgress),
                findsOneWidget,
              );

              final badgeInProgress = find.descendant(
                of: find.byKey(AppKeys.badgeGuardianQuorumProgress),
                matching: find.text(setBadge),
              );
              expect(badgeInProgress, findsOneWidget);
              expect(
                Directionality.of(tester.element(badgeInProgress)),
                equals(TextDirection.ltr),
                reason:
                    'Set badge $setBadge must stay LTR isolated in AR RTL (${designSystem.name})',
              );

              await tester.ensureVisible(
                find.byKey(AppKeys.inputGuardianRescueRelayOrigin),
              );
              await tester.enterText(
                find.byKey(AppKeys.inputGuardianRescueRelayOrigin),
                relayServer.origin,
              );
              await tester.ensureVisible(
                find.byKey(AppKeys.btnGuardianStartRescueCode),
              );
              await tester.tap(find.byKey(AppKeys.btnGuardianStartRescueCode));
              await tester.pumpUntilWidgetFound(
                find.byKey(AppKeys.textGuardianActiveRescueCode),
              );
              await tester.pumpAndSettleAsync();
              expect(tester.takeException(), isNull);

              final rescueCodeFinder = find.byKey(
                AppKeys.textGuardianActiveRescueCode,
              );
              expect(
                Directionality.of(tester.element(rescueCodeFinder)),
                equals(TextDirection.ltr),
                reason:
                    'SLOT4-SAS4-PIN4 rescue code must stay LTR isolated in AR RTL (${designSystem.name})',
              );
              _expectMinTouchTargetHeights(tester, const [
                AppKeys.btnGuardianClearStagedShares,
                AppKeys.btnGuardianPollRescueCodeNow,
                AppKeys.btnGuardianCancelRescueCode,
              ], contextLabel: 'AR RTL active rescue (${designSystem.name})');
            }

            // Switch to Offline Scan workflow tab.
            await tester.ensureVisible(
              find.byKey(AppKeys.btnGuardianWorkflowOfflineScan),
            );
            await tester.tap(
              find.byKey(AppKeys.btnGuardianWorkflowOfflineScan),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'OfflineScan tab zero overflow (${designSystem.name}, ${locale.languageCode})',
            );
            expect(
              find.byKey(AppKeys.switchGuardianOfflineManifestMode),
              findsOneWidget,
            );
            _expectMinTouchTargetHeights(
              tester,
              const [
                AppKeys.btnGuardianScanLocalCardCamera,
                AppKeys.btnGuardianPickLocalCardFile,
                AppKeys.btnGuardianStageManualShare,
              ],
              contextLabel:
                  'OfflineScan ${designSystem.name}/${locale.languageCode}',
            );

            // Switch to Helper Send workflow tab.
            await tester.ensureVisible(
              find.byKey(AppKeys.btnGuardianWorkflowHelperSend),
            );
            await tester.tap(find.byKey(AppKeys.btnGuardianWorkflowHelperSend));
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'HelperSend tab zero overflow (${designSystem.name}, ${locale.languageCode})',
            );
            _expectMinTouchTargetHeights(
              tester,
              const [
                AppKeys.btnGuardianHelperPickShareFile,
                AppKeys.btnGuardianHelperSendShare,
              ],
              contextLabel:
                  'HelperSend ${designSystem.name}/${locale.languageCode}',
            );

            if (locale.languageCode == 'ar') {
              final heldDropdown = find.byKey(
                AppKeys.selectGuardianHeldShareDropdown,
              );
              if (heldDropdown.evaluate().isNotEmpty) {
                final badgeInDropdown = find.descendant(
                  of: heldDropdown,
                  matching: find.text(setBadge),
                );
                expect(badgeInDropdown, findsOneWidget);
                expect(
                  Directionality.of(tester.element(badgeInDropdown)),
                  equals(TextDirection.ltr),
                  reason:
                      'Held share set badge must stay LTR isolated in AR RTL (${designSystem.name})',
                );
              }
            }

            // Switch back to Phone Call tab and close cleanly.
            await tester.ensureVisible(
              find.byKey(AppKeys.btnGuardianWorkflowPhoneCall),
            );
            await tester.tap(find.byKey(AppKeys.btnGuardianWorkflowPhoneCall));
            await tester.pumpAndSettleAsync();
            expect(tester.takeException(), isNull);

            await tester.ensureVisible(
              find.byKey(AppKeys.btnCloseGuardianRecoverySheet),
            );
            await tester.ensureVisible(
              find.byKey(AppKeys.btnCloseGuardianRecoverySheet),
            );
            await tester.tap(find.byKey(AppKeys.btnCloseGuardianRecoverySheet));
            await tester.pumpAndSettleAsync();
            expect(find.byKey(AppKeys.sheetGuardianRecovery), findsNothing);
            expect(tester.takeException(), isNull);
          }
        }
      },
    );

    testWidgets(
      'SettingsView Family Safety Net & Held Shares cards and GuardianSetupWizardDialog render overflow-free across Material, Cupertino, and Fluent shells at 375dp / 2.0x in EN and AR RTL',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 840));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final heldDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_settings_held_'),
        );
        addTearDown(() async {
          if (heldDir != null && heldDir.existsSync()) {
            heldDir.deleteSync(recursive: true);
          }
        });
        GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride =
            heldDir!.path;

        final session = await tester.runAsync(
          () => _createSeededSivGuardianSession(
            mockServer,
            bucket: 'settings-guardian-trishell',
          ),
        );
        addTearDown(session!.dispose);

        for (final (locale, langPref, designSystem) in const [
          (Locale('en'), AppLanguagePreference.en, AppDesignSystem.cupertino),
          (Locale('ar'), AppLanguagePreference.ar, AppDesignSystem.cupertino),
          (Locale('en'), AppLanguagePreference.en, AppDesignSystem.fluent),
          (Locale('ar'), AppLanguagePreference.ar, AppDesignSystem.fluent),
          (Locale('en'), AppLanguagePreference.en, AppDesignSystem.material),
          (Locale('ar'), AppLanguagePreference.ar, AppDesignSystem.material),
        ]) {
          session.setDesignSystem(system: designSystem);
          session.setLanguagePreference(preference: langPref);

          await tester.pumpWidget(
            MediaQuery(
              key: UniqueKey(),
              data: const MediaQueryData(
                size: Size(375, 840),
                textScaler: TextScaler.linear(2.0),
              ),
              child: _buildAdaptiveShell(
                designSystem: designSystem,
                session: session,
                locale: locale,
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);

          // Open SettingsView via the active shell's Settings button.
          await tester.tap(find.byKey(AppKeys.openSettingsButton));
          await tester.pumpUntilWidgetFound(find.byType(SettingsView));
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'SettingsView open zero overflow (${designSystem.name}, ${locale.languageCode})',
          );

          final recoveryTab = find.byKey(AppKeys.settingsCategoryRecovery);
          await tester.ensureVisible(recoveryTab);
          await tester.pumpAndSettleAsync();
          await tester.tap(recoveryTab);
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.cardSettingsFamilySafetyNet),
          );
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.cardSettingsFamilySafetyNet),
            findsOneWidget,
          );

          await tester.ensureVisible(
            find.byKey(AppKeys.cardSettingsFamilySharesHeld),
          );
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.cardSettingsFamilySharesHeld),
            findsOneWidget,
          );
          expect(
            tester.takeException(),
            isNull,
            reason:
                'SettingsView Family cards zero overflow (${designSystem.name}, ${locale.languageCode})',
          );

          await tester.ensureVisible(
            find.byKey(AppKeys.btnOpenGuardianSetupWizard),
          );
          _expectMinTouchTargetHeights(
            tester,
            const [AppKeys.btnOpenGuardianSetupWizard],
            contextLabel:
                'SettingsView ${designSystem.name}/${locale.languageCode}',
          );
          await tester.tap(find.byKey(AppKeys.btnOpenGuardianSetupWizard));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.dialogGuardianSetupWizard),
          );
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'GuardianSetupWizardDialog zero overflow (${designSystem.name}, ${locale.languageCode})',
          );

          _expectMinTouchTargetHeights(
            tester,
            const [
              AppKeys.selectGuardianQuorumPreset,
              AppKeys.btnMintFamilyGuardianSet,
              AppKeys.btnCloseGuardianSetupWizard,
            ],
            contextLabel: 'Wizard ${designSystem.name}/${locale.languageCode}',
          );

          await tester.ensureVisible(
            find.byKey(AppKeys.btnMintFamilyGuardianSet),
          );
          await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
          );
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'Minted Guardian cards zero overflow at 375dp/2.0x (${designSystem.name}, ${locale.languageCode})',
          );

          if (locale.languageCode == 'ar') {
            expect(
              Directionality.of(
                tester.element(find.byKey(AppKeys.dialogGuardianSetupWizard)),
              ),
              equals(TextDirection.rtl),
            );
            final badgeMatch = find.descendant(
              of: find.byKey(AppKeys.dialogGuardianSetupWizard),
              matching: find.textContaining('#'),
            );
            expect(badgeMatch, findsAtLeastNWidgets(1));
            expect(
              Directionality.of(tester.element(badgeMatch.first)),
              equals(TextDirection.ltr),
            );
          }

          await tester.ensureVisible(
            find.byKey(AppKeys.btnCloseGuardianSetupWizard),
          );
          await tester.tap(find.byKey(AppKeys.btnCloseGuardianSetupWizard));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.dialogGuardianSetupWizard), findsNothing);
          expect(tester.takeException(), isNull);
        }
      },
    );

    testWidgets(
      'Guided 2-of-3 & 3-of-5 Family Safety Net wizard exports confidential 21:1 SVG Fridge Safety Sheet, .s3nomi-guardian-kit files, QR preview, and 0600 Family Shares Held drawer lifecycle',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const vaultBucket = 'guardian-wizard-export-bkt';
        const vaultTenant = 'guardian-wizard-tenant';
        const ak = 'AKIA_WIZARD_VAULT_KEY';
        const sk = 'SK_WIZARD_SECRET_ACCESS';

        final session = await tester.runAsync(
          () => _createSeededSivGuardianSession(
            mockServer,
            bucket: vaultBucket,
            tenant: vaultTenant,
            accessKey: ak,
            secretKey: sk,
            seedLogicalKey: 'family_records/passport_scan.pdf',
            seedPlainBytes: utf8.encode('Confidential family passport scan'),
          ),
        );
        addTearDown(session!.dispose);
        final vkHex = session.exportCachedVaultKeyHex()!;

        final heldDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_wizard_held_'),
        );
        addTearDown(() async {
          if (heldDir != null && heldDir.existsSync()) {
            heldDir.deleteSync(recursive: true);
          }
        });
        GuardianSetupWizardDialog.debugHeldSharesCustomDirOverride =
            heldDir!.path;
        GuardianRecoverySheet.debugHeldSharesCustomDirOverride = heldDir.path;

        final exported = <String, Uint8List>{};
        GuardianSetupWizardDialog.debugSaveExportedBytesOverride =
            (suggestedFilename, bytes) async {
              exported[suggestedFilename] = Uint8List.fromList(bytes);
            };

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

        final recoveryTab = find.byKey(AppKeys.settingsCategoryRecovery);
        await tester.ensureVisible(recoveryTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(recoveryTab);
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenGuardianSetupWizard),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenGuardianSetupWizard));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogGuardianSetupWizard),
        );
        await tester.pumpAndSettleAsync();

        // Toggle includeManifestSnapshot ON so .s3nomi-guardian-kit carries K_rec-sealed coordinates.
        await tester.ensureVisible(
          find.byKey(AppKeys.switchGuardianIncludeManifestSnapshot),
        );
        await tester.tap(
          find.byKey(AppKeys.switchGuardianIncludeManifestSnapshot),
        );
        await tester.pumpAndSettleAsync();

        // Mint default 2-of-3 Grandparent Preset.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnMintFamilyGuardianSet),
        );
        await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
        );
        await tester.pumpAndSettleAsync();

        // 1. Export Printable 21:1 SVG Fridge Safety Sheet (Share #1) & verify zero secret leakage.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
        );
        await tester.tap(find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg));
        await tester.pumpAndSettleAsync();

        final svgEntry = exported.entries.singleWhere(
          (e) => e.key.endsWith('-share1.svg'),
        );
        final fridgeSvg = utf8.decode(svgEntry.value);
        expect(fridgeSvg, contains('Family Cloud Safety Card'));
        expect(fridgeSvg, contains('#000000'));
        expect(fridgeSvg, contains('#ffffff'));
        for (final forbiddenNeedle in <String>[
          vaultTenant,
          vaultBucket,
          ak,
          sk,
          vkHex.toLowerCase(),
          vkHex.toUpperCase(),
          mockServer.endpoint,
        ]) {
          expect(
            fridgeSvg,
            isNot(contains(forbiddenNeedle)),
            reason:
                'Printable Fridge SVG must contain zero plaintext "$forbiddenNeedle"',
          );
        }

        // 2. Export Share #2 & Share #3 .s3nomi-guardian-kit files + open QR preview for Share #2.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnExportGuardianShareFile(2)),
        );
        await tester.tap(find.byKey(AppKeys.btnExportGuardianShareFile(2)));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnExportGuardianShareFile(3)),
        );
        await tester.tap(find.byKey(AppKeys.btnExportGuardianShareFile(3)));
        await tester.pumpAndSettleAsync();

        final share2KitEntry = exported.entries.singleWhere(
          (e) => e.key.endsWith('-share2.s3nomi-guardian-kit'),
        );
        final share3KitEntry = exported.entries.singleWhere(
          (e) => e.key.endsWith('-share3.s3nomi-guardian-kit'),
        );
        final share2KitJson = jsonDecode(
          utf8.decode(share2KitEntry.value),
        ) as Map<String, dynamic>;
        expect(
          (share2KitJson['sealed_manifest_b64'] as String?)?.isNotEmpty,
          isTrue,
        );
        expect(share3KitEntry.value, isNotEmpty);

        await tester.ensureVisible(
          find.byKey(AppKeys.btnPreviewGuardianShareQr(2)),
        );
        await tester.tap(find.byKey(AppKeys.btnPreviewGuardianShareQr(2)));
        await tester.pumpAndSettleAsync();
        expect(find.byType(CustomPaint), findsAtLeastNWidgets(1));
        await tester.tap(
          find.byTooltip(AppLocalizationsEn().closeDialogTooltip).last,
        );
        await tester.pumpAndSettleAsync();

        // 3. Switch quorum preset to 3-of-5, disable manifest snapshot, and mint 5 raw S3G\x01 shares.
        await tester.ensureVisible(
          find.byKey(AppKeys.selectGuardianQuorumPreset),
        );
        await tester.tap(find.byKey(AppKeys.selectGuardianQuorumPreset));
        await tester.pumpAndSettleAsync();
        await tester.tap(
          find.text(AppLocalizationsEn().guardianQuorumPresetOption(3, 5)).last,
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.switchGuardianIncludeManifestSnapshot),
        );
        await tester.tap(
          find.byKey(AppKeys.switchGuardianIncludeManifestSnapshot),
        );
        await tester.pumpAndSettleAsync();

        exported.clear();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnMintFamilyGuardianSet),
        );
        await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnExportGuardianShareFile(5)),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnExportGuardianShareFile(2)),
        );
        await tester.tap(find.byKey(AppKeys.btnExportGuardianShareFile(2)));
        await tester.pumpAndSettleAsync();
        final raw3of5Share2 = exported.entries.singleWhere(
          (e) => e.key.endsWith('-share2.s3nomi-guardian'),
        );
        expect(
          raw3of5Share2.value.sublist(0, 4),
          equals(const <int>[0x53, 0x33, 0x47, 0x01]),
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnCloseGuardianSetupWizard),
        );
        await tester.tap(find.byKey(AppKeys.btnCloseGuardianSetupWizard));
        await tester.pumpAndSettleAsync();

        // 4. Import 2-of-3 Card #2 into "Family Shares Held" ("Grandma Rose"), verify 0600 on disk & delete.
        GuardianSetupWizardDialog.debugPickHeldShareBytesOverride = () async =>
            Uint8List.fromList(share2KitEntry.value);

        await tester.ensureVisible(
          find.byKey(AppKeys.inputHeldGuardianShareNickname),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputHeldGuardianShareNickname),
          'Grandma Rose',
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnImportHeldGuardianShareFile),
        );
        await tester.tap(find.byKey(AppKeys.btnImportHeldGuardianShareFile));
        await tester.pumpAndSettleAsync();

        final listedHeld = await tester.runAsync(
          () => listHeldGuardianShares(customDir: heldDir.path),
        );
        expect(listedHeld, hasLength(1));
        final heldShare = listedHeld!.single;
        expect(heldShare.nickname, equals('Grandma Rose'));
        expect(heldShare.shareIndex, equals(2));
        expect(heldShare.threshold, equals(2));
        expect(heldShare.total, equals(3));

        final tileFinder = find.byKey(
          AppKeys.tileHeldGuardianShare(heldShare.shareId),
        );
        expect(tileFinder, findsOneWidget);
        expect(
          find.descendant(of: tileFinder, matching: find.text('Grandma Rose')),
          findsOneWidget,
        );

        final heldRecordFile = File(
          '${heldDir.path}/${heldShare.shareId}.s3nomi-held-guardian',
        );
        expect(heldRecordFile.existsSync(), isTrue);
        if (!Platform.isWindows) {
          final mode = heldRecordFile.statSync().mode & 0x1FF;
          expect(
            mode,
            equals(0x180),
            reason: 'Held Guardian share record on disk must have 0600 perms',
          );
        }
        final diskContents = heldRecordFile.readAsStringSync();
        expect(diskContents, isNot(contains(ak)));
        expect(diskContents, isNot(contains(sk)));
        expect(diskContents, isNot(contains(vkHex)));

        // Zero-overwrite deletion removes both UI tile and disk record cleanly.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDeleteHeldGuardianShare(heldShare.shareId)),
        );
        await tester.tap(
          find.byKey(AppKeys.btnDeleteHeldGuardianShare(heldShare.shareId)),
        );
        await tester.pumpAndSettleAsync();
        expect(tileFinder, findsNothing);
        expect(heldRecordFile.existsSync(), isFalse);
        expect(
          await tester.runAsync(
            () => listHeldGuardianShares(customDir: heldDir.path),
          ),
          isEmpty,
        );
      },
    );

    testWidgets(
      'Remote Phone Call with Family rescue chains 2 helpers via SLOT4-SAS4-PIN4 X-Wing, enforces zero helper key exposure, rotates stolen device keys via /account/rotate-key with Posture 2 re-seal, and opens superseding 2-of-3 wizard',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const vaultBucket = 'phone-rescue-e2e-bkt';
        const vaultTenant = 'phone-rescue-tenant';
        const oldAk = 'AKIA_STOLEN_DEVICE_OLD';
        const oldSk = 'SK_STOLEN_DEVICE_OLD';
        const rotatedAk = 'AKIA_ROTATED_AFTER_THEFT';
        const rotatedSk = 'SK_ROTATED_AFTER_THEFT';

        final ownerSession = await tester.runAsync(
          () => _createSeededSivGuardianSession(
            mockServer,
            bucket: vaultBucket,
            tenant: vaultTenant,
            accessKey: oldAk,
            secretKey: oldSk,
          ),
        );
        addTearDown(ownerSession!.dispose);
        final originalVaultKeyHex = ownerSession.exportCachedVaultKeyHex()!;
        final originalFingerprint = ownerSession
            .visualVaultAndBuildFingerprint()!;

        final (mintHandle, mintSummary) = (await tester.runAsync(
          () => ownerSession.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: false,
          ),
        ))!;
        final share2Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          ),
        ))!;
        final share3Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 3,
            includeManifestIfAvailable: false,
          ),
        ))!;
        final originalSetBadge = mintSummary.setBadge;
        mintHandle.close();
        mintHandle.dispose();

        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_workflow_a_'),
        );
        addTearDown(() async {
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        final heldDir = Directory('${tmpDir!.path}/helper1_held');
        final sealedProfilePath =
            '${tmpDir.path}/grandparent.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            sealedProfilePath;
        GuardianRecoverySheet.debugHeldSharesCustomDirOverride = heldDir.path;

        final heldShare2 = (await tester.runAsync(
          () => saveHeldGuardianShareBytes(
            nickname: 'Grandma Rose',
            rawShareOrKitBytes: share2Bytes,
            customDir: heldDir.path,
          ),
        ))!;

        relayServer.expectedCurrentAk = oldAk;
        relayServer.expectedCurrentSk = oldSk;
        relayServer.rotateTenantId = vaultTenant;
        relayServer.rotateEndpointUrl = mockServer.endpoint;
        relayServer.rotatedAccessKey = rotatedAk;
        relayServer.rotatedSecretKey = rotatedSk;
        relayServer.onRotateRegisterCredentials = (newAk, newSk) {
          mockServer.registerKey(newAk, newSk);
        };

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        // First verify the Helper UI tab sends an opaque held share without decrypting vk/sk.
        final probeTarget = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(probeTarget.dispose);
        final (probeHandle, probeCodeInfo) = (await tester.runAsync(
          () => probeTarget.startPairingCodeSession(
            siteOrigin: relayServer.origin,
          ),
        ))!;
        addTearDown(() {
          if (!probeHandle.isDisposed) probeHandle.close();
        });

        final helperUiSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(helperUiSession.dispose);
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: helperUiSession,
                enableDevServerOverride: false,
                enableAutoPairingPollTimer: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
        await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenGuardianHelperSheet),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenGuardianHelperSheet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.selectGuardianHeldShareDropdown),
        );
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputGuardianHelperPairingCode),
          probeCodeInfo.formattedCode,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputGuardianHelperRelayOrigin),
          relayServer.origin,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianHelperSendShare),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianHelperSendShare));
        await tester.pumpAndSettleAsync();

        expect(
          find.text(AppLocalizationsEn().guardianHelperShareSentSuccess),
          findsOneWidget,
        );
        expect(helperUiSession.hasVaultKey(), isFalse);
        expect(() => helperUiSession.deriveVaultKey(), throwsA(anything));

        await tester.ensureVisible(
          find.byKey(AppKeys.btnCloseGuardianRecoverySheet),
        );
        await tester.tap(find.byKey(AppKeys.btnCloseGuardianRecoverySheet));
        await tester.pumpAndSettleAsync();
        probeHandle.close();

        // Now run Grandparent's blank-device 2-helper remote chaining under Posture 2 (SealedLocalProfile).
        final grandparentSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        grandparentSession.setUnlockPosture(
          posture: VaultUnlockPosture.sealedLocalProfile,
        );
        addTearDown(grandparentSession.dispose);
        var grandparentConnected = 0;

        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: grandparentSession,
                enableDevServerOverride: false,
                enableAutoPairingPollTimer: false,
                onConnected: () => grandparentConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
        await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenGuardianRecoverySheet),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenGuardianRecoverySheet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.sheetGuardianRecovery),
        );
        await tester.pumpAndSettleAsync();

        // Start Code #1 on Phone Call with Family workflow.
        await tester.enterText(
          find.byKey(AppKeys.inputGuardianRescueRelayOrigin),
          relayServer.origin,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianStartRescueCode),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianStartRescueCode));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textGuardianActiveRescueCode),
        );
        await tester.pumpAndSettleAsync();

        final code1 = tester
            .widget<Text>(find.byKey(AppKeys.textGuardianActiveRescueCode))
            .data!;
        expect(
          RegExp(r'^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$').hasMatch(code1),
          isTrue,
        );

        // Helper #1 forwards held Share #2 without holding vk/sk in Helper RAM.
        final helper1 = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(helper1.dispose);
        await tester.runAsync(
          () => helper1.forwardHeldGuardianShareToPairingCode(
            shareId: heldShare2.shareId,
            pairingCode: code1,
            siteOrigin: relayServer.origin,
            customDir: heldDir.path,
          ),
        );
        expect(helper1.hasVaultKey(), isFalse);
        expect(() => helper1.deriveVaultKey(), throwsA(anything));

        // Grandparent polls Code #1 -> 1-of-2 quorum badge appears AND Code #2 automatically opens!
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianPollRescueCodeNow),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianPollRescueCodeNow));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.badgeGuardianQuorumProgress),
        );
        await tester.pumpAndSettleAsync();

        expect(grandparentConnected, equals(0));
        expect(grandparentSession.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.badgeGuardianQuorumProgress), findsOneWidget);
        final code2Finder = find.byKey(AppKeys.textGuardianActiveRescueCode);
        expect(code2Finder, findsOneWidget);
        final code2 = tester.widget<Text>(code2Finder).data!;
        expect(code2, isNot(equals(code1)));
        expect(code2.split('-').first, isNot(equals(code1.split('-').first)));

        // Helper #2 forwards Share #3 to Code #2 -> zero vk/sk in Helper #2 RAM.
        final helper2 = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(helper2.dispose);
        await tester.runAsync(
          () => helper2.forwardGuardianShareBytesToPairingCode(
            rawShareOrKitBytes: share3Bytes,
            pairingCode: code2,
            siteOrigin: relayServer.origin,
          ),
        );
        expect(helper2.hasVaultKey(), isFalse);
        expect(() => helper2.deriveVaultKey(), throwsA(anything));

        // Grandparent polls Code #2 -> quorum met, vault unlocks in SIV mode, and stolen-device banner stays visible on ConnectionView until dismissed!
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianPollRescueCodeNow),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianPollRescueCodeNow));
        await tester.pumpAndSettleAsync();

        expect(grandparentConnected, equals(0));
        expect(find.byKey(AppKeys.sheetGuardianRecovery), findsNothing);
        expect(grandparentSession.hasVaultKey(), isTrue);
        expect(
          grandparentSession.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        expect(
          grandparentSession.exportCachedVaultKeyHex(),
          equals(originalVaultKeyHex),
        );
        expect(
          grandparentSession.visualVaultAndBuildFingerprint(),
          equals(originalFingerprint),
        );
        expect(
          find.byKey(AppKeys.bannerPostGuardianRestoreStolenDevice),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.btnDeactivateStolenDeviceAccess),
          findsOneWidget,
        );

        // Tap 1-Click "Deactivate Old Device Access" -> POST /account/rotate-key + Posture 2 re-seal prompt!
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDeactivateStolenDeviceAccess),
        );
        await tester.tap(find.byKey(AppKeys.btnDeactivateStolenDeviceAccess));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
        );
        await tester.pumpAndSettleAsync();

        expect(relayServer.rotateKeyRequests, hasLength(1));
        expect(
          relayServer.rotateKeyRequests.single['access_key_id'],
          equals(oldAk),
        );
        expect(
          relayServer.rotateKeyRequests.single['secret_access_key'],
          equals(oldSk),
        );
        expect(grandparentSession.getConfig().accessKey, equals(rotatedAk));
        expect(grandparentSession.getConfig().secretKey, equals(rotatedSk));
        expect(
          grandparentSession.exportCachedVaultKeyHex(),
          equals(originalVaultKeyHex),
        );
        expect(
          find.byKey(AppKeys.btnDeactivateStolenDeviceAccess),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
          findsOneWidget,
        );

        // Complete Posture 2 re-seal and verify rotated profile on disk preserves Vault Key.
        const localPass = 'Grandparent-Reseal-Pass!2026';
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
        expect(
          find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
          findsNothing,
        );
        expect(grandparentConnected, equals(0));

        final reloadedSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(reloadedSession.dispose);
        final unsealed = await tester.runAsync(
          () => reloadedSession.unlockFromNativeSealedProfile(
            localPassphrase: localPass,
            tenantHint: vaultTenant,
            customPath: sealedProfilePath,
            verifyOnline: false,
          ),
        );
        expect(unsealed!.accessKey, equals(rotatedAk));
        expect(reloadedSession.getConfig().secretKey, equals(rotatedSk));
        expect(
          reloadedSession.exportCachedVaultKeyHex(),
          equals(originalVaultKeyHex),
        );

        // Tap "Mint New 2-of-3 Safety Net" -> opens GuardianSetupWizardDialog to supersede stolen Share #1!
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSupersedeStolenGuardianSet),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnSupersedeStolenGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogGuardianSetupWizard),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogGuardianSetupWizard), findsOneWidget);

        await tester.ensureVisible(
          find.byKey(AppKeys.btnMintFamilyGuardianSet),
        );
        await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
        );
        await tester.pumpAndSettleAsync();

        // Confirm the superseding wizard minted a valid set card layout cleanly.
        expect(
          find.byKey(AppKeys.btnExportGuardianShareFile(2)),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.btnExportGuardianShareFile(3)),
          findsOneWidget,
        );
        // Check a fresh set badge is rendered (unlikely 1/65536 collision).
        expect(find.textContaining(originalSetBadge), findsNothing);

        // Close wizard, verify banner remains until dismissed, then dismiss to enter Explorer.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnCloseGuardianSetupWizard),
        );
        await tester.tap(find.byKey(AppKeys.btnCloseGuardianSetupWizard));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogGuardianSetupWizard), findsNothing);
        expect(
          find.byKey(AppKeys.bannerPostGuardianRestoreStolenDevice),
          findsOneWidget,
        );
        expect(grandparentConnected, equals(0));

        await tester.ensureVisible(
          find.byKey(AppKeys.btnDismissStolenDeviceBanner),
        );
        await tester.tap(find.byKey(AppKeys.btnDismissStolenDeviceBanner));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.bannerPostGuardianRestoreStolenDevice),
          findsNothing,
        );
        expect(grandparentConnected, equals(1));
      },
    );

    testWidgets(
      'MaterialShell stays on ConnectionView after Workflow A Guardian restore with Posture 2 seal card and stolen-device banner visible until dismissed to BucketExplorerView',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const vaultBucket = 'shell-guardian-nav-bkt';
        const vaultTenant = 'shell-guardian-nav-tenant';
        const oldAk = 'AKIA_SHELL_STOLEN_OLD';
        const oldSk = 'SK_SHELL_STOLEN_OLD';
        const rotatedAk = 'AKIA_SHELL_ROTATED_NEW';
        const rotatedSk = 'SK_SHELL_ROTATED_NEW';

        final ownerSession = await tester.runAsync(
          () => _createSeededSivGuardianSession(
            mockServer,
            bucket: vaultBucket,
            tenant: vaultTenant,
            accessKey: oldAk,
            secretKey: oldSk,
          ),
        );
        addTearDown(ownerSession!.dispose);
        final originalVaultKeyHex = ownerSession.exportCachedVaultKeyHex()!;

        final (mintHandle, _) = (await tester.runAsync(
          () => ownerSession.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: false,
          ),
        ))!;
        final share2Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          ),
        ))!;
        final share3Bytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 3,
            includeManifestIfAvailable: false,
          ),
        ))!;
        mintHandle.close();
        mintHandle.dispose();

        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_shell_guardian_nav_'),
        );
        addTearDown(() async {
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        final sealedProfilePath =
            '${tmpDir!.path}/shell_restored.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            sealedProfilePath;

        relayServer.expectedCurrentAk = oldAk;
        relayServer.expectedCurrentSk = oldSk;
        relayServer.rotateTenantId = vaultTenant;
        relayServer.rotateEndpointUrl = mockServer.endpoint;
        relayServer.rotatedAccessKey = rotatedAk;
        relayServer.rotatedSecretKey = rotatedSk;
        relayServer.onRotateRegisterCredentials = (newAk, newSk) {
          mockServer.registerKey(newAk, newSk);
        };

        final shellSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(shellSession.dispose);

        await tester.pumpWidget(
          MaterialShell(
            key: UniqueKey(),
            session: shellSession,
            locale: const Locale('en'),
            onThemeChanged: () {},
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(
          tester
              .widget<NavigationRail>(find.byKey(AppKeys.appNavigationRail))
              .selectedIndex,
          equals(0),
        );
        expect(find.byKey(AppKeys.viewBucketExplorer), findsNothing);

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
        await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenGuardianRecoverySheet),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenGuardianRecoverySheet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.sheetGuardianRecovery),
        );
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputGuardianRescueRelayOrigin),
          relayServer.origin,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianStartRescueCode),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianStartRescueCode));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.textGuardianActiveRescueCode),
        );
        await tester.pumpAndSettleAsync();

        final code1 = tester
            .widget<Text>(find.byKey(AppKeys.textGuardianActiveRescueCode))
            .data!;
        final helper1 = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(helper1.dispose);
        await tester.runAsync(
          () => helper1.forwardGuardianShareBytesToPairingCode(
            rawShareOrKitBytes: share2Bytes,
            pairingCode: code1,
            siteOrigin: relayServer.origin,
          ),
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianPollRescueCodeNow),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianPollRescueCodeNow));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.badgeGuardianQuorumProgress),
        );
        await tester.pumpAndSettleAsync();

        final code2 = tester
            .widget<Text>(find.byKey(AppKeys.textGuardianActiveRescueCode))
            .data!;
        final helper2 = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(helper2.dispose);
        await tester.runAsync(
          () => helper2.forwardGuardianShareBytesToPairingCode(
            rawShareOrKitBytes: share3Bytes,
            pairingCode: code2,
            siteOrigin: relayServer.origin,
          ),
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianPollRescueCodeNow),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianPollRescueCodeNow));
        await tester.pumpAndSettleAsync();

        // Modal closes cleanly while MaterialShell stays on Tab 0 (ConnectionView).
        expect(find.byKey(AppKeys.sheetGuardianRecovery), findsNothing);
        expect(shellSession.hasVaultKey(), isTrue);
        expect(
          shellSession.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(
          tester
              .widget<NavigationRail>(find.byKey(AppKeys.appNavigationRail))
              .selectedIndex,
          equals(0),
        );
        expect(find.byKey(AppKeys.viewBucketExplorer), findsNothing);
        expect(
          tester
              .widget<BucketExplorerView>(
                find.byType(BucketExplorerView, skipOffstage: false),
              )
              .isActive,
          isFalse,
        );
        expect(
          find.byKey(AppKeys.bannerPostGuardianRestoreStolenDevice),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.panelActiveVaultSession), findsOneWidget);
        expect(find.byKey(AppKeys.btnSaveSealedLocalProfile), findsOneWidget);
        expect(
          find.byKey(AppKeys.btnDeactivateStolenDeviceAccess),
          findsOneWidget,
        );

        // 1-click stolen-device rotation + Posture 2 .s3nomi-profile.v3 re-seal keeps shell on Tab 0.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDeactivateStolenDeviceAccess),
        );
        await tester.tap(find.byKey(AppKeys.btnDeactivateStolenDeviceAccess));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
        );
        await tester.pumpAndSettleAsync();

        const localPass = 'Shell-Reseal-Pass!2026';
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

        expect(File(sealedProfilePath).existsSync(), isTrue);
        expect(
          find.byKey(AppKeys.bannerResealProfileAfterRotationPrompt),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.bannerPostGuardianRestoreStolenDevice),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.viewBucketExplorer), findsNothing);
        expect(
          shellSession.exportCachedVaultKeyHex(),
          equals(originalVaultKeyHex),
        );

        // Mint superseding 2-of-3 Safety Net and close wizard; shell still holds Tab 0.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSupersedeStolenGuardianSet),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnSupersedeStolenGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogGuardianSetupWizard),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogGuardianSetupWizard), findsOneWidget);

        await tester.ensureVisible(
          find.byKey(AppKeys.btnMintFamilyGuardianSet),
        );
        await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnCloseGuardianSetupWizard),
        );
        await tester.tap(find.byKey(AppKeys.btnCloseGuardianSetupWizard));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogGuardianSetupWizard), findsNothing);
        expect(
          find.byKey(AppKeys.bannerPostGuardianRestoreStolenDevice),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.viewBucketExplorer), findsNothing);

        // Dismissing the stolen-device banner transitions MaterialShell to Tab 1 (BucketExplorerView).
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDismissStolenDeviceBanner),
        );
        await tester.tap(find.byKey(AppKeys.btnDismissStolenDeviceBanner));
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.bannerPostGuardianRestoreStolenDevice),
          findsNothing,
        );
        expect(
          tester
              .widget<NavigationRail>(find.byKey(AppKeys.appNavigationRail))
              .selectedIndex,
          equals(1),
        );
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);
        expect(
          tester
              .widget<BucketExplorerView>(
                find.byType(BucketExplorerView, skipOffstage: false),
              )
              .isActive,
          isTrue,
        );
      },
    );

    testWidgets(
      'Offline 2-Scan optical camera luma frame and file rescue unseals K_rec-wrapped manifest with zero gateway HTTP calls and mounts Read-Only Out-of-Band Autonomi P2P recovery with SIV logical keys',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 960));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const vaultBucket = 'offline-guardian-oob-bkt';
        const logicalKey = 'estate/will_2026.txt';
        final plainPayload = utf8.encode(
          'Offline P2P Autonomi manifest rescue payload',
        );

        final ownerSession = await tester.runAsync(
          () => _createSeededSivGuardianSession(
            mockServer,
            bucket: vaultBucket,
            seedLogicalKey: logicalKey,
            seedPlainBytes: plainPayload,
          ),
        );
        addTearDown(ownerSession!.dispose);

        final (mintHandle, mintSummary) = (await tester.runAsync(
          () => ownerSession.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          ),
        ))!;
        expect(mintSummary.includesManifestSnapshot, isTrue);
        expect(mintSummary.manifestObjectCount, equals(BigInt.one));

        final share1QrSvg = mintHandle.renderShareQrSvg(shareIndex: 1);
        final share2KitBytes = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: true,
          ),
        ))!;
        mintHandle.close();
        mintHandle.dispose();

        final frame1 = _rasterizeQrSvgToGrayscaleLuma(share1QrSvg);

        QrCameraBridge.debugIsSupportedOverride = true;
        var cameraCalls = 0;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
              if (call.method == 'stopQrScanSession') return true;
              expect(call.method, equals('startQrScanSession'));
              cameraCalls++;
              unawaited(
                Future<void>.microtask(() async {
                  const codec = StandardMethodCodec();
                  final data = codec.encodeMethodCall(
                    MethodCall('onQrLumaFrame', <String, Object>{
                      'luma': Uint8List.fromList(frame1.luma),
                      'width': frame1.width,
                      'height': frame1.height,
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

        GuardianRecoverySheet.debugGuardianFilePickerOverride = () async =>
            Uint8List.fromList(share2KitBytes);

        // Clear recorded gateway requests so we prove Workflow B makes ZERO gateway HTTP calls.
        mockServer.clearRecordedRequests();

        final targetSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(targetSession.dispose);

        var onlineConnectedCount = 0;
        var offlineMountedCount = 0;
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
                session: targetSession,
                enableDevServerOverride: false,
                enableAutoPairingPollTimer: false,
                onConnected: () => onlineConnectedCount++,
                onOfflineRecoveryMounted: () => offlineMountedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabRecovery));
        await tester.tap(find.byKey(AppKeys.connectionTabRecovery));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenGuardianRecoverySheet),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenGuardianRecoverySheet));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.sheetGuardianRecovery),
        );
        await tester.pumpAndSettleAsync();

        // Switch to Offline Scan workflow and enable K_rec P2P manifest mode.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianWorkflowOfflineScan),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianWorkflowOfflineScan));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.switchGuardianOfflineManifestMode),
        );
        await tester.tap(find.byKey(AppKeys.switchGuardianOfflineManifestMode));
        await tester.pumpAndSettleAsync();

        // Scan Share #1 via on-demand camera luma bridge -> 1 of 2 shares ready.
        expect(cameraCalls, equals(0));
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianScanLocalCardCamera),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianScanLocalCardCamera));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.badgeGuardianQuorumProgress),
        );
        await tester.pumpAndSettleAsync();

        expect(cameraCalls, equals(1));
        expect(find.byKey(AppKeys.badgeGuardianQuorumProgress), findsOneWidget);
        expect(targetSession.hasVaultKey(), isFalse);
        expect(targetSession.isOobRecoveryOnly(), isFalse);

        // Load Share #2 .s3nomi-guardian-kit -> unseals K_rec manifest offline and mounts OOB Explorer!
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianPickLocalCardFile),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianPickLocalCardFile));
        await tester.pumpAndSettleAsync();

        expect(offlineMountedCount, equals(1));
        expect(onlineConnectedCount, equals(0));
        expect(find.byKey(AppKeys.sheetGuardianRecovery), findsNothing);
        expect(targetSession.isOobRecoveryOnly(), isTrue);
        expect(targetSession.hasPendingGuardianOfflineManifest(), isFalse);
        expect(
          targetSession.getObjectPathEncryptionMode(),
          equals(ObjectPathEncryptionMode.encryptedSiv),
        );
        expect(targetSession.currentBucket(), equals(vaultBucket));

        final listedKeys = targetSession
            .listObjects()
            .map((m) => m.key)
            .toList();
        expect(listedKeys, contains(logicalKey));
        final folderListing = targetSession.listFoldersAndFiles(
          prefix: 'estate/',
        );
        expect(folderListing.files.map((f) => f.key), contains(logicalKey));

        final gatewayRequests = await tester.runAsync(
          mockServer.getRecordedRequests,
        );
        expect(
          gatewayRequests,
          isEmpty,
          reason: '100% offline 2-scan P2P rescue must make zero gateway HTTP requests',
        );
      },
    );
  });
}
