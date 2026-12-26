@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart'
    as cupertino
    show CupertinoButton, CupertinoIcons;
import 'package:desktop_drop/desktop_drop.dart';
import 'package:fluent_ui/fluent_ui.dart'
    as fluent
    show Button, FluentIcons, WindowsIcons;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart' show S3nomiApp;
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/folder_upload_coordinator.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/oob_wasm_error_parser.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_catalog_controller.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_drop_handler.dart';
import 'package:s3nomi_app/src/views/settings/settings_view.dart';
import 'package:s3nomi_app/src/views/settings/vault_security_section.dart';
import 'package:s3nomi_app/src/views/upload_studio/payload_studio_controller.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

double _relativeLuminance(Color c) {
  double linearize(double channel) {
    return channel <= 0.03928
        ? channel / 12.92
        : math.pow((channel + 0.055) / 1.055, 2.4).toDouble();
  }

  return 0.2126 * linearize(c.r) +
      0.7152 * linearize(c.g) +
      0.0722 * linearize(c.b);
}

double _contrastRatio(Color fg, Color bg) {
  final l1 = _relativeLuminance(fg);
  final l2 = _relativeLuminance(bg);
  final lighter = math.max(l1, l2);
  final darker = math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

Map<String, dynamic> _postMockControlSync(
  MockS3Server server,
  String action,
  Map<String, Object?> payload,
) {
  final bodyBytes = utf8.encode(jsonEncode(payload));
  final headerBytes = ascii.encode(
    'POST /__test_control/$action HTTP/1.1\r\n'
    'Host: ${server.host}:${server.port}\r\n'
    'Content-Type: application/json\r\n'
    'Content-Length: ${bodyBytes.length}\r\n'
    'Connection: close\r\n'
    '\r\n',
  );
  final sock = RawSynchronousSocket.connectSync(server.host, server.port);
  try {
    sock.writeFromSync(headerBytes);
    if (bodyBytes.isNotEmpty) {
      sock.writeFromSync(bodyBytes);
    }
    final respBuilder = BytesBuilder(copy: false);
    while (true) {
      final chunk = sock.readSync(65536);
      if (chunk == null || chunk.isEmpty) break;
      respBuilder.add(chunk);
    }
    final respBytes = respBuilder.takeBytes();
    var bodyStart = -1;
    for (var i = 0; i + 3 < respBytes.length; i++) {
      if (respBytes[i] == 13 &&
          respBytes[i + 1] == 10 &&
          respBytes[i + 2] == 13 &&
          respBytes[i + 3] == 10) {
        bodyStart = i + 4;
        break;
      }
    }
    if (bodyStart < 0 || bodyStart >= respBytes.length) {
      return <String, dynamic>{};
    }
    return jsonDecode(utf8.decode(respBytes.sublist(bodyStart)))
        as Map<String, dynamic>;
  } finally {
    try {
      sock.closeSync();
    } catch (_) {}
  }
}

Future<Map<String, dynamic>> _postMockControl(
  MockS3Server server,
  String action,
  Map<String, Object?> payload,
) async {
  return _postMockControlSync(server, action, payload);
}

Future<void> _pumpUntilMockVersioning(
  WidgetTester tester,
  MockS3Server server,
  String bucket, {
  required String expectedStatus,
  String? expectedMode,
}) async {
  for (var i = 0; i < 60; i++) {
    final res = _postMockControlSync(
      server,
      'get_bucket_versioning',
      <String, Object?>{'bucket': bucket},
    );
    final v = res['versioning'];
    if (v is Map &&
        v['status'] == expectedStatus &&
        (expectedMode == null || v['mode'] == expectedMode)) {
      await tester.pumpAndSettleAsync();
      return;
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump(const Duration(milliseconds: 50));
  }
  fail(
    'Timed out waiting for bucket $bucket versioning=$expectedStatus ($expectedMode)',
  );
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDown(() {
    _postMockControlSync(
      mockServer,
      'set_lapsed_natural_expiry',
      const <String, Object?>{'enabled': false},
    );
    _postMockControlSync(
      mockServer,
      'seed_account_notices',
      const <String, Object?>{'notices': <Map<String, Object?>>[]},
    );
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  Future<S3NomiSession> createWarmSession({
    String? bucket,
    bool reset = true,
  }) async {
    final session = S3NomiSession(
      config: mockServer.config(bucket: bucket, reset: reset),
    );
    addTearDown(() {
      if (!session.isDisposed) {
        session.setPrivacyProxyRead(enabled: false);
        session.setGatewaySessionActive(active: false);
      }
      session.dispose();
    });
    await session.warmVaultKey();
    session.setGatewaySessionActive(active: true);
    return session;
  }

  group('Privacy Proxy Read Toggle, Persistence, and WCAG AAA Badge', () {
    test('AppPersistenceService persists and restores privacyProxyRead across web and native defaults', () async {
      final webPrefs = InMemoryPreferencesBackend();
      final webService = AppPersistenceService(
        prefs: webPrefs,
        forceWebMode: true,
      );
      final webSession = S3NomiSession(config: mockServer.config());
      addTearDown(() {
        if (!webSession.isDisposed) {
          webSession.setPrivacyProxyRead(enabled: false);
        }
        webSession.dispose();
      });
      final webDefaultSnap = await webService.restorePreferencesIntoSession(
        webSession,
      );
      expect(webDefaultSnap.privacyProxyRead, isTrue);
      expect(webSession.privacyProxyRead(), isTrue);
      webSession.setPrivacyProxyRead(enabled: false);

      final prefs = InMemoryPreferencesBackend();
      final service = AppPersistenceService(prefs: prefs, forceWebMode: false);

      final session1 = S3NomiSession(config: mockServer.config());
      addTearDown(() {
        if (!session1.isDisposed) {
          session1.setPrivacyProxyRead(enabled: false);
        }
        session1.dispose();
      });

      final defaultSnap = await service.restorePreferencesIntoSession(session1);
      expect(defaultSnap.privacyProxyRead, isFalse);
      expect(session1.privacyProxyRead(), isFalse);

      session1.setPrivacyProxyRead(enabled: true);
      await service.persistUiPreferencesFromSession(session1);
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyPrivacyProxyRead],
        isTrue,
      );

      final session2 = S3NomiSession(config: mockServer.config());
      addTearDown(() {
        if (!session2.isDisposed) {
          session2.setPrivacyProxyRead(enabled: false);
        }
        session2.dispose();
      });
      final restoredTrue = await service.restorePreferencesIntoSession(
        session2,
      );
      expect(restoredTrue.privacyProxyRead, isTrue);
      expect(session2.privacyProxyRead(), isTrue);

      session2.setPrivacyProxyRead(enabled: false);
      await service.persistUiPreferencesFromSession(session2);
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyPrivacyProxyRead],
        isFalse,
      );

      final session3 = S3NomiSession(config: mockServer.config());
      addTearDown(session3.dispose);
      final restoredFalse = await service.restorePreferencesIntoSession(
        session3,
      );
      expect(restoredFalse.privacyProxyRead, isFalse);
      expect(session3.privacyProxyRead(), isFalse);
    });

    testWidgets(
      'Privacy Proxy Read toggle renders >= 48dp target, WCAG AAA (>= 7.0:1) active badge in Light & Dark modes across all 3 shells, and announces state',
      (tester) async {
        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(prefs: prefs, forceWebMode: true);
        AppPersistenceService.debugSetInstance(service);
        addTearDown(() => AppPersistenceService.debugSetInstance(null));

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

        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final en = AppLocalizationsEn();

        for (final shell in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final themeMode in [AppThemeMode.light, AppThemeMode.dark]) {
            announcements.clear();
            final session = S3NomiSession(config: mockServer.config());
            session.setDesignSystem(system: shell);
            session.setThemeMode(mode: themeMode);
            session.setPrivacyProxyRead(enabled: false);
            addTearDown(() {
              if (!session.isDisposed) {
                session.setPrivacyProxyRead(enabled: false);
              }
              session.dispose();
            });

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('proxy_read_${shell.name}_${themeMode.name}'),
                session: session,
                locale: const Locale('en'),
              ),
            );
            await tester.pumpAndSettleAsync();

            await tester.tap(find.byKey(AppKeys.openSettingsButton));
            await tester.pumpAndSettleAsync();

            final securityTab = find.byKey(AppKeys.settingsCategorySecurity);
            await tester.ensureVisible(securityTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(securityTab);
            await tester.pumpAndSettleAsync();

            final toggleFinder = find.byKey(
              AppKeys.settingsPrivacyProxyReadToggle,
            );
            await tester.ensureVisible(toggleFinder);
            await tester.pumpAndSettleAsync();

            expect(toggleFinder, findsOneWidget);
            expect(
              tester.getSize(toggleFinder).height,
              greaterThanOrEqualTo(48.0),
            );
            expect(
              find.byKey(AppKeys.badgePrivacyProxyReadActive),
              findsNothing,
            );

            await tester.tap(toggleFinder);
            await tester.pumpAndSettleAsync();

            expect(session.privacyProxyRead(), isTrue);
            expect(
              prefs.debugEntries[AppPersistenceService.prefKeyPrivacyProxyRead],
              isTrue,
            );
            expect(
              announcements,
              contains(en.privacyProxyReadEnabledAnnouncement),
            );

            final badgeFinder = find.byKey(AppKeys.badgePrivacyProxyReadActive);
            await tester.ensureVisible(badgeFinder);
            await tester.pumpAndSettleAsync();
            expect(badgeFinder, findsOneWidget);

            final badgeBox = tester.widget<Container>(badgeFinder);
            final bgColor = (badgeBox.decoration! as BoxDecoration).color!;
            final textWidget = tester.widget<Text>(
              find.descendant(
                of: badgeFinder,
                matching: find.text(en.privacyProxyReadActiveBadge),
              ),
            );
            final iconWidget = tester.widget<Icon>(
              find.descendant(of: badgeFinder, matching: find.byType(Icon)),
            );
            expect(
              _contrastRatio(textWidget.style!.color!, bgColor),
              greaterThanOrEqualTo(7.0),
              reason:
                  '${shell.name} ${themeMode.name} Privacy Proxy badge text contrast < 7.0',
            );
            expect(
              _contrastRatio(iconWidget.color!, bgColor),
              greaterThanOrEqualTo(7.0),
              reason:
                  '${shell.name} ${themeMode.name} Privacy Proxy badge icon contrast < 7.0',
            );

            await tester.ensureVisible(toggleFinder);
            await tester.tap(toggleFinder);
            await tester.pumpAndSettleAsync();
            expect(session.privacyProxyRead(), isFalse);
            expect(
              announcements,
              contains(en.privacyProxyReadDisabledAnnouncement),
            );

            await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
            await tester.tap(find.byKey(AppKeys.closeSettingsButton));
            await tester.pumpAndSettleAsync();
          }
        }
      },
    );
  });

  group('38.2 Bucket Versioning Controls, Notices Inbox, and Lapsed P2P Rescue', () {
    testWidgets(
      'Settings Bucket Versioning 3-mode selector round-trips EconomicCoalesced, StrictS3, and Unversioned against S3MockEngine',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const bucket = 'ver-ui-bkt';
        final session = await tester.runAsync(
          () => createWarmSession(bucket: bucket),
        );
        mockServer.seedObject(
          session!,
          ObjectMetadata(
            key: 'ver/seed.bin',
            sizeBytes: BigInt.from(128),
            dataMap: 'autonomi://{"chunks":["ver-seed"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
            isStandalone: true,
            lastModifiedEpochMs: 1776000000000,
          ),
        );

        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('versioning_ui_test'),
            session: session,
            locale: const Locale('en'),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettleAsync();

        final storageTab = find.byKey(AppKeys.settingsCategoryStorage);
        await tester.ensureVisible(storageTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(storageTab);
        await tester.pumpAndSettleAsync();

        final selectorFinder = find.byKey(
          AppKeys.settingsBucketVersioningSelector,
        );
        await tester.ensureVisible(selectorFinder);
        await tester.pumpAndSettleAsync();
        expect(selectorFinder, findsOneWidget);

        for (final key in [
          AppKeys.btnVersioningUnversioned,
          AppKeys.btnVersioningEconomicCoalesced,
          AppKeys.btnVersioningStrictS3,
        ]) {
          final size = tester.getSize(find.byKey(key));
          expect(size.width, greaterThanOrEqualTo(48.0));
          expect(size.height, greaterThanOrEqualTo(48.0));
        }

        await tester.ensureVisible(
          find.byKey(AppKeys.btnVersioningEconomicCoalesced),
        );
        await tester.tap(find.byKey(AppKeys.btnVersioningEconomicCoalesced));
        await _pumpUntilMockVersioning(
          tester,
          mockServer,
          bucket,
          expectedStatus: 'Enabled',
          expectedMode: 'economic',
        );

        await tester.ensureVisible(find.byKey(AppKeys.btnVersioningStrictS3));
        await tester.tap(find.byKey(AppKeys.btnVersioningStrictS3));
        await _pumpUntilMockVersioning(
          tester,
          mockServer,
          bucket,
          expectedStatus: 'Enabled',
          expectedMode: 'strict',
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnVersioningUnversioned),
        );
        await tester.tap(find.byKey(AppKeys.btnVersioningUnversioned));
        await _pumpUntilMockVersioning(
          tester,
          mockServer,
          bucket,
          expectedStatus: 'Suspended',
        );
      },
    );

    testWidgets(
      'Pending Account Notices banner -> dialog -> 17 U.S.C. 512(g)(3) OpSec warning -> Ack across Material, Cupertino, and Fluent shells (Light & Dark WCAG AAA)',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final en = AppLocalizationsEn();

        for (final shell in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final themeMode in [AppThemeMode.light, AppThemeMode.dark]) {
            final bucket = 'notices-${shell.name}-${themeMode.name}';
            final session = await tester.runAsync(
              () => createWarmSession(bucket: bucket),
            );
            session!.setDesignSystem(system: shell);
            session.setThemeMode(mode: themeMode);

            mockServer.seedObject(
              session,
              ObjectMetadata(
                key: 'docs/hello.txt',
                sizeBytes: BigInt.from(64),
                dataMap: 'autonomi://{"chunks":["n1"]}',
                batchOffset: BigInt.zero,
                fileLength: BigInt.from(64),
                isStandalone: true,
                lastModifiedEpochMs: 1776000000000,
              ),
            );
            await tester.runAsync(
              () => _postMockControl(
                mockServer,
                'seed_account_notices',
                <String, Object?>{
                  'notices': <Map<String, Object?>>[
                    <String, Object?>{
                      'notice_id': 'ntc-ui-512',
                      'created_at_ms': 1776000000000,
                      'kind': 'dmca_takedown',
                      'share_id': 'sh_notice_ui',
                      'bucket': bucket,
                      'reason_code': 'dmca_512c',
                      'restore_eligible_after_ms': 1776864000000,
                      'acknowledged': false,
                    },
                  ],
                },
              ),
            );

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('notices_${shell.name}_${themeMode.name}'),
                session: session,
                locale: const Locale('en'),
              ),
            );
            await tester.pumpAndSettleAsync();

            await tester.tap(find.byKey(AppKeys.navExplorer).first);
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.bannerPendingAccountNotices),
            );
            await tester.pumpAndSettleAsync();

            final bannerFinder = find.byKey(
              AppKeys.bannerPendingAccountNotices,
            );
            expect(bannerFinder, findsOneWidget);

            // WCAG AAA check on pending notices banner.
            final bannerBox = tester.widget<Container>(bannerFinder);
            final bannerBg = (bannerBox.decoration! as BoxDecoration).color!;
            final bannerText = tester.widget<Text>(
              find.descendant(
                of: bannerFinder,
                matching: find.text(en.pendingAccountNoticesBannerText(1)),
              ),
            );
            expect(
              _contrastRatio(bannerText.style!.color!, bannerBg),
              greaterThanOrEqualTo(7.0),
              reason:
                  '${shell.name} ${themeMode.name} pending notices banner contrast < 7.0',
            );

            final openBtnFinder = find.byKey(
              AppKeys.btnOpenAccountNoticesDialog,
            );
            expect(
              tester.getSize(openBtnFinder).height,
              greaterThanOrEqualTo(48.0),
            );
            await tester.ensureVisible(openBtnFinder);
            await tester.tap(openBtnFinder);
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.dialogAccountNotices),
            );
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.btnAcknowledgeAccountNotice),
            );

            // WCAG AAA check on 17 U.S.C. 512(g)(3) OpSec warning inside dialog.
            final opsecFinder = find.byKey(
              AppKeys.bannerNoticeCounterDoxWarning,
            );
            expect(opsecFinder, findsOneWidget);
            final opsecBox = tester.widget<Container>(opsecFinder);
            final opsecBg = (opsecBox.decoration! as BoxDecoration).color!;
            final opsecText = tester.widget<Text>(
              find.descendant(
                of: opsecFinder,
                matching: find.text(en.dmcaCounterNoticeOpsecWarning),
              ),
            );
            expect(
              _contrastRatio(opsecText.style!.color!, opsecBg),
              greaterThanOrEqualTo(7.0),
              reason:
                  '${shell.name} ${themeMode.name} DMCA OpSec banner contrast < 7.0',
            );
            expect(find.textContaining('ntc-ui-512'), findsOneWidget);

            final ackBtnFinder = find.byKey(
              AppKeys.btnAcknowledgeAccountNotice,
            );
            expect(
              tester.getSize(ackBtnFinder).height,
              greaterThanOrEqualTo(48.0),
            );
            await tester.ensureVisible(ackBtnFinder);
            await tester.tap(ackBtnFinder);
            for (var i = 0; i < 60; i++) {
              if (session.pendingAccountNoticesCount() == 0) break;
              await tester.runAsync(
                () => Future<void>.delayed(const Duration(milliseconds: 50)),
              );
              await tester.pump(const Duration(milliseconds: 50));
            }
            expect(session.pendingAccountNoticesCount(), equals(0));

            await tester.ensureVisible(
              find.byKey(AppKeys.btnCloseAccountNoticesDialog),
            );
            await tester.tap(find.byKey(AppKeys.btnCloseAccountNoticesDialog));
            await tester.pumpAndSettleAsync();

            expect(
              find.byKey(AppKeys.bannerPendingAccountNotices),
              findsNothing,
            );
          }
        }
      },
    );

    testWidgets(
      '403 lapsed_natural_expiry triggers 1-click sovereign .s3nomi-manifest.v3 export & Read-Only Out-of-Band P2P recovery mount',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final tmpDlDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_lapsed_rescue_'),
        );
        addTearDown(() async {
          if (tmpDlDir != null && tmpDlDir.existsSync()) {
            await tmpDlDir.delete(recursive: true);
          }
        });

        const bucket = 'lapsed-rescue-bkt';
        final session = await tester.runAsync(
          () => createWarmSession(bucket: bucket),
        );
        session!.setDownloadsDirOverride(path: tmpDlDir!.path);

        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'rescue/sovereign.bin',
            sizeBytes: BigInt.from(256),
            dataMap: 'autonomi://{"chunks":["sovereignchunk1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
            isStandalone: true,
            lastModifiedEpochMs: 1776000000000,
          ),
        );
        await tester.runAsync(
          () => _postMockControl(
            mockServer,
            'set_lapsed_natural_expiry',
            <String, Object?>{'enabled': true},
          ),
        );

        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('lapsed_rescue_ui'),
            session: session,
            locale: const Locale('en'),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.navExplorer).first);
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerSubscriptionLapsedRescue),
        );
        await tester.pumpAndSettleAsync();

        final rescueBanner = find.byKey(AppKeys.bannerSubscriptionLapsedRescue);
        expect(rescueBanner, findsOneWidget);
        final rescueBox = tester.widget<Container>(rescueBanner);
        final rescueBg = (rescueBox.decoration! as BoxDecoration).color!;
        final rescueText = tester.widget<Text>(
          find.descendant(
            of: rescueBanner,
            matching: find.text(
              AppLocalizationsEn().subscriptionLapsedRescueBannerText,
            ),
          ),
        );
        expect(
          _contrastRatio(rescueText.style!.color!, rescueBg),
          greaterThanOrEqualTo(7.0),
        );

        final rescueBtn = find.byKey(AppKeys.btnExportAndMountLapsedP2pRescue);
        expect(tester.getSize(rescueBtn).height, greaterThanOrEqualTo(48.0));
        await tester.ensureVisible(rescueBtn);
        await tester.tap(rescueBtn);

        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerReadOnlyOobRecovery),
        );
        await tester.pumpAndSettleAsync();

        expect(session.isOobRecoveryOnly(), isTrue);
        expect(find.byKey(AppKeys.bannerReadOnlyOobRecovery), findsOneWidget);

        // Rescued sovereign manifest file written to downloadsDir.
        final savedManifests = tmpDlDir
            .listSync()
            .where((e) => e.path.endsWith('.s3nomi-manifest.v3'))
            .toList();
        expect(savedManifests, isNotEmpty);

        // Rescued file browseable in OOB Read-Only P2P catalog.
        expect(find.textContaining('rescue/'), findsWidgets);
      },
    );

    testWidgets(
      'All 3 shells pass 375dp @ 2.0x textScale with zero overflow across all 6 locales (en, es, ar RTL, zh, ru, hi)',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        addTearDown(
          () => tester.platformDispatcher.clearTextScaleFactorTestValue(),
        );

        for (final locale in const [
          Locale('en'),
          Locale('es'),
          Locale('ar'),
          Locale('zh'),
          Locale('ru'),
          Locale('hi'),
        ]) {
          final expectedDir = locale.languageCode == 'ar'
              ? TextDirection.rtl
              : TextDirection.ltr;

          for (final shell in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            _postMockControlSync(
              mockServer,
              'set_lapsed_natural_expiry',
              const <String, Object?>{'enabled': false},
            );
            final bucket = 'narrow-${locale.languageCode}-${shell.name}';
            final session = await tester.runAsync(
              () => createWarmSession(bucket: bucket),
            );
            session!.setDesignSystem(system: shell);
            session.setPrivacyProxyRead(enabled: true);

            mockServer.seedObject(
              session,
              ObjectMetadata(
                key: 'item.bin',
                sizeBytes: BigInt.from(128),
                dataMap: 'autonomi://{"chunks":["n-narrow"]}',
                batchOffset: BigInt.zero,
                fileLength: BigInt.from(128),
                isStandalone: true,
                lastModifiedEpochMs: 1776000000000,
              ),
            );
            await tester.runAsync(
              () => _postMockControl(
                mockServer,
                'seed_account_notices',
                <String, Object?>{
                  'notices': <Map<String, Object?>>[
                    <String, Object?>{
                      'notice_id': 'ntc-375-${locale.languageCode}',
                      'created_at_ms': 1776000000000,
                      'kind': 'dmca_takedown',
                      'bucket': bucket,
                      'reason_code': 'dmca_512c',
                      'acknowledged': false,
                    },
                  ],
                },
              ),
            );
            await tester.runAsync(
              () => _postMockControl(
                mockServer,
                'set_lapsed_natural_expiry',
                <String, Object?>{'enabled': true},
              ),
            );

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('narrow38_${locale.languageCode}_${shell.name}'),
                session: session,
                locale: locale,
              ),
            );
            await tester.pumpAndSettleAsync();

            // Check Settings view (Privacy Proxy badge + 3-mode Versioning selector)
            await tester.tap(find.byKey(AppKeys.openSettingsButton));
            await tester.pumpAndSettleAsync();
            final securityTab = find.byKey(AppKeys.settingsCategorySecurity);
            await tester.ensureVisible(securityTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(securityTab);
            await tester.pumpAndSettleAsync();
            final toggleFinder = find.byKey(
              AppKeys.settingsPrivacyProxyReadToggle,
            );
            await tester.ensureVisible(toggleFinder);
            await tester.pumpAndSettleAsync();
            expect(
              Directionality.of(tester.element(toggleFinder)),
              equals(expectedDir),
            );
            final storageTab = find.byKey(AppKeys.settingsCategoryStorage);
            await tester.ensureVisible(storageTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(storageTab);
            await tester.pumpAndSettleAsync();
            await tester.ensureVisible(
              find.byKey(AppKeys.settingsBucketVersioningSelector),
            );
            await tester.pumpAndSettleAsync();
            await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
            await tester.tap(find.byKey(AppKeys.closeSettingsButton));
            await tester.pumpAndSettleAsync();

            // Check Explorer banners + Account Notices dialog @ 375dp / 2.0x textScale
            final navExplorer = find.byKey(AppKeys.navExplorer);
            if (navExplorer.evaluate().isNotEmpty &&
                tester.getCenter(navExplorer.first).dx >= 0 &&
                tester.getCenter(navExplorer.first).dx <= 375) {
              await tester.tap(navExplorer.first);
            } else {
              final l10n = lookupAppLocalizations(locale);
              final moreBtn =
                  find.byIcon(fluent.FluentIcons.more).evaluate().isNotEmpty
                  ? find.byIcon(fluent.FluentIcons.more)
                  : find.byIcon(fluent.WindowsIcons.more);
              await tester.tap(moreBtn.first);
              await tester.pumpAndSettleAsync();
              await tester.tap(find.text(l10n.navStorageExplorer).last);
            }
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.bannerSubscriptionLapsedRescue),
            );
            await tester.pumpAndSettleAsync();
            expect(
              find.byKey(AppKeys.bannerPendingAccountNotices),
              findsOneWidget,
            );
            expect(
              find.byKey(AppKeys.bannerSubscriptionLapsedRescue),
              findsOneWidget,
            );

            final openBtn = find.byKey(AppKeys.btnOpenAccountNoticesDialog);
            await Scrollable.ensureVisible(
              tester.element(openBtn),
              alignment: 0.25,
            );
            await tester.pumpAndSettleAsync();
            await tester.tap(openBtn);
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.dialogAccountNotices),
            );
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.btnAcknowledgeAccountNotice),
            );
            await tester.ensureVisible(
              find.byKey(AppKeys.btnCloseAccountNoticesDialog),
            );
            await tester.tap(find.byKey(AppKeys.btnCloseAccountNoticesDialog));
            await tester.pumpAndSettleAsync();

            expect(
              tester.takeException(),
              isNull,
              reason: '${locale.languageCode} ${shell.name} threw exception',
            );
          }
        }
      },
    );
  });

  group('38.1 & 38.2 Adversarial Tamper, Epoch Persistence, Disposition & Pre-Lapsed Rescue', () {
    test('S3nomiErrorFormatter formats ServerObjectSwapDetected, ServerFakeCommitDetected, and ServerRollbackDetected across all 6 locales & Web OOB parser', () {
      const codes = <S3nomiErrorCode>[
        S3nomiErrorCode.serverObjectSwapDetected,
        S3nomiErrorCode.serverFakeCommitDetected,
        S3nomiErrorCode.serverRollbackDetected,
      ];
      const wireTags = <S3nomiErrorCode, String>{
        S3nomiErrorCode.serverObjectSwapDetected: 'serverObjectSwapDetected',
        S3nomiErrorCode.serverFakeCommitDetected: 'serverFakeCommitDetected',
        S3nomiErrorCode.serverRollbackDetected: 'serverRollbackDetected',
      };
      for (final locale in AppLocalizations.supportedLocales) {
        final l10n = lookupAppLocalizations(locale);
        for (final code in codes) {
          const detail = 'adversarial-detail-x';
          final err = S3nomiError(code: code, message: detail);
          final formatted = S3nomiErrorFormatter.format(err, l10n);
          expect(formatted, contains(detail));
          expect(S3nomiErrorFormatter.codeOf(err), equals(code));

          final wireTag = '[s3nomi:${wireTags[code]}] $detail';
          expect(S3nomiErrorFormatter.codeOf(wireTag), equals(code));
          expect(S3nomiErrorFormatter.format(wireTag, l10n), equals(formatted));
        }
      }

      final decodedFakeCommit = OobWasmInteropCodec.decodeOobWasmException(
        rawMessage: '[s3nomi:serverFakeCommitDetected] chunk blake3 mismatch',
      );
      expect(decodedFakeCommit, isA<S3nomiError>());
      expect(
        (decodedFakeCommit as S3nomiError).code,
        equals(S3nomiErrorCode.serverFakeCommitDetected),
      );

      expect(
        OobWasmInteropCodec.parseCommitVerificationDisposition(
          'spooledPendingCommit',
        ),
        equals(CommitVerificationDisposition.spooledPendingCommit),
      );
      expect(
        OobWasmInteropCodec.parseCommitVerificationDisposition(
          'verifiedViaOutOfBandP2p',
        ),
        equals(CommitVerificationDisposition.committedVerifiedP2P),
      );
      expect(
        OobWasmInteropCodec.parseCommitVerificationDisposition(
          'skippedPrivacyProxyActive',
        ),
        equals(CommitVerificationDisposition.committedSkippedPrivacyProxy),
      );
      expect(
        OobWasmInteropCodec.parseCommitVerificationDisposition(
          'committedUnverifiedNoUdp',
        ),
        equals(CommitVerificationDisposition.committedUnverifiedNoUdp),
      );
      expect(
        () => OobWasmInteropCodec.parseCommitVerificationDisposition(
          'bogusDisposition',
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.serverFakeCommitDetected,
          ),
        ),
      );
    });

    test('AppPersistenceService persists & restores .s3nomi-vault-epoch.v3 clocks and detects server rollback & object swap', () async {
      final prefs = InMemoryPreferencesBackend();
      final persistence1 = AppPersistenceService(
        prefs: prefs,
        forceWebMode: true,
      );

      const epochBucket = 'epoch-persist-bkt';
      final session1 = await createWarmSession(bucket: epochBucket);
      await session1.uploadObject(
        key: 'vault/a.bin',
        rawBytes: Uint8List.fromList(utf8.encode('payload-alpha-v3')),
      );
      await session1.advanceActiveBucketVaultEpoch(bucket: epochBucket);
      await persistence1.persistVaultEpochState();

      final rawPersisted =
          prefs.debugEntries[AppPersistenceService.prefKeyVaultEpochState]
              as String?;
      expect(rawPersisted, isNotNull);
      expect(rawPersisted, contains('client_instance_id'));
      expect(rawPersisted, contains(epochBucket));

      // Simulate stripped .s3nomi-vault-epoch.v3 rollback on server -> Explorer surfaces ServerRollbackDetected.
      _postMockControlSync(mockServer, 'delete_object', <String, Object?>{
        'bucket': epochBucket,
        'key': '.s3nomi-vault-epoch.v3',
      });
      final controller = ExplorerCatalogController(session: session1);
      addTearDown(controller.dispose);
      await controller.loadStateFromRust(
        syncGateway: true,
        formatSyncError: (err) =>
            S3nomiErrorFormatter.format(err, AppLocalizationsEn()),
      );
      expect(
        controller.gatewaySyncErrorCode,
        equals(S3nomiErrorCode.serverRollbackDetected),
      );
      expect(controller.gatewaySyncError, contains('.s3nomi-vault-epoch.v3'));

      // Simulate cold restart hydrating a higher persisted epoch clock from SharedPreferences.
      const restoredBucket = 'restored-epoch-bkt';
      final decoded = jsonDecode(rawPersisted!) as Map<String, dynamic>;
      final clocks = List<Map<String, dynamic>>.from(
        (decoded['clocks'] as List<dynamic>).map(
          (e) => Map<String, dynamic>.from(e as Map),
        ),
      );
      final baseCfg = mockServer.config(bucket: restoredBucket);
      clocks.add(<String, dynamic>{
        'endpoint': baseCfg.endpoint,
        'tenant': baseCfg.tenant,
        'bucket': restoredBucket,
        'clock': 42,
      });
      decoded['clocks'] = clocks;
      await prefs.setString(
        AppPersistenceService.prefKeyVaultEpochState,
        jsonEncode(decoded),
      );

      final persistence2 = AppPersistenceService(
        prefs: prefs,
        forceWebMode: true,
      );
      final coldSession = S3NomiSession(
        config: mockServer.config(bucket: restoredBucket),
      );
      addTearDown(coldSession.dispose);
      await persistence2.restorePreferencesIntoSession(coldSession);
      final session2 = await createWarmSession(
        bucket: restoredBucket,
        reset: false,
      );
      await expectLater(
        session2.verifyActiveBucketVaultEpoch(bucket: restoredBucket),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.serverRollbackDetected,
          ),
        ),
      );

      // ServerObjectSwapDetected: swapping object ciphertext/tag across keys fails closed.
      const swapBucket = 'swap-detect-bkt';
      final swapSession = await createWarmSession(bucket: swapBucket);
      await swapSession.uploadObject(
        key: 'obj-a.bin',
        rawBytes: Uint8List.fromList(utf8.encode('alpha-secret-body')),
      );
      await swapSession.uploadObject(
        key: 'obj-b.bin',
        rawBytes: Uint8List.fromList(utf8.encode('beta-secret-body')),
      );
      final wireKeyA = swapSession.encodeWireObjectKey(
        key: 'obj-a.bin',
        bucket: swapBucket,
      );
      final wireKeyB = swapSession.encodeWireObjectKey(
        key: 'obj-b.bin',
        bucket: swapBucket,
      );
      final storedA = _postMockControlSync(
        mockServer,
        'get_stored_object',
        <String, Object?>{
          'bucket': swapBucket,
          'key': wireKeyA,
          'encodeBase64': true,
        },
      );
      _postMockControlSync(mockServer, 'seed', <String, Object?>{
        'bucket': swapBucket,
        'key': wireKeyB,
        'size': storedA['size'] ?? 17,
        'dataMap': 'spooled',
        'batchOffset': 0,
        'fileLength': 0,
        'standalone': false,
        's3nBind': storedA['s3nBind'],
        'bytesBase64': storedA['bytesBase64'],
      });
      await expectLater(
        swapSession.beginStreamingDownload(key: 'obj-b.bin'),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.serverObjectSwapDetected,
          ),
        ),
      );
    });

    testWidgets(
      'SettingsVaultSecuritySection renders CommitVerificationDisposition dynamically and uses adaptive tri-shell versioning controls',
      (tester) async {
        final en = AppLocalizationsEn();

        Widget buildSection({
          required bool privacyProxyRead,
          CommitVerificationDisposition? latestCommitDisposition,
        }) {
          return MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: SettingsVaultSecuritySection(
                  currentFastMode: true,
                  privacyProxyRead: privacyProxyRead,
                  latestCommitDisposition: latestCommitDisposition,
                  bucketVersioningMode: BucketVersioningMode.economicCoalesced,
                  isBucketVersioningEnabled: true,
                  hasVaultKey: true,
                  onFastModeChanged: (_) {},
                  onLockVault: () {},
                  onForgetCredentials: () {},
                  onBucketVersioningModeChanged: (_) {},
                ),
              ),
            ),
          );
        }

        // Default null disposition -> commitUnverifiedNoUdpLabel MUST NOT render.
        await tester.pumpWidget(
          buildSection(privacyProxyRead: false, latestCommitDisposition: null),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text(en.commitUnverifiedNoUdpLabel), findsNothing);
        expect(find.byKey(AppKeys.badgePrivacyProxyReadActive), findsNothing);

        // spooledPendingCommit & committedVerifiedP2P -> commitUnverifiedNoUdpLabel MUST NOT render.
        for (final disp in const <CommitVerificationDisposition>[
          CommitVerificationDisposition.spooledPendingCommit,
          CommitVerificationDisposition.committedVerifiedP2P,
        ]) {
          await tester.pumpWidget(
            buildSection(
              privacyProxyRead: false,
              latestCommitDisposition: disp,
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(find.text(en.commitUnverifiedNoUdpLabel), findsNothing);
          expect(find.byKey(AppKeys.badgePrivacyProxyReadActive), findsNothing);
        }

        // committedUnverifiedNoUdp -> renders commitUnverifiedNoUdpLabel.
        await tester.pumpWidget(
          buildSection(
            privacyProxyRead: false,
            latestCommitDisposition:
                CommitVerificationDisposition.committedUnverifiedNoUdp,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text(en.commitUnverifiedNoUdpLabel), findsOneWidget);
        expect(find.byKey(AppKeys.badgePrivacyProxyReadActive), findsNothing);

        // committedSkippedPrivacyProxy renders privacyProxyReadActiveBadge ONLY while privacyProxyRead is true,
        // and disabling privacyProxyRead clears stale committedSkippedPrivacyProxy disposition immediately.
        await tester.pumpWidget(
          buildSection(
            privacyProxyRead: true,
            latestCommitDisposition:
                CommitVerificationDisposition.committedSkippedPrivacyProxy,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.badgePrivacyProxyReadActive), findsOneWidget);
        expect(find.text(en.commitUnverifiedNoUdpLabel), findsNothing);

        await tester.pumpWidget(
          buildSection(
            privacyProxyRead: false,
            latestCommitDisposition:
                CommitVerificationDisposition.committedSkippedPrivacyProxy,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.badgePrivacyProxyReadActive), findsNothing);
        expect(find.text(en.commitUnverifiedNoUdpLabel), findsNothing);

        final dispSession = S3NomiSession(config: mockServer.config());
        addTearDown(dispSession.dispose);
        dispSession.setPrivacyProxyRead(enabled: true);
        dispSession.recordWebCommitVerificationDisposition(
          disposition:
              CommitVerificationDisposition.committedSkippedPrivacyProxy,
        );
        expect(
          dispSession.latestCommitVerificationDisposition(),
          equals(CommitVerificationDisposition.committedSkippedPrivacyProxy),
        );
        dispSession.setPrivacyProxyRead(enabled: false);
        expect(dispSession.latestCommitVerificationDisposition(), isNull);

        // Adaptive tri-shell versioning controls in S3nomiApp.
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        for (final shell in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final session = await tester.runAsync(
            () => createWarmSession(bucket: 'shell-ver-${shell.name}'),
          );
          session!.setDesignSystem(system: shell);
          await tester.pumpWidget(
            S3nomiApp(
              key: ValueKey('ver_shell_${shell.name}'),
              session: session,
              locale: const Locale('en'),
            ),
          );
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.openSettingsButton));
          await tester.pumpAndSettleAsync();
          final storageTab = find.byKey(AppKeys.settingsCategoryStorage);
          await tester.ensureVisible(storageTab);
          await tester.pumpAndSettleAsync();
          await tester.tap(storageTab);
          await tester.pumpAndSettleAsync();
          final sel = find.byKey(AppKeys.settingsBucketVersioningSelector);
          await tester.ensureVisible(sel);
          await tester.pumpAndSettleAsync();
          if (shell == AppDesignSystem.cupertino) {
            expect(
              find.descendant(
                of: sel,
                matching: find.byType(cupertino.CupertinoButton),
              ),
              findsNWidgets(3),
            );
            expect(
              find.descendant(
                of: sel,
                matching: find.byIcon(
                  cupertino.CupertinoIcons.check_mark_circled_solid,
                ),
              ),
              findsOneWidget,
            );
          } else if (shell == AppDesignSystem.fluent) {
            expect(
              find.descendant(of: sel, matching: find.byType(fluent.Button)),
              findsNWidgets(3),
            );
            expect(
              find.descendant(
                of: sel,
                matching: find.byIcon(fluent.FluentIcons.radio_btn_on),
              ),
              findsOneWidget,
            );
          } else {
            expect(
              find.descendant(of: sel, matching: find.byType(InkWell)),
              findsNWidgets(3),
            );
            expect(
              find.descendant(
                of: sel,
                matching: find.byIcon(Icons.radio_button_checked),
              ),
              findsOneWidget,
            );
          }
          await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
          await tester.tap(find.byKey(AppKeys.closeSettingsButton));
          await tester.pumpAndSettleAsync();
        }
      },
    );

    testWidgets(
      'Hostile notice payloads sanitize ANSI/Bidi/zero-width/oversized timestamps, format /s/<share_id>, and support dismiss/re-appear',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const bucket = 'hostile-notices-bkt';
        final session = await tester.runAsync(
          () => createWarmSession(bucket: bucket),
        );
        mockServer.seedObject(
          session!,
          ObjectMetadata(
            key: 'safe/doc.bin',
            sizeBytes: BigInt.from(32),
            dataMap: 'autonomi://{"chunks":["hn1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(32),
            isStandalone: true,
            lastModifiedEpochMs: 1776000000000,
          ),
        );
        await tester.runAsync(
          () => _postMockControl(
            mockServer,
            'seed_account_notices',
            <String, Object?>{
              'notices': <Map<String, Object?>>[
                <String, Object?>{
                  'notice_id': 'ntc-\x1B[31mevil\x07-\u202Etxt\u200B',
                  'created_at_ms': 99999999999999999,
                  'kind': 'dmca_\x1B]0;pwn\x07takedown',
                  'share_id': 'sh_hostile_123',
                  'bucket': 'hostile-\u202Ebkt',
                  'reason_code': 'dmca_\u200D512c',
                  'restore_eligible_after_ms': 99999999999999999,
                  'acknowledged': false,
                },
              ],
            },
          ),
        );

        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('hostile_notices_ui'),
            session: session,
            locale: const Locale('en'),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.navExplorer).first);
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerPendingAccountNotices),
        );
        await tester.pumpAndSettleAsync();

        final dismissBtn = find.byKey(AppKeys.btnDismissPendingNoticesBanner);
        expect(dismissBtn, findsOneWidget);
        expect(tester.getSize(dismissBtn).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(dismissBtn).height, greaterThanOrEqualTo(48.0));
        await tester.tap(dismissBtn);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.bannerPendingAccountNotices), findsNothing);

        // Increasing pending count from 1 -> 2 automatically re-displays the banner.
        await tester.runAsync(
          () => _postMockControl(
            mockServer,
            'seed_account_notices',
            <String, Object?>{
              'notices': <Map<String, Object?>>[
                <String, Object?>{
                  'notice_id': 'ntc-hostile-001',
                  'created_at_ms': 99999999999999999,
                  'kind': 'dmca_\x1B]0;pwn\x07takedown',
                  'share_id': 'sh_hostile_123\u200B\u202E',
                  'bucket': 'hostile-\u202Ebkt',
                  'reason_code': 'dmca_\u200D512c',
                  'restore_eligible_after_ms': 99999999999999999,
                  'acknowledged': false,
                },
                <String, Object?>{
                  'notice_id': 'ntc-\x1B[31mevil\x07-\u202Etxt\u200B',
                  'created_at_ms': 1776000000000,
                  'kind': 'poison_id_notice',
                  'share_id': 'sh_dropped_poison_id',
                  'bucket': bucket,
                  'acknowledged': false,
                },
                <String, Object?>{
                  'notice_id': 'ntc-second-999',
                  'created_at_ms': 1776000000000,
                  'kind': 'policy_notice',
                  'bucket': bucket,
                  'acknowledged': false,
                },
              ],
            },
          ),
        );
        final refreshBtn = find.byKey(AppKeys.btnRefreshObjects);
        await tester.ensureVisible(refreshBtn);
        await tester.tap(refreshBtn);
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerPendingAccountNotices),
        );
        expect(find.byKey(AppKeys.bannerPendingAccountNotices), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnOpenAccountNoticesDialog));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogAccountNotices),
        );
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnAcknowledgeAccountNotice),
        );

        // Oversized timestamp formats safely as '-' with zero RangeError, share_id shows '/s/sh_hostile_123',
        // and poison notice_id entry is dropped fail-closed by Rust validation.
        expect(tester.takeException(), isNull);
        expect(find.textContaining('/s/sh_hostile_123'), findsOneWidget);
        expect(find.textContaining('sh_dropped_poison_id'), findsNothing);
        final allTexts = tester
            .widgetList<Text>(
              find.descendant(
                of: find.byKey(AppKeys.dialogAccountNotices),
                matching: find.byType(Text),
              ),
            )
            .map((t) => t.data ?? '')
            .join('\n');
        expect(allTexts, isNot(contains('\x1B')));
        expect(allTexts, isNot(contains('\x07')));
        expect(allTexts, isNot(contains('\u202E')));
        expect(allTexts, isNot(contains('\u200B')));
        expect(allTexts, isNot(contains('\u200D')));
        expect(allTexts, contains('- ·'));
      },
    );

    testWidgets(
      'Pre-lapsed ConnectionView surfaces 1-click rescue on 403 lapsed_natural_expiry, writes non-clobbering 0600 manifest, and mounts OOB P2P recovery',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final tmpDlDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_prelapsed_conn_'),
        );
        addTearDown(() async {
          if (tmpDlDir != null && tmpDlDir.existsSync()) {
            await tmpDlDir.delete(recursive: true);
          }
        });

        const bucket = 'prelapsed-conn-bkt';
        final existingSentinel = File(
          '${tmpDlDir!.path}/s3nomi-$bucket-rescue.s3nomi-manifest.v3',
        );
        existingSentinel.writeAsStringSync('DO_NOT_CLOBBER');

        final cfg = mockServer.config(bucket: bucket);
        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: cfg.endpoint,
            tenant: cfg.tenant,
            bucket: bucket,
            accessKey: cfg.accessKey,
            secretKey: cfg.secretKey,
            passphrase: cfg.passphrase,
          ),
        );
        session.setDownloadsDirOverride(path: tmpDlDir.path);
        addTearDown(() {
          if (!session.isDisposed) {
            session.setGatewaySessionActive(active: false);
          }
          session.dispose();
        });

        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'prelapsed/rescue.bin',
            sizeBytes: BigInt.from(512),
            dataMap: 'autonomi://{"chunks":["prelapsedchunk1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(512),
            isStandalone: true,
            lastModifiedEpochMs: 1776000000000,
          ),
          addToSession: false,
        );
        await tester.runAsync(
          () => _postMockControl(
            mockServer,
            'set_lapsed_natural_expiry',
            <String, Object?>{'enabled': true},
          ),
        );

        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('prelapsed_conn_ui'),
            session: session,
            locale: const Locale('en'),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();

        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);

        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerSubscriptionLapsedRescue),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.byKey(AppKeys.bannerSubscriptionLapsedRescue),
          findsOneWidget,
        );

        final rescueBtn = find.byKey(AppKeys.btnExportAndMountLapsedP2pRescue);
        expect(tester.getSize(rescueBtn).height, greaterThanOrEqualTo(48.0));
        await tester.ensureVisible(rescueBtn);
        await tester.tap(rescueBtn);

        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerReadOnlyOobRecovery),
        );
        await tester.pumpAndSettleAsync();

        expect(session.isOobRecoveryOnly(), isTrue);
        expect(existingSentinel.readAsStringSync(), equals('DO_NOT_CLOBBER'));
        final newRescueFile = File(
          '${tmpDlDir.path}/s3nomi-$bucket-rescue (1).s3nomi-manifest.v3',
        );
        expect(newRescueFile.existsSync(), isTrue);
        if (!Platform.isWindows) {
          expect(newRescueFile.statSync().mode & 0x1FF, equals(0x180));
        }
        expect(find.textContaining('prelapsed/'), findsWidgets);
      },
    );

    testWidgets(
      'SettingsView re-syncs BucketVersioningMode on same-session bucket switch without leaking stale bucket state',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const bucketA = 'ver-switch-a';
        const bucketB = 'ver-switch-b';
        final session = await tester.runAsync(
          () => createWarmSession(bucket: bucketA),
        );
        mockServer.seedObject(
          session!,
          ObjectMetadata(
            key: 'a.bin',
            sizeBytes: BigInt.from(16),
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(16),
            isStandalone: true,
            lastModifiedEpochMs: 1776000000000,
          ),
          bucket: bucketA,
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'b.bin',
            sizeBytes: BigInt.from(16),
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(16),
            isStandalone: true,
            lastModifiedEpochMs: 1776000000000,
          ),
          bucket: bucketB,
        );
        _postMockControlSync(
          mockServer,
          'set_bucket_versioning',
          <String, Object?>{
            'bucket': bucketA,
            'status': 'Enabled',
            'mode': 'strict',
          },
        );
        _postMockControlSync(
          mockServer,
          'set_bucket_versioning',
          <String, Object?>{
            'bucket': bucketB,
            'status': 'Suspended',
            'mode': 'economic',
          },
        );

        late StateSetter outerSetState;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: StatefulBuilder(
              builder: (ctx, setState) {
                outerSetState = setState;
                return Scaffold(body: SettingsView(session: session));
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final storageTab = find.byKey(AppKeys.settingsCategoryStorage);
        await tester.ensureVisible(storageTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(storageTab);
        await tester.pumpAndSettleAsync();

        // Wait for async _refreshGatewayTelemetry() on bucketA -> StrictS3 selected.
        for (var i = 0; i < 40; i++) {
          final strictTile = find.byKey(AppKeys.btnVersioningStrictS3);
          if (strictTile.evaluate().isNotEmpty &&
              find
                  .descendant(
                    of: strictTile,
                    matching: find.byIcon(Icons.radio_button_checked),
                  )
                  .evaluate()
                  .isNotEmpty) {
            break;
          }
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
        }
        expect(
          find.descendant(
            of: find.byKey(AppKeys.btnVersioningStrictS3),
            matching: find.byIcon(Icons.radio_button_checked),
          ),
          findsOneWidget,
        );

        // Switch session bucket to bucketB -> SettingsView must refresh to Unversioned.
        outerSetState(() {
          session.selectBucket(name: bucketB);
        });
        await tester.pumpAndSettleAsync();
        for (var i = 0; i < 40; i++) {
          final unverTile = find.byKey(AppKeys.btnVersioningUnversioned);
          if (unverTile.evaluate().isNotEmpty &&
              find
                  .descendant(
                    of: unverTile,
                    matching: find.byIcon(Icons.radio_button_checked),
                  )
                  .evaluate()
                  .isNotEmpty) {
            break;
          }
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
        }
        expect(
          find.descendant(
            of: find.byKey(AppKeys.btnVersioningUnversioned),
            matching: find.byIcon(Icons.radio_button_checked),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: find.byKey(AppKeys.btnVersioningStrictS3),
            matching: find.byIcon(Icons.radio_button_checked),
          ),
          findsNothing,
        );
      },
    );

    testWidgets(
      'Single-file, multi-file picker, drag-drop, in-process folder upload, createFolder, and deleteObject each coalesce .s3nomi-vault-epoch.v3 to exactly +1 advance',
      (tester) async {
        const coalesceBucket = 'epoch-coalesce-bkt';
        final session = (await tester.runAsync(
          () => createWarmSession(bucket: coalesceBucket),
        ))!;
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_epoch_coalesce_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        int readBucketEpochClock() {
          final raw = S3NomiSession.exportPersistedVaultEpochStateJson();
          final decoded = jsonDecode(raw) as Map<String, dynamic>;
          final clocks = (decoded['clocks'] as List<dynamic>? ?? const []);
          for (final entry in clocks) {
            if (entry is Map && entry['bucket'] == coalesceBucket) {
              return (entry['clock'] as num).toInt();
            }
          }
          return 0;
        }

        late BuildContext hostContext;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Builder(
                builder: (ctx) {
                  hostContext = ctx;
                  return const SizedBox.shrink();
                },
              ),
            ),
          ),
        );

        var currentPrefix = '';
        final subfolders = <String>[];
        final transferController = ExplorerTransferController();
        addTearDown(transferController.dispose);

        final transferHost = ExplorerTransferHost(
          getSession: () => session,
          getBucketSwitchGeneration: () => 0,
          getCurrentPrefix: () => currentPrefix,
          setCurrentPrefixRaw: (next) => currentPrefix = next,
          getSubfolders: () => subfolders,
          getFastMode: () => true,
          getSyncInProgress: () => false,
          getMaxWorkers: () => 2,
          isMounted: () => true,
          isSameBucketSession: (bkt, gen) => bkt == coalesceBucket && gen == 0,
          refreshLocalState: () {},
          loadStateFromRust: ({bool syncGateway = true}) async {},
          syncRemotePrefixIntoSession: (prefix, expectedBucket) async {},
        );
        final singleService = SingleFileTransferService(
          host: transferHost,
          controller: transferController,
          confirmForceRawCiphertext: (_, _) async => true,
        );
        final folderCoordinator = FolderUploadCoordinator(
          host: transferHost,
          controller: transferController,
          singleFileService: singleService,
        );
        final dropHandler = ExplorerDropHandler(
          getSession: () => session,
          isMounted: () => true,
          isSameBucketSession: (bkt, gen) => bkt == coalesceBucket && gen == 0,
          uploadDirectoryRecursive:
              (
                dirPath,
                baseDirName, {
                required bucket,
                required prefix,
                required syncGatewayOnComplete,
              }) => folderCoordinator.uploadFromSource(
                context: hostContext,
                source: PosixIsolateUploadSource(
                  dirPath: dirPath,
                  baseDirName: baseDirName,
                  singleFileService: singleService,
                ),
                bucket: bucket,
                prefix: prefix,
                syncGatewayOnComplete: syncGatewayOnComplete,
              ),
          uploadWebSliceEntriesRecursive:
              ({
                required picked,
                required bucket,
                required prefix,
                required emitCompletionSnackbars,
              }) => folderCoordinator.uploadFromSource(
                context: hostContext,
                source: WebSliceTreeUploadSource(picked: picked),
                bucket: bucket,
                prefix: prefix,
                syncGatewayOnComplete: false,
                emitCompletionSnackbars: emitCompletionSnackbars,
              ),
          uploadFile: (key, filePath, {required isSync, required bucket}) =>
              singleService.uploadFile(
                key,
                filePath,
                isSync: isSync,
                bucket: bucket,
                advanceVaultEpoch: false,
              ),
          uploadBytes: (key, bytes, {required isSync, required bucket}) =>
              singleService.uploadBytes(
                key,
                bytes,
                isSync: isSync,
                bucket: bucket,
                advanceVaultEpoch: false,
              ),
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
        );

        await tester.runAsync(() async {
          expect(readBucketEpochClock(), equals(0));

          // 1. Single-file uploadBytes -> clock advances 0 -> 1 (not 2).
          await singleService.uploadBytes(
            'single/one.bin',
            Uint8List.fromList(utf8.encode('single-file-payload-1')),
            isSync: false,
            bucket: coalesceBucket,
          );
          expect(readBucketEpochClock(), equals(1));

          // 2. Multi-file pickAndUploadFiles (3 files) -> clock advances 1 -> 2 (not 5).
          final pickA = File('${tempDir.path}/pick_a.bin')
            ..writeAsStringSync('pick-alpha-payload');
          final pickB = File('${tempDir.path}/pick_b.bin')
            ..writeAsStringSync('pick-bravo-payload');
          await singleService.pickAndUploadFiles(
            hostContext,
            wipeAndroidFiles: (_) async {},
            wipeIOSFiles: (_) async {},
            pickNativeFilesOverride: () async => <PickedLocalFileEntry>[
              (
                name: 'pick_a.bin',
                path: pickA.path,
                readBytes: pickA.readAsBytes,
              ),
              (
                name: 'pick_b.bin',
                path: pickB.path,
                readBytes: pickB.readAsBytes,
              ),
              (
                name: 'pick_mem.bin',
                path: null,
                readBytes: () async =>
                    Uint8List.fromList(utf8.encode('pick-charlie-inmem')),
              ),
            ],
          );
          expect(readBucketEpochClock(), equals(2));

          // 3. In-process PosixIsolateUploadSource folder upload (3 files + 1 empty subdir) -> 2 -> 3.
          final subRoot = Directory('${tempDir.path}/batch_folder')
            ..createSync();
          Directory('${subRoot.path}/empty_sub').createSync();
          for (var i = 0; i < 3; i++) {
            File('${subRoot.path}/f$i.bin').writeAsStringSync('folder-item-$i');
          }
          final folderRes = await folderCoordinator.uploadFromSource(
            context: hostContext,
            source: PosixIsolateUploadSource(
              dirPath: subRoot.path,
              baseDirName: 'batch_folder',
              singleFileService: singleService,
            ),
            bucket: coalesceBucket,
            prefix: '',
            syncGatewayOnComplete: false,
          );
          expect(folderRes.uploadedCount, equals(3));
          expect(readBucketEpochClock(), equals(3));
          expect(
            session.getObjectMetadata(
              key: 'batch_folder/empty_sub/',
              bucket: coalesceBucket,
            ),
            isNotNull,
          );

          // 4. Drag-and-drop 3 individual files via ExplorerDropHandler -> 3 -> 4.
          final dropDisk = File('${tempDir.path}/drop_disk.bin')
            ..writeAsStringSync('drop-disk-payload');
          await dropHandler.handleDropDone(
            context: hostContext,
            detail: DropDoneDetails(
              files: <DropItem>[
                DropItemFile(dropDisk.path),
                _BytesOnlyDropItem(
                  '/nonexistent/drop_b.bin',
                  'drop_b.bin',
                  Uint8List.fromList(utf8.encode('drop-bytes-b')),
                ),
                _BytesOnlyDropItem(
                  '/nonexistent/drop_c.bin',
                  'drop_c.bin',
                  Uint8List.fromList(utf8.encode('drop-bytes-c')),
                ),
              ],
              localPosition: Offset.zero,
              globalPosition: Offset.zero,
            ),
            isActive: true,
            initialBucket: coalesceBucket,
            initialBucketGen: 0,
            initialPrefix: 'dropped/',
            fastMode: true,
          );
          expect(readBucketEpochClock(), equals(4));

          // 5. createNewSyncFolder -> 4 -> 5 (not 6).
          await folderCoordinator.createNewSyncFolder(
            hostContext,
            'created_folder/',
          );
          expect(readBucketEpochClock(), equals(5));

          // 6. deleteObject -> 5 -> 6 (not 7).
          await singleService.deleteObject(
            hostContext,
            'single/one.bin',
            bucket: coalesceBucket,
          );
          expect(readBucketEpochClock(), equals(6));

          // 7. Empty-folders-only uploadFromSource (root + 2 nested empty dirs) -> 6 -> 7 (not 10).
          final emptyTree = Directory('${tempDir.path}/empty_only_tree')
            ..createSync();
          Directory('${emptyTree.path}/sub_a').createSync();
          Directory('${emptyTree.path}/sub_b').createSync();
          final emptyRes = await folderCoordinator.uploadFromSource(
            context: hostContext,
            source: PosixIsolateUploadSource(
              dirPath: emptyTree.path,
              baseDirName: 'empty_only_tree',
              singleFileService: singleService,
            ),
            bucket: coalesceBucket,
            prefix: '',
            syncGatewayOnComplete: false,
          );
          expect(emptyRes.uploadedCount, equals(3));
          expect(readBucketEpochClock(), equals(7));

          // 8. Scoped PayloadStudioController & FolderUploadCoordinator (Posix in-process + WebSliceTree)
          //    propagate CommitVerificationDisposition back to parent UI session (clearing prior stale state).
          session.recordWebCommitVerificationDisposition(
            disposition: CommitVerificationDisposition.committedUnverifiedNoUdp,
          );
          expect(
            session.latestCommitVerificationDisposition(),
            equals(CommitVerificationDisposition.committedUnverifiedNoUdp),
          );
          final studio = PayloadStudioController(
            session: session,
            bucket: coalesceBucket,
            initialPlaintext: 'studio-fast-mode-spooled-payload',
          );
          addTearDown(studio.dispose);
          await studio.generateRandomPayload();
          session.setFastMode(enabled: true);
          final studioRes = await studio.submitUpload('studio/random.bin');
          expect(studioRes, isA<PayloadStudioSubmitUploaded>());
          expect(
            session.latestCommitVerificationDisposition(),
            equals(CommitVerificationDisposition.spooledPendingCommit),
          );

          session.recordWebCommitVerificationDisposition(
            disposition: CommitVerificationDisposition.committedUnverifiedNoUdp,
          );
          final slicePayload = Uint8List.fromList(
            utf8.encode('web-slice-tree-spooled-payload'),
          );
          final webSliceRes = await folderCoordinator.uploadFromSource(
            context: hostContext,
            source: WebSliceTreeUploadSource(
              streamUploader:
                  ({
                    required session,
                    required getLength,
                    required openRead,
                    required key,
                    required isSync,
                    required bucket,
                    required shouldAbort,
                  }) => streamUploadSlicesWithOptions(
                    session: session,
                    getLength: getLength,
                    openRead: openRead,
                    key: key,
                    isSync: isSync,
                    standalone: false,
                    bucket: bucket,
                    shouldAbort: shouldAbort,
                  ),
              picked: WebPickedDirectoryForUpload(
                folderName: 'web_slice_dir',
                files: <WebUploadFileSliceSource>[
                  WebUploadFileSliceSource(
                    relPath: 'doc.bin',
                    sizeBytes: slicePayload.length,
                    getLength: () async => slicePayload.length,
                    openRead: ([start, end]) => Stream<Uint8List>.value(
                      Uint8List.sublistView(
                        slicePayload,
                        start ?? 0,
                        end ?? slicePayload.length,
                      ),
                    ),
                  ),
                ],
                emptyDirs: const <String>[],
              ),
            ),
            bucket: coalesceBucket,
            prefix: '',
            syncGatewayOnComplete: false,
          );
          expect(webSliceRes.uploadedCount, equals(1));
          expect(
            session.latestCommitVerificationDisposition(),
            equals(CommitVerificationDisposition.spooledPendingCommit),
          );

          // External worker message propagation (`externalWorker: true` poolRunner).
          session.recordWebCommitVerificationDisposition(
            disposition: CommitVerificationDisposition.committedUnverifiedNoUdp,
          );
          final extDir = Directory('${tempDir.path}/ext_worker_dir')
            ..createSync();
          File('${extDir.path}/w.bin').writeAsStringSync('ext-worker-body');
          final extRes = await folderCoordinator.uploadFromSource(
            context: hostContext,
            source: PosixIsolateUploadSource(
              dirPath: extDir.path,
              baseDirName: 'ext_worker_dir',
              singleFileService: singleService,
              customPoolRunner:
                  ({
                    required config,
                    required bucket,
                    required derivedVaultKey,
                    required filePaths,
                    required fileKeys,
                    required emptyFolderKeys,
                    required isFastMode,
                    required maxUploadWorkers,
                    required registerCancel,
                    required unregisterCancel,
                    required shouldAbort,
                    required onMessage,
                  }) async {
                    onMessage(
                      <String, dynamic>{
                        'type': 'success',
                        'key': fileKeys.first,
                        'fileName': 'w.bin',
                        'dataMap': 'spooled',
                        'sizeBytes': 15,
                        'batchOffset': 0,
                        'fileLength': 15,
                        'lastModifiedEpochMs': 1000,
                        'isStandalone': false,
                        's3NBind': null,
                        'commitDisposition': CommitVerificationDisposition
                            .spooledPendingCommit
                            .name,
                        'index': 0,
                      },
                      () {},
                      () => true,
                    );
                    onMessage(
                      <String, dynamic>{
                        'type': 'done',
                        'workerId': 0,
                        'uploadedCount': 1,
                        'errorCount': 0,
                        'totalCount': 1,
                        'cancelled': false,
                        'lastError': null,
                        'lastErrorCode': null,
                        'createdEmptyFolders': const <Object>[],
                        'commitDisposition': CommitVerificationDisposition
                            .spooledPendingCommit
                            .name,
                      },
                      () {},
                      () => true,
                    );
                    return true;
                  },
            ),
            bucket: coalesceBucket,
            prefix: '',
            syncGatewayOnComplete: false,
          );
          expect(extRes.uploadedCount, equals(1));
          expect(
            session.latestCommitVerificationDisposition(),
            equals(CommitVerificationDisposition.spooledPendingCommit),
          );
        });
        ScaffoldMessenger.of(hostContext).clearSnackBars();
        await tester.pump();
      },
    );
  });
}

class _BytesOnlyDropItem extends DropItemFile {
  final Uint8List _raw;

  _BytesOnlyDropItem(String path, String name, this._raw)
    : super.fromData(_raw, name: name, path: path);

  @override
  Future<int> length() async => _raw.length;

  @override
  Stream<Uint8List> openRead([int? start, int? end]) {
    final s = start ?? 0;
    final e = end ?? _raw.length;
    return Stream<Uint8List>.value(Uint8List.sublistView(_raw, s, e));
  }

  @override
  Future<Uint8List> readAsBytes() async => Uint8List.fromList(_raw);
}
