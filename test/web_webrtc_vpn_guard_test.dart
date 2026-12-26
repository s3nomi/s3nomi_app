@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart' show S3nomiApp;
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/oob_wasm_error_parser.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  tearDown(() {
    AppPersistenceService.debugIsWebOverride = null;
    AppPersistenceService.debugSetInstance(null);
  });

  group('Web Vault Privacy Proxy Read default and persistence', () {
    test('unset preference defaults to enabled on Web via debugIsWebOverride and disabled on Native', () async {
      AppPersistenceService.debugIsWebOverride = true;
      final webPrefs = InMemoryPreferencesBackend();
      final webService = AppPersistenceService(prefs: webPrefs);
      expect(webService.isWebEnvironment, isTrue);

      final webSession = S3NomiSession(config: mockServer.config());
      addTearDown(webSession.dispose);
      final webSnap = await webService.restorePreferencesIntoSession(
        webSession,
      );
      expect(webSnap.privacyProxyRead, isTrue);
      expect(webSession.privacyProxyRead(), isTrue);

      AppPersistenceService.debugIsWebOverride = false;
      final nativePrefs = InMemoryPreferencesBackend();
      final nativeService = AppPersistenceService(prefs: nativePrefs);
      expect(nativeService.isWebEnvironment, isFalse);

      final nativeSession = S3NomiSession(config: mockServer.config());
      addTearDown(nativeSession.dispose);
      final nativeSnap = await nativeService.restorePreferencesIntoSession(
        nativeSession,
      );
      expect(nativeSnap.privacyProxyRead, isFalse);
      expect(nativeSession.privacyProxyRead(), isFalse);
    });

    test('constructor forceWebMode takes precedence over debugIsWebOverride and applies matching default', () async {
      AppPersistenceService.debugIsWebOverride = true;
      final nativeService = AppPersistenceService(
        prefs: InMemoryPreferencesBackend(),
        forceWebMode: false,
      );
      expect(nativeService.isWebEnvironment, isFalse);

      final nativeSession = S3NomiSession(config: mockServer.config());
      addTearDown(nativeSession.dispose);
      final nativeSnap = await nativeService.restorePreferencesIntoSession(
        nativeSession,
      );
      expect(nativeSnap.privacyProxyRead, isFalse);
      expect(nativeSession.privacyProxyRead(), isFalse);

      AppPersistenceService.debugIsWebOverride = false;
      final webService = AppPersistenceService(
        prefs: InMemoryPreferencesBackend(),
        forceWebMode: true,
      );
      expect(webService.isWebEnvironment, isTrue);

      final webSession = S3NomiSession(config: mockServer.config());
      addTearDown(webSession.dispose);
      final webSnap = await webService.restorePreferencesIntoSession(
        webSession,
      );
      expect(webSnap.privacyProxyRead, isTrue);
      expect(webSession.privacyProxyRead(), isTrue);
    });

    test(
      'explicit persisted opt-out on Web and opt-in on Native survive reload',
      () async {
        final webPrefs = InMemoryPreferencesBackend();
        final webService = AppPersistenceService(
          prefs: webPrefs,
          forceWebMode: true,
        );

        final webSession1 = S3NomiSession(config: mockServer.config());
        addTearDown(webSession1.dispose);
        final webInitial = await webService.restorePreferencesIntoSession(
          webSession1,
        );
        expect(webInitial.privacyProxyRead, isTrue);

        webSession1.setPrivacyProxyRead(enabled: false);
        await webService.persistUiPreferencesFromSession(webSession1);
        expect(
          webPrefs.debugEntries[AppPersistenceService.prefKeyPrivacyProxyRead],
          isFalse,
        );

        final webSession2 = S3NomiSession(config: mockServer.config());
        addTearDown(webSession2.dispose);
        final webReloaded = await webService.restorePreferencesIntoSession(
          webSession2,
        );
        expect(webReloaded.privacyProxyRead, isFalse);
        expect(webSession2.privacyProxyRead(), isFalse);

        final nativePrefs = InMemoryPreferencesBackend();
        final nativeService = AppPersistenceService(
          prefs: nativePrefs,
          forceWebMode: false,
        );
        final nativeSession1 = S3NomiSession(config: mockServer.config());
        addTearDown(nativeSession1.dispose);
        final nativeInitial = await nativeService.restorePreferencesIntoSession(
          nativeSession1,
        );
        expect(nativeInitial.privacyProxyRead, isFalse);

        nativeSession1.setPrivacyProxyRead(enabled: true);
        await nativeService.persistUiPreferencesFromSession(nativeSession1);
        expect(
          nativePrefs.debugEntries[AppPersistenceService
              .prefKeyPrivacyProxyRead],
          isTrue,
        );

        final nativeSession2 = S3NomiSession(config: mockServer.config());
        addTearDown(nativeSession2.dispose);
        final nativeReloaded = await nativeService
            .restorePreferencesIntoSession(nativeSession2);
        expect(nativeReloaded.privacyProxyRead, isTrue);
        expect(nativeSession2.privacyProxyRead(), isTrue);
      },
    );
  });

  group('Tri-shell Privacy Proxy Read toggle parity at 375x812 @ 2.0x', () {
    testWidgets(
      'Web default enabled toggle renders >= 48dp overflow-free across Material, Cupertino, and Fluent shells and persists opt-out and opt-in',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        for (final shell in const <AppDesignSystem>[
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final prefs = InMemoryPreferencesBackend();
          final service = AppPersistenceService(
            prefs: prefs,
            forceWebMode: true,
          );
          AppPersistenceService.debugSetInstance(service);

          final session = S3NomiSession(config: mockServer.config());
          addTearDown(session.dispose);
          session.setDesignSystem(system: shell);
          final snap = await service.restorePreferencesIntoSession(session);
          expect(
            snap.privacyProxyRead,
            isTrue,
            reason:
                '${shell.name} Web session should default privacyProxyRead to true',
          );

          await tester.pumpWidget(
            MediaQuery(
              data: const MediaQueryData(
                size: Size(375, 812),
                textScaler: TextScaler.linear(2.0),
              ),
              child: S3nomiApp(
                key: UniqueKey(),
                session: session,
                locale: const Locale('en'),
              ),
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

          expect(
            toggleFinder,
            findsOneWidget,
            reason: '${shell.name} must render Privacy Proxy Read toggle',
          );
          expect(
            tester.getSize(toggleFinder).height,
            greaterThanOrEqualTo(48.0),
            reason: '${shell.name} toggle hit area must be >= 48dp',
          );
          expect(
            find.byKey(AppKeys.badgePrivacyProxyReadActive),
            findsOneWidget,
            reason:
                '${shell.name} must show active privacy badge by default on Web',
          );
          expect(
            tester.takeException(),
            isNull,
            reason:
                '${shell.name} must not overflow at 375x812 @ 2.0x text scale',
          );

          final switchControl = find.descendant(
            of: toggleFinder,
            matching: find.byType(Switch),
          );
          await tester.ensureVisible(switchControl);
          await tester.pumpAndSettleAsync();
          await tester.tap(switchControl);
          await tester.pumpAndSettleAsync();
          expect(session.privacyProxyRead(), isFalse);
          expect(
            prefs.debugEntries[AppPersistenceService.prefKeyPrivacyProxyRead],
            isFalse,
          );
          expect(find.byKey(AppKeys.badgePrivacyProxyReadActive), findsNothing);

          await tester.ensureVisible(switchControl);
          await tester.pumpAndSettleAsync();
          await tester.tap(switchControl);
          await tester.pumpAndSettleAsync();
          expect(session.privacyProxyRead(), isTrue);
          expect(
            prefs.debugEntries[AppPersistenceService.prefKeyPrivacyProxyRead],
            isTrue,
          );
          expect(
            find.byKey(AppKeys.badgePrivacyProxyReadActive),
            findsOneWidget,
          );
          expect(
            tester.takeException(),
            isNull,
            reason:
                '${shell.name} toggle transitions must stay overflow-free at 375x812 @ 2.0x',
          );

          await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.closeSettingsButton));
          await tester.pumpAndSettleAsync();
        }
      },
    );
  });

  group('Standalone public share direct-UDP consent gate and bundle hygiene', () {
    test('web/share.html and web/share.js stay under 18 KiB with accessible direct-UDP gate and 6-locale slot parity', () {
      final htmlFile = File('web/share.html');
      final jsFile = File('web/share.js');
      final htmlBytes = htmlFile.lengthSync();
      final jsBytes = jsFile.lengthSync();
      expect(
        htmlBytes + jsBytes,
        lessThan(18432),
        reason:
            'web/share.html ($htmlBytes B) + web/share.js ($jsBytes B) must stay strictly < 18,432 B',
      );

      final html = htmlFile.readAsStringSync();
      final js = jsFile.readAsStringSync();

      expect(
        html,
        contains(
          '<label class="c w ck" id=ul for=uc><input type=checkbox id=uc aria-required=true aria-describedby=opsec-body><span id=ut></span></label>',
        ),
      );
      expect(html, contains('min-height:48px'));
      expect(html, isNot(contains('innerHTML')));
      expect(js, isNot(contains('innerHTML')));

      final gateIdx = js.indexOf(
        "if(!\$('uc').checked){\$('uc').focus();return sh(0,'ready',14,43,'w',h?1:0);}",
      );
      final initOobIdx = js.indexOf(
        "await initOob('/pkg-oob/s3nomi_oob_wasm_bg.wasm')",
      );
      final probeIdx = js.indexOf(
        'probeShareWebrtcReachability(ab.signal,null)',
      );
      final getIdx = js.indexOf("fetch(su,fO('GET'))");
      expect(gateIdx, isNonNegative);
      expect(initOobIdx, greaterThan(gateIdx));
      expect(probeIdx, greaterThan(initOobIdx));
      expect(getIdx, greaterThan(probeIdx));

      final slotCounts = <String, int>{};
      for (final locale in const <String>['en', 'es', 'ar', 'zh', 'ru', 'hi']) {
        final match = RegExp(
          "^$locale:'(.*)',\$",
          multiLine: true,
        ).firstMatch(js);
        expect(
          match,
          isNotNull,
          reason: 'Missing locale row for $locale in web/share.js',
        );
        final slots = match!.group(1)!.split('|');
        expect(slots.every((s) => s.trim().isNotEmpty), isTrue);
        expect(slots[12], contains('VPN'));
        expect(slots[12], contains('Tor'));
        expect(slots[43], contains('WebRTC'));
        expect(slots[43], contains('UDP'));
        expect(slots[43], contains('App/CLI'));
        slotCounts[locale] = slots.length;
      }
      expect(slotCounts['en'], equals(44));
      for (final locale in const <String>['es', 'ar', 'zh', 'ru', 'hi']) {
        expect(slotCounts[locale], equals(slotCounts['en']));
      }
    });

    test('web/share.js keeps WebRTC SDP/ICE guard disabled until consent and updates UI strings on language change', () {
      final js = File('web/share.js').readAsStringSync();
      expect(js, contains('let wr0=0'));
      expect(js, contains('if(!wr0)throw new Error'));
      expect(js, contains('const by=()=>{wr0=0;'));
      expect(js, contains('const cR=()=>{wr0=0;'));
      expect(js, contains('UB.test(s)){wr0=0;'));
      expect(js, contains("if(!\$('uc').checked)wr0=0;"));
      expect(js, contains('if(h)wr0=1;await streamSharedObject('));
      expect(js, contains('ok1?37:36'));
      expect(js, contains("tx('ut',t[43])"));
      expect(js, contains("hd('ul',!!h)"));
      expect(js, contains("on('uc','change'"));
    });
  });

  group('OOB WASM error parser classifies WebRTC UDP policy and zero-candidate failures', () {
    test('decodeOobWasmException maps disable_non_proxied_udp and zero-candidate rejections to outOfBandUdpBlocked', () {
      for (final raw in const <String>[
        'zero local ICE candidates gathered (disable_non_proxied_udp or non-proxied UDP blocked)',
        'Error: WebRTC policy error disable_non_proxied_udp',
        'no local ICE candidates returned after gathering completed',
        'ICE candidate gathering blocked by browser extension',
        'non-proxied UDP is blocked',
      ]) {
        final decoded = OobWasmInteropCodec.decodeOobWasmException(
          rawMessage: raw,
        );
        expect(
          decoded,
          isA<S3nomiError>(),
          reason: 'Expected S3nomiError for $raw',
        );
        expect(
          (decoded as S3nomiError).code,
          equals(S3nomiErrorCode.outOfBandUdpBlocked),
          reason: 'Expected outOfBandUdpBlocked for $raw',
        );
      }

      final nonPolicy = OobWasmInteropCodec.decodeOobWasmException(
        rawMessage: 'unexpected protocol frame truncation',
      );
      expect(nonPolicy, isA<S3nomiError>());
      expect(
        (nonPolicy as S3nomiError).code,
        equals(S3nomiErrorCode.outOfBandP2PFailed),
      );
    });

    test('privacyProxyWebrtcGuardError fails closed with outOfBandUdpBlocked only when active', () {
      expect(
        OobWasmInteropCodec.privacyProxyWebrtcGuardError(
          privacyProxyActive: false,
        ),
        isNull,
      );
      final blocked = OobWasmInteropCodec.privacyProxyWebrtcGuardError(
        privacyProxyActive: true,
      );
      expect(blocked, isNotNull);
      expect(blocked!.code, equals(S3nomiErrorCode.outOfBandUdpBlocked));
      expect(blocked.message, contains('Privacy Proxy Read'));
    });
  });

  group('Privacy Proxy Read toggle subtitle reflects platform defaults across all 6 locales', () {
    test('ARB catalogs no longer claim unconditional Default OFF', () {
      const expectedPhrases = <String, String>{
        'en': 'Default ON in Web Vault, OFF on Desktop & Mobile',
        'es': 'Activado por defecto en Web Vault',
        'ar': 'مفعّل افتراضياً في خزنة الويب',
        'zh': 'Web Vault 中默认开启',
        'ru': 'По умолчанию ВКЛ в Web Vault',
        'hi': 'Web Vault में डिफ़ॉल्ट रूप से चालू',
      };
      for (final entry in expectedPhrases.entries) {
        final arb = File('lib/src/l10n/app_${entry.key}.arb')
            .readAsStringSync();
        final line = arb
            .split('\n')
            .firstWhere((l) => l.contains('"privacyProxyReadToggleSubtitle":'));
        expect(
          line,
          contains(entry.value),
          reason: 'app_${entry.key}.arb must document Web Vault default ON',
        );
        expect(line, isNot(contains('Default OFF (')));
      }
    });
  });

  group('Web OOB WebRTC client suppresses unsolicited probes when privacy proxy is active', () {
    test('web_oob_webrtc_client requires privacyProxyActive and short-circuits before loading WASM', () {
      final src = File('lib/src/utils/web/web_oob_webrtc_client.dart')
          .readAsStringSync();
      final verifyFnStart = src.indexOf(
        'Future<CommitVerificationDisposition> verifyCommittedDatamapSpotCheck(',
      );
      expect(verifyFnStart, isNonNegative);
      final verifyBody = src.substring(verifyFnStart);
      final verifyGuardIdx = verifyBody.indexOf('if (privacyProxyActive)');
      final verifyLoadIdx = verifyBody.indexOf('await _ensureLoaded()');
      expect(verifyGuardIdx, isNonNegative);
      expect(verifyLoadIdx, greaterThan(verifyGuardIdx));

      final openFnStart = src.indexOf(
        'Future<WebOobRangeReader> openRangeReader(',
      );
      expect(openFnStart, isNonNegative);
      final openBody = src.substring(openFnStart);
      expect(openBody, contains('required bool privacyProxyActive'));
      final openGuardIdx = openBody.indexOf('if (privacyProxyActive)');
      final openLoadIdx = openBody.indexOf('await _ensureLoaded()');
      expect(openGuardIdx, isNonNegative);
      expect(openLoadIdx, greaterThan(openGuardIdx));
    });

    test('WebOobPreparedDownload.tryOpen re-checks privacyProxyRead after await and passes it to openRangeReader', () {
      final pumpSrc = File('lib/src/utils/web/web_oob_stream_pump.dart')
          .readAsStringSync();
      final tryOpenIdx = pumpSrc.indexOf(
        'static Future<WebOobPreparedDownload?> tryOpen(',
      );
      expect(tryOpenIdx, isNonNegative);
      final tryOpenBody = pumpSrc.substring(tryOpenIdx);
      final resolveIdx = tryOpenBody.indexOf(
        'await session.resolveWebObjectReadPlan(',
      );
      final recheckIdx = tryOpenBody.indexOf('if (session.privacyProxyRead())');
      final openIdx = tryOpenBody.indexOf(
        'WebOobWebrtcClient.openRangeReader(',
      );
      expect(resolveIdx, isNonNegative);
      expect(recheckIdx, greaterThan(resolveIdx));
      expect(openIdx, greaterThan(recheckIdx));
      expect(
        tryOpenBody.substring(openIdx, openIdx + 400),
        contains('privacyProxyActive: session.privacyProxyRead()'),
      );
      expect(
        tryOpenBody.substring(recheckIdx, openIdx),
        contains('privacyProxyWebrtcGuardError('),
      );
    });
  });
}
