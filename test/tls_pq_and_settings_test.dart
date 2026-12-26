@Timeout(Duration(minutes: 2))
library;

import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart' show S3nomiApp;
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';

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

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('37.1 Post-Quantum TLS Downgrade Error Formatting & Persistence', () {
    test('S3nomiErrorFormatter classifies, unwraps, and localizes tlsPostQuantumDowngraded across all 6 locales', () {
      final locales = <String, AppLocalizations>{
        'en': AppLocalizationsEn(),
        'es': AppLocalizationsEs(),
        'ar': AppLocalizationsAr(),
        'zh': AppLocalizationsZh(),
        'ru': AppLocalizationsRu(),
        'hi': AppLocalizationsHi(),
      };

      const directErr = S3nomiError(
        code: S3nomiErrorCode.tlsPostQuantumDowngraded,
        message: 'PeerIncompatible(NoKxGroupsInCommon)',
      );
      expect(
        S3nomiErrorFormatter.isTlsPostQuantumDowngraded(directErr),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isTlsPostQuantumDowngraded(
          S3nomiErrorCode.tlsPostQuantumDowngraded,
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.isTlsPostQuantumDowngraded(
          'AnyhowException([s3nomi:tlsPostQuantumDowngraded] InvalidCertificate(UnknownIssuer))',
        ),
        isTrue,
      );
      expect(
        S3nomiErrorFormatter.tryParseCodeName('tlsPostQuantumDowngraded'),
        equals(S3nomiErrorCode.tlsPostQuantumDowngraded),
      );

      // Decoy strings under another S3nomiErrorCode must NOT match predicate.
      const decoy = S3nomiError(
        code: S3nomiErrorCode.internal,
        message: 'tlsPostQuantumDowngraded X25519MLKEM768',
      );
      expect(S3nomiErrorFormatter.isTlsPostQuantumDowngraded(decoy), isFalse);

      for (final entry in locales.entries) {
        final lang = entry.key;
        final l10n = entry.value;

        final summary = S3nomiErrorFormatter.localizedSummary(
          S3nomiErrorCode.tlsPostQuantumDowngraded,
          l10n,
        );
        expect(summary, contains('X25519MLKEM768'), reason: lang);

        const emptyErr = S3nomiError(
          code: S3nomiErrorCode.tlsPostQuantumDowngraded,
          message: '',
        );
        expect(
          S3nomiErrorFormatter.format(emptyErr, l10n),
          equals(summary),
          reason: lang,
        );

        final formatted = S3nomiErrorFormatter.format(directErr, l10n);
        expect(
          formatted,
          equals(
            l10n.errorTlsPostQuantumDowngraded(
              'PeerIncompatible(NoKxGroupsInCommon)',
            ),
          ),
          reason: lang,
        );
        expect(formatted, isNot(contains('AnyhowException')), reason: lang);

        final streamFormatted = S3nomiErrorFormatter.format(
          'AnyhowException([s3nomi:tlsPostQuantumDowngraded] AlertReceived(HandshakeFailure))',
          l10n,
        );
        expect(
          streamFormatted,
          equals(
            l10n.errorTlsPostQuantumDowngraded(
              'AlertReceived(HandshakeFailure)',
            ),
          ),
          reason: lang,
        );
      }
    });

    test('AppPersistenceService persists and restores allowEnterpriseOsRoots (default false -> true -> false)', () async {
      final prefs = InMemoryPreferencesBackend();
      final service = AppPersistenceService(prefs: prefs, forceWebMode: true);

      final session1 = S3NomiSession(config: mockServer.config());
      addTearDown(() {
        if (!session1.isDisposed) {
          session1.setAllowEnterpriseOsRoots(allow: false);
        }
        session1.dispose();
      });

      final defaultSnap = await service.restorePreferencesIntoSession(session1);
      expect(defaultSnap.allowEnterpriseOsRoots, isFalse);
      expect(session1.allowEnterpriseOsRoots(), isFalse);

      session1.setAllowEnterpriseOsRoots(allow: true);
      await service.persistUiPreferencesFromSession(session1);
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyAllowEnterpriseOsRoots],
        isTrue,
      );
      expect(
        AppPersistenceService.prefKeyAllowEnterpriseOsRoots,
        equals('s3nomi.ui.allow_enterprise_os_roots'),
      );

      final session2 = S3NomiSession(config: mockServer.config());
      addTearDown(() {
        if (!session2.isDisposed) {
          session2.setAllowEnterpriseOsRoots(allow: false);
        }
        session2.dispose();
      });
      final restoredTrueSnap = await service.restorePreferencesIntoSession(
        session2,
      );
      expect(restoredTrueSnap.allowEnterpriseOsRoots, isTrue);
      expect(session2.allowEnterpriseOsRoots(), isTrue);

      session2.setAllowEnterpriseOsRoots(allow: false);
      await service.persistUiPreferencesFromSession(session2);
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyAllowEnterpriseOsRoots],
        isFalse,
      );

      final session3 = S3NomiSession(config: mockServer.config());
      addTearDown(session3.dispose);
      final restoredFalseSnap = await service.restorePreferencesIntoSession(
        session3,
      );
      expect(restoredFalseSnap.allowEnterpriseOsRoots, isFalse);
      expect(session3.allowEnterpriseOsRoots(), isFalse);

      // Concurrent dispose while persistUiPreferencesFromSession Future is in flight
      // must not dereference disposed RustOpaqueInterface across await boundaries.
      final disposableSession = S3NomiSession(config: mockServer.config());
      disposableSession.setAllowEnterpriseOsRoots(allow: true);
      final inFlightPersist = service.persistUiPreferencesFromSession(
        disposableSession,
      );
      disposableSession.dispose();
      await inFlightPersist;
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyAllowEnterpriseOsRoots],
        isTrue,
      );
      // Reset global atomic flag back to false and verify no-op on already-disposed session
      session3.setAllowEnterpriseOsRoots(allow: false);
      await service.persistUiPreferencesFromSession(disposableSession);
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyAllowEnterpriseOsRoots],
        isTrue,
      );
    });
  });

  group('37.1 Settings Enterprise OS Roots Toggle & WCAG AAA Warning Banner', () {
    testWidgets(
      'Material, Cupertino, and Fluent shells toggle enterprise OS roots with >= 48dp target, persistent WCAG AAA (>= 7.0:1) warning badge in Light & Dark modes, and announcements',
      (WidgetTester tester) async {
        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(prefs: prefs, forceWebMode: true);
        AppPersistenceService.debugSetInstance(service);
        addTearDown(() {
          AppPersistenceService.debugSetInstance(null);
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
            session.setAllowEnterpriseOsRoots(allow: false);
            addTearDown(() {
              if (!session.isDisposed) {
                session.setAllowEnterpriseOsRoots(allow: false);
              }
              session.dispose();
            });

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('pq_shell_${shell.name}_${themeMode.name}'),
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
              AppKeys.settingsAllowEnterpriseOsRootsToggle,
            );
            await tester.ensureVisible(toggleFinder);
            await tester.pumpAndSettleAsync();

            expect(toggleFinder, findsOneWidget);
            expect(
              tester.getSize(toggleFinder).height,
              greaterThanOrEqualTo(48.0),
              reason: '${shell.name} ${themeMode.name} toggle height < 48dp',
            );
            expect(find.text(en.enterpriseOsRootsSectionTitle), findsOneWidget);
            expect(
              find.byKey(AppKeys.badgeTlsInspectionActiveWarning),
              findsNothing,
            );
            expect(
              find.byKey(AppKeys.bannerShellTlsInspectionActive),
              findsNothing,
            );

            // Toggle ON
            await tester.tap(toggleFinder);
            await tester.pumpAndSettleAsync();

            expect(session.allowEnterpriseOsRoots(), isTrue);
            expect(
              prefs.debugEntries[AppPersistenceService
                  .prefKeyAllowEnterpriseOsRoots],
              isTrue,
            );
            expect(
              announcements,
              contains(en.enterpriseOsRootsEnabledAnnouncement),
            );

            final badgeFinder = find.byKey(
              AppKeys.badgeTlsInspectionActiveWarning,
            );
            final shellBannerFinder = find.byKey(
              AppKeys.bannerShellTlsInspectionActive,
            );
            await tester.ensureVisible(badgeFinder);
            await tester.pumpAndSettleAsync();
            expect(badgeFinder, findsOneWidget);
            expect(shellBannerFinder, findsOneWidget);
            expect(
              find.descendant(
                of: badgeFinder,
                matching: find.text(en.tlsInspectionActiveWarningBadge),
              ),
              findsOneWidget,
            );
            expect(
              find.descendant(
                of: shellBannerFinder,
                matching: find.text(en.tlsInspectionActiveWarningBadge),
              ),
              findsOneWidget,
            );

            // Verify WCAG 2.1 AAA contrast >= 7.0:1 on BOTH Settings badge and persistent Shell banner
            for (final targetFinder in [badgeFinder, shellBannerFinder]) {
              final container = tester.widget<Container>(targetFinder);
              final deco = container.decoration! as BoxDecoration;
              final bgColor = deco.color!;
              expect(
                bgColor,
                equals(
                  themeMode == AppThemeMode.dark
                      ? const Color(0xFF271A06)
                      : const Color(0xFFFFFBEB),
                ),
                reason:
                    '${shell.name} ${themeMode.name} badge/banner must use brightness-matched high-contrast surface',
              );
              final textWidget = tester.widget<Text>(
                find.descendant(
                  of: targetFinder,
                  matching: find.text(en.tlsInspectionActiveWarningBadge),
                ),
              );
              final iconWidget = tester.widget<Icon>(
                find.descendant(of: targetFinder, matching: find.byType(Icon)),
              );
              final textContrast = _contrastRatio(
                textWidget.style!.color!,
                bgColor,
              );
              final iconContrast = _contrastRatio(iconWidget.color!, bgColor);
              expect(
                textContrast,
                greaterThanOrEqualTo(7.0),
                reason:
                    '${shell.name} ${themeMode.name} warning text contrast $textContrast < 7.0',
              );
              expect(
                iconContrast,
                greaterThanOrEqualTo(7.0),
                reason:
                    '${shell.name} ${themeMode.name} warning icon contrast $iconContrast < 7.0',
              );
            }

            // Close Settings while still enabled -> persistent shell-wide banner remains visible!
            await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
            await tester.tap(find.byKey(AppKeys.closeSettingsButton));
            await tester.pumpAndSettleAsync();
            expect(badgeFinder, findsNothing);
            expect(shellBannerFinder, findsOneWidget);

            // Re-open Settings and toggle OFF -> restores strict WebPKI PQ transport & removes both
            await tester.tap(find.byKey(AppKeys.openSettingsButton));
            await tester.pumpAndSettleAsync();
            await tester.ensureVisible(securityTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(securityTab);
            await tester.pumpAndSettleAsync();
            await tester.ensureVisible(toggleFinder);
            await tester.pumpAndSettleAsync();
            await tester.tap(toggleFinder);
            await tester.pumpAndSettleAsync();

            expect(session.allowEnterpriseOsRoots(), isFalse);
            expect(
              prefs.debugEntries[AppPersistenceService
                  .prefKeyAllowEnterpriseOsRoots],
              isFalse,
            );
            expect(
              announcements,
              contains(en.enterpriseOsRootsDisabledAnnouncement),
            );
            expect(badgeFinder, findsNothing);
            expect(shellBannerFinder, findsNothing);

            // Close settings dialog cleanly
            await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
            await tester.tap(find.byKey(AppKeys.closeSettingsButton));
            await tester.pumpAndSettleAsync();
          }
        }

        // Cold startup restore without opening Settings surfaces persistent shell banner across all 3 shells
        await prefs.setBool(
          AppPersistenceService.prefKeyAllowEnterpriseOsRoots,
          true,
        );
        for (final shell in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final restoredSession = S3NomiSession(config: mockServer.config());
          await service.restorePreferencesIntoSession(restoredSession);
          restoredSession.setDesignSystem(system: shell);
          addTearDown(() {
            if (!restoredSession.isDisposed) {
              restoredSession.setAllowEnterpriseOsRoots(allow: false);
            }
            restoredSession.dispose();
          });

          await tester.pumpWidget(
            S3nomiApp(
              key: ValueKey('cold_restore_${shell.name}'),
              session: restoredSession,
              locale: const Locale('en'),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.bannerShellTlsInspectionActive),
            findsOneWidget,
            reason:
                '${shell.name} cold startup with allowEnterpriseOsRoots=true must render persistent shell warning banner',
          );
        }
      },
    );

    testWidgets(
      'Real tri-shell persistent banner and narrow showAdaptiveSettingsSheet pass 375dp @ 2.0x textScale across all 6 locales (en, es, ar RTL, zh, ru, hi) with zero overflow',
      (WidgetTester tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        addTearDown(() {
          tester.platformDispatcher.clearTextScaleFactorTestValue();
        });

        for (final locale in const [
          Locale('en'),
          Locale('es'),
          Locale('ar'),
          Locale('zh'),
          Locale('ru'),
          Locale('hi'),
        ]) {
          final l10n = lookupAppLocalizations(locale);
          final expectedDir = locale.languageCode == 'ar'
              ? TextDirection.rtl
              : TextDirection.ltr;

          for (final shell in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            final session = S3NomiSession(config: mockServer.config());
            session.setDesignSystem(system: shell);
            session.setAllowEnterpriseOsRoots(allow: true);
            addTearDown(() {
              if (!session.isDisposed) {
                session.setAllowEnterpriseOsRoots(allow: false);
              }
              session.dispose();
            });

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('narrow6_${locale.languageCode}_${shell.name}'),
                session: session,
                locale: locale,
              ),
            );
            await tester.pumpAndSettleAsync();

            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Shell chrome/persistent banner overflowed at 375dp / 2.0x in ${locale.languageCode} (${shell.name})',
            );

            final shellBannerFinder = find.byKey(
              AppKeys.bannerShellTlsInspectionActive,
            );
            expect(shellBannerFinder, findsOneWidget);
            expect(
              find.descendant(
                of: shellBannerFinder,
                matching: find.text(l10n.tlsInspectionActiveWarningBadge),
              ),
              findsOneWidget,
            );
            expect(
              Directionality.of(tester.element(shellBannerFinder)),
              equals(expectedDir),
            );

            // Open narrow-viewport adaptive Settings modal (Material dialog / showCupertinoModalPopup / fluent.showDialog)
            await tester.tap(find.byKey(AppKeys.openSettingsButton));
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Opening showAdaptiveSettingsSheet overflowed at 375dp / 2.0x in ${locale.languageCode} (${shell.name})',
            );

            final securityTab = find.byKey(AppKeys.settingsCategorySecurity);
            await tester.ensureVisible(securityTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(securityTab);
            await tester.pumpAndSettleAsync();

            final badgeFinder = find.byKey(
              AppKeys.badgeTlsInspectionActiveWarning,
            );
            await tester.ensureVisible(badgeFinder);
            await tester.pumpAndSettleAsync();
            expect(badgeFinder, findsOneWidget);
            expect(
              find.descendant(
                of: badgeFinder,
                matching: find.text(l10n.tlsInspectionActiveWarningBadge),
              ),
              findsOneWidget,
            );
            expect(
              Directionality.of(tester.element(badgeFinder)),
              equals(expectedDir),
            );
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Scrolling to TLS warning badge in adaptive modal overflowed in ${locale.languageCode} (${shell.name})',
            );

            await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
            await tester.tap(find.byKey(AppKeys.closeSettingsButton));
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Closing adaptive Settings modal overflowed in ${locale.languageCode} (${shell.name})',
            );
          }
        }
      },
    );

    testWidgets(
      'SettingsView organizes settings by category with >= 48dp chips, isolated category content, and zero overflow at 375dp / 2.0x',
      (tester) async {
        tester.view.physicalSize = const Size(375, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(() => session.dispose());

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            builder: (context, child) => MediaQuery(
              data: MediaQuery.of(context)
                  .copyWith(textScaler: const TextScaler.linear(2.0)),
              child: child!,
            ),
            home: Scaffold(body: SettingsView(session: session)),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);

        final categoryKeys = [
          AppKeys.settingsCategoryAppearance,
          AppKeys.settingsCategoryStorage,
          AppKeys.settingsCategorySecurity,
          AppKeys.settingsCategoryRecovery,
          AppKeys.settingsCategoryDiagnostics,
        ];
        for (final key in categoryKeys) {
          final finder = find.byKey(key);
          expect(finder, findsOneWidget);
          expect(tester.getSize(finder).height, greaterThanOrEqualTo(48.0));
        }

        // Default category is Appearance: storage/security/recovery/diagnostics widgets are not shown.
        expect(find.byKey(AppKeys.themeModeDark), findsOneWidget);
        expect(find.byKey(AppKeys.settingsFastModeToggle), findsNothing);
        expect(
          find.byKey(AppKeys.settingsAllowEnterpriseOsRootsToggle),
          findsNothing,
        );
        expect(find.byKey(AppKeys.cardDiagnosticLogs), findsNothing);

        // Switch to Storage
        await tester.ensureVisible(find.byKey(AppKeys.settingsCategoryStorage));
        await tester.tap(find.byKey(AppKeys.settingsCategoryStorage));
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.cardStorageQuota), findsOneWidget);
        expect(find.byKey(AppKeys.settingsFastModeToggle), findsOneWidget);
        expect(find.byKey(AppKeys.themeModeDark), findsNothing);

        // Switch to Security
        await tester.ensureVisible(
          find.byKey(AppKeys.settingsCategorySecurity),
        );
        await tester.tap(find.byKey(AppKeys.settingsCategorySecurity));
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        expect(
          find.byKey(AppKeys.settingsAllowEnterpriseOsRootsToggle),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.settingsFastModeToggle), findsNothing);

        // Switch to Recovery
        await tester.ensureVisible(
          find.byKey(AppKeys.settingsCategoryRecovery),
        );
        await tester.tap(find.byKey(AppKeys.settingsCategoryRecovery));
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.cardSettingsFamilySafetyNet), findsOneWidget);
        expect(
          find.byKey(AppKeys.settingsAllowEnterpriseOsRootsToggle),
          findsNothing,
        );

        // Switch to Diagnostics
        await tester.ensureVisible(
          find.byKey(AppKeys.settingsCategoryDiagnostics),
        );
        await tester.tap(find.byKey(AppKeys.settingsCategoryDiagnostics));
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.cardDiagnosticLogs), findsOneWidget);
        expect(find.byKey(AppKeys.cardSettingsFamilySafetyNet), findsNothing);
      },
    );
  });

  group('Appearance language ordering and compact theme brightness buttons', () {
    testWidgets(
      'lays out brightness mode buttons horizontally at compact intrinsic widths, switches modes on tap, and keeps >= 48dp tap targets on desktop and mobile widths',
      (WidgetTester tester) async {
        for (final width in const [800.0, 375.0]) {
          tester.view.physicalSize = Size(width, 900);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          final selectedModes = <AppThemeMode>[];
          var currentMode = AppThemeMode.system;

          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('appearance_layout_$width'),
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              locale: const Locale('en'),
              home: Scaffold(
                body: StatefulBuilder(
                  builder: (context, setState) {
                    return SingleChildScrollView(
                      child: SettingsAppearanceSection(
                        currentThemeMode: currentMode,
                        currentColorPreset: AppColorPreset.oceanBlue,
                        currentLayoutPref: AppScreenLayoutPreference.auto,
                        currentDesignSystem: AppDesignSystem.auto,
                        onThemeModeSelected: (mode) {
                          selectedModes.add(mode);
                          setState(() => currentMode = mode);
                        },
                        onColorPresetSelected: (_) {},
                        onLayoutPrefSelected: (_) {},
                        onDesignSystemSelected: (_) {},
                        onLanguageSelected: (_) {},
                      ),
                    );
                  },
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull, reason: 'width=$width');

          final languageFinder = find.byKey(AppKeys.languagePrefSystem);
          final systemFinder = find.byKey(AppKeys.themeModeSystem);
          final lightFinder = find.byKey(AppKeys.themeModeLight);
          final darkFinder = find.byKey(AppKeys.themeModeDark);

          expect(languageFinder, findsOneWidget);
          expect(systemFinder, findsOneWidget);
          expect(lightFinder, findsOneWidget);
          expect(darkFinder, findsOneWidget);

          final languageRect = tester.getRect(languageFinder);
          final systemRect = tester.getRect(systemFinder);
          final lightRect = tester.getRect(lightFinder);
          final darkRect = tester.getRect(darkFinder);

          // Language section must render above Theme Brightness Mode.
          expect(
            languageRect.top,
            lessThan(systemRect.top),
            reason: 'width=$width',
          );

          // Brightness buttons must use a Wrap containing compact inline Rows.
          expect(
            find.ancestor(of: systemFinder, matching: find.byType(Wrap)),
            findsOneWidget,
            reason: 'width=$width',
          );
          for (final finder in [systemFinder, lightFinder, darkFinder]) {
            final row = tester.widget<Row>(
              find.descendant(of: finder, matching: find.byType(Row)),
            );
            expect(
              row.mainAxisSize,
              equals(MainAxisSize.min),
              reason: 'width=$width',
            );
            expect(
              find.descendant(of: finder, matching: find.byType(Column)),
              findsNothing,
              reason: 'width=$width',
            );
          }

          // Tap targets must stay >= 48x48 dp.
          for (final rect in [systemRect, lightRect, darkRect]) {
            expect(rect.width, greaterThanOrEqualTo(48.0), reason: 'w=$width');
            expect(rect.height, greaterThanOrEqualTo(48.0), reason: 'w=$width');
          }

          // Buttons must stay compact and content-sized rather than stretched.
          expect(
            systemRect.width,
            lessThan(220.0),
            reason: 'System button should shrink to its content (width=$width)',
          );
          expect(
            lightRect.width,
            lessThan(220.0),
            reason: 'Light button should shrink to its content (width=$width)',
          );
          expect(
            darkRect.width,
            lessThan(220.0),
            reason: 'Dark button should shrink to its content (width=$width)',
          );
          expect(
            systemRect.width,
            greaterThan(darkRect.width),
            reason:
                'Longer System label should be wider than Dark label (width=$width)',
          );

          // Horizontal main-axis ordering.
          expect(
            lightRect.top,
            equals(systemRect.top),
            reason: 'System and Light must share the same row (width=$width)',
          );
          expect(
            systemRect.right,
            lessThanOrEqualTo(lightRect.left),
            reason: 'width=$width',
          );
          if (width >= 800.0) {
            // At desktop width all three buttons fit on one row even under
            // wide monospace test font metrics (proportional fonts also fit
            // all three on one row at 375 dp).
            expect(darkRect.top, equals(systemRect.top));
            expect(lightRect.right, lessThanOrEqualTo(darkRect.left));
            expect(
              systemRect.width + 8.0 + lightRect.width + 8.0 + darkRect.width,
              lessThan(width),
            );
          }

          // Verify tapping each mode updates selection callback.
          await tester.ensureVisible(lightFinder);
          await tester.tap(lightFinder);
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(darkFinder);
          await tester.tap(darkFinder);
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(systemFinder);
          await tester.tap(systemFinder);
          await tester.pumpAndSettleAsync();

          expect(
            selectedModes,
            equals(const [
              AppThemeMode.light,
              AppThemeMode.dark,
              AppThemeMode.system,
            ]),
            reason: 'width=$width',
          );
        }
      },
    );

    testWidgets(
      'renders language above brightness buttons with zero overflow across all locales at 375dp and 2.0x text scale',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(375, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        for (final locale in const [
          Locale('en'),
          Locale('es'),
          Locale('ar'),
          Locale('zh'),
          Locale('ru'),
          Locale('hi'),
        ]) {
          AppThemeMode? tappedMode;
          final expectedDir = locale.languageCode == 'ar'
              ? TextDirection.rtl
              : TextDirection.ltr;

          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('appearance_locale_${locale.languageCode}'),
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              locale: locale,
              builder: (context, child) => MediaQuery(
                data: MediaQuery.of(context)
                    .copyWith(textScaler: const TextScaler.linear(2.0)),
                child: child!,
              ),
              home: Scaffold(
                body: SingleChildScrollView(
                  child: SettingsAppearanceSection(
                    currentThemeMode: AppThemeMode.system,
                    currentColorPreset: AppColorPreset.oceanBlue,
                    currentLayoutPref: AppScreenLayoutPreference.auto,
                    currentDesignSystem: AppDesignSystem.auto,
                    onThemeModeSelected: (mode) => tappedMode = mode,
                    onColorPresetSelected: (_) {},
                    onLayoutPrefSelected: (_) {},
                    onDesignSystemSelected: (_) {},
                    onLanguageSelected: (_) {},
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason: 'overflow in locale=${locale.languageCode}',
          );

          final languageFinder = find.byKey(AppKeys.languagePrefSystem);
          final systemFinder = find.byKey(AppKeys.themeModeSystem);
          final lightFinder = find.byKey(AppKeys.themeModeLight);
          final darkFinder = find.byKey(AppKeys.themeModeDark);

          expect(
            tester.getRect(languageFinder).top,
            lessThan(tester.getRect(systemFinder).top),
            reason: 'language above brightness in ${locale.languageCode}',
          );
          expect(
            Directionality.of(tester.element(systemFinder)),
            equals(expectedDir),
            reason: 'directionality in ${locale.languageCode}',
          );

          for (final finder in [systemFinder, lightFinder, darkFinder]) {
            final size = tester.getSize(finder);
            expect(size.width, greaterThanOrEqualTo(48.0));
            expect(size.height, greaterThanOrEqualTo(48.0));
            expect(size.width, lessThanOrEqualTo(375.0));
          }

          await tester.ensureVisible(darkFinder);
          await tester.tap(darkFinder);
          await tester.pumpAndSettleAsync();
          expect(tappedMode, equals(AppThemeMode.dark));
        }
      },
    );

    testWidgets(
      'SettingsView displays language options above horizontal compact brightness buttons',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(800, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(() => session.dispose());

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            locale: const Locale('en'),
            home: Scaffold(body: SettingsView(session: session)),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);

        final languageRect = tester.getRect(
          find.byKey(AppKeys.languagePrefSystem),
        );
        final systemRect = tester.getRect(find.byKey(AppKeys.themeModeSystem));
        final lightRect = tester.getRect(find.byKey(AppKeys.themeModeLight));
        final darkRect = tester.getRect(find.byKey(AppKeys.themeModeDark));

        expect(languageRect.top, lessThan(systemRect.top));
        expect(lightRect.top, equals(systemRect.top));
        expect(darkRect.top, equals(systemRect.top));
        expect(systemRect.right, lessThanOrEqualTo(lightRect.left));
        expect(lightRect.right, lessThanOrEqualTo(darkRect.left));
        expect(systemRect.width, lessThan(220.0));
        expect(lightRect.width, lessThan(220.0));
        expect(darkRect.width, lessThan(220.0));
        expect(systemRect.height, greaterThanOrEqualTo(48.0));
        expect(lightRect.height, greaterThanOrEqualTo(48.0));
        expect(darkRect.height, greaterThanOrEqualTo(48.0));
      },
    );
  });
}
