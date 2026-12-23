@Timeout(Duration(minutes: 2))
library;

import 'dart:math' as math;

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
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
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';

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

Color _extractButtonBackground(WidgetTester tester, Finder buttonFinder) {
  final widget = tester.widget(buttonFinder);
  if (widget is OutlinedButton) {
    return widget.style?.backgroundColor?.resolve(const <WidgetState>{}) ??
        Colors.transparent;
  }
  if (widget is cupertino.CupertinoButton) {
    return widget.color ?? cupertino.CupertinoColors.transparent;
  }
  if (widget is fluent.Button) {
    return widget.style?.backgroundColor?.resolve(const <WidgetState>{}) ??
        Colors.transparent;
  }
  fail('Unexpected button widget type: ${widget.runtimeType}');
}

Color _extractButtonForeground(
  WidgetTester tester,
  Finder buttonFinder,
  String expectedText,
) {
  final textWidget = tester.widget<Text>(
    find.descendant(of: buttonFinder, matching: find.text(expectedText)),
  );
  return textWidget.style?.color ??
      DefaultTextStyle.of(tester.element(buttonFinder)).style.color!;
}

void main() {
  late MockS3Server mockServer;
  String? mockClipboardText;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() {
    ConnectionView.debugDevServerEnabledOverride = false;
    mockServer.reset();
    mockClipboardText = null;
    AppPersistenceService.debugSetInstance(
      AppPersistenceService(
        prefs: InMemoryPreferencesBackend(),
        forceWebMode: false,
      ),
    );
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, (call) async {
          if (call.method == 'Clipboard.setData') {
            final args = call.arguments as Map<dynamic, dynamic>?;
            mockClipboardText = args?['text'] as String?;
            return null;
          }
          if (call.method == 'Clipboard.getData') {
            return <String, Object?>{'text': mockClipboardText ?? ''};
          }
          return null;
        });
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    AppPersistenceService.debugSetInstance(null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, null);
  });

  group('37.2 Quantum-Safe Passphrase Generator & Grover PQ Guardrails', () {
    test('FFI: generateQuantumSafePassphrase and estimatePassphrasePqBits enforce 256-bit source entropy, non-trimming, and repetition deflation', () {
      final empty = estimatePassphrasePqBits(passphrase: '');
      expect(empty.classicalBits, equals(0));
      expect(empty.groverPqBits, equals(0));
      expect(empty.tier, equals(PassphrasePqMarginTier.below80Bits));

      final wsOnly = estimatePassphrasePqBits(passphrase: '    ');
      expect(wsOnly.groverPqBits, equals(0));
      expect(wsOnly.tier, equals(PassphrasePqMarginTier.below80Bits));

      // Non-empty passphrases with leading/trailing spaces are NEVER trimmed.
      final plain = estimatePassphrasePqBits(passphrase: 'vault-key');
      final spaced = estimatePassphrasePqBits(passphrase: '  vault-key  ');
      expect(spaced.classicalBits, isNot(equals(plain.classicalBits)));

      // Repetition deflation.
      final repA = estimatePassphrasePqBits(
        passphrase: List<String>.filled(100, 'a').join(),
      );
      expect(repA.tier, equals(PassphrasePqMarginTier.below80Bits));
      final repMotif = estimatePassphrasePqBits(
        passphrase: List<String>.filled(12, 'Pass123!').join(),
      );
      expect(repMotif.tier, equals(PassphrasePqMarginTier.below80Bits));

      // Moderate 80..127 PQ tier.
      final moderate = estimatePassphrasePqBits(
        passphrase: 'Modular-Strong-Passphrase!2026',
      );
      expect(moderate.tier, equals(PassphrasePqMarginTier.moderate80To127Bits));
      expect(moderate.groverPqBits, inInclusiveRange(80, 127));

      // 1-click 256-bit CSPRNG generator outputs distinct Base32 >= 128 PQ bits.
      final gen1 = generateQuantumSafePassphrase();
      final gen2 = generateQuantumSafePassphrase();
      expect(gen1, isNot(equals(gen2)));
      expect(gen1.length, equals(64));
      expect(RegExp(r'[ILOU]').hasMatch(gen1), isFalse);

      final m1 = estimatePassphrasePqBits(passphrase: gen1);
      expect(m1.classicalBits, greaterThanOrEqualTo(256));
      expect(m1.groverPqBits, greaterThanOrEqualTo(128));
      expect(m1.tier, equals(PassphrasePqMarginTier.quantumSafe128Plus));
    });

    testWidgets(
      '1-click generation, confirm-field sync, copy button, live <80/80..127/>=128 Grover badge with zero keystroke rebuilds, and non-blocking classical vault connect',
      (tester) async {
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

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: 'pq-guardrails-new-vault',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: '',
          ),
        );
        addTearDown(session.dispose);
        mockServer.registerKey('AKIA_MOCK_TEST', 'SECRET_MOCK_TEST_KEY');

        var formBuilds = 0;
        var connectedCount = 0;
        await tester.pumpWidget(
          MaterialApp(
            theme: ThemeColors.buildMaterialTheme(
              getPresetDetails(preset: AppColorPreset.oceanBlue),
              Brightness.light,
            ),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                initialTab: ConnectionTab.advanced,
                enableDevServerOverride: false,
                onFormBuilt: () => formBuilds++,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final enL10n = lookupAppLocalizations(const Locale('en'));
        final baselineBuilds = formBuilds;

        // Empty passphrase hides PQ badge and copy button, while generator button is >= 48x48 dp.
        expect(find.byKey(AppKeys.badgePassphrasePqMargin), findsNothing);
        expect(find.byKey(AppKeys.btnCopyGeneratedPassphrase), findsNothing);
        final genBtn = find.byKey(AppKeys.btnGenerateQuantumSafePassphrase);
        expect(genBtn, findsOneWidget);
        final genSize = tester.getSize(genBtn);
        expect(genSize.width, greaterThanOrEqualTo(48));
        expect(genSize.height, greaterThanOrEqualTo(48));

        // 1. Live <80, 80..127, and >=128 Grover badge updates cause ZERO top-level form rebuilds!
        await tester.enterText(find.byKey(AppKeys.inputPassphrase), 'Short!1');
        await tester.pump();
        expect(formBuilds, equals(baselineBuilds));
        final belowMargin = estimatePassphrasePqBits(passphrase: 'Short!1');
        expect(belowMargin.tier, equals(PassphrasePqMarginTier.below80Bits));
        expect(
          find.text(
            enL10n.pqMarginBelowThresholdLabel(belowMargin.groverPqBits),
          ),
          findsOneWidget,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'Modular-Strong-Passphrase!2026',
        );
        await tester.pump();
        expect(formBuilds, equals(baselineBuilds));
        final modMargin = estimatePassphrasePqBits(
          passphrase: 'Modular-Strong-Passphrase!2026',
        );
        expect(
          modMargin.tier,
          equals(PassphrasePqMarginTier.moderate80To127Bits),
        );
        expect(
          find.text(enL10n.pqMarginModerateLabel(modMargin.groverPqBits)),
          findsOneWidget,
        );

        final manual256 = generateQuantumSafePassphrase();
        await tester.enterText(find.byKey(AppKeys.inputPassphrase), manual256);
        await tester.pump();
        expect(
          formBuilds,
          equals(baselineBuilds),
          reason: 'Typing into inputPassphrase across all 3 PQ tiers must cause zero ConnectionView rebuilds',
        );
        expect(find.text(enL10n.pqMarginQuantumSafeLabel(128)), findsOneWidget);

        // Clearing passphrase hides the badge again with zero full-form rebuilds.
        await tester.enterText(find.byKey(AppKeys.inputPassphrase), '');
        await tester.pump();
        expect(formBuilds, equals(baselineBuilds));
        expect(find.byKey(AppKeys.badgePassphrasePqMargin), findsNothing);

        // 2. 1-click generator populates & reveals passphrase, reveals Copy button (>=48x48), and announces.
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettleAsync();

        final primaryField = tester.widget<TextField>(
          find.byKey(AppKeys.inputPassphrase),
        );
        final generated1 = primaryField.controller!.text;
        expect(generated1.length, equals(64));
        expect(primaryField.obscureText, isFalse);
        expect(
          announcements,
          contains(enL10n.quantumSafePassphraseGeneratedAnnouncement),
        );
        expect(find.text(enL10n.pqMarginQuantumSafeLabel(128)), findsOneWidget);

        final copyBtn = find.byKey(AppKeys.btnCopyGeneratedPassphrase);
        expect(copyBtn, findsOneWidget);
        final copySize = tester.getSize(copyBtn);
        expect(copySize.width, greaterThanOrEqualTo(48));
        expect(copySize.height, greaterThanOrEqualTo(48));
        await tester.ensureVisible(copyBtn);
        await tester.tap(copyBtn);
        await tester.pump();
        expect(mockClipboardText, equals(generated1));

        // 3. Connect triggers new-vault confirmation -> tapping generator syncs confirmPassphraseCtrl too!
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.inputConfirmPassphrase), findsOneWidget);
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettleAsync();

        final generated2 = tester
            .widget<TextField>(find.byKey(AppKeys.inputPassphrase))
            .controller!
            .text;
        final confirmText = tester
            .widget<TextField>(find.byKey(AppKeys.inputConfirmPassphrase))
            .controller!
            .text;
        expect(generated2, isNot(equals(generated1)));
        expect(confirmText, equals(generated2));
        expect(
          find.descendant(
            of: find.byKey(AppKeys.passphraseConfirmMatchBadge),
            matching: find.text(enL10n.passphrasesMatchBadge),
          ),
          findsOneWidget,
        );

        // 4. Strictly non-blocking advisory guardrail: existing classical vault with <80 PQ bits connects cleanly!
        final existingBucket = 'legacy-classical-vault';
        const legacyPassphrase = 'LegacyVault#2026';
        expect(
          estimatePassphrasePqBits(passphrase: legacyPassphrase).tier,
          equals(PassphrasePqMarginTier.below80Bits),
        );

        final initSession = S3NomiSession(
          config: mockServer.config(
            bucket: existingBucket,
            passphrase: legacyPassphrase,
            reset: false,
          ),
        );
        addTearDown(initSession.dispose);
        await tester.runAsync(() async {
          await initSession.verifyAndConnect();
          await initSession.initializeBucketVaultCanary();
        });

        final existingSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: existingBucket,
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: '',
          ),
        );
        addTearDown(existingSession.dispose);

        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('legacy_connect_app'),
            theme: ThemeColors.buildMaterialTheme(
              getPresetDetails(preset: AppColorPreset.oceanBlue),
              Brightness.light,
            ),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: existingSession,
                initialTab: ConnectionTab.advanced,
                enableDevServerOverride: false,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          legacyPassphrase,
        );
        await tester.pump();
        expect(find.byKey(AppKeys.badgePassphrasePqMargin), findsOneWidget);

        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.runAsync(() async {
          for (var i = 0; i < 60 && connectedCount == 0; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
        });
        await tester.pumpAndSettleAsync();
        expect(
          connectedCount,
          equals(1),
          reason: 'Shorter classical passphrase on an existing vault must never be blocked by the advisory PQ badge',
        );
      },
    );

    testWidgets(
      'MaterialShell, CupertinoShell, and FluentShell enforce WCAG 2.1 AAA (>= 7.0:1) contrast in Light and Dark themes for all PQ tiers and buttons',
      (tester) async {
        tester.view.physicalSize = const Size(800, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final enL10n = lookupAppLocalizations(const Locale('en'));

        for (final design in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final themeMode in const [
            AppThemeMode.light,
            AppThemeMode.dark,
          ]) {
            final session = S3NomiSession(
              config: ConnectionConfig(
                endpoint: mockServer.endpoint,
                tenant: 'test-tenant',
                bucket: 'contrast-vault',
                accessKey: 'AKIA_MOCK_TEST',
                secretKey: 'SECRET_MOCK_TEST_KEY',
                passphrase: '',
              ),
            );
            addTearDown(session.dispose);
            session.setDesignSystem(system: design);
            session.setThemeMode(mode: themeMode);

            Widget shellWidget;
            final key = ValueKey('pq_shell_${design.name}_${themeMode.name}');
            if (design == AppDesignSystem.cupertino) {
              shellWidget = CupertinoShell(
                key: key,
                session: session,
                onThemeChanged: () {},
                locale: const Locale('en'),
              );
            } else if (design == AppDesignSystem.fluent) {
              shellWidget = FluentShell(
                key: key,
                session: session,
                onThemeChanged: () {},
                locale: const Locale('en'),
              );
            } else {
              shellWidget = MaterialShell(
                key: key,
                session: session,
                onThemeChanged: () {},
                locale: const Locale('en'),
              );
            }

            await tester.pumpWidget(shellWidget);
            await tester.pumpAndSettleAsync();

            await tester.ensureVisible(
              find.byKey(AppKeys.connectionTabAdvanced),
            );
            await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
            await tester.pumpAndSettleAsync();

            // Verify generator button contrast & >= 48x48 dp size.
            final genBtn = find.byKey(AppKeys.btnGenerateQuantumSafePassphrase);
            expect(genBtn, findsOneWidget);
            final genSize = tester.getSize(genBtn);
            expect(genSize.width, greaterThanOrEqualTo(48));
            expect(genSize.height, greaterThanOrEqualTo(48));
            final genBg = _extractButtonBackground(tester, genBtn);
            final genFg = _extractButtonForeground(
              tester,
              genBtn,
              enL10n.generateQuantumSafePassphraseButton,
            );
            expect(
              _contrastRatio(genFg, genBg),
              greaterThanOrEqualTo(7.0),
              reason:
                  'Generator button WCAG AAA contrast failed for ${design.name}/${themeMode.name}',
            );

            // Check all 3 PQ badge tiers for >= 7.0:1 contrast.
            for (final candidate in const [
              'Short!1',
              'Modular-Strong-Passphrase!2026',
            ]) {
              await tester.enterText(
                find.byKey(AppKeys.inputPassphrase),
                candidate,
              );
              await tester.pump();
              final badgeBox = tester.widget<Container>(
                find.byKey(AppKeys.badgePassphrasePqMargin),
              );
              final badgeBg = (badgeBox.decoration! as BoxDecoration).color!;
              final badgeText = tester.widget<Text>(
                find.descendant(
                  of: find.byKey(AppKeys.badgePassphrasePqMargin),
                  matching: find.byType(Text),
                ),
              );
              expect(
                _contrastRatio(badgeText.style!.color!, badgeBg),
                greaterThanOrEqualTo(7.0),
                reason:
                    'PQ badge ($candidate) contrast failed for ${design.name}/${themeMode.name}',
              );
            }

            // Tap generator to verify QuantumSafe128Plus badge + Copy button contrast & target size.
            await tester.ensureVisible(genBtn);
            await tester.tap(genBtn);
            await tester.pumpAndSettleAsync();

            final qsafeBox = tester.widget<Container>(
              find.byKey(AppKeys.badgePassphrasePqMargin),
            );
            final qsafeBg = (qsafeBox.decoration! as BoxDecoration).color!;
            final qsafeText = tester.widget<Text>(
              find.descendant(
                of: find.byKey(AppKeys.badgePassphrasePqMargin),
                matching: find.byType(Text),
              ),
            );
            expect(
              _contrastRatio(qsafeText.style!.color!, qsafeBg),
              greaterThanOrEqualTo(7.0),
              reason:
                  'QuantumSafe PQ badge contrast failed for ${design.name}/${themeMode.name}',
            );

            final copyBtn = find.byKey(AppKeys.btnCopyGeneratedPassphrase);
            expect(copyBtn, findsOneWidget);
            final copySize = tester.getSize(copyBtn);
            expect(copySize.width, greaterThanOrEqualTo(48));
            expect(copySize.height, greaterThanOrEqualTo(48));
            final copyBg = _extractButtonBackground(tester, copyBtn);
            final copyLabel = MaterialLocalizations.of(tester.element(copyBtn))
                .copyButtonLabel;
            final copyFg = _extractButtonForeground(tester, copyBtn, copyLabel);
            expect(
              _contrastRatio(copyFg, copyBg),
              greaterThanOrEqualTo(7.0),
              reason:
                  'Copy button WCAG AAA contrast failed for ${design.name}/${themeMode.name}',
            );
          }
        }
      },
    );

    testWidgets(
      '375 dp @ 2.0x textScale overflow-free rendering across MaterialShell, CupertinoShell, FluentShell and en, es, ar RTL',
      (tester) async {
        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
          tester.platformDispatcher.clearTextScaleFactorTestValue();
        });

        for (final locale in const [Locale('en'), Locale('es'), Locale('ar')]) {
          final l10n = lookupAppLocalizations(locale);
          for (final design in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            final session = S3NomiSession(
              config: ConnectionConfig(
                endpoint: mockServer.endpoint,
                tenant: 'test-tenant',
                bucket: 'overflow-audit',
                accessKey: 'AKIA_MOCK_TEST',
                secretKey: 'SECRET_MOCK_TEST_KEY',
                passphrase: '',
              ),
            );
            addTearDown(session.dispose);
            session.setDesignSystem(system: design);

            final key = ValueKey(
              'overflow_${design.name}_${locale.languageCode}',
            );
            final Widget shell = switch (design) {
              AppDesignSystem.cupertino => CupertinoShell(
                key: key,
                session: session,
                onThemeChanged: () {},
                locale: locale,
              ),
              AppDesignSystem.fluent => FluentShell(
                key: key,
                session: session,
                onThemeChanged: () {},
                locale: locale,
              ),
              _ => MaterialShell(
                key: key,
                session: session,
                onThemeChanged: () {},
                locale: locale,
              ),
            };

            await tester.pumpWidget(shell);
            await tester.pumpAndSettleAsync();
            expect(tester.takeException(), isNull);

            await tester.ensureVisible(
              find.byKey(AppKeys.connectionTabAdvanced),
            );
            await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
            await tester.pumpAndSettleAsync();
            expect(tester.takeException(), isNull);

            if (locale.languageCode == 'ar') {
              expect(
                Directionality.of(tester.element(find.byType(ConnectionView))),
                equals(TextDirection.rtl),
              );
            }

            // Below-80 badge @ 375dp 2.0x
            await tester.enterText(
              find.byKey(AppKeys.inputPassphrase),
              'Short!1',
            );
            await tester.pump();
            expect(tester.takeException(), isNull);
            final shortMargin = estimatePassphrasePqBits(passphrase: 'Short!1');
            expect(
              find.text(
                l10n.pqMarginBelowThresholdLabel(shortMargin.groverPqBits),
              ),
              findsOneWidget,
            );

            // Moderate 80..127 badge @ 375dp 2.0x
            await tester.enterText(
              find.byKey(AppKeys.inputPassphrase),
              'Modular-Strong-Passphrase!2026',
            );
            await tester.pump();
            expect(tester.takeException(), isNull);

            // 1-click generate + Copy button + QuantumSafe badge @ 375dp 2.0x
            final genBtn = find.byKey(AppKeys.btnGenerateQuantumSafePassphrase);
            await tester.ensureVisible(genBtn);
            await tester.tap(genBtn);
            await tester.pumpAndSettleAsync();
            expect(tester.takeException(), isNull);
            expect(
              find.byKey(AppKeys.btnCopyGeneratedPassphrase),
              findsOneWidget,
            );
            expect(
              find.text(l10n.pqMarginQuantumSafeLabel(128)),
              findsOneWidget,
            );
          }
        }
      },
    );
  });
}
