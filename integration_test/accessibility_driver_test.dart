import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';

import 'test_helpers/mock_s3_server.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

double _wcagContrastRatio(Color fg, Color bg) {
  final l1 = fg.computeLuminance();
  final l2 = bg.computeLuminance();
  final brightest = math.max(l1, l2);
  final darkest = math.min(l1, l2);
  return (brightest + 0.05) / (darkest + 0.05);
}

Future<void> _expandAdvancedManualEntry(WidgetTester tester) async {
  if (find.byKey(AppKeys.btnConnect).evaluate().isEmpty) {
    await tester.ensureVisible(
      find.byKey(AppKeys.btnToggleAdvancedManualEntry),
    );
    await tester.tap(find.byKey(AppKeys.btnToggleAdvancedManualEntry));
    await tester.pumpAndSettle();
  }
}

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;

  late MockS3Server mockServer;

  setUpAll(() async {
    await RustLib.init();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Accessibility & WCAG Compliance Driver Tests', () {
    late S3NomiSession session;

    Future<void> configureDriverSurface() async {
      await binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() async {
        await binding.setSurfaceSize(null);
      });
    }

    setUp(() {
      session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
    });

    testWidgets(
      'Semantics Tree: ConnectionView headers, inputs, and touch targets >= 48dp',
      (tester) async {
        await configureDriverSurface();
        final handle = tester.ensureSemantics();

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            home: Scaffold(
              body: ConnectionView(session: session, onConnected: () {}),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await _expandAdvancedManualEntry(tester);

        // Verify endpoint input has accessible label and is a text field
        final endpointSemantics = tester.getSemantics(
          find.byKey(AppKeys.inputEndpoint),
        );
        expect(
          endpointSemantics.label,
          contains('S3nomi Gateway Endpoint URL'),
        );
        expect(
          endpointSemantics.getSemanticsData().flagsCollection.isTextField,
          isTrue,
        );

        // Verify tenant input
        final tenantSemantics = tester.getSemantics(
          find.byKey(AppKeys.inputTenant),
        );
        expect(tenantSemantics.label, contains('Tenant identifier input'));
        expect(
          tenantSemantics.getSemanticsData().flagsCollection.isTextField,
          isTrue,
        );

        // Verify passphrase input is marked obscured and is a text field
        final passSemantics = tester.getSemantics(
          find.byKey(AppKeys.inputPassphrase),
        );
        expect(passSemantics.label, contains('Client-Side Master Passphrase'));
        expect(
          passSemantics.getSemanticsData().flagsCollection.isObscured,
          isTrue,
        );

        // Verify start server button is hidden on Web/mobile/non-dev environments and meets >= 48dp when enabled (29.9)
        if (ConnectionView.isDevLocalServerLauncherEnabledForCurrentPlatform()) {
          final startServerSemantics = tester.getSemantics(
            find.byKey(AppKeys.btnStartLocalServer),
          );
          expect(
            startServerSemantics.label,
            contains('Start Local S3nomi Server'),
          );
          expect(
            startServerSemantics.getSemanticsData().flagsCollection.isButton,
            isTrue,
          );
          final startServerSize = tester.getSize(
            find.byKey(AppKeys.btnStartLocalServer),
          );
          expect(startServerSize.height, greaterThanOrEqualTo(48.0));
        } else {
          expect(find.byKey(AppKeys.btnStartLocalServer), findsNothing);
        }

        // Verify connect button has minimum accessible size (>= 48dp)
        final connectSemantics = tester.getSemantics(
          find.byKey(AppKeys.btnConnect),
        );
        expect(connectSemantics.label, contains('Connect to S3nomi Gateway'));
        expect(
          connectSemantics.getSemanticsData().flagsCollection.isButton,
          isTrue,
        );
        final connectSize = tester.getSize(find.byKey(AppKeys.btnConnect));
        expect(connectSize.height, greaterThanOrEqualTo(48.0));

        handle.dispose();
      },
    );

    testWidgets('Semantics Tree: BucketExplorerView quota and actions', (
      tester,
    ) async {
      await configureDriverSurface();
      final handle = tester.ensureSemantics();

      mockServer.seedObject(
        session,
        ObjectMetadata(
          key: 'payroll_records.enc',
          sizeBytes: BigInt.from(1024 * 1024),
          lastModifiedEpochMs: toPlatformInt64(1775800000000),
          dataMap: 'autonomi://{"chunks":["abc123hash"]}',
          batchOffset: BigInt.from(512),
          fileLength: BigInt.from(1024 * 1024),
        ),
      );

      final theme = ThemeColors.buildMaterialTheme(
        getPresetDetails(preset: AppColorPreset.oceanBlue),
        Brightness.light,
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Scaffold(
            body: BucketExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final optionsBtn = find.byKey(AppKeys.fileOptions(0));
      expect(tester.getSize(optionsBtn).width, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(optionsBtn).height, greaterThanOrEqualTo(48.0));

      // Pump SettingsView to verify storage quota semantics in settings
      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Scaffold(body: SettingsView(session: session)),
        ),
      );
      await tester.pumpAndSettle();

      final quotaSemantics = tester.getSemantics(
        find.byKey(AppKeys.cardStorageQuota),
      );
      expect(
        quotaSemantics.label.toLowerCase(),
        contains('tenant storage quota'),
      );

      handle.dispose();
    });

    testWidgets(
      'Semantics Tree: DurabilityInspectorView back button and coordinate cards',
      (tester) async {
        await configureDriverSurface();
        final handle = tester.ensureSemantics();

        final item = ObjectMetadata(
          key: 'medical_record.enc',
          sizeBytes: BigInt.from(2048),
          lastModifiedEpochMs: toPlatformInt64(1775800000000),
          dataMap: 'autonomi://{"chunks":["med999xyz"]}',
          batchOffset: BigInt.from(128),
          fileLength: BigInt.from(2048),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: DurabilityInspectorView(item: item, onBack: () {}),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final backBtn = find.byKey(AppKeys.btnBackDurability);
        expect(tester.getSize(backBtn).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(backBtn).height, greaterThanOrEqualTo(48.0));

        expect(find.byKey(AppKeys.textCoordDatamap), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordOffset), findsOneWidget);
        expect(find.byKey(AppKeys.textCoordLength), findsOneWidget);
        expect(find.byKey(AppKeys.bannerSwarmVerified), findsOneWidget);
        expect(find.byKey(AppKeys.bannerSwarmPending), findsNothing);

        // Spooled object state must render pending banner rather than false 25-node verified banner
        final spooledItem = ObjectMetadata(
          key: 'spooled_record.enc',
          sizeBytes: BigInt.from(2048),
          lastModifiedEpochMs: toPlatformInt64(1775800000000),
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(2048),
        );
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: DurabilityInspectorView(item: spooledItem, onBack: () {}),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.bannerSwarmPending), findsOneWidget);
        expect(find.byKey(AppKeys.bannerSwarmVerified), findsNothing);

        // Empty (item == null) state must meet >= 48x48 dp touch target on both back buttons
        var emptyBackTapped = false;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: DurabilityInspectorView(
                item: null,
                onBack: () {
                  emptyBackTapped = true;
                },
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.text('No Object Selected'), findsOneWidget);
        final emptyBackBtn = find.byKey(AppKeys.btnBackToExplorerEmpty);
        expect(tester.getSize(emptyBackBtn).width, greaterThanOrEqualTo(48.0));
        expect(tester.getSize(emptyBackBtn).height, greaterThanOrEqualTo(48.0));
        await tester.tap(emptyBackBtn);
        await tester.pumpAndSettle();
        expect(emptyBackTapped, isTrue);

        handle.dispose();
      },
    );

    testWidgets('Dynamic Scaling (2.0x Text Scale) with Zero Overflows', (
      tester,
    ) async {
      await configureDriverSurface();
      tester.platformDispatcher.textScaleFactorTestValue = 2.0;

      addTearDown(() {
        tester.platformDispatcher.clearTextScaleFactorTestValue();
      });

      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      // Check no layout overflows on initial view
      expect(tester.takeException(), isNull);
      expect(find.byKey(AppKeys.viewConnection), findsOneWidget);
      await _expandAdvancedManualEntry(tester);

      // Trigger validation failure and verify no offline fallback demo button appears
      await tester.enterText(
        find.byKey(AppKeys.inputEndpoint),
        'invalid-endpoint',
      );
      await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
      await tester.tap(find.byKey(AppKeys.btnConnect));
      await tester.pumpAndSettle();
      expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
      expect(find.byKey(const Key('btn_offline_demo')), findsNothing);

      // Restore connected mock server config and navigate to Storage Explorer under 2.0x text scale
      session.updateConfig(config: mockServer.config());
      await tester.tap(find.byKey(AppKeys.navExplorer));
      await tester.pumpAndSettle();

      // Explorer under 2.0x scale
      expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Open settings under 2.0x scale
      await tester.tap(find.byKey(AppKeys.openSettingsButton));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Close settings
      await tester.tap(find.byKey(AppKeys.closeSettingsButton));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    });

    testWidgets(
      'WCAG AAA Contrast: Spooled badge in StorageExplorerView matches DurabilityInspectorView in Light and Dark Mode',
      (tester) async {
        await configureDriverSurface();
        final spooledSession = S3NomiSession(
          config: mockServer.config(bucket: 'driver-contrast-bucket'),
        );
        addTearDown(spooledSession.dispose);
        mockServer.seedObject(
          spooledSession,
          ObjectMetadata(
            key: 'spooled_audit.enc',
            sizeBytes: BigInt.from(4096),
            lastModifiedEpochMs: toPlatformInt64(1775800000000),
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(4096),
          ),
        );

        final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
        final lightTheme = ThemeColors.buildMaterialTheme(
          preset,
          Brightness.light,
        );
        final darkTheme = ThemeColors.buildMaterialTheme(
          preset,
          Brightness.dark,
        );

        // Light Mode verification
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('driver_explorer_light'),
            theme: lightTheme,
            home: Scaffold(
              body: BucketExplorerView(
                session: spooledSession,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final lightBadge = find.byKey(AppKeys.spooledBadge(0));
        expect(lightBadge, findsOneWidget);
        final lightBadgeDec =
            tester.widget<Container>(lightBadge).decoration as BoxDecoration;
        expect(
          (lightBadgeDec.border as Border).top.color,
          equals(Colors.amber.shade700),
        );
        final lightText = tester.widget<Text>(
          find.descendant(
            of: lightBadge,
            matching: find.text('On Disk (Spooled)'),
          ),
        );
        expect(lightText.style?.color, equals(const Color(0xFF78350F)));
        final lightIcon = tester.widget<Icon>(
          find.descendant(
            of: lightBadge,
            matching: find.byIcon(Icons.hourglass_top),
          ),
        );
        expect(lightIcon.color, equals(const Color(0xFF78350F)));
        final lightCompositedBg = Color.alphaBlend(
          Colors.amber.withAlpha(40),
          lightTheme.scaffoldBackgroundColor,
        );
        expect(
          _wcagContrastRatio(const Color(0xFF78350F), lightCompositedBg),
          greaterThanOrEqualTo(7.0),
        );

        // Dark Mode verification
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('driver_explorer_dark'),
            theme: darkTheme,
            home: Scaffold(
              body: BucketExplorerView(
                session: spooledSession,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final darkBadge = find.byKey(AppKeys.spooledBadge(0));
        expect(darkBadge, findsOneWidget);
        final darkBadgeDec =
            tester.widget<Container>(darkBadge).decoration as BoxDecoration;
        expect(
          (darkBadgeDec.border as Border).top.color,
          equals(Colors.amber.shade400),
        );
        final darkText = tester.widget<Text>(
          find.descendant(
            of: darkBadge,
            matching: find.text('On Disk (Spooled)'),
          ),
        );
        expect(darkText.style?.color, equals(Colors.amber.shade300));
        final darkIcon = tester.widget<Icon>(
          find.descendant(
            of: darkBadge,
            matching: find.byIcon(Icons.hourglass_top),
          ),
        );
        expect(darkIcon.color, equals(Colors.amber.shade300));
        final darkCompositedBg = Color.alphaBlend(
          Colors.amber.withAlpha(40),
          darkTheme.scaffoldBackgroundColor,
        );
        expect(
          _wcagContrastRatio(Colors.amber.shade300, darkCompositedBg),
          greaterThanOrEqualTo(7.0),
        );
      },
    );

    testWidgets(
      'Focus Restoration & Keyboard Shortcuts in StorageExplorerView',
      (tester) async {
        await configureDriverSurface();
        final focusSession = S3NomiSession(
          config: mockServer.config(bucket: 'driver-focus-bucket'),
        );
        addTearDown(focusSession.dispose);
        mockServer.seedObject(
          focusSession,
          ObjectMetadata(
            key: 'docs/manual.pdf',
            sizeBytes: BigInt.from(1024),
            lastModifiedEpochMs: toPlatformInt64(1775800000000),
            dataMap: 'autonomi://{"chunks":["doc1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(1024),
          ),
        );
        mockServer.seedObject(
          focusSession,
          ObjectMetadata(
            key: 'audit_root.enc',
            sizeBytes: BigInt.from(2048),
            lastModifiedEpochMs: toPlatformInt64(1775800000000),
            dataMap: 'autonomi://{"chunks":["aud1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(2048),
          ),
        );

        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('driver_focus_app'),
            session: focusSession,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettle();

        // SettingsView focus restoration
        final settingsBtn = find.byKey(AppKeys.openSettingsButton);
        await tester.tap(settingsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.closeSettingsButton));
        await tester.pumpAndSettle();
        expect(Focus.of(tester.element(settingsBtn)).hasFocus, isTrue);

        // UploadDialog focus restoration
        final fabUpload = find.byKey(AppKeys.fabUpload);
        await tester.tap(fabUpload);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnOpenCustomPayload));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnCancelUpload));
        await tester.pumpAndSettle();
        expect(Focus.of(tester.element(fabUpload)).hasFocus, isTrue);

        // DurabilityInspectorView focus restoration
        final objectOptionsBtn = find.byKey(AppKeys.fileOptions(0));
        await tester.tap(objectOptionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemInspectFile));
        await tester.pumpAndSettle();
        final backDurabilityBtn = find.byKey(AppKeys.btnBackDurability);
        expect(Focus.of(tester.element(backDurabilityBtn)).hasFocus, isTrue);
        await tester.tap(backDurabilityBtn);
        await tester.pumpAndSettle();
        expect(
          Focus.of(tester.element(find.byKey(AppKeys.fileOptions(0)))).hasFocus,
          isTrue,
        );

        // Keyboard shortcuts: Backspace & Alt+Up
        await tester.tap(find.text('docs/'));
        await tester.pumpAndSettle();
        expect(find.text('manual.pdf'), findsOneWidget);

        await tester.sendKeyEvent(LogicalKeyboardKey.backspace);
        await tester.pumpAndSettle();
        expect(find.text('docs/'), findsOneWidget);

        await tester.tap(find.text('docs/'));
        await tester.pumpAndSettle();
        expect(find.text('manual.pdf'), findsOneWidget);

        await tester.sendKeyDownEvent(LogicalKeyboardKey.altLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.altLeft);
        await tester.pumpAndSettle();
        expect(find.text('docs/'), findsOneWidget);

        // Keyboard shortcuts: F5 & Ctrl+R refresh
        mockServer.seedObject(
          focusSession,
          ObjectMetadata(
            key: 'f5_driver.txt',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: toPlatformInt64(1775800000000),
            dataMap: 'autonomi://{"chunks":["f5d"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
        );
        await tester.sendKeyEvent(LogicalKeyboardKey.f5);
        await tester.pumpAndSettle();
        expect(find.text('f5_driver.txt'), findsOneWidget);

        // Keyboard shortcut: Delete on focused file tile
        final fileTile = find.ancestor(
          of: find.text('f5_driver.txt'),
          matching: find.byType(ListTile),
        );
        await tester.tap(fileTile);
        await tester.pumpAndSettle();
        expect(Focus.of(tester.element(fileTile)).hasFocus, isTrue);

        await tester.sendKeyEvent(LogicalKeyboardKey.delete);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
        await tester.pumpAndSettle();
        expect(find.text('f5_driver.txt'), findsNothing);
      },
    );
  });
}
