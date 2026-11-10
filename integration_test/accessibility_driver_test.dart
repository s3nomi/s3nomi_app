import 'dart:math' as math;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import '../test/test_helpers/mock_s3_server.dart';

double _wcagContrastRatio(Color fg, Color bg) {
  final l1 = fg.computeLuminance();
  final l2 = bg.computeLuminance();
  final brightest = math.max(l1, l2);
  final darkest = math.min(l1, l2);
  return (brightest + 0.05) / (darkest + 0.05);
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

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

    setUp(() {
      session = S3NomiSession(config: mockServer.config());
    });

    testWidgets('1. Semantics Tree: ConnectionView headers, inputs, and touch targets >= 48dp', (tester) async {
      final handle = tester.ensureSemantics();
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final theme = ThemeColors.buildMaterialTheme(
        getPresetDetails(preset: AppColorPreset.oceanBlue),
        Brightness.light,
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Scaffold(
            body: ConnectionView(
              session: session,
              onConnected: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Verify endpoint input has accessible label and is a text field
      final endpointSemantics = tester.getSemantics(find.byKey(const Key('input_endpoint')));
      expect(endpointSemantics.label, contains('S3nomi Gateway Endpoint URL'));
      expect(endpointSemantics.getSemanticsData().flagsCollection.isTextField, isTrue);

      // Verify tenant input
      final tenantSemantics = tester.getSemantics(find.byKey(const Key('input_tenant')));
      expect(tenantSemantics.label, contains('Tenant identifier input'));
      expect(tenantSemantics.getSemanticsData().flagsCollection.isTextField, isTrue);

      // Verify passphrase input is marked obscured and is a text field
      final passSemantics = tester.getSemantics(find.byKey(const Key('input_passphrase')));
      expect(passSemantics.label, contains('Client-Side Master Passphrase'));
      expect(passSemantics.getSemanticsData().flagsCollection.isObscured, isTrue);

      // Verify start server button has minimum accessible size (>= 48dp)
      final startServerSemantics = tester.getSemantics(find.byKey(const Key('btn_start_local_server')));
      expect(startServerSemantics.label, contains('Start Local S3nomi Server'));
      expect(startServerSemantics.getSemanticsData().flagsCollection.isButton, isTrue);
      final startServerSize = tester.getSize(find.byKey(const Key('btn_start_local_server')));
      expect(startServerSize.height, greaterThanOrEqualTo(48.0));

      // Verify connect button has minimum accessible size (>= 48dp)
      final connectSemantics = tester.getSemantics(find.byKey(const Key('btn_connect')));
      expect(connectSemantics.label, contains('Connect to S3nomi Gateway'));
      expect(connectSemantics.getSemanticsData().flagsCollection.isButton, isTrue);
      final connectSize = tester.getSize(find.byKey(const Key('btn_connect')));
      expect(connectSize.height, greaterThanOrEqualTo(48.0));

      handle.dispose();
    });

    testWidgets('2. Semantics Tree: BucketExplorerView quota and actions', (tester) async {
      final handle = tester.ensureSemantics();
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      mockServer.seedObject(
        session,
        ObjectMetadata(
          key: 'payroll_records.enc',
          sizeBytes: BigInt.from(1024 * 1024),
          lastModifiedEpochMs: 1775800000000,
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

      final optionsBtn = find.byKey(const Key('btn_object_options_0'));
      expect(tester.getSize(optionsBtn).width, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(optionsBtn).height, greaterThanOrEqualTo(48.0));

      // Pump SettingsView to verify storage quota semantics in settings
      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Scaffold(
            body: SettingsView(
              session: session,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final quotaSemantics = tester.getSemantics(find.byKey(const Key('card_storage_quota')));
      expect(quotaSemantics.label.toLowerCase(), contains('tenant storage quota'));

      handle.dispose();
    });

    testWidgets('3. Semantics Tree: DurabilityInspectorView back button and coordinate cards', (tester) async {
      final handle = tester.ensureSemantics();
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final item = ObjectMetadata(
        key: 'medical_record.enc',
        sizeBytes: BigInt.from(2048),
        lastModifiedEpochMs: 1775800000000,
        dataMap: 'autonomi://{"chunks":["med999xyz"]}',
        batchOffset: BigInt.from(128),
        fileLength: BigInt.from(2048),
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: DurabilityInspectorView(
              item: item,
              onBack: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final backBtn = find.byKey(const Key('btn_back_durability'));
      expect(tester.getSize(backBtn).width, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(backBtn).height, greaterThanOrEqualTo(48.0));

      expect(find.byKey(const Key('text_coord_datamap')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_offset')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_length')), findsOneWidget);
      expect(find.byKey(const Key('banner_swarm_verified')), findsOneWidget);
      expect(find.byKey(const Key('banner_swarm_pending')), findsNothing);

      // Spooled object state must render pending banner rather than false 25-node verified banner
      final spooledItem = ObjectMetadata(
        key: 'spooled_record.enc',
        sizeBytes: BigInt.from(2048),
        lastModifiedEpochMs: 1775800000000,
        dataMap: 'spooled',
        batchOffset: BigInt.zero,
        fileLength: BigInt.from(2048),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: DurabilityInspectorView(
              item: spooledItem,
              onBack: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('banner_swarm_pending')), findsOneWidget);
      expect(find.byKey(const Key('banner_swarm_verified')), findsNothing);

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
      final emptyBackBtn = find.byKey(const Key('btn_back_to_explorer_empty'));
      expect(tester.getSize(emptyBackBtn).width, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(emptyBackBtn).height, greaterThanOrEqualTo(48.0));
      await tester.tap(emptyBackBtn);
      await tester.pumpAndSettle();
      expect(emptyBackTapped, isTrue);

      handle.dispose();
    });

    testWidgets('4. Dynamic Scaling (2.0x Text Scale) with Zero Overflows', (tester) async {
      tester.view.physicalSize = const Size(1024, 768);
      tester.view.devicePixelRatio = 1.0;
      tester.platformDispatcher.textScaleFactorTestValue = 2.0;

      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
        tester.platformDispatcher.clearTextScaleFactorTestValue();
      });

      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      // Check no layout overflows on initial view
      expect(tester.takeException(), isNull);
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      // Trigger validation failure and verify no offline fallback demo button appears
      await tester.enterText(find.byKey(const Key('input_endpoint')), 'invalid-endpoint');
      await tester.ensureVisible(find.byKey(const Key('btn_connect')));
      await tester.tap(find.byKey(const Key('btn_connect')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('status_banner')), findsOneWidget);
      expect(find.byKey(const Key('btn_offline_demo')), findsNothing);

      // Restore connected mock server config and navigate to Storage Explorer under 2.0x text scale
      session.updateConfig(config: mockServer.config());
      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();

      // Explorer under 2.0x scale
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Open settings under 2.0x scale
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Close settings
      await tester.tap(find.byKey(const Key('close_settings_button')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    });

    testWidgets('5. WCAG AAA Contrast: Spooled badge in StorageExplorerView matches DurabilityInspectorView in Light and Dark Mode', (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final spooledSession = S3NomiSession(
        config: mockServer.config(bucket: 'driver-contrast-bucket'),
      );
      mockServer.seedObject(
        spooledSession,
        ObjectMetadata(
          key: 'spooled_audit.enc',
          sizeBytes: BigInt.from(4096),
          lastModifiedEpochMs: 1775800000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(4096),
        ),
      );

      final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
      final lightTheme = ThemeColors.buildMaterialTheme(preset, Brightness.light);
      final darkTheme = ThemeColors.buildMaterialTheme(preset, Brightness.dark);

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

      final lightBadge = find.byKey(const Key('badge_spooled_0'));
      expect(lightBadge, findsOneWidget);
      final lightBadgeDec =
          tester.widget<Container>(lightBadge).decoration as BoxDecoration;
      expect((lightBadgeDec.border as Border).top.color, equals(Colors.amber.shade700));
      final lightText = tester.widget<Text>(
        find.descendant(of: lightBadge, matching: find.text('On Disk (Spooled)')),
      );
      expect(lightText.style?.color, equals(const Color(0xFF78350F)));
      final lightIcon = tester.widget<Icon>(
        find.descendant(of: lightBadge, matching: find.byIcon(Icons.hourglass_top)),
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

      final darkBadge = find.byKey(const Key('badge_spooled_0'));
      expect(darkBadge, findsOneWidget);
      final darkBadgeDec =
          tester.widget<Container>(darkBadge).decoration as BoxDecoration;
      expect((darkBadgeDec.border as Border).top.color, equals(Colors.amber.shade400));
      final darkText = tester.widget<Text>(
        find.descendant(of: darkBadge, matching: find.text('On Disk (Spooled)')),
      );
      expect(darkText.style?.color, equals(Colors.amber.shade300));
      final darkIcon = tester.widget<Icon>(
        find.descendant(of: darkBadge, matching: find.byIcon(Icons.hourglass_top)),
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
    });

    testWidgets('6. Focus Restoration & Keyboard Shortcuts in StorageExplorerView', (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final focusSession = S3NomiSession(
        config: mockServer.config(bucket: 'driver-focus-bucket'),
      );
      mockServer.seedObject(
        focusSession,
        ObjectMetadata(
          key: 'docs/manual.pdf',
          sizeBytes: BigInt.from(1024),
          lastModifiedEpochMs: 1775800000000,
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
          lastModifiedEpochMs: 1775800000000,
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

      await tester.tap(find.byKey(const Key('nav_explorer')));
      await tester.pumpAndSettle();

      // SettingsView focus restoration
      final settingsBtn = find.byKey(const Key('open_settings_button'));
      await tester.tap(settingsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('close_settings_button')));
      await tester.pumpAndSettle();
      expect(Focus.of(tester.element(settingsBtn)).hasFocus, isTrue);

      // UploadDialog focus restoration
      final fabUpload = find.byKey(const Key('fab_upload'));
      await tester.tap(fabUpload);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('btn_open_custom_payload')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('btn_cancel_upload')));
      await tester.pumpAndSettle();
      expect(Focus.of(tester.element(fabUpload)).hasFocus, isTrue);

      // DurabilityInspectorView focus restoration
      final objectOptionsBtn = find.byKey(const Key('btn_object_options_0'));
      await tester.tap(objectOptionsBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('menu_item_inspect_file')));
      await tester.pumpAndSettle();
      final backDurabilityBtn = find.byKey(const Key('btn_back_durability'));
      expect(Focus.of(tester.element(backDurabilityBtn)).hasFocus, isTrue);
      await tester.tap(backDurabilityBtn);
      await tester.pumpAndSettle();
      expect(
        Focus.of(tester.element(find.byKey(const Key('btn_object_options_0')))).hasFocus,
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
          lastModifiedEpochMs: 1775800000000,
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
      expect(find.byKey(const Key('dialog_confirm_delete_file')), findsOneWidget);
      await tester.tap(find.byKey(const Key('btn_confirm_delete_file')));
      await tester.pumpAndSettle();
      expect(find.text('f5_driver.txt'), findsNothing);
    });
  });
}
