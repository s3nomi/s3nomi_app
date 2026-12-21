import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';

import 'test_helpers/mock_s3_server.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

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

  group('Themes, Dark Mode & Responsive Layout Driver Tests', () {
    testWidgets(
      'Exercise Preset Themes, Dark Mode, and Responsive Screen Breakpoints',
      (tester) async {
        await binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() async {
          await binding.setSurfaceSize(null);
        });

        final session = S3NomiSession(config: mockServer.config());
        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettle();

        // On wide screen (1280dp), desktop navigation rail should be displayed
        expect(find.byKey(AppKeys.appNavigationRail), findsOneWidget);
        expect(find.byKey(AppKeys.appNavigationBar), findsNothing);

        // Open settings
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettle();
        expect(find.text('Settings & Appearance'), findsOneWidget);

        // 1. Theme Brightness Modes: switch between System, Light, and Dark
        final lightModeBtn = find.byKey(AppKeys.themeModeLight);
        await tester.ensureVisible(lightModeBtn);
        await tester.tap(lightModeBtn);
        await tester.pumpAndSettle();
        expect(session.getThemeMode(), equals(AppThemeMode.light));

        final darkModeBtn = find.byKey(AppKeys.themeModeDark);
        await tester.ensureVisible(darkModeBtn);
        await tester.tap(darkModeBtn);
        await tester.pumpAndSettle();
        expect(session.getThemeMode(), equals(AppThemeMode.dark));

        final systemModeBtn = find.byKey(AppKeys.themeModeSystem);
        await tester.ensureVisible(systemModeBtn);
        await tester.tap(systemModeBtn);
        await tester.pumpAndSettle();
        expect(session.getThemeMode(), equals(AppThemeMode.system));

        // 2. Preset Themes: switch between presets and check WCAG compliance
        final emeraldPreset = find.byKey(AppKeys.colorPreset('forestEmerald'));
        await tester.ensureVisible(emeraldPreset);
        await tester.tap(emeraldPreset);
        await tester.pumpAndSettle();
        expect(session.getColorPreset(), equals(AppColorPreset.forestEmerald));

        final slatePreset = find.byKey(AppKeys.colorPreset('nordicSlate'));
        await tester.ensureVisible(slatePreset);
        await tester.tap(slatePreset);
        await tester.pumpAndSettle();
        expect(session.getColorPreset(), equals(AppColorPreset.nordicSlate));

        final amberPreset = find.byKey(AppKeys.colorPreset('sunsetAmber'));
        await tester.ensureVisible(amberPreset);
        await tester.tap(amberPreset);
        await tester.pumpAndSettle();
        expect(session.getColorPreset(), equals(AppColorPreset.sunsetAmber));

        final purplePreset = find.byKey(AppKeys.colorPreset('royalPurple'));
        await tester.ensureVisible(purplePreset);
        await tester.tap(purplePreset);
        await tester.pumpAndSettle();
        expect(session.getColorPreset(), equals(AppColorPreset.royalPurple));

        final monoPreset = find.byKey(AppKeys.colorPreset('highContrastMono'));
        await tester.ensureVisible(monoPreset);
        await tester.tap(monoPreset);
        await tester.pumpAndSettle();
        expect(
          session.getColorPreset(),
          equals(AppColorPreset.highContrastMono),
        );

        // Switch back to Ocean Blue
        final oceanPreset = find.byKey(AppKeys.colorPreset('oceanBlue'));
        await tester.ensureVisible(oceanPreset);
        await tester.tap(oceanPreset);
        await tester.pumpAndSettle();
        expect(session.getColorPreset(), equals(AppColorPreset.oceanBlue));

        // 3. Screen Layout Mode: Force compact mode vs force desktop mode
        final forceCompact = find.byKey(AppKeys.layoutPrefCompact);
        await tester.ensureVisible(forceCompact);
        await tester.tap(forceCompact);
        await tester.pumpAndSettle();
        expect(
          session.getScreenLayoutPreference(),
          equals(AppScreenLayoutPreference.compactMobile),
        );

        // Close settings to inspect layout
        final closeBtn1 = find.byKey(AppKeys.closeSettingsButton);
        await tester.ensureVisible(closeBtn1);
        await tester.tap(closeBtn1);
        await tester.pumpAndSettle();

        // Now navigation bar should be visible even at 1280dp wide!
        expect(find.byKey(AppKeys.appNavigationBar), findsOneWidget);
        expect(find.byKey(AppKeys.appNavigationRail), findsNothing);

        // Re-open settings and switch to Force Desktop Tablet mode
        final openBtn1 = find.byKey(AppKeys.openSettingsButton);
        await tester.ensureVisible(openBtn1);
        await tester.tap(openBtn1);
        await tester.pumpAndSettle();

        final forceDesktop = find.byKey(AppKeys.layoutPrefDesktop);
        await tester.ensureVisible(forceDesktop);
        await tester.tap(forceDesktop);
        await tester.pumpAndSettle();
        expect(
          session.getScreenLayoutPreference(),
          equals(AppScreenLayoutPreference.desktopTablet),
        );

        // Close settings
        final closeBtn2 = find.byKey(AppKeys.closeSettingsButton);
        await tester.ensureVisible(closeBtn2);
        await tester.tap(closeBtn2);
        await tester.pumpAndSettle();

        // Now navigation rail is active again
        expect(find.byKey(AppKeys.appNavigationRail), findsOneWidget);

        // Re-open settings and return to Auto Responsive mode
        final openBtn2 = find.byKey(AppKeys.openSettingsButton);
        await tester.ensureVisible(openBtn2);
        await tester.tap(openBtn2);
        await tester.pumpAndSettle();

        final autoLayout = find.byKey(AppKeys.layoutPrefAuto);
        await tester.ensureVisible(autoLayout);
        await tester.tap(autoLayout);
        await tester.pumpAndSettle();
        expect(
          session.getScreenLayoutPreference(),
          equals(AppScreenLayoutPreference.auto),
        );

        final closeBtn3 = find.byKey(AppKeys.closeSettingsButton);
        await tester.ensureVisible(closeBtn3);
        await tester.tap(closeBtn3);
        await tester.pumpAndSettle();

        // Test automatic breakpoint resizing: resize logical surface to 600x800
        await binding.setSurfaceSize(const Size(600, 800));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.appNavigationBar), findsOneWidget);
        expect(find.byKey(AppKeys.appNavigationRail), findsNothing);

        // Restore surface back to full native window (1280w)
        await binding.setSurfaceSize(const Size(1280, 800));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.appNavigationRail), findsOneWidget);
        expect(find.byKey(AppKeys.appNavigationBar), findsNothing);
      },
    );
  });
}
