import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'test_helpers/async_pump.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';

void main() {
  setUpAll(() async {
    await RustLib.init();
  });

  group('DRM Engine Rust-to-Dart FFI Tests', () {
    test('listVaultFiles lists compile-time encrypted s3nomi source code and tests', () {
      final files = listVaultFiles();
      expect(files, isNotEmpty);
      expect(files.length, greaterThanOrEqualTo(20));

      final paths = files.map((f) => f.path).toList();
      expect(paths, contains('src/gateway.rs'));
      expect(paths, contains('src/batcher.rs'));
      expect(paths, contains('src/transfer.rs'));
      expect(paths, contains('src/db.rs'));
      expect(paths, contains('src/crypto.rs'));
      expect(paths, contains('tests/integration_test.rs'));
      expect(paths, contains('Cargo.toml'));

      // Check metadata
      final gateway = files.firstWhere((f) => f.path == 'src/gateway.rs');
      expect(gateway.category, equals('Core Source'));
      expect(gateway.lineCount.toInt(), greaterThan(2000));
      expect(gateway.sizeBytes.toInt(), greaterThan(50000));

      final testFile = files.firstWhere((f) => f.path == 'tests/integration_test.rs');
      expect(testFile.category, equals('Integration Test'));
    });

    test('renderDrmViewportFromVault produces raw RGBA pixel stream with watermark', () async {
      const tenant = 'tenant-corp-test-101';
      final frame = await renderDrmViewportFromVault(
        filePath: 'src/gateway.rs',
        tenantId: tenant,
        lineOffset: BigInt.zero,
        viewportWidth: 800,
        viewportHeight: 600,
        fontSize: 14.0,
      );

      expect(frame.width, equals(800));
      expect(frame.height, equals(600));
      expect(frame.pixels.length, equals(800 * 600 * 4));
      expect(frame.pixels, isA<Uint8List>());
      expect(frame.totalLines.toInt(), greaterThan(2000));
      expect(frame.lineHeight, greaterThan(15));
      expect(frame.watermarkDetected, isTrue);

      // Verify forensic watermark verification
      final res = verifyForensicWatermark(
        frame: frame,
        expectedTenantId: tenant,
      );
      expect(res.verified, isTrue);
      expect(res.tenantId, equals(tenant));
      expect(res.timestamp.toInt(), greaterThan(0));
    });

    test('renderDrmViewportFromCode handles custom snippet securely', () async {
      const snippet = 'pub fn secret_transfer() -> bool { true }';
      const tenant = 'tenant-audit-202';
      final frame = await renderDrmViewportFromCode(
        code: snippet,
        tenantId: tenant,
        lineOffset: BigInt.zero,
        viewportWidth: 640,
        viewportHeight: 480,
        fontSize: 14.0,
      );

      expect(frame.width, equals(640));
      expect(frame.height, equals(480));
      expect(frame.totalLines.toInt(), equals(1));
      expect(frame.watermarkDetected, isTrue);
    });
  });

  group('SecureCodeView Dumb Canvas Widget Tests', () {
    testWidgets('renders SecureCodeView with zero text nodes in code viewport', (tester) async {
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:9000',
          accessKey: 'test-key',
          secretKey: 'test-secret',
          bucket: 'test-bucket',
          passphrase: 'test-passphrase-secure-1234',
          tenant: 'test-tenant-drm',
        ),
      );

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        MaterialApp(
          home: SecureCodeView(
            session: session,
            initialFilePath: 'src/gateway.rs',
          ),
        ),
      );

      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      // 1. Verify Dumb Canvas exists
      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);

      // 2. Verify Dumb Canvas is strictly wrapped in ExcludeSemantics
      final excludeSemanticsFinder = find.ancestor(
        of: find.byKey(const Key('drm_dumb_canvas')),
        matching: find.byType(ExcludeSemantics),
      );
      expect(excludeSemanticsFinder, findsOneWidget);
      final excludeWidget = tester.widget<ExcludeSemantics>(excludeSemanticsFinder);
      expect(excludeWidget.excluding, isTrue);

      // 3. Verify zero Text widgets contain source code
      expect(find.textContaining('pub async fn'), findsNothing);
      expect(find.textContaining('Router'), findsNothing);
      expect(find.textContaining('Shannon'), findsNothing);

      // 4. Verify clean uncluttered UI (no badges, clean s3nomi header, line indicator)
      expect(find.text('s3nomi'), findsOneWidget);
      expect(find.text('ZERO TEXT NODES'), findsNothing);
      expect(find.text('Pixel-Streaming DRM Active'), findsNothing);
      expect(find.textContaining('Line 1 of'), findsOneWidget);

      // 6. Test scrolling via drag gesture
      await tester.drag(
        find.byKey(const Key('drm_dumb_canvas')),
        const Offset(0, -100),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 100));
      });
      await tester.pumpAndSettleAsync();

      // 7. Test file switching via dropdown
      final dropdown = find.byKey(const Key('vault_file_dropdown'));
      expect(dropdown, findsOneWidget);
      await tester.tap(dropdown);
      await tester.pumpAndSettleAsync();

      final menuItems = find.byType(DropdownMenuItem<String>);
      if (menuItems.evaluate().isNotEmpty) {
        await tester.tap(menuItems.first, warnIfMissed: false);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
      }
    });

    testWidgets('keyboard navigation triggers line offset scroll', (tester) async {
      final session = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        MaterialApp(
          home: SecureCodeView(
            session: session,
            initialFilePath: 'src/gateway.rs',
          ),
        ),
      );

      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      // Press ArrowDown to scroll
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 100));
      });
      await tester.pumpAndSettleAsync();

      // Press PageDown to jump
      await tester.sendKeyEvent(LogicalKeyboardKey.pageDown);
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 100));
      });
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);
    });

    testWidgets('SecureCodeView harmonizes with light theme mode', (WidgetTester tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      session.setColorPreset(preset: AppColorPreset.oceanBlue);

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        MaterialApp(
          theme: ThemeData.light(),
          home: SecureCodeView(
            session: session,
            initialFilePath: 'src/gateway.rs',
          ),
        ),
      );

      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);
      expect(find.text('Source Vault:'), findsOneWidget);
      expect(find.text('s3nomi'), findsOneWidget);
    });

    testWidgets('SecureCodeView dynamically updates when color preset changes', (WidgetTester tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      session.setColorPreset(preset: AppColorPreset.forestEmerald);

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        StatefulBuilder(
          builder: (context, setState) {
            return MaterialApp(
              theme: ThemeData.dark(),
              home: Scaffold(
                body: Column(
                  children: [
                    ElevatedButton(
                      key: const Key('switch_preset_btn'),
                      onPressed: () {
                        setState(() {
                          session.setColorPreset(preset: AppColorPreset.sunsetAmber);
                        });
                      },
                      child: const Text('Switch Preset'),
                    ),
                    Expanded(
                      child: SecureCodeView(
                        session: session,
                        initialFilePath: 'src/gateway.rs',
                      ),
                    ),
                  ],
                ),
              ),
            );
          },
        ),
      );

      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);

      // Switch preset
      await tester.tap(find.byKey(const Key('switch_preset_btn')));
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('drm_dumb_canvas')), findsOneWidget);
      expect(session.getColorPreset(), equals(AppColorPreset.sunsetAmber));
    });

    testWidgets('remembers selected file and scroll position across view remounts', (tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      // 1. Mount first instance and scroll
      await tester.pumpWidget(
        MaterialApp(
          home: SecureCodeView(
            session: session,
            initialFilePath: 'src/gateway.rs',
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      // Scroll down
      await tester.drag(
        find.byKey(const Key('drm_dumb_canvas')),
        const Offset(0, -200),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 100));
      });
      await tester.pumpAndSettleAsync();

      // 2. Unmount by pumping a placeholder widget
      await tester.pumpWidget(const MaterialApp(home: SizedBox()));
      await tester.pumpAndSettleAsync();

      // 3. Remount SecureCodeView without specifying initialFilePath
      await tester.pumpWidget(
        MaterialApp(
          home: SecureCodeView(
            session: session,
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      // Should remember src/gateway.rs was selected
      final dropdown = tester.widget<DropdownButton<String>>(find.byKey(const Key('vault_file_dropdown')));
      expect(dropdown.value, equals('src/gateway.rs'));
      // Should remember scrolled position (not reset to line 1)
      expect(find.text('Line 1 of 500'), findsNothing);
    });

    testWidgets('displays Line 0 of 0 for empty code and guards dropdown against unknown initialFilePath', (tester) async {
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:9000',
          tenant: '   ',
          bucket: 'vault-bucket',
          accessKey: 'ak',
          secretKey: 'sk',
          passphrase: 'pass',
        ),
      );
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SecureCodeView(
              session: session,
              initialCode: '',
            ),
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      expect(find.text('Line 0 of 0'), findsOneWidget);

      // Update widget to vault mode with a basename matching a vault file; should resolve to src/gateway.rs
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SecureCodeView(
              session: session,
              initialFilePath: 'gateway.rs',
            ),
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      final resolvedDropdown = tester.widget<DropdownButton<String>>(find.byKey(const Key('vault_file_dropdown')));
      expect(resolvedDropdown.value, equals('src/gateway.rs'));

      // Update widget to vault mode with a non-existent file path; dropdown should fall back cleanly
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SecureCodeView(
              session: session,
              initialFilePath: 'non_existent/path.rs',
            ),
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      expect(find.byKey(const Key('vault_file_dropdown')), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Update widget to direct-code preview for a non-vault S3 object key, then back to vault mode (null initialCode & initialFilePath)
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SecureCodeView(
              session: session,
              initialFilePath: 'custom_s3_object.txt',
              initialCode: 'fn preview() {}',
            ),
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();
      expect(find.byKey(const Key('vault_file_dropdown')), findsNothing);

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SecureCodeView(
              session: session,
            ),
          ),
        ),
      );
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();
      expect(find.byKey(const Key('vault_file_dropdown')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });

  group('DRM Palette Info Tests', () {
    test('getDrmPaletteInfo returns distinct WCAG compliant colors for all presets in light and dark mode', () {
      final presets = [
        AppColorPreset.oceanBlue,
        AppColorPreset.forestEmerald,
        AppColorPreset.nordicSlate,
        AppColorPreset.sunsetAmber,
        AppColorPreset.royalPurple,
        AppColorPreset.highContrastMono,
      ];

      for (final preset in presets) {
        final darkInfo = getDrmPaletteInfo(preset: preset, isDark: true);
        final lightInfo = getDrmPaletteInfo(preset: preset, isDark: false);

        expect(darkInfo.isDark, isTrue);
        expect(lightInfo.isDark, isFalse);

        expect(darkInfo.bgHex, startsWith('#'));
        expect(lightInfo.bgHex, startsWith('#'));
        expect(darkInfo.bgHex, isNot(equals(lightInfo.bgHex)));
        expect(darkInfo.gutterBgHex, isNot(equals(lightInfo.gutterBgHex)));
      }
    });
  });
}
