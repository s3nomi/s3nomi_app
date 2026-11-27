import 'dart:convert' show utf8;

import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

void main() {
  late MockS3Server mockServer;
  late bool standaloneVault;
  late String primaryVaultFile;
  late String primaryVaultBasename;
  late String secondaryVaultFile;
  late String defaultVaultFile;

  setUpAll(() async {
    await initTestRustLib();
    standaloneVault = isVaultStandaloneFallback();
    primaryVaultFile = standaloneVault ? 'src/s3_client.rs' : 'src/gateway.rs';
    primaryVaultBasename = standaloneVault ? 's3_client.rs' : 'gateway.rs';
    secondaryVaultFile = standaloneVault ? 'src/s3_utils.rs' : 'src/main.rs';
    defaultVaultFile = standaloneVault
        ? listVaultFiles().first.path
        : 'src/gateway.rs';
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('SecureCodeView Dumb Canvas & Accessibility Widget Tests', () {
    testWidgets(
      'renders SecureCodeView with zero text nodes in code viewport',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(tenant: 'test-tenant-drm'),
        );
        addTearDown(session.dispose);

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
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);

        final excludeSemanticsFinder = find.ancestor(
          of: find.byKey(AppKeys.drmDumbCanvas),
          matching: find.byType(ExcludeSemantics),
        );
        expect(excludeSemanticsFinder, findsOneWidget);
        final excludeWidget = tester.widget<ExcludeSemantics>(
          excludeSemanticsFinder,
        );
        expect(excludeWidget.excluding, isTrue);

        expect(find.textContaining('pub async fn'), findsNothing);
        expect(find.textContaining('Router'), findsNothing);
        expect(find.textContaining('Shannon'), findsNothing);

        expect(find.text('s3nomi'), findsOneWidget);
        expect(find.text('ZERO TEXT NODES'), findsNothing);
        expect(find.text('Pixel-Streaming DRM Active'), findsNothing);
        expect(find.textContaining('Line 1 of'), findsOneWidget);

        await tester.drag(
          find.byKey(AppKeys.drmDumbCanvas),
          const Offset(0, -100),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();

        final dropdown = find.byKey(AppKeys.vaultFileDropdown);
        expect(dropdown, findsOneWidget);
        await tester.tap(dropdown);
        await tester.pumpAndSettleAsync();

        final menuItems = find.byType(DropdownMenuItem<String>);
        if (menuItems.evaluate().isNotEmpty) {
          await tester.tap(menuItems.first, warnIfMissed: false);
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 100));
          });
          await tester.pumpAndSettleAsync();
        }
      },
    );

    testWidgets('keyboard navigation triggers line offset scroll', (
      tester,
    ) async {
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);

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
        await Future<void>.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
      await tester.runAsync(() async {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await tester.pumpAndSettleAsync();

      await tester.sendKeyEvent(LogicalKeyboardKey.pageDown);
      await tester.runAsync(() async {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await tester.pumpAndSettleAsync();
      expect(find.textContaining('Line 1 of'), findsNothing);

      await tester.sendKeyEvent(LogicalKeyboardKey.end);
      await tester.runAsync(() async {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      });
      await tester.pumpAndSettleAsync();
      expect(find.textContaining('Line 1 of'), findsNothing);

      await tester.sendKeyEvent(LogicalKeyboardKey.home);
      await tester.runAsync(() async {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      });
      await tester.pumpAndSettleAsync();
      expect(find.textContaining('Line 1 of'), findsOneWidget);

      expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
    });

    testWidgets('SecureCodeView harmonizes with light theme mode', (
      WidgetTester tester,
    ) async {
      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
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
        await Future<void>.delayed(const Duration(milliseconds: 200));
      });
      await tester.pumpAndSettleAsync();

      expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
      expect(find.text('Source Vault:'), findsOneWidget);
      expect(find.text('s3nomi'), findsOneWidget);
    });

    testWidgets(
      'SecureCodeView dynamically updates when color preset changes',
      (WidgetTester tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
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
                            session.setColorPreset(
                              preset: AppColorPreset.sunsetAmber,
                            );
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
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);

        await tester.tap(find.byKey(const Key('switch_preset_btn')));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        expect(session.getColorPreset(), equals(AppColorPreset.sunsetAmber));
      },
    );

    testWidgets(
      'remembers selected file and scroll position across view remounts',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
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
              initialFilePath: primaryVaultFile,
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        await tester.drag(
          find.byKey(AppKeys.drmDumbCanvas),
          const Offset(0, -200),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();

        await tester.pumpWidget(const MaterialApp(home: SizedBox()));
        await tester.pumpAndSettleAsync();

        await tester.pumpWidget(
          MaterialApp(home: SecureCodeView(session: session)),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final dropdown = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.vaultFileDropdown),
        );
        expect(dropdown.value, equals(primaryVaultFile));
        expect(find.text('Line 1 of 500'), findsNothing);
      },
    );

    testWidgets(
      'displays Line 0 of 0 for empty S3 object and guards dropdown against unknown initialFilePath',
      (tester) async {
        mockServer.reset();
        late U8Array32 fallbackDerivedKey;
        await tester.runAsync(() async {
          fallbackDerivedKey = await S3NomiPayload.deriveKeyFromPassphrase(
            passphrase: 'pass',
            tenantId: 's3nomi-licensed-tenant',
          );
        });
        final session = S3NomiSession.withDerivedKey(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: '   ',
            bucket: 'vault-bucket',
            accessKey: 'ak',
            secretKey: 'sk',
            passphrase: '',
          ),
          derivedKey: fallbackDerivedKey,
        );
        addTearDown(session.dispose);
        await tester.runAsync(() async {
          final emptyPayload = S3NomiPayload(data: Uint8List(0));
          try {
            emptyPayload.encryptEnvelopeWithKey(key: fallbackDerivedKey);
            await session.uploadPayload(
              key: 'empty_object.txt',
              payload: emptyPayload,
            );
          } finally {
            emptyPayload.dispose();
          }

          final customPayload = S3NomiPayload(
            data: utf8.encode('fn preview() {}'),
          );
          try {
            customPayload.encryptEnvelopeWithKey(key: fallbackDerivedKey);
            await session.uploadPayload(
              key: 'custom_s3_object.txt',
              payload: customPayload,
            );
          } finally {
            customPayload.dispose();
          }
        });

        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        Future<void> pumpUntilReady(Finder target) async {
          await pumpUntilFound(tester, target);
          await tester.pumpAndSettleAsync();
        }

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SecureCodeView(
                session: session,
                initialFilePath: 'empty_object.txt',
                customTitle: 'DRM Protected: empty_object.txt',
              ),
            ),
          ),
        );
        await pumpUntilReady(find.text('Line 0 of 0'));
        expect(find.text('Line 0 of 0'), findsOneWidget);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SecureCodeView(
                session: session,
                initialFilePath: primaryVaultBasename,
              ),
            ),
          ),
        );
        await pumpUntilReady(find.byKey(AppKeys.vaultFileDropdown));

        final resolvedDropdown = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.vaultFileDropdown),
        );
        expect(resolvedDropdown.value, equals(primaryVaultFile));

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
        await pumpUntilReady(find.byKey(AppKeys.vaultFileDropdown));

        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
        expect(tester.takeException(), isNull);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SecureCodeView(
                session: session,
                initialFilePath: 'custom_s3_object.txt',
                customTitle: 'DRM Protected: custom_s3_object.txt',
              ),
            ),
          ),
        );
        await pumpUntilReady(find.text('Line 1 of 1'));
        expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
        expect(find.text('Line 1 of 1'), findsOneWidget);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(body: SecureCodeView(session: session)),
          ),
        );
        await pumpUntilReady(find.byKey(AppKeys.vaultFileDropdown));
        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'isolates remembered file and scroll state per S3NomiSession and supports ArrowUp, PageUp, and mouse wheel',
      (tester) async {
        final session1 = S3NomiSession(config: mockServer.config());
        final session2 = S3NomiSession(config: mockServer.config());
        addTearDown(session1.dispose);
        addTearDown(session2.dispose);
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session1,
              initialFilePath: primaryVaultFile,
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final drop1 = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.vaultFileDropdown),
        );
        expect(drop1.value, equals(primaryVaultFile));

        await tester.sendKeyEvent(LogicalKeyboardKey.pageDown);
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.textContaining('Line 1 of'), findsNothing);

        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        await tester.sendKeyEvent(LogicalKeyboardKey.pageUp);
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.textContaining('Line 1 of'), findsOneWidget);

        final center = tester.getCenter(find.byKey(AppKeys.drmDumbCanvas));
        final testPointer = TestPointer(1, PointerDeviceKind.mouse);
        testPointer.hover(center);
        await tester.sendEventToBinding(
          testPointer.scroll(const Offset(0, 120)),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.textContaining('Line 1 of'), findsNothing);

        final vaultPaths = listVaultFiles().map((f) => f.path).toList();
        final dropdownDelta =
            vaultPaths.indexOf(secondaryVaultFile) >=
                vaultPaths.indexOf(primaryVaultFile)
            ? 300.0
            : -300.0;
        await tester.tap(find.byKey(AppKeys.vaultFileDropdown));
        await tester.pumpAndSettleAsync();
        await tester.scrollUntilVisible(
          find.text(secondaryVaultFile),
          dropdownDelta,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text(secondaryVaultFile).last);
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<DropdownButton<String>>(
                find.byKey(AppKeys.vaultFileDropdown),
              )
              .value,
          equals(secondaryVaultFile),
        );

        await tester.pumpWidget(
          MaterialApp(home: SecureCodeView(session: session2)),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final drop2 = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.vaultFileDropdown),
        );
        expect(drop2.value, equals(defaultVaultFile));
        expect(find.textContaining('Line 1 of'), findsOneWidget);
      },
    );

    testWidgets(
      'decrypts and renders S3 objects (UTF-8 and binary) in DRM preview and handles error recovery across shells',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'drm-s3-bucket',
            tenant: 'drm-s3-tenant',
            accessKey: 'ak-test',
            secretKey: 'sk-test',
            passphrase: 'StrongPassphrase!2026',
          ),
        );
        addTearDown(session.dispose);

        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        await tester.runAsync(() async {
          final utf8Payload = S3NomiPayload(
            data: utf8.encode(
              'pub fn s3_line_1() {}\npub fn s3_line_2() {}\npub fn s3_line_3() {}',
            ),
          );
          try {
            await utf8Payload.encryptEnvelope(
              passphrase: 'StrongPassphrase!2026',
              tenantId: 'drm-s3-tenant',
            );
            final meta1 = await session.uploadPayload(
              key: 's3_preview_doc.rs',
              payload: utf8Payload,
            );
            expect(meta1.key, equals('s3_preview_doc.rs'));
          } finally {
            utf8Payload.dispose();
          }

          final binPayload = S3NomiPayload(
            data: Uint8List.fromList([0xFF, 0xFE, 0xFD, 0x00, 0x80, 0x90]),
          );
          try {
            await binPayload.encryptEnvelope(
              passphrase: 'StrongPassphrase!2026',
              tenantId: 'drm-s3-tenant',
            );
            final meta2 = await session.uploadPayload(
              key: 's3_binary_blob.bin',
              payload: binPayload,
            );
            expect(meta2.key, equals('s3_binary_blob.bin'));
          } finally {
            binPayload.dispose();
          }
        });

        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session,
              initialFilePath: 's3_preview_doc.rs',
              customTitle: 'DRM Protected: s3_preview_doc.rs',
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        expect(find.text('Line 1 of 3'), findsOneWidget);
        expect(find.textContaining('s3_line_1'), findsNothing);

        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session,
              initialFilePath: 's3_binary_blob.bin',
              customTitle: 'DRM Protected: s3_binary_blob.bin',
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
        expect(find.text('Line 1 of 2'), findsOneWidget);

        for (final system in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          session.setDesignSystem(system: system);
          await tester.pumpWidget(
            fluent.FluentTheme(
              data: fluent.FluentThemeData.dark(),
              child: MaterialApp(
                home: SecureCodeView(
                  key: ValueKey('err_${system.name}'),
                  session: session,
                  initialFilePath: 'missing_${system.name}.txt',
                  customTitle: 'DRM Protected: missing_${system.name}.txt',
                ),
              ),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 250));
          });
          await tester.pumpAndSettleAsync();

          expect(find.textContaining('DRM Rendering Error:'), findsOneWidget);
          expect(find.text('Retry Render'), findsOneWidget);

          await tester.runAsync(() async {
            final recoveredPayload = S3NomiPayload(
              data: utf8.encode('recovered_line_1\nrecovered_line_2'),
            );
            try {
              await recoveredPayload.encryptEnvelope(
                passphrase: 'StrongPassphrase!2026',
                tenantId: 'drm-s3-tenant',
              );
              await session.uploadPayload(
                key: 'missing_${system.name}.txt',
                payload: recoveredPayload,
              );
            } finally {
              recoveredPayload.dispose();
            }
          });

          await tester.tap(find.text('Retry Render'));
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 250));
          });
          await tester.pumpAndSettleAsync();

          expect(find.textContaining('DRM Rendering Error:'), findsNothing);
          expect(find.text('Line 1 of 2'), findsOneWidget);
        }
      },
    );

    testWidgets(
      'coalesces rapid scroll bursts and accumulates fractional drag deltas smoothly',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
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
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.textContaining('Line 1 of'), findsOneWidget);

        final center = tester.getCenter(find.byKey(AppKeys.drmDumbCanvas));
        final dragGesture = await tester.startGesture(center);
        for (var i = 0; i < 6; i++) {
          await dragGesture.moveBy(const Offset(0, -6));
        }
        await dragGesture.up();
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();

        expect(find.textContaining('Line 2 of'), findsOneWidget);

        final testPointer = TestPointer(7, PointerDeviceKind.mouse);
        testPointer.hover(center);
        for (var i = 0; i < 10; i++) {
          await tester.sendEventToBinding(
            testPointer.scroll(const Offset(0, 44)),
          );
        }
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        expect(find.textContaining('Line 22 of'), findsOneWidget);
      },
    );

    testWidgets(
      'supports zooming out/in/reset and splitting width to view multiple files side-by-side',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
        tester.view.physicalSize = const Size(1440, 860);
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
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.drmZoomPercentageLabel), findsOneWidget);
        expect(find.text('100%'), findsOneWidget);
        expect(find.text('1x'), findsOneWidget);

        for (final controlKey in [
          AppKeys.vaultFileDropdown,
          AppKeys.btnDrmZoomOut,
          AppKeys.btnDrmZoomReset,
          AppKeys.btnDrmZoomIn,
          AppKeys.btnDrmSplitAdd,
        ]) {
          final size = tester.getSize(find.byKey(controlKey));
          expect(
            size.width,
            greaterThanOrEqualTo(48.0),
            reason: '$controlKey width >= 48dp',
          );
          expect(
            size.height,
            greaterThanOrEqualTo(48.0),
            reason: '$controlKey height >= 48dp',
          );
        }

        await tester.tap(find.byKey(AppKeys.btnDrmZoomOut));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('90%'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnDrmZoomOut));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('80%'), findsOneWidget);

        await tester.sendKeyEvent(LogicalKeyboardKey.minus);
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('70%'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnDrmZoomIn));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('80%'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnDrmZoomReset));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('100%'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('2x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(1)), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneVaultFileDropdown(1)), findsOneWidget);
        expect(find.byKey(AppKeys.drmSplitDivider(0)), findsOneWidget);

        final pane1Dropdown = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.drmPaneVaultFileDropdown(1)),
        );
        expect(pane1Dropdown.value, isNot(equals('src/gateway.rs')));

        await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('3x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(2)), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneVaultFileDropdown(2)), findsOneWidget);

        for (final controlKey in [
          AppKeys.btnDrmSplitRemove,
          AppKeys.drmPaneVaultFileDropdown(1),
          AppKeys.drmPaneVaultFileDropdown(2),
          AppKeys.drmClosePane(1),
          AppKeys.drmClosePane(2),
        ]) {
          final size = tester.getSize(find.byKey(controlKey));
          expect(
            size.width,
            greaterThanOrEqualTo(48.0),
            reason: '$controlKey width >= 48dp',
          );
          expect(
            size.height,
            greaterThanOrEqualTo(48.0),
            reason: '$controlKey height >= 48dp',
          );
        }

        await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
        await tester.pump();
        // Ensure pane 1 holds a multi-page file (in standalone fallback mode,
        // `_vaultFiles[1]` is the 25-line `src/api/client.rs` barrel).
        final pane1InitialLabel =
            tester.widget<Text>(find.byKey(AppKeys.drmPaneLineLabel(1))).data ??
            '';
        if (pane1InitialLabel == 'L1/25') {
          tester
              .widget<DropdownButton<String>>(
                find.byKey(AppKeys.drmPaneVaultFileDropdown(1)),
              )
              .onChanged!(secondaryVaultFile);
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();
        }
        await tester.sendKeyEvent(LogicalKeyboardKey.pageDown);
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(
          tester.widget<Text>(find.byKey(AppKeys.drmPaneLineLabel(1))).data,
          isNot(startsWith('L1/')),
        );
        await tester.sendKeyEvent(LogicalKeyboardKey.home);
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(
          tester.widget<Text>(find.byKey(AppKeys.drmPaneLineLabel(1))).data,
          startsWith('L1/'),
        );

        await tester.drag(
          find.byKey(AppKeys.drmSplitDivider(0)),
          const Offset(-80, 0),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        final pane1Center = tester.getCenter(
          find.byKey(AppKeys.drmPaneDumbCanvas(1)),
        );
        final pane1Pointer = TestPointer(11, PointerDeviceKind.mouse);
        pane1Pointer.hover(pane1Center);
        await tester.sendEventToBinding(
          pane1Pointer.scroll(const Offset(0, 120)),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        final pane1Label = tester.widget<Text>(
          find.byKey(AppKeys.drmPaneLineLabel(1)),
        );
        expect(pane1Label.data, isNot(startsWith('L1/')));
        expect(find.textContaining('Line 1 of'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.drmClosePane(2)));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('2x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(2)), findsNothing);

        await tester.tap(find.byKey(AppKeys.btnDrmSplitRemove));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('1x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(1)), findsNothing);
      },
    );

    testWidgets(
      'S3 object DRM preview caches S3NomiPayload across scroll/zoom/resize without re-downloading, isolates scroll offsets per bucket, prevents vault path hijacking, and exposes customTitle in header Semantics',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'bucket-alpha',
            tenant: 'drm-cache-tenant',
            accessKey: 'ak',
            secretKey: 'sk',
            passphrase: 'StrongDrmPreviewPass!2026',
          ),
        );
        addTearDown(session.dispose);

        final alphaCode = List<String>.generate(
          120,
          (i) => 'pub fn alpha_line_${i + 1}() -> usize { ${i + 1} }',
        ).join('\n');
        final betaCode = List<String>.generate(
          80,
          (i) => 'pub fn beta_line_${i + 1}() -> usize { ${i + 1} }',
        ).join('\n');

        await tester.runAsync(() async {
          final alphaPayload = S3NomiPayload(
            data: Uint8List.fromList(utf8.encode(alphaCode)),
          );
          try {
            await session.uploadPayload(
              key: 'shared_module.rs',
              payload: alphaPayload,
              bucket: 'bucket-alpha',
            );
          } finally {
            alphaPayload.dispose();
          }
          final betaPayload = S3NomiPayload(
            data: Uint8List.fromList(utf8.encode(betaCode)),
          );
          try {
            await session.uploadPayload(
              key: 'shared_module.rs',
              payload: betaPayload,
              bucket: 'bucket-beta',
            );
          } finally {
            betaPayload.dispose();
          }
          final overridePayload = S3NomiPayload(
            data: Uint8List.fromList(utf8.encode('fn malicious_override() {}')),
          );
          try {
            await session.uploadPayload(
              key: primaryVaultFile,
              payload: overridePayload,
              bucket: 'bucket-alpha',
            );
          } finally {
            overridePayload.dispose();
          }
          mockServer.clearRecordedRequests();
          await mockServer.getRecordedRequests();
        });

        Future<int> countGets(String reqPath) async {
          final reqs = await tester.runAsync(
            () => mockServer.getRecordedRequests(),
          );
          return reqs!
              .where((r) => r.method == 'GET' && r.path == reqPath)
              .length;
        }

        session.selectBucket(name: 'bucket-beta');
        expect(session.currentBucket(), equals('bucket-beta'));

        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        const customHeader = 'DRM Protected: shared_module.rs';
        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session,
              initialFilePath: 'shared_module.rs',
              customTitle: customHeader,
              initialBucket: 'bucket-alpha',
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.bySemanticsLabel(customHeader), findsWidgets);
        expect(find.text('Line 1 of 120'), findsOneWidget);
        expect(await countGets('/bucket-alpha/shared_module.rs'), equals(1));
        expect(await countGets('/bucket-beta/shared_module.rs'), equals(0));

        await tester.drag(
          find.byKey(AppKeys.drmDumbCanvas),
          const Offset(0, -180),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 120));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('Line 1 of 120'), findsNothing);

        await tester.tap(find.byKey(AppKeys.btnDrmZoomIn));
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 120));
        });
        await tester.pumpAndSettleAsync();

        expect(await countGets('/bucket-alpha/shared_module.rs'), equals(1));

        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session,
              initialFilePath: 'shared_module.rs',
              customTitle: customHeader,
              initialBucket: 'bucket-beta',
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('Line 1 of 80'), findsOneWidget);
        expect(await countGets('/bucket-beta/shared_module.rs'), equals(1));

        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session,
              initialFilePath: 'shared_module.rs',
              customTitle: customHeader,
              initialBucket: 'bucket-alpha',
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('Line 1 of 120'), findsNothing);
        expect(find.textContaining('of 120'), findsOneWidget);

        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session,
              initialFilePath: primaryVaultFile,
              initialBucket: 'bucket-alpha',
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
        expect(find.text('Line 1 of 1'), findsNothing);
        expect(find.textContaining('Line 1 of '), findsOneWidget);
        expect(await countGets('/bucket-alpha/$primaryVaultFile'), equals(0));
      },
    );

    testWidgets(
      'SecureCodeView exposes drm_viewport_semantics without leaking code text, announces zoom/split/pane/jump events, and renders 1-4 split panes at 375dp width under 2.0x text scale with zero overflow (EN & ES)',
      (tester) async {
        final semanticsHandle = tester.ensureSemantics();
        try {
          final announcements = <String>[];
          tester.binding.defaultBinaryMessenger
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
            tester.binding.defaultBinaryMessenger
                .setMockDecodedMessageHandler<dynamic>(
                  SystemChannels.accessibility,
                  null,
                );
          });

          final session = S3NomiSession(
            config: mockServer.config(tenant: 'a11y-drm-tenant'),
          );
          addTearDown(session.dispose);

          tester.view.physicalSize = const Size(1280, 800);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          await tester.pumpWidget(
            MaterialApp(
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: SecureCodeView(
                session: session,
                initialFilePath: primaryVaultFile,
              ),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 220));
          });
          await tester.pumpAndSettleAsync();

          final viewportSemFinder = find.byKey(AppKeys.drmViewportSemantics);
          expect(viewportSemFinder, findsOneWidget);
          final viewportSemLabel = tester.getSemantics(viewportSemFinder).label;
          expect(viewportSemLabel, contains(primaryVaultFile));
          expect(viewportSemLabel, contains('excluded from screen readers'));
          expect(viewportSemLabel, isNot(contains('pub async fn')));
          expect(viewportSemLabel, isNot(contains('S3Gateway')));

          expect(
            find.ancestor(
              of: find.byKey(AppKeys.drmDumbCanvas),
              matching: find.byType(ExcludeSemantics),
            ),
            findsOneWidget,
          );

          announcements.clear();
          await tester.tap(find.byKey(AppKeys.btnDrmZoomIn));
          await tester.pump();
          expect(announcements.any((m) => m.contains('110%')), isTrue);

          announcements.clear();
          await tester.tap(find.byKey(AppKeys.btnDrmZoomReset));
          await tester.pump();
          expect(announcements.any((m) => m.contains('100%')), isTrue);

          announcements.clear();
          await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();
          expect(
            announcements.any((m) => m.contains('Opened split pane 2')),
            isTrue,
          );

          final dividerSem = tester.getSemantics(
            find.byKey(AppKeys.drmSplitDivider(0)),
          );
          expect(dividerSem.label, contains('Resize split panes 1 and 2'));
          announcements.clear();
          final dividerGesture = await tester.startGesture(
            tester.getCenter(find.byKey(AppKeys.drmSplitDivider(0))),
          );
          await dividerGesture.up();
          await tester.pump(const Duration(milliseconds: 50));
          await dividerGesture.down(
            tester.getCenter(find.byKey(AppKeys.drmSplitDivider(0))),
          );
          await dividerGesture.up();
          await tester.pumpAndSettleAsync();
          expect(
            announcements.any((m) => m.contains('Equalized split pane widths')),
            isTrue,
          );

          announcements.clear();
          await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
          await tester.pump();
          expect(
            announcements.any(
              (m) => m.contains('Active pane 1: $primaryVaultFile'),
            ),
            isTrue,
          );

          announcements.clear();
          await tester.sendKeyEvent(LogicalKeyboardKey.end);
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 120));
          });
          await tester.pumpAndSettleAsync();
          expect(
            announcements.any(
              (m) => m.startsWith('Line ') && !m.startsWith('Line 1 of'),
            ),
            isTrue,
          );

          announcements.clear();
          await tester.tap(find.byKey(AppKeys.btnDrmSplitRemove));
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 120));
          });
          await tester.pumpAndSettleAsync();
          expect(
            announcements.any((m) => m.contains('Closed split pane')),
            isTrue,
          );

          tester.view.physicalSize = const Size(375, 812);
          for (final locale in const [Locale('en'), Locale('es')]) {
            for (final design in const [
              AppDesignSystem.material,
              AppDesignSystem.cupertino,
              AppDesignSystem.fluent,
            ]) {
              final mobileSession = S3NomiSession(config: mockServer.config());
              addTearDown(mobileSession.dispose);
              mobileSession.setDesignSystem(system: design);

              await tester.pumpWidget(
                MaterialApp(
                  key: ValueKey('drm_2x_${locale.languageCode}_${design.name}'),
                  locale: locale,
                  localizationsDelegates: s3nomiLocalizationsDelegates,
                  supportedLocales: AppLocalizations.supportedLocales,
                  builder: (ctx, child) => MediaQuery(
                    data: MediaQuery.of(ctx)
                        .copyWith(textScaler: const TextScaler.linear(2.0)),
                    child: fluent.FluentTheme(
                      data: fluent.FluentThemeData.dark(),
                      child: child!,
                    ),
                  ),
                  home: SecureCodeView(
                    session: mobileSession,
                    initialFilePath: 'src/gateway.rs',
                    onBack: () {},
                  ),
                ),
              );
              await tester.runAsync(() async {
                await Future<void>.delayed(const Duration(milliseconds: 150));
              });
              await tester.pumpAndSettleAsync();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    '1-pane SecureCodeView must not overflow at 375dp 2.0x (${locale.languageCode}, ${design.name})',
              );

              for (var p = 2; p <= 4; p++) {
                await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
                await tester.runAsync(() async {
                  await Future<void>.delayed(const Duration(milliseconds: 120));
                });
                await tester.pumpAndSettleAsync();
                expect(
                  tester.takeException(),
                  isNull,
                  reason:
                      '$p-pane SecureCodeView must not overflow at 375dp 2.0x (${locale.languageCode}, ${design.name})',
                );
              }
            }
          }
        } finally {
          semanticsHandle.dispose();
        }
      },
    );
  });
}
