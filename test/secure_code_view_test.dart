import 'dart:convert' show utf8;
import 'dart:io';
import 'dart:typed_data' show BytesBuilder, Uint8List;

import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/gestures.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/utils/accessibility.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';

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
    secondaryVaultFile = standaloneVault ? 'src/lib.rs' : 'src/main.rs';
    defaultVaultFile = standaloneVault
        ? listVaultFiles().first.path
        : 'src/gateway.rs';
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('DRM Engine Rust-to-Dart FFI Tests', () {
    test('listVaultFiles lists compile-time encrypted s3nomi source code and tests', () {
      final files = listVaultFiles();
      expect(files, isNotEmpty);

      final paths = files.map((f) => f.path).toList();
      if (!standaloneVault) {
        expect(files.length, greaterThanOrEqualTo(20));
        expect(paths, contains('src/gateway.rs'));
        expect(paths, contains('src/batcher.rs'));
        expect(
          paths,
          anyOf(contains('src/transfer.rs'), contains('src/transfer/mod.rs')),
        );
        expect(paths, contains('src/db.rs'));
        expect(paths, contains('src/crypto.rs'));
        expect(paths, contains('tests/integration_test.rs'));
        expect(paths, contains('Cargo.toml'));

        final gateway = files.firstWhere((f) => f.path == 'src/gateway.rs');
        expect(gateway.category, equals('Core Source'));
        expect(gateway.lineCount.toInt(), greaterThan(200));
        expect(gateway.sizeBytes.toInt(), greaterThan(10000));

        final testFile = files.firstWhere(
          (f) => f.path == 'tests/integration_test.rs',
        );
        expect(testFile.category, equals('Integration Test'));

        final dbFile = files.firstWhere((f) => f.path == 'src/db.rs');
        expect(
          dbFile.summary,
          equals('Fjall LSM-tree state database actor and metadata repository'),
        );
      } else {
        expect(files.length, greaterThanOrEqualTo(10));
        expect(paths, contains('src/lib.rs'));
        expect(paths, contains('src/s3_client.rs'));
        expect(paths, contains('Cargo.toml'));
        expect(paths, isNot(contains('src/frb_generated.rs')));
      }
      for (final file in files) {
        expect(
          file.summary.toLowerCase(),
          isNot(contains('sqlite')),
          reason:
              'Vault summary for ${file.path} must describe Fjall, not SQLite',
        );
      }
    });

    test(
      'legacy template shims and SQLite docs are absent from repository',
      () {
        expect(File('rust/src/api/simple.rs').existsSync(), isFalse);
        expect(File('lib/src/rust/api/simple.dart').existsSync(), isFalse);
        expect(File('lib/src/models/app_state.dart').existsSync(), isFalse);

        for (final docPath in [
          'rust/build.rs',
          'AGENT.md',
          'README.md',
          'SETUP.md',
        ]) {
          final content = File(docPath).readAsStringSync();
          expect(
            content.toLowerCase(),
            isNot(contains('sqlite')),
            reason: '$docPath must not reference SQLite',
          );
          expect(
            content,
            isNot(contains('.sqlx')),
            reason: '$docPath must not reference .sqlx',
          );
          expect(
            content,
            isNot(contains('migrations/')),
            reason: '$docPath must not reference migrations/',
          );
          expect(
            content,
            isNot(contains('init_db.sh')),
            reason: '$docPath must not reference init_db.sh',
          );
        }
      },
    );

    test('renderDrmViewportFromVault produces raw RGBA pixel stream with watermark', () async {
      const tenant = 'tenant-corp-test-101';
      final frame = await renderDrmViewportFromVault(
        filePath: primaryVaultFile,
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
      expect(
        frame.totalLines.toInt(),
        greaterThan(standaloneVault ? 100 : 200),
      );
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

    test('renderDrmViewportFromPayload and renderDrmViewportFromS3Object rasterize without exposing plaintext strings to Dart', () async {
      const snippet = 'pub fn secret_transfer() -> bool { true }';
      const tenant = 'tenant-audit-202';
      final payload = S3NomiPayload(data: utf8.encode(snippet));
      addTearDown(payload.dispose);
      final frame = await renderDrmViewportFromPayload(
        payload: payload,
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

      final verified = verifyForensicWatermark(
        frame: frame,
        expectedTenantId: tenant,
      );
      expect(verified.verified, isTrue);
      expect(verified.tenantId, equals(tenant));

      // Verify binary payload > 4096 bytes formats hex/ASCII dump with truncation in Rust
      final largeBinary = Uint8List(4100);
      largeBinary.fillRange(0, largeBinary.length, 0xFE);
      final binPayload = S3NomiPayload(data: largeBinary);
      addTearDown(binPayload.dispose);
      final binFrame = await renderDrmViewportFromPayload(
        payload: binPayload,
        tenantId: tenant,
        lineOffset: BigInt.zero,
        viewportWidth: 640,
        viewportHeight: 480,
        fontSize: 14.0,
      );
      expect(binFrame.totalLines.toInt(), equals(258));
      expect(binFrame.watermarkDetected, isTrue);
    });

    test('zero-plaintext-in-Dart-heap DRM surface is enforced across FFI and SecureCodeView', () {
      final drmFfiSource = File('lib/src/rust/api/drm.dart').readAsStringSync();
      expect(drmFfiSource, isNot(contains('renderDrmViewportFromCode')));
      expect(drmFfiSource, contains('renderDrmViewportFromPayload'));
      expect(drmFfiSource, contains('renderDrmViewportFromS3Object'));

      final secureCodeDir = Directory('lib/src/views/secure_code');
      expect(secureCodeDir.existsSync(), isTrue);
      final secureCodeModuleFiles = secureCodeDir
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(secureCodeModuleFiles.length, greaterThanOrEqualTo(4));

      for (final file in [
        File('lib/src/views/secure_code_view.dart'),
        ...secureCodeModuleFiles,
      ]) {
        final secureViewSource = file.readAsStringSync();
        expect(
          secureViewSource,
          isNot(contains('renderDrmViewportFromCode')),
          reason: '${file.path} must not call renderDrmViewportFromCode',
        );
        expect(
          secureViewSource,
          isNot(contains('initialCode')),
          reason: '${file.path} must not accept plaintext initialCode',
        );
        expect(
          secureViewSource,
          isNot(contains('_directCode')),
          reason: '${file.path} must not retain plaintext _directCode',
        );
        expect(
          secureViewSource,
          isNot(contains('_decodePayloadBytes')),
          reason: '${file.path} must not decode payload bytes in Dart',
        );
        expect(
          secureViewSource,
          isNot(contains('_s3ObjectCodeCache')),
          reason: '${file.path} must not cache plaintext strings in Dart heap',
        );
      }

      final clientFfiSource = File('lib/src/rust/api/client.dart')
          .readAsStringSync();
      expect(clientFfiSource, isNot(contains('putObjectSync')));
      expect(clientFfiSource, isNot(contains('createObjectFromPayload')));
      expect(clientFfiSource, isNot(contains('autofillTestCredentials')));

      final connectionDir = Directory('lib/src/views/connection');
      expect(connectionDir.existsSync(), isTrue);
      final connectionModuleFiles = connectionDir
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(connectionModuleFiles.length, greaterThanOrEqualTo(5));
      for (final file in [
        File('lib/src/views/connection_view.dart'),
        ...connectionModuleFiles,
      ]) {
        final connectionViewSource = file.readAsStringSync();
        expect(
          connectionViewSource,
          isNot(contains('_enterOfflineSandbox')),
          reason: '${file.path} must not contain _enterOfflineSandbox',
        );
        expect(
          connectionViewSource,
          isNot(contains('btn_offline_demo')),
          reason: '${file.path} must not contain btn_offline_demo',
        );
      }
    });

    test('DRM Code Vault enforces compile-time split-XOR key shares, per-file nonces, and runtime anti-debugging guards', () async {
      final buildRsSource = File('rust/build.rs').readAsStringSync();
      expect(
        buildRsSource,
        isNot(contains('S3NOMI_DRM_PROTECTED_VAULT_KEY__')),
      );
      expect(buildRsSource, isNot(contains('s3nomi-drm-vault-aead-v1:')));
      expect(buildRsSource, contains('vault_key_share_1'));
      expect(buildRsSource, contains('vault_key_share_2'));
      expect(buildRsSource, contains('vault_key_share_3'));
      expect(buildRsSource, contains('vault_key_share_4'));
      expect(buildRsSource, contains('pub nonce: [u8; 12]'));
      expect(buildRsSource, contains('#[inline(never)]'));
      expect(buildRsSource, contains('std::hint::black_box'));

      final vaultRsSource = File('rust/src/drm/vault.rs').readAsStringSync();
      expect(
        vaultRsSource,
        isNot(contains('S3NOMI_DRM_PROTECTED_VAULT_KEY__')),
      );
      expect(vaultRsSource, isNot(contains('s3nomi-drm-vault-aead-v1:')));
      expect(vaultRsSource, contains('verify_runtime_integrity'));
      expect(vaultRsSource, contains('check_proc_status_tracer_pid'));
      expect(vaultRsSource, contains('check_preload_env_vars'));

      for (final vaultPath in [
        standaloneVault ? 'src/lib.rs' : 'src/db.rs',
        'Cargo.toml',
      ]) {
        final frame = await renderDrmViewportFromVault(
          filePath: vaultPath,
          tenantId: 'tenant-split-xor-check',
          lineOffset: BigInt.zero,
          viewportWidth: 640,
          viewportHeight: 360,
          fontSize: 14.0,
        );
        expect(frame.watermarkDetected, isTrue);
        expect(frame.totalLines.toInt(), greaterThan(0));
        final verified = verifyForensicWatermark(
          frame: frame,
          expectedTenantId: 'tenant-split-xor-check',
        );
        expect(verified.verified, isTrue);
      }
    });
  });

  group('SecureCodeView Dumb Canvas Widget Tests', () {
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
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        // 1. Verify Dumb Canvas exists
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);

        // 2. Verify Dumb Canvas is strictly wrapped in ExcludeSemantics
        final excludeSemanticsFinder = find.ancestor(
          of: find.byKey(AppKeys.drmDumbCanvas),
          matching: find.byType(ExcludeSemantics),
        );
        expect(excludeSemanticsFinder, findsOneWidget);
        final excludeWidget = tester.widget<ExcludeSemantics>(
          excludeSemanticsFinder,
        );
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
          find.byKey(AppKeys.drmDumbCanvas),
          const Offset(0, -100),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();

        // 7. Test file switching via dropdown
        final dropdown = find.byKey(AppKeys.vaultFileDropdown);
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
      expect(find.textContaining('Line 1 of'), findsNothing);

      // Press End to jump to the last line, then Home to return to Line 1
      await tester.sendKeyEvent(LogicalKeyboardKey.end);
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 150));
      });
      await tester.pumpAndSettleAsync();
      expect(find.textContaining('Line 1 of'), findsNothing);

      await tester.sendKeyEvent(LogicalKeyboardKey.home);
      await tester.runAsync(() async {
        await Future.delayed(const Duration(milliseconds: 150));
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
        await Future.delayed(const Duration(milliseconds: 200));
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
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);

        // Switch preset
        await tester.tap(find.byKey(const Key('switch_preset_btn')));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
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

        // 1. Mount first instance and scroll
        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session,
              initialFilePath: primaryVaultFile,
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        // Scroll down
        await tester.drag(
          find.byKey(AppKeys.drmDumbCanvas),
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
          MaterialApp(home: SecureCodeView(session: session)),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        // Should remember primaryVaultFile was selected
        final dropdown = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.vaultFileDropdown),
        );
        expect(dropdown.value, equals(primaryVaultFile));
        // Should remember scrolled position (not reset to line 1)
        expect(find.text('Line 1 of 500'), findsNothing);
      },
    );

    testWidgets(
      'displays Line 0 of 0 for empty S3 object and guards dropdown against unknown initialFilePath',
      (tester) async {
        final storedObjects = <String, Uint8List>{};
        late HttpServer server;
        await tester.runAsync(() async {
          server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          server.listen((HttpRequest request) async {
            final path = request.uri.path;
            if (request.method == 'PUT') {
              final builder = BytesBuilder(copy: false);
              await for (final chunk in request) {
                builder.add(chunk);
              }
              storedObjects[path] = builder.takeBytes();
              request.response.statusCode = 200;
              await request.response.close();
            } else if (request.method == 'GET') {
              final data = storedObjects[path];
              if (data != null) {
                request.response.statusCode = 200;
                request.response.add(data);
              } else {
                request.response.statusCode = 404;
              }
              await request.response.close();
            } else {
              request.response.statusCode = 200;
              await request.response.close();
            }
          });
        });
        addTearDown(() async {
          await tester.runAsync(() async {
            await server.close(force: true);
          });
        });

        late U8Array32 fallbackDerivedKey;
        await tester.runAsync(() async {
          fallbackDerivedKey = await S3NomiPayload.deriveKeyFromPassphrase(
            passphrase: 'pass',
            tenantId: 's3nomi-licensed-tenant',
          );
        });
        final session = S3NomiSession.withDerivedKey(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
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
          for (var i = 0; i < 60; i++) {
            await tester.pump(const Duration(milliseconds: 50));
            if (target.evaluate().isNotEmpty) {
              break;
            }
            await tester.runAsync(
              () => Future<void>.delayed(const Duration(milliseconds: 50)),
            );
          }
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

        // Update widget to vault mode with a basename matching a vault file; should resolve to primaryVaultFile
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
        await pumpUntilReady(find.byKey(AppKeys.vaultFileDropdown));

        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
        expect(tester.takeException(), isNull);

        // Update widget to S3 object preview for a non-vault S3 object key, then back to vault mode (null initialFilePath)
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

        // 1. Mount session1 with primaryVaultFile and test scrolling
        await tester.pumpWidget(
          MaterialApp(
            home: SecureCodeView(
              session: session1,
              initialFilePath: primaryVaultFile,
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final drop1 = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.vaultFileDropdown),
        );
        expect(drop1.value, equals(primaryVaultFile));

        // Scroll down via PageDown, then up via ArrowUp, PageUp, and down via mouse wheel PointerScrollEvent
        await tester.sendKeyEvent(LogicalKeyboardKey.pageDown);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.textContaining('Line 1 of'), findsNothing);

        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        await tester.sendKeyEvent(LogicalKeyboardKey.pageUp);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.textContaining('Line 1 of'), findsOneWidget);

        // Mouse wheel scroll down via PointerScrollEvent
        final center = tester.getCenter(find.byKey(AppKeys.drmDumbCanvas));
        final testPointer = TestPointer(1, PointerDeviceKind.mouse);
        testPointer.hover(center);
        await tester.sendEventToBinding(
          testPointer.scroll(const Offset(0, 120)),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.textContaining('Line 1 of'), findsNothing);

        // Select secondaryVaultFile on session1 before switching to session2
        await tester.tap(find.byKey(AppKeys.vaultFileDropdown));
        await tester.pumpAndSettleAsync();
        await tester.scrollUntilVisible(
          find.text(secondaryVaultFile),
          300.0,
          scrollable: find.byType(Scrollable).last,
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text(secondaryVaultFile).last);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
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

        // 2. Mount session2 without initialFilePath: must NOT inherit session1's secondaryVaultFile selection
        await tester.pumpWidget(
          MaterialApp(home: SecureCodeView(session: session2)),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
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
        final storedObjects = <String, Uint8List>{};
        late HttpServer server;
        await tester.runAsync(() async {
          server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          server.listen((HttpRequest request) async {
            final path = request.uri.path;
            if (request.method == 'PUT') {
              final builder = BytesBuilder(copy: false);
              await for (final chunk in request) {
                builder.add(chunk);
              }
              storedObjects[path] = builder.takeBytes();
              request.response.statusCode = 200;
              await request.response.close();
            } else if (request.method == 'GET') {
              final data = storedObjects[path];
              if (data != null) {
                request.response.statusCode = 200;
                request.response.add(data);
              } else {
                request.response.statusCode = 404;
              }
              await request.response.close();
            } else {
              request.response.statusCode = 200;
              await request.response.close();
            }
          });
        });
        addTearDown(() async {
          await tester.runAsync(() async {
            await server.close(force: true);
          });
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'drm-s3-tenant',
            bucket: 'drm-s3-bucket',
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

        // Upload a 3-line UTF-8 S3 object and a 6-byte binary S3 object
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

        // 1. Preview the 3-line UTF-8 S3 object: must render 3 lines (not Cargo.toml) and hide vault dropdown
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
          await Future.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        expect(find.text('Line 1 of 3'), findsOneWidget);
        expect(find.textContaining('s3_line_1'), findsNothing);

        // 2. Preview the binary S3 object: must render hex/ASCII inspection dump (2 lines)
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
          await Future.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
        expect(find.text('Line 1 of 2'), findsOneWidget);

        // 3. Preview a missing S3 object to trigger error state and test Retry Render across Material, Cupertino, and Fluent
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
            await Future.delayed(const Duration(milliseconds: 250));
          });
          await tester.pumpAndSettleAsync();

          expect(find.textContaining('DRM Rendering Error:'), findsOneWidget);
          expect(find.text('Retry Render'), findsOneWidget);

          // Now populate the object on the server and tap Retry Render to verify recovery!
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
            await Future.delayed(const Duration(milliseconds: 250));
          });
          await tester.pumpAndSettleAsync();

          expect(find.textContaining('DRM Rendering Error:'), findsNothing);
          expect(find.text('Line 1 of 2'), findsOneWidget);
        }
      },
    );

    testWidgets(
      'CupertinoShell and FluentShell propagate Material Theme brightness to child views in Dark and Light modes',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        // 1. CupertinoShell in Dark Mode vs Light Mode
        session.setDesignSystem(system: AppDesignSystem.cupertino);
        session.setThemeMode(mode: AppThemeMode.dark);
        await tester.pumpWidget(
          CupertinoShell(
            key: const ValueKey('cupertino_dark'),
            session: session,
            onThemeChanged: () {},
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final cupertinoDarkCtx = tester.element(find.byType(ConnectionView));
        expect(Theme.of(cupertinoDarkCtx).brightness, equals(Brightness.dark));

        session.setThemeMode(mode: AppThemeMode.light);
        await tester.pumpWidget(
          CupertinoShell(
            key: const ValueKey('cupertino_light'),
            session: session,
            onThemeChanged: () {},
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final cupertinoLightCtx = tester.element(find.byType(ConnectionView));
        expect(
          Theme.of(cupertinoLightCtx).brightness,
          equals(Brightness.light),
        );

        // 2. FluentShell in Dark Mode vs Light Mode
        session.setDesignSystem(system: AppDesignSystem.fluent);
        session.setThemeMode(mode: AppThemeMode.dark);
        await tester.pumpWidget(
          FluentShell(
            key: const ValueKey('fluent_dark'),
            session: session,
            onThemeChanged: () {},
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final fluentDarkCtx = tester.element(find.byType(ConnectionView));
        expect(Theme.of(fluentDarkCtx).brightness, equals(Brightness.dark));

        session.setThemeMode(mode: AppThemeMode.light);
        await tester.pumpWidget(
          FluentShell(
            key: const ValueKey('fluent_light'),
            session: session,
            onThemeChanged: () {},
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        final fluentLightCtx = tester.element(find.byType(ConnectionView));
        expect(Theme.of(fluentLightCtx).brightness, equals(Brightness.light));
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
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.textContaining('Line 1 of'), findsOneWidget);

        // 1. Send 6 small fractional drag updates (-6px each = 36px total > 22px lineHeight)
        final center = tester.getCenter(find.byKey(AppKeys.drmDumbCanvas));
        final dragGesture = await tester.startGesture(center);
        for (var i = 0; i < 6; i++) {
          await dragGesture.moveBy(const Offset(0, -6));
        }
        await dragGesture.up();
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();

        // Fractional drags must have accumulated to advance past Line 1 (to Line 2)
        expect(find.textContaining('Line 2 of'), findsOneWidget);

        // 2. Fire a rapid burst of 10 mouse wheel scroll ticks (44px = 2 lines each -> +20 lines -> Line 22)
        final testPointer = TestPointer(7, PointerDeviceKind.mouse);
        testPointer.hover(center);
        for (var i = 0; i < 10; i++) {
          await tester.sendEventToBinding(
            testPointer.scroll(const Offset(0, 44)),
          );
        }
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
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
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.drmZoomPercentageLabel), findsOneWidget);
        expect(find.text('100%'), findsOneWidget);
        expect(find.text('1x'), findsOneWidget);

        // Verify >= 48x48dp WCAG 2.5.5 touch targets on toolbar controls and vault dropdown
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

        // 1. Zoom out twice via button (100% -> 90% -> 80%) and once via '-' key (80% -> 70%)
        await tester.tap(find.byKey(AppKeys.btnDrmZoomOut));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('90%'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnDrmZoomOut));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('80%'), findsOneWidget);

        await tester.sendKeyEvent(LogicalKeyboardKey.minus);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('70%'), findsOneWidget);

        // Zoom in once via button (70% -> 80%), then reset to 100%
        await tester.tap(find.byKey(AppKeys.btnDrmZoomIn));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('80%'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnDrmZoomReset));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 100));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('100%'), findsOneWidget);

        // 2. Split width to view 2 and then 3 files simultaneously
        await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('2x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmDumbCanvas), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(1)), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneVaultFileDropdown(1)), findsOneWidget);
        expect(find.byKey(AppKeys.drmSplitDivider(0)), findsOneWidget);

        // Secondary pane must auto-select a different file from Pane 0's src/gateway.rs
        final pane1Dropdown = tester.widget<DropdownButton<String>>(
          find.byKey(AppKeys.drmPaneVaultFileDropdown(1)),
        );
        expect(pane1Dropdown.value, isNot(equals('src/gateway.rs')));

        // Add a 3rd split pane
        await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('3x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(2)), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneVaultFileDropdown(2)), findsOneWidget);

        // Verify >= 48x48dp touch targets on secondary split-pane dropdowns and close buttons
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

        // Keyboard split-pane switching: ArrowLeft switches active pane from 2 -> 1 -> 0,
        // and ArrowRight switches 0 -> 1, then PageDown scrolls active Pane 1 via keyboard!
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowRight);
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.pageDown);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(
          tester.widget<Text>(find.byKey(AppKeys.drmPaneLineLabel(1))).data,
          isNot(startsWith('L1/')),
        );
        // Reset Pane 1 back to L1 via Home key
        await tester.sendKeyEvent(LogicalKeyboardKey.home);
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(
          tester.widget<Text>(find.byKey(AppKeys.drmPaneLineLabel(1))).data,
          startsWith('L1/'),
        );

        // Drag the split divider to resize panes
        await tester.drag(
          find.byKey(AppKeys.drmSplitDivider(0)),
          const Offset(-80, 0),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        // Scroll inside secondary pane 1 independently
        final pane1Center = tester.getCenter(
          find.byKey(AppKeys.drmPaneDumbCanvas(1)),
        );
        final pane1Pointer = TestPointer(11, PointerDeviceKind.mouse);
        pane1Pointer.hover(pane1Center);
        await tester.sendEventToBinding(
          pane1Pointer.scroll(const Offset(0, 120)),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        final pane1Label = tester.widget<Text>(
          find.byKey(AppKeys.drmPaneLineLabel(1)),
        );
        expect(pane1Label.data, isNot(startsWith('L1/')));
        // Pane 0 is still at Line 1
        expect(find.textContaining('Line 1 of'), findsOneWidget);

        // Close pane 2 via its per-pane close button and pane 1 via toolbar unsplit button
        await tester.tap(find.byKey(AppKeys.drmClosePane(2)));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('2x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(2)), findsNothing);

        await tester.tap(find.byKey(AppKeys.btnDrmSplitRemove));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('1x'), findsOneWidget);
        expect(find.byKey(AppKeys.drmPaneDumbCanvas(1)), findsNothing);
      },
    );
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

  group('AppLocalizations & Multi-Shell i18n Regression Tests', () {
    test('lookupAppLocalizations resolves English and Spanish ARB catalogs with parameterized strings', () {
      expect(
        AppLocalizations.supportedLocales,
        containsAll(const [Locale('en'), Locale('es')]),
      );

      final en = lookupAppLocalizations(const Locale('en'));
      final es = lookupAppLocalizations(const Locale('es'));

      expect(en.appTitle, equals('S3nomi Zero-Knowledge Client'));
      expect(es.appTitle, equals('Cliente S3nomi de Conocimiento Cero'));

      expect(en.connectionHeaderTitle, equals('S3nomi Zero-Knowledge Vault'));
      expect(
        es.connectionHeaderTitle,
        equals('Bóveda de Conocimiento Cero S3nomi'),
      );

      expect(en.drmLinePosition(1, '500'), equals('Line 1 of 500'));
      expect(es.drmLinePosition(1, '500'), equals('Línea 1 de 500'));

      expect(
        en.switchedToBucketAnnouncement('vault-bucket'),
        equals('Switched to bucket vault-bucket'),
      );
      expect(
        es.switchedToBucketAnnouncement('vault-bucket'),
        equals('Cambiado al bucket vault-bucket'),
      );

      expect(
        en.uploadObjectToBucketTitle('vault-bucket'),
        equals('Upload Object to vault-bucket'),
      );
      expect(
        es.uploadObjectToBucketTitle('vault-bucket'),
        equals('Subir Objeto a vault-bucket'),
      );

      expect(
        en.bucketSelectorSemantic('vault-bucket'),
        equals('Active storage bucket: vault-bucket'),
      );
      expect(
        es.bucketSelectorSemantic('vault-bucket'),
        equals('Bucket de almacenamiento activo: vault-bucket'),
      );
      expect(
        en.synchronizingWithAutonomiStatus,
        equals('Synchronizing with Autonomi...'),
      );
      expect(
        es.synchronizingWithAutonomiStatus,
        equals('Sincronizando con Autonomi...'),
      );
      expect(en.drmCompactLinePosition(5, '200'), equals('L5/200'));
      expect(es.drmCompactLinePosition(5, '200'), equals('L5/200'));
      expect(
        en.drmSplitPaneLineTelemetry(en.drmSplitPaneLabel(2), 10, '500'),
        equals('Split #2: L10/500'),
      );
      expect(
        es.drmSplitPaneLineTelemetry(es.drmSplitPaneLabel(2), 10, '500'),
        equals('División #2: L10/500'),
      );
    });

    testWidgets(
      'S3nomiApp and standalone views render localized Spanish and English strings across Material, Cupertino, and Fluent shells',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        // 1. MaterialShell in Spanish
        session.setDesignSystem(system: AppDesignSystem.material);
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('app_es_material'),
            session: session,
            locale: const Locale('es'),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('Bóveda de Conocimiento Cero S3nomi'), findsOneWidget);
        expect(find.text('Conectar a la Pasarela'), findsOneWidget);

        // Navigate to Code Vault in Spanish
        await tester.tap(find.byKey(AppKeys.navCodeVault));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('Bóveda de código'), findsWidgets);
        expect(find.textContaining('Línea 1 de'), findsOneWidget);

        // Open Settings in Spanish
        await tester.tap(find.byKey(AppKeys.openSettingsButton));
        await tester.pumpAndSettleAsync();
        expect(find.text('Configuración y apariencia'), findsOneWidget);
        expect(find.text('Sistema de Diseño de Interfaz'), findsOneWidget);

        // 2. Switch to CupertinoShell in Spanish
        session.setDesignSystem(system: AppDesignSystem.cupertino);
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('app_es_cupertino'),
            session: session,
            locale: const Locale('es'),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.cupertinoShell), findsOneWidget);
        expect(find.text('Bóveda de Conocimiento Cero S3nomi'), findsOneWidget);

        // 3. Switch to FluentShell in Spanish
        session.setDesignSystem(system: AppDesignSystem.fluent);
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('app_es_fluent'),
            session: session,
            locale: const Locale('es'),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.fluentShell), findsOneWidget);
        expect(find.text('Bóveda de Conocimiento Cero S3nomi'), findsOneWidget);

        // 4. Verify DurabilityInspectorView and UploadDialog in Spanish
        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('es'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: DurabilityInspectorView(item: null, onBack: () {}),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text('Ningún Objeto Seleccionado'), findsOneWidget);

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('es'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: 'vault-bucket',
                session: session,
                onUploaded: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.text('Subir Objeto a vault-bucket'), findsOneWidget);

        // 5. Switch back to English in S3nomiApp
        session.setDesignSystem(system: AppDesignSystem.material);
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('app_en_material'),
            session: session,
            locale: const Locale('en'),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('S3nomi Zero-Knowledge Vault'), findsOneWidget);
        expect(find.text('Connect to Gateway'), findsOneWidget);
      },
    );

    testWidgets(
      'S3 object DRM preview caches S3NomiPayload across scroll/zoom/resize without re-downloading, isolates scroll offsets per bucket, prevents vault path hijacking, and exposes customTitle in header Semantics',
      (tester) async {
        final storedObjects = <String, Uint8List>{};
        final getCountsByPath = <String, int>{};
        late HttpServer server;
        await tester.runAsync(() async {
          server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
          server.listen((HttpRequest request) async {
            final path = request.uri.path;
            if (request.method == 'PUT') {
              final builder = BytesBuilder(copy: false);
              await for (final chunk in request) {
                builder.add(chunk);
              }
              storedObjects[path] = builder.takeBytes();
              request.response.statusCode = 200;
              await request.response.close();
            } else if (request.method == 'GET') {
              getCountsByPath[path] = (getCountsByPath[path] ?? 0) + 1;
              final data = storedObjects[path];
              if (data != null) {
                request.response.statusCode = 200;
                request.response.contentLength = data.length;
                request.response.add(data);
              } else {
                request.response.statusCode = 404;
              }
              await request.response.close();
            } else {
              request.response.statusCode = 200;
              await request.response.close();
            }
          });
        });
        addTearDown(() async {
          await tester.runAsync(() async {
            await server.close(force: true);
          });
        });

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:${server.port}',
            tenant: 'drm-cache-tenant',
            bucket: 'bucket-alpha',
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
          // Also upload an S3 object whose key collides with a built-in vault file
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
        });

        // Switch session active bucket to bucket-beta while previewing bucket-alpha's object via initialBucket!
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
          await Future.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        // 1. Header Semantics must expose customTitle rather than hardcoded 's3nomi'
        expect(find.bySemanticsLabel(customHeader), findsWidgets);
        expect(find.text('Line 1 of 120'), findsOneWidget);
        expect(getCountsByPath['/bucket-alpha/shared_module.rs'], equals(1));
        expect(getCountsByPath['/bucket-beta/shared_module.rs'], isNull);

        // 2. Scroll down multiple times and zoom in: must NOT issue additional HTTP GET requests!
        await tester.drag(
          find.byKey(AppKeys.drmDumbCanvas),
          const Offset(0, -180),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 120));
        });
        await tester.pumpAndSettleAsync();
        expect(find.text('Line 1 of 120'), findsNothing);

        await tester.tap(find.byKey(AppKeys.btnDrmZoomIn));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 120));
        });
        await tester.pumpAndSettleAsync();

        // Still only 1 HTTP GET for /bucket-alpha/shared_module.rs across initial render + scroll + zoom!
        expect(getCountsByPath['/bucket-alpha/shared_module.rs'], equals(1));

        // 3. Switch to previewing the same key ('shared_module.rs') in bucket-beta:
        //    must start at Line 1 of 80 (isolated scroll offset per bucket) and fetch /bucket-beta/shared_module.rs once.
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
          await Future.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('Line 1 of 80'), findsOneWidget);
        expect(getCountsByPath['/bucket-beta/shared_module.rs'], equals(1));

        // Switch back to bucket-alpha: must restore bucket-alpha's scrolled line offset (not Line 1 of 120)!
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
          await Future.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.text('Line 1 of 120'), findsNothing);
        expect(find.textContaining('of 120'), findsOneWidget);

        // 4. Opening Code Vault mode (customTitle == null) with initialFilePath == primaryVaultFile
        //    must render the built-in vault file, NOT the 1-line S3 object of the same name!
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
          await Future.delayed(const Duration(milliseconds: 250));
        });
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
        expect(find.text('Line 1 of 1'), findsNothing);
        expect(find.textContaining('Line 1 of '), findsOneWidget);
        expect(getCountsByPath['/bucket-alpha/$primaryVaultFile'], isNull);
      },
    );

    testWidgets(
      'FluentShell preserves explorer state across tab switches, ConnectionView preserves unsaved bucket edits, SecureCodeView restores trigger focus, and Spanish localizes presets/passphrase feedback',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'StrongVaultPass!2026'),
        );
        addTearDown(session.dispose);
        final initialBucket = session.currentBucket();
        await tester.runAsync(() async {
          await session.addBucket(name: 'second-bucket');
          session.selectBucket(name: initialBucket);
          await session.createFolder(folderPath: 'nested_dir/');
        });
        session.setDesignSystem(system: AppDesignSystem.fluent);

        // 1. FluentShell keeps BucketExplorerView mounted via IndexedStack across tab switches
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('app_es_fluent_state'),
            session: session,
            locale: const Locale('es'),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();

        // Switch to Explorer tab and navigate into nested_dir/ inside BucketExplorerView
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 150));
        });
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.breadcrumbSegment('nested_dir')),
          findsOneWidget,
        );

        // Switch to Connection tab and back to Explorer tab: crumb_nested_dir must still be active!
        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.breadcrumbSegment('nested_dir')),
          findsOneWidget,
        );

        // 2. ConnectionView preserves unsaved user edits in input_bucket on parent rebuild,
        //    and localizes passphrase strength feedback in Spanish
        await tester.tap(find.byKey(AppKeys.navConnection));
        await tester.pumpAndSettleAsync();

        expect(find.textContaining('Fuerte: Excelente frase'), findsOneWidget);

        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'unsaved-custom-bucket',
        );
        await tester.pump();

        // Trigger a parent rebuild of ConnectionView without changing session.currentBucket()
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('app_es_fluent_state'),
            session: session,
            locale: const Locale('es'),
          ),
        );
        await tester.pump();
        expect(find.text('unsaved-custom-bucket'), findsOneWidget);

        // Now genuinely switch the active bucket in session -> input_bucket syncs to 'second-bucket'
        session.selectBucket(name: 'second-bucket');
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('app_es_fluent_state'),
            session: session,
            locale: const Locale('es'),
          ),
        );
        await tester.pump();
        expect(find.text('unsaved-custom-bucket'), findsNothing);

        // 3. SettingsView localizes color preset names in Spanish
        session.setDesignSystem(system: AppDesignSystem.material);
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            locale: const Locale('es'),
            home: Scaffold(
              body: SettingsView(session: session, onThemeChanged: () {}),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(
          find.text('Azul océano (predeterminado de Autonomi)'),
          findsOneWidget,
        );

        // 4. SecureCodeView consumes and restores recorded trigger focus when btn_drm_back is pressed
        final triggerFocus = FocusNode(debugLabel: 'test_drm_trigger');
        addTearDown(triggerFocus.dispose);
        var backCalled = false;

        AppAccessibility.recordTriggerFocus(triggerFocus);
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Column(
                children: [
                  Focus(
                    focusNode: triggerFocus,
                    child: const SizedBox(width: 48, height: 48),
                  ),
                  Expanded(
                    child: SecureCodeView(
                      session: session,
                      customTitle: 'DRM Preview Focus Test',
                      onBack: () {
                        backCalled = true;
                      },
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
        await tester.runAsync(() async {
          await Future.delayed(const Duration(milliseconds: 200));
        });
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.btnDrmBack));
        await tester.pumpAndSettleAsync();
        expect(backCalled, isTrue);
        expect(triggerFocus.hasFocus, isTrue);
      },
    );
  });

  group('29.11, 29.52-29.55: Legal/Security Docs, Metadata Warnings & DRM Accessibility Regression Tests', () {
    test('29.11 & 29.52: SECURITY.md, PRIVACY.md, COMPLIANCE.md, THREAT_MODEL.md, DISCLAIMER.md, ACCESSIBILITY.md, README.md, and AGENT.md enforce v3 crypto, cleartext metadata disclosure, qualified HIPAA/SOC2/DRM scope, and ExcludeSemantics documentation', () {
      final securityDoc = File('SECURITY.md').readAsStringSync();
      final privacyDoc = File('PRIVACY.md').readAsStringSync();
      final complianceDoc = File('COMPLIANCE.md').readAsStringSync();
      final threatDoc = File('THREAT_MODEL.md').readAsStringSync();
      final disclaimerDoc = File('DISCLAIMER.md').readAsStringSync();
      final accessDoc = File('ACCESSIBILITY.md').readAsStringSync();
      final readmeDoc = File('README.md').readAsStringSync();
      final agentDoc = File('AGENT.md').readAsStringSync();

      // 1. Zero retired v2 KDF / envelope specs across active documentation
      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'THREAT_MODEL.md': threatDoc,
        'DISCLAIMER.md': disclaimerDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value,
          isNot(contains('m=4096')),
          reason: '${entry.key} must not reference retired 4 MiB v2 Argon2id',
        );
        expect(
          entry.value,
          isNot(contains('s3nomi-v2-master')),
          reason: '${entry.key} must not reference retired global v2 salt',
        );
        expect(
          entry.value,
          isNot(contains('s3nomi-v2-envelope-subkey')),
          reason: '${entry.key} must not reference retired v2 subkey domain',
        );
        expect(
          entry.value,
          isNot(contains('[16B Salt][12B Nonce]')),
          reason: '${entry.key} must not reference retired 44-byte v2 envelope',
        );
      }

      // 2. Authoritative v3 64 MiB per-tenant Argon2id + S3N\x03 STREAM AEAD specs present
      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value,
          contains('65,536 KiB'),
          reason: '${entry.key} must document 64 MiB (65,536 KiB) Argon2id',
        );
        expect(
          entry.value,
          contains('s3nomi-v3-argon2id-tenant-salt'),
          reason: '${entry.key} must document per-tenant Argon2id salt',
        );
        expect(
          entry.value,
          contains('s3nomi-v3-envelope-subkey:'),
          reason: '${entry.key} must document v3 BLAKE3 subkey PRF',
        );
        expect(
          entry.value,
          contains(r'S3N\x03'),
          reason: '${entry.key} must document S3N\\x03 v3 STREAM header',
        );
      }

      // 3. Zero false "unencrypted metadata" zero-knowledge claims; explicit cleartext S3 metadata warnings present
      expect(
        securityDoc.toLowerCase(),
        isNot(contains('or unencrypted metadata')),
      );
      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'THREAT_MODEL.md': threatDoc,
        'DISCLAIMER.md': disclaimerDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value.toLowerCase(),
          contains('cleartext'),
          reason: '${entry.key} must disclose cleartext S3 metadata',
        );
        expect(
          entry.value.toLowerCase(),
          contains('filename'),
          reason: '${entry.key} must warn about filenames / object keys',
        );
        expect(
          entry.value,
          contains('ePHI'),
          reason: '${entry.key} must warn against ePHI in filenames/keys',
        );
      }
      expect(securityDoc, contains('plaintext_len + 48'));
      expect(threatDoc, contains('Threat I4'));

      // 4. No unsubstantiated HIPAA Safe Harbor Exempt / SOC 2 Type II Aligned claims
      expect(complianceDoc, isNot(contains('Safe Harbor Exempt')));
      expect(complianceDoc, isNot(contains('| **SOC 2 Type II** |')));
      expect(readmeDoc, isNot(contains('HIPAA Safe Harbor')));
      expect(complianceDoc, contains('Not Standalone HIPAA Certification'));
      expect(complianceDoc, contains('Not SOC 2 Audited'));
      expect(
        disclaimerDoc,
        contains('No Standalone HIPAA / SOC 2 Certification'),
      );

      // 5. Documented SecureCodeView ExcludeSemantics exception & local persistence disclosures
      expect(complianceDoc, contains('ExcludeSemantics(excluding: true)'));
      expect(
        complianceDoc,
        contains('Supports with Documented DRM Security Exception'),
      );
      expect(accessDoc, contains('ExcludeSemantics(excluding: true)'));
      expect(accessDoc, contains('drm_viewport_semantics'));
      expect(accessDoc, isNot(contains('fixedSize: Size.fromHeight(48)')));
      expect(privacyDoc, contains('AppPersistenceService'));
      expect(privacyDoc, contains('CA92.1'));
      expect(agentDoc, isNot(contains('maximum: 16384` WASM pages')));
      expect(agentDoc, contains('`maximum: 4096` WASM pages = `256 MiB`'));
    });

    testWidgets(
      '29.53: ConnectionView and UploadDialog display localized EN/ES cleartext S3 metadata warnings against PII/PHI in filenames',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        for (final locale in const [Locale('en'), Locale('es')]) {
          final l10n = lookupAppLocalizations(locale);
          expect(l10n.zeroKnowledgeNotice, contains('PII/PHI'));
          expect(l10n.objectKeyMetadataWarningHelper, contains('PII/PHI'));

          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('conn_meta_warn_${locale.languageCode}'),
              locale: locale,
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: Scaffold(
                body: ConnectionView(session: session, onConnected: () {}),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(find.text(l10n.zeroKnowledgeNotice), findsOneWidget);

          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('upload_meta_warn_${locale.languageCode}'),
              locale: locale,
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: Scaffold(
                body: UploadDialog(
                  bucket: 'test-bucket',
                  session: session,
                  onUploaded: (_) {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(
            find.text(l10n.objectKeyMetadataWarningHelper),
            findsOneWidget,
          );
        }
      },
    );

    testWidgets(
      '29.54: SecureCodeView exposes drm_viewport_semantics without leaking code text, announces zoom/split/pane/jump events, and renders 1-4 split panes at 375dp width under 2.0x text scale with zero overflow (EN & ES)',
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

          // 1. Verify drm_viewport_semantics describes file, line, and ExcludeSemantics policy without leaking source code
          final viewportSemFinder = find.byKey(AppKeys.drmViewportSemantics);
          expect(viewportSemFinder, findsOneWidget);
          final viewportSemLabel = tester.getSemantics(viewportSemFinder).label;
          expect(viewportSemLabel, contains(primaryVaultFile));
          expect(viewportSemLabel, contains('excluded from screen readers'));
          expect(viewportSemLabel, isNot(contains('pub async fn')));
          expect(viewportSemLabel, isNot(contains('S3Gateway')));

          // Single ExcludeSemantics ancestor around drm_dumb_canvas remains intact
          expect(
            find.ancestor(
              of: find.byKey(AppKeys.drmDumbCanvas),
              matching: find.byType(ExcludeSemantics),
            ),
            findsOneWidget,
          );

          // 2. Verify live announcements for zoom, split add/equalize/remove, pane switching, and End/Home jumps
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

          // Split divider exposes accessible resize semantics and announces equalization on double-tap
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

          // Keyboard active-pane switch and Home/End line jump announcements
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

          // 3. Narrow 375dp mobile viewport under 2.0x text magnification with 1..4 split panes in EN and ES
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

              // Expand up to 4 split panes on 375dp at 2.0x text scale!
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
