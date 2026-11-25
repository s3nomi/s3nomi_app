import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

double _wcagContrastRatio(Color fg, Color bg) {
  final l1 = fg.computeLuminance();
  final l2 = bg.computeLuminance();
  final brightest = math.max(l1, l2);
  final darkest = math.min(l1, l2);
  return (brightest + 0.05) / (darkest + 0.05);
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

  group('Fast Mode and Datamap Polling Tests', () {
    test('Session default is Fast Mode enabled and can be toggled', () {
      final session = S3NomiSession(config: mockServer.config());
      expect(session.isFastMode(), isTrue);

      session.setFastMode(enabled: false);
      expect(session.isFastMode(), isFalse);

      session.setFastMode(enabled: true);
      expect(session.isFastMode(), isTrue);
    });

    test('fetchPendingDatamaps and applyDatamapUpdates resolve spooled objects via /_s3nomi/manifest/{bucket}', () async {
      final session = S3NomiSession(
        config: mockServer.config(bucket: 'fast-manifest-bucket'),
      );
      mockServer.seedObject(
        session,
        ObjectMetadata(
          key: 'pending_item.bin',
          sizeBytes: BigInt.from(512),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'autonomi://{"chunks":["resolved_chunk_1"]}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(512),
        ),
        addToSession: false,
      );
      // Local entry starts as 'spooled' while server manifest holds committed DataMap
      session.addObject(
        item: ObjectMetadata(
          key: 'pending_item.bin',
          sizeBytes: BigInt.from(512),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(512),
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));
      final pending = await session.fetchPendingDatamaps();
      expect(pending.length, equals(1));
      final updated = session.applyDatamapUpdates(updates: pending);
      expect(updated, equals(BigInt.one));
      expect(
        session.listObjects().single.dataMap,
        equals('autonomi://{"chunks":["resolved_chunk_1"]}'),
      );
    });

    testWidgets(
      'Bucket Explorer renders Fast Mode FilterChip and toggles state',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        expect(session.isFastMode(), isTrue);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Find the Fast Mode filter chip
        final fastModeChipFinder = find.byKey(
          const Key('btn_toggle_fast_mode'),
        );
        expect(fastModeChipFinder, findsOneWidget);
        expect(find.text('Fast Mode'), findsOneWidget);

        // Tap to switch to Sync Mode
        await tester.tap(fastModeChipFinder);
        await tester.pumpAndSettle();

        expect(session.isFastMode(), isFalse);
        expect(find.text('Sync Mode'), findsOneWidget);

        // Tap to switch back to Fast Mode
        await tester.tap(fastModeChipFinder);
        await tester.pumpAndSettle();

        expect(session.isFastMode(), isTrue);
        expect(find.text('Fast Mode'), findsOneWidget);
      },
    );

    testWidgets(
      'Object with spooled datamap displays On Disk (Spooled) badge in explorer',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'FastModeVaultPass!2026'),
        );
        // In fast mode, upload object returns spooled
        await tester.runAsync(
          () => session.uploadObject(
            key: 'offline_draft.txt',
            rawBytes: utf8.encode('Offline spooled test content'),
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Look for the On Disk (Spooled) badge
        expect(find.text('On Disk (Spooled)'), findsOneWidget);
        expect(find.byIcon(Icons.hourglass_top), findsOneWidget);
      },
    );

    testWidgets(
      'Spooled badge in StorageExplorerView uses WCAG AAA high-contrast colors in Light and Dark mode across Material, Cupertino, and Fluent shells',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'spooled-contrast-bucket'),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'a_spooled.bin',
            sizeBytes: BigInt.from(1024),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(1024),
          ),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'b_empty_datamap.bin',
            sizeBytes: BigInt.from(512),
            lastModifiedEpochMs: 1700000001000,
            dataMap: '',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(512),
          ),
        );

        final presetDetails = getPresetDetails(
          preset: AppColorPreset.oceanBlue,
        );
        final lightTheme = ThemeColors.buildMaterialTheme(
          presetDetails,
          Brightness.light,
        );
        final darkTheme = ThemeColors.buildMaterialTheme(
          presetDetails,
          Brightness.dark,
        );
        final lightFluentTheme = ThemeColors.buildFluentTheme(
          presetDetails,
          Brightness.light,
        );
        final darkFluentTheme = ThemeColors.buildFluentTheme(
          presetDetails,
          Brightness.dark,
        );
        final lightCupertinoTheme = ThemeColors.buildCupertinoTheme(
          presetDetails,
          Brightness.light,
        );
        final darkCupertinoTheme = ThemeColors.buildCupertinoTheme(
          presetDetails,
          Brightness.dark,
        );

        for (final designSystem in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          session.setDesignSystem(system: designSystem);
          final expectedIconData = designSystem == AppDesignSystem.cupertino
              ? cupertino.CupertinoIcons.clock
              : (designSystem == AppDesignSystem.fluent
                    ? fluent.FluentIcons.clock
                    : Icons.hourglass_top);

          // 1. Light Mode: foreground must be #78350F, border must be Colors.amber.shade700, contrast >= 7.0 (WCAG AAA)
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('light_${designSystem.name}'),
              theme: lightTheme,
              home: cupertino.CupertinoTheme(
                data: lightCupertinoTheme,
                child: fluent.FluentTheme(
                  data: lightFluentTheme,
                  child: Scaffold(
                    body: StorageExplorerView(
                      session: session,
                      onInspectDurability: (_) {},
                    ),
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          for (var idx = 0; idx < 2; idx++) {
            final badgeFinder = find.byKey(Key('badge_spooled_$idx'));
            expect(badgeFinder, findsOneWidget);

            final badgeContainer = tester.widget<Container>(badgeFinder);
            final boxDec = badgeContainer.decoration as BoxDecoration;
            expect(boxDec.color, equals(Colors.amber.withAlpha(40)));
            expect(
              (boxDec.border as Border).top.color,
              equals(Colors.amber.shade700),
            );

            final badgeText = tester.widget<Text>(
              find.descendant(
                of: badgeFinder,
                matching: find.text('On Disk (Spooled)'),
              ),
            );
            expect(badgeText.style?.color, equals(const Color(0xFF78350F)));

            final badgeIcon = tester.widget<Icon>(
              find.descendant(
                of: badgeFinder,
                matching: find.byIcon(expectedIconData),
              ),
            );
            expect(badgeIcon.color, equals(const Color(0xFF78350F)));

            final compositedLightBg = Color.alphaBlend(
              Colors.amber.withAlpha(40),
              lightTheme.scaffoldBackgroundColor,
            );
            final lightContrast = _wcagContrastRatio(
              const Color(0xFF78350F),
              compositedLightBg,
            );
            expect(
              lightContrast,
              greaterThanOrEqualTo(7.0),
              reason:
                  'Light mode spooled badge must meet WCAG AAA (>= 7.0:1) in ${designSystem.name}',
            );
          }

          // 2. Dark Mode: foreground must be Colors.amber.shade300, border must be Colors.amber.shade400, contrast >= 7.0 (WCAG AAA)
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('dark_${designSystem.name}'),
              theme: darkTheme,
              home: cupertino.CupertinoTheme(
                data: darkCupertinoTheme,
                child: fluent.FluentTheme(
                  data: darkFluentTheme,
                  child: Scaffold(
                    body: StorageExplorerView(
                      session: session,
                      onInspectDurability: (_) {},
                    ),
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          for (var idx = 0; idx < 2; idx++) {
            final badgeFinder = find.byKey(Key('badge_spooled_$idx'));
            expect(badgeFinder, findsOneWidget);

            final badgeContainer = tester.widget<Container>(badgeFinder);
            final boxDec = badgeContainer.decoration as BoxDecoration;
            expect(boxDec.color, equals(Colors.amber.withAlpha(40)));
            expect(
              (boxDec.border as Border).top.color,
              equals(Colors.amber.shade400),
            );

            final badgeText = tester.widget<Text>(
              find.descendant(
                of: badgeFinder,
                matching: find.text('On Disk (Spooled)'),
              ),
            );
            expect(badgeText.style?.color, equals(Colors.amber.shade300));

            final badgeIcon = tester.widget<Icon>(
              find.descendant(
                of: badgeFinder,
                matching: find.byIcon(expectedIconData),
              ),
            );
            expect(badgeIcon.color, equals(Colors.amber.shade300));

            final compositedDarkBg = Color.alphaBlend(
              Colors.amber.withAlpha(40),
              darkTheme.scaffoldBackgroundColor,
            );
            final darkContrast = _wcagContrastRatio(
              Colors.amber.shade300,
              compositedDarkBg,
            );
            expect(
              darkContrast,
              greaterThanOrEqualTo(7.0),
              reason:
                  'Dark mode spooled badge must meet WCAG AAA (>= 7.0:1) in ${designSystem.name}',
            );
          }
        }
      },
    );

    testWidgets(
      'DurabilityInspectorView renders empty state, spooled pending banner, and verified swarm banner',
      (tester) async {
        var backCalled = 0;

        // 1. Empty state (item == null)
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: DurabilityInspectorView(
                item: null,
                onBack: () => backCalled++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('No Object Selected'), findsOneWidget);
        final emptyBackBtn = find.byKey(
          const Key('btn_back_to_explorer_empty'),
        );
        expect(emptyBackBtn, findsOneWidget);
        expect(tester.getSize(emptyBackBtn).height, greaterThanOrEqualTo(48.0));
        await tester.tap(emptyBackBtn);
        await tester.pumpAndSettle();
        expect(backCalled, equals(1));

        // 2. Spooled object state (dataMap == 'spooled')
        final spooledItem = ObjectMetadata(
          key: 'spooled_report.pdf',
          sizeBytes: BigInt.from(1024),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(1024),
        );
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: DurabilityInspectorView(
                item: spooledItem,
                onBack: () => backCalled++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Pending (Spooled in Local Gateway)'), findsOneWidget);
        expect(find.byKey(const Key('banner_swarm_pending')), findsOneWidget);
        expect(find.byKey(const Key('banner_swarm_verified')), findsNothing);

        // 3. Empty dataMap state (dataMap == '')
        final emptyDmItem = ObjectMetadata(
          key: 'ingesting.bin',
          sizeBytes: BigInt.from(512),
          lastModifiedEpochMs: 1700000000000,
          dataMap: '',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(512),
        );
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: DurabilityInspectorView(
                item: emptyDmItem,
                onBack: () => backCalled++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Pending chunk ingestion'), findsOneWidget);
        expect(find.byKey(const Key('banner_swarm_pending')), findsOneWidget);
        expect(find.byKey(const Key('banner_swarm_verified')), findsNothing);

        // 4. Legacy datamap prefixes (enc:, raw:, autonomi://datamap/, autonomi://folder-marker/) are NOT treated as committed
        for (final legacyDm in [
          'enc:9a8b7c6d5e4f',
          'raw:1a2b3c4d5e6f',
          'autonomi://datamap/legacy',
          'autonomi://folder-marker/legacy',
        ]) {
          final legacyItem = ObjectMetadata(
            key: 'legacy.bin',
            sizeBytes: BigInt.from(2048),
            lastModifiedEpochMs: 1700000000000,
            dataMap: legacyDm,
            batchOffset: BigInt.from(64),
            fileLength: BigInt.from(2048),
          );
          await tester.pumpWidget(
            MaterialApp(
              home: Scaffold(
                body: DurabilityInspectorView(
                  item: legacyItem,
                  onBack: () => backCalled++,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(find.text('Pending chunk ingestion'), findsOneWidget);
          expect(find.byKey(const Key('banner_swarm_pending')), findsOneWidget);
          expect(find.byKey(const Key('banner_swarm_verified')), findsNothing);
        }

        // 5. Committed autonomi://{DataMap JSON} state
        const committedDm = 'autonomi://{"chunks":["9a8b7c6d5e4f"]}';
        final committedItem = ObjectMetadata(
          key: 'committed.bin',
          sizeBytes: BigInt.from(2048),
          lastModifiedEpochMs: 1700000000000,
          dataMap: committedDm,
          batchOffset: BigInt.from(64),
          fileLength: BigInt.from(2048),
        );
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: DurabilityInspectorView(
                item: committedItem,
                onBack: () => backCalled++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text(committedDm), findsOneWidget);
        expect(find.byKey(const Key('banner_swarm_verified')), findsOneWidget);
        expect(find.byKey(const Key('banner_swarm_pending')), findsNothing);
      },
    );

    testWidgets(
      'StorageExplorerView and ConnectionView enforce canonical autonomi:// datamaps and bracketed [::1] IPv6 endpoints',
      (tester) async {
        expect(isEndpointSecure(endpoint: 'http://[::1]:8080'), isTrue);
        expect(isEndpointSecure(endpoint: 'http://[::1]'), isTrue);
        expect(isEndpointSecure(endpoint: 'http://::1:8080'), isFalse);
        expect(isEndpointSecure(endpoint: 'http://::1'), isFalse);

        // SSRF endpoints (link-local, IPv6 metadata, IPv4-mapped IPv6, unspecified, multicast, alternate IPv4, cloud metadata hostnames)
        for (final ssrfEndpoint in [
          'http://169.254.169.254/latest/meta-data/',
          'https://169.254.170.2/v2/credentials',
          'http://100.100.100.200/latest/meta-data/',
          'http://[fe80::1]:8080',
          'http://[fd00:ec2::254]/latest/meta-data/',
          'https://[::ffff:169.254.169.254]/',
          'http://0.0.0.0:8080',
          'http://[::]:8080',
          'http://224.0.0.1:8080',
          'http://[ff02::1]:8080',
          'http://2852039166/latest',
          'http://0251.0376.0251.0376/latest',
          'http://0xa9fea9fe/latest',
          'http://metadata.google.internal/computeMetadata/v1/',
        ]) {
          expect(
            () => validateEndpoint(endpoint: ssrfEndpoint),
            throwsA(anything),
            reason:
                'Expected SSRF endpoint "$ssrfEndpoint" to be rejected by validateEndpoint',
          );
          expect(
            isEndpointSecure(endpoint: ssrfEndpoint),
            isFalse,
            reason:
                'Expected SSRF endpoint "$ssrfEndpoint" to be rejected by isEndpointSecure',
          );
        }

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'datamap-check-bucket'),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'a_legacy_enc.bin',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 1000,
            dataMap: 'enc:9a8b7c6d5e4f',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'b_committed.bin',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 2000,
            dataMap: 'autonomi://{"chunks":["confirmed123"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Only the genuine autonomi://{DataMap JSON} object renders the green check_circle icon
        expect(find.byIcon(Icons.check_circle), findsOneWidget);
        expect(
          find.byTooltip(
            'Confirmed on Autonomi: autonomi://{"chunks":["confirmed123"]}',
          ),
          findsOneWidget,
        );
        expect(
          find.byTooltip('Confirmed on Autonomi: enc:9a8b7c6d5e4f'),
          findsNothing,
        );
      },
    );

    testWidgets(
      'Inspecting durability across Material, Cupertino, and Fluent shells preserves BucketExplorerView state and subfolder navigation',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'preserve-state-bucket'),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'nested/spooled_doc.txt',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );

        for (final system in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          session.setDesignSystem(system: system);
          await tester.pumpWidget(
            S3nomiApp(session: session, key: ValueKey(system.name)),
          );
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(const Key('nav_explorer')));
          await tester.pumpAndSettleAsync();

          final explorerElementBefore = tester.element(
            find.byType(StorageExplorerView, skipOffstage: false),
          );

          // Navigate into 'nested/' subfolder
          await tester.tap(find.byKey(const Key('tile_folder_0')));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(const Key('crumb_nested')), findsOneWidget);
          expect(find.text('spooled_doc.txt'), findsOneWidget);

          // Open Durability Inspector on nested/spooled_doc.txt
          await tester.tap(find.byKey(const Key('btn_object_options_0')));
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(const Key('menu_item_inspect_file')));
          await tester.pumpAndSettleAsync();

          expect(
            find.byKey(const Key('view_durability_inspector')),
            findsOneWidget,
          );
          expect(find.byKey(const Key('banner_swarm_pending')), findsOneWidget);
          expect(find.byKey(const Key('banner_swarm_verified')), findsNothing);

          // StorageExplorerView must remain mounted in the IndexedStack (same Element)
          final explorerElementDuring = tester.element(
            find.byType(StorageExplorerView, skipOffstage: false),
          );
          expect(
            identical(explorerElementBefore, explorerElementDuring),
            isTrue,
          );

          // Return to explorer and verify subfolder navigation ('nested/') was preserved
          await tester.tap(find.byKey(const Key('btn_back_durability')));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(const Key('crumb_nested')), findsOneWidget);
          expect(find.text('spooled_doc.txt'), findsOneWidget);

          // Navigate back up to root for the next shell iteration
          await tester.tap(find.byKey(const Key('btn_navigate_up')));
          await tester.pumpAndSettleAsync();
        }
      },
    );

    test('Sync upload (x-s3nomi-sync: true) and folder markers receiving RequestTimeout/spooled transition to autonomi:// via GET /_s3nomi/manifest/{bucket}', () async {
      var committed = false;
      var manifestCalls = 0;
      var headCalls = 0;
      final syncedHeaders = <String>[];
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() async {
        await server.close(force: true);
      });

      server.listen((HttpRequest req) async {
        await req.drain<void>();
        final path = req.uri.path;
        if (req.method == 'PUT') {
          if (path.endsWith('/')) {
            req.response
              ..statusCode = HttpStatus.ok
              ..headers.set('etag', '"folder-etag"');
            await req.response.close();
            return;
          }
          syncedHeaders.add(req.headers.value('x-s3nomi-sync') ?? '');
          req.response
            ..statusCode = path.endsWith('408.bin')
                ? HttpStatus.requestTimeout
                : HttpStatus.badRequest
            ..headers.contentType = ContentType('application', 'xml')
            ..write(
              '<?xml version="1.0" encoding="UTF-8"?>'
              '<Error><Code>RequestTimeout</Code>'
              '<Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message>'
              '</Error>',
            );
          await req.response.close();
          return;
        }
        if (req.method == 'GET' && path == '/_s3nomi/manifest/sync-bucket') {
          manifestCalls++;
          final dm = committed ? '{"chunks":["c1","c2"]}' : '';
          final body = jsonEncode([
            {
              'key': 'docs/',
              'size': 0,
              'etag': 'folder-etag',
              'datamap': dm,
              'datamap_json': committed
                  ? {
                      'chunks': ['c1', 'c2'],
                    }
                  : null,
              'batch_offset': 0,
              'file_length': 0,
              'created_at': '2026-10-12 00:00:00',
            },
            {
              'key': 'slow_commit_400.bin',
              'size': 512,
              'etag': 'e400',
              'datamap': dm,
              'datamap_json': committed
                  ? {
                      'chunks': ['c1', 'c2'],
                    }
                  : null,
              'batch_offset': 128,
              'file_length': 512,
              'created_at': '2026-10-12 00:00:00',
            },
            {
              'key': 'slow_commit_408.bin',
              'size': 512,
              'etag': 'e408',
              'datamap': dm,
              'datamap_json': committed
                  ? {
                      'chunks': ['c1', 'c2'],
                    }
                  : null,
              'batch_offset': 128,
              'file_length': 512,
              'created_at': '2026-10-12 00:00:00',
            },
          ]);
          req.response
            ..statusCode = HttpStatus.ok
            ..headers.contentType = ContentType.json
            ..write(body);
          await req.response.close();
          return;
        }
        if (req.method == 'HEAD') {
          headCalls++;
          req.response
            ..statusCode = HttpStatus.ok
            ..headers.set('etag', '"head-etag"');
          if (committed) {
            req.response
              ..headers.set(
                'x-amz-meta-datamap',
                'autonomi://{"chunks":["c1","c2"]}',
              )
              ..headers.set('x-amz-meta-batch-offset', '128')
              ..headers.set('x-amz-meta-file-length', '512');
          }
          await req.response.close();
          return;
        }
        req.response.statusCode = HttpStatus.ok;
        await req.response.close();
      });

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:${server.port}',
          tenant: 'sync-tenant',
          bucket: 'sync-bucket',
          accessKey: 'AKIA_SYNC_TEST',
          secretKey: 'SECRET_SYNC_TEST',
          passphrase: 'MasterVaultPassphrase!2026',
        ),
      );
      session.setFastMode(enabled: false);

      final folderMeta = await session.uploadObject(
        key: 'docs/',
        rawBytes: const <int>[],
      );
      expect(folderMeta.key, equals('docs/'));
      expect(folderMeta.dataMap, equals('spooled'));

      final meta400 = await session.uploadObject(
        key: 'slow_commit_400.bin',
        rawBytes: utf8.encode(
          'Synchronous upload payload exceeding 30s P2P commit window',
        ),
      );
      expect(meta400.dataMap, equals('spooled'));

      final meta408 = await session.uploadObjectSync(
        key: 'slow_commit_408.bin',
        rawBytes: utf8.encode(
          'Second synchronous upload hitting HTTP 408 RequestTimeout',
        ),
      );
      expect(meta408.dataMap, equals('spooled'));
      expect(syncedHeaders, equals(['true', 'true']));
      expect(
        session.listObjects().map((o) => o.dataMap).toList(),
        equals(['spooled', 'spooled', 'spooled']),
      );

      // Simulate background Autonomi batcher finishing the commit
      committed = true;
      final pendingUpdates = await session.fetchPendingDatamaps();
      expect(pendingUpdates.length, equals(3));
      expect(manifestCalls, equals(1));
      expect(headCalls, equals(0));
      final applied = session.applyDatamapUpdates(updates: pendingUpdates);
      expect(applied, equals(BigInt.from(3)));

      for (final obj in session.listObjects()) {
        expect(obj.dataMap, equals('autonomi://{"chunks":["c1","c2"]}'));
        if (!obj.key.endsWith('/')) {
          expect(obj.batchOffset, equals(BigInt.from(128)));
          expect(obj.fileLength, equals(BigInt.from(512)));
        }
      }
    });

    testWidgets(
      'Focus restoration returns keyboard focus to triggering buttons across UploadDialog, SettingsView, NewFolderDialog, and DurabilityInspectorView',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        for (final designSystem in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final bucketName = 'focus-restore-${designSystem.name}';
          final session = S3NomiSession(
            config: mockServer.config(bucket: bucketName),
          );
          session.setDesignSystem(system: designSystem);
          mockServer.seedObject(
            session,
            ObjectMetadata(
              key: 'audit_doc.enc',
              sizeBytes: BigInt.from(1024),
              lastModifiedEpochMs: 1775800000000,
              dataMap: 'autonomi://{"chunks":["c1"]}',
              batchOffset: BigInt.from(0),
              fileLength: BigInt.from(1024),
            ),
          );

          await tester.pumpWidget(
            S3nomiApp(
              key: ValueKey('focus_app_${designSystem.name}'),
              session: session,
            ),
          );
          await tester.pumpAndSettleAsync();

          // Navigate to Storage Explorer
          await tester.tap(find.byKey(const Key('nav_explorer')));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);

          // 1. SettingsView focus restoration to open_settings_button
          final settingsBtn = find.byKey(const Key('open_settings_button'));
          expect(settingsBtn, findsOneWidget);
          await tester.tap(settingsBtn);
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(const Key('close_settings_button')),
            findsOneWidget,
          );

          await tester.tap(find.byKey(const Key('close_settings_button')));
          await tester.pumpAndSettleAsync();
          expect(
            Focus.of(tester.element(settingsBtn)).hasFocus,
            isTrue,
            reason:
                'Closing SettingsView should restore focus to open_settings_button in ${designSystem.name}',
          );

          // 2. UploadDialog focus restoration to fab_upload
          final fabUpload = find.byKey(const Key('fab_upload'));
          expect(fabUpload, findsOneWidget);
          await tester.tap(fabUpload);
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(const Key('btn_open_custom_payload')),
            findsOneWidget,
          );

          await tester.tap(find.byKey(const Key('btn_open_custom_payload')));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(const Key('btn_cancel_upload')), findsOneWidget);

          await tester.tap(find.byKey(const Key('btn_cancel_upload')));
          await tester.pumpAndSettleAsync();
          expect(
            Focus.of(tester.element(fabUpload)).hasFocus,
            isTrue,
            reason:
                'Closing UploadDialog should restore focus to fab_upload in ${designSystem.name}',
          );

          // 3. NewFolderDialog focus restoration to btn_new_folder
          final newFolderBtn = find.byKey(const Key('btn_new_folder'));
          expect(newFolderBtn, findsOneWidget);
          await tester.tap(newFolderBtn);
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(const Key('btn_cancel_new_folder')),
            findsOneWidget,
          );

          await tester.tap(find.byKey(const Key('btn_cancel_new_folder')));
          await tester.pumpAndSettleAsync();
          expect(
            Focus.of(tester.element(newFolderBtn)).hasFocus,
            isTrue,
            reason:
                'Closing NewFolderDialog should restore focus to btn_new_folder in ${designSystem.name}',
          );

          // 4. DurabilityInspectorView focus restoration to btn_object_options_0
          final objectOptionsBtn = find.byKey(
            const Key('btn_object_options_0'),
          );
          expect(objectOptionsBtn, findsOneWidget);
          await tester.tap(objectOptionsBtn);
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(const Key('menu_item_inspect_file')));
          await tester.pumpAndSettleAsync();

          final backDurabilityBtn = find.byKey(
            const Key('btn_back_durability'),
          );
          expect(backDurabilityBtn, findsOneWidget);
          expect(
            Focus.of(tester.element(backDurabilityBtn)).hasFocus,
            isTrue,
            reason:
                'DurabilityInspectorView should autofocus btn_back_durability in ${designSystem.name}',
          );

          await tester.tap(backDurabilityBtn);
          await tester.pumpAndSettleAsync();
          expect(
            Focus.of(
              tester.element(find.byKey(const Key('btn_object_options_0'))),
            ).hasFocus,
            isTrue,
            reason:
                'Closing DurabilityInspectorView should restore focus to btn_object_options_0 in ${designSystem.name}',
          );
        }
      },
    );

    testWidgets(
      'StorageExplorerView supports Backspace, Alt+Up, Delete, F5, and Ctrl+R keyboard shortcuts',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'shortcuts-bucket'),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'reports/2026/q1.pdf',
            sizeBytes: BigInt.from(2048),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["c1"]}',
            batchOffset: BigInt.from(0),
            fileLength: BigInt.from(2048),
          ),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'archive/',
            sizeBytes: BigInt.zero,
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["c2"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.zero,
          ),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'top_secret.txt',
            sizeBytes: BigInt.from(512),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["c3"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(512),
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: BucketExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Navigate into reports/ -> 2026/
        await tester.tap(find.text('reports/'));
        await tester.pumpAndSettleAsync();
        expect(find.text('2026/'), findsOneWidget);

        await tester.tap(find.text('2026/'));
        await tester.pumpAndSettleAsync();
        expect(find.text('q1.pdf'), findsOneWidget);

        // 1. Backspace navigates up from reports/2026/ to reports/
        await tester.sendKeyEvent(LogicalKeyboardKey.backspace);
        await tester.pumpAndSettleAsync();
        expect(find.text('2026/'), findsOneWidget);
        expect(find.text('q1.pdf'), findsNothing);

        // 2. Alt+Up navigates up from reports/ to bucket root
        await tester.sendKeyDownEvent(LogicalKeyboardKey.altLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.altLeft);
        await tester.pumpAndSettleAsync();
        expect(find.text('reports/'), findsOneWidget);
        expect(find.text('top_secret.txt'), findsOneWidget);

        // 3. F5 refreshes objects from gateway (picks up newly seeded remote object)
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'f5_synced.log',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["f5"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );
        expect(find.text('f5_synced.log'), findsNothing);
        await tester.sendKeyEvent(LogicalKeyboardKey.f5);
        await tester.pumpAndSettleAsync();
        expect(find.text('f5_synced.log'), findsOneWidget);

        // 4. Ctrl+R refreshes objects from gateway
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'ctrl_r_synced.log',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["ctrlr"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );
        expect(find.text('ctrl_r_synced.log'), findsNothing);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.keyR);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await tester.pumpAndSettleAsync();
        expect(find.text('ctrl_r_synced.log'), findsOneWidget);

        // 5. Delete on a focused file tile prompts confirmation and deletes the file
        final fileTile = find.ancestor(
          of: find.text('top_secret.txt'),
          matching: find.byType(ListTile),
        );
        await tester.tap(fileTile);
        await tester.pumpAndSettleAsync();
        expect(Focus.of(tester.element(fileTile)).hasFocus, isTrue);

        await tester.sendKeyEvent(LogicalKeyboardKey.delete);
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(const Key('dialog_confirm_delete_file')),
          findsOneWidget,
        );

        await tester.tap(find.byKey(const Key('btn_confirm_delete_file')));
        await tester.pumpAndSettleAsync();
        expect(find.text('top_secret.txt'), findsNothing);

        // 6. Delete on a focused folder tile prompts confirmation and deletes the folder
        final archiveFolderTile = find.ancestor(
          of: find.text('archive/'),
          matching: find.byType(ListTile),
        );
        Focus.of(tester.element(archiveFolderTile)).requestFocus();
        await tester.pumpAndSettleAsync();
        expect(Focus.of(tester.element(archiveFolderTile)).hasFocus, isTrue);

        await tester.sendKeyEvent(LogicalKeyboardKey.delete);
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(const Key('dialog_confirm_delete_folder')),
          findsOneWidget,
        );

        await tester.tap(find.byKey(const Key('btn_confirm_delete_folder')));
        await tester.pumpAndSettleAsync();
        expect(find.text('archive/'), findsNothing);
      },
    );

    testWidgets(
      'Delete shortcut clears stale target on focus loss, cancel restores focus, and first file row avoids duplicate Divider',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'focus-divider-bucket'),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'docs/readme.md',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["d1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'notes.txt',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["n1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: BucketExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // 1. Verify the first file item Column (file_item_notes.txt) does NOT render an inner Divider
        // because the section Divider between folders and files is already rendered above it.
        final firstFileColumn = find.byKey(
          const ValueKey<String>('file_item_notes.txt'),
        );
        expect(firstFileColumn, findsOneWidget);
        expect(
          find.descendant(of: firstFileColumn, matching: find.byType(Divider)),
          findsNothing,
        );

        // 2. Focus the file tile, press Delete, cancel the dialog, and verify focus returns to the file tile
        final fileTile = find.byKey(const Key('tile_object_0'));
        Focus.of(tester.element(fileTile)).requestFocus();
        await tester.pumpAndSettleAsync();
        expect(Focus.of(tester.element(fileTile)).hasFocus, isTrue);

        await tester.sendKeyEvent(LogicalKeyboardKey.delete);
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(const Key('dialog_confirm_delete_file')),
          findsOneWidget,
        );

        await tester.tap(find.byKey(const Key('btn_cancel_delete_file')));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(const Key('dialog_confirm_delete_file')),
          findsNothing,
        );
        expect(
          Focus.of(tester.element(find.byKey(const Key('tile_object_0'))))
              .hasFocus,
          isTrue,
        );

        // 3. Move focus away from the file row to btn_new_folder; pressing Delete must NOT prompt to delete notes.txt
        final newFolderBtn = find.byKey(const Key('btn_new_folder'));
        Focus.of(tester.element(newFolderBtn)).requestFocus();
        await tester.pumpAndSettleAsync();
        expect(Focus.of(tester.element(newFolderBtn)).hasFocus, isTrue);

        await tester.sendKeyEvent(LogicalKeyboardKey.delete);
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(const Key('dialog_confirm_delete_file')),
          findsNothing,
        );
        expect(
          find.byKey(const Key('dialog_confirm_delete_folder')),
          findsNothing,
        );
      },
    );

    testWidgets(
      'Partial folder upload preserves snackbar_folder_upload_partial without being clobbered by green success SnackBar',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_partial_upload_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });
        File('${tempDir.path}/ok.txt').writeAsStringSync('Uploaded file 1');
        File('${tempDir.path}/fail.txt').writeAsStringSync('Failing file 2');

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'partial-upload-bucket'),
        );

        await tester.pumpWidget(
          MaterialApp(
            home: StorageExplorerView(
              session: session,
              onInspectDurability: (_) {},
              onPickDirectory: () async => tempDir.path,
              directoryUploadPoolRunner:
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
                      {
                        'type': 'success',
                        'key': fileKeys.first,
                        'sizeBytes': 15,
                        'lastModifiedEpochMs': 1775800000000,
                        'dataMap': 'spooled',
                        'batchOffset': 0,
                        'fileLength': 15,
                      },
                      () {},
                      () => false,
                    );
                    onMessage(
                      {
                        'type': 'file_error',
                        'key': fileKeys.last,
                        'fileName': 'fail.txt',
                        'error': 'Simulated HTTP 500 InternalError',
                      },
                      () {},
                      () => false,
                    );
                    onMessage(
                      {
                        'type': 'done',
                        'lastError': 'Simulated HTTP 500 InternalError',
                        'createdEmptyFolders': const <Map<String, Object?>>[],
                      },
                      () {},
                      () => true,
                    );
                    return true;
                  },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(const Key('fab_upload')));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('btn_pick_folder')));
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(const Key('snackbar_folder_upload_partial')),
          findsOneWidget,
        );
        expect(
          find.textContaining('Simulated HTTP 500 InternalError'),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'Shell bucket switch resets active S3 DRM preview back to Explorer, cleanRustError preserves parentheses, and UploadDialog clears stale slice info',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        // 1. S3nomiErrorFormatter.cleanMessage strips outer AnyhowException(...) without stripping inner parentheses
        expect(
          S3nomiErrorFormatter.cleanMessage(
            'AnyhowException(Gateway error (HTTP 502): Bad Gateway (upstream))',
          ),
          equals('Gateway error (HTTP 502): Bad Gateway (upstream)'),
        );

        // 2. Shell bucket switch while viewing S3 DRM preview resets drmFilePath/drmBucket and returns to Explorer
        final session = S3NomiSession(
          config: mockServer.config(bucket: 'drm-bucket-a'),
        );
        await tester.runAsync(() => session.addBucket(name: 'drm-bucket-b'));
        session.selectBucket(name: 'drm-bucket-a');
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'other.txt',
            sizeBytes: BigInt.from(64),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["c2"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(64),
          ),
          bucket: 'drm-bucket-b',
        );
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'secret_notes.txt',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: 1775800000000,
            dataMap: 'autonomi://{"chunks":["c1"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
          bucket: 'drm-bucket-a',
        );

        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(const Key('nav_explorer')));
        await tester.pumpAndSettleAsync();

        // Open secret_notes.txt in DRM Code Vault (index 2) via options menu
        await tester.tap(find.byKey(const Key('btn_object_options_0')));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(const Key('menu_item_preview_file')));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(const Key('btn_drm_back')), findsOneWidget);

        // Switch bucket from the shell's top bar dropdown to drm-bucket-b
        await tester.tap(find.byKey(const Key('dropdown_bucket')));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.text('drm-bucket-b').last);
        await tester.pumpAndSettleAsync();

        // Active view must return to StorageExplorerView (index 1) and clear S3 DRM preview
        expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);
        expect(find.byKey(const Key('btn_drm_back')), findsNothing);

        // 3. UploadDialog clears _sliceInfo when payload changes
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'drm-bucket-b',
                session: session,
                onUploaded: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(const Key('btn_slice_chunk')));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(const Key('text_slice_chunk_info')), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('input_payload_content')),
          'Updated payload content clears stale slice chunk hash',
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(const Key('text_slice_chunk_info')), findsNothing);
      },
    );
  });
}
