import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection/connection_view.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';
import 'package:s3nomi_app/src/widgets/maintenance_window_banner.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

const String _adminToken = 'test-maint-admin-token-secret';

double _relativeLuminance(Color c) {
  double linearize(double ch) {
    return ch <= 0.03928
        ? ch / 12.92
        : math.pow((ch + 0.055) / 1.055, 2.4).toDouble();
  }

  return 0.2126 * linearize(c.r) +
      0.7152 * linearize(c.g) +
      0.0722 * linearize(c.b);
}

Future<void> _pumpUntilCondition(
  WidgetTester tester,
  bool Function() predicate, {
  int maxIterations = 80,
  Duration step = const Duration(milliseconds: 50),
}) async {
  for (var i = 0; i < maxIterations; i++) {
    await tester.runAsync(() => Future<void>.delayed(step));
    await tester.pump(step);
    if (predicate()) {
      return;
    }
  }
}

double _contrastRatio(Color a, Color b) {
  final l1 = _relativeLuminance(a);
  final l2 = _relativeLuminance(b);
  final lighter = l1 > l2 ? l1 : l2;
  final darker = l1 > l2 ? l2 : l1;
  return (lighter + 0.05) / (darker + 0.05);
}

({int statusCode, String body}) _sendHttpPostSync(
  MockS3Server server,
  String path,
  Map<String, Object?> payload, {
  String? bearerToken,
}) {
  final bodyBytes = utf8.encode(jsonEncode(payload));
  final authLine = bearerToken != null
      ? 'Authorization: Bearer $bearerToken\r\n'
      : '';
  final headerBytes = ascii.encode(
    'POST $path HTTP/1.1\r\n'
    'Host: ${server.host}:${server.port}\r\n'
    '${authLine}Content-Type: application/json\r\n'
    'Content-Length: ${bodyBytes.length}\r\n'
    'Connection: close\r\n'
    '\r\n',
  );
  final sock = RawSynchronousSocket.connectSync(server.host, server.port);
  try {
    sock.writeFromSync(headerBytes);
    if (bodyBytes.isNotEmpty) {
      sock.writeFromSync(bodyBytes);
    }
    final builder = BytesBuilder(copy: false);
    while (true) {
      final chunk = sock.readSync(65536);
      if (chunk == null || chunk.isEmpty) break;
      builder.add(chunk);
    }
    final raw = builder.takeBytes();
    var headerEnd = -1;
    for (var i = 0; i + 3 < raw.length; i++) {
      if (raw[i] == 13 &&
          raw[i + 1] == 10 &&
          raw[i + 2] == 13 &&
          raw[i + 3] == 10) {
        headerEnd = i;
        break;
      }
    }
    if (headerEnd < 0) {
      throw StateError('Malformed HTTP response from mock server for $path');
    }
    final headerText = ascii.decode(raw.sublist(0, headerEnd));
    final headerLines = headerText.split('\r\n');
    final statusCode = int.parse(headerLines.first.split(' ')[1]);
    final isChunked = headerLines.any(
      (line) =>
          line.toLowerCase().startsWith('transfer-encoding:') &&
          line.toLowerCase().contains('chunked'),
    );
    final rawBody = raw.sublist(headerEnd + 4);
    final String body;
    if (isChunked) {
      final decoded = BytesBuilder(copy: false);
      var offset = 0;
      while (offset < rawBody.length) {
        var lineEnd = -1;
        for (var i = offset; i + 1 < rawBody.length; i++) {
          if (rawBody[i] == 13 && rawBody[i + 1] == 10) {
            lineEnd = i;
            break;
          }
        }
        if (lineEnd < 0) break;
        final sizeHex = ascii
            .decode(rawBody.sublist(offset, lineEnd))
            .split(';')
            .first
            .trim();
        final chunkLen = int.parse(sizeHex, radix: 16);
        offset = lineEnd + 2;
        if (chunkLen == 0) break;
        decoded.add(rawBody.sublist(offset, offset + chunkLen));
        offset += chunkLen + 2;
      }
      body = utf8.decode(decoded.takeBytes());
    } else {
      body = utf8.decode(rawBody);
    }
    return (statusCode: statusCode, body: body);
  } finally {
    sock.closeSync();
  }
}

Future<Map<String, Object?>> _postControl(
  MockS3Server server,
  String action,
  Map<String, Object?> payload,
) async {
  final resp = _sendHttpPostSync(server, '/__test_control/$action', payload);
  if (resp.statusCode != 200) {
    throw StateError(
      'Control $action failed (${resp.statusCode}): ${resp.body}',
    );
  }
  return (jsonDecode(resp.body) as Map).map((k, v) => MapEntry('$k', v));
}

Future<Map<String, Object?>> _postAdminMaintenance(
  MockS3Server server,
  Map<String, Object?> body,
) async {
  final resp = _sendHttpPostSync(
    server,
    '/_s3nomi/admin/maintenance',
    body,
    bearerToken: _adminToken,
  );
  if (resp.statusCode != 200) {
    throw StateError(
      'Admin maintenance POST failed (${resp.statusCode}): ${resp.body}',
    );
  }
  return (jsonDecode(resp.body) as Map).map((k, v) => MapEntry('$k', v));
}

Future<void> _setAdminToken(MockS3Server server) async {
  await _postControl(server, 'set_admin_token', <String, Object?>{
    'token': _adminToken,
  });
}

Future<void> _seedAccountNotice(MockS3Server server) async {
  await _postControl(server, 'seed_account_notices', <String, Object?>{
    'notices': <Map<String, Object?>>[
      <String, Object?>{
        'notice_id': 'ntc-maint-check-1',
        'created_at_ms': 1776000000000,
        'kind': 'dmca_takedown',
        'share_id': 'sh_maint_check',
        'bucket': 'maint-bucket',
        'reason_code': 'dmca_512c',
        'restore_eligible_after_ms': 1776864000000,
        'acknowledged': false,
      },
    ],
  });
}

MaintenanceWindowStatus _sampleActiveStatus({
  String startsAtZulu = '2026-12-27T02:00:00Z',
  String endsAtZulu = '2026-12-27T04:00:00Z',
  String summary = 'Planned gateway upgrade across primary storage nodes.',
}) {
  return MaintenanceWindowStatus(
    state: MaintenanceWindowState.active,
    noticeId: 'maint_test_1',
    revision: BigInt.from(1),
    startsAtZulu: startsAtZulu,
    endsAtZulu: endsAtZulu,
    announcedAtZulu: '2026-12-26T00:00:00Z',
    clearedAtZulu: null,
    reasonCode: 'scheduled_upgrade',
    operatorNote: null,
    summary: summary,
    backupManifestsReminder: true,
    manifestBackupGuidance: 'Export your bucket coordinate manifests (.s3nomi-manifest.v3 / .ndjson) to safe offline storage.',
  );
}

Widget _wrapInShell({
  required AppDesignSystem designSystem,
  required Widget child,
  Brightness brightness = Brightness.light,
  Locale locale = const Locale('en'),
  double textScale = 1.0,
}) {
  Widget mediaQueryWrap(BuildContext ctx, Widget? appChild) {
    final data = MediaQuery.of(ctx)
        .copyWith(textScaler: TextScaler.linear(textScale));
    return AdaptiveShellScope(
      designSystem: designSystem,
      child: MediaQuery(
        data: data,
        child: Directionality(
          textDirection: locale.languageCode == 'ar'
              ? TextDirection.rtl
              : TextDirection.ltr,
          child: appChild!,
        ),
      ),
    );
  }

  const details = ColorPresetDetails(
    preset: AppColorPreset.oceanBlue,
    name: 'Ocean Blue',
    description: 'High contrast ocean blue theme',
    primaryHexLight: '#0A58CA',
    primaryHexDark: '#6EA8FE',
    accentHex: '#0DCAF0',
    wcagRating: 'AAA',
    contrastRatioLight: '7.2:1',
    contrastRatioDark: '8.1:1',
  );

  switch (designSystem) {
    case AppDesignSystem.cupertino:
      return cupertino.CupertinoApp(
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        theme: ThemeColors.buildCupertinoTheme(details, brightness),
        builder: mediaQueryWrap,
        home: cupertino.CupertinoPageScaffold(
          child: SafeArea(
            child: Material(type: MaterialType.transparency, child: child),
          ),
        ),
      );
    case AppDesignSystem.fluent:
      return fluent.FluentApp(
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        theme: ThemeColors.buildFluentTheme(details, brightness),
        builder: mediaQueryWrap,
        home: fluent.ScaffoldPage(
          content: Material(type: MaterialType.transparency, child: child),
        ),
      );
    case AppDesignSystem.material:
    case AppDesignSystem.auto:
      return MaterialApp(
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        theme: ThemeColors.buildMaterialTheme(details, brightness),
        builder: mediaQueryWrap,
        home: Scaffold(body: SafeArea(child: child)),
      );
  }
}

AdaptiveShellStyle _styleFor(
  AppDesignSystem designSystem, {
  bool isDark = false,
}) {
  return AdaptiveShellStyle(designSystem: designSystem, isDark: isDark);
}

void main() {
  setUpAll(() async {
    await initTestRustLib();
  });

  group('MaintenanceWindowBanner rendering and accessibility invariants', () {
    testWidgets('hides banner when status is null or explicitly all_clear', (
      tester,
    ) async {
      await tester.pumpWidget(
        _wrapInShell(
          designSystem: AppDesignSystem.material,
          child: MaintenanceWindowBanner(
            status: null,
            adaptiveStyle: _styleFor(AppDesignSystem.material),
          ),
        ),
      );
      expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsNothing);

      final cleared = MaintenanceWindowStatus(
        state: MaintenanceWindowState.allClear,
        noticeId: 'maint_test_1',
        revision: BigInt.from(2),
        startsAtZulu: '2026-12-27T02:00:00Z',
        endsAtZulu: '2026-12-27T04:00:00Z',
        announcedAtZulu: '2026-12-26T00:00:00Z',
        clearedAtZulu: '2026-12-27T04:05:00Z',
        reasonCode: 'scheduled_upgrade',
        operatorNote: null,
        summary: '',
        backupManifestsReminder: false,
        manifestBackupGuidance: '',
      );
      await tester.pumpWidget(
        _wrapInShell(
          designSystem: AppDesignSystem.material,
          child: MaintenanceWindowBanner(
            status: cleared,
            adaptiveStyle: _styleFor(AppDesignSystem.material),
          ),
        ),
      );
      expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsNothing);
    });

    for (final ds in const <AppDesignSystem>[
      AppDesignSystem.material,
      AppDesignSystem.cupertino,
      AppDesignSystem.fluent,
    ]) {
      testWidgets(
        'renders Zulu window, offline manifest backup reminder, CTA, and zero dismiss button in ${ds.name} shell at 375dp 2.0x scale',
        (tester) async {
          await tester.binding.setSurfaceSize(const Size(375, 812));
          addTearDown(() => tester.binding.setSurfaceSize(null));

          var backupTapped = 0;
          final status = _sampleActiveStatus();
          await tester.pumpWidget(
            _wrapInShell(
              designSystem: ds,
              textScale: 2.0,
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(16),
                child: MaintenanceWindowBanner(
                  status: status,
                  adaptiveStyle: _styleFor(ds),
                  onBackUpManifest: () => backupTapped++,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(tester.takeException(), isNull);
          expect(
            find.byKey(AppKeys.bannerScheduledMaintenance),
            findsOneWidget,
          );
          expect(find.textContaining('2026-12-27T02:00:00Z'), findsOneWidget);
          expect(find.textContaining('2026-12-27T04:00:00Z'), findsOneWidget);
          expect(find.textContaining('.s3nomi-manifest.v3'), findsOneWidget);
          expect(find.textContaining('.ndjson'), findsOneWidget);
          expect(
            find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.btnDismissPendingNoticesBanner),
            findsNothing,
          );
          expect(find.byIcon(Icons.close), findsNothing);
          expect(find.byIcon(cupertino.CupertinoIcons.xmark), findsNothing);
          expect(find.byIcon(fluent.FluentIcons.chrome_close), findsNothing);

          await tester.ensureVisible(
            find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
          );
          await tester.tap(
            find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
          );
          await tester.pump(const Duration(milliseconds: 200));
          expect(backupTapped, equals(1));
        },
      );
    }

    testWidgets(
      'renders overflow-free across all six locales including RTL Arabic at 375dp and 2.0x text scale',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        const locales = <Locale>[
          Locale('en'),
          Locale('es'),
          Locale('ar'),
          Locale('zh'),
          Locale('ru'),
          Locale('hi'),
        ];
        final status = _sampleActiveStatus();

        for (final locale in locales) {
          for (final isDark in const <bool>[false, true]) {
            await tester.pumpWidget(
              _wrapInShell(
                designSystem: AppDesignSystem.material,
                brightness: isDark ? Brightness.dark : Brightness.light,
                locale: locale,
                textScale: 2.0,
                child: SingleChildScrollView(
                  padding: const EdgeInsets.all(16),
                  child: MaintenanceWindowBanner(
                    status: status,
                    adaptiveStyle: _styleFor(
                      AppDesignSystem.material,
                      isDark: isDark,
                    ),
                    onBackUpManifest: () {},
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Unexpected layout error for locale=${locale.languageCode} dark=$isDark',
            );
            expect(
              find.byKey(AppKeys.bannerScheduledMaintenance),
              findsOneWidget,
            );
          }
        }
      },
    );

    testWidgets(
      'omits Back Up Manifest button when onBackUpManifest is null and strips ANSI, C0, C1, BiDi, and zero-width characters across maintenance fields',
      (tester) async {
        final status = _sampleActiveStatus(
          startsAtZulu: '2026\u200E-12-28\u0085T01:00:00Z\u009B31m\u200B',
          endsAtZulu: '2026\u200F-12-28\u061CT03:00:00Z\uFEFF\u2066\u009D',
          summary: 'Upgrade\n\u001B[31mwindow\u202Espoof\u0085\u009B31m\talert\u200B\uFEFF\u061C\u200E\u200F\u2066\u009Dhidden\u0007end',
        );
        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: MaintenanceWindowBanner(
              status: status,
              adaptiveStyle: _styleFor(AppDesignSystem.material),
              onBackUpManifest: null,
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
          findsNothing,
        );
        final summaryWidget = tester.widget<Text>(
          find.byKey(AppKeys.textScheduledMaintenanceSummary),
        );
        final windowWidget = tester.widget<Text>(
          find.byKey(AppKeys.textScheduledMaintenanceWindow),
        );
        const forbidden = <String>[
          '\n',
          '\u001B',
          '\u0085',
          '\u009B',
          '\u009D',
          '\u061C',
          '\u200B',
          '\u200E',
          '\u200F',
          '\u202E',
          '\u2066',
          '\uFEFF',
        ];
        expect(summaryWidget.data, equals('Upgrade windowspoof alertend'));
        expect(summaryWidget.data!.contains('hidden'), isFalse);
        expect(windowWidget.data, contains('2026-12-28T01:00:00Z'));
        expect(windowWidget.data, contains('2026-12-28T03:00:00Z'));
        for (final ch in forbidden) {
          expect(summaryWidget.data!.contains(ch), isFalse);
          expect(windowWidget.data!.contains(ch), isFalse);
        }
      },
    );

    test('palette maintains WCAG 2.1 AAA contrast in light and dark modes', () {
      // Matches _MaintenanceBannerPalette in maintenance_window_banner.dart.
      expect(
        _contrastRatio(const Color(0xFF431407), const Color(0xFFFFF4E5)),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(Colors.white, const Color(0xFF7C2D12)),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(const Color(0xFFFFEDD5), const Color(0xFF2A1205)),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(const Color(0xFF1F0B02), const Color(0xFFFED7AA)),
        greaterThanOrEqualTo(7.0),
      );
    });
  });

  group('Pre-unlock ConnectionView scheduled maintenance integration', () {
    late MockS3Server server;
    late S3NomiSession session;

    setUp(() async {
      server = await MockS3Server.start(verifySigV4: true);
      await _setAdminToken(server);
      session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: server.endpoint,
          tenant: 'maint-tenant',
          bucket: 'maint-bucket',
          accessKey: 'mock-access',
          secretKey: 'mock-secret',
          passphrase: '',
        ),
      );
    });

    tearDown(() async {
      await server.stop();
    });

    testWidgets(
      'probes unauthenticated maintenance endpoint on mount, displays sticky Zulu banner without manifest CTA, and clears on all_clear',
      (tester) async {
        await tester.runAsync(() async {
          await _postAdminMaintenance(server, <String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-28T01:00:00Z',
            'ends_at_zulu': '2026-12-28T03:00:00Z',
            'reason_code': 'scheduled_maintenance',
            'note': 'Database compaction window.',
          });
        });

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: ConnectionView(
              session: session,
              onConnected: () {},
              enableDevServerOverride: false,
              initialAdvancedManualExpanded: true,
            ),
          ),
        );

        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.bannerScheduledMaintenance),
        );

        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsOneWidget);
        final windowText =
            tester
                .widget<Text>(
                  find.byKey(AppKeys.textScheduledMaintenanceWindow),
                )
                .data ??
            '';
        expect(windowText, contains('2026-12-28T01:00:00Z'));
        expect(windowText, contains('2026-12-28T03:00:00Z'));
        final reminderText =
            tester
                .widget<Text>(
                  find.byKey(AppKeys.textScheduledMaintenanceBackupReminder),
                )
                .data ??
            '';
        expect(reminderText, contains('.s3nomi-manifest.v3'));
        expect(reminderText, contains('.ndjson'));
        expect(
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
          findsNothing,
        );

        await tester.runAsync(() async {
          await _postAdminMaintenance(server, <String, Object?>{
            'action': 'all_clear',
          });
        });
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await _pumpUntilCondition(
          tester,
          () =>
              find.byKey(AppKeys.bannerScheduledMaintenance).evaluate().isEmpty,
        );

        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsNothing);
      },
    );

    testWidgets(
      'clearing endpoint while maintenance probe is in flight prevents stale banner resurrection',
      (tester) async {
        var probeArrived = false;
        var serverClosed = false;
        late Completer<void> releaseProbe;
        late HttpServer delayedServer;
        await tester.runAsync(() async {
          releaseProbe = Completer<void>();
          delayedServer = await HttpServer.bind(
            InternetAddress.loopbackIPv4,
            0,
          );
          unawaited(
            delayedServer.forEach((req) async {
              probeArrived = true;
              await releaseProbe.future;
              if (serverClosed) return;
              req.response
                ..statusCode = 200
                ..headers.contentType = ContentType.json
                ..write(
                  jsonEncode(<String, Object?>{
                    'maintenance': <String, Object?>{
                      'state': 'active',
                      'notice_id': 'maint_stale_probe_1',
                      'revision': 1,
                      'starts_at_zulu': '2026-12-31T01:00:00Z',
                      'ends_at_zulu': '2026-12-31T03:00:00Z',
                      'announced_at_zulu': '2026-12-30T00:00:00Z',
                      'cleared_at_zulu': null,
                      'reason_code': 'scheduled_maintenance',
                      'backup_manifests_reminder': true,
                      'summary': 'Stale endpoint maintenance window.',
                      'manifest_backup_guidance': 'Export your bucket coordinate manifests (.s3nomi-manifest.v3 / .ndjson) to safe offline storage.',
                    },
                  }),
                );
              await req.response.close();
            }),
          );
        });
        addTearDown(() async {
          serverClosed = true;
          if (!releaseProbe.isCompleted) {
            releaseProbe.complete();
          }
          await delayedServer.close(force: true);
        });

        final blankEndpointSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: '',
            tenant: 'maint-tenant',
            bucket: 'maint-bucket',
            accessKey: 'mock-access',
            secretKey: 'mock-secret',
            passphrase: '',
          ),
        );
        addTearDown(blankEndpointSession.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: ConnectionView(
              session: blankEndpointSession,
              onConnected: () {},
              enableDevServerOverride: false,
              initialAdvancedManualExpanded: true,
            ),
          ),
        );
        await tester.pumpAndSettle();

        final delayedEndpoint =
            'http://${delayedServer.address.address}:${delayedServer.port}';
        final endpointField = find.byKey(AppKeys.inputEndpoint);
        await tester.ensureVisible(endpointField);
        await tester.enterText(endpointField, delayedEndpoint);
        await tester.pump(const Duration(milliseconds: 450));
        await _pumpUntilCondition(tester, () => probeArrived);
        expect(probeArrived, isTrue);

        // Clear the endpoint field while the probe HTTP response is still pending.
        await tester.enterText(endpointField, '');
        await tester.pump();

        // Now release the stale active maintenance response.
        await tester.runAsync(() async {
          if (!releaseProbe.isCompleted) {
            releaseProbe.complete();
          }
          await Future<void>.delayed(const Duration(milliseconds: 250));
        });
        await tester.pump();

        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsNothing);
      },
    );

    for (final ds in const <AppDesignSystem>[
      AppDesignSystem.cupertino,
      AppDesignSystem.fluent,
    ]) {
      testWidgets(
        'renders pre-unlock ConnectionView maintenance banner without manifest CTA or overflow in ${ds.name} shell',
        (tester) async {
          await tester.binding.setSurfaceSize(const Size(375, 812));
          addTearDown(() => tester.binding.setSurfaceSize(null));

          await tester.runAsync(() async {
            await _postAdminMaintenance(server, <String, Object?>{
              'action': 'announce',
              'starts_at_zulu': '2026-12-28T01:00:00Z',
              'ends_at_zulu': '2026-12-28T03:00:00Z',
              'reason_code': 'scheduled_maintenance',
              'note': 'Database compaction window.',
            });
          });

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: ds,
              textScale: 2.0,
              child: ConnectionView(
                session: session,
                onConnected: () {},
                enableDevServerOverride: false,
              ),
            ),
          );

          await pumpUntilFound(
            tester,
            find.byKey(AppKeys.bannerScheduledMaintenance),
          );

          expect(tester.takeException(), isNull);
          expect(
            find.byKey(AppKeys.bannerScheduledMaintenance),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
            findsNothing,
          );
        },
      );
    }
  });

  group('Unlocked BucketExplorerView sticky maintenance integration', () {
    late MockS3Server server;
    late S3NomiSession session;
    late Directory tempDir;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('s3nomi_maint_test_');
      server = await MockS3Server.start(
        verifySigV4: true,
        initialPersistentBuckets: const <String>{
          'maint-bucket',
          'other-bucket',
        },
      );
      await _setAdminToken(server);
      final cfg = server.config(
        bucket: 'maint-bucket',
        passphrase: server.defaultPassphrase,
        reset: false,
      );
      session = S3NomiSession(config: cfg);
      await session.verifyAndConnect();
      session.setDownloadsDirOverride(path: tempDir.path);
      StorageExplorerView.debugSaveMaintenanceManifestPathPicker = null;
    });

    tearDown(() async {
      StorageExplorerView.debugSaveMaintenanceManifestPathPicker = null;
      await server.stop();
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    testWidgets(
      'persists across notice acknowledgment, past ends_at_zulu overrun, and 503 outages; exports manifest via CTA; and clears on all_clear',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        // Seed a committed object so manifest export has a coordinate entry.
        await tester.runAsync(() async {
          await session.uploadObjectSync(
            key: 'alpha.bin',
            rawBytes: List<int>.filled(64, 0x42),
          );
          await _seedAccountNotice(server);
          // Announce a window already in the past to verify no wall-clock expiry.
          await _postAdminMaintenance(server, <String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2020-01-01T00:00:00Z',
            'ends_at_zulu': '2020-01-01T01:00:00Z',
            'reason_code': 'scheduled_maintenance',
            'note': 'Overrun maintenance window verification.',
          });
          await session.fetchAccountNotices();
        });

        final manifestTarget = '${tempDir.path}/backup.s3nomi-manifest.v3';
        StorageExplorerView.debugSaveMaintenanceManifestPathPicker =
            ({required String dialogTitle, required String fileName}) async {
              return manifestTarget;
            };

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: StorageExplorerView(
              session: session,
              selectedBucket: 'maint-bucket',
              onInspectDurability: (_) {},
            ),
          ),
        );

        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.bannerScheduledMaintenance),
        );

        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsOneWidget);
        final windowText =
            tester
                .widget<Text>(
                  find.byKey(AppKeys.textScheduledMaintenanceWindow),
                )
                .data ??
            '';
        expect(windowText, contains('2020-01-01T00:00:00Z'));
        expect(windowText, contains('2020-01-01T01:00:00Z'));
        final reminderText =
            tester
                .widget<Text>(
                  find.byKey(AppKeys.textScheduledMaintenanceBackupReminder),
                )
                .data ??
            '';
        expect(reminderText, contains('.s3nomi-manifest.v3'));
        expect(reminderText, contains('.ndjson'));
        expect(find.byKey(AppKeys.bannerPendingAccountNotices), findsOneWidget);

        // Clicking Back Up Manifest triggers real manifest export.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
        );
        await _pumpUntilCondition(
          tester,
          () => File(manifestTarget).existsSync(),
        );
        expect(File(manifestTarget).lengthSync(), greaterThan(0));

        // Acknowledge the account notice AND dismiss ExplorerPendingNoticesBanner.
        await tester.runAsync(() async {
          await session.acknowledgeAccountNotice(noticeId: 'ntc-maint-check-1');
        });
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDismissPendingNoticesBanner),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnDismissPendingNoticesBanner));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 200));

        expect(find.byKey(AppKeys.bannerPendingAccountNotices), findsNothing);
        // Maintenance banner MUST stay mounted despite notice ack & dismissal.
        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsOneWidget);

        // Inject 503 outage on gateway refreshes; sticky banner MUST stay mounted.
        server.addFaultRule(
          S3MockFaultRule(
            method: 'GET',
            pathPrefix: '/maint-bucket',
            statusCode: 503,
            rawBody: 'Service Unavailable during maintenance',
          ),
        );
        server.addFaultRule(
          S3MockFaultRule(
            method: 'GET',
            pathPrefix: '/_s3nomi/manifest/',
            statusCode: 503,
            rawBody: 'Service Unavailable during maintenance',
          ),
        );
        server.addFaultRule(
          S3MockFaultRule(
            method: 'GET',
            pathPrefix: '/_s3nomi/maintenance',
            statusCode: 503,
            rawBody: 'Service Unavailable during maintenance',
          ),
        );
        final baselineRequests = (await tester.runAsync(
          () => server.getRecordedRequests(),
        ))!.length;
        await tester.ensureVisible(find.byKey(AppKeys.btnRefreshObjects));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnRefreshObjects));
        var sawMaintOutageRequest = false;
        var sawSyncOutageRequest = false;
        for (var i = 0; i < 80; i++) {
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 50));
            final recorded = await server.getRecordedRequests();
            final fresh = recorded.skip(baselineRequests);
            sawMaintOutageRequest = fresh.any(
              (r) => r.path.startsWith('/_s3nomi/maintenance'),
            );
            sawSyncOutageRequest = fresh.any(
              (r) =>
                  r.path.startsWith('/maint-bucket') ||
                  r.path.startsWith('/_s3nomi/manifest/'),
            );
          });
          await tester.pump(const Duration(milliseconds: 50));
          if (sawMaintOutageRequest &&
              sawSyncOutageRequest &&
              find
                  .byKey(AppKeys.snackbarGatewaySyncError)
                  .evaluate()
                  .isNotEmpty) {
            break;
          }
        }
        expect(sawMaintOutageRequest, isTrue);
        expect(sawSyncOutageRequest, isTrue);
        expect(find.byKey(AppKeys.snackbarGatewaySyncError), findsOneWidget);
        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsOneWidget);

        // Clear fault rules and announce all_clear -> refresh clears banner immediately.
        server.clearFaultRules();
        await tester.runAsync(() async {
          await _postAdminMaintenance(server, <String, Object?>{
            'action': 'all_clear',
          });
        });
        await tester.ensureVisible(find.byKey(AppKeys.btnRefreshObjects));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnRefreshObjects));
        await _pumpUntilCondition(
          tester,
          () =>
              find.byKey(AppKeys.bannerScheduledMaintenance).evaluate().isEmpty,
        );
        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsNothing);
      },
    );

    for (final ds in const <AppDesignSystem>[
      AppDesignSystem.material,
      AppDesignSystem.cupertino,
      AppDesignSystem.fluent,
    ]) {
      testWidgets(
        'renders unlocked BucketExplorerView maintenance banner without overflow in ${ds.name} shell at 375dp and 2.0x text scale',
        (tester) async {
          await tester.binding.setSurfaceSize(const Size(375, 812));
          addTearDown(() => tester.binding.setSurfaceSize(null));

          await tester.runAsync(() async {
            await _postAdminMaintenance(server, <String, Object?>{
              'action': 'announce',
              'starts_at_zulu': '2026-12-29T00:00:00Z',
              'ends_at_zulu': '2026-12-29T02:00:00Z',
              'reason_code': 'scheduled_maintenance',
              'note': 'Rolling node upgrade.',
            });
            await session.probeMaintenanceWindow(
              endpointOverride: server.endpoint,
            );
          });

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: ds,
              textScale: 2.0,
              child: StorageExplorerView(
                session: session,
                selectedBucket: 'maint-bucket',
                onInspectDurability: (_) {},
              ),
            ),
          );
          await pumpUntilFound(
            tester,
            find.byKey(AppKeys.bannerScheduledMaintenance),
          );

          expect(tester.takeException(), isNull);
          expect(
            find.byKey(AppKeys.bannerScheduledMaintenance),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
            findsOneWidget,
          );
          expect(find.byIcon(Icons.close), findsNothing);
          expect(find.byIcon(cupertino.CupertinoIcons.xmark), findsNothing);
          expect(find.byIcon(fluent.FluentIcons.chrome_close), findsNothing);
        },
      );
    }

    testWidgets(
      'aborts manifest backup cleanly with zero written files when active bucket changes while picker is awaiting',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        await tester.runAsync(() async {
          await session.uploadObjectSync(
            key: 'alpha.bin',
            rawBytes: List<int>.filled(64, 0x42),
          );
          await _postAdminMaintenance(server, <String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-30T00:00:00Z',
            'ends_at_zulu': '2026-12-30T02:00:00Z',
            'reason_code': 'scheduled_maintenance',
            'note': 'Maintenance window during bucket switch.',
          });
          await session.probeMaintenanceWindow(
            endpointOverride: server.endpoint,
          );
        });

        final pickerCompleter = Completer<String?>();
        final manifestTarget =
            '${tempDir.path}/aborted-backup.s3nomi-manifest.v3';
        var pickerInvoked = false;
        StorageExplorerView.debugSaveMaintenanceManifestPathPicker =
            ({required String dialogTitle, required String fileName}) {
              pickerInvoked = true;
              return pickerCompleter.future;
            };

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: StorageExplorerView(
              session: session,
              selectedBucket: 'maint-bucket',
              onInspectDurability: (_) {},
            ),
          ),
        );

        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
        );
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
        );
        await tester.pump();
        expect(pickerInvoked, isTrue);

        // Switch active bucket while the directory picker is still pending.
        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: StorageExplorerView(
              session: session,
              selectedBucket: 'other-bucket',
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pump();

        // Now resolve the stale picker future and allow any follow-up microtasks.
        pickerCompleter.complete(manifestTarget);
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 250)),
        );
        await tester.pump();

        expect(tester.takeException(), isNull);
        expect(File(manifestTarget).existsSync(), isFalse);
        expect(tempDir.listSync(), isEmpty);
      },
    );

    testWidgets(
      'omits Back Up Manifest CTA on maintenance banner when mounted in read-only offline OOB recovery mode',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final manifestPath = '${tempDir.path}/oob-maint.s3nomi-manifest.v3';
        late S3NomiSession roSession;
        await tester.runAsync(() async {
          await session.uploadObjectSync(
            key: 'alpha.bin',
            rawBytes: List<int>.filled(64, 0x42),
          );
          await session.exportBucketRecoveryManifestToPath(
            targetPath: manifestPath,
            format: RecoveryManifestExportFormat.sealedV3,
            overwrite: true,
          );
          await _postAdminMaintenance(server, <String, Object?>{
            'action': 'announce',
            'starts_at_zulu': '2026-12-30T04:00:00Z',
            'ends_at_zulu': '2026-12-30T06:00:00Z',
            'reason_code': 'scheduled_maintenance',
            'note': 'Maintenance active during read-only OOB recovery.',
          });
          roSession = S3NomiSession(
            config: ConnectionConfig(
              endpoint: server.endpoint,
              tenant: session.getConfig().tenant,
              bucket: 'maint-bucket',
              accessKey: 'mock-access',
              secretKey: 'mock-secret',
              passphrase: '',
            ),
          );
          await roSession.mountOfflineManifestRecoveryFromPath(
            archivePath: manifestPath,
            bucketName: 'maint-bucket',
            tenantId: session.getConfig().tenant,
            passphrase: server.defaultPassphrase,
            rawCiphertextOnly: false,
          );
          await roSession.probeMaintenanceWindow(
            endpointOverride: server.endpoint,
          );
        });
        addTearDown(roSession.dispose);

        expect(roSession.isOobRecoveryOnly(), isTrue);

        await tester.pumpWidget(
          _wrapInShell(
            designSystem: AppDesignSystem.material,
            child: StorageExplorerView(
              session: roSession,
              selectedBucket: 'maint-bucket',
              onInspectDurability: (_) {},
            ),
          ),
        );
        await pumpUntilFound(
          tester,
          find.byKey(AppKeys.bannerReadOnlyOobRecovery),
        );

        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.bannerReadOnlyOobRecovery), findsOneWidget);
        expect(find.byKey(AppKeys.bannerScheduledMaintenance), findsNothing);
        expect(
          find.byKey(AppKeys.btnBackupManifestMaintenanceBanner),
          findsNothing,
        );
      },
    );
  });
}
