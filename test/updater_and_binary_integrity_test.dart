@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart' show S3nomiApp;
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/oob_wasm_error_parser.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/views/settings/settings_view.dart';
import 'package:s3nomi_app/src/views/settings/vault_security_section.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';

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

  group('39.2 Release Attestation, Loopback Manifest Fetch & Monotonic Seq Persistence', () {
    test('compiledReleaseAttestationInfo exposes valid 2-of-2 root metadata and real checkForUpdates rejects untrusted manifests & redirects fail-closed', () async {
      final attestation = compiledReleaseAttestationInfo();
      expect(attestation.updaterSupported, isTrue);
      expect(attestation.compiledVersion, isNotEmpty);
      expect(
        attestation.compiledMonotonicSeq,
        greaterThanOrEqualTo(BigInt.one),
      );
      expect(
        RegExp(r'^[0-9a-f]{64}$').hasMatch(attestation.ed25519PubkeyHex),
        isTrue,
      );
      expect(
        RegExp(r'^[0-9a-f]{64}$').hasMatch(attestation.mlDsa65PubkeyBlake3Hex),
        isTrue,
      );
      expect(
        RegExp(r'^[0-9a-f]{64}$').hasMatch(attestation.rootCompositeBlake3Hex),
        isTrue,
      );
      expect(
        RegExp(r'^[0-9a-f]{64}$')
            .hasMatch(attestation.autonomiPointerAddressHex),
        isTrue,
      );
      expect(
        attestation.defaultManifestUrl,
        equals('https://releases.s3nomi.net/latest.json'),
      );
      expect(
        attestation.codebergMirrorUrl,
        equals('https://codeberg.org/s3nomi/s3nomi_app/releases'),
      );

      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));

      final fakeManifestJson = jsonEncode(<String, Object?>{
        'schema': 's3nomi-release-v1',
        'version': '9.9.9',
        'monotonic_seq': 99,
        'min_allowed_seq': 1,
        'issued_at_unix': 1750000000,
        'expires_at_unix': 1757776000,
        'targets': <String, Object?>{
          'linux-x86_64': <String, Object?>{
            'filename': 's3nomi-linux-x86_64.tar.gz',
            'sha256': '00' * 32,
            'blake3': '11' * 32,
            'size': 1024,
          },
        },
        'ed25519_sig': 'aa' * 64,
        'ml_dsa_65_sig': 'bb' * 3309,
      });

      server.listen((HttpRequest req) async {
        if (req.uri.path == '/redirect') {
          req.response.statusCode = HttpStatus.found;
          req.response.headers.set('location', 'http://169.254.169.254/latest');
          await req.response.close();
          return;
        }
        req.response.statusCode = HttpStatus.ok;
        req.response.headers.contentType = ContentType.json;
        req.response.write(fakeManifestJson);
        await req.response.close();
      });

      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);

      // Redirects are blocked fail-closed.
      await expectLater(
        () => session.checkForUpdates(
          manifestUrlOverride: 'http://127.0.0.1:${server.port}/redirect',
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.invalidEndpoint,
          ),
        ),
      );

      // Non-loopback HTTP & IMDS SSRF URLs fail closed.
      await expectLater(
        () => session.checkForUpdates(
          manifestUrlOverride: 'http://releases.s3nomi.net/latest.json',
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.insecureEndpoint,
          ),
        ),
      );
      await expectLater(
        () => session.checkForUpdates(
          manifestUrlOverride: 'http://169.254.169.254/latest.json',
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.invalidEndpoint,
          ),
        ),
      );

      // Untrusted 2-of-2 manifest signatures fail closed against RELEASE_ROOT_PUBKEY.
      await expectLater(
        () => session.checkForUpdates(
          manifestUrlOverride: 'http://127.0.0.1:${server.port}/latest.json',
        ),
        throwsA(
          isA<S3nomiError>().having(
            (e) => e.code,
            'code',
            S3nomiErrorCode.updateSignatureInvalid,
          ),
        ),
      );
    });

    test('AppPersistenceService persists and monotonically restores prefKeyUpdaterMaxSeenSeq', () async {
      final prefs = InMemoryPreferencesBackend();
      final service = AppPersistenceService(
        prefs: prefs,
        forceWebMode: true,
      );

      expect(
        AppPersistenceService.prefKeyUpdaterMaxSeenSeq,
        equals('s3nomi_updater_max_seen_seq_v1'),
      );

      // Persist explicit seq=4 and verify monotonic protection against lower override=2.
      await service.persistUpdaterMaxSeenSeq(seqOverride: BigInt.from(4));
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyUpdaterMaxSeenSeq],
        equals('4'),
      );
      await service.persistUpdaterMaxSeenSeq(seqOverride: BigInt.from(2));
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyUpdaterMaxSeenSeq],
        equals('4'),
      );

      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);
      final snap = await service.restorePreferencesIntoSession(session);
      expect(snap.persistedUpdaterMaxSeenSeq, equals(BigInt.from(4)));
      expect(
        exportPersistedUpdaterMaxSeq(),
        greaterThanOrEqualTo(BigInt.from(4)),
      );

      // Rust monotonic floor rejects lowering 4 -> 2, and advances 4 -> 6.
      expect(
        restorePersistedUpdaterMaxSeq(seq: BigInt.from(2)),
        greaterThanOrEqualTo(BigInt.from(4)),
      );
      expect(
        restorePersistedUpdaterMaxSeq(seq: BigInt.from(6)),
        equals(BigInt.from(6)),
      );
      await service.persistUpdaterMaxSeenSeq();
      expect(
        prefs.debugEntries[AppPersistenceService.prefKeyUpdaterMaxSeenSeq],
        equals('6'),
      );
    });

    test('All 4 updater S3nomiErrorCode variants localize across all 6 languages and round-trip OobWasmInteropCodec', () {
      final locales = <String, AppLocalizations>{
        'en': AppLocalizationsEn(),
        'es': AppLocalizationsEs(),
        'ar': AppLocalizationsAr(),
        'zh': AppLocalizationsZh(),
        'ru': AppLocalizationsRu(),
        'hi': AppLocalizationsHi(),
      };
      const updaterCodes = <S3nomiErrorCode>[
        S3nomiErrorCode.updateRollbackRejected,
        S3nomiErrorCode.updateSignatureInvalid,
        S3nomiErrorCode.updateWitnessMismatch,
        S3nomiErrorCode.updateArchiveTampered,
      ];

      for (final code in updaterCodes) {
        final decoded = OobWasmInteropCodec.decodeOobWasmException(
          rawMessage: 'AnyhowException([s3nomi:${code.name}] synthetic fault)',
        );
        expect(decoded, isA<S3nomiError>());
        expect((decoded as S3nomiError).code, equals(code));

        for (final entry in locales.entries) {
          final summary = S3nomiErrorFormatter.localizedSummary(
            code,
            entry.value,
          );
          expect(
            summary.trim(),
            isNotEmpty,
            reason: '${entry.key}:${code.name}',
          );
          final formatted = S3nomiErrorFormatter.format(
            S3nomiError(code: code, message: 'detail-${code.name}'),
            entry.value,
          );
          expect(formatted, isNot(contains('AnyhowException')));
          expect(formatted, contains('detail-${code.name}'));
        }
      }
    });
  });

  group('39.2 Tri-Shell Settings Update-Check UI, WCAG AAA Contrast & 375dp 2.0x Layout', () {
    testWidgets(
      'Material, Cupertino, and Fluent shells display attestation, handle up-to-date / verified update / witness badges / stale >90d / revoked epoch / rollback errors with >=48dp targets & >=7.0:1 WCAG AAA contrast',
      (WidgetTester tester) async {
        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(
          prefs: prefs,
          forceWebMode: true,
        );
        AppPersistenceService.debugSetInstance(service);
        addTearDown(() {
          SettingsView.debugCheckForUpdatesOverride = null;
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
        final attestation = compiledReleaseAttestationInfo();
        final expectedPrefix = attestation.rootCompositeBlake3Hex.substring(
          0,
          16,
        );
        const sampleTargetDigest =
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

        for (final shell in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final themeMode in const [
            AppThemeMode.light,
            AppThemeMode.dark,
          ]) {
            announcements.clear();
            final session = S3NomiSession(config: mockServer.config());
            session.setDesignSystem(system: shell);
            session.setThemeMode(mode: themeMode);
            addTearDown(session.dispose);

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('updater_shell_${shell.name}_${themeMode.name}'),
                session: session,
                locale: const Locale('en'),
              ),
            );
            await tester.pumpAndSettleAsync();

            await tester.tap(find.byKey(AppKeys.openSettingsButton));
            await tester.pumpAndSettleAsync();

            final diagTab = find.byKey(AppKeys.settingsCategoryDiagnostics);
            await tester.ensureVisible(diagTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(diagTab);
            await tester.pumpAndSettleAsync();

            final btnFinder = find.byKey(AppKeys.btnCheckForUpdates);
            await tester.ensureVisible(btnFinder);
            await tester.pumpAndSettleAsync();
            expect(btnFinder, findsOneWidget);
            expect(
              tester.getSize(btnFinder).height,
              greaterThanOrEqualTo(48.0),
              reason:
                  '${shell.name} ${themeMode.name} btnCheckForUpdates < 48dp',
            );
            expect(
              find.byKey(AppKeys.textCompiledReleaseAttestation),
              findsOneWidget,
            );
            expect(find.textContaining(expectedPrefix), findsOneWidget);

            // Check WCAG AAA contrast on Check for Updates button across all 3 shells.
            final expectedBtnBg = themeMode == AppThemeMode.dark
                ? const Color(0xFF0B192C)
                : const Color(0xFFE0F2FE);
            final expectedBtnFg = themeMode == AppThemeMode.dark
                ? const Color(0xFFBAE6FD)
                : const Color(0xFF0C4A6E);
            expect(
              _contrastRatio(expectedBtnFg, expectedBtnBg),
              greaterThanOrEqualTo(7.0),
            );
            final btnText = tester.widget<Text>(
              find.descendant(
                of: btnFinder,
                matching: find.text(en.checkForUpdatesButton),
              ),
            );
            expect(btnText.style?.color, equals(expectedBtnFg));

            // 1) Up-to-date + VerifiedP2P witness
            SettingsView.debugCheckForUpdatesOverride = (_) async =>
                UpdateCheckReport(
                  updateAvailable: false,
                  compiledVersion: attestation.compiledVersion,
                  compiledMonotonicSeq: attestation.compiledMonotonicSeq,
                  latestVersion: attestation.compiledVersion,
                  latestMonotonicSeq: attestation.compiledMonotonicSeq,
                  minAllowedSeq: BigInt.one,
                  currentEpochRevoked: false,
                  issuedAtUnix: BigInt.from(1750000000),
                  expiresAtUnix: BigInt.from(1757776000),
                  manifestBlake3Hex: '11' * 32,
                  targetKey: 'linux-x86_64',
                  targetFilename: 's3nomi-linux-x86_64.tar.gz',
                  targetSize: BigInt.from(4096),
                  targetBlake3Hex: sampleTargetDigest,
                  targetSha256Hex: '22' * 32,
                  witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
                  staleManifestWarning: null,
                  codebergMirrorUrl: attestation.codebergMirrorUrl,
                );
            await tester.tap(btnFinder);
            await tester.pumpAndSettleAsync();

            final resultFinder = find.byKey(AppKeys.cardUpdateCheckResult);
            await tester.ensureVisible(resultFinder);
            await tester.pumpAndSettleAsync();
            expect(resultFinder, findsOneWidget);
            expect(
              find.text(en.updateUpToDateTitle(attestation.compiledVersion)),
              findsOneWidget,
            );
            expect(find.text(en.updateWitnessVerifiedP2pBadge), findsOneWidget);
            expect(
              find.byKey(AppKeys.bannerUpdateManifestStaleWarning),
              findsNothing,
            );
            expect(find.byKey(AppKeys.bannerUpdateEpochRevoked), findsNothing);
            expect(
              announcements,
              contains(en.updateUpToDateTitle(attestation.compiledVersion)),
            );

            // 2) Verified Update Available + Stale >90d Warning + Revoked Epoch + UnverifiedNoUdp
            SettingsView.debugCheckForUpdatesOverride = (_) async =>
                UpdateCheckReport(
                  updateAvailable: true,
                  compiledVersion: attestation.compiledVersion,
                  compiledMonotonicSeq: attestation.compiledMonotonicSeq,
                  latestVersion: '0.2.0',
                  latestMonotonicSeq: BigInt.from(7),
                  minAllowedSeq: BigInt.from(5),
                  currentEpochRevoked: true,
                  issuedAtUnix: BigInt.from(1700000000),
                  expiresAtUnix: BigInt.from(1708000000),
                  manifestBlake3Hex: '33' * 32,
                  targetKey: 'linux-x86_64',
                  targetFilename: 's3nomi-0.2.0-linux-x86_64.tar.gz',
                  targetSize: BigInt.from(8192),
                  targetBlake3Hex: sampleTargetDigest,
                  targetSha256Hex: '44' * 32,
                  witnessDisposition: UpdateWitnessDisposition.unverifiedNoUdp,
                  staleManifestWarning: 'Update manifest stale (>90 days) — check Codeberg / Autonomi out-of-band mirrors',
                  codebergMirrorUrl: attestation.codebergMirrorUrl,
                );
            await tester.ensureVisible(btnFinder);
            await tester.tap(btnFinder);
            await tester.pumpAndSettleAsync();

            expect(find.text(en.updateAvailableTitle('0.2.0')), findsOneWidget);
            expect(find.byKey(AppKeys.textUpdateTargetDigest), findsOneWidget);
            expect(find.textContaining(sampleTargetDigest), findsOneWidget);
            expect(
              find.text(en.updateWitnessUnverifiedNoUdpBadge),
              findsOneWidget,
            );
            expect(
              find.byKey(AppKeys.bannerUpdateEpochRevoked),
              findsOneWidget,
            );
            final staleFinder = find.byKey(
              AppKeys.bannerUpdateManifestStaleWarning,
            );
            await tester.ensureVisible(staleFinder);
            await tester.pumpAndSettleAsync();
            expect(staleFinder, findsOneWidget);
            expect(
              find.descendant(
                of: staleFinder,
                matching: find.textContaining(attestation.codebergMirrorUrl),
              ),
              findsOneWidget,
            );
            expect(
              find.text(en.updateManualConfirmInstallNote),
              findsOneWidget,
            );

            // Verify >= 7.0:1 WCAG AAA contrast on EVERY Text inside resultFinder against its nearest painted Container background (zero skips!)
            final textElements = tester.elementList(
              find.descendant(
                of: resultFinder,
                matching: find.byType(Text),
              ),
            );
            expect(textElements, isNotEmpty);
            for (final textElement in textElements) {
              final textWidget = textElement.widget as Text;
              final fg =
                  textWidget.style?.color ??
                  DefaultTextStyle.of(textElement).style.color;
              expect(
                fg,
                isNotNull,
                reason:
                    '${shell.name} ${themeMode.name} text "${textWidget.data}" missing foreground color',
              );
              Color? nearestBg;
              textElement.visitAncestorElements((ancestor) {
                final w = ancestor.widget;
                if (w is Container) {
                  final bg =
                      w.color ??
                      (w.decoration is BoxDecoration
                          ? (w.decoration! as BoxDecoration).color
                          : null);
                  if (bg != null && bg.a > 0.0) {
                    nearestBg = bg;
                    return false;
                  }
                }
                return true;
              });
              expect(
                nearestBg,
                isNotNull,
                reason:
                    '${shell.name} ${themeMode.name} text "${textWidget.data}" missing painted Container ancestor background',
              );
              expect(
                _contrastRatio(fg!, nearestBg!),
                greaterThanOrEqualTo(7.0),
                reason:
                    '${shell.name} ${themeMode.name} text "${textWidget.data}" contrast < 7.0',
              );
            }

            // 3) Rollback error surfaces cleanly in AppKeys.bannerUpdateCheckError
            SettingsView.debugCheckForUpdatesOverride = (_) async {
              throw const S3nomiError(
                code: S3nomiErrorCode.updateRollbackRejected,
                message: 'monotonic_seq 1 regressed below floor 7',
              );
            };
            await tester.ensureVisible(btnFinder);
            await tester.tap(btnFinder);
            await tester.pumpAndSettleAsync();

            final errFinder = find.byKey(AppKeys.bannerUpdateCheckError);
            await tester.ensureVisible(errFinder);
            await tester.pumpAndSettleAsync();
            expect(errFinder, findsOneWidget);
            expect(
              find.descendant(
                of: errFinder,
                matching: find.textContaining('monotonic_seq 1'),
              ),
              findsOneWidget,
            );
            final errContainer = tester.widget<Container>(errFinder);
            final errBg = (errContainer.decoration! as BoxDecoration).color!;
            final errText = tester.widget<Text>(
              find.descendant(of: errFinder, matching: find.byType(Text)),
            );
            expect(
              _contrastRatio(errText.style!.color!, errBg),
              greaterThanOrEqualTo(7.0),
            );

            await tester.ensureVisible(find.byKey(AppKeys.closeSettingsButton));
            await tester.tap(find.byKey(AppKeys.closeSettingsButton));
            await tester.pumpAndSettleAsync();
          }
        }
      },
    );

    testWidgets(
      'SettingsVaultSecuritySection renders Web-origin-attested s3nomi-cli audit-web notice when updaterSupported is false and handles SkippedPrivacyProxy + 375dp 2.0x overflow-free across all 6 locales & 3 shells',
      (WidgetTester tester) async {
        final en = AppLocalizationsEn();
        final webAttestation = ReleaseAttestationInfo(
          updaterSupported: false,
          compiledVersion: '0.1.0',
          compiledMonotonicSeq: BigInt.one,
          ed25519PubkeyHex: '',
          mlDsa65PubkeyBlake3Hex: '',
          rootCompositeBlake3Hex: '',
          autonomiPointerAddressHex: '',
          defaultManifestUrl: 'https://releases.s3nomi.net/latest.json',
          codebergMirrorUrl: 'https://codeberg.org/s3nomi/s3nomi_app/releases',
          persistedMaxSeenSeq: BigInt.zero,
        );

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: SettingsVaultSecuritySection(
                  currentFastMode: true,
                  hasVaultKey: true,
                  onFastModeChanged: (_) {},
                  onLockVault: () {},
                  onForgetCredentials: () {},
                  releaseAttestationInfo: webAttestation,
                  isWebPlatform: true,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnCheckForUpdates), findsNothing);
        expect(
          find.text(en.webOriginAttestedUpdateNotice('0.1.0')),
          findsOneWidget,
        );
        expect(find.textContaining('s3nomi-cli audit-web'), findsOneWidget);

        // Native store-managed build (`updaterSupported == false`, `!kIsWeb`) shows
        // the app-store update notice rather than the Web/WASM audit-web notice.
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: SettingsVaultSecuritySection(
                  currentFastMode: true,
                  hasVaultKey: true,
                  onFastModeChanged: (_) {},
                  onLockVault: () {},
                  onForgetCredentials: () {},
                  releaseAttestationInfo: webAttestation,
                  isWebPlatform: false,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnCheckForUpdates), findsNothing);
        expect(
          find.text(en.storeManagedUpdateNotice('0.1.0')),
          findsOneWidget,
        );
        expect(find.textContaining('s3nomi-cli audit-web'), findsNothing);

        // 375dp @ 2.0x textScale across all 6 locales (including AR RTL) and all 3 shells
        tester.view.physicalSize = const Size(375, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final attestation = compiledReleaseAttestationInfo();
        final report = UpdateCheckReport(
          updateAvailable: true,
          compiledVersion: attestation.compiledVersion,
          compiledMonotonicSeq: attestation.compiledMonotonicSeq,
          latestVersion: '0.2.0',
          latestMonotonicSeq: BigInt.from(3),
          minAllowedSeq: BigInt.from(2),
          currentEpochRevoked: true,
          issuedAtUnix: BigInt.from(1700000000),
          expiresAtUnix: BigInt.from(1708000000),
          manifestBlake3Hex: 'aa' * 32,
          targetKey: 'linux-x86_64',
          targetFilename: 's3nomi-0.2.0-linux-x86_64.tar.gz',
          targetSize: BigInt.from(8192),
          targetBlake3Hex: 'bb' * 32,
          targetSha256Hex: 'cc' * 32,
          witnessDisposition: UpdateWitnessDisposition.skippedPrivacyProxy,
          staleManifestWarning: 'stale',
          codebergMirrorUrl: attestation.codebergMirrorUrl,
        );

        for (final shell in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final locale in s3nomiSupportedLocales) {
            final l10n = lookupAppLocalizations(locale);
            final session = S3NomiSession(config: mockServer.config());
            session.setDesignSystem(system: shell);
            addTearDown(session.dispose);

            SettingsView.debugCheckForUpdatesOverride = (_) async => report;
            await tester.pumpWidget(
              MaterialApp(
                key: ValueKey('upd_375_${shell.name}_${locale.languageCode}'),
                locale: locale,
                localizationsDelegates: [
                  fluent.FluentLocalizations.delegate,
                  cupertino.DefaultCupertinoLocalizations.delegate,
                  ...s3nomiLocalizationsDelegates,
                ],
                supportedLocales: AppLocalizations.supportedLocales,
                builder: (ctx, child) {
                  final scaled = MediaQuery(
                    data: MediaQuery.of(ctx)
                        .copyWith(textScaler: const TextScaler.linear(2.0)),
                    child: AdaptiveShellScope(
                      designSystem: shell,
                      child: child!,
                    ),
                  );
                  if (shell == AppDesignSystem.fluent) {
                    return fluent.FluentTheme(
                      data: fluent.FluentThemeData.light(),
                      child: scaled,
                    );
                  }
                  return scaled;
                },
                home: Scaffold(
                  body: SettingsView(session: session, showHeader: true),
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason: '${shell.name} ${locale.languageCode} initial overflow',
            );

            final diagTab = find.byKey(AppKeys.settingsCategoryDiagnostics);
            await tester.ensureVisible(diagTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(diagTab);
            await tester.pumpAndSettleAsync();

            final btnFinder = find.byKey(AppKeys.btnCheckForUpdates);
            await tester.ensureVisible(btnFinder);
            await tester.pumpAndSettleAsync();
            await tester.tap(btnFinder);
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  '${shell.name} ${locale.languageCode} post-check overflow',
            );
            expect(
              find.text(l10n.updateWitnessSkippedPrivacyProxyBadge),
              findsOneWidget,
            );
            expect(
              find.byKey(AppKeys.bannerUpdateManifestStaleWarning),
              findsOneWidget,
            );
          }
        }
        SettingsView.debugCheckForUpdatesOverride = null;
      },
    );
  });
}
