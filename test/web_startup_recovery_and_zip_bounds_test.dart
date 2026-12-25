@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart'
    show S3nomiApp, WebWasmStartupRecoveryApp, initializeRustWithRecoveryGuard;
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/models/web_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/utils/web/web_staging_fs.dart';
import 'package:s3nomi_app/src/utils/web_runtime_config.dart';
import 'package:s3nomi_app/src/views/settings/settings_view.dart';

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
  group('WebAssembly startup failure recovery and fragment scrubbing', () {
    test('simulated OOM error returns failure outcome and scrubs punctuated URL fragments without touching Rust FFI', () async {
      final logger = AppDiagnosticLogger(scope: 'wasm_oom_recovery_test');
      const punctuatedFragment = 'capsule=abc+def/123.456&k=secret';
      final baseUri = Uri.parse('https://app.s3nomi.net/#$punctuatedFragment');

      final outcome = await initializeRustWithRecoveryGuard(
        isWeb: true,
        webTimeout: const Duration(milliseconds: 500),
        baseUri: baseUri,
        diagnosticLogger: logger,
        initializeOverride: () async {
          throw RangeError(
            'Out of memory allocating shared WebAssembly.Memory at $baseUri',
          );
        },
      );

      expect(outcome.succeeded, isFalse);
      expect(outcome.timedOut, isFalse);
      expect(outcome.redactedError, isNotNull);
      for (final leaked in const [
        'capsule',
        'abc+def',
        '123.456',
        'k=secret',
      ]) {
        expect(outcome.redactedError, isNot(contains(leaked)));
      }
      expect(outcome.redactedError, contains('[REDACTED]'));

      final entries = logger.listEntries();
      expect(entries, hasLength(1));
      expect(entries.single.source, equals('web_wasm_startup'));
      for (final leaked in const [
        'capsule',
        'abc+def',
        '123.456',
        'k=secret',
      ]) {
        expect(entries.single.summary, isNot(contains(leaked)));
        expect(entries.single.details, isNot(contains(leaked)));
      }
      expect(entries.single.summary, contains('https://app.s3nomi.net/'));
    });

    test('startup timeout fails cleanly within bounded duration and scrubs short URL fragments', () async {
      final logger = AppDiagnosticLogger(scope: 'wasm_timeout_recovery_test');
      const shortFragment = 'fragSecret42';
      final baseUri = Uri.parse('https://app.s3nomi.net/vault#$shortFragment');
      final completer = Completer<void>();

      final outcome = await initializeRustWithRecoveryGuard(
        isWeb: true,
        webTimeout: const Duration(milliseconds: 50),
        baseUri: baseUri,
        diagnosticLogger: logger,
        initializeOverride: () => completer.future,
      );

      expect(outcome.succeeded, isFalse);
      expect(outcome.timedOut, isTrue);
      expect(outcome.redactedError, isNotNull);
      expect(outcome.redactedError, isNot(contains(shortFragment)));

      final entries = logger.listEntries();
      expect(entries, hasLength(1));
      expect(entries.single.source, equals('web_wasm_startup'));
      expect(entries.single.summary, isNot(contains(shortFragment)));
      expect(entries.single.details, isNot(contains(shortFragment)));
    });

    testWidgets(
      'recovery screen localizes all copy in English, Spanish, and Arabic, scrubs punctuated fragments, and prevents overflow at 375dp and 2.0x text scale',
      (tester) async {
        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        for (final locale in const [Locale('en'), Locale('es'), Locale('ar')]) {
          for (final timedOut in const [false, true]) {
            var retryTaps = 0;
            final l10n = lookupAppLocalizations(locale);
            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 812),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: WebWasmStartupRecoveryApp(
                  timedOut: timedOut,
                  redactedError: 'https://app.s3nomi.net/#capsule=abc+def/123.456&k=secret',
                  locale: locale,
                  onRetry: () {
                    retryTaps++;
                  },
                ),
              ),
            );
            await tester.pumpAndSettle();

            expect(
              tester.takeException(),
              isNull,
              reason:
                  'Overflow or error for locale=${locale.languageCode} timedOut=$timedOut',
            );
            expect(find.text(l10n.componentDisplayNoticeTitle), findsOneWidget);
            expect(
              find.text(
                timedOut ? l10n.errorStreamInterrupted : l10n.errorInternal,
              ),
              findsOneWidget,
            );
            expect(find.text(l10n.diagnosticsSectionSubtitle), findsOneWidget);
            expect(find.textContaining('Close unused tabs'), findsNothing);
            expect(find.textContaining('Browser memory or'), findsNothing);
            expect(
              find.textContaining('Browser WebAssembly startup'),
              findsNothing,
            );

            final messageText = tester.widget<Text>(
              find.byKey(AppKeys.errorWidgetRedactedMessage),
            );
            for (final leaked in const [
              'capsule',
              'abc+def',
              '123.456',
              'k=secret',
            ]) {
              expect(messageText.data, isNot(contains(leaked)));
            }
            expect(messageText.data, contains('[REDACTED]'));

            final retryFinder = find.widgetWithText(
              FilledButton,
              l10n.retryUpper,
            );
            expect(retryFinder, findsOneWidget);
            final retrySize = tester.getSize(retryFinder);
            expect(retrySize.width, greaterThanOrEqualTo(48.0));
            expect(retrySize.height, greaterThanOrEqualTo(48.0));

            await tester.ensureVisible(retryFinder);
            await tester.tap(retryFinder);
            await tester.pump();
            expect(retryTaps, equals(1));

            expect(
              _contrastRatio(const Color(0xFFF8FAFC), const Color(0xFF1E293B)),
              greaterThanOrEqualTo(7.0),
            );
            expect(
              _contrastRatio(const Color(0xFFE2E8F0), const Color(0xFF1E293B)),
              greaterThanOrEqualTo(7.0),
            );
            expect(
              _contrastRatio(const Color(0xFF0F172A), const Color(0xFFBAE6FD)),
              greaterThanOrEqualTo(7.0),
            );
          }
        }
      },
    );

    testWidgets(
      'double-tapping Retry while an async retry callback is in flight invokes it only once',
      (tester) async {
        final l10n = lookupAppLocalizations(const Locale('en'));
        final pending = Completer<void>();
        var invocations = 0;

        await tester.pumpWidget(
          WebWasmStartupRecoveryApp(
            timedOut: true,
            redactedError: 'startup timeout',
            locale: const Locale('en'),
            onRetry: () async {
              invocations++;
              await pending.future;
            },
          ),
        );
        await tester.pumpAndSettle();

        final retryFinder = find.widgetWithText(FilledButton, l10n.retryUpper);
        await tester.tap(retryFinder);
        await tester.pump();
        await tester.tap(retryFinder);
        await tester.pump();

        expect(invocations, equals(1));

        pending.complete();
        await tester.pumpAndSettle();

        await tester.tap(retryFinder);
        await tester.pump();
        expect(invocations, equals(2));
      },
    );
  });

  group('Web folder ZIP Blob cap, segment zeroization, and staging buffer scrubbing', () {
    tearDown(() {
      setDebugReadLocalFileBytesOverride(null);
      deleteLocalDirectorySync('/tmp/zip_bounds_test');
    });

    test('mobile and low-memory Web detection selects the 200 MiB Blob cap while desktop keeps 1 GiB', () {
      expect(kMaxMobileWebBlobDownloadBytes, equals(200 * 1024 * 1024));
      expect(kMaxWebBlobDownloadBytes, equals(1024 * 1024 * 1024));
      expect(
        isMobileOrLowMemoryWebEnvironment(
          userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15',
          deviceMemoryGb: null,
          maxTouchPoints: 5,
        ),
        isTrue,
      );
      expect(
        isMobileOrLowMemoryWebEnvironment(
          userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0.0.0',
          deviceMemoryGb: 2.0,
          maxTouchPoints: 0,
        ),
        isTrue,
      );
      expect(
        isMobileOrLowMemoryWebEnvironment(
          userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0.0.0',
          deviceMemoryGb: 8.0,
          maxTouchPoints: 0,
        ),
        isFalse,
      );
    });

    test('WebZipBlobBufferTracker rejects payloads exceeding the 200 MiB mobile cap and scrubs prior segments in finally', () {
      final tracker = WebZipBlobBufferTracker(
        resolveBlobCapBytes: () => kMaxMobileWebBlobDownloadBytes,
      );
      final companionParts = <Uint8List>[];
      final firstSeg = Uint8List.fromList(List<int>.filled(1024, 0xAB));
      Uint8List? retainedCopy;
      Object? caught;

      try {
        retainedCopy = tracker.recordSegment(firstSeg);
        expect(retainedCopy, isNotNull);
        companionParts.add(retainedCopy!);
        tracker.ensureWithinCap(incomingBytes: 200 * 1024 * 1024);
      } catch (e) {
        caught = e;
      } finally {
        tracker.scrubAndClear(onCleared: companionParts.clear);
      }

      expect(caught, isA<S3nomiError>());
      final err = caught! as S3nomiError;
      expect(err.code, equals(S3nomiErrorCode.objectTooLargeForBuffer));
      expect(err.message, contains('200 MiB mobile'));
      expect(retainedCopy!.every((b) => b == 0), isTrue);
      expect(companionParts, isEmpty);
      expect(tracker.retainedChunkCopies, isEmpty);
    });

    test('WebZipBlobBufferTracker allows payloads above 200 MiB under the 1 GiB desktop cap and rejects above 1 GiB', () {
      final tracker = WebZipBlobBufferTracker(
        resolveBlobCapBytes: () => kMaxWebBlobDownloadBytes,
      );

      expect(
        () => tracker.ensureWithinCap(incomingBytes: 250 * 1024 * 1024),
        returnsNormally,
      );
      expect(
        () => tracker.ensureWithinCap(incomingBytes: 1025 * 1024 * 1024),
        throwsA(
          isA<S3nomiError>()
              .having(
                (e) => e.code,
                'code',
                S3nomiErrorCode.objectTooLargeForBuffer,
              )
              .having((e) => e.message, 'message', contains('1 GiB')),
        ),
      );
    });

    test('WebZipBlobBufferTracker zero-fills every retained segment copy on both completion and mid-stream exception', () {
      // Completion path
      final completedTracker = WebZipBlobBufferTracker(
        resolveBlobCapBytes: () => kMaxMobileWebBlobDownloadBytes,
      );
      final completedRefs = <Uint8List>[];
      final completedParts = <Uint8List>[];
      for (var i = 0; i < 3; i++) {
        final seg = Uint8List.fromList(List<int>.filled(32, i + 1));
        final copy = completedTracker.recordSegment(seg)!;
        completedRefs.add(copy);
        completedParts.add(copy);
      }
      expect(completedTracker.accumulatedBytes, equals(96));
      completedTracker.scrubAndClear(onCleared: completedParts.clear);
      expect(completedParts, isEmpty);
      expect(completedTracker.retainedChunkCopies, isEmpty);
      for (final buf in completedRefs) {
        expect(buf.every((b) => b == 0), isTrue);
      }

      // Mid-stream cancellation/exception path
      final failedTracker = WebZipBlobBufferTracker(
        resolveBlobCapBytes: () => kMaxMobileWebBlobDownloadBytes,
      );
      final failedRefs = <Uint8List>[];
      final failedParts = <Uint8List>[];
      expect(() {
        try {
          final copy = failedTracker.recordSegment(
            Uint8List.fromList(List<int>.filled(48, 0x5A)),
          )!;
          failedRefs.add(copy);
          failedParts.add(copy);
          throw StateError('simulated cancellation');
        } finally {
          failedTracker.scrubAndClear(onCleared: failedParts.clear);
        }
      }, throwsStateError);
      expect(failedParts, isEmpty);
      expect(failedTracker.retainedChunkCopies, isEmpty);
      for (final buf in failedRefs) {
        expect(buf.every((b) => b == 0), isTrue);
      }
    });

    test('downloadFolderOnWeb wires WebZipBlobBufferTracker with getEffectiveMaxWebBlobDownloadBytes and dual scrubAndClear calls', () {
      final src = File('lib/src/utils/web/web_stream_downloads.dart')
          .readAsStringSync();
      final fnStart = src.indexOf('downloadFolderOnWeb(');
      expect(fnStart, greaterThanOrEqualTo(0));
      final fnEnd = src.indexOf('streamUploadSlicesOnWeb(', fnStart);
      expect(fnEnd, greaterThan(fnStart));
      final folderFnSrc = src.substring(fnStart, fnEnd);

      expect(folderFnSrc, contains('WebZipBlobBufferTracker('));
      expect(
        folderFnSrc,
        contains('resolveBlobCapBytes: getEffectiveMaxWebBlobDownloadBytes'),
      );
      expect(folderFnSrc, isNot(contains('kMaxWebBlobDownloadBytes')));
      expect(
        folderFnSrc,
        contains('zipBufferTracker.recordSegment(zipSegment)'),
      );
      expect(folderFnSrc, contains('zipBufferTracker.ensureWithinCap('));
      expect(
        'zipBufferTracker.scrubAndClear(onCleared: zipBlobParts.clear);'
            .allMatches(folderFnSrc)
            .length,
        greaterThanOrEqualTo(2),
      );
      expect(folderFnSrc, contains('segCopy.fillRange(0, segCopy.length, 0);'));
    });

    test('pumpLocalFileChunks zero-fills full backing buffer and every yielded slice on completion', () async {
      final backing = Uint8List.fromList(List<int>.generate(64, (i) => i + 1));
      final capturedSlices = <Uint8List>[];
      setDebugReadLocalFileBytesOverride((_) => backing);

      await pumpLocalFileChunks('/tmp/zip_bounds_test/payload.bin', (
        chunk,
      ) async {
        capturedSlices.add(chunk);
        expect(chunk.any((b) => b != 0), isTrue);
      }, chunkBytes: 16);

      expect(capturedSlices, hasLength(4));
      expect(backing.every((b) => b == 0), isTrue);
      for (final slice in capturedSlices) {
        expect(slice.every((b) => b == 0), isTrue);
      }
    });

    test('pumpLocalFileChunks zero-fills full backing buffer and active slice when onChunk throws mid-stream', () async {
      final backing = Uint8List.fromList(
        List<int>.generate(48, (i) => (i * 7 + 3) & 0xFF),
      );
      final capturedSlices = <Uint8List>[];
      setDebugReadLocalFileBytesOverride((_) => backing);

      await expectLater(
        pumpLocalFileChunks('/tmp/zip_bounds_test/fail.bin', (chunk) async {
          capturedSlices.add(chunk);
          if (capturedSlices.length == 2) {
            throw StateError('simulated mid-stream cancellation');
          }
        }, chunkBytes: 16),
        throwsStateError,
      );

      expect(capturedSlices, hasLength(2));
      expect(backing.every((b) => b == 0), isTrue);
      for (final slice in capturedSlices) {
        expect(slice.every((b) => b == 0), isTrue);
      }
    });

    test('pumpLocalFileChunks zero-fills full backing buffer when chunkBytes is non-positive', () async {
      final backing = Uint8List.fromList(const <int>[9, 8, 7, 6]);
      setDebugReadLocalFileBytesOverride((_) => backing);

      await expectLater(
        pumpLocalFileChunks(
          '/tmp/zip_bounds_test/bad_chunk.bin',
          (_) async {},
          chunkBytes: 0,
        ),
        throwsRangeError,
      );

      expect(backing.every((b) => b == 0), isTrue);
    });
  });

  group('Updater result card states across all three shells', () {
    late MockS3Server mockServer;

    setUpAll(() async {
      await initTestRustLib();
      mockServer = await MockS3Server.start();
    });

    tearDownAll(() async {
      SettingsView.debugCheckForUpdatesOverride = null;
      await mockServer.stop();
    });

    tearDown(() {
      SettingsView.debugCheckForUpdatesOverride = null;
    });

    testWidgets(
      'distinguishes target-present updates, targetless manifest advances, and up-to-date reports across Material, Cupertino, and Fluent shells',
      (tester) async {
        final en = AppLocalizationsEn();
        final attestation = compiledReleaseAttestationInfo();
        const sampleDigest =
            'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        for (final shell in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final themeMode in const [
            AppThemeMode.light,
            AppThemeMode.dark,
          ]) {
            final expectedSuccessBorder = themeMode == AppThemeMode.dark
                ? const Color(0xFF34D399)
                : const Color(0xFF047857);
            final expectedInfoBorder = themeMode == AppThemeMode.dark
                ? const Color(0xFF38BDF8)
                : const Color(0xFF0369A1);
            final expectedWarningBorder = themeMode == AppThemeMode.dark
                ? const Color(0xFFFBBF24)
                : const Color(0xFFB45309);
            final expectedSuccessFg = themeMode == AppThemeMode.dark
                ? const Color(0xFFA7F3D0)
                : const Color(0xFF064E3B);
            final expectedInfoFg = themeMode == AppThemeMode.dark
                ? const Color(0xFFBAE6FD)
                : const Color(0xFF0C4A6E);
            final expectedWarningFg = themeMode == AppThemeMode.dark
                ? const Color(0xFFFDE68A)
                : const Color(0xFF5C2808);

            final session = S3NomiSession(config: mockServer.config());
            session.setDesignSystem(system: shell);
            session.setThemeMode(mode: themeMode);
            addTearDown(session.dispose);

            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 812),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: S3nomiApp(
                  key: ValueKey(
                    'updater_state_${shell.name}_${themeMode.name}',
                  ),
                  session: session,
                  locale: const Locale('en'),
                ),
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

            // 1) Actionable update with target artifact digest
            SettingsView.debugCheckForUpdatesOverride = (_) async =>
                UpdateCheckReport(
                  updateAvailable: true,
                  compiledVersion: attestation.compiledVersion,
                  compiledMonotonicSeq: attestation.compiledMonotonicSeq,
                  latestVersion: '1.2.0',
                  latestMonotonicSeq: BigInt.from(9),
                  minAllowedSeq: BigInt.one,
                  currentEpochRevoked: false,
                  issuedAtUnix: BigInt.from(1750000000),
                  expiresAtUnix: BigInt.from(1757776000),
                  manifestBlake3Hex: '11' * 32,
                  targetKey: 'linux-x86_64',
                  targetFilename: 's3nomi-1.2.0-linux-x86_64.tar.gz',
                  targetSize: BigInt.from(4096),
                  targetBlake3Hex: sampleDigest,
                  targetSha256Hex: '22' * 32,
                  witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
                  staleManifestWarning: null,
                  codebergMirrorUrl: attestation.codebergMirrorUrl,
                );
            await tester.ensureVisible(btnFinder);
            await tester.tap(btnFinder);
            await tester.pumpAndSettleAsync();

            expect(
              tester.takeException(),
              isNull,
              reason: '${shell.name} ${themeMode.name} actionable overflow',
            );
            final resultFinder = find.byKey(AppKeys.cardUpdateCheckResult);
            await tester.ensureVisible(resultFinder);
            await tester.pumpAndSettleAsync();
            final actionableCard = tester.widget<Container>(resultFinder);
            final actionableDecoration =
                actionableCard.decoration! as BoxDecoration;
            expect(
              (actionableDecoration.border! as Border).top.color,
              equals(expectedInfoBorder),
            );
            final actionableIcon = tester.widget<Icon>(
              find.descendant(
                of: resultFinder,
                matching: find.byIcon(Icons.system_update_alt_outlined),
              ),
            );
            expect(actionableIcon.color, equals(expectedInfoFg));
            expect(find.text(en.updateAvailableTitle('1.2.0')), findsOneWidget);
            expect(find.byKey(AppKeys.textUpdateTargetDigest), findsOneWidget);
            expect(
              find.text(en.updateManualConfirmInstallNote),
              findsOneWidget,
            );

            // 2) Targetless manifest-epoch advance (null digest)
            SettingsView.debugCheckForUpdatesOverride = (_) async =>
                UpdateCheckReport(
                  updateAvailable: true,
                  compiledVersion: attestation.compiledVersion,
                  compiledMonotonicSeq: attestation.compiledMonotonicSeq,
                  latestVersion: '1.3.0',
                  latestMonotonicSeq: BigInt.from(10),
                  minAllowedSeq: BigInt.one,
                  currentEpochRevoked: false,
                  issuedAtUnix: BigInt.from(1750000000),
                  expiresAtUnix: BigInt.from(1757776000),
                  manifestBlake3Hex: '33' * 32,
                  targetKey: 'ios-arm64',
                  targetFilename: null,
                  targetSize: null,
                  targetBlake3Hex: null,
                  targetSha256Hex: null,
                  witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
                  staleManifestWarning: null,
                  codebergMirrorUrl: attestation.codebergMirrorUrl,
                );
            await tester.ensureVisible(btnFinder);
            await tester.tap(btnFinder);
            await tester.pumpAndSettleAsync();

            expect(
              tester.takeException(),
              isNull,
              reason: '${shell.name} ${themeMode.name} targetless overflow',
            );
            await tester.ensureVisible(resultFinder);
            await tester.pumpAndSettleAsync();
            final targetlessCard = tester.widget<Container>(resultFinder);
            final targetlessDecoration =
                targetlessCard.decoration! as BoxDecoration;
            expect(
              (targetlessDecoration.border! as Border).top.color,
              equals(expectedWarningBorder),
            );
            final targetlessIcon = tester.widget<Icon>(
              find
                  .descendant(
                    of: resultFinder,
                    matching: find.byIcon(Icons.info_outline),
                  )
                  .first,
            );
            expect(targetlessIcon.color, equals(expectedWarningFg));
            expect(
              find.text(en.updateUpToDateTitle(attestation.compiledVersion)),
              findsOneWidget,
            );
            expect(find.text(en.updateAvailableTitle('1.3.0')), findsNothing);
            expect(
              find.text(en.updateManifestSeqLabel('10', '1')),
              findsOneWidget,
            );
            expect(find.byKey(AppKeys.textUpdateTargetDigest), findsNothing);
            expect(find.text(en.updateManualConfirmInstallNote), findsNothing);
            expect(
              find.textContaining('No release archive is listed'),
              findsNothing,
            );

            for (final textEl in tester.elementList(
              find.descendant(of: resultFinder, matching: find.byType(Text)),
            )) {
              final textWidget = textEl.widget as Text;
              final fg =
                  textWidget.style?.color ??
                  DefaultTextStyle.of(textEl).style.color!;
              Color? bg;
              textEl.visitAncestorElements((ancestor) {
                final w = ancestor.widget;
                if (w is Container) {
                  final candidate =
                      w.color ??
                      (w.decoration is BoxDecoration
                          ? (w.decoration! as BoxDecoration).color
                          : null);
                  if (candidate != null && candidate.a > 0) {
                    bg = candidate;
                    return false;
                  }
                }
                return true;
              });
              expect(
                bg,
                isNotNull,
                reason: '${shell.name} ${themeMode.name} missing card bg',
              );
              expect(
                _contrastRatio(fg, bg!),
                greaterThanOrEqualTo(7.0),
                reason:
                    '${shell.name} ${themeMode.name} "${textWidget.data}" contrast < 7.0',
              );
            }

            // 3) Up-to-date report retains green verified presentation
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
                  manifestBlake3Hex: '44' * 32,
                  targetKey: 'linux-x86_64',
                  targetFilename: 's3nomi-linux-x86_64.tar.gz',
                  targetSize: BigInt.from(4096),
                  targetBlake3Hex: sampleDigest,
                  targetSha256Hex: '55' * 32,
                  witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
                  staleManifestWarning: null,
                  codebergMirrorUrl: attestation.codebergMirrorUrl,
                );
            await tester.ensureVisible(btnFinder);
            await tester.tap(btnFinder);
            await tester.pumpAndSettleAsync();

            await tester.ensureVisible(resultFinder);
            await tester.pumpAndSettleAsync();
            final upToDateCard = tester.widget<Container>(resultFinder);
            final upToDateDecoration =
                upToDateCard.decoration! as BoxDecoration;
            expect(
              (upToDateDecoration.border! as Border).top.color,
              equals(expectedSuccessBorder),
            );
            final upToDateIcon = tester.widget<Icon>(
              find.descendant(
                of: resultFinder,
                matching: find.byIcon(Icons.check_circle_outline),
              ),
            );
            expect(upToDateIcon.color, equals(expectedSuccessFg));
            expect(find.text(en.updateManualConfirmInstallNote), findsNothing);
          }
        }
      },
    );
  });
}
