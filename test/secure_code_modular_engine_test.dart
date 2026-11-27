import 'dart:async';
import 'dart:convert' show utf8;
import 'dart:ui' as ui;

import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

DrmViewportFrame _syntheticFrame({
  required int totalLines,
  required int visibleLines,
  int lineOffset = 0,
  int lineHeight = 22,
  int width = 16,
  int height = 16,
}) {
  return DrmViewportFrame(
    pixels: Uint8List(width * height * 4),
    width: width,
    height: height,
    totalLines: BigInt.from(totalLines),
    visibleLines: BigInt.from(visibleLines),
    lineOffset: BigInt.from(lineOffset),
    lineHeight: lineHeight,
    tenantId: 'synthetic-tenant',
    timestamp: BigInt.zero,
    watermarkDetected: true,
  );
}

void main() {
  late MockS3Server mockServer;
  late bool standaloneVault;
  late String primaryVaultFile;
  late String primaryVaultBasename;

  setUpAll(() async {
    await initTestRustLib();
    standaloneVault = isVaultStandaloneFallback();
    primaryVaultFile = standaloneVault ? 'src/s3_client.rs' : 'src/gateway.rs';
    primaryVaultBasename = standaloneVault ? 's3_client.rs' : 'gateway.rs';
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('30.17: SecureCodeTarget & Deterministic Target Resolution', () {
    test('SecureCodeTarget value equality, scrollOffsetKey isolation, and zero-listObjects explicit target resolution', () {
      const v1 = VaultFileTarget('src/gateway.rs');
      const v2 = VaultFileTarget('src/gateway.rs');
      const v3 = VaultFileTarget('Cargo.toml');
      const s1 = S3ObjectTarget(bucket: 'alpha', key: 'src/gateway.rs');
      const s2 = S3ObjectTarget(bucket: 'alpha', key: 'src/gateway.rs');
      const s3 = S3ObjectTarget(bucket: 'beta', key: 'src/gateway.rs');

      expect(v1, equals(v2));
      expect(v1.hashCode, equals(v2.hashCode));
      expect(v1, isNot(equals(v3)));
      expect(v1, isNot(equals(s1)));
      expect(s1, equals(s2));
      expect(s1.hashCode, equals(s2.hashCode));
      expect(s1, isNot(equals(s3)));

      expect(v1.isS3Object, isFalse);
      expect(v1.displayPath, equals('src/gateway.rs'));
      expect(v1.scrollOffsetKey, equals('src/gateway.rs'));

      expect(s1.isS3Object, isTrue);
      expect(s1.displayPath, equals('src/gateway.rs'));
      expect(s1.scrollOffsetKey, equals('s3::alpha::src/gateway.rs'));
      expect(s3.scrollOffsetKey, equals('s3::beta::src/gateway.rs'));

      final vaultFiles = listVaultFiles();
      var listObjectsCalls = 0;

      // 1. Explicit S3ObjectTarget never calls listSessionObjects even when key collides with a vault file and customTitle is null
      final resolvedExplicitS3 = resolveSecureCodeTarget(
        explicitTarget: S3ObjectTarget(
          bucket: 'bucket-x',
          key: '/$primaryVaultFile',
        ),
        customTitle: null,
        fallbackBucket: 'fallback-bucket',
        defaultVaultPath: primaryVaultFile,
        vaultFiles: vaultFiles,
        listSessionObjects: (_) {
          listObjectsCalls++;
          return const [];
        },
      );
      expect(
        resolvedExplicitS3,
        equals(S3ObjectTarget(bucket: 'bucket-x', key: primaryVaultFile)),
      );
      expect(listObjectsCalls, equals(0));

      // 2. Explicit S3ObjectTarget with empty bucket falls back to fallbackBucket cleanly
      final resolvedFallbackBucketS3 = resolveSecureCodeTarget(
        explicitTarget: const S3ObjectTarget(
          bucket: '   ',
          key: '/docs/spec.md',
        ),
        fallbackBucket: 'active-bucket',
        defaultVaultPath: primaryVaultFile,
        vaultFiles: vaultFiles,
        listSessionObjects: (_) {
          listObjectsCalls++;
          return const [];
        },
      );
      expect(
        resolvedFallbackBucketS3,
        equals(
          const S3ObjectTarget(bucket: 'active-bucket', key: 'docs/spec.md'),
        ),
      );
      expect(listObjectsCalls, equals(0));

      // 3. Explicit VaultFileTarget resolves basename/suffix and ignores customTitle without calling listSessionObjects
      final resolvedExplicitVault = resolveSecureCodeTarget(
        explicitTarget: VaultFileTarget(primaryVaultBasename),
        customTitle: 'Custom Vault Header',
        fallbackBucket: 'active-bucket',
        defaultVaultPath: 'Cargo.toml',
        vaultFiles: vaultFiles,
        listSessionObjects: (_) {
          listObjectsCalls++;
          return const [];
        },
      );
      expect(resolvedExplicitVault, equals(VaultFileTarget(primaryVaultFile)));
      expect(listObjectsCalls, equals(0));

      // 4. Legacy fallback (explicitTarget == null) consults listSessionObjects only when customTitle == null and path is non-vault
      final resolvedLegacyS3 = resolveSecureCodeTarget(
        initialFilePath: 'reports/q4.txt',
        fallbackBucket: 'active-bucket',
        defaultVaultPath: primaryVaultFile,
        vaultFiles: vaultFiles,
        listSessionObjects: (b) {
          listObjectsCalls++;
          expect(b, equals('active-bucket'));
          return [
            ObjectMetadata(
              key: 'reports/q4.txt',
              sizeBytes: BigInt.from(42),
              lastModifiedEpochMs: 1700000000000,
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(42),
            ),
          ];
        },
      );
      expect(
        resolvedLegacyS3,
        equals(
          const S3ObjectTarget(bucket: 'active-bucket', key: 'reports/q4.txt'),
        ),
      );
      expect(listObjectsCalls, equals(1));
    });
  });

  group(
    '30.17: DrmPaneController Scroll Math, Queue Coalescing & Disposal',
    () {
      test('consumeScrollDelta, computeJumpTargetOffset, and shouldTriggerLayoutRender enforce exact bounds and carry semantics', () {
        final pane = DrmPaneController(
          target: VaultFileTarget(primaryVaultFile),
          isPrimary: true,
        );
        addTearDown(pane.dispose);

        expect(pane.consumeScrollDelta(100), isNull);
        expect(pane.computeJumpTargetOffset(toEnd: true), isNull);
        expect(pane.displayLine, equals(0));
        expect(pane.totalLinesLabel, equals('0'));

        expect(pane.shouldTriggerLayoutRender(const Size(800, 600)), isFalse);
        expect(pane.lastSize, equals(const Size(800, 600)));

        pane.isLoading = false;
        pane.currentFrame = _syntheticFrame(
          totalLines: 100,
          visibleLines: 20,
          lineHeight: 20,
        );
        expect(pane.displayLine, equals(1));
        expect(pane.totalLinesLabel, equals('100'));

        expect(pane.shouldTriggerLayoutRender(const Size(803, 598)), isFalse);
        expect(pane.shouldTriggerLayoutRender(const Size(806, 600)), isTrue);
        expect(pane.lastSize, equals(const Size(806, 600)));
        expect(
          pane.shouldTriggerLayoutRender(
            const Size(900, 600),
            hasGlobalError: true,
          ),
          isFalse,
        );

        expect(pane.consumeScrollDelta(8), isNull);
        expect(pane.consumeScrollDelta(7), isNull);
        expect(pane.consumeScrollDelta(10), equals(1));
        expect(pane.lineOffset, equals(1));
        expect(pane.scrollPixelCarry, closeTo(5.0, 0.001));

        expect(pane.computeJumpTargetOffset(toEnd: true), equals(81));
        expect(pane.scrollPixelCarry, equals(0.0));
        expect(pane.computeJumpTargetOffset(toEnd: true), isNull);

        expect(pane.consumeScrollDelta(40), isNull);
        expect(pane.scrollPixelCarry, equals(0.0));

        expect(pane.computeJumpTargetOffset(toEnd: false), equals(0));
        expect(pane.computeJumpTargetOffset(toEnd: false), isNull);
        expect(pane.consumeScrollDelta(-50), isNull);
        expect(pane.scrollPixelCarry, equals(0.0));
      });

      test('renderViewport coalesces dynamic fontSize/preset/isDark updates, clears pending state on error before retry, and disposes superseded ui.Image textures', () async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        var liveFontSize = 14.0;
        var livePreset = AppColorPreset.oceanBlue;
        var liveIsDark = true;

        DrmRenderEnvironment readEnv() => (
          session: session,
          tenantId: 'unit-tenant',
          fontSize: liveFontSize,
          preset: livePreset,
          isDark: liveIsDark,
        );

        final observedVaultCalls =
            <
              ({
                int offset,
                double fontSize,
                AppColorPreset? preset,
                bool? isDark,
                int width,
              })
            >[];
        final pendingVaultRenders = <Completer<DrmViewportFrame>>[];
        final realDecodedImages = <ui.Image>[];

        var failNextVaultCall = false;
        final pane = DrmPaneController(
          target: VaultFileTarget(primaryVaultFile),
          isPrimary: true,
          renderVaultFrame:
              ({
                required filePath,
                required tenantId,
                required lineOffset,
                required viewportWidth,
                required viewportHeight,
                required fontSize,
                preset,
                isDark,
              }) {
                observedVaultCalls.add((
                  offset: lineOffset.toInt(),
                  fontSize: fontSize,
                  preset: preset,
                  isDark: isDark,
                  width: viewportWidth,
                ));
                if (failNextVaultCall) {
                  failNextVaultCall = false;
                  return Future<DrmViewportFrame>.error(
                    'simulated vault error',
                  );
                }
                final c = Completer<DrmViewportFrame>();
                pendingVaultRenders.add(c);
                return c.future;
              },
          decodeImage: (frame) async {
            final img = await defaultDecodeDrmFrameImage(frame);
            realDecodedImages.add(img);
            return img;
          },
        );

        final remembered = <String, int>{};
        var stateCount = 0;

        // 1. Start Call #1 at 14.0px / oceanBlue / dark
        final render1 = pane.renderViewport(
          readEnvironment: readEnv,
          isPaneActive: () => !pane.isDisposed,
          formatRenderError: (e) => '$e',
          onRememberScrollOffset: (k, v) => remembered[k] = v,
          onStateChanged: () => stateCount++,
          newOffset: 0,
          size: const Size(640, 360),
        );
        expect(pendingVaultRenders.length, equals(1));
        expect(observedVaultCalls.first.fontSize, equals(14.0));
        expect(
          observedVaultCalls.first.preset,
          equals(AppColorPreset.oceanBlue),
        );
        expect(observedVaultCalls.first.isDark, isTrue);

        // Mutate live zoom, preset, and brightness while Call #1 is in flight and queue coalesced renders
        liveFontSize = 18.2;
        livePreset = AppColorPreset.sunsetAmber;
        liveIsDark = false;
        await pane.renderViewport(
          readEnvironment: readEnv,
          isPaneActive: () => !pane.isDisposed,
          formatRenderError: (e) => '$e',
          onRememberScrollOffset: (k, v) => remembered[k] = v,
          onStateChanged: () => stateCount++,
          newOffset: 5,
          size: const Size(800, 360),
        );
        expect(pane.hasPendingRender, isTrue);

        // Complete Frame #1 -> coalesced Frame #2 MUST sample updated liveFontSize/livePreset/liveIsDark/pendingSize!
        pendingVaultRenders[0].complete(
          _syntheticFrame(totalLines: 50, visibleLines: 10, lineOffset: 0),
        );
        while (pendingVaultRenders.length < 2) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        expect(observedVaultCalls[1].offset, equals(5));
        expect(observedVaultCalls[1].fontSize, equals(18.2));
        expect(
          observedVaultCalls[1].preset,
          equals(AppColorPreset.sunsetAmber),
        );
        expect(observedVaultCalls[1].isDark, isFalse);
        expect(observedVaultCalls[1].width, equals(800));

        // 2. Queue another pending offset (99) during Frame #2, then fail Frame #2 -> pending state must be wiped!
        await pane.renderViewport(
          readEnvironment: readEnv,
          isPaneActive: () => !pane.isDisposed,
          formatRenderError: (e) => '$e',
          onRememberScrollOffset: (k, v) => remembered[k] = v,
          onStateChanged: () => stateCount++,
          newOffset: 99,
        );
        expect(pane.hasPendingRender, isTrue);
        pendingVaultRenders[1].completeError('mid-stream failure');
        await render1;

        expect(pane.isRenderingFrame, isFalse);
        expect(pane.hasPendingRender, isFalse);
        expect(pane.pendingOffset, isNull);
        expect(pane.errorMessage, contains('mid-stream failure'));

        // Retry at current lineOffset (5) must NOT jump to stale pre-error pendingOffset (99) or run a phantom extra loop!
        pane.prepareRetry();
        final retryFuture = pane.renderViewport(
          readEnvironment: readEnv,
          isPaneActive: () => !pane.isDisposed,
          formatRenderError: (e) => '$e',
          onRememberScrollOffset: (k, v) => remembered[k] = v,
          onStateChanged: () => stateCount++,
          size: const Size(800, 360),
        );
        expect(pendingVaultRenders.length, equals(3));
        expect(observedVaultCalls[2].offset, equals(5));
        pendingVaultRenders[2].complete(
          _syntheticFrame(totalLines: 50, visibleLines: 10, lineOffset: 5),
        );
        await retryFuture;
        expect(pane.lineOffset, equals(5));
        expect(pane.errorMessage, isNull);
        expect(observedVaultCalls.length, equals(3));
        expect(realDecodedImages[0].debugDisposed, isTrue);
        expect(realDecodedImages[1].debugDisposed, isFalse);

        // Dispose disposes active image and is idempotent
        pane.dispose();
        pane.dispose();
        expect(realDecodedImages[1].debugDisposed, isTrue);
        expect(stateCount, greaterThanOrEqualTo(3));
      });

      test('S3 payload lease prevents mid-flight RustAutoOpaque disposal when pane disposes during renderPayloadFrame and disposes immediately on completion', () async {
        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'lease-bucket',
            passphrase: 'LeaseGuardPass!2026',
          ),
        );
        addTearDown(session.dispose);

        final srcPayload = S3NomiPayload(
          data: Uint8List.fromList(utf8.encode('pub fn lease_guard() {}')),
        );
        try {
          await session.uploadPayload(
            key: 'lease_guard.rs',
            payload: srcPayload,
            bucket: 'lease-bucket',
          );
        } finally {
          srcPayload.dispose();
        }

        S3NomiPayload? observedBorrowedPayload;
        final enteredPayloadRender = Completer<void>();
        final releasePayloadRender = Completer<DrmViewportFrame>();

        final pane = DrmPaneController(
          target: const S3ObjectTarget(
            bucket: 'lease-bucket',
            key: 'lease_guard.rs',
          ),
          isPrimary: true,
          renderPayloadFrame:
              ({
                required payload,
                required tenantId,
                required lineOffset,
                required viewportWidth,
                required viewportHeight,
                required fontSize,
                preset,
                isDark,
              }) {
                observedBorrowedPayload = payload;
                enteredPayloadRender.complete();
                return releasePayloadRender.future;
              },
        );

        final renderFuture = pane.renderViewport(
          readEnvironment: () => (
            session: session,
            tenantId: 'lease-tenant',
            fontSize: 14.0,
            preset: AppColorPreset.oceanBlue,
            isDark: true,
          ),
          isPaneActive: () => !pane.isDisposed,
          formatRenderError: (e) => '$e',
          onRememberScrollOffset: (_, _) {},
          onStateChanged: () {},
          size: const Size(640, 360),
        );

        await enteredPayloadRender.future;
        expect(observedBorrowedPayload, isNotNull);
        expect(observedBorrowedPayload!.isDisposed, isFalse);

        pane.dispose();
        expect(observedBorrowedPayload!.isDisposed, isFalse);

        releasePayloadRender.complete(
          _syntheticFrame(totalLines: 1, visibleLines: 1),
        );
        await renderFuture;
        expect(observedBorrowedPayload!.isDisposed, isTrue);
      });
    },
  );

  group(
    '30.17: Unified SecureCodeView Target, Middle-Pane Close & Explorer Wiring',
    () {
      testWidgets(
        'explicit S3ObjectTarget previews S3 object colliding with primaryVaultFile, re-resolves blank-bucket targets on session bucket switch, and transitions to VaultFileTarget',
        (tester) async {
          final session = S3NomiSession(
            config: mockServer.config(
              bucket: 'target-bucket',
              passphrase: 'TargetPreviewPass!2026',
            ),
          );
          addTearDown(session.dispose);

          await tester.runAsync(() async {
            await session.addBucket(name: 'second-target-bucket');
            session.selectBucket(name: 'target-bucket');
            final payloadA = S3NomiPayload(
              data: Uint8List.fromList(
                utf8.encode('fn s3_line_one() {}\nfn s3_line_two() {}'),
              ),
            );
            try {
              await session.uploadPayload(
                key: primaryVaultFile,
                payload: payloadA,
                bucket: 'target-bucket',
              );
            } finally {
              payloadA.dispose();
            }

            final payloadB = S3NomiPayload(
              data: Uint8List.fromList(
                utf8.encode('fn b1() {}\nfn b2() {}\nfn b3() {}\nfn b4() {}'),
              ),
            );
            try {
              await session.uploadPayload(
                key: primaryVaultFile,
                payload: payloadB,
                bucket: 'second-target-bucket',
              );
            } finally {
              payloadB.dispose();
            }
          });

          tester.view.physicalSize = const Size(1280, 800);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          // 1. Blank-bucket S3ObjectTarget resolves against session.currentBucket() ('target-bucket' -> 2 lines)
          await tester.pumpWidget(
            MaterialApp(
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: SecureCodeView(
                session: session,
                target: S3ObjectTarget(bucket: '   ', key: primaryVaultFile),
              ),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 220));
          });
          await tester.pumpAndSettleAsync();

          expect(find.byKey(AppKeys.vaultFileDropdown), findsNothing);
          expect(find.text('Line 1 of 2'), findsOneWidget);

          // 2. Switch session.currentBucket() to 'second-target-bucket' and rebuild with same blank-bucket S3ObjectTarget -> updates to 4 lines!
          session.selectBucket(name: 'second-target-bucket');
          await tester.pumpWidget(
            MaterialApp(
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: SecureCodeView(
                session: session,
                target: S3ObjectTarget(bucket: '   ', key: primaryVaultFile),
              ),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 220));
          });
          await tester.pumpAndSettleAsync();

          expect(find.text('Line 1 of 4'), findsOneWidget);

          // 3. Switch same mounted SecureCodeView to explicit VaultFileTarget (even with customTitle set!)
          await tester.pumpWidget(
            MaterialApp(
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: SecureCodeView(
                session: session,
                target: VaultFileTarget(primaryVaultFile),
                customTitle: 'Vault Override Title',
              ),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 220));
          });
          await tester.pumpAndSettleAsync();

          expect(find.byKey(AppKeys.vaultFileDropdown), findsOneWidget);
          expect(find.text('Vault Override Title'), findsOneWidget);
          expect(find.text('Line 1 of 4'), findsNothing);
          expect(find.textContaining('Line 1 of '), findsOneWidget);
        },
      );

      testWidgets(
        'closing a middle split pane (P1) when P2 is active preserves P2 active focus/semantics and renders shifted panes without wedging',
        (tester) async {
          final semanticsHandle = tester.ensureSemantics();
          try {
            final session = S3NomiSession(config: mockServer.config());
            addTearDown(session.dispose);

            tester.view.physicalSize = const Size(1600, 900);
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
              await Future<void>.delayed(const Duration(milliseconds: 200));
            });
            await tester.pumpAndSettleAsync();

            // Rapidly open 3 extra split panes -> [P0, P1, P2, P3]
            for (var i = 0; i < 3; i++) {
              await tester.tap(find.byKey(AppKeys.btnDrmSplitAdd));
              await tester.pump();
            }
            await tester.runAsync(() async {
              await Future<void>.delayed(const Duration(milliseconds: 250));
            });
            await tester.pumpAndSettleAsync();
            expect(find.text('4x'), findsOneWidget);

            final p2ExpectedFile = tester
                .widget<DropdownButton<String>>(
                  find.byKey(AppKeys.drmPaneVaultFileDropdown(2)),
                )
                .value!;
            final p3ExpectedFile = tester
                .widget<DropdownButton<String>>(
                  find.byKey(AppKeys.drmPaneVaultFileDropdown(3)),
                )
                .value!;

            // Focus Pane 3 (index 2 = P2) via Ctrl+3
            await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
            await tester.sendKeyDownEvent(LogicalKeyboardKey.digit3);
            await tester.sendKeyUpEvent(LogicalKeyboardKey.digit3);
            await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
            await tester.pump();

            expect(find.textContaining('Split #3: L1/'), findsOneWidget);
            expect(
              tester
                  .getSemantics(find.byKey(AppKeys.drmViewportSemantics))
                  .label,
              contains(p2ExpectedFile),
            );

            // Close middle pane P1 (index 1) via AppKeys.drmClosePane(1):
            // P2 shifts from index 2 -> index 1 and MUST remain the active pane ('Split #2')!
            await tester.tap(find.byKey(AppKeys.drmClosePane(1)));
            await tester.runAsync(() async {
              await Future<void>.delayed(const Duration(milliseconds: 200));
            });
            await tester.pumpAndSettleAsync();

            expect(find.text('3x'), findsOneWidget);
            expect(
              tester
                  .widget<DropdownButton<String>>(
                    find.byKey(AppKeys.drmPaneVaultFileDropdown(1)),
                  )
                  .value,
              equals(p2ExpectedFile),
            );
            expect(
              tester
                  .widget<DropdownButton<String>>(
                    find.byKey(AppKeys.drmPaneVaultFileDropdown(2)),
                  )
                  .value,
              equals(p3ExpectedFile),
            );
            expect(find.textContaining('Split #2: L1/'), findsOneWidget);
            expect(
              tester
                  .getSemantics(find.byKey(AppKeys.drmViewportSemantics))
                  .label,
              contains(p2ExpectedFile),
            );
            expect(find.byKey(AppKeys.drmPaneDumbCanvas(1)), findsOneWidget);
            expect(find.byKey(AppKeys.drmPaneDumbCanvas(2)), findsOneWidget);
          } finally {
            semanticsHandle.dispose();
          }
        },
      );

      testWidgets(
        'secondary split pane DrmPaneViewport renders error state and recovers via drmRetryPane(1), and StorageExplorerView forwards explicit S3ObjectTarget',
        (tester) async {
          final session = S3NomiSession(
            config: mockServer.config(
              bucket: 'explorer-target-bucket',
              passphrase: 'ExplorerTargetPass!2026',
            ),
          );
          addTearDown(session.dispose);

          mockServer.seedObject(
            session,
            ObjectMetadata(
              key: 'preview_item.rs',
              sizeBytes: BigInt.from(64),
              lastModifiedEpochMs: 1775800000000,
              dataMap: 'autonomi://{"chunks":["c1"]}',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(64),
            ),
            bucket: 'explorer-target-bucket',
          );

          tester.view.physicalSize = const Size(1280, 800);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          SecureCodeTarget? capturedTarget;
          String? capturedPath;
          String? capturedBucket;
          await tester.pumpWidget(
            MaterialApp(
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onOpenCodeVault: ({target, filePath, title, bucket}) {
                  capturedTarget = target;
                  capturedPath = filePath;
                  capturedBucket = bucket;
                },
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(AppKeys.fileOptions(0)));
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.menuItemPreviewFile));
          await tester.pumpAndSettleAsync();

          expect(
            capturedTarget,
            equals(
              const S3ObjectTarget(
                bucket: 'explorer-target-bucket',
                key: 'preview_item.rs',
              ),
            ),
          );
          expect(capturedPath, equals('preview_item.rs'));
          expect(capturedBucket, equals('explorer-target-bucket'));

          final errPane =
              DrmPaneController(target: VaultFileTarget(primaryVaultFile))
                ..isLoading = false
                ..errorMessage = 'Simulated secondary pane render error';
          addTearDown(errPane.dispose);

          for (final system in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            var retriedSize = Size.zero;
            await tester.pumpWidget(
              fluent.FluentTheme(
                data: fluent.FluentThemeData.dark(),
                child: MaterialApp(
                  localizationsDelegates: s3nomiLocalizationsDelegates,
                  supportedLocales: AppLocalizations.supportedLocales,
                  home: Scaffold(
                    body: SizedBox(
                      width: 400,
                      height: 300,
                      child: DrmPaneViewport(
                        paneIndex: 1,
                        pane: errPane,
                        style: AdaptiveShellStyle(
                          designSystem: system,
                          isDark: true,
                        ),
                        onActivatePane: () {},
                        onAdjustZoom: (_) {},
                        onScrollDelta: (_, _) {},
                        onAutoRenderSize: (_) {},
                        onRetryRender: (sz) => retriedSize = sz,
                      ),
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettleAsync();

            expect(
              find.text('Simulated secondary pane render error'),
              findsOneWidget,
            );
            final retryFinder = find.byKey(AppKeys.drmRetryPane(1));
            expect(retryFinder, findsOneWidget);
            final btnSize = tester.getSize(retryFinder);
            expect(btnSize.width, greaterThanOrEqualTo(48.0));
            expect(btnSize.height, greaterThanOrEqualTo(48.0));

            await tester.tap(retryFinder);
            await tester.pumpAndSettleAsync();
            expect(retriedSize, equals(const Size(400, 300)));
          }
        },
      );
    },
  );
}
