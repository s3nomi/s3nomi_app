@Timeout(Duration(minutes: 2))
library;

import 'dart:async' show Completer, unawaited;
import 'dart:io';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/rendering.dart' show RenderParagraph;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/accessibility.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_dialogs.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_action_menu.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_text_input_dialog.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

Widget _buildDesignSystemTestHost({
  required AppDesignSystem system,
  required Brightness brightness,
  required Locale locale,
  required Widget Function(BuildContext context) builder,
}) {
  if (system == AppDesignSystem.cupertino) {
    return cupertino.CupertinoApp(
      locale: locale,
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      theme: cupertino.CupertinoThemeData(brightness: brightness),
      builder: (ctx, child) => AdaptiveShellScope(
        designSystem: AppDesignSystem.cupertino,
        child: Theme(
          data: ThemeData(useMaterial3: true, brightness: brightness),
          child: ScaffoldMessenger(child: child ?? const SizedBox.shrink()),
        ),
      ),
      home: cupertino.CupertinoPageScaffold(
        child: Material(
          type: MaterialType.transparency,
          child: Builder(builder: builder),
        ),
      ),
    );
  }
  if (system == AppDesignSystem.fluent) {
    return fluent.FluentApp(
      locale: locale,
      localizationsDelegates: const [
        fluent.FluentLocalizations.delegate,
        ...s3nomiLocalizationsDelegates,
      ],
      supportedLocales: AppLocalizations.supportedLocales,
      theme: fluent.FluentThemeData(
        brightness: brightness == Brightness.dark
            ? fluent.Brightness.dark
            : fluent.Brightness.light,
      ),
      builder: (ctx, child) => AdaptiveShellScope(
        designSystem: AppDesignSystem.fluent,
        child: Theme(
          data: ThemeData(useMaterial3: true, brightness: brightness),
          child: ScaffoldMessenger(child: child ?? const SizedBox.shrink()),
        ),
      ),
      home: Scaffold(body: Builder(builder: builder)),
    );
  }
  return MaterialApp(
    locale: locale,
    localizationsDelegates: s3nomiLocalizationsDelegates,
    supportedLocales: AppLocalizations.supportedLocales,
    theme: ThemeData(useMaterial3: true, brightness: brightness),
    builder: (ctx, child) => AdaptiveShellScope(
      designSystem: AppDesignSystem.material,
      child: child ?? const SizedBox.shrink(),
    ),
    home: Scaffold(body: Builder(builder: builder)),
  );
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

  setUp(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    AppPersistenceService.debugSetInstance(
      AppPersistenceService(prefs: InMemoryPreferencesBackend()),
    );
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    AppPersistenceService.debugSetInstance(null);
  });

  group('AdaptiveShellStyle, Dialogs, Menus & Triple-Shell Chrome', () {
    testWidgets(
      'AdaptiveShellStyle resolves mixed-brightness hierarchies, scope-free CupertinoApp/FluentTheme, partial overrides, disposed sessions, and file icons',
      (tester) async {
        for (final system in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final brightness in [Brightness.light, Brightness.dark]) {
            late AdaptiveShellStyle captured;
            await tester.pumpWidget(
              _buildDesignSystemTestHost(
                system: system,
                brightness: brightness,
                locale: const Locale('en'),
                builder: (ctx) {
                  captured = ctx.adaptiveStyle;
                  return const SizedBox.shrink();
                },
              ),
            );
            await tester.pumpAndSettle();

            expect(captured.designSystem, equals(system));
            expect(captured.isDark, equals(brightness == Brightness.dark));
            if (system == AppDesignSystem.cupertino) {
              expect(captured.fontFamily, equals('.SF Pro Text'));
              expect(captured.monoFontFamily, equals('Menlo'));
              expect(
                captured.fileIconForKey('notes.md'),
                equals(cupertino.CupertinoIcons.doc_text),
              );
              expect(
                captured.fileIconForKey('diagram.svg'),
                equals(cupertino.CupertinoIcons.photo),
              );
              expect(
                captured.fileIconForKey('lib.rs'),
                equals(
                  cupertino.CupertinoIcons.chevron_left_slash_chevron_right,
                ),
              );
              expect(
                captured.fileIconForKey('backup.tar.gz'),
                equals(cupertino.CupertinoIcons.archivebox),
              );
              expect(
                captured.fileIconForKey('secret.bin'),
                equals(cupertino.CupertinoIcons.lock_fill),
              );
            } else if (system == AppDesignSystem.fluent) {
              expect(captured.fontFamily, equals('Segoe UI'));
              expect(captured.monoFontFamily, equals('Cascadia Code'));
              expect(
                captured.fileIconForKey('notes.txt'),
                equals(fluent.FluentIcons.page),
              );
              expect(
                captured.fileIconForKey('photo.png'),
                equals(fluent.FluentIcons.photo2),
              );
              expect(
                captured.fileIconForKey('config.json'),
                equals(fluent.FluentIcons.code),
              );
              expect(
                captured.fileIconForKey('bundle.zip'),
                equals(fluent.FluentIcons.archive),
              );
              expect(
                captured.fileIconForKey('vault.enc'),
                equals(fluent.FluentIcons.lock),
              );
            } else {
              expect(captured.fontFamily, isNull);
              expect(captured.monoFontFamily, equals('monospace'));
              expect(
                captured.fileIconForKey('readme.doc'),
                equals(Icons.description_outlined),
              );
              expect(
                captured.fileIconForKey('avatar.jpg'),
                equals(Icons.image_outlined),
              );
              expect(
                captured.fileIconForKey('app.dart'),
                equals(Icons.data_object_outlined),
              );
              expect(
                captured.fileIconForKey('archive.tar'),
                equals(Icons.folder_zip_outlined),
              );
              expect(captured.fileIconForKey('blob.dat'), equals(Icons.lock));
            }
          }
        }

        // Bare MaterialApp check (no AdaptiveShellScope, null & disposed session):
        // Theme.build mounts synthetic MaterialBasedCupertinoThemeData, which MUST NOT
        // misclassify bare MaterialApp hierarchies as AppDesignSystem.cupertino!
        final disposedSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        disposedSession.dispose();

        late AdaptiveShellStyle bareMaterialNullSession;
        late AdaptiveShellStyle bareMaterialDisposedSession;
        late BuildContext bareMaterialCtx;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            theme: ThemeData.dark(useMaterial3: true),
            home: Scaffold(
              body: Builder(
                builder: (ctx) {
                  bareMaterialCtx = ctx;
                  bareMaterialNullSession = AdaptiveShellStyle.of(ctx);
                  bareMaterialDisposedSession = AdaptiveShellStyle.of(
                    ctx,
                    session: disposedSession,
                  );
                  return const SizedBox.shrink();
                },
              ),
            ),
          ),
        );
        expect(
          bareMaterialNullSession.designSystem,
          equals(AppDesignSystem.material),
        );
        expect(bareMaterialNullSession.isDark, isTrue);
        expect(bareMaterialNullSession.fontFamily, isNull);
        expect(
          bareMaterialDisposedSession.designSystem,
          equals(AppDesignSystem.material),
        );
        expect(bareMaterialDisposedSession.isDark, isTrue);

        unawaited(
          showAdaptiveConfirmDialog(
            context: bareMaterialCtx,
            dialogKey: const Key('bare_material_confirm_dialog'),
            cancelKey: const Key('bare_material_cancel'),
            confirmKey: const Key('bare_material_confirm'),
            title: 'Confirm?',
            message: 'Verify Material AlertDialog in bare MaterialApp',
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(find.byType(cupertino.CupertinoAlertDialog), findsNothing);
        await tester.tap(find.byKey(const Key('bare_material_cancel')));
        await tester.pumpAndSettle();

        // Scope-free CupertinoApp with default CupertinoThemeData() (brightness == null)
        // under dark platform MediaQuery MUST resolve isDark == true!
        late AdaptiveShellStyle standaloneDarkCupertino;
        await tester.pumpWidget(
          MediaQuery(
            data: const MediaQueryData(platformBrightness: Brightness.dark),
            child: cupertino.CupertinoApp(
              theme: const cupertino.CupertinoThemeData(),
              home: Builder(
                builder: (ctx) {
                  standaloneDarkCupertino = AdaptiveShellStyle.of(ctx);
                  return const SizedBox.shrink();
                },
              ),
            ),
          ),
        );
        expect(
          standaloneDarkCupertino.designSystem,
          equals(AppDesignSystem.cupertino),
        );
        expect(standaloneDarkCupertino.isDark, isTrue);

        // Mixed-brightness check: explicit light CupertinoTheme inside dark MaterialApp
        late AdaptiveShellStyle mixedCupertino;
        await tester.pumpWidget(
          MaterialApp(
            theme: ThemeData.dark(useMaterial3: true),
            home: cupertino.CupertinoTheme(
              data: const cupertino.CupertinoThemeData(
                brightness: Brightness.light,
              ),
              child: Builder(
                builder: (ctx) {
                  mixedCupertino = AdaptiveShellStyle.of(ctx);
                  return const SizedBox.shrink();
                },
              ),
            ),
          ),
        );
        expect(mixedCupertino.designSystem, equals(AppDesignSystem.cupertino));
        expect(mixedCupertino.isDark, isFalse);

        // Mixed-brightness check: dark FluentTheme inside light MaterialApp + partial override
        late AdaptiveShellStyle mixedFluent;
        late AdaptiveShellStyle partialOverridePreservesFluent;
        late AdaptiveShellStyle partialOverrideExcludesFluent;
        await tester.pumpWidget(
          MaterialApp(
            theme: ThemeData.light(useMaterial3: true),
            home: fluent.FluentTheme(
              data: fluent.FluentThemeData.dark(),
              child: Builder(
                builder: (ctx) {
                  mixedFluent = AdaptiveShellStyle.of(
                    ctx,
                    session: disposedSession,
                  );
                  partialOverridePreservesFluent = AdaptiveShellStyle.of(
                    ctx,
                    isCupertino: false,
                  );
                  partialOverrideExcludesFluent = AdaptiveShellStyle.of(
                    ctx,
                    isFluent: false,
                  );
                  return const SizedBox.shrink();
                },
              ),
            ),
          ),
        );
        expect(mixedFluent.designSystem, equals(AppDesignSystem.fluent));
        expect(mixedFluent.isDark, isTrue);
        expect(
          partialOverridePreservesFluent.designSystem,
          equals(AppDesignSystem.fluent),
        );
        expect(
          partialOverrideExcludesFluent.designSystem,
          equals(AppDesignSystem.material),
        );

        // WCAG 2.1 AAA (>= 7.0:1) contrast ratio verification across light & dark surfaces
        double wcagContrast(Color fg, Color bg) {
          final l1 = fg.computeLuminance();
          final l2 = bg.computeLuminance();
          final lighter = l1 > l2 ? l1 : l2;
          final darker = l1 > l2 ? l2 : l1;
          return (lighter + 0.05) / (darker + 0.05);
        }

        const lightStyle = AdaptiveShellStyle(
          designSystem: AppDesignSystem.material,
          isDark: false,
        );
        const darkStyle = AdaptiveShellStyle(
          designSystem: AppDesignSystem.material,
          isDark: true,
        );
        for (final lightSurface in const [
          Color(0xFFFFFFFF),
          Color(0xFFECE6F0), // M3 light dialog
          Color(0xFFF2F2F7), // Cupertino light surface
          Color(0xFFF3F3F3), // Fluent light surface
        ]) {
          expect(
            wcagContrast(lightStyle.errorForeground, lightSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(lightStyle.devnetBadgeForeground, lightSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(lightStyle.warningForeground, lightSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(lightStyle.successForeground, lightSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(lightStyle.mutedTextColor, lightSurface),
            greaterThanOrEqualTo(7.0),
          );
        }
        for (final lightScaffold in const [
          Color(0xFFFFFFFF),
          Color(0xFFF8F9FA),
          Color(0xFFF2F2F7),
          Color(0xFFF3F3F3),
        ]) {
          expect(
            wcagContrast(
              lightStyle.spooledBadgeForeground,
              Color.alphaBlend(Colors.amber.withAlpha(40), lightScaffold),
            ),
            greaterThanOrEqualTo(7.0),
          );
        }
        final compositedLightBadgeBg = Color.alphaBlend(
          cupertino.CupertinoColors.activeGreen.withAlpha(30),
          const Color(0xFFF2F2F7),
        );
        expect(
          wcagContrast(
            lightStyle.devnetBadgeForeground,
            compositedLightBadgeBg,
          ),
          greaterThanOrEqualTo(7.0),
        );

        for (final darkSurface in const [
          Color(0xFF141218),
          Color(0xFF2B2930), // M3 dark dialog
          Color(0xFF2C2C2E), // Cupertino dark surface
          Color(0xFF2B2B2B), // Fluent dark surface
        ]) {
          expect(
            wcagContrast(darkStyle.errorForeground, darkSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(darkStyle.devnetBadgeForeground, darkSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(darkStyle.spooledBadgeForeground, darkSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(darkStyle.warningForeground, darkSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(darkStyle.successForeground, darkSurface),
            greaterThanOrEqualTo(7.0),
          );
          expect(
            wcagContrast(darkStyle.mutedTextColor, darkSurface),
            greaterThanOrEqualTo(7.0),
          );
        }
        expect(
          wcagContrast(
            AdaptiveShellStyle.destructiveButtonBackground,
            Colors.white,
          ),
          greaterThanOrEqualTo(7.0),
        );

        // DialogResourceTracker never-mounted disposal check
        final neverMounted = DialogResourceTracker();
        expect(neverMounted.isDisposed, isFalse);
        neverMounted.disposeIfNeverMounted();
        expect(neverMounted.isDisposed, isTrue);
      },
    );

    testWidgets(
      'Adaptive dialogs & menus enforce >= 48x48dp tap targets at 1.0x, protect in-flight async submits, honor opensSubModal focus, and fall back safely without FluentTheme',
      (tester) async {
        tester.view.physicalSize = const Size(800, 600);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        const hostKey = Key('test_1x_host');
        const inputKey = Key('test_1x_input');
        const cancelKey = Key('test_1x_cancel');
        const confirmKey = Key('test_1x_confirm');
        const dlgKey = Key('test_1x_dlg');
        const menuKey = Key('test_1x_menu');
        const subModalItemKey = Key('test_1x_submodal_item');

        for (final system in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final triggerFocus = FocusNode(
            debugLabel: 'trigger_1x_${system.name}',
          );
          final subModalFocus = FocusNode(
            debugLabel: 'submodal_1x_${system.name}',
          );
          addTearDown(triggerFocus.dispose);
          addTearDown(subModalFocus.dispose);

          await tester.pumpWidget(
            _buildDesignSystemTestHost(
              system: system,
              brightness: Brightness.light,
              locale: const Locale('en'),
              builder: (ctx) => Row(
                children: [
                  Focus(
                    focusNode: triggerFocus,
                    child: const SizedBox(key: hostKey, width: 48, height: 48),
                  ),
                  Focus(
                    focusNode: subModalFocus,
                    child: const SizedBox(width: 48, height: 48),
                  ),
                ],
              ),
            ),
          );
          await tester.pumpAndSettle();

          final hostCtx = tester.element(find.byKey(hostKey));
          triggerFocus.requestFocus();
          await tester.pump();
          expect(triggerFocus.hasFocus, isTrue);

          // 1. Verify >= 48x48 dp tap targets at 1.0x + async in-flight submit lock
          final submitGate = Completer<void>();
          int submitCalls = 0;
          int postPopCalls = 0;

          unawaited(
            showAdaptiveTextInputDialog(
              context: hostCtx,
              dialogKey: dlgKey,
              inputKey: inputKey,
              cancelButtonKey: cancelKey,
              confirmButtonKey: confirmKey,
              title: 'Add Bucket',
              placeholderText: 'vault-name',
              cancelLabel: 'CANCEL',
              confirmLabel: 'ADD',
              returnFocusNode: triggerFocus,
              onSubmit: (dCtx, val, setErr) async {
                submitCalls++;
                await submitGate.future;
                return () {
                  postPopCalls++;
                };
              },
            ),
          );
          await tester.pumpAndSettle();

          final cancelSize = tester.getSize(find.byKey(cancelKey));
          final confirmSize = tester.getSize(find.byKey(confirmKey));
          expect(cancelSize.width, greaterThanOrEqualTo(48.0));
          expect(cancelSize.height, greaterThanOrEqualTo(48.0));
          expect(confirmSize.width, greaterThanOrEqualTo(48.0));
          expect(confirmSize.height, greaterThanOrEqualTo(48.0));

          await tester.enterText(find.byKey(inputKey), 'vault-async');
          await tester.tap(find.byKey(confirmKey));
          await tester.pump();

          // While submitGate is pending, tapping Confirm or Cancel must NOT re-enter or pop root
          await tester.tap(find.byKey(confirmKey), warnIfMissed: false);
          await tester.tap(find.byKey(cancelKey), warnIfMissed: false);
          await tester.pump();
          expect(submitCalls, equals(1));
          expect(find.byKey(dlgKey), findsOneWidget);

          submitGate.complete();
          await tester.pumpAndSettle();
          expect(find.byKey(dlgKey), findsNothing);
          expect(postPopCalls, equals(1));
          expect(triggerFocus.hasFocus, isTrue);

          // 1b. Barrier/pop dismiss exit-transition race across ALL 3 shells:
          // popping the dialog directly via barrier/Navigator and firing
          // TextInputAction.done mid-exit animation MUST NOT execute onSubmit!
          int lateSubmitCalls = 0;
          unawaited(
            showAdaptiveTextInputDialog(
              context: hostCtx,
              dialogKey: dlgKey,
              inputKey: inputKey,
              cancelButtonKey: cancelKey,
              confirmButtonKey: confirmKey,
              title: 'Barrier Dismiss Race',
              placeholderText: 'vault-name',
              cancelLabel: 'CANCEL',
              confirmLabel: 'ADD',
              returnFocusNode: triggerFocus,
              onSubmit: (dCtx, val, setErr) {
                lateSubmitCalls++;
                return () {};
              },
            ),
          );
          await tester.pumpAndSettle();
          await tester.enterText(find.byKey(inputKey), 'ghost-submit');
          if (system == AppDesignSystem.material) {
            await tester.tapAt(const Offset(4, 4));
          } else {
            unawaited(
              Navigator.of(tester.element(find.byKey(dlgKey))).maybePop(),
            );
          }
          await tester.pump(const Duration(milliseconds: 30));
          await tester.testTextInput.receiveAction(TextInputAction.done);
          await tester.pumpAndSettle();
          expect(lateSubmitCalls, equals(0));

          // 2. Verify >= 48x48 dp on showAdaptiveConfirmDialog Cancel path at 1.0x
          bool? cancelledRes;
          unawaited(
            showAdaptiveConfirmDialog(
              context: hostCtx,
              dialogKey: dlgKey,
              cancelKey: cancelKey,
              confirmKey: confirmKey,
              title: 'Delete Bucket?',
              message: 'Confirm bucket deletion.',
              returnFocusNode: triggerFocus,
            ).then((v) => cancelledRes = v),
          );
          await tester.pumpAndSettle();
          expect(
            tester.getSize(find.byKey(cancelKey)).height,
            greaterThanOrEqualTo(48.0),
          );
          expect(
            tester.getSize(find.byKey(confirmKey)).height,
            greaterThanOrEqualTo(48.0),
          );
          await tester.tap(find.byKey(cancelKey));
          await tester.pumpAndSettle();
          expect(cancelledRes, isFalse);
          expect(triggerFocus.hasFocus, isTrue);

          // 3. Verify opensSubModal == true does NOT steal focus back to triggerFocus
          unawaited(
            showAdaptiveActionMenu(
              context: hostCtx,
              menuKey: menuKey,
              title: 'Upload Options',
              returnFocusNode: triggerFocus,
              items: [
                AdaptiveActionMenuItem(
                  key: subModalItemKey,
                  title: 'Open Payload Studio',
                  materialIcon: Icons.security,
                  cupertinoIcon: cupertino.CupertinoIcons.shield,
                  fluentIcon: fluent.FluentIcons.security_group,
                  iconColor: Colors.teal,
                  opensSubModal: true,
                  onSelected: subModalFocus.requestFocus,
                ),
              ],
            ),
          );
          await tester.pumpAndSettle();
          expect(
            tester.getSize(find.byKey(subModalItemKey)).height,
            greaterThanOrEqualTo(48.0),
          );
          await tester.tap(find.byKey(subModalItemKey));
          await tester.pumpAndSettle();
          expect(subModalFocus.hasFocus, isTrue);
          expect(triggerFocus.hasFocus, isFalse);
        }

        // 4. Bare MaterialApp with isFluent: true (no FluentTheme) falls back to AlertDialog without crashing
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: const Scaffold(
              body: SizedBox(key: hostKey, width: 48, height: 48),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final bareCtx = tester.element(find.byKey(hostKey));
        expect(AdaptiveShellStyle.canPresentFluentModal(bareCtx), isFalse);

        bool? fallbackConfirm;
        unawaited(
          showAdaptiveConfirmDialog(
            context: bareCtx,
            isFluent: true,
            dialogKey: dlgKey,
            cancelKey: cancelKey,
            confirmKey: confirmKey,
            title: 'Fallback Confirm',
            message: 'Safe fallback without FluentTheme.',
          ).then((v) => fallbackConfirm = v),
        );
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsOneWidget);
        await tester.tap(find.byKey(confirmKey));
        await tester.pumpAndSettle();
        expect(fallbackConfirm, isTrue);
      },
    );

    testWidgets(
      'showAdaptiveTextInputDialog, showAdaptiveConfirmDialog, showAdaptiveActionMenu, and all 3 Shell headers render at 375dp / 2.0x text scaling with zero overflow in EN & ES',
      (tester) async {
        tester.view.physicalSize = const Size(375 * 2.0, 667 * 2.0);
        tester.view.devicePixelRatio = 2.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        const triggerKey = Key('test_adaptive_trigger');
        const inputKey = Key('test_adaptive_input');
        const errKey = Key('test_adaptive_err');
        const cancelKey = Key('test_adaptive_cancel');
        const confirmKey = Key('test_adaptive_confirm');
        const dlgKey = Key('test_adaptive_dlg');
        const menuKey = Key('test_adaptive_menu');
        const item1Key = Key('test_adaptive_item_1');

        for (final system in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final locale in [const Locale('en'), const Locale('es')]) {
            final triggerFocus = FocusNode(
              debugLabel: 'trigger_${system.name}',
            );
            addTearDown(triggerFocus.dispose);

            String? submittedValue;
            int actionPicked = 0;

            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 667),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: _buildDesignSystemTestHost(
                  system: system,
                  brightness: Brightness.dark,
                  locale: locale,
                  builder: (ctx) => Center(
                    child: Focus(
                      focusNode: triggerFocus,
                      child: GestureDetector(
                        key: triggerKey,
                        onTap: () {},
                        child: const SizedBox(width: 48, height: 48),
                      ),
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();

            final hostContext = tester.element(find.byKey(triggerKey));
            final l10n = hostContext.l10n;
            triggerFocus.requestFocus();
            await tester.pump();
            expect(triggerFocus.hasFocus, isTrue);

            // 1. Text input dialog at 375dp / 2.0x
            unawaited(
              showAdaptiveTextInputDialog(
                context: hostContext,
                dialogKey: dlgKey,
                inputKey: inputKey,
                errorTextKey: errKey,
                cancelButtonKey: cancelKey,
                confirmButtonKey: confirmKey,
                title: l10n.addStorageBucketTitle,
                description: l10n.lazyBucketProvisioningHint,
                inputSemanticLabel: l10n.bucketNameLabel,
                materialLabelText: l10n.bucketNameLabel,
                placeholderText: l10n.bucketNameHint,
                prefixText: 'deep/nested/prefix/',
                cancelLabel: l10n.cancelUpper,
                confirmLabel: l10n.createFolderButton,
                returnFocusNode: triggerFocus,
                onSubmit: (dCtx, value, setErr) {
                  if (value.trim() == 'bad') {
                    setErr(l10n.bucketAlreadyExistsError('bad'));
                    return null;
                  }
                  return () {
                    submittedValue = value.trim();
                  };
                },
              ),
            );
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            expect(find.byKey(dlgKey), findsOneWidget);

            await tester.enterText(find.byKey(inputKey), 'bad');
            await tester.tap(find.byKey(confirmKey));
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            expect(find.byKey(errKey), findsOneWidget);

            await tester.enterText(find.byKey(inputKey), 'good_bucket');
            await tester.pump();
            expect(find.byKey(errKey), findsNothing);

            await tester.tap(find.byKey(confirmKey));
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            expect(submittedValue, equals('good_bucket'));
            expect(triggerFocus.hasFocus, isTrue);

            // 2. Confirm dialog at 375dp / 2.0x
            bool? confirmResult;
            unawaited(
              showAdaptiveConfirmDialog(
                context: hostContext,
                dialogKey: dlgKey,
                cancelKey: cancelKey,
                confirmKey: confirmKey,
                title: l10n.resetLocalDevSandboxDialogTitle,
                message: l10n.resetLocalDevSandboxDialogBody(9120),
                confirmLabel: l10n.resetLocalDevSandboxConfirmButton,
                cancelLabel: l10n.cancelButton,
                isDestructive: true,
                returnFocusNode: triggerFocus,
              ).then((v) => confirmResult = v),
            );
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            expect(find.byKey(dlgKey), findsOneWidget);

            await tester.tap(find.byKey(confirmKey));
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            expect(confirmResult, isTrue);
            expect(triggerFocus.hasFocus, isTrue);

            // 3. Action menu at 375dp / 2.0x
            unawaited(
              showAdaptiveActionMenu(
                context: hostContext,
                menuKey: menuKey,
                title: l10n.uploadPickerTitle('vault-bucket/reports/2026/'),
                message: l10n.uploadPickerMessage,
                returnFocusNode: triggerFocus,
                items: [
                  AdaptiveActionMenuItem(
                    key: item1Key,
                    title: l10n.uploadFilesOptionTitle,
                    subtitle: l10n.uploadFilesOptionSubtitle,
                    materialIcon: Icons.upload_file,
                    cupertinoIcon: cupertino.CupertinoIcons.doc,
                    fluentIcon: fluent.FluentIcons.page,
                    iconColor: Colors.blueAccent,
                    onSelected: () => actionPicked = 1,
                  ),
                ],
              ),
            );
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            expect(find.byKey(menuKey), findsOneWidget);

            await tester.tap(find.byKey(item1Key));
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull);
            expect(actionPicked, equals(1));
            expect(triggerFocus.hasFocus, isTrue);
          }
        }

        // 4. Full MaterialShell, CupertinoShell, and FluentShell top headers at 375dp / 2.0x
        //    with active gateway badge AND multiple buckets (exercising btnDeleteBucket) in EN & ES!
        final shellSession = S3NomiSession(
          config: mockServer.config(bucket: 'primary-enterprise-vault'),
        );
        addTearDown(shellSession.dispose);
        expect(
          await tester.runAsync(
            () => shellSession.addBucket(name: 'secondary-backup-vault'),
          ),
          isTrue,
        );
        shellSession.setGatewaySessionActive(active: true);
        addTearDown(() => shellSession.setGatewaySessionActive(active: false));

        for (final system in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final locale in [const Locale('en'), const Locale('es')]) {
            shellSession.setDesignSystem(system: system);
            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 667),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: S3nomiApp(
                  key: ValueKey(
                    'shell_2x_${system.name}_${locale.languageCode}',
                  ),
                  session: shellSession,
                  locale: locale,
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            expect(tester.takeException(), isNull);
            expect(find.byKey(AppKeys.appbarSnakeIcon), findsOneWidget);
            expect(find.byKey(AppKeys.dropdownBucket), findsOneWidget);
            expect(find.byKey(AppKeys.btnAddBucket), findsOneWidget);
            expect(find.byKey(AppKeys.btnDeleteBucket), findsOneWidget);
            expect(find.byKey(AppKeys.openSettingsButton), findsOneWidget);

            final addRect = tester.getRect(find.byKey(AppKeys.btnAddBucket));
            final delRect = tester.getRect(find.byKey(AppKeys.btnDeleteBucket));
            final setRect = tester.getRect(
              find.byKey(AppKeys.openSettingsButton),
            );
            expect(addRect.overlaps(setRect), isFalse);
            expect(delRect.overlaps(setRect), isFalse);
          }

          // Also verify narrow 335dp viewport (toolbarMaxWidth in [152, 172) dp)
          // triggers horizontal scroll fallback cleanly with zero RenderFlex overflow
          await tester.pumpWidget(
            MediaQuery(
              data: const MediaQueryData(
                size: Size(335, 667),
                textScaler: TextScaler.linear(2.0),
              ),
              child: S3nomiApp(
                key: ValueKey('shell_335_${system.name}'),
                session: shellSession,
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
        }
      },
    );

    testWidgets(
      'ConnectionView._confirmAndResetLocalDevSandbox uses native adaptive confirmation dialog across MaterialShell, CupertinoShell, and FluentShell and restores focus',
      (tester) async {
        tester.view.physicalSize = const Size(1024, 800);
        tester.view.devicePixelRatio = 1.0;
        ConnectionView.debugDevServerEnabledOverride = true;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        for (final entry in <(AppDesignSystem, Type)>[
          (AppDesignSystem.material, AlertDialog),
          (AppDesignSystem.cupertino, cupertino.CupertinoAlertDialog),
          (AppDesignSystem.fluent, fluent.ContentDialog),
        ]) {
          final system = entry.$1;
          final expectedDialogType = entry.$2;
          final port = 29400 + system.index;
          final runDir = Directory(
            '${Directory.systemTemp.path}/s3nomi_srv_$port',
          )..createSync(recursive: true);
          addTearDown(() {
            if (runDir.existsSync()) runDir.deleteSync(recursive: true);
          });

          final session = S3NomiSession(
            config: ConnectionConfig.defaultConfig(),
          );
          addTearDown(session.dispose);
          session.setDesignSystem(system: system);
          session.setSpawnedServer(
            server: LocalServerInfo(
              pid: 999999,
              port: port,
              endpoint: 'http://127.0.0.1:$port',
              tenant: 'dev-tenant',
              bucket: 'dev-bucket',
              accessKey: 'AK_DEV',
              secretKey: 'SK_DEV',
              isRunning: true,
              message: 'running',
            ),
          );

          await tester.pumpWidget(
            S3nomiApp(
              key: ValueKey('sandbox_reset_${system.name}'),
              session: session,
            ),
          );
          await tester.pumpAndSettleAsync();

          final tabAdv = find.byKey(AppKeys.connectionTabAdvanced);
          if (tabAdv.evaluate().isNotEmpty) {
            await tester.ensureVisible(tabAdv);
            await tester.tap(tabAdv);
            await tester.pumpAndSettleAsync();
          }
          final resetBtn = find.byKey(AppKeys.btnResetLocalDevSandbox);
          await tester.ensureVisible(resetBtn);
          await tester.tap(resetBtn);
          await tester.pumpAndSettleAsync();

          expect(
            find.byKey(AppKeys.dialogResetLocalDevSandbox),
            findsOneWidget,
          );
          expect(find.byType(expectedDialogType), findsOneWidget);

          await tester.tap(find.byKey(AppKeys.btnCancelResetDevSandbox));
          await tester.pumpAndSettleAsync();
          expect(runDir.existsSync(), isTrue);

          await tester.ensureVisible(resetBtn);
          await tester.tap(resetBtn);
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.btnConfirmResetDevSandbox));
          await tester.pumpAndSettleAsync();
          expect(runDir.existsSync(), isFalse);
          expect(session.getSpawnedServer(), isNull);
          final startBtnFinder = find.byKey(AppKeys.btnStartLocalServer);
          expect(startBtnFinder, findsOneWidget);
          final focusedStartNodes = tester
              .widgetList<Focus>(
                find.descendant(
                  of: startBtnFinder,
                  matching: find.byType(Focus),
                ),
              )
              .where((f) => f.focusNode?.hasPrimaryFocus ?? false);
          expect(focusedStartNodes, isNotEmpty);
        }
      },
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
    );

    testWidgets(
      'MaterialShell, CupertinoShell, and FluentShell Add-Bucket, Delete-Bucket, and Adaptive Settings sheets work identically across shells',
      (tester) async {
        tester.view.physicalSize = const Size(640, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'primary-vault'),
        );
        addTearDown(session.dispose);
        session.setGatewaySessionActive(active: true);
        addTearDown(() => session.setGatewaySessionActive(active: false));

        for (final system in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          session.setDesignSystem(system: system);
          await tester.pumpWidget(
            S3nomiApp(
              key: ValueKey('shell_parity_${system.name}'),
              session: session,
            ),
          );
          await tester.pumpAndSettleAsync();

          final newBucket = 'vault_${system.name}';
          await tester.tap(find.byKey(AppKeys.btnAddBucket));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.dialogAddBucket), findsOneWidget);

          await tester.enterText(
            find.byKey(AppKeys.inputNewBucketName),
            newBucket,
          );
          await tester.tap(find.byKey(AppKeys.btnConfirmAddBucket));
          await tester.pumpAndSettleAsync();
          expect(session.currentBucket(), equals(newBucket));

          // Verify >= 48x48dp WCAG AAA touch targets on all 4 top-bar buttons across ALL 3 shells
          for (final topBarKey in [
            AppKeys.dropdownBucket,
            AppKeys.btnAddBucket,
            AppKeys.btnDeleteBucket,
            AppKeys.openSettingsButton,
          ]) {
            final sz = tester.getSize(find.byKey(topBarKey));
            expect(
              sz.width,
              greaterThanOrEqualTo(48.0),
              reason: '${system.name} $topBarKey width < 48dp ($sz)',
            );
            expect(
              sz.height,
              greaterThanOrEqualTo(48.0),
              reason: '${system.name} $topBarKey height < 48dp ($sz)',
            );
          }

          await tester.tap(find.byKey(AppKeys.openSettingsButton));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.settingsCategoryStorage),
          );
          await tester.tap(find.byKey(AppKeys.settingsCategoryStorage));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.cardStorageQuota), findsOneWidget);
          // Double-tap closeSettingsButton during the 250ms exit slide transition:
          // must NOT pop the shell's root route!
          await tester.tap(find.byKey(AppKeys.closeSettingsButton));
          await tester.pump(const Duration(milliseconds: 50));
          if (find.byKey(AppKeys.closeSettingsButton).evaluate().isNotEmpty) {
            await tester.tap(
              find.byKey(AppKeys.closeSettingsButton),
              warnIfMissed: false,
            );
          }
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          expect(find.byKey(AppKeys.openSettingsButton), findsOneWidget);

          await tester.tap(find.byKey(AppKeys.btnDeleteBucket));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.dialogDeleteBucket), findsOneWidget);
          await tester.tap(find.byKey(AppKeys.btnConfirmDeleteBucket));
          await tester.pumpAndSettleAsync();
          expect(session.listBuckets().contains(newBucket), isFalse);
        }
      },
    );

    testWidgets(
      'MaterialShell displays full brand title without truncation or overflow at narrow phone portrait width when disconnected and connected',
      (tester) async {
        tester.view.physicalSize = const Size(360, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        // 1. Disconnected (no buckets): full "s3nomi" brand text renders untruncated.
        final disconnectedSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(disconnectedSession.dispose);
        disconnectedSession.setDesignSystem(system: AppDesignSystem.material);
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('phone_portrait_disconnected'),
            session: disconnectedSession,
            locale: const Locale('en'),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        final disconnectedTitleFinder = find.text('s3nomi');
        expect(disconnectedTitleFinder, findsOneWidget);
        final disconnectedParagraph = tester.renderObject<RenderParagraph>(
          disconnectedTitleFinder,
        );
        expect(disconnectedParagraph.didExceedMaxLines, isFalse);

        // 2. Connected with active gateway badge and bucket selector: "s3nomi" still fits untruncated.
        final connectedSession = S3NomiSession(
          config: mockServer.config(bucket: 'primary-vault'),
        );
        addTearDown(connectedSession.dispose);
        connectedSession.setDesignSystem(system: AppDesignSystem.material);
        connectedSession.setGatewaySessionActive(active: true);
        addTearDown(
          () => connectedSession.setGatewaySessionActive(active: false),
        );
        await tester.pumpWidget(
          S3nomiApp(
            key: const ValueKey('phone_portrait_connected'),
            session: connectedSession,
            locale: const Locale('en'),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(tester.takeException(), isNull);
        final connectedTitleFinder = find.text('s3nomi');
        expect(connectedTitleFinder, findsOneWidget);
        final connectedParagraph = tester.renderObject<RenderParagraph>(
          connectedTitleFinder,
        );
        expect(connectedParagraph.didExceedMaxLines, isFalse);
      },
    );
  });
}
