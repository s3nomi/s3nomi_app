import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/utils/accessibility.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';
import 'package:s3nomi_app/src/views/secure_code_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group(
    'AppLocalizations, Shell Brightness & Cross-Tab State Regression Tests',
    () {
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
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();

          final cupertinoDarkCtx = tester.element(find.byType(ConnectionView));
          expect(
            Theme.of(cupertinoDarkCtx).brightness,
            equals(Brightness.dark),
          );

          session.setThemeMode(mode: AppThemeMode.light);
          await tester.pumpWidget(
            CupertinoShell(
              key: const ValueKey('cupertino_light'),
              session: session,
              onThemeChanged: () {},
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();

          final cupertinoLightCtx = tester.element(find.byType(ConnectionView));
          expect(
            Theme.of(cupertinoLightCtx).brightness,
            equals(Brightness.light),
          );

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
            await Future<void>.delayed(const Duration(milliseconds: 200));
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
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();

          final fluentLightCtx = tester.element(find.byType(ConnectionView));
          expect(Theme.of(fluentLightCtx).brightness, equals(Brightness.light));
        },
      );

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

          session.setDesignSystem(system: AppDesignSystem.material);
          await tester.pumpWidget(
            S3nomiApp(
              key: const ValueKey('app_es_material'),
              session: session,
              locale: const Locale('es'),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 150));
          });
          await tester.pumpAndSettleAsync();

          expect(
            find.text('Bóveda de Conocimiento Cero S3nomi'),
            findsOneWidget,
          );
          expect(find.text('Conectar a la Pasarela'), findsOneWidget);

          await tester.tap(find.byKey(AppKeys.navCodeVault));
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();

          expect(find.text('Bóveda de código'), findsWidgets);
          expect(find.textContaining('Línea 1 de'), findsOneWidget);

          await tester.tap(find.byKey(AppKeys.openSettingsButton));
          await tester.pumpAndSettleAsync();
          expect(find.text('Configuración y apariencia'), findsOneWidget);
          expect(find.text('Sistema de Diseño de Interfaz'), findsOneWidget);

          session.setDesignSystem(system: AppDesignSystem.cupertino);
          await tester.pumpWidget(
            S3nomiApp(
              key: const ValueKey('app_es_cupertino'),
              session: session,
              locale: const Locale('es'),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 150));
          });
          await tester.pumpAndSettleAsync();

          expect(find.byKey(AppKeys.cupertinoShell), findsOneWidget);
          expect(
            find.text('Bóveda de Conocimiento Cero S3nomi'),
            findsOneWidget,
          );

          session.setDesignSystem(system: AppDesignSystem.fluent);
          await tester.pumpWidget(
            S3nomiApp(
              key: const ValueKey('app_es_fluent'),
              session: session,
              locale: const Locale('es'),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 150));
          });
          await tester.pumpAndSettleAsync();

          expect(find.byKey(AppKeys.fluentShell), findsOneWidget);
          expect(
            find.text('Bóveda de Conocimiento Cero S3nomi'),
            findsOneWidget,
          );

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

          session.setDesignSystem(system: AppDesignSystem.material);
          await tester.pumpWidget(
            S3nomiApp(
              key: const ValueKey('app_en_material'),
              session: session,
              locale: const Locale('en'),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 150));
          });
          await tester.pumpAndSettleAsync();

          expect(find.text('S3nomi Zero-Knowledge Vault'), findsOneWidget);
          expect(find.text('Connect to Gateway'), findsOneWidget);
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

          await tester.pumpWidget(
            S3nomiApp(
              key: const ValueKey('app_es_fluent_state'),
              session: session,
              locale: const Locale('es'),
            ),
          );
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 150));
          });
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(AppKeys.navExplorer));
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 150));
          });
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.folderTile(0)));
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.breadcrumbSegment('nested_dir')),
            findsOneWidget,
          );

          await tester.tap(find.byKey(AppKeys.navConnection));
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.navExplorer));
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.breadcrumbSegment('nested_dir')),
            findsOneWidget,
          );

          await tester.tap(find.byKey(AppKeys.navConnection));
          await tester.pumpAndSettleAsync();

          expect(
            find.textContaining('Fuerte: Excelente frase'),
            findsOneWidget,
          );

          await tester.enterText(
            find.byKey(AppKeys.inputBucket),
            'unsaved-custom-bucket',
          );
          await tester.pump();

          await tester.pumpWidget(
            S3nomiApp(
              key: const ValueKey('app_es_fluent_state'),
              session: session,
              locale: const Locale('es'),
            ),
          );
          await tester.pump();
          expect(find.text('unsaved-custom-bucket'), findsOneWidget);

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
            await Future<void>.delayed(const Duration(milliseconds: 200));
          });
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(AppKeys.btnDrmBack));
          await tester.pumpAndSettleAsync();
          expect(backCalled, isTrue);
          expect(triggerFocus.hasFocus, isTrue);
        },
      );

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
    },
  );
}
