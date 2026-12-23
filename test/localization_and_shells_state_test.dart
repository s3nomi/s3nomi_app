import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/utils/accessibility.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

Future<void> _expandAdvancedManualEntry(WidgetTester tester) async {
  if (find.byKey(AppKeys.btnConnect).evaluate().isEmpty) {
    await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
    await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
    await tester.pumpAndSettleAsync();
  }
}

/// Recursively collects all [LocaleStringAttribute] instances from a live
/// [SemanticsNode] subtree for screen-reader language propagation assertions.
List<LocaleStringAttribute> _collectSemanticsLocaleAttributes(
  SemanticsNode root,
) {
  final results = <LocaleStringAttribute>[];
  void visit(SemanticsNode node) {
    final data = node.getSemanticsData();
    for (final attrStr in <AttributedString>[
      data.attributedLabel,
      data.attributedValue,
      data.attributedHint,
    ]) {
      for (final attr in attrStr.attributes) {
        if (attr is LocaleStringAttribute) {
          results.add(attr);
        }
      }
    }
    node.visitChildren((child) {
      visit(child);
      return true;
    });
  }

  visit(root);
  return results;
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

  group('AppLocalizations, Shell Brightness & Cross-Tab State Regression Tests', () {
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

      expect(en.appTitle, equals('s3nomi Zero-Knowledge Client'));
      expect(es.appTitle, equals('Cliente s3nomi de Conocimiento Cero'));

      expect(en.connectionHeaderTitle, equals('s3nomi Zero-Knowledge Vault'));
      expect(
        es.connectionHeaderTitle,
        equals('Bóveda de Conocimiento Cero s3nomi'),
      );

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

        expect(find.text('Bóveda de Conocimiento Cero s3nomi'), findsOneWidget);
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();
        expect(find.text('Conectar a la Pasarela'), findsOneWidget);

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
        expect(find.text('Bóveda de Conocimiento Cero s3nomi'), findsOneWidget);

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
        expect(find.text('Bóveda de Conocimiento Cero s3nomi'), findsOneWidget);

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

        expect(find.text('s3nomi Zero-Knowledge Vault'), findsOneWidget);
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();
        expect(find.text('Connect to Gateway'), findsOneWidget);
      },
    );

    testWidgets(
      'FluentShell preserves explorer state across tab switches, ConnectionView preserves unsaved bucket edits, DurabilityInspectorView restores trigger focus, and Spanish localizes presets/passphrase feedback',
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

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();

        expect(find.textContaining('Fuerte: Excelente frase'), findsOneWidget);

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

        final triggerFocus = FocusNode(debugLabel: 'test_durability_trigger');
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
                    child: DurabilityInspectorView(
                      item: ObjectMetadata(
                        key: 'focus_check.bin',
                        sizeBytes: BigInt.from(64),
                        lastModifiedEpochMs: 1775800000000,
                        dataMap: 'autonomi://{"chunks":["c_focus"]}',
                        batchOffset: BigInt.zero,
                        fileLength: BigInt.from(64),
                      ),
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
        await tester.pumpAndSettleAsync();

        await tester.tap(find.byKey(AppKeys.btnBackDurability));
        await tester.pumpAndSettleAsync();
        expect(backCalled, isTrue);
        expect(triggerFocus.hasFocus, isTrue);
      },
    );

    testWidgets(
      'ConnectionView and UploadDialog display localized cleartext S3 metadata warnings against PII/PHI in filenames across all 6 languages',
      (tester) async {
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        for (final locale in s3nomiSupportedLocales) {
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
                body: ConnectionView(
                  session: session,
                  initialTab: ConnectionTab.advanced,
                  onConnected: () {},
                ),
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
      'First-start platform system locale resolution (like Dark Mode), live Settings language switching, RTL Arabic layout/announcements, and screen-reader LocaleStringAttribute across en/es/ar/zh/ru/hi',
      (tester) async {
        final semanticsHandle = tester.ensureSemantics();
        addTearDown(() {
          tester.platformDispatcher.clearLocalesTestValue();
          AppPersistenceService.debugSetInstance(null);
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockDecodedMessageHandler<dynamic>(
                SystemChannels.accessibility,
                null,
              );
        });
        try {
          // Unit check of resolveSystemLocale priority & fallback rules
          expect(
            resolveSystemLocale(const [Locale('es', 'MX')]),
            equals(const Locale('es')),
          );
          expect(
            resolveSystemLocale(const [Locale('ar', 'SA')]),
            equals(const Locale('ar')),
          );
          expect(
            resolveSystemLocale([
              Locale.fromSubtags(
                languageCode: 'zh',
                scriptCode: 'Hans',
                countryCode: 'CN',
              ),
            ]),
            equals(const Locale('zh')),
          );
          expect(
            resolveSystemLocale(const [Locale('ru', 'RU')]),
            equals(const Locale('ru')),
          );
          expect(
            resolveSystemLocale(const [Locale('hi', 'IN')]),
            equals(const Locale('hi')),
          );
          expect(
            resolveSystemLocale(const [Locale('fr', 'FR'), Locale('hi', 'IN')]),
            equals(const Locale('hi')),
          );
          expect(
            resolveSystemLocale(const [Locale('de', 'DE'), Locale('ja', 'JP')]),
            equals(const Locale('en')),
          );

          final announcements = <Map<dynamic, dynamic>>[];
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockDecodedMessageHandler<dynamic>(
                SystemChannels.accessibility,
                (dynamic message) async {
                  if (message is Map && message['type'] == 'announce') {
                    final data = message['data'];
                    if (data is Map) {
                      announcements.add(data);
                    }
                  }
                  return null;
                },
              );

          final prefs = InMemoryPreferencesBackend();
          final persistence = AppPersistenceService(
            prefs: prefs,
            forceWebMode: false,
          );
          AppPersistenceService.debugSetInstance(persistence);

          // First start: no saved language preference -> AppLanguagePreference.system
          // Platform system preferences set to Arabic (ar-EG)
          tester.platformDispatcher.localesTestValue = const [
            Locale('ar', 'EG'),
          ];
          final session = S3NomiSession(config: mockServer.config());
          addTearDown(session.dispose);
          await persistence.restoreIntoSession(session);
          expect(
            session.getLanguagePreference(),
            equals(AppLanguagePreference.system),
          );

          tester.view.physicalSize = const Size(375, 840);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          // Launch S3nomiApp without explicit locale override (first-start behavior)
          await tester.pumpWidget(S3nomiApp(session: session));
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 120));
          });
          await tester.pumpAndSettleAsync();

          final arL10n = lookupAppLocalizations(const Locale('ar'));
          expect(find.text(arL10n.connectionHeaderTitle), findsOneWidget);
          final connCtx = tester.element(find.byType(ConnectionView));
          expect(Directionality.of(connCtx), equals(TextDirection.rtl));

          // Changing OS system locale while AppLanguagePreference.system is active updates live!
          tester.platformDispatcher.localesTestValue = const [
            Locale('zh', 'CN'),
          ];
          await tester.pumpAndSettleAsync();
          final zhL10n = lookupAppLocalizations(const Locale('zh'));
          expect(find.text(zhL10n.connectionHeaderTitle), findsOneWidget);
          expect(
            Directionality.of(tester.element(find.byType(ConnectionView))),
            equals(TextDirection.ltr),
          );

          // Verify SettingsView language selector switches & persists all languages + emits RTL/LTR announcements
          await tester.tap(find.byKey(AppKeys.openSettingsButton));
          await tester.pumpAndSettleAsync();

          for (final (pref, key, expectedCode, expectedDirIndex) in const [
            (AppLanguagePreference.ar, AppKeys.languagePrefAr, 'ar', 0),
            (AppLanguagePreference.ru, AppKeys.languagePrefRu, 'ru', 1),
            (AppLanguagePreference.hi, AppKeys.languagePrefHi, 'hi', 1),
            (AppLanguagePreference.es, AppKeys.languagePrefEs, 'es', 1),
            (AppLanguagePreference.zh, AppKeys.languagePrefZh, 'zh', 1),
            (AppLanguagePreference.en, AppKeys.languagePrefEn, 'en', 1),
          ]) {
            announcements.clear();
            final tileFinder = find.byKey(key);
            await tester.ensureVisible(tileFinder);
            await tester.tap(tileFinder);
            await tester.pumpAndSettleAsync();

            expect(session.getLanguagePreference(), equals(pref));
            expect(
              prefs.debugEntries[AppPersistenceService.prefKeyLanguage],
              equals(pref.name),
            );
            final targetL10n = lookupAppLocalizations(Locale(expectedCode));
            expect(
              find.text(targetL10n.settingsAndAppearanceTitle),
              findsOneWidget,
            );
            expect(announcements, isNotEmpty);
            // In Flutter StandardMessageCodec for SystemChannels.accessibility,
            // TextDirection.rtl.index == 0 and TextDirection.ltr.index == 1.
            expect(
              announcements.last['textDirection'],
              equals(expectedDirIndex),
              reason: 'Announcement direction mismatch for $expectedCode',
            );
          }

          // Close settings sheet cleanly before pumping standalone shell/2.0x matrix
          final closeBtn = find.byKey(AppKeys.closeSettingsButton);
          await tester.ensureVisible(closeBtn);
          await tester.tap(closeBtn);
          await tester.pumpAndSettleAsync();

          // Verify 375dp at 2.0x text scale + explicit SemanticsNode LocaleStringAttribute
          // across all 6 languages and all 3 shells (Material, Cupertino, Fluent)!
          for (final locale in s3nomiSupportedLocales) {
            final l10n = lookupAppLocalizations(locale);
            for (final shell in const [
              AppDesignSystem.material,
              AppDesignSystem.cupertino,
              AppDesignSystem.fluent,
            ]) {
              session.setDesignSystem(system: shell);
              await tester.pumpWidget(
                MediaQuery(
                  data: const MediaQueryData(
                    size: Size(375, 840),
                    textScaler: TextScaler.linear(2.0),
                  ),
                  child: S3nomiApp(
                    key: ValueKey('shell_${shell.name}_${locale.languageCode}'),
                    session: session,
                    locale: locale,
                  ),
                ),
              );
              await tester.runAsync(() async {
                await Future<void>.delayed(const Duration(milliseconds: 80));
              });
              await tester.pumpAndSettleAsync();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'Zero overflow at 375dp 2.0x for ${locale.languageCode} on ${shell.name}',
              );
              expect(find.text(l10n.connectionHeaderTitle), findsOneWidget);
              expect(find.byKey(AppKeys.btnConnect), findsNothing);
              await _expandAdvancedManualEntry(tester);
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'Zero overflow after expanding manual entry at 375dp 2.0x for ${locale.languageCode} on ${shell.name}',
              );

              // Inspect root semantics tree and verify explicit LocaleStringAttribute matches locale!
              final rootSem = tester.getSemantics(find.byType(S3nomiApp));
              final localeAttrs = _collectSemanticsLocaleAttributes(rootSem);
              expect(
                localeAttrs,
                isNotEmpty,
                reason:
                    'Expected LocaleStringAttribute nodes for ${locale.languageCode} on ${shell.name}',
              );
              expect(
                localeAttrs.every(
                  (a) => a.locale.languageCode == locale.languageCode,
                ),
                isTrue,
                reason:
                    'Every screen-reader LocaleStringAttribute on ${shell.name} (${locale.languageCode}) must match ${locale.languageCode}',
              );

              // Also verify explicit Semantics(attributedLabel: ...) on Connect button carries LocaleStringAttribute!
              final connectSemData = tester
                  .getSemantics(find.byKey(AppKeys.btnConnect))
                  .getSemanticsData();
              final connectLocaleAttrs = connectSemData
                  .attributedLabel
                  .attributes
                  .whereType<LocaleStringAttribute>()
                  .toList();
              expect(
                connectLocaleAttrs,
                isNotEmpty,
                reason:
                    'btnConnect Semantics must carry LocaleStringAttribute in ${locale.languageCode}',
              );
              expect(
                connectLocaleAttrs.first.locale.languageCode,
                equals(locale.languageCode),
              );
            }
          }
        } finally {
          semanticsHandle.dispose();
        }
      },
    );
  });
}
