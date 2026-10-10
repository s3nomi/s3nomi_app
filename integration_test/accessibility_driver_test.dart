import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/models/app_state.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() async {
    await RustLib.init();
  });

  group('Accessibility & WCAG Compliance Driver Tests', () {
    late S3NomiSession session;

    setUp(() {
      session = S3NomiSession(config: ConnectionConfig.defaultConfig());
    });

    testWidgets('1. Semantics Tree: ConnectionView headers, inputs, and touch targets >= 48dp', (tester) async {
      final handle = tester.ensureSemantics();
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final theme = ThemeColors.buildMaterialTheme(
        getPresetDetails(preset: AppColorPreset.oceanBlue),
        Brightness.light,
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Scaffold(
            body: ConnectionView(
              session: session,
              onConnected: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Verify endpoint input has accessible label and is a text field
      final endpointSemantics = tester.getSemantics(find.byKey(const Key('input_endpoint')));
      expect(endpointSemantics.label, contains('S3nomi Gateway Endpoint URL'));
      expect(endpointSemantics.getSemanticsData().flagsCollection.isTextField, isTrue);

      // Verify tenant input
      final tenantSemantics = tester.getSemantics(find.byKey(const Key('input_tenant')));
      expect(tenantSemantics.label, contains('Tenant identifier input'));
      expect(tenantSemantics.getSemanticsData().flagsCollection.isTextField, isTrue);

      // Verify passphrase input is marked obscured and is a text field
      final passSemantics = tester.getSemantics(find.byKey(const Key('input_passphrase')));
      expect(passSemantics.label, contains('Client-Side Master Passphrase'));
      expect(passSemantics.getSemanticsData().flagsCollection.isObscured, isTrue);

      // Verify autofill button has minimum accessible size (>= 48dp)
      final autofillSemantics = tester.getSemantics(find.byKey(const Key('btn_autofill')));
      expect(autofillSemantics.label, contains('Autofill test credentials'));
      expect(autofillSemantics.getSemanticsData().flagsCollection.isButton, isTrue);
      final autofillSize = tester.getSize(find.byKey(const Key('btn_autofill')));
      expect(autofillSize.height, greaterThanOrEqualTo(48.0));

      // Verify connect button has minimum accessible size (>= 48dp)
      final connectSemantics = tester.getSemantics(find.byKey(const Key('btn_connect')));
      expect(connectSemantics.label, contains('Connect to S3nomi Gateway'));
      expect(connectSemantics.getSemanticsData().flagsCollection.isButton, isTrue);
      final connectSize = tester.getSize(find.byKey(const Key('btn_connect')));
      expect(connectSize.height, greaterThanOrEqualTo(48.0));

      handle.dispose();
    });

    testWidgets('2. Semantics Tree: BucketExplorerView quota and actions', (tester) async {
      final handle = tester.ensureSemantics();
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      session.addObject(
        item: ObjectMetadata(
          key: 'payroll_records.enc',
          sizeBytes: BigInt.from(1024 * 1024),
          lastModifiedEpochMs: 1775800000000,
          dataMap: 'autonomi://datamap/abc123hash',
          batchOffset: BigInt.from(512),
          fileLength: BigInt.from(1024 * 1024),
        ),
      );

      final theme = ThemeColors.buildMaterialTheme(
        getPresetDetails(preset: AppColorPreset.oceanBlue),
        Brightness.light,
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: theme,
          home: Scaffold(
            body: BucketExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final quotaSemantics = tester.getSemantics(find.byKey(const Key('card_storage_quota')));
      expect(quotaSemantics.label.toLowerCase(), contains('tenant storage quota'));

      final newBucketBtn = find.byKey(const Key('btn_new_bucket'));
      expect(tester.getSize(newBucketBtn).height, greaterThanOrEqualTo(48.0));

      final downloadBtn = find.byKey(const Key('btn_download_object_0'));
      expect(tester.getSize(downloadBtn).width, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(downloadBtn).height, greaterThanOrEqualTo(48.0));

      final inspectBtn = find.byKey(const Key('btn_inspect_durability_0'));
      expect(tester.getSize(inspectBtn).width, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(inspectBtn).height, greaterThanOrEqualTo(48.0));

      handle.dispose();
    });

    testWidgets('3. Semantics Tree: DurabilityInspectorView back button and coordinate cards', (tester) async {
      final handle = tester.ensureSemantics();
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final item = ObjectMetadata(
        key: 'medical_record.enc',
        sizeBytes: BigInt.from(2048),
        lastModifiedEpochMs: 1775800000000,
        dataMap: 'autonomi://datamap/med999xyz',
        batchOffset: BigInt.from(128),
        fileLength: BigInt.from(2048),
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: DurabilityInspectorView(
              item: item,
              onBack: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final backBtn = find.byKey(const Key('btn_back_durability'));
      expect(tester.getSize(backBtn).width, greaterThanOrEqualTo(48.0));
      expect(tester.getSize(backBtn).height, greaterThanOrEqualTo(48.0));

      expect(find.byKey(const Key('text_coord_datamap')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_offset')), findsOneWidget);
      expect(find.byKey(const Key('text_coord_length')), findsOneWidget);

      handle.dispose();
    });

    testWidgets('4. Dynamic Scaling (2.0x Text Scale) with Zero Overflows', (tester) async {
      tester.view.physicalSize = const Size(1024, 768);
      tester.view.devicePixelRatio = 1.0;
      tester.platformDispatcher.textScaleFactorTestValue = 2.0;

      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
        tester.platformDispatcher.clearTextScaleFactorTestValue();
      });

      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      // Check no layout overflows on initial view
      expect(tester.takeException(), isNull);
      expect(find.byKey(const Key('view_connection')), findsOneWidget);

      // Autofill and connect under 2.0x text scale
      await tester.ensureVisible(find.byKey(const Key('btn_autofill')));
      await tester.tap(find.byKey(const Key('btn_autofill')));
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.byKey(const Key('btn_connect')));
      await tester.tap(find.byKey(const Key('btn_connect')));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      final offlineBtn = find.byKey(const Key('btn_offline_demo'));
      if (offlineBtn.evaluate().isNotEmpty) {
        await tester.ensureVisible(offlineBtn);
        await tester.tap(offlineBtn);
        await tester.pumpAndSettle();
      }

      // Explorer under 2.0x scale
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Open settings under 2.0x scale
      await tester.tap(find.byKey(const Key('open_settings_button')));
      await tester.pumpAndSettle();
      expect(find.text('Settings & Appearance'), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Close settings
      await tester.tap(find.byKey(const Key('close_settings_button')));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    });
  });
}
