import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'test_helpers/walkthrough_gateway.dart';

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;

  setUpAll(() async {
    await RustLib.init();
  });

  testWidgets('Live Driver End-to-End Walkthrough', (tester) async {
    await binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() async {
      await binding.setSurfaceSize(null);
    });

    final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
    addTearDown(session.dispose);
    await tester.pumpWidget(S3nomiApp(session: session));
    await tester.pumpAndSettle();

    final failures = await runLiveDriverWalkthrough(
      tester: tester,
      session: session,
    );
    expect(failures, isEmpty, reason: failures.join('\n'));
  });
}

Future<List<String>> runLiveDriverWalkthrough({
  required WidgetTester tester,
  required S3NomiSession session,
}) async {
  final failures = <String>[];
  final mockGateway = await startWalkthroughGateway(session: session);

  try {
    await _pause(tester, 200);

    await _expectKey(
      tester,
      const Key('view_connection'),
      failures,
      'ConnectionView initial screen',
    );
    await _enterTextByKey(
      tester,
      const Key('input_endpoint'),
      mockGateway.endpoint,
      failures,
    );
    await _enterTextByKey(
      tester,
      const Key('input_tenant'),
      'autonomi-enterprise',
      failures,
    );
    await _enterTextByKey(
      tester,
      const Key('input_bucket'),
      'zero-knowledge-vault',
      failures,
    );
    await _enterTextByKey(
      tester,
      const Key('input_access_key'),
      'AKIA_S3NOMI_LIVE_DRIVER',
      failures,
    );
    await _enterTextByKey(
      tester,
      const Key('input_secret_key'),
      'SECRET_S3NOMI_LIVE_DRIVER_KEY_2026',
      failures,
    );
    await _enterTextByKey(
      tester,
      const Key('input_passphrase'),
      'Correct-Horse-Battery-Staple!2026#ZK',
      failures,
    );
    await _pause(tester, 200);

    await _tapByKey(tester, const Key('btn_connect'), failures);
    await _waitForKey(
      tester,
      const Key('input_confirm_passphrase'),
      failures,
      'Confirm Master Passphrase input on new vault',
    );
    await _enterTextByKey(
      tester,
      const Key('input_confirm_passphrase'),
      'Correct-Horse-Battery-Staple!2026#ZK',
      failures,
    );
    await _pause(tester, 150);
    await _tapByKey(tester, const Key('btn_connect'), failures);
    await _waitForKey(
      tester,
      const Key('view_storage_explorer'),
      failures,
      'StorageExplorerView after connect',
    );
    await _pause(tester, 250);

    await _tapByKey(tester, const Key('btn_new_folder'), failures);
    await _waitForKey(
      tester,
      const Key('input_new_folder_name'),
      failures,
      'New Folder dialog input',
    );
    await _enterTextByKey(
      tester,
      const Key('input_new_folder_name'),
      'customer_docs',
      failures,
    );
    await _tapByKey(tester, const Key('btn_confirm_create_folder'), failures);
    await _waitForKey(
      tester,
      const Key('tile_folder_0'),
      failures,
      'Created folder tile_folder_0',
    );

    await _tapByKey(tester, const Key('tile_folder_0'), failures);
    await _waitForKey(
      tester,
      const Key('btn_navigate_up'),
      failures,
      'Folder breadcrumb up button',
    );
    await _tapByKey(tester, const Key('btn_navigate_up'), failures);
    await _waitForKey(
      tester,
      const Key('tile_folder_0'),
      failures,
      'Returned to root prefix',
    );

    await _tapByKey(tester, const Key('fab_upload'), failures);
    await _waitForKey(
      tester,
      const Key('btn_open_custom_payload'),
      failures,
      'Upload picker sheet',
    );
    await _tapByKey(tester, const Key('btn_open_custom_payload'), failures);
    await _waitForKey(
      tester,
      const Key('dialog_upload'),
      failures,
      'Cryptographic Payload Studio dialog',
    );

    await _tapByKey(tester, const Key('btn_slice_chunk'), failures);
    await _waitForKey(
      tester,
      const Key('text_slice_chunk_info'),
      failures,
      'Opaque slice chunk badge',
    );

    await _tapByKey(tester, const Key('btn_encrypt'), failures);
    await _waitForKey(
      tester,
      const Key('entropy_success_badge'),
      failures,
      'ChaCha20-Poly1305 high-entropy compliance badge',
    );

    await _tapByKey(tester, const Key('btn_submit_upload'), failures);
    await _waitForKey(
      tester,
      const Key('tile_object_0'),
      failures,
      'Uploaded encrypted object tile',
    );

    await _tapByKey(tester, const Key('btn_toggle_fast_mode'), failures);
    await _tapByKey(tester, const Key('btn_toggle_fast_mode'), failures);
    await _tapByKey(tester, const Key('btn_refresh_objects'), failures);

    await _tapByKey(tester, const Key('btn_object_options_0'), failures);
    await _waitForKey(
      tester,
      const Key('menu_item_inspect_file'),
      failures,
      'Object context menu inspect item',
    );
    await _tapByKey(tester, const Key('menu_item_inspect_file'), failures);
    await _waitForKey(
      tester,
      const Key('view_durability_inspector'),
      failures,
      'DurabilityInspectorView',
    );
    await _expectKey(
      tester,
      const Key('text_coord_datamap'),
      failures,
      'Autonomi DataMap coordinate card',
    );
    await _tapByKey(tester, const Key('btn_back_durability'), failures);
    await _waitForKey(
      tester,
      const Key('view_storage_explorer'),
      failures,
      'StorageExplorerView after durability inspection',
    );

    await _tapByKey(tester, const Key('btn_object_options_0'), failures);
    await _waitForKey(
      tester,
      const Key('menu_item_preview_file'),
      failures,
      'Object context menu preview item',
    );
    await _tapByKey(tester, const Key('menu_item_preview_file'), failures);
    await _waitForKey(
      tester,
      const Key('drm_dumb_canvas'),
      failures,
      'DRM Secure Preview canvas',
    );
    await _tapByKey(tester, const Key('btn_drm_back'), failures);
    await _waitForKey(
      tester,
      const Key('view_storage_explorer'),
      failures,
      'StorageExplorerView after DRM preview',
    );

    await _tapByKey(tester, const Key('nav_code_vault'), failures);
    await _waitForKey(
      tester,
      const Key('drm_dumb_canvas'),
      failures,
      'DRM Code Vault canvas',
    );
    await _scrollByKey(
      tester,
      const Key('drm_dumb_canvas'),
      const Offset(0, -180),
    );
    await _scrollByKey(
      tester,
      const Key('drm_dumb_canvas'),
      const Offset(0, 180),
    );

    await _tapByKey(tester, const Key('open_settings_button'), failures);
    await _waitForKey(
      tester,
      const Key('theme_mode_dark'),
      failures,
      'Settings drawer theme controls',
    );
    await _tapByKey(tester, const Key('theme_mode_dark'), failures);
    await _tapByKey(tester, const Key('preset_forestEmerald'), failures);
    await _tapByKey(tester, const Key('preset_oceanBlue'), failures);

    await _tapByKey(tester, const Key('design_system_cupertino'), failures);
    await _waitForKey(
      tester,
      const ValueKey('cupertino_shell'),
      failures,
      'CupertinoShell active',
    );
    await _tapByKey(tester, const Key('nav_explorer'), failures);

    await _tapByKey(tester, const Key('open_settings_button'), failures);
    await _waitForKey(
      tester,
      const Key('design_system_fluent'),
      failures,
      'Cupertino Settings drawer',
    );
    await _tapByKey(tester, const Key('design_system_fluent'), failures);
    await _waitForKey(
      tester,
      const ValueKey('fluent_shell'),
      failures,
      'FluentShell active',
    );
    await _tapByKey(tester, const Key('nav_explorer'), failures);

    await _tapByKey(tester, const Key('open_settings_button'), failures);
    await _waitForKey(
      tester,
      const Key('design_system_material'),
      failures,
      'Fluent Settings drawer',
    );
    await _tapByKey(tester, const Key('theme_mode_light'), failures);
    await _tapByKey(tester, const Key('design_system_material'), failures);
    await _waitForKey(
      tester,
      const ValueKey('material_shell'),
      failures,
      'MaterialShell restored',
    );
  } catch (e, st) {
    failures.add('Live driver walkthrough exception: $e\n$st');
  } finally {
    await mockGateway.stop();
  }

  return failures;
}

Future<void> _pause(WidgetTester tester, int milliseconds) async {
  final steps = (milliseconds / 50).ceil().clamp(1, 40);
  for (int i = 0; i < steps; i++) {
    await Future<void>.delayed(const Duration(milliseconds: 50));
    await tester.pump();
  }
}

Element? _findElementByKey(Key key) {
  Element? found;
  void visit(Element element) {
    if (found != null) return;
    final widget = element.widget;
    if (widget is Offstage && widget.offstage) {
      return;
    }
    if (widget is ExcludeFocus && widget.excluding) {
      return;
    }
    if (widget.key == key) {
      found = element;
      return;
    }
    element.visitChildren(visit);
  }

  WidgetsBinding.instance.rootElement?.visitChildren(visit);
  return found;
}

EditableTextState? _findEditableTextState(Element root) {
  EditableTextState? found;
  void visit(Element element) {
    if (found != null) return;
    if (element is StatefulElement && element.state is EditableTextState) {
      found = element.state as EditableTextState;
      return;
    }
    element.visitChildren(visit);
  }

  visit(root);
  return found;
}

Future<Element?> _waitForKey(
  WidgetTester tester,
  Key key,
  List<String> failures,
  String description, {
  Duration timeout = const Duration(seconds: 20),
}) async {
  final sw = Stopwatch()..start();
  while (sw.elapsed < timeout) {
    await tester.pump();
    final el = _findElementByKey(key);
    if (el != null) {
      return el;
    }
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  failures.add('Timed out waiting for $description ($key)');
  return null;
}

Future<void> _expectKey(
  WidgetTester tester,
  Key key,
  List<String> failures,
  String description,
) async {
  await _waitForKey(tester, key, failures, description);
}

Future<void> _tapByKey(
  WidgetTester tester,
  Key key,
  List<String> failures,
) async {
  final el = await _waitForKey(tester, key, failures, 'tap target $key');
  if (el == null) return;

  try {
    Scrollable.ensureVisible(
      el,
      duration: Duration.zero,
      alignment: 0.5,
    );
  } catch (_) {}
  await _pause(tester, 50);

  final refreshed = _findElementByKey(key) ?? el;
  final renderObj = refreshed.renderObject;
  if (renderObj is! RenderBox || !renderObj.hasSize) {
    failures.add('RenderBox not ready for $key');
    return;
  }

  final Offset center =
      renderObj.localToGlobal(renderObj.size.center(Offset.zero));
  await tester.tapAt(center);
  await _pause(tester, 100);
}

Future<void> _enterTextByKey(
  WidgetTester tester,
  Key key,
  String text,
  List<String> failures,
) async {
  final el = await _waitForKey(tester, key, failures, 'text input $key');
  if (el == null) return;

  try {
    Scrollable.ensureVisible(
      el,
      duration: Duration.zero,
      alignment: 0.5,
    );
  } catch (_) {}
  await _pause(tester, 50);

  final refreshed = _findElementByKey(key) ?? el;
  final editableState = _findEditableTextState(refreshed);
  if (editableState == null) {
    failures.add('No EditableText found inside $key');
    return;
  }

  final value = TextEditingValue(
    text: text,
    selection: TextSelection.collapsed(offset: text.length),
  );
  editableState.widget.controller.value = value;
  editableState.widget.onChanged?.call(text);
  await _pause(tester, 50);
}

Future<void> _scrollByKey(
  WidgetTester tester,
  Key key,
  Offset delta,
) async {
  final el = _findElementByKey(key);
  if (el == null) return;
  final renderObj = el.renderObject;
  if (renderObj is! RenderBox || !renderObj.hasSize) return;

  final Offset center =
      renderObj.localToGlobal(renderObj.size.center(Offset.zero));
  await tester.timedDragFrom(
    center,
    delta,
    const Duration(milliseconds: 120),
  );
  await _pause(tester, 50);
}
