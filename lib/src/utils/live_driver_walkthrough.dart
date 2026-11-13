import 'dart:async';
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import '../rust/api/client.dart';
import 'live_driver_walkthrough_io.dart'
    if (dart.library.js_interop) 'live_driver_walkthrough_web.dart';
export 'live_driver_walkthrough_io.dart'
    if (dart.library.js_interop) 'live_driver_walkthrough_web.dart'
    show registerWebDriverWalkthroughExtension;

class WalkthroughGatewayHandle {
  final String endpoint;
  final Future<void> Function() stop;

  const WalkthroughGatewayHandle({
    required this.endpoint,
    required this.stop,
  });
}

/// Runs an automated, visually paced end-to-end functional walkthrough of the
/// live [S3nomiApp] when launched via `flutter drive` against `lib/main.dart`.
Future<List<String>> runLiveDriverWalkthrough({
  required S3NomiSession session,
  required List<String> bootErrors,
}) async {
  final failures = <String>[...bootErrors];
  final mockGateway = await startWalkthroughGateway(session: session);

  try {
    await _pause(250);

    // 1. ConnectionView: Populate live gateway credentials & master passphrase
    await _expectKey(
      const Key('view_connection'),
      failures,
      'ConnectionView initial screen',
    );
    await _enterTextByKey(
      const Key('input_endpoint'),
      mockGateway.endpoint,
      failures,
    );
    await _pause(120);
    await _enterTextByKey(
      const Key('input_tenant'),
      'autonomi-enterprise',
      failures,
    );
    await _pause(120);
    await _enterTextByKey(
      const Key('input_bucket'),
      'zero-knowledge-vault',
      failures,
    );
    await _pause(120);
    await _enterTextByKey(
      const Key('input_access_key'),
      'AKIA_S3NOMI_LIVE_DRIVER',
      failures,
    );
    await _pause(120);
    await _enterTextByKey(
      const Key('input_secret_key'),
      'SECRET_S3NOMI_LIVE_DRIVER_KEY_2026',
      failures,
    );
    await _pause(120);
    await _enterTextByKey(
      const Key('input_passphrase'),
      'Correct-Horse-Battery-Staple!2026#ZK',
      failures,
    );
    await _pause(300);

    // Tap Connect button
    await _tapByKey(const Key('btn_connect'), failures);
    await _waitForKey(
      const Key('view_storage_explorer'),
      failures,
      'StorageExplorerView after connect',
    );
    await _pause(350);

    // 2. Storage Explorer: Create a folder ('customer_docs') and traverse into/out of it
    await _tapByKey(const Key('btn_new_folder'), failures);
    await _waitForKey(
      const Key('input_new_folder_name'),
      failures,
      'New Folder dialog input',
    );
    await _pause(200);
    await _enterTextByKey(
      const Key('input_new_folder_name'),
      'customer_docs',
      failures,
    );
    await _pause(200);
    await _tapByKey(const Key('btn_confirm_create_folder'), failures);
    await _waitForKey(
      const Key('tile_folder_0'),
      failures,
      'Created folder tile_folder_0',
    );
    await _pause(350);

    // Navigate into customer_docs/ and back up to root
    await _tapByKey(const Key('tile_folder_0'), failures);
    await _waitForKey(
      const Key('btn_navigate_up'),
      failures,
      'Folder breadcrumb up button',
    );
    await _pause(300);
    await _tapByKey(const Key('btn_navigate_up'), failures);
    await _waitForKey(
      const Key('tile_folder_0'),
      failures,
      'Returned to root prefix',
    );
    await _pause(300);

    // 3. Unified Upload FAB -> Cryptographic Payload Studio: Slice, Encrypt (H >= 7.9), Upload
    await _tapByKey(const Key('fab_upload'), failures);
    await _waitForKey(
      const Key('btn_open_custom_payload'),
      failures,
      'Upload picker sheet',
    );
    await _pause(250);
    await _tapByKey(const Key('btn_open_custom_payload'), failures);
    await _waitForKey(
      const Key('dialog_upload'),
      failures,
      'Cryptographic Payload Studio dialog',
    );
    await _pause(300);

    await _tapByKey(const Key('btn_slice_chunk'), failures);
    await _waitForKey(
      const Key('text_slice_chunk_info'),
      failures,
      'Opaque slice chunk badge',
    );
    await _pause(250);

    await _tapByKey(const Key('btn_encrypt'), failures);
    await _waitForKey(
      const Key('entropy_success_badge'),
      failures,
      'ChaCha20-Poly1305 high-entropy compliance badge',
    );
    await _pause(350);

    await _tapByKey(const Key('btn_submit_upload'), failures);
    await _waitForKey(
      const Key('tile_object_0'),
      failures,
      'Uploaded encrypted object tile',
    );
    await _pause(400);

    // 4. Toggle Fast Mode vs Sync Mode and refresh gateway catalog
    await _tapByKey(const Key('btn_toggle_fast_mode'), failures);
    await _pause(250);
    await _tapByKey(const Key('btn_toggle_fast_mode'), failures);
    await _pause(250);
    await _tapByKey(const Key('btn_refresh_objects'), failures);
    await _pause(350);

    // 5. Inspect Autonomi Decentralized Durability Coordinates
    await _tapByKey(const Key('btn_object_options_0'), failures);
    await _waitForKey(
      const Key('menu_item_inspect_file'),
      failures,
      'Object context menu inspect item',
    );
    await _pause(250);
    await _tapByKey(const Key('menu_item_inspect_file'), failures);
    await _waitForKey(
      const Key('view_durability_inspector'),
      failures,
      'DurabilityInspectorView',
    );
    await _expectKey(
      const Key('text_coord_datamap'),
      failures,
      'Autonomi DataMap coordinate card',
    );
    await _pause(500);
    await _tapByKey(const Key('btn_back_durability'), failures);
    await _waitForKey(
      const Key('view_storage_explorer'),
      failures,
      'StorageExplorerView after durability inspection',
    );
    await _pause(300);

    // 6. Preview S3 Object in Pixel-Streaming DRM Code Canvas
    await _tapByKey(const Key('btn_object_options_0'), failures);
    await _waitForKey(
      const Key('menu_item_preview_file'),
      failures,
      'Object context menu preview item',
    );
    await _pause(250);
    await _tapByKey(const Key('menu_item_preview_file'), failures);
    await _waitForKey(
      const Key('drm_dumb_canvas'),
      failures,
      'DRM Secure Preview canvas',
    );
    await _pause(450);
    await _tapByKey(const Key('btn_drm_back'), failures);
    await _waitForKey(
      const Key('view_storage_explorer'),
      failures,
      'StorageExplorerView after DRM preview',
    );
    await _pause(300);

    // 7. Navigate to DRM Code Vault tab, scroll rendered Rust code canvas, and switch files
    await _tapByKey(const Key('nav_code_vault'), failures);
    await _waitForKey(
      const Key('drm_dumb_canvas'),
      failures,
      'DRM Code Vault canvas',
    );
    await _pause(400);
    await _scrollByKey(const Key('drm_dumb_canvas'), const Offset(0, -180));
    await _pause(350);
    await _scrollByKey(const Key('drm_dumb_canvas'), const Offset(0, 180));
    await _pause(300);

    // 8. Open Settings & Appearance Drawer: Showcase Dark Mode, WCAG AAA Themes & Multi-Shells
    await _tapByKey(const Key('open_settings_button'), failures);
    await _waitForKey(
      const Key('theme_mode_dark'),
      failures,
      'Settings drawer theme controls',
    );
    await _pause(300);

    await _tapByKey(const Key('theme_mode_dark'), failures);
    await _pause(350);
    await _tapByKey(const Key('preset_forestEmerald'), failures);
    await _pause(300);
    await _tapByKey(const Key('preset_royalPurple'), failures);
    await _pause(300);
    await _tapByKey(const Key('preset_sunsetAmber'), failures);
    await _pause(300);
    await _tapByKey(const Key('preset_oceanBlue'), failures);
    await _pause(300);

    // Switch live to Cupertino Shell (macOS / iOS)
    await _tapByKey(const Key('design_system_cupertino'), failures);
    await _waitForKey(
      const ValueKey('cupertino_shell'),
      failures,
      'CupertinoShell active',
    );
    await _pause(400);
    await _tapByKey(const Key('nav_explorer'), failures);
    await _pause(400);

    // Open Settings in Cupertino and switch live to Fluent UI Shell (Windows)
    await _tapByKey(const Key('open_settings_button'), failures);
    await _waitForKey(
      const Key('design_system_fluent'),
      failures,
      'Cupertino Settings drawer',
    );
    await _pause(300);
    await _tapByKey(const Key('design_system_fluent'), failures);
    await _waitForKey(
      const ValueKey('fluent_shell'),
      failures,
      'FluentShell active',
    );
    await _pause(400);
    await _tapByKey(const Key('nav_explorer'), failures);
    await _pause(400);

    // Open Settings in Fluent UI, restore Light Mode & Material 3 Shell
    await _tapByKey(const Key('open_settings_button'), failures);
    await _waitForKey(
      const Key('design_system_material'),
      failures,
      'Fluent Settings drawer',
    );
    await _pause(300);
    await _tapByKey(const Key('theme_mode_light'), failures);
    await _pause(250);
    await _tapByKey(const Key('design_system_material'), failures);
    await _waitForKey(
      const ValueKey('material_shell'),
      failures,
      'MaterialShell restored',
    );
    await _pause(350);
  } catch (e, st) {
    failures.add('Live driver walkthrough exception: $e\n$st');
  } finally {
    await mockGateway.stop();
  }

  return failures;
}

int _nextPointerId = 100;

Future<void> _pause(int milliseconds) async {
  WidgetsBinding.instance.scheduleFrame();
  await Future<void>.delayed(Duration(milliseconds: milliseconds));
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
  Key key,
  List<String> failures,
  String description, {
  Duration timeout = const Duration(seconds: 15),
}) async {
  final sw = Stopwatch()..start();
  while (sw.elapsed < timeout) {
    final el = _findElementByKey(key);
    if (el != null) {
      return el;
    }
    WidgetsBinding.instance.scheduleFrame();
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  failures.add('Timed out waiting for $description ($key)');
  return null;
}

Future<void> _expectKey(
  Key key,
  List<String> failures,
  String description,
) async {
  await _waitForKey(key, failures, description);
}

Future<void> _tapByKey(Key key, List<String> failures) async {
  final el = await _waitForKey(key, failures, 'tap target $key');
  if (el == null) return;

  try {
    await Scrollable.ensureVisible(
      el,
      duration: const Duration(milliseconds: 100),
      alignment: 0.5,
    );
  } catch (_) {}
  await _pause(60);

  final renderObj = el.renderObject;
  if (renderObj is! RenderBox || !renderObj.hasSize) {
    failures.add('RenderBox not ready for $key');
    return;
  }

  final Offset center =
      renderObj.localToGlobal(renderObj.size.center(Offset.zero));
  final int pointer = _nextPointerId++;
  GestureBinding.instance.handlePointerEvent(
    PointerDownEvent(pointer: pointer, position: center),
  );
  await _pause(50);
  GestureBinding.instance.handlePointerEvent(
    PointerUpEvent(pointer: pointer, position: center),
  );
  await _pause(120);
}

Future<void> _enterTextByKey(
  Key key,
  String text,
  List<String> failures,
) async {
  final el = await _waitForKey(key, failures, 'text input $key');
  if (el == null) return;

  try {
    await Scrollable.ensureVisible(
      el,
      duration: const Duration(milliseconds: 80),
      alignment: 0.5,
    );
  } catch (_) {}

  final editableState = _findEditableTextState(el);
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
  await _pause(60);
}

Future<void> _scrollByKey(Key key, Offset delta) async {
  final el = _findElementByKey(key);
  if (el == null) return;
  final renderObj = el.renderObject;
  if (renderObj is! RenderBox || !renderObj.hasSize) return;

  final Offset center =
      renderObj.localToGlobal(renderObj.size.center(Offset.zero));
  final int pointer = _nextPointerId++;
  GestureBinding.instance.handlePointerEvent(
    PointerDownEvent(pointer: pointer, position: center),
  );
  await _pause(30);
  for (int i = 1; i <= 4; i++) {
    GestureBinding.instance.handlePointerEvent(
      PointerMoveEvent(
        pointer: pointer,
        position: center + Offset(delta.dx * i / 4.0, delta.dy * i / 4.0),
        delta: Offset(delta.dx / 4.0, delta.dy / 4.0),
      ),
    );
    await _pause(25);
  }
  GestureBinding.instance.handlePointerEvent(
    PointerUpEvent(pointer: pointer, position: center + delta),
  );
}
