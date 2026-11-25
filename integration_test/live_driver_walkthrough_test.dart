import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'test_helpers/walkthrough_gateway.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';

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
      AppKeys.viewConnection,
      failures,
      'ConnectionView initial screen',
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputEndpoint,
      mockGateway.endpoint,
      failures,
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputTenant,
      'autonomi-enterprise',
      failures,
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputBucket,
      'zero-knowledge-vault',
      failures,
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputAccessKey,
      'AKIA_S3NOMI_LIVE_DRIVER',
      failures,
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputSecretKey,
      'SECRET_S3NOMI_LIVE_DRIVER_KEY_2026',
      failures,
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputPassphrase,
      'Correct-Horse-Battery-Staple!2026#ZK',
      failures,
    );
    await _pause(tester, 200);

    await _tapByKey(tester, AppKeys.btnConnect, failures);
    await _waitForKey(
      tester,
      AppKeys.inputConfirmPassphrase,
      failures,
      'Confirm Master Passphrase input on new vault',
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputConfirmPassphrase,
      'Correct-Horse-Battery-Staple!2026#ZK',
      failures,
    );
    await _pause(tester, 150);
    await _tapByKey(tester, AppKeys.btnConnect, failures);
    await _waitForKey(
      tester,
      AppKeys.viewStorageExplorer,
      failures,
      'StorageExplorerView after connect',
    );
    await _pause(tester, 250);

    await _tapByKey(tester, AppKeys.btnNewFolder, failures);
    await _waitForKey(
      tester,
      AppKeys.inputNewFolderName,
      failures,
      'New Folder dialog input',
    );
    await _enterTextByKey(
      tester,
      AppKeys.inputNewFolderName,
      'customer_docs',
      failures,
    );
    await _tapByKey(tester, AppKeys.btnConfirmCreateFolder, failures);
    await _waitForKey(
      tester,
      AppKeys.folderTile(0),
      failures,
      'Created folder tile_folder_0',
    );

    await _tapByKey(tester, AppKeys.folderTile(0), failures);
    await _waitForKey(
      tester,
      AppKeys.btnNavigateUp,
      failures,
      'Folder breadcrumb up button',
    );
    await _tapByKey(tester, AppKeys.btnNavigateUp, failures);
    await _waitForKey(
      tester,
      AppKeys.folderTile(0),
      failures,
      'Returned to root prefix',
    );

    await _tapByKey(tester, AppKeys.fabUpload, failures);
    await _waitForKey(
      tester,
      AppKeys.btnOpenCustomPayload,
      failures,
      'Upload picker sheet',
    );
    await _tapByKey(tester, AppKeys.btnOpenCustomPayload, failures);
    await _waitForKey(
      tester,
      AppKeys.dialogUpload,
      failures,
      'Cryptographic Payload Studio dialog',
    );

    await _tapByKey(tester, AppKeys.btnSliceChunk, failures);
    await _waitForKey(
      tester,
      AppKeys.textSliceChunkInfo,
      failures,
      'Opaque slice chunk badge',
    );

    await _tapByKey(tester, AppKeys.btnEncrypt, failures);
    await _waitForKey(
      tester,
      AppKeys.entropySuccessBadge,
      failures,
      'ChaCha20-Poly1305 high-entropy compliance badge',
    );

    await _tapByKey(tester, AppKeys.btnSubmitUpload, failures);
    await _waitForKey(
      tester,
      AppKeys.fileTile(0),
      failures,
      'Uploaded encrypted object tile',
    );

    await _tapByKey(tester, AppKeys.btnToggleFastMode, failures);
    await _tapByKey(tester, AppKeys.btnToggleFastMode, failures);
    await _tapByKey(tester, AppKeys.btnRefreshObjects, failures);

    await _tapByKey(tester, AppKeys.fileOptions(0), failures);
    await _waitForKey(
      tester,
      AppKeys.menuItemInspectFile,
      failures,
      'Object context menu inspect item',
    );
    await _tapByKey(tester, AppKeys.menuItemInspectFile, failures);
    await _waitForKey(
      tester,
      AppKeys.viewDurabilityInspector,
      failures,
      'DurabilityInspectorView',
    );
    await _expectKey(
      tester,
      AppKeys.textCoordDatamap,
      failures,
      'Autonomi DataMap coordinate card',
    );
    await _tapByKey(tester, AppKeys.btnBackDurability, failures);
    await _waitForKey(
      tester,
      AppKeys.viewStorageExplorer,
      failures,
      'StorageExplorerView after durability inspection',
    );

    await _tapByKey(tester, AppKeys.fileOptions(0), failures);
    await _waitForKey(
      tester,
      AppKeys.menuItemPreviewFile,
      failures,
      'Object context menu preview item',
    );
    await _tapByKey(tester, AppKeys.menuItemPreviewFile, failures);
    await _waitForKey(
      tester,
      AppKeys.drmDumbCanvas,
      failures,
      'DRM Secure Preview canvas',
    );
    await _tapByKey(tester, AppKeys.btnDrmBack, failures);
    await _waitForKey(
      tester,
      AppKeys.viewStorageExplorer,
      failures,
      'StorageExplorerView after DRM preview',
    );

    await _tapByKey(tester, AppKeys.navCodeVault, failures);
    await _waitForKey(
      tester,
      AppKeys.drmDumbCanvas,
      failures,
      'DRM Code Vault canvas',
    );
    await _scrollByKey(
      tester,
      AppKeys.drmDumbCanvas,
      const Offset(0, -180),
    );
    await _scrollByKey(
      tester,
      AppKeys.drmDumbCanvas,
      const Offset(0, 180),
    );

    await _tapByKey(tester, AppKeys.openSettingsButton, failures);
    await _waitForKey(
      tester,
      AppKeys.themeModeDark,
      failures,
      'Settings drawer theme controls',
    );
    await _tapByKey(tester, AppKeys.themeModeDark, failures);
    await _tapByKey(tester, AppKeys.colorPreset('forestEmerald'), failures);
    await _tapByKey(tester, AppKeys.colorPreset('oceanBlue'), failures);

    await _tapByKey(tester, AppKeys.designSystemCupertino, failures);
    await _waitForKey(
      tester,
      AppKeys.cupertinoShell,
      failures,
      'CupertinoShell active',
    );
    await _tapByKey(tester, AppKeys.navExplorer, failures);

    await _tapByKey(tester, AppKeys.openSettingsButton, failures);
    await _waitForKey(
      tester,
      AppKeys.designSystemFluent,
      failures,
      'Cupertino Settings drawer',
    );
    await _tapByKey(tester, AppKeys.designSystemFluent, failures);
    await _waitForKey(
      tester,
      AppKeys.fluentShell,
      failures,
      'FluentShell active',
    );
    await _tapByKey(tester, AppKeys.navExplorer, failures);

    await _tapByKey(tester, AppKeys.openSettingsButton, failures);
    await _waitForKey(
      tester,
      AppKeys.designSystemMaterial,
      failures,
      'Fluent Settings drawer',
    );
    await _tapByKey(tester, AppKeys.themeModeLight, failures);
    await _tapByKey(tester, AppKeys.designSystemMaterial, failures);
    await _waitForKey(
      tester,
      AppKeys.materialShell,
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
