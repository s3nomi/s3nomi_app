import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';

import '../test/test_helpers/s3nomi_fixture.dart';
import '../test/test_helpers/test_rust_lib.dart';

List<String> _discoverDevnetQuicSeeds(String runDirPath) {
  final seeds = <String>[];
  void addSeed(String value) {
    final trimmed = value.trim();
    if (trimmed.isNotEmpty && !seeds.contains(trimmed)) {
      seeds.add(trimmed);
    }
  }

  final logFile = File('$runDirPath/server.log');
  if (logFile.existsSync()) {
    final text = logFile.readAsStringSync();
    for (final m in RegExp(
      r'/ip4/127\.0\.0\.1/udp/\d+/quic(?:-v1)?(?:/p2p/[A-Za-z0-9]+)?',
    ).allMatches(text)) {
      addSeed(m.group(0)!);
    }
    for (final m in RegExp(r'Quic\(127\.0\.0\.1:(\d+)\)').allMatches(text)) {
      addSeed('/ip4/127.0.0.1/udp/${m.group(1)!}/quic');
    }
  }
  return seeds;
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
  Key key, {
  Duration timeout = const Duration(seconds: 25),
}) async {
  final deadline = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(deadline)) {
    await tester.pump(const Duration(milliseconds: 50));
    final el = _findElementByKey(key);
    if (el != null) {
      return el;
    }
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  return null;
}

Future<void> _waitForKeyGone(
  WidgetTester tester,
  Key key, {
  Duration timeout = const Duration(seconds: 20),
}) async {
  final deadline = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(deadline)) {
    await tester.pump(const Duration(milliseconds: 50));
    if (_findElementByKey(key) == null) {
      return;
    }
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  fail('Timed out waiting for widget $key to disappear');
}

Future<Element> _expectAndWaitForKey(
  WidgetTester tester,
  Key key, {
  required String description,
  Duration timeout = const Duration(seconds: 25),
}) async {
  final el = await _waitForKey(tester, key, timeout: timeout);
  if (el == null) {
    fail('Timed out waiting for $description ($key)');
  }
  return el;
}

Future<void> _tapByKey(
  WidgetTester tester,
  Key key, {
  Duration timeout = const Duration(seconds: 25),
}) async {
  final el = await _expectAndWaitForKey(
    tester,
    key,
    description: 'tap target $key',
    timeout: timeout,
  );
  try {
    Scrollable.ensureVisible(el, duration: Duration.zero, alignment: 0.5);
  } catch (_) {}
  await tester.pump(const Duration(milliseconds: 50));
  final refreshed = _findElementByKey(key) ?? el;
  final renderObj = refreshed.renderObject;
  if (renderObj is! RenderBox || !renderObj.hasSize) {
    fail('RenderBox not ready for $key');
  }
  await tester.tapAt(
    renderObj.localToGlobal(renderObj.size.center(Offset.zero)),
  );
  await tester.pump(const Duration(milliseconds: 150));
}

Future<void> _enterTextByKey(
  WidgetTester tester,
  Key key,
  String text, {
  Duration timeout = const Duration(seconds: 25),
}) async {
  final el = await _expectAndWaitForKey(
    tester,
    key,
    description: 'text input $key',
    timeout: timeout,
  );
  try {
    Scrollable.ensureVisible(el, duration: Duration.zero, alignment: 0.5);
  } catch (_) {}
  await tester.pump(const Duration(milliseconds: 50));
  final refreshed = _findElementByKey(key) ?? el;
  final editableState = _findEditableTextState(refreshed);
  if (editableState == null) {
    fail('No EditableText found inside $key');
  }
  editableState.widget.controller.value = TextEditingValue(
    text: text,
    selection: TextSelection.collapsed(offset: text.length),
  );
  editableState.widget.onChanged?.call(text);
  await tester.pump(const Duration(milliseconds: 50));
}

Future<void> _adminTakedownShare({
  required String endpoint,
  required String adminToken,
  required String shareId,
  required String tenantId,
  required String bucket,
}) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
  try {
    final req = await client.postUrl(
      Uri.parse('$endpoint/_s3nomi/admin/shares/$shareId/takedown'),
    );
    req.headers.set('authorization', 'Bearer $adminToken');
    req.headers.set('content-type', 'application/json');
    req.write(
      jsonEncode(<String, dynamic>{
        'reason': 'dmca',
        'notice_ref': 'DMCA-UI-WALKTHROUGH-1',
        'tenant_id': tenantId,
        'bucket': bucket,
      }),
    );
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();
    expect(
      resp.statusCode,
      equals(200),
      reason: 'Admin share takedown failed (${resp.statusCode}): $body',
    );
  } finally {
    client.close(force: true);
  }
}

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;
  final liveSkip = S3nomiTestFixture.liveDaemonSkipReason;

  group('Real-daemon UI walkthrough across kit import, explorer, notice ack, and lock', () {
    S3nomiTestFixture? fixture;
    Directory? tempDir;
    late Directory downloadsDir;

    setUpAll(() async {
      if (liveSkip != null) return;
      await initTestRustLib();
      final activeTempDir = await Directory.systemTemp.createTemp(
        's3nomi_ui_walk_',
      );
      tempDir = activeTempDir;
      downloadsDir = Directory('${activeTempDir.path}/downloads')
        ..createSync(recursive: true);
      if (!Platform.isWindows) {
        await Process.run('chmod', <String>[
          '700',
          activeTempDir.path,
          downloadsDir.path,
        ]);
      }
      final port = await S3nomiTestFixture.findAvailablePort();
      final activeFixture = S3nomiTestFixture(
        port: port,
        tenant: 'ui-walk-tenant',
        bucket: 'ui-walk-bucket',
      );
      fixture = activeFixture;
      await activeFixture.start();
    });

    tearDownAll(() async {
      if (liveSkip != null) return;
      try {
        await fixture?.stop();
      } finally {
        final dir = tempDir;
        if (dir != null && dir.existsSync()) {
          dir.deleteSync(recursive: true);
        }
      }
    });

    testWidgets(
      'imports a real recovery kit, uploads and shares via UI, downloads plaintext, acknowledges takedown notice, and locks/unlocks sealed profile',
      (WidgetTester tester) async {
        final activeFixture = fixture!;
        final activeTempDir = tempDir!;
        await binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() async {
          await binding.setSurfaceSize(null);
        });

        final creds = activeFixture.credentials;
        final devnetSeeds = _discoverDevnetQuicSeeds(activeFixture.runDir.path);
        final profilePath = '${activeTempDir.path}/ui_walk.s3nomi-profile.v3';
        const localPassphrase = 'Ui-Walkthrough-Local-Unlock!2026';

        // Isolate persistence and sealed profile path away from the host $HOME.
        final previousProfileOverride =
            AppPersistenceService.debugCustomSealedProfilePathOverride;
        AppPersistenceService.debugCustomSealedProfilePathOverride =
            profilePath;
        AppPersistenceService.debugSetInstance(
          AppPersistenceService(prefs: InMemoryPreferencesBackend()),
        );
        addTearDown(() {
          AppPersistenceService.debugCustomSealedProfilePathOverride =
              previousProfileOverride;
          AppPersistenceService.debugSetInstance(null);
        });

        // Mint a real keyless Complete Recovery Kit for the live fixture tenant.
        final seedSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: creds.endpoint,
            tenant: creds.tenant,
            bucket: creds.bucket,
            accessKey: creds.accessKey,
            secretKey: creds.secretKey,
            passphrase: '',
          ),
        );
        late final String setupToken;
        try {
          seedSession.setDownloadsDirOverride(path: downloadsDir.path);
          if (devnetSeeds.isNotEmpty) {
            seedSession.setCustomOobBootstrapSeeds(seeds: devnetSeeds);
          }
          final rng = Random.secure();
          final vkBytes = Uint8List.fromList(
            List<int>.generate(32, (_) => rng.nextInt(256)),
          );
          late final String vkB64;
          try {
            vkB64 = base64UrlEncode(vkBytes).replaceAll('=', '');
          } finally {
            vkBytes.fillRange(0, vkBytes.length, 0);
          }
          final seedKitBytes = Uint8List.fromList(
            utf8.encode(
              jsonEncode(<String, dynamic>{
                'v': 1,
                'm': 'claim',
                'ep': creds.endpoint,
                'tid': creds.tenant,
                'bkt': creds.bucket,
                'ak': creds.accessKey,
                'sk': creds.secretKey,
                'vk': vkB64,
                'pm': 'siv',
              }),
            ),
          );
          try {
            await seedSession.importKitOrTokenFromBytes(
              kitBytes: seedKitBytes,
              posture: VaultUnlockPosture.ephemeralRamOnly,
            );
          } finally {
            seedKitBytes.fillRange(0, seedKitBytes.length, 0);
          }
          final bundle = seedSession.exportCompleteRecoveryKitBundle();
          setupToken = bundle.setupToken;
          seedSession.confirmRecoveryKitBackupSaved();
          await seedSession.probeBucketVaultStatus();
          await seedSession.initializeBucketVaultCanary();
        } finally {
          seedSession.dispose();
        }

        final appSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(appSession.dispose);
        appSession.setDownloadsDirOverride(path: downloadsDir.path);
        if (devnetSeeds.isNotEmpty) {
          appSession.setCustomOobBootstrapSeeds(seeds: devnetSeeds);
        }

        // Intercept Clipboard channel so pasting the setup token works deterministically
        // on headless Linux runners and proves clipboard scrubbing after import.
        var mockClipboard = setupToken;
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          MethodCall call,
        ) async {
          if (call.method == 'Clipboard.getData') {
            return <String, dynamic>{'text': mockClipboard};
          }
          if (call.method == 'Clipboard.setData') {
            final args = call.arguments as Map<Object?, Object?>?;
            mockClipboard = '${args?['text'] ?? ''}';
            return null;
          }
          if (call.method == 'Clipboard.hasStrings') {
            return <String, dynamic>{'value': mockClipboard.isNotEmpty};
          }
          return null;
        });
        addTearDown(() {
          messenger.setMockMethodCallHandler(SystemChannels.platform, null);
        });

        await tester.pumpWidget(S3nomiApp(session: appSession));
        await tester.pump(const Duration(milliseconds: 200));

        await _expectAndWaitForKey(
          tester,
          AppKeys.viewConnection,
          description: 'ConnectionView initial screen',
        );

        await _tapByKey(tester, AppKeys.connectionTabSignIn);
        await _tapByKey(tester, AppKeys.btnOnboardingTabImportKit);
        await _tapByKey(tester, AppKeys.btnPasteSetupTokenAndScrubClipboard);

        final scrubDeadline = DateTime.now().add(const Duration(seconds: 10));
        while (mockClipboard.isNotEmpty &&
            DateTime.now().isBefore(scrubDeadline)) {
          await tester.pump(const Duration(milliseconds: 50));
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        expect(mockClipboard, isEmpty);

        // Seal the imported vault through the initial profile seal UI prompt.
        await _expectAndWaitForKey(
          tester,
          AppKeys.bannerInitialProfileSealPrompt,
          description: 'Initial sealed local profile prompt',
        );
        await _enterTextByKey(
          tester,
          AppKeys.inputInitialProfileSealPassphrase,
          localPassphrase,
        );
        await _tapByKey(tester, AppKeys.btnConfirmInitialProfileSeal);

        await _expectAndWaitForKey(
          tester,
          AppKeys.viewStorageExplorer,
          description: 'StorageExplorerView after kit import and profile seal',
          timeout: const Duration(seconds: 30),
        );
        expect(File(profilePath).existsSync(), isTrue);

        // Drive upload strictly through BucketExplorerView -> UploadDialog UI.
        const objectFileName = 'hello-tri-system.txt';
        final payloadBytes = utf8.encode('Real daemon walkthrough payload!');
        final sourceFile = File('${activeTempDir.path}/$objectFileName')
          ..writeAsBytesSync(payloadBytes);

        await _tapByKey(tester, AppKeys.fabUpload);
        await _tapByKey(tester, AppKeys.btnOpenCustomPayload);
        await _expectAndWaitForKey(
          tester,
          AppKeys.dialogUpload,
          description: 'Cryptographic Payload Studio dialog',
        );
        await _enterTextByKey(
          tester,
          AppKeys.inputLocalFilePath,
          sourceFile.path,
        );
        await _tapByKey(tester, AppKeys.btnLoadLocalFile);
        await _expectAndWaitForKey(
          tester,
          AppKeys.btnClearExternalPayload,
          description: 'External local file loaded badge/clear action',
        );
        await _enterTextByKey(tester, AppKeys.inputObjectName, objectFileName);
        await _tapByKey(tester, AppKeys.btnEncrypt);
        await _expectAndWaitForKey(
          tester,
          AppKeys.entropySuccessBadge,
          description: 'High-entropy compliance badge after encryption',
        );
        await _tapByKey(tester, AppKeys.switchAllowLinkSharing);
        await _tapByKey(tester, AppKeys.btnSubmitUpload);
        await _waitForKeyGone(tester, AppKeys.dialogUpload);
        await _expectAndWaitForKey(
          tester,
          AppKeys.fileTile(0),
          description: 'Uploaded object tile rendered in explorer',
          timeout: const Duration(seconds: 30),
        );

        // Drive share-link creation strictly through explorer ShareObjectDialog UI.
        await _tapByKey(tester, AppKeys.fileOptions(0));
        await _tapByKey(tester, AppKeys.menuItemShareFile);
        await _expectAndWaitForKey(
          tester,
          AppKeys.dialogShareLink,
          description: 'ShareObjectDialog opened from explorer menu',
        );
        await _tapByKey(tester, AppKeys.btnCreateShareLink);
        final shareUrlEl = await _expectAndWaitForKey(
          tester,
          AppKeys.textCreatedShareUrl,
          description: 'Minted share URL displayed in dialog',
          timeout: const Duration(seconds: 25),
        );
        final shareUrlWidget = shareUrlEl.widget as SelectableText;
        final shareUrl = shareUrlWidget.data ?? '';
        expect(shareUrl, contains('/s/sh_'));
        expect(shareUrl, contains('#'));
        final shareId = Uri.parse(shareUrl).pathSegments.last;
        expect(shareId, startsWith('sh_'));
        await _tapByKey(tester, AppKeys.btnCloseShareDialog);
        await _waitForKeyGone(tester, AppKeys.dialogShareLink);

        // Drive object download strictly through explorer menu and verify plaintext bytes.
        await _tapByKey(tester, AppKeys.fileOptions(0));
        await _tapByKey(tester, AppKeys.menuItemDownloadFile);
        final downloadTarget = File('${downloadsDir.path}/$objectFileName');
        final dlDeadline = DateTime.now().add(const Duration(seconds: 30));
        while (!downloadTarget.existsSync() &&
            DateTime.now().isBefore(dlDeadline)) {
          await tester.pump(const Duration(milliseconds: 100));
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(downloadTarget.existsSync(), isTrue);
        expect(downloadTarget.readAsBytesSync(), equals(payloadBytes));

        // Trigger a real takedown so the gateway emits x-s3nomi-pending-notices.
        await _adminTakedownShare(
          endpoint: creds.endpoint,
          adminToken: activeFixture.adminToken,
          shareId: shareId,
          tenantId: creds.tenant,
          bucket: creds.bucket,
        );

        // Refresh strictly through UI button and require banner + dialog ack controls.
        expect(find.byKey(AppKeys.btnRefreshObjects), findsOneWidget);
        await _tapByKey(tester, AppKeys.btnRefreshObjects);
        await _expectAndWaitForKey(
          tester,
          AppKeys.bannerPendingAccountNotices,
          description: 'ExplorerPendingNoticesBanner after takedown refresh',
          timeout: const Duration(seconds: 25),
        );
        expect(find.byKey(AppKeys.btnOpenAccountNoticesDialog), findsOneWidget);
        await _tapByKey(tester, AppKeys.btnOpenAccountNoticesDialog);
        await _expectAndWaitForKey(
          tester,
          AppKeys.dialogAccountNotices,
          description: 'Account notices dialog',
        );
        expect(find.byKey(AppKeys.btnAcknowledgeAccountNotice), findsOneWidget);
        await _tapByKey(tester, AppKeys.btnAcknowledgeAccountNotice);
        await _waitForKeyGone(tester, AppKeys.btnAcknowledgeAccountNotice);
        await _tapByKey(tester, AppKeys.btnCloseAccountNoticesDialog);
        await _waitForKeyGone(tester, AppKeys.dialogAccountNotices);
        await _waitForKeyGone(tester, AppKeys.bannerPendingAccountNotices);
        expect(appSession.pendingAccountNoticesCount(), equals(0));

        // Lock vault strictly through UI and unlock back strictly via sealed-profile UI.
        await _tapByKey(tester, AppKeys.navConnection);
        await _expectAndWaitForKey(
          tester,
          AppKeys.btnLockVault,
          description: 'Vault lock button on ConnectionView',
        );
        expect(find.byKey(AppKeys.btnLockVault), findsOneWidget);
        await _tapByKey(tester, AppKeys.btnLockVault);
        await _expectAndWaitForKey(
          tester,
          AppKeys.panelUnlockSavedLocalProfile,
          description: 'Sealed profile unlock panel after vault lock',
        );
        expect(appSession.isGatewaySessionActive(), isFalse);

        expect(find.byKey(AppKeys.inputLocalUnlockPassphrase), findsOneWidget);
        expect(find.byKey(AppKeys.btnUnlockSealedLocalProfile), findsOneWidget);
        await _enterTextByKey(
          tester,
          AppKeys.inputLocalUnlockPassphrase,
          localPassphrase,
        );
        await _tapByKey(tester, AppKeys.btnUnlockSealedLocalProfile);

        await _expectAndWaitForKey(
          tester,
          AppKeys.viewStorageExplorer,
          description:
              'StorageExplorerView remounted after sealed profile unlock',
          timeout: const Duration(seconds: 30),
        );
        await _expectAndWaitForKey(
          tester,
          AppKeys.fileTile(0),
          description: 'Uploaded object tile still listed after unlock',
          timeout: const Duration(seconds: 30),
        );
        expect(appSession.isGatewaySessionActive(), isTrue);
      },
    );
  }, skip: liveSkip);
}
