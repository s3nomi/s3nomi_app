@Timeout(Duration(minutes: 2))
library;

import 'dart:async' show unawaited;
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math' as math;

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart' show S3nomiApp;
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/folder_upload_coordinator.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/deep_link_bridge.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection/open_shared_link_card.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/durability_inspector_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_dialogs.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';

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

ExplorerTransferHost _makeTransferHost({
  required S3NomiSession Function() getSession,
  String prefix = '',
}) {
  return ExplorerTransferHost(
    getSession: getSession,
    getBucketSwitchGeneration: () => 0,
    getCurrentPrefix: () => prefix,
    setCurrentPrefixRaw: (_) {},
    getSubfolders: () => const <String>[],
    getFastMode: () => true,
    getSyncInProgress: () => false,
    getMaxWorkers: () => 2,
    isMounted: () => true,
    isSameBucketSession: (_, _) => true,
    refreshLocalState: () {},
    loadStateFromRust: ({bool syncGateway = true}) async {},
    syncRemotePrefixIntoSession: (_, _) async {},
    syncAndCollectRemotePrefixObjects:
        (normalizedPrefix, expectedBucket) async {
          final session = getSession();
          return session
              .listObjects(bucket: expectedBucket)
              .where(
                (o) =>
                    o.key.startsWith(normalizedPrefix) && !o.key.endsWith('/'),
              )
              .toList(growable: false);
        },
  );
}

class _ProxyInit {
  final SendPort replyPort;
  final String upstreamHost;
  final int upstreamPort;
  final String? adminDisabledShareId;
  final bool returnHttp451ForShareGet;

  const _ProxyInit({
    required this.replyPort,
    required this.upstreamHost,
    required this.upstreamPort,
    this.adminDisabledShareId,
    this.returnHttp451ForShareGet = false,
  });
}

Future<void> _shareProxyIsolate(_ProxyInit init) async {
  final proxy = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final client = HttpClient();
  final cmdPort = ReceivePort();
  cmdPort.listen((msg) {
    if (msg == 'stop') {
      cmdPort.close();
      client.close(force: true);
      unawaited(proxy.close(force: true));
    }
  });
  init.replyPort.send([proxy.address.address, proxy.port, cmdPort.sendPort]);

  await for (final req in proxy) {
    final path = req.uri.path;
    if (init.returnHttp451ForShareGet &&
        req.method == 'GET' &&
        path.startsWith('/_s3nomi/shares/sh_')) {
      final shareId = path.substring('/_s3nomi/shares/'.length);
      if (init.adminDisabledShareId == null ||
          shareId == init.adminDisabledShareId) {
        req.response
          ..statusCode = 451
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'code': 'ShareLinkDisabledLegal',
              'message': 'Share link unavailable for legal reasons',
            }),
          );
        await req.response.close();
        continue;
      }
    }

    final reqBody = await req.fold<List<int>>(
      <int>[],
      (acc, chunk) => acc..addAll(chunk),
    );
    final upstreamUri = Uri(
      scheme: 'http',
      host: init.upstreamHost,
      port: init.upstreamPort,
      path: req.uri.path,
      query: req.uri.hasQuery ? req.uri.query : null,
    );
    final upReq = await client.openUrl(req.method, upstreamUri);
    upReq.followRedirects = false;
    req.headers.forEach((name, values) {
      if (name.toLowerCase() == 'content-length') {
        return;
      }
      if (name.toLowerCase() == 'host') {
        if (values.isNotEmpty) {
          upReq.headers.set(HttpHeaders.hostHeader, values.first);
        }
        return;
      }
      for (final v in values) {
        upReq.headers.add(name, v);
      }
    });
    if (reqBody.isNotEmpty) {
      upReq.add(reqBody);
    }
    final upResp = await upReq.close();
    final upBody = await upResp.fold<List<int>>(
      <int>[],
      (acc, chunk) => acc..addAll(chunk),
    );

    List<int> outBody = upBody;
    if (init.adminDisabledShareId != null &&
        req.method == 'POST' &&
        path == '/_s3nomi/shares/status') {
      try {
        final decoded = jsonDecode(utf8.decode(upBody));
        final List<dynamic>? items =
            decoded is Map && decoded['results'] is List
            ? decoded['results'] as List<dynamic>
            : null;
        if (items != null) {
          for (final item in items) {
            if (item is Map && item['share_id'] == init.adminDisabledShareId) {
              item['status'] = 'admin_disabled';
              item['reason_code'] = 'dmca';
            }
          }
          outBody = utf8.encode(jsonEncode(decoded));
        }
      } catch (_) {}
    }

    req.response.statusCode = upResp.statusCode;
    upResp.headers.forEach((name, values) {
      if (name.toLowerCase() == 'content-length' ||
          name.toLowerCase() == 'transfer-encoding') {
        return;
      }
      for (final v in values) {
        req.response.headers.add(name, v);
      }
    });
    req.response.add(outBody);
    await req.response.close();
  }
}

class _ShareTestProxy {
  final String endpoint;
  final SendPort _cmdPort;
  final Isolate _isolate;

  _ShareTestProxy._(this.endpoint, this._cmdPort, this._isolate);

  static Future<_ShareTestProxy> start(
    MockS3Server upstream, {
    String? adminDisabledShareId,
    bool returnHttp451ForShareGet = false,
  }) async {
    final rp = ReceivePort();
    final isolate = await Isolate.spawn(
      _shareProxyIsolate,
      _ProxyInit(
        replyPort: rp.sendPort,
        upstreamHost: upstream.host,
        upstreamPort: upstream.port,
        adminDisabledShareId: adminDisabledShareId,
        returnHttp451ForShareGet: returnHttp451ForShareGet,
      ),
    );
    final info = await rp.first as List<dynamic>;
    rp.close();
    return _ShareTestProxy._(
      'http://${info[0]}:${info[1]}',
      info[2] as SendPort,
      isolate,
    );
  }

  void stop() {
    _cmdPort.send('stop');
    _isolate.kill(priority: Isolate.immediate);
  }
}

class _ShareMaterialHarness extends StatelessWidget {
  final Widget child;
  final Locale locale;
  final Brightness brightness;
  final double textScale;

  const _ShareMaterialHarness({
    required this.child,
    this.locale = const Locale('en'),
    this.brightness = Brightness.light,
    this.textScale = 1.0,
  });

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      locale: locale,
      theme: ThemeData(brightness: brightness, useMaterial3: true),
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      home: Builder(
        builder: (homeCtx) => MediaQuery(
          data: MediaQuery.of(homeCtx)
              .copyWith(textScaler: TextScaler.linear(textScale)),
          child: Scaffold(body: child),
        ),
      ),
    );
  }
}

void main() {
  late MockS3Server mockServer;
  String? mockClipboardText;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start(sharesEligible: true);
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() {
    mockServer.reset();
    mockServer.setSharesEligible(eligible: true);
    mockClipboardText = null;
    ConnectionView.debugDevServerEnabledOverride = false;
    OpenSharedLinkCard.debugInitialShareLinkOverride = null;
    OpenSharedLinkCard.debugSaveFilePathOverride = null;
    AppPersistenceService.debugSetInstance(
      AppPersistenceService(
        prefs: InMemoryPreferencesBackend(),
        forceWebMode: false,
      ),
    );
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, (call) async {
          if (call.method == 'Clipboard.setData') {
            final args = call.arguments as Map<dynamic, dynamic>?;
            mockClipboardText = args?['text'] as String?;
            return null;
          }
          if (call.method == 'Clipboard.getData') {
            return <String, Object?>{'text': mockClipboardText ?? ''};
          }
          return null;
        });
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    OpenSharedLinkCard.debugInitialShareLinkOverride = null;
    OpenSharedLinkCard.debugSaveFilePathOverride = null;
    AppPersistenceService.debugSetInstance(null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, null);
  });

  Future<S3NomiSession> createWarmSession({String? bucket}) async {
    final session = S3NomiSession(config: mockServer.config(bucket: bucket));
    addTearDown(session.dispose);
    await session.warmVaultKey();
    await session.verifyAndConnect();
    session.setGatewaySessionActive(active: true);
    addTearDown(() {
      if (!session.isDisposed) {
        session.setGatewaySessionActive(active: false);
      }
    });
    return session;
  }

  Future<ObjectMetadata> seedBoundStandaloneObject(
    S3NomiSession session, {
    required String key,
    required String dataMap,
    int plaintextLen = 192,
    String? bucket,
  }) async {
    final targetBucket = bucket ?? session.currentBucket();
    final uploaded = await session.uploadObjectWithOptions(
      key: key,
      rawBytes: Uint8List.fromList(
        List<int>.generate(plaintextLen, (i) => (i * 13 + 7) & 0xff),
      ),
      isSync: false,
      standalone: true,
      bucket: targetBucket,
    );
    final wireKey = session.encodeWireObjectKey(key: key, bucket: targetBucket);
    mockServer.updateObjectMetadata(
      bucket: targetBucket,
      key: wireKey,
      dataMap: dataMap,
      batchOffset: 0,
      fileLength: uploaded.sizeBytes.toInt(),
      standalone: true,
    );
    final updated = ObjectMetadata(
      key: key,
      sizeBytes: uploaded.sizeBytes,
      lastModifiedEpochMs: uploaded.lastModifiedEpochMs,
      dataMap: dataMap,
      batchOffset: BigInt.zero,
      fileLength: uploaded.sizeBytes,
      isStandalone: true,
      s3NBind: uploaded.s3NBind,
    );
    session.addObject(item: updated, bucket: targetBucket);
    return updated;
  }

  group('35.3 Upload-Time Allow Link Sharing Opt-In & Zero Presigned URLs', () {
    testWidgets(
      'UploadDialog Allow Link Sharing defaults OFF and locks x-s3nomi-sync + x-s3nomi-standalone when enabled',
      (tester) async {
        final session = await tester.runAsync(
          () => createWarmSession(bucket: 'share-upload-dialog-bkt'),
        );

        Future<void> launchDialog() async {
          await tester.pumpWidget(
            _ShareMaterialHarness(
              child: Builder(
                builder: (ctx) => FilledButton(
                  onPressed: () {
                    unawaited(
                      showDialog<void>(
                        context: ctx,
                        builder: (_) => UploadDialog(
                          session: session!,
                          bucket: session.currentBucket(),
                          onUploaded: (_) {},
                        ),
                      ),
                    );
                  },
                  child: const Text('Launch Upload Studio'),
                ),
              ),
            ),
          );
          await tester.tap(find.text('Launch Upload Studio'));
          await tester.pumpAndSettleAsync();
        }

        // 1. Default OFF keeps private upload without standalone/sync headers.
        await launchDialog();
        final toggleFinder = find.byKey(AppKeys.switchAllowLinkSharing);
        expect(toggleFinder, findsOneWidget);
        expect(tester.widget<SwitchListTile>(toggleFinder).value, isFalse);
        expect(find.byKey(AppKeys.badgeAllowLinkSharingLocked), findsNothing);

        await tester.ensureVisible(find.byKey(AppKeys.btnEncrypt));
        await tester.tap(find.byKey(AppKeys.btnEncrypt));
        await tester.pumpAndSettleAsync();

        mockServer.clearRecordedRequests();
        await tester.ensureVisible(find.byKey(AppKeys.btnSubmitUpload));
        await tester.tap(find.byKey(AppKeys.btnSubmitUpload));
        await tester.pumpAndSettleAsync();

        final defaultPuts = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!.where((r) => r.method == 'PUT').toList();
        expect(defaultPuts, isNotEmpty);
        expect(defaultPuts.first.headers['x-s3nomi-standalone'], isNot('true'));

        // 2. Opting IN shows locked badge and sends x-s3nomi-sync: true + x-s3nomi-standalone: true.
        await launchDialog();
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(toggleFinder);
        await tester.tap(toggleFinder);
        await tester.pumpAndSettleAsync();
        expect(tester.widget<SwitchListTile>(toggleFinder).value, isTrue);
        expect(find.byKey(AppKeys.badgeAllowLinkSharingLocked), findsOneWidget);

        await tester.ensureVisible(find.byKey(AppKeys.btnEncrypt));
        await tester.tap(find.byKey(AppKeys.btnEncrypt));
        await tester.pumpAndSettleAsync();

        mockServer.clearRecordedRequests();
        await tester.ensureVisible(find.byKey(AppKeys.btnSubmitUpload));
        await tester.tap(find.byKey(AppKeys.btnSubmitUpload));
        await tester.pumpAndSettleAsync();

        final sharePuts = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!.where((r) => r.method == 'PUT').toList();
        expect(sharePuts, isNotEmpty);
        expect(sharePuts.first.headers['x-s3nomi-sync'], equals('true'));
        expect(sharePuts.first.headers['x-s3nomi-standalone'], equals('true'));
        for (final req in sharePuts) {
          expect(req.pathWithQuery, isNot(contains('X-Amz-Expires=')));
        }
      },
    );

    testWidgets(
      'Explorer upload options dialog, SingleFileTransferService, and FolderUploadCoordinator propagate allowLinkSharing standalone sync commit',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_share_upload_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        final sampleFile = File('${tempDir.path}/contract.txt')
          ..writeAsStringSync('Standalone shareable confidential data ' * 40);
        final folderRoot = Directory('${tempDir.path}/shared_folder')
          ..createSync();
        File('${folderRoot.path}/sub.txt')
            .writeAsStringSync('Folder standalone shareable entry ' * 40);

        final session = await tester.runAsync(
          () => createWarmSession(bucket: 'share-explorer-upload-bkt'),
        );

        // Explorer upload options menu opens with Allow Link Sharing default OFF.
        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: BucketExplorerView(
              session: session!,
              isActive: true,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnOpenUploadShareOptions), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnOpenUploadShareOptions));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogExplorerUploadOptions), findsOneWidget);
        expect(
          tester
              .widget<Switch>(
                find.byKey(AppKeys.switchExplorerAllowLinkSharing),
              )
              .value,
          isFalse,
        );

        // Toggle on and verify locked badge appears, then cancel dialog cleanly.
        await tester.tap(find.byKey(AppKeys.switchExplorerAllowLinkSharing));
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<Switch>(
                find.byKey(AppKeys.switchExplorerAllowLinkSharing),
              )
              .value,
          isTrue,
        );
        expect(find.byKey(AppKeys.badgeAllowLinkSharingLocked), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelExplorerUploadOptions));
        await tester.pumpAndSettleAsync();

        // Exercise SingleFileTransferService + FolderUploadCoordinator with allowLinkSharing: true.
        late BuildContext hostContext;
        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: Builder(
              builder: (ctx) {
                hostContext = ctx;
                return const SizedBox.shrink();
              },
            ),
          ),
        );
        final xferCtrl = ExplorerTransferController();
        addTearDown(xferCtrl.dispose);
        final host = _makeTransferHost(getSession: () => session);
        final singleSvc = SingleFileTransferService(
          host: host,
          controller: xferCtrl,
        );
        final folderCoord = FolderUploadCoordinator(
          host: host,
          controller: xferCtrl,
          singleFileService: singleSvc,
        );

        mockServer.clearRecordedRequests();
        await tester.runAsync(
          () => singleSvc.pickAndUploadFiles(
            hostContext,
            allowLinkSharing: true,
            pickNativeFilesOverride: () async => [
              (
                name: 'contract.txt',
                path: sampleFile.path,
                readBytes: sampleFile.readAsBytes,
              ),
            ],
          ),
        );
        await tester.runAsync(
          () => folderCoord.pickAndUploadFolder(
            context: hostContext,
            allowLinkSharing: true,
            onPickDirectory: () async => folderRoot.path,
          ),
        );
        await tester.pumpAndSettleAsync();

        final contractWire = session.encodeWireObjectKey(key: 'contract.txt');
        final subWire = session.encodeWireObjectKey(
          key: 'shared_folder/sub.txt',
        );
        final recorded = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!;
        final objectPuts = recorded
            .where(
              (r) =>
                  r.method == 'PUT' &&
                  (r.path.endsWith('/$contractWire') ||
                      r.path.endsWith('/$subWire')),
            )
            .toList();
        expect(objectPuts.length, equals(2));
        for (final put in objectPuts) {
          expect(put.headers['x-s3nomi-sync'], equals('true'));
          expect(put.headers['x-s3nomi-standalone'], equals('true'));
          expect(put.pathWithQuery, isNot(contains('X-Amz-Expires=')));
        }
      },
    );

    testWidgets(
      'AndroidSafTreeUploadSource threads standalone: ctx.allowLinkSharing into beginStreamingUploadWithOptions',
      (tester) async {
        final session = await tester.runAsync(
          () => createWarmSession(bucket: 'saf-standalone-share-bkt'),
        );

        final safPayload = Uint8List.fromList(
          utf8.encode('Android SAF standalone shareable stream payload ' * 64),
        );
        var nextHandleId = 1;
        final handleOffsets = <int, int>{};
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(AndroidSafBridge.channel, (call) async {
              final args = call.arguments as Map<dynamic, dynamic>?;
              switch (call.method) {
                case 'openDocumentReadStream':
                  final id = nextHandleId++;
                  handleOffsets[id] = 0;
                  return id;
                case 'readDocumentStreamChunk':
                  final id = args!['handleId'] as int;
                  final offset = handleOffsets[id] ?? 0;
                  if (offset >= safPayload.length) {
                    return Uint8List(0);
                  }
                  handleOffsets[id] = safPayload.length;
                  return Uint8List.fromList(safPayload);
                case 'closeDocumentReadStream':
                  final id = args!['handleId'] as int;
                  handleOffsets.remove(id);
                  return true;
                default:
                  return null;
              }
            });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(AndroidSafBridge.channel, null);
        });

        late BuildContext hostContext;
        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: Builder(
              builder: (ctx) {
                hostContext = ctx;
                return const SizedBox.shrink();
              },
            ),
          ),
        );

        final xferCtrl = ExplorerTransferController();
        addTearDown(xferCtrl.dispose);
        final host = _makeTransferHost(getSession: () => session!);
        final singleSvc = SingleFileTransferService(
          host: host,
          controller: xferCtrl,
        );
        final folderCoord = FolderUploadCoordinator(
          host: host,
          controller: xferCtrl,
          singleFileService: singleSvc,
        );

        Future<void> runSafFolder(String dirName, bool allowSharing) async {
          final safSource = AndroidSafTreeUploadSource(
            treeUri: 'content://saf.test/tree/$dirName',
            rawDisplayName: dirName,
            listTree: (_) async => AndroidSafTreeListing(
              treeName: dirName,
              files: [
                AndroidSafTreeFileEntry(
                  uri: 'content://saf.test/source/$dirName/doc.txt',
                  relPath: 'doc.txt',
                  sizeBytes: safPayload.length,
                ),
              ],
              emptyDirs: const <String>[],
            ),
          );
          await tester.runAsync(
            () => folderCoord.uploadFromSource(
              context: hostContext,
              source: safSource,
              allowLinkSharing: allowSharing,
              maxWorkersOverride: 1,
            ),
          );
        }

        mockServer.clearRecordedRequests();
        await runSafFolder('saf_private', false);
        await runSafFolder('saf_shareable', true);
        await tester.pumpAndSettleAsync();

        final privateWire = session!.encodeWireObjectKey(
          key: 'saf_private/doc.txt',
        );
        final shareWire = session.encodeWireObjectKey(
          key: 'saf_shareable/doc.txt',
        );
        final recorded = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!;
        final privatePut = recorded.firstWhere(
          (r) => r.method == 'PUT' && r.path.endsWith('/$privateWire'),
        );
        expect(privatePut.headers['x-s3nomi-standalone'], isNot('true'));

        final sharePut = recorded.firstWhere(
          (r) => r.method == 'PUT' && r.path.endsWith('/$shareWire'),
        );
        expect(sharePut.headers['x-s3nomi-sync'], equals('true'));
        expect(sharePut.headers['x-s3nomi-standalone'], equals('true'));
      },
    );
  });

  group('35.3 Post-Commit Visibility Gate & Read-Only OOB Hiding', () {
    testWidgets(
      'Share action in 3-dot menu appears strictly on truly committed items in non-recovery sessions while DurabilityInspectorView gates on standalone committed',
      (tester) async {
        final session = await tester.runAsync(
          () => createWarmSession(bucket: 'visibility-gate-bkt'),
        );

        final spooledItem = ObjectMetadata(
          key: '01_spooled.bin',
          sizeBytes: BigInt.from(256),
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(256),
          isStandalone: true,
          lastModifiedEpochMs: 1775800000000,
        );
        final batchedItem = ObjectMetadata(
          key: '02_batched.bin',
          sizeBytes: BigInt.from(256),
          dataMap: 'autonomi://{"chunks":["c-batch"]}',
          batchOffset: BigInt.from(512),
          fileLength: BigInt.from(256),
          isStandalone: false,
          lastModifiedEpochMs: 1775800000001,
        );
        final standaloneItem = ObjectMetadata(
          key: '03_standalone.bin',
          sizeBytes: BigInt.from(256),
          dataMap: 'autonomi://{"chunks":["c-solo"]}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(256),
          isStandalone: true,
          lastModifiedEpochMs: 1775800000002,
        );

        mockServer.seedObject(session!, spooledItem);
        mockServer.seedObject(session, batchedItem);
        mockServer.seedObject(session, standaloneItem);

        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: BucketExplorerView(
              session: session,
              isActive: true,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // 01_spooled.bin -> hidden (Share appears strictly on truly committed items)
        await tester.tap(find.byKey(AppKeys.fileOptions(0)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.menuItemShareFile), findsNothing);
        await tester.tapAt(const Offset(5, 5));
        await tester.pumpAndSettleAsync();

        // 02_batched.bin -> shown and enabled for quota-warned standalone re-upload promotion
        await tester.tap(find.byKey(AppKeys.fileOptions(1)));
        await tester.pumpAndSettleAsync();
        final batchedMenuFinder = find.byKey(AppKeys.menuItemShareFile);
        expect(batchedMenuFinder, findsOneWidget);
        expect(
          tester.widget<PopupMenuItem<dynamic>>(batchedMenuFinder).enabled,
          isTrue,
        );
        await tester.tapAt(const Offset(5, 5));
        await tester.pumpAndSettleAsync();

        // 03_standalone.bin -> shown
        await tester.tap(find.byKey(AppKeys.fileOptions(2)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.menuItemShareFile), findsOneWidget);
        await tester.tapAt(const Offset(5, 5));
        await tester.pumpAndSettleAsync();

        // DurabilityInspectorView gate matches identically
        for (final nonShareable in [spooledItem, batchedItem]) {
          await tester.pumpWidget(
            _ShareMaterialHarness(
              child: DurabilityInspectorView(
                item: nonShareable,
                session: session,
                bucket: session.currentBucket(),
                onBack: () {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.btnDurabilityShareLink), findsNothing);
        }

        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: DurabilityInspectorView(
              item: standaloneItem,
              session: session,
              bucket: session.currentBucket(),
              onBack: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnDurabilityShareLink), findsOneWidget);

        // Read-Only Offline OOB Recovery hides Share Link everywhere
        final manifestDir = Directory.systemTemp.createTempSync(
          's3nomi_ro_share_',
        );
        addTearDown(() {
          if (manifestDir.existsSync()) manifestDir.deleteSync(recursive: true);
        });
        final manifestPath =
            '${manifestDir.path}/readonly-oob.s3nomi-manifest.v3';
        await tester.runAsync(
          () => session.exportBucketRecoveryManifestToPath(
            targetPath: manifestPath,
            format: RecoveryManifestExportFormat.sealedV3,
            overwrite: true,
          ),
        );

        final roSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(roSession.dispose);
        await tester.runAsync(
          () => roSession.mountOfflineManifestRecoveryFromPath(
            archivePath: manifestPath,
            bucketName: session.currentBucket(),
            tenantId: 'test-tenant',
            passphrase: mockServer.defaultPassphrase,
            rawCiphertextOnly: false,
          ),
        );
        expect(roSession.isOobRecoveryOnly(), isTrue);

        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: BucketExplorerView(
              session: roSession,
              isActive: true,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        // Offline recovery archive excludes `01_spooled.bin`, so `03_standalone.bin` is at index 1.
        for (final roIdx in [0, 1]) {
          await tester.ensureVisible(find.byKey(AppKeys.fileOptions(roIdx)));
          await tester.tap(find.byKey(AppKeys.fileOptions(roIdx)));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.menuItemShareFile), findsNothing);
          await tester.tapAt(const Offset(5, 5));
          await tester.pumpAndSettleAsync();
        }

        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: DurabilityInspectorView(
              item: standaloneItem,
              session: roSession,
              bucket: session.currentBucket(),
              onBack: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnDurabilityShareLink), findsNothing);
      },
    );
  });

  group(
    '35.3 Tri-Shell Share Dialog, Raw Ciphertext, OpSec AAA & Revocation',
    () {
      testWidgets(
        'MaterialShell, CupertinoShell, and FluentShell Share Link dialog mints burn-after-reading links, validates WCAG AAA OpSec contrast, copies URL, and revokes',
        (tester) async {
          tester.view.physicalSize = const Size(800, 900);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          for (final design in [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            final session = await tester.runAsync(
              () => createWarmSession(bucket: 'trishell-share-${design.name}'),
            );
            session!.setDesignSystem(system: design);

            await tester.runAsync(
              () => seedBoundStandaloneObject(
                session,
                key: 'docs/trishell_secret_${design.name}.txt',
                dataMap: 'autonomi://{"chunks":["trishell-${design.name}"]}',
                plaintextLen: 208,
              ),
            );

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('share_test_shell_${design.name}'),
                session: session,
              ),
            );
            await tester.pumpAndSettleAsync();

            await tester.tap(find.byKey(AppKeys.navExplorer).first);
            await tester.pumpAndSettleAsync();

            await tester.ensureVisible(find.byKey(AppKeys.folderTile(0)));
            await tester.tap(find.byKey(AppKeys.folderTile(0)));
            await tester.pumpAndSettleAsync();

            await tester.ensureVisible(find.byKey(AppKeys.fileOptions(0)));
            await tester.tap(find.byKey(AppKeys.fileOptions(0)));
            await tester.pumpAndSettleAsync();

            expect(find.byKey(AppKeys.menuItemShareFile), findsOneWidget);
            await tester.tap(find.byKey(AppKeys.menuItemShareFile));
            await tester.pumpAndSettleAsync();
            expect(find.byKey(AppKeys.dialogShareLink), findsOneWidget);

            // Check WCAG AAA (>= 7.0:1) contrast on P2P IP OpSec callout
            final opsecBox = tester.widget<Container>(
              find.byKey(AppKeys.bannerShareOpsecNotice),
            );
            final opsecBg = (opsecBox.decoration! as BoxDecoration).color!;
            final opsecText = tester
                .widgetList<Text>(
                  find.descendant(
                    of: find.byKey(AppKeys.bannerShareOpsecNotice),
                    matching: find.byType(Text),
                  ),
                )
                .first;
            expect(
              _contrastRatio(opsecText.style!.color!, opsecBg),
              greaterThanOrEqualTo(7.0),
            );
            expect(
              find.descendant(
                of: find.byKey(AppKeys.bannerShareOpsecNotice),
                matching: find.textContaining('decryption key in the # part'),
              ),
              findsOneWidget,
            );
            expect(
              find.descendant(
                of: find.byKey(AppKeys.bannerShareOpsecNotice),
                matching: find.textContaining('decrypt this file forever'),
              ),
              findsOneWidget,
            );

            // Include filename + 24h TTL + burn-after-reading (max_opens = 1)
            await tester.ensureVisible(
              find.byKey(AppKeys.switchShareIncludeFilename),
            );
            await tester.tap(find.byKey(AppKeys.switchShareIncludeFilename));
            await tester.pumpAndSettleAsync();

            await tester.ensureVisible(find.byKey(AppKeys.btnShareTtl24h));
            await tester.tap(find.byKey(AppKeys.btnShareTtl24h));
            await tester.pumpAndSettleAsync();

            await tester.ensureVisible(
              find.byKey(AppKeys.btnShareMaxOpensBurn),
            );
            await tester.tap(find.byKey(AppKeys.btnShareMaxOpensBurn));
            await tester.pumpAndSettleAsync();

            await tester.ensureVisible(find.byKey(AppKeys.btnCreateShareLink));
            await tester.tap(find.byKey(AppKeys.btnCreateShareLink));
            await tester.pumpUntilWidgetFound(
              find.byKey(AppKeys.cardCreatedShareLink),
            );
            await tester.pumpAndSettleAsync();
            expect(tester.takeException(), isNull);

            final urlText = tester
                .widget<SelectableText>(find.byKey(AppKeys.textCreatedShareUrl))
                .data!;
            expect(urlText, contains('/s/sh_'));
            expect(urlText, contains('#'));
            expect(urlText, isNot(contains('X-Amz-Expires=')));

            // 1-click Copy URL
            await tester.ensureVisible(find.byKey(AppKeys.btnCopyShareLink));
            await tester.tap(find.byKey(AppKeys.btnCopyShareLink));
            await tester.pumpAndSettleAsync();
            expect(mockClipboardText, equals(urlText));

            // Verify burn-after-reading opens once then rejects second open
            final receiver = S3NomiSession(
              config: ConnectionConfig.defaultConfig(),
            );
            addTearDown(receiver.dispose);
            final opened = await tester.runAsync(
              () => receiver.openSharedLinkCapsule(shareUrl: urlText),
            );
            expect(
              opened!.displayFilename(),
              equals('trishell_secret_${design.name}.txt'),
            );
            expect(opened.isRawCiphertext(), isFalse);
            opened.close();

            await tester.runAsync(
              () => expectLater(
                receiver.openSharedLinkCapsule(shareUrl: urlText),
                throwsA(
                  predicate(
                    (Object e) =>
                        S3nomiErrorFormatter.isShareLinkExpiredOrRevoked(e),
                  ),
                ),
              ),
            );

            // Revoke link from active share list
            await tester.ensureVisible(find.byKey(AppKeys.btnRevokeShareLink));
            await tester.tap(find.byKey(AppKeys.btnRevokeShareLink));
            await tester.pumpAndSettleAsync();
            expect(find.byKey(AppKeys.shareListItem), findsNothing);

            await tester.tap(find.byKey(AppKeys.btnCloseShareDialog));
            await tester.pumpAndSettleAsync();
            expect(find.byKey(AppKeys.dialogShareLink), findsNothing);
            expect(tester.takeException(), isNull);
          }
        },
      );

      testWidgets(
        'External RawCiphertext share requires explicit confirmation dialog and renders AdminDisabled badge via proxy',
        (tester) async {
          final session = await tester.runAsync(
            () => createWarmSession(bucket: 'raw-share-bkt'),
          );

          final rawBytes = Uint8List.fromList(<int>[
            ...utf8.encode('age-encryption.org/v1\n-> external ciphertext\n'),
            for (int i = 0; i < 256; i++) (i * 31) & 0xFF,
          ]);
          final rawItem = ObjectMetadata(
            key: 'external/archive.age',
            sizeBytes: BigInt.from(rawBytes.length),
            dataMap: 'autonomi://{"chunks":["raw-solo-chunk"]}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(rawBytes.length),
            isStandalone: true,
            lastModifiedEpochMs: 1775800000000,
          );
          mockServer.seedObject(
            session!,
            rawItem,
            rawCiphertextBytes: rawBytes,
          );

          await tester.pumpWidget(
            _ShareMaterialHarness(
              brightness: Brightness.dark,
              child: Builder(
                builder: (ctx) => FilledButton(
                  onPressed: () {
                    unawaited(
                      showAdaptiveShareLinkDialog(
                        context: ctx,
                        session: session,
                        item: rawItem,
                        bucket: session.currentBucket(),
                      ),
                    );
                  },
                  child: const Text('Open Share'),
                ),
              ),
            ),
          );
          await tester.tap(find.text('Open Share'));
          await tester.pumpAndSettleAsync();

          // Dark-mode OpSec callout WCAG AAA (>= 7.0:1) contrast check
          final darkOpsecBox = tester.widget<Container>(
            find.byKey(AppKeys.bannerShareOpsecNotice),
          );
          final darkOpsecBg =
              (darkOpsecBox.decoration! as BoxDecoration).color!;
          final darkOpsecText = tester
              .widgetList<Text>(
                find.descendant(
                  of: find.byKey(AppKeys.bannerShareOpsecNotice),
                  matching: find.byType(Text),
                ),
              )
              .first;
          expect(
            _contrastRatio(darkOpsecText.style!.color!, darkOpsecBg),
            greaterThanOrEqualTo(7.0),
          );

          // Attempt minting without RawCiphertext -> explicit prompt appears
          await tester.ensureVisible(find.byKey(AppKeys.btnCreateShareLink));
          await tester.tap(find.byKey(AppKeys.btnCreateShareLink));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.dialogConfirmRawCiphertextShare),
          );
          await tester.pumpAndSettleAsync();

          // Cancel first -> no capsule registered
          await tester.tap(find.byKey(AppKeys.btnCancelRawCiphertextShare));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.cardCreatedShareLink), findsNothing);

          // Retry and confirm Raw Ciphertext Share Link
          await tester.ensureVisible(find.byKey(AppKeys.btnCreateShareLink));
          await tester.tap(find.byKey(AppKeys.btnCreateShareLink));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.dialogConfirmRawCiphertextShare),
          );
          await tester.tap(find.byKey(AppKeys.btnConfirmRawCiphertextShare));
          await tester.pumpUntilWidgetFound(
            find.byKey(AppKeys.cardCreatedShareLink),
          );
          await tester.pumpAndSettleAsync();

          expect(
            find.byKey(AppKeys.badgeCreatedShareRawCiphertext),
            findsOneWidget,
          );
          final createdUrl = tester
              .widget<SelectableText>(find.byKey(AppKeys.textCreatedShareUrl))
              .data!;
          final shareId = RegExp(r'/s/(sh_[A-Za-z0-9_-]+)#')
              .firstMatch(createdUrl)!
              .group(1)!;
          await tester.tap(find.byKey(AppKeys.btnCloseShareDialog));
          await tester.pumpAndSettleAsync();

          // Now verify AdminDisabled badge renders when gateway returns admin_disabled: true
          final proxy = await tester.runAsync(
            () => _ShareTestProxy.start(
              mockServer,
              adminDisabledShareId: shareId,
            ),
          );
          addTearDown(proxy!.stop);
          final proxySession = S3NomiSession(
            config: ConnectionConfig(
              endpoint: proxy.endpoint,
              tenant: 'test-tenant',
              bucket: session.currentBucket(),
              accessKey: 'AKIA_MOCK_TEST',
              secretKey: 'SECRET_MOCK_TEST_KEY',
              passphrase: mockServer.defaultPassphrase,
            ),
          );
          addTearDown(proxySession.dispose);
          await tester.runAsync(() => proxySession.warmVaultKey());
          await tester.runAsync(() => proxySession.verifyAndConnect());

          await tester.pumpWidget(
            _ShareMaterialHarness(
              child: Builder(
                builder: (ctx) => FilledButton(
                  onPressed: () {
                    unawaited(
                      showAdaptiveShareLinkDialog(
                        context: ctx,
                        session: proxySession,
                        item: rawItem,
                        bucket: proxySession.currentBucket(),
                      ),
                    );
                  },
                  child: const Text('Open Proxy Share'),
                ),
              ),
            ),
          );
          await tester.tap(find.text('Open Proxy Share'));
          await tester.pumpUntilWidgetFound(find.byKey(AppKeys.shareListItem));
          await tester.pumpAndSettleAsync();

          final rowFinder = find.ancestor(
            of: find.text(shareId),
            matching: find.byKey(AppKeys.shareListItem),
          );
          expect(rowFinder, findsOneWidget);
          expect(
            find.descendant(
              of: rowFinder,
              matching: find.byKey(AppKeys.badgeShareAdminDisabled),
            ),
            findsOneWidget,
          );
        },
      );
    },
  );

  group('35.3 Native Open Shared Link (Zero-Browser P2P) on ConnectionView', () {
    testWidgets(
      'OpenSharedLinkCard accepts https://.../s/...#... URL, handles OutOfBandUdpBlocked with zero GetObject fallback, supports s3nomi://share/ deep link, and surfaces HTTP 451',
      (tester) async {
        final publisher = await tester.runAsync(
          () => createWarmSession(bucket: 'open-share-receiver-bkt'),
        );

        final v3Solo = await tester.runAsync(
          () => seedBoundStandaloneObject(
            publisher!,
            key: 'reports/q4_audit.txt',
            dataMap: 'autonomi://{"chunks":["c-audit"]}',
            plaintextLen: 144,
          ),
        );
        final v3Share = await tester.runAsync(
          () => publisher!.createObjectShareLink(
            key: v3Solo!.key,
            includeFilename: true,
            ttlSecs: BigInt.from(3600),
            maxOpens: BigInt.from(5),
            allowRawCiphertext: false,
          ),
        );

        // 1. Open https:// share URL from ConnectionView card
        final receiver = S3NomiSession(
          config: mockServer.config(
            bucket: 'open-share-receiver-bkt',
            reset: false,
          ),
        );
        addTearDown(receiver.dispose);
        await tester.runAsync(() => receiver.verifyAndConnect());

        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: ConnectionView(session: receiver, onConnected: () {}),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSharedLink));
        await tester.tap(find.byKey(AppKeys.connectionTabSharedLink));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.tap(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogOpenSharedLink), findsOneWidget);
        expect(find.byKey(AppKeys.bannerShareOpsecNotice), findsOneWidget);

        mockServer.clearRecordedRequests();
        await tester.enterText(
          find.byKey(AppKeys.inputOpenShareUrl),
          v3Share!.shareUrl,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnFetchSharedLinkCapsule),
        );
        await tester.tap(find.byKey(AppKeys.btnFetchSharedLinkCapsule));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.cardOpenedShareDetails),
        );
        await tester.pumpAndSettleAsync();

        expect(
          tester.widget<Text>(find.byKey(AppKeys.textOpenedShareFilename)).data,
          equals('q4_audit.txt'),
        );
        expect(find.byKey(AppKeys.badgeOpenedShareRawMode), findsNothing);

        // Attempt download without devnet bootstrap -> fails closed with ZERO GetObject HTTP fallback!
        await tester.ensureVisible(find.byKey(AppKeys.btnDownloadOpenedShare));
        await tester.tap(find.byKey(AppKeys.btnDownloadOpenedShare));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerOpenShareError),
        );
        await tester.pumpAndSettleAsync();

        final reqsAfterP2pFail = (await tester.runAsync(
          mockServer.getRecordedRequests,
        ))!;
        final getObjectCalls = reqsAfterP2pFail
            .where(
              (r) =>
                  r.method == 'GET' && !r.path.startsWith('/_s3nomi/shares/'),
            )
            .toList();
        expect(
          getObjectCalls,
          isEmpty,
          reason:
              'Native share download must NEVER fall back to gateway GetObject',
        );

        await tester.tap(find.byKey(AppKeys.btnCloseOpenSharedLinkDialog));
        await tester.pumpAndSettleAsync();

        // 2. s3nomi://share/<id>#<key> deep-link prefill + origin override + Raw mode badge
        final rawBytes = Uint8List.fromList(<int>[
          for (int i = 0; i < 160; i++) (i * 19 + 3) & 0xFF,
        ]);
        final rawSolo = ObjectMetadata(
          key: 'bins/bespoke.bin',
          sizeBytes: BigInt.from(rawBytes.length),
          dataMap: 'autonomi://{"chunks":["c-raw-deep"]}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(rawBytes.length),
          isStandalone: true,
          lastModifiedEpochMs: 1775800000001,
        );
        mockServer.seedObject(
          publisher!,
          rawSolo,
          rawCiphertextBytes: rawBytes,
        );
        final rawShare = await tester.runAsync(
          () => publisher.createObjectShareLink(
            key: rawSolo.key,
            includeFilename: true,
            allowRawCiphertext: true,
          ),
        );

        mockServer.clearRecordedRequests();
        OpenSharedLinkCard.debugInitialShareLinkOverride =
            rawShare!.deepLinkUrl;
        final deepLinkReceiver = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(deepLinkReceiver.dispose);

        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: ConnectionView(
              session: deepLinkReceiver,
              onConnected: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSharedLink));
        await tester.tap(find.byKey(AppKeys.connectionTabSharedLink));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogOpenSharedLink), findsOneWidget);
        // Deep-link prefill must NOT emit network capsule GET before user confirms Fetch.
        expect(
          (await tester.runAsync(mockServer.getRecordedRequests))!,
          isEmpty,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputOpenShareOrigin),
          mockServer.endpoint,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnFetchSharedLinkCapsule),
        );
        await tester.tap(find.byKey(AppKeys.btnFetchSharedLinkCapsule));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.badgeOpenedShareRawMode),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.badgeOpenedShareRawMode), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCloseOpenSharedLinkDialog));
        await tester.pumpAndSettleAsync();
        OpenSharedLinkCard.debugInitialShareLinkOverride = null;

        // 3. HTTP 451 ShareLinkDisabledLegal surfaces dedicated legal-takedown notice
        final legalProxy = await tester.runAsync(
          () => _ShareTestProxy.start(
            mockServer,
            adminDisabledShareId: v3Share.shareId,
            returnHttp451ForShareGet: true,
          ),
        );
        addTearDown(legalProxy!.stop);

        await tester.ensureVisible(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.tap(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.pumpAndSettleAsync();
        final frag = v3Share.shareUrl.split('#').last;
        await tester.enterText(
          find.byKey(AppKeys.inputOpenShareUrl),
          '${legalProxy.endpoint}/s/${v3Share.shareId}#$frag',
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnFetchSharedLinkCapsule),
        );
        await tester.tap(find.byKey(AppKeys.btnFetchSharedLinkCapsule));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerOpenShareError),
        );
        await tester.pumpAndSettleAsync();
        expect(
          find.descendant(
            of: find.byKey(AppKeys.bannerOpenShareError),
            matching: find.textContaining('legal reasons'),
          ),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'OpenSharedLinkCard Save As prompts overwrite confirmation when target file exists and preserves existing file on cancel',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_save_as_guard_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        final existingTarget = File('${tempDir.path}/existing_report.txt')
          ..writeAsStringSync('DO_NOT_CLOBBER');

        final publisher = await tester.runAsync(
          () => createWarmSession(bucket: 'save-as-guard-bkt'),
        );
        final v3Item = await tester.runAsync(
          () => seedBoundStandaloneObject(
            publisher!,
            key: 'docs/existing_report.txt',
            dataMap: 'autonomi://{"chunks":["c-saveas"]}',
            plaintextLen: 144,
          ),
        );
        final created = await tester.runAsync(
          () => publisher!.createObjectShareLink(
            key: v3Item!.key,
            includeFilename: true,
            allowRawCiphertext: false,
          ),
        );

        OpenSharedLinkCard.debugSaveFilePathOverride = (_) async =>
            existingTarget.path;
        final receiver = S3NomiSession(
          config: mockServer.config(bucket: 'save-as-guard-bkt', reset: false),
        );
        addTearDown(receiver.dispose);
        await tester.runAsync(() => receiver.verifyAndConnect());

        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: ConnectionView(session: receiver, onConnected: () {}),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSharedLink));
        await tester.tap(find.byKey(AppKeys.connectionTabSharedLink));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.tap(find.byKey(AppKeys.btnOpenSharedLinkDialog));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputOpenShareUrl),
          created!.shareUrl,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnFetchSharedLinkCapsule),
        );
        await tester.tap(find.byKey(AppKeys.btnFetchSharedLinkCapsule));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.btnSaveAsOpenedShare),
        );
        await tester.pumpAndSettleAsync();

        // Tap Save As... on an existing target -> confirmation dialog blocks silent clobber!
        await tester.ensureVisible(find.byKey(AppKeys.btnSaveAsOpenedShare));
        await tester.tap(find.byKey(AppKeys.btnSaveAsOpenedShare));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogConfirmOverwrite),
        );
        expect(find.byKey(AppKeys.dialogConfirmOverwrite), findsOneWidget);

        // Cancelling preserves original contents without triggering download
        await tester.tap(find.byKey(AppKeys.btnOverwriteCancel));
        await tester.pumpAndSettleAsync();
        expect(existingTarget.readAsStringSync(), equals('DO_NOT_CLOBBER'));
        expect(find.byKey(AppKeys.bannerOpenShareError), findsNothing);

        // Confirming proceeds into native P2P attempt (fails P2P cleanly with zero clobber)
        await tester.ensureVisible(find.byKey(AppKeys.btnSaveAsOpenedShare));
        await tester.tap(find.byKey(AppKeys.btnSaveAsOpenedShare));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogConfirmOverwrite),
        );
        await tester.tap(find.byKey(AppKeys.btnOverwriteConfirm));
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.bannerOpenShareError),
        );
        expect(existingTarget.readAsStringSync(), equals('DO_NOT_CLOBBER'));
      },
      variant: TargetPlatformVariant.only(TargetPlatform.linux),
    );
  });

  group('35.3 Mobile 375dp 2.0x TextScale & RTL Overflow-Free Tri-Shell Audit', () {
    testWidgets(
      'Share Link dialog, Upload Options, UploadDialog, and OpenSharedLinkCard render overflow-free on 375dp at 2.0x scale across EN/ES/AR RTL and Material/Cupertino/Fluent',
      (tester) async {
        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final session = await tester.runAsync(
          () => createWarmSession(bucket: 'mobile-overflow-audit'),
        );
        final item = await tester.runAsync(
          () => seedBoundStandaloneObject(
            session!,
            key: 'mobile/very_long_patient_document_name_check.bin',
            dataMap: 'autonomi://{"chunks":["mobile-solo"]}',
            plaintextLen: 208,
          ),
        );
        await tester.runAsync(
          () => session!.createObjectShareLink(
            key: item!.key,
            includeFilename: true,
            ttlSecs: BigInt.from(3600),
            maxOpens: BigInt.from(3),
            allowRawCiphertext: false,
          ),
        );

        for (final locale in const [Locale('en'), Locale('es'), Locale('ar')]) {
          // 1. UploadDialog with Allow Link Sharing toggled ON at 375dp / 2.0x
          await tester.pumpWidget(
            _ShareMaterialHarness(
              locale: locale,
              textScale: 2.0,
              child: UploadDialog(
                session: session!,
                bucket: session.currentBucket(),
                onUploaded: (_) {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.switchAllowLinkSharing),
          );
          await tester.tap(find.byKey(AppKeys.switchAllowLinkSharing));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);

          // 2. OpenSharedLinkCard + dialog at 375dp / 2.0x
          await tester.pumpWidget(
            _ShareMaterialHarness(
              locale: locale,
              textScale: 2.0,
              child: ConnectionView(session: session, onConnected: () {}),
            ),
          );
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.connectionTabSharedLink),
          );
          await tester.tap(find.byKey(AppKeys.connectionTabSharedLink));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.btnOpenSharedLinkDialog),
          );
          await tester.tap(find.byKey(AppKeys.btnOpenSharedLinkDialog));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.dialogOpenSharedLink), findsOneWidget);
          expect(tester.takeException(), isNull);
          await tester.tap(find.byKey(AppKeys.btnCloseOpenSharedLinkDialog));
          await tester.pumpAndSettleAsync();
        }

        // 3. Share Link dialog, Upload Options, and Open Shared Link across Material/Cupertino/Fluent at 375dp / 2.0x
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);

        for (final design in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final shellSession = await tester.runAsync(
            () => createWarmSession(bucket: 'mobile-audit-${design.name}'),
          );
          shellSession!.setDesignSystem(system: design);
          final shellItem = await tester.runAsync(
            () => seedBoundStandaloneObject(
              shellSession,
              key: item!.key,
              dataMap: 'autonomi://{"chunks":["mobile-solo-${design.name}"]}',
              plaintextLen: 208,
            ),
          );
          await tester.runAsync(
            () => shellSession.createObjectShareLink(
              key: shellItem!.key,
              includeFilename: true,
              ttlSecs: BigInt.from(3600),
              maxOpens: BigInt.from(3),
              allowRawCiphertext: false,
            ),
          );

          Widget buildShellHarness(Widget body) {
            final scaffold = Scaffold(body: body);
            if (design == AppDesignSystem.cupertino) {
              return cupertino.CupertinoApp(
                localizationsDelegates: s3nomiLocalizationsDelegates,
                supportedLocales: AppLocalizations.supportedLocales,
                builder: (_, child) => AdaptiveShellScope(
                  designSystem: AppDesignSystem.cupertino,
                  child: Theme(
                    data: ThemeData(useMaterial3: true),
                    child: ScaffoldMessenger(
                      child: child ?? const SizedBox.shrink(),
                    ),
                  ),
                ),
                home: scaffold,
              );
            }
            if (design == AppDesignSystem.fluent) {
              return fluent.FluentApp(
                localizationsDelegates: const [
                  fluent.FluentLocalizations.delegate,
                  ...s3nomiLocalizationsDelegates,
                ],
                supportedLocales: AppLocalizations.supportedLocales,
                builder: (_, child) => AdaptiveShellScope(
                  designSystem: AppDesignSystem.fluent,
                  child: Theme(
                    data: ThemeData(useMaterial3: true),
                    child: ScaffoldMessenger(
                      child: child ?? const SizedBox.shrink(),
                    ),
                  ),
                ),
                home: scaffold,
              );
            }
            return _ShareMaterialHarness(textScale: 2.0, child: body);
          }

          // Check ConnectionView Open Shared Link dialog in this shell at 375dp / 2.0x
          await tester.pumpWidget(
            buildShellHarness(
              ConnectionView(session: shellSession, onConnected: () {}),
            ),
          );
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.connectionTabSharedLink),
          );
          await tester.tap(find.byKey(AppKeys.connectionTabSharedLink));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.btnOpenSharedLinkDialog),
          );
          await tester.tap(find.byKey(AppKeys.btnOpenSharedLinkDialog));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.dialogOpenSharedLink), findsOneWidget);
          expect(tester.takeException(), isNull);
          await tester.tap(find.byKey(AppKeys.btnCloseOpenSharedLinkDialog));
          await tester.pumpAndSettleAsync();

          // Check BucketExplorerView Upload Options + Share Link dialog in this shell at 375dp / 2.0x
          await tester.pumpWidget(
            buildShellHarness(
              BucketExplorerView(
                session: shellSession,
                isActive: true,
                onInspectDurability: (_) {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(AppKeys.fabUpload));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.btnOpenUploadShareOptions),
          );
          await tester.tap(find.byKey(AppKeys.btnOpenUploadShareOptions));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(
            find.byKey(AppKeys.switchExplorerAllowLinkSharing),
          );
          await tester.tap(find.byKey(AppKeys.switchExplorerAllowLinkSharing));
          await tester.pumpAndSettleAsync();
          expect(tester.takeException(), isNull);
          await tester.ensureVisible(
            find.byKey(AppKeys.btnCancelExplorerUploadOptions),
          );
          await tester.tap(find.byKey(AppKeys.btnCancelExplorerUploadOptions));
          await tester.pumpAndSettleAsync();

          final explorerScrollPos = tester
              .state<ScrollableState>(
                find
                    .descendant(
                      of: find.byKey(AppKeys.viewBucketExplorer),
                      matching: find.byType(Scrollable),
                    )
                    .first,
              )
              .position;
          explorerScrollPos.jumpTo(explorerScrollPos.maxScrollExtent);
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(find.byKey(AppKeys.folderTile(0)));
          await tester.tap(find.byKey(AppKeys.folderTile(0)));
          await tester.pumpAndSettleAsync();
          final folderScrollPos = tester
              .state<ScrollableState>(
                find
                    .descendant(
                      of: find.byKey(AppKeys.viewBucketExplorer),
                      matching: find.byType(Scrollable),
                    )
                    .first,
              )
              .position;
          folderScrollPos.jumpTo(folderScrollPos.maxScrollExtent);
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(find.byKey(AppKeys.fileOptions(0)));
          await tester.tap(find.byKey(AppKeys.fileOptions(0)));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(find.byKey(AppKeys.menuItemShareFile));
          await tester.tap(find.byKey(AppKeys.menuItemShareFile));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.dialogShareLink), findsOneWidget);
          expect(tester.takeException(), isNull);

          await tester.tap(find.byKey(AppKeys.btnCloseShareDialog));
          await tester.pumpAndSettleAsync();
        }
      },
    );

    testWidgets(
      'Hides all share tabs, menu items, and upload toggles when session is not shares-eligible across all three shells',
      (tester) async {
        mockServer.setSharesEligible(eligible: false);
        for (final designSystem in [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final session = S3NomiSession(
            config: mockServer.config(bucket: 'ineligible-bkt', reset: false),
          );
          addTearDown(session.dispose);
          await tester.runAsync(() async {
            await session.warmVaultKey();
            await session.verifyAndConnect();
          });
          expect(session.isSharesEligible(), isFalse);
          session.setDesignSystem(system: designSystem);

          Widget buildShellHarness(Widget body) {
            final scaffold = Scaffold(body: body);
            if (designSystem == AppDesignSystem.cupertino) {
              return cupertino.CupertinoApp(
                localizationsDelegates: s3nomiLocalizationsDelegates,
                supportedLocales: AppLocalizations.supportedLocales,
                builder: (_, child) => AdaptiveShellScope(
                  designSystem: AppDesignSystem.cupertino,
                  child: Theme(
                    data: ThemeData(useMaterial3: true),
                    child: ScaffoldMessenger(
                      child: child ?? const SizedBox.shrink(),
                    ),
                  ),
                ),
                home: scaffold,
              );
            }
            if (designSystem == AppDesignSystem.fluent) {
              return fluent.FluentApp(
                localizationsDelegates: const [
                  fluent.FluentLocalizations.delegate,
                  ...s3nomiLocalizationsDelegates,
                ],
                supportedLocales: AppLocalizations.supportedLocales,
                builder: (_, child) => AdaptiveShellScope(
                  designSystem: AppDesignSystem.fluent,
                  child: Theme(
                    data: ThemeData(useMaterial3: true),
                    child: ScaffoldMessenger(
                      child: child ?? const SizedBox.shrink(),
                    ),
                  ),
                ),
                home: scaffold,
              );
            }
            return _ShareMaterialHarness(child: body);
          }

          // 1. ConnectionView hides Shared Link tab and OpenSharedLinkCard.
          await tester.pumpWidget(
            buildShellHarness(
              ConnectionView(session: session, onConnected: () {}),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.connectionTabSharedLink), findsNothing);
          expect(find.byKey(AppKeys.cardOpenSharedLink), findsNothing);
          expect(find.byKey(AppKeys.btnOpenSharedLinkDialog), findsNothing);

          // 2. UploadDialog hides Allow Link Sharing toggle.
          await tester.pumpWidget(
            buildShellHarness(
              UploadDialog(
                bucket: 'ineligible-bkt',
                session: session,
                onUploaded: (_) {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.switchAllowLinkSharing), findsNothing);

          // 3. BucketExplorerView hides Share Upload Options menu item and 3-dot Share action.
          mockServer.seedObject(
            session,
            ObjectMetadata(
              key: 'private_doc.bin',
              sizeBytes: BigInt.from(256),
              dataMap: 'autonomi://{"chunks":["c-ineligible"]}',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(256),
              isStandalone: true,
              lastModifiedEpochMs: 1775800000000,
            ),
          );
          await tester.pumpWidget(
            buildShellHarness(
              BucketExplorerView(
                session: session,
                isActive: true,
                onInspectDurability: (_) {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          await tester.tap(find.byKey(AppKeys.fabUpload));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.btnOpenUploadShareOptions), findsNothing);
          await tester.tapAt(const Offset(5, 5));
          await tester.pumpAndSettleAsync();
          await tester.ensureVisible(find.byKey(AppKeys.fileOptions(0)));
          await tester.tap(find.byKey(AppKeys.fileOptions(0)));
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.menuItemShareFile), findsNothing);
          await tester.tapAt(const Offset(5, 5));
          await tester.pumpAndSettleAsync();

          // 4. SettingsView hides Shareable Upload Preference card.
          await tester.pumpWidget(
            buildShellHarness(
              SettingsView(
                session: session,
                initialCategory: SettingsCategory.storage,
              ),
            ),
          );
          await tester.pumpAndSettleAsync();
          expect(
            find.byKey(AppKeys.settingsShareableUploadPreferenceCard),
            findsNothing,
          );
          await tester.pumpWidget(const SizedBox.shrink());
          await tester.pumpAndSettleAsync();
        }
      },
    );

    test('shareable upload policy computes S3N v3 ciphertext sizes and skips prompts in Sync Mode or for large files', () {
      expect(estimateS3nV3CiphertextBytes(0), equals(48));
      expect(estimateS3nV3CiphertextBytes(100), equals(148));
      expect(estimateS3nV3CiphertextBytes(8388608), equals(32 + 8388608 + 16));
      expect(estimateS3nV3CiphertextBytes(8388609), equals(32 + 8388609 + 32));
      expect(isAlreadyLargeForStandaloneSync(17999920), isFalse);
      expect(isAlreadyLargeForStandaloneSync(17999921), isTrue);
      expect(
        estimateStandaloneQuotaCostBytes(256),
        equals(kStandaloneSyncQuotaFloorBytes),
      );
      expect(estimateStandaloneQuotaCostBytes(25000000), equals(25000000));

      // Ineligible accounts never prompt and never upload standalone.
      expect(
        resolveUploadShareableDecision(
          sharesEligible: false,
          explicitAllowLinkSharing: null,
          fastMode: true,
          plaintextSizes: const [1024],
          savedPreference: ShareableUploadPreference.always,
        ),
        equals((shouldPrompt: false, defaultAllowLinkSharing: false)),
      );

      // Explicit override bypasses prompt.
      expect(
        resolveUploadShareableDecision(
          sharesEligible: true,
          explicitAllowLinkSharing: true,
          fastMode: true,
          plaintextSizes: const [1024],
          savedPreference: ShareableUploadPreference.never,
        ),
        equals((shouldPrompt: false, defaultAllowLinkSharing: true)),
      );

      // Sync Mode auto-enables standalone sharing with zero prompt.
      expect(
        resolveUploadShareableDecision(
          sharesEligible: true,
          explicitAllowLinkSharing: null,
          fastMode: false,
          plaintextSizes: const [1024],
          savedPreference: ShareableUploadPreference.ask,
        ),
        equals((shouldPrompt: false, defaultAllowLinkSharing: true)),
      );

      // All files > 18 MB ciphertext auto-enable standalone sharing with zero prompt.
      expect(
        resolveUploadShareableDecision(
          sharesEligible: true,
          explicitAllowLinkSharing: null,
          fastMode: true,
          plaintextSizes: const [18000000],
          savedPreference: ShareableUploadPreference.ask,
        ),
        equals((shouldPrompt: false, defaultAllowLinkSharing: true)),
      );

      // Mixed selection prompts when preference is ask, while large file stays standalone even if user picks standard.
      expect(
        resolveUploadShareableDecision(
          sharesEligible: true,
          explicitAllowLinkSharing: null,
          fastMode: true,
          plaintextSizes: const [1024, 19000000],
          savedPreference: ShareableUploadPreference.ask,
        ),
        equals((shouldPrompt: true, defaultAllowLinkSharing: false)),
      );
      expect(
        resolveEffectiveFileAllowLinkSharing(
          sharesEligible: true,
          selectionAllowLinkSharing: false,
          plaintextBytes: 19000000,
        ),
        isTrue,
      );
      expect(
        resolveEffectiveFileAllowLinkSharing(
          sharesEligible: true,
          selectionAllowLinkSharing: false,
          plaintextBytes: 1024,
        ),
        isFalse,
      );
    });

    testWidgets(
      'eligible Fast Mode upload prompts for shareability, remembers user preference, and promotes non-standalone files from the 3-dot Share menu',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final backend = InMemoryPreferencesBackend();
        AppPersistenceService.debugSetInstance(
          AppPersistenceService(prefs: backend),
        );
        addTearDown(() => AppPersistenceService.debugSetInstance(null));

        final localSrv = (await tester.runAsync(
          () => MockS3Server.start(sharesEligible: true),
        ))!;
        addTearDown(() => localSrv.stop());

        final session = await tester.runAsync(() async {
          final s = S3NomiSession(
            config: localSrv.config(
              bucket: 'share-ux-bkt',
              passphrase: 'ShareUxPassphrase!2026',
            ),
          );
          await s.verifyAndConnect();
          return s;
        });
        addTearDown(session!.dispose);
        expect(session.isSharesEligible(), isTrue);

        // Seed a non-standalone committed batched object for 3-dot promotion.
        final batchedBytes = Uint8List.fromList(
          utf8.encode('batched object promoted to standalone for link sharing'),
        );
        await tester.runAsync(
          () => session.uploadObjectMode(
            key: '02_batched_promote.txt',
            rawBytes: batchedBytes,
            isSync: true,
            bucket: 'share-ux-bkt',
          ),
        );
        final beforePromote = session.getObjectMetadata(
          key: '02_batched_promote.txt',
          bucket: 'share-ux-bkt',
        );
        expect(beforePromote, isNotNull);
        expect(beforePromote!.isStandalone, isFalse);
        expect(
          s3IsCommittedDatamap(beforePromote.dataMap),
          isTrue,
          reason: beforePromote.dataMap,
        );

        // 1. SettingsView shows Shareable Upload Preference card when eligible.
        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: SettingsView(
              session: session,
              initialCategory: SettingsCategory.storage,
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.settingsShareableUploadPreferenceCard),
          findsOneWidget,
        );

        // 2. Ask dialog: Make Shareable + Remember my choice persists always and returns true.
        bool? dialogResult;
        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: Builder(
              builder: (ctx) => ElevatedButton(
                key: AppKeys.fabUpload,
                onPressed: () {
                  unawaited(
                    showAskUploadShareableDialog(
                      context: ctx,
                      session: session,
                    ).then((v) => dialogResult = v),
                  );
                },
                child: const Text('Open'),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogAskUploadShareable), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.toggleRememberShareableChoice));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnUploadMakeShareable));
        await tester.pumpAndSettleAsync();
        expect(dialogResult, isTrue);
        expect(
          await AppPersistenceService.instance.loadShareableUploadPreference(),
          equals(ShareableUploadPreference.always),
        );

        // Reset to ask and verify Cancel does not overwrite saved preference.
        await AppPersistenceService.instance.setShareableUploadPreference(
          ShareableUploadPreference.ask,
        );
        await tester.tap(find.byKey(AppKeys.fabUpload));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.toggleRememberShareableChoice));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnCancelShareablePrompt));
        await tester.pumpAndSettleAsync();
        expect(dialogResult, isNull);
        expect(
          await AppPersistenceService.instance.loadShareableUploadPreference(),
          equals(ShareableUploadPreference.ask),
        );

        // 3. BucketExplorerView 3-dot Share on non-standalone file opens quota warning dialog,
        //    re-uploads standalone on confirm, and immediately opens the Share Link dialog.
        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: BucketExplorerView(
              session: session,
              isActive: true,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.fileOptions(0)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.menuItemShareFile), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.menuItemShareFile));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.dialogConfirmReuploadForShare),
          findsOneWidget,
        );
        expect(find.textContaining('18 MB'), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnConfirmReuploadForShare));
        await tester.pumpUntilWidgetFound(find.byKey(AppKeys.dialogShareLink));
        await tester.pumpAndSettleAsync();

        final afterPromote = session.getObjectMetadata(
          key: '02_batched_promote.txt',
          bucket: 'share-ux-bkt',
        );
        expect(afterPromote, isNotNull);
        expect(afterPromote!.isStandalone, isTrue);
        expect(afterPromote.batchOffset, equals(BigInt.zero));
        expect(find.byKey(AppKeys.dialogShareLink), findsOneWidget);
      },
    );

    testWidgets(
      'eligible Fast Mode upload prompts once for small files and skips prompt in Sync Mode or for large files',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final backend = InMemoryPreferencesBackend();
        AppPersistenceService.debugSetInstance(
          AppPersistenceService(prefs: backend),
        );
        addTearDown(() => AppPersistenceService.debugSetInstance(null));

        final localSrv = (await tester.runAsync(
          () => MockS3Server.start(sharesEligible: true),
        ))!;
        addTearDown(() => localSrv.stop());

        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_share_prompt_'),
        );
        addTearDown(() async {
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        final smallFile = File('${tmpDir!.path}/small_note.txt')
          ..writeAsStringSync('small confidential note');
        final largeFile = File('${tmpDir.path}/large_video.bin');
        final largeRaf = largeFile.openSync(mode: FileMode.write);
        largeRaf.truncateSync(18000500);
        largeRaf.closeSync();

        final session = await tester.runAsync(() async {
          final s = S3NomiSession(
            config: localSrv.config(
              bucket: 'share-prompt-bkt',
              passphrase: 'SharePromptPass!2026',
            ),
          );
          await s.verifyAndConnect();
          s.setFastMode(enabled: true);
          return s;
        });
        addTearDown(session!.dispose);

        final transfers = ExplorerTransferController();
        addTearDown(transfers.dispose);
        final host = ExplorerTransferHost(
          getSession: () => session,
          getBucketSwitchGeneration: () => 0,
          getCurrentPrefix: () => '',
          setCurrentPrefixRaw: (_) {},
          getSubfolders: () => const <String>[],
          getFastMode: () => session.isFastMode(),
          getSyncInProgress: () => false,
          getMaxWorkers: () => 2,
          isMounted: () => true,
          isSameBucketSession: (b, g) => b == 'share-prompt-bkt' && g == 0,
          refreshLocalState: () {},
          loadStateFromRust: ({bool syncGateway = true}) async {},
          syncRemotePrefixIntoSession: (_, _) async => false,
          syncAndCollectRemotePrefixObjects: (_, _) async =>
              const <ObjectMetadata>[],
        );
        final service = SingleFileTransferService(
          host: host,
          controller: transfers,
        );

        late BuildContext capturedCtx;
        await tester.pumpWidget(
          _ShareMaterialHarness(
            child: Builder(
              builder: (ctx) {
                capturedCtx = ctx;
                return const SizedBox.expand();
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        Future<void> waitForUpload(Future<void> future) async {
          var done = false;
          Object? err;
          unawaited(
            future.then(
              (_) => done = true,
              onError: (Object e) {
                err = e;
                done = true;
              },
            ),
          );
          final deadline = DateTime.now().add(const Duration(seconds: 30));
          while (!done && DateTime.now().isBefore(deadline)) {
            await tester.runAsync(
              () => Future<void>.delayed(const Duration(milliseconds: 25)),
            );
            await tester.pump();
          }
          expect(done, isTrue, reason: 'Upload did not complete within 30s');
          if (err != null) throw err!;
          await tester.pumpAndSettleAsync();
        }

        // 1. Fast Mode + small file -> shows dialogAskUploadShareable; choosing Standard Upload keeps non-standalone.
        final standardFuture = service.pickAndUploadFiles(
          capturedCtx,
          pickNativeFilesOverride: () async => [
            (
              name: 'small_standard.txt',
              path: smallFile.path,
              readBytes: smallFile.readAsBytes,
            ),
          ],
          wipeAndroidFiles: (_) async {},
          wipeIOSFiles: (_) async {},
        );
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogAskUploadShareable),
        );
        await tester.tap(find.byKey(AppKeys.btnUploadStandardFast));
        await tester.pumpAndSettleAsync();
        await waitForUpload(standardFuture);
        final standardMeta = session.getObjectMetadata(
          key: 'small_standard.txt',
          bucket: 'share-prompt-bkt',
        );
        expect(standardMeta?.isStandalone, isFalse);

        // 2. Fast Mode + small file -> choosing Make Shareable uploads standalone.
        final shareFuture = service.pickAndUploadFiles(
          capturedCtx,
          pickNativeFilesOverride: () async => [
            (
              name: 'small_shareable.txt',
              path: smallFile.path,
              readBytes: smallFile.readAsBytes,
            ),
          ],
          wipeAndroidFiles: (_) async {},
          wipeIOSFiles: (_) async {},
        );
        await tester.pumpUntilWidgetFound(
          find.byKey(AppKeys.dialogAskUploadShareable),
        );
        await tester.tap(find.byKey(AppKeys.btnUploadMakeShareable));
        await tester.pumpAndSettleAsync();
        await waitForUpload(shareFuture);
        final shareMeta = session.getObjectMetadata(
          key: 'small_shareable.txt',
          bucket: 'share-prompt-bkt',
        );
        expect(shareMeta?.isStandalone, isTrue);

        // 3. Sync Mode + small file -> NO prompt and auto-uploads standalone.
        session.setFastMode(enabled: false);
        final syncFuture = service.pickAndUploadFiles(
          capturedCtx,
          pickNativeFilesOverride: () async => [
            (
              name: 'sync_auto_share.txt',
              path: smallFile.path,
              readBytes: smallFile.readAsBytes,
            ),
          ],
          wipeAndroidFiles: (_) async {},
          wipeIOSFiles: (_) async {},
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogAskUploadShareable), findsNothing);
        await waitForUpload(syncFuture);
        final syncMeta = session.getObjectMetadata(
          key: 'sync_auto_share.txt',
          bucket: 'share-prompt-bkt',
        );
        expect(syncMeta?.isStandalone, isTrue);

        // 4. Fast Mode + > 18 MB file -> NO prompt and auto-uploads standalone.
        session.setFastMode(enabled: true);
        final largeFuture = service.pickAndUploadFiles(
          capturedCtx,
          pickNativeFilesOverride: () async => [
            (
              name: 'large_auto_share.bin',
              path: largeFile.path,
              readBytes: largeFile.readAsBytes,
            ),
          ],
          wipeAndroidFiles: (_) async {},
          wipeIOSFiles: (_) async {},
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.dialogAskUploadShareable), findsNothing);
        await waitForUpload(largeFuture);
        final largeMeta = session.getObjectMetadata(
          key: 'large_auto_share.bin',
          bucket: 'share-prompt-bkt',
        );
        expect(largeMeta?.isStandalone, isTrue);
      },
    );

    test('standalone share drop page enforces WCAG AAA link and primary button contrast in light and dark modes', () {
      final html = File('web/share.html').readAsStringSync();
      expect(html, contains('a,a:visited{color:var(--a)}'));
      expect(html, contains('.btn,.btn:visited{'));
      expect(
        html,
        contains(
          '.p,.p:visited{background:var(--a);color:var(--p);border-color:var(--a)}',
        ),
      );

      Color parseHex(String hex) {
        final clean = hex.startsWith('#') ? hex.substring(1) : hex;
        final expanded = clean.length == 3
            ? clean.split('').map((c) => '$c$c').join()
            : clean;
        return Color(int.parse('ff$expanded', radix: 16));
      }

      // Light mode palette
      final lightSurface = parseHex('#fff');
      final lightAccent = parseHex('#0a367f');
      final lightPrimaryFg = parseHex('#fff');
      expect(
        _contrastRatio(lightAccent, lightSurface),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(lightPrimaryFg, lightAccent),
        greaterThanOrEqualTo(7.0),
      );

      // Dark mode palette
      final darkSurface = parseHex('#111827');
      final darkAccent = parseHex('#93c5fd');
      final darkPrimaryFg = parseHex('#090d16');
      expect(
        _contrastRatio(darkAccent, darkSurface),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(darkPrimaryFg, darkAccent),
        greaterThanOrEqualTo(7.0),
      );

      // Verify dark-mode primary foreground token is defined and base .p does not overwrite it.
      expect(html, contains('--p:#fff'));
      expect(html, contains('--p:#090d16'));
      expect(html, isNot(contains('.p{color:#090d16}')));
    });

    test('DeepLinkBridge preserves share link fragment from Linux CLI args and clears on consume', () async {
      DeepLinkBridge.instance.resetForTesting();
      addTearDown(DeepLinkBridge.instance.resetForTesting);

      const shareUri =
          's3nomi://share/sh_AbCdEfGhIjKlMnOpQrStUv#ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcde';
      await DeepLinkBridge.instance.init(<String>['--some-flag', shareUri]);

      expect(DeepLinkBridge.instance.pendingUri.value, equals(shareUri));
      expect(DeepLinkBridge.instance.consumePendingUri(), equals(shareUri));
      expect(DeepLinkBridge.instance.pendingUri.value, isNull);
      expect(DeepLinkBridge.instance.consumePendingUri(), isNull);
    });

    test('Linux xdg scheme registration escapes Freedesktop Exec values, enforces idempotency, and refuses symlinks in temp XDG dirs', () {
      if (!Platform.isLinux) return;
      final clangCheck = Process.runSync('sh', <String>[
        '-c',
        'command -v clang++',
      ]);
      if (clangCheck.exitCode != 0) return;

      final tmpDir = Directory.systemTemp.createTempSync(
        's3nomi_xdg_reg_test_',
      );
      try {
        final testCpp = File('${tmpDir.path}/xdg_test.cc');
        testCpp.writeAsStringSync(r'''
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "xdg_scheme_registration.h"

namespace {

std::string ReadAll(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  assert(in.good());
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void WriteAll(const std::string& path, const std::string& data) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  assert(out.good());
  out << data;
  assert(out.good());
}

}  // namespace

int main(int argc, char** argv) {
  assert(argc == 2);
  const std::string root(argv[1]);

  // 1. Control-character & relative-path rejection.
  assert(s3nomi_xdg::EscapeDesktopExecPath("").empty());
  assert(s3nomi_xdg::EscapeDesktopExecPath("relative/s3nomi_app").empty());
  assert(s3nomi_xdg::EscapeDesktopExecPath("/opt/s3nomi\nExec=evil").empty());
  assert(s3nomi_xdg::EscapeDesktopExecPath(std::string("/opt/a\x01b", 8)).empty());

  // 2. Freedesktop v1.5 Exec= escaping (spaces, %, ", `, $, \).
  const std::string tricky = "/opt/My Apps/s3nomi 100% \"quoted\" `cmd` $HOME\\bin.AppImage";
  const std::string escaped = s3nomi_xdg::EscapeDesktopExecPath(tricky);
  assert(escaped ==
         "\"/opt/My Apps/s3nomi 100%% \\\\\"quoted\\\\\" \\\\`cmd\\\\` \\\\$HOME\\\\\\\\bin.AppImage\" %u");

  // 3. Ephemeral & dev path detection.
  assert(s3nomi_xdg::IsEphemeralAppImageMountOrCache("/tmp/.mount_s3nomiXYZ/usr/bin/s3nomi_app"));
  assert(s3nomi_xdg::IsEphemeralAppImageMountOrCache("/run/user/1000/s3nomi-appimage-1000/mounts/abc/AppRun"));
  assert(!s3nomi_xdg::IsEphemeralAppImageMountOrCache("/home/alice/Applications/s3nomi.AppImage"));
  assert(s3nomi_xdg::IsDevBuildOrTempPath("/home/alice/s3nomi_app/build/linux/x64/release/bundle/s3nomi_app"));
  assert(s3nomi_xdg::IsDevBuildOrTempPath("/tmp/s3nomi_app"));
  assert(!s3nomi_xdg::IsDevBuildOrTempPath("/home/alice/Applications/s3nomi.AppImage"));

  // 4. mimeapps.list parsing and upsert preserving unrelated sections.
  assert(!s3nomi_xdg::MimeAppsMapsSchemeToDesktop(
      "[Added Associations]\nx-scheme-handler/s3nomi=com.s3nomi.app.desktop\n",
      "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop"));
  assert(s3nomi_xdg::MimeAppsMapsSchemeToDesktop(
      "[Default Applications]\nx-scheme-handler/s3nomi=com.s3nomi.app.desktop\n",
      "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop"));
  assert(s3nomi_xdg::MimeAppsMapsSchemeToDesktop(
      "[Default Applications]\nx-scheme-handler/s3nomi=com.s3nomi.app.desktop;other.desktop;\n",
      "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop"));
  assert(!s3nomi_xdg::MimeAppsMapsSchemeToDesktop(
      "[Default Applications]\nx-scheme-handler/s3nomi=other.desktop;com.s3nomi.app.desktop;\n",
      "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop"));

  const std::string existing_mime =
      "[Added Associations]\n"
      "text/plain=org.example.editor.desktop;\n\n"
      "[Default Applications]\n"
      "text/plain=org.example.editor.desktop\n"
      "x-scheme-handler/s3nomi=old.desktop\n";
  const std::string updated_mime = s3nomi_xdg::UpsertMimeAppsDefault(
      existing_mime, "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop");
  assert(updated_mime.find("text/plain=org.example.editor.desktop\n") != std::string::npos);
  assert(updated_mime.find("x-scheme-handler/s3nomi=com.s3nomi.app.desktop\n") != std::string::npos);
  assert(updated_mime.find("old.desktop") == std::string::npos);

  const std::string appended_mime = s3nomi_xdg::UpsertMimeAppsDefault(
      "[Added Associations]\ntext/plain=a.desktop\n",
      "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop");
  assert(s3nomi_xdg::MimeAppsMapsSchemeToDesktop(
      appended_mime, "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop"));

  // 5. End-to-end registration into temp XDG_DATA_HOME / XDG_CONFIG_HOME.
  const std::string data_home = root + "/data_home";
  const std::string config_home = root + "/config_home";
  const std::string fake_app = root + "/My s3nomi 100%.AppImage";
  const std::string fake_icon = root + "/source_icon.png";
  WriteAll(fake_app, "#!/bin/sh\n");
  assert(::chmod(fake_app.c_str(), 0755) == 0);
  WriteAll(fake_icon, "FAKEPNGDATA");

  assert(s3nomi_xdg::RegisterLinuxUriSchemeHandlerWithPaths(
      fake_app, fake_icon, data_home, config_home, /*run_external_tools=*/false));

  const std::string desktop_path = data_home + "/applications/com.s3nomi.app.desktop";
  const std::string mime_path = config_home + "/mimeapps.list";
  const std::string icon_path = data_home + "/icons/hicolor/256x256/apps/com.s3nomi.app.png";

  const std::string desktop_body = ReadAll(desktop_path);
  assert(desktop_body.find("Exec=\"" + root + "/My s3nomi 100%%.AppImage\" %u\n") !=
         std::string::npos);
  assert(desktop_body.find("MimeType=x-scheme-handler/s3nomi;\n") != std::string::npos);
  assert(desktop_body.find("Icon=com.s3nomi.app\n") != std::string::npos);
  assert(s3nomi_xdg::MimeAppsMapsSchemeToDesktop(
      ReadAll(mime_path), "x-scheme-handler/s3nomi", "com.s3nomi.app.desktop"));
  assert(ReadAll(icon_path) == "FAKEPNGDATA");

  // 6. Idempotent fast-path preserves inode on second call.
  struct stat st_desktop_1{};
  struct stat st_mime_1{};
  assert(::stat(desktop_path.c_str(), &st_desktop_1) == 0);
  assert(::stat(mime_path.c_str(), &st_mime_1) == 0);
  assert(s3nomi_xdg::RegisterLinuxUriSchemeHandlerWithPaths(
      fake_app, fake_icon, data_home, config_home, /*run_external_tools=*/false));
  struct stat st_desktop_2{};
  struct stat st_mime_2{};
  assert(::stat(desktop_path.c_str(), &st_desktop_2) == 0);
  assert(::stat(mime_path.c_str(), &st_mime_2) == 0);
  assert(st_desktop_1.st_ino == st_desktop_2.st_ino);
  assert(st_mime_1.st_ino == st_mime_2.st_ino);

  // 7. Symlink refusal on desktop file and mimeapps.list.
  const std::string sym_data = root + "/sym_data";
  const std::string sym_cfg = root + "/sym_cfg";
  const std::string victim = root + "/victim.txt";
  WriteAll(victim, "UNTOUCHED");
  assert(::mkdir(sym_data.c_str(), 0700) == 0);
  assert(::mkdir((sym_data + "/applications").c_str(), 0700) == 0);
  assert(::mkdir(sym_cfg.c_str(), 0700) == 0);
  assert(::symlink(victim.c_str(), (sym_data + "/applications/com.s3nomi.app.desktop").c_str()) == 0);
  assert(!s3nomi_xdg::RegisterLinuxUriSchemeHandlerWithPaths(
      fake_app, fake_icon, sym_data, sym_cfg, /*run_external_tools=*/false));
  assert(ReadAll(victim) == "UNTOUCHED");

  const std::string sym_data_2 = root + "/sym_data_2";
  const std::string sym_cfg_2 = root + "/sym_cfg_2";
  assert(::mkdir(sym_data_2.c_str(), 0700) == 0);
  assert(::mkdir(sym_cfg_2.c_str(), 0700) == 0);
  assert(::symlink(victim.c_str(), (sym_cfg_2 + "/mimeapps.list").c_str()) == 0);
  assert(!s3nomi_xdg::RegisterLinuxUriSchemeHandlerWithPaths(
      fake_app, fake_icon, sym_data_2, sym_cfg_2, /*run_external_tools=*/false));
  assert(ReadAll(victim) == "UNTOUCHED");

  std::cout << "XDG_SCHEME_REGISTRATION_TEST_OK\n";
  return 0;
}
''');
        final testBin = '${tmpDir.path}/xdg_test';
        final compile = Process.runSync('clang++', <String>[
          '-std=c++17',
          '-Wall',
          '-Wextra',
          '-Werror',
          '-Ilinux/runner',
          'linux/runner/xdg_scheme_registration.cc',
          testCpp.path,
          '-o',
          testBin,
        ]);
        expect(
          compile.exitCode,
          equals(0),
          reason:
              'Failed to compile xdg_scheme_registration test:\n${compile.stdout}\n${compile.stderr}',
        );

        final run = Process.runSync(testBin, <String>[tmpDir.path]);
        expect(
          run.exitCode,
          equals(0),
          reason:
              'xdg_scheme_registration test failed:\n${run.stdout}\n${run.stderr}',
        );
        expect(
          run.stdout.toString(),
          contains('XDG_SCHEME_REGISTRATION_TEST_OK'),
        );

        final validateCheck = Process.runSync('sh', <String>[
          '-c',
          'command -v desktop-file-validate',
        ]);
        if (validateCheck.exitCode == 0) {
          final validateRes = Process.runSync('desktop-file-validate', <String>[
            '${tmpDir.path}/data_home/applications/com.s3nomi.app.desktop',
          ]);
          expect(
            validateRes.exitCode,
            equals(0),
            reason:
                'desktop-file-validate rejected generated .desktop:\n${validateRes.stdout}\n${validateRes.stderr}',
          );
        }
      } finally {
        if (tmpDir.existsSync()) {
          tmpDir.deleteSync(recursive: true);
        }
      }
    });
  });
}
