import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/shells/material_shell.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/folder_upload_coordinator.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/multipart_housekeeping.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/connection/connection_auth_controller.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_catalog_controller.dart';
import 'package:s3nomi_app/src/views/upload_studio/payload_studio_controller.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

const String _sharedBucketName = 'shared-account-vault';
const String _accountAAccessKey = 'AKIA_SWITCH_ISO_A';
const String _accountASecretKey = 'SECRET_SWITCH_ISO_KEY_A_2026';
const String _accountATenant = 'tenant-alpha';
const String _accountAPassphrase = 'AccountAlphaPassphrase!2026';

const String _accountBAccessKey = 'AKIA_SWITCH_ISO_B';
const String _accountBSecretKey = 'SECRET_SWITCH_ISO_KEY_B_2026';
const String _accountBTenant = 'tenant-beta';
const String _accountBPassphrase = 'AccountBetaPassphrase!2026';

ObjectMetadata _makeObjectMeta(String key, {int sizeBytes = 32}) {
  return ObjectMetadata(
    key: key,
    sizeBytes: BigInt.from(sizeBytes),
    lastModifiedEpochMs: 1766232000000,
    dataMap: 'spooled',
    batchOffset: BigInt.zero,
    fileLength: BigInt.from(sizeBytes),
    isStandalone: false,
  );
}

AppLocalizations _enL10n() => lookupAppLocalizations(const Locale('en'));

Future<String> _buildRecoveryKitJson({
  required String endpoint,
  required String tenant,
  required String bucket,
  required String accessKey,
  required String secretKey,
}) async {
  final seededHex = List<String>.filled(64, 'b').join();
  final seededWords = encodeVaultKeyBip39Words(vaultKeyHex: seededHex);
  final tmp = S3NomiSession(
    config: ConnectionConfig(
      endpoint: endpoint,
      tenant: tenant,
      bucket: bucket,
      accessKey: accessKey,
      secretKey: secretKey,
      passphrase: '',
    ),
  );
  try {
    await tmp.unlockWithBip39Phrase(
      endpoint: endpoint,
      tenant: tenant,
      bucket: bucket,
      accessKey: accessKey,
      secretKey: secretKey,
      bip39Phrase: seededWords.join(' '),
      posture: VaultUnlockPosture.coldKitOrGuardian,
    );
    return tmp.exportCompleteRecoveryKitBundle().kitJson;
  } finally {
    if (!tmp.isDisposed) tmp.dispose();
  }
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start(
      defaultPassphrase: _accountAPassphrase,
    );
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() {
    mockServer.reset();
    MultipartHousekeepingCoordinator.instance.sweepOverride = (
      session,
      bucket,
    ) async {};
    mockServer.registerKey(
      _accountAAccessKey,
      _accountASecretKey,
      tenant: _accountATenant,
    );
    mockServer.registerKey(
      _accountBAccessKey,
      _accountBSecretKey,
      tenant: _accountBTenant,
    );
    mockServer.setPersistentBuckets(<String>[_sharedBucketName]);
    mockServer.setExtraListedBuckets(<String>[_sharedBucketName]);
  });

  tearDown(() {
    MultipartHousekeepingCoordinator.instance.sweepOverride = null;
  });

  group('Session-context epoch isolation across credential switches', () {
    test('prepareSessionForCredentialMutation invalidates prior bucket generation even when bucket name is unchanged', () async {
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: _accountATenant,
          bucket: _sharedBucketName,
          accessKey: _accountAAccessKey,
          secretKey: _accountASecretKey,
          passphrase: _accountAPassphrase,
        ),
      );
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: _sharedBucketName);
      session.selectBucket(name: _sharedBucketName);

      final oldController = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: _sharedBucketName,
      );
      addTearDown(oldController.dispose);

      final capturedEpoch =
          ExplorerCatalogController.currentSessionContextEpoch(session);
      final capturedGen = oldController.bucketSwitchGeneration;
      expect(
        oldController.isSameBucketGeneration(_sharedBucketName, capturedGen),
        isTrue,
      );

      ExplorerCatalogController.prepareSessionForCredentialMutation(session);

      expect(
        ExplorerCatalogController.currentSessionContextEpoch(session),
        greaterThan(capturedEpoch),
      );
      expect(
        oldController.isSameBucketGeneration(_sharedBucketName, capturedGen),
        isFalse,
      );
      expect(session.currentBucket(), equals(_sharedBucketName));

      final replacementController = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: _sharedBucketName,
      );
      addTearDown(replacementController.dispose);
      expect(
        replacementController.isSameBucketGeneration(
          _sharedBucketName,
          replacementController.bucketSwitchGeneration,
        ),
        isTrue,
      );
    });

    test('switching accounts via ConnectionAuthController.verifyConnection aborts in-flight Account A upload loop with zero Account B writes', () async {
      final accountACfg = ConnectionConfig(
        endpoint: mockServer.endpoint,
        tenant: _accountATenant,
        bucket: _sharedBucketName,
        accessKey: _accountAAccessKey,
        secretKey: _accountASecretKey,
        passphrase: _accountAPassphrase,
      );
      final session = S3NomiSession(config: accountACfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: _sharedBucketName);
      session.selectBucket(name: _sharedBucketName);
      await session.warmVaultKey();
      AppPersistenceService.markGatewaySessionAuthenticated(session);

      final explorerController = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: _sharedBucketName,
      );
      addTearDown(explorerController.dispose);

      final authController = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
      );
      addTearDown(authController.dispose);

      // Seed Account A canary/epoch context as an already active vault session.
      mockServer.setGatewayTenantIdentity(tenantHeader: _accountBTenant);
      mockServer.clearRecordedRequests();

      final uploadGate = Completer<void>();
      final workerStarted = Completer<void>();
      final capturedGen = explorerController.bucketSwitchGeneration;
      var abortedBeforeSecondUpload = false;
      var secondUploadAttempted = false;

      Future<void> runAccountAUploadBatch() async {
        workerStarted.complete();
        await uploadGate.future;
        if (!explorerController.isSameBucketGeneration(
          _sharedBucketName,
          capturedGen,
        )) {
          abortedBeforeSecondUpload = true;
          return;
        }
        secondUploadAttempted = true;
        await session.uploadObjectWithOptions(
          key: 'account-a-leaked.txt',
          rawBytes: Uint8List.fromList(utf8.encode('must-never-land-in-b')),
          isSync: false,
          standalone: false,
          bucket: _sharedBucketName,
        );
      }

      final batchFuture = runAccountAUploadBatch();
      await workerStarted.future;

      // Populate Account B using the exact same bucket name.
      authController.endpointCtrl.text = mockServer.endpoint;
      authController.tenantCtrl.text = _accountBTenant;
      authController.bucketCtrl.text = _sharedBucketName;
      authController.accessKeyCtrl.text = _accountBAccessKey;
      authController.secretKeyCtrl.text = _accountBSecretKey;
      authController.passphraseCtrl.text = _accountBPassphrase;
      authController.confirmPassphraseCtrl.text = _accountBPassphrase;

      await authController.verifyConnection(
        resolveL10n: _enL10n,
        isMounted: () => true,
        announce: (_) {},
        onConnected: () {},
      );
      if (authController.awaitingNewVaultConfirmation) {
        authController.confirmPassphraseCtrl.text = _accountBPassphrase;
        await authController.verifyConnection(
          resolveL10n: _enL10n,
          isMounted: () => true,
          announce: (_) {},
          onConnected: () {},
        );
      }

      // Release suspended Account A worker after Account B credentials are active.
      uploadGate.complete();
      await batchFuture;

      expect(abortedBeforeSecondUpload, isTrue);
      expect(secondUploadAttempted, isFalse);

      final requests = await mockServer.getRecordedRequests();
      final accountBObjectOrEpochWrites = requests.where((req) {
        final auth = req.headers['authorization'] ?? '';
        final usesAccountB = auth.contains('Credential=$_accountBAccessKey/');
        final isWriteMethod = req.method == 'PUT' || req.method == 'POST';
        final isEpochOrObject =
            req.path.endsWith('/account-a-leaked.txt') ||
            req.path.endsWith('/.s3nomi-vault-epoch.v3');
        return usesAccountB && isWriteMethod && isEpochOrObject;
      }).toList();
      expect(accountBObjectOrEpochWrites, isEmpty);
    });

    test('importing an Account B recovery kit cancels Account A generation on shared bucket name', () async {
      final accountACfg = ConnectionConfig(
        endpoint: mockServer.endpoint,
        tenant: _accountATenant,
        bucket: _sharedBucketName,
        accessKey: _accountAAccessKey,
        secretKey: _accountASecretKey,
        passphrase: _accountAPassphrase,
      );
      final session = S3NomiSession(config: accountACfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: _sharedBucketName);
      session.selectBucket(name: _sharedBucketName);
      await session.warmVaultKey();

      final accountAExplorer = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: _sharedBucketName,
      );
      addTearDown(accountAExplorer.dispose);
      final capturedGen = accountAExplorer.bucketSwitchGeneration;
      final preEpoch = ExplorerCatalogController.currentSessionContextEpoch(
        session,
      );

      final authController = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
      );
      addTearDown(authController.dispose);

      final kitJson = await _buildRecoveryKitJson(
        endpoint: mockServer.endpoint,
        tenant: _accountBTenant,
        bucket: _sharedBucketName,
        accessKey: _accountBAccessKey,
        secretKey: _accountBSecretKey,
      );
      mockServer.setGatewayTenantIdentity(tenantHeader: _accountBTenant);
      mockServer.clearRecordedRequests();

      final kitBytes = Uint8List.fromList(utf8.encode(kitJson));
      await authController.importOnboardingKitFileBytes(
        kitBytes: kitBytes,
        resolveL10n: _enL10n,
        isMounted: () => true,
        announce: (_) {},
        onConnected: () {},
      );

      expect(
        ExplorerCatalogController.currentSessionContextEpoch(session),
        greaterThan(preEpoch),
      );
      expect(
        accountAExplorer.isSameBucketGeneration(_sharedBucketName, capturedGen),
        isFalse,
      );
      // Caller-supplied kit bytes must be scrubbed in finally.
      expect(kitBytes.every((b) => b == 0), isTrue);

      final requests = await mockServer.getRecordedRequests();
      final crossTenantEpochWrites = requests.where((req) {
        final auth = req.headers['authorization'] ?? '';
        return auth.contains('Credential=$_accountBAccessKey/') &&
            (req.method == 'PUT' || req.method == 'POST') &&
            req.path.endsWith('/.s3nomi-vault-epoch.v3');
      }).toList();
      expect(crossTenantEpochWrites, isEmpty);
    });
  });

  group('Deferred explorer disposal and tri-shell sync continuity', () {
    test('disposing superseded ExplorerCatalogController does not cancel replacement controller initial sync', () async {
      final cfg = ConnectionConfig(
        endpoint: mockServer.endpoint,
        tenant: _accountATenant,
        bucket: _sharedBucketName,
        accessKey: _accountAAccessKey,
        secretKey: _accountASecretKey,
        passphrase: _accountAPassphrase,
      );
      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: _sharedBucketName);
      session.selectBucket(name: _sharedBucketName);
      await session.warmVaultKey();

      mockServer.setGatewayTenantIdentity(tenantHeader: _accountATenant);
      mockServer.seedObject(
        session,
        _makeObjectMeta('docs/welcome.txt'),
        bucket: _sharedBucketName,
        addToSession: false,
      );
      mockServer.seedObject(
        session,
        _makeObjectMeta('docs/summary.txt'),
        bucket: _sharedBucketName,
        addToSession: false,
      );
      mockServer.seedObject(
        session,
        _makeObjectMeta('docs/page-three.txt'),
        bucket: _sharedBucketName,
        addToSession: false,
      );
      mockServer.setListPageSize(1);

      final oldController = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: _sharedBucketName,
      );

      // Mirror Flutter rebuild ordering: replacement controller initializes
      // and begins syncing BEFORE BuildOwner.finalizeTree() disposes old.
      final newController = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: _sharedBucketName,
      );
      addTearDown(newController.dispose);

      final syncFuture = newController.loadStateFromRust(syncGateway: true);
      oldController.dispose();
      await syncFuture;

      expect(newController.hasCompletedInitialSync, isTrue);
      expect(newController.gatewaySyncError, isNull);
      expect(
        session.listObjects().map((o) => o.key).toSet(),
        containsAll(<String>{'docs/welcome.txt', 'docs/summary.txt'}),
      );
    });

    testWidgets(
      'switching across MaterialShell, CupertinoShell, and FluentShell completes replacement explorer initial sync without cancellation',
      (tester) async {
        final cfg = ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: _accountATenant,
          bucket: _sharedBucketName,
          accessKey: _accountAAccessKey,
          secretKey: _accountASecretKey,
          passphrase: _accountAPassphrase,
        );
        final session = S3NomiSession(config: cfg);
        addTearDown(() {
          if (!session.isDisposed) session.dispose();
        });
        await tester.runAsync(() async {
          await session.addBucket(name: _sharedBucketName);
          session.selectBucket(name: _sharedBucketName);
          await session.warmVaultKey();
        });
        AppPersistenceService.markGatewaySessionAuthenticated(session);

        mockServer.setGatewayTenantIdentity(tenantHeader: _accountATenant);
        mockServer.seedObject(
          session,
          _makeObjectMeta('shell-sync-ok.txt'),
          bucket: _sharedBucketName,
          addToSession: false,
        );

        await tester.pumpWidget(
          MaterialShell(session: session, onThemeChanged: () {}),
        );
        await tester.pump();
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync(maxIterations: 25);
        expect(tester.takeException(), isNull);
        expect(
          (tester.state(
            find.byType(StorageExplorerView),
          ) as dynamic).debugHasCompletedInitialSync,
          isTrue,
        );

        await tester.pumpWidget(
          CupertinoShell(session: session, onThemeChanged: () {}),
        );
        await tester.pump();
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync(maxIterations: 25);
        expect(tester.takeException(), isNull);
        expect(
          (tester.state(
            find.byType(StorageExplorerView),
          ) as dynamic).debugHasCompletedInitialSync,
          isTrue,
        );

        await tester.pumpWidget(
          FluentShell(session: session, onThemeChanged: () {}),
        );
        await tester.pump();
        await tester.tap(find.byKey(AppKeys.navExplorer));
        await tester.pumpAndSettleAsync(maxIterations: 25);
        expect(tester.takeException(), isNull);

        final explorerState =
            tester.state(find.byType(StorageExplorerView)) as dynamic;
        expect(explorerState.debugSyncInProgress, isFalse);
        expect(explorerState.debugHasCompletedInitialSync, isTrue);
        expect(
          session.listObjects().map((o) => o.key).toSet(),
          contains('shell-sync-ok.txt'),
        );

        // Cleanly unmount so timers and listeners dispose before test teardown.
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pump();
        expect(tester.takeException(), isNull);
      },
    );

    test('deactivateStolenDeviceAccess credential rotation advances session-context epoch and invalidates pre-rotation explorer generations', () async {
      final rotateServer = await HttpServer.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      addTearDown(() => rotateServer.close(force: true));
      rotateServer.listen((HttpRequest req) async {
        if (req.method == 'POST' && req.uri.path == '/account/rotate-key') {
          await req.drain<void>();
          req.response
            ..statusCode = HttpStatus.ok
            ..headers.contentType = ContentType.json
            ..write(
              jsonEncode(<String, Object?>{
                'tenant_id': _accountATenant,
                'bucket': _sharedBucketName,
                'access_key': _accountBAccessKey,
                'secret_key': _accountBSecretKey,
                'endpoint_url': mockServer.endpoint,
              }),
            );
          await req.response.close();
        } else {
          req.response.statusCode = HttpStatus.notFound;
          await req.response.close();
        }
      });

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: _accountATenant,
          bucket: _sharedBucketName,
          accessKey: _accountAAccessKey,
          secretKey: _accountASecretKey,
          passphrase: _accountAPassphrase,
        ),
      );
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: _sharedBucketName);
      session.selectBucket(name: _sharedBucketName);
      await session.warmVaultKey();
      AppPersistenceService.markGatewaySessionAuthenticated(session);

      final explorerController = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: _sharedBucketName,
      );
      addTearDown(explorerController.dispose);

      final preGen = explorerController.bucketSwitchGeneration;
      final preEpoch = ExplorerCatalogController.currentSessionContextEpoch(
        session,
      );
      expect(
        explorerController.isSameBucketGeneration(_sharedBucketName, preGen),
        isTrue,
      );

      final authController = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
      );
      addTearDown(authController.dispose);
      final l10n = lookupAppLocalizations(const Locale('en'));

      final ok = await authController.deactivateStolenDeviceAccess(
        siteOrigin: 'http://127.0.0.1:${rotateServer.port}',
        localeCode: 'en',
        resolveL10n: () => l10n,
        isMounted: () => true,
        announce: (_) {},
      );
      expect(ok, isTrue);
      expect(session.getConfig().accessKey, equals(_accountBAccessKey));
      expect(
        ExplorerCatalogController.currentSessionContextEpoch(session),
        greaterThan(preEpoch),
      );
      expect(
        explorerController.isSameBucketGeneration(_sharedBucketName, preGen),
        isFalse,
      );
    });

    test('PayloadStudioController aborts both in-flight auto-encrypt uploads and pre-encrypted Account A payloads after in-place Account B switch on shared bucket', () async {
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: _accountATenant,
          bucket: _sharedBucketName,
          accessKey: _accountAAccessKey,
          secretKey: _accountASecretKey,
          passphrase: _accountAPassphrase,
        ),
      );
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: _sharedBucketName);
      session.selectBucket(name: _sharedBucketName);
      await session.warmVaultKey();
      AppPersistenceService.markGatewaySessionAuthenticated(session);

      final authController = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
      );
      addTearDown(authController.dispose);

      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_studio_switch_',
      );
      addTearDown(() => tempDir.deleteSync(recursive: true));
      final highEntropyFile = File('${tempDir.path}/uniform.bin')
        ..writeAsBytesSync(
          Uint8List.fromList(List<int>.generate(4096, (i) => i & 0xff)),
        );

      final warmEntered = Completer<void>();
      final warmRelease = Completer<void>();

      final studioInFlight = PayloadStudioController(
        session: session,
        bucket: _sharedBucketName,
        warmVaultKeyOverride: () async {
          if (!warmEntered.isCompleted) warmEntered.complete();
          await warmRelease.future;
        },
      );
      addTearDown(studioInFlight.dispose);
      final loaded = studioInFlight.loadLocalFileFromPath(highEntropyFile.path);
      expect(loaded, isA<PayloadStudioFileLoaded>());
      expect(studioInFlight.isEntropyValid, isTrue);
      expect(studioInFlight.isEncrypted, isFalse);

      final studioPreEncrypted = PayloadStudioController(
        session: session,
        bucket: _sharedBucketName,
        initialPlaintext: 'Account A plaintext sealed before switch',
      );
      addTearDown(studioPreEncrypted.dispose);
      final encRes = await studioPreEncrypted.encryptInPlace();
      expect(encRes, isA<PayloadStudioEncrypted>());

      final submitFuture = studioInFlight.submitUpload('studio-inflight.bin');
      await warmEntered.future;

      authController.endpointCtrl.text = mockServer.endpoint;
      authController.tenantCtrl.text = _accountBTenant;
      authController.bucketCtrl.text = _sharedBucketName;
      authController.accessKeyCtrl.text = _accountBAccessKey;
      authController.secretKeyCtrl.text = _accountBSecretKey;
      authController.passphraseCtrl.text = _accountBPassphrase;
      authController.confirmPassphraseCtrl.text = _accountBPassphrase;
      await authController.verifyConnection(
        resolveL10n: _enL10n,
        isMounted: () => true,
        announce: (_) {},
        onConnected: () {},
      );
      if (authController.awaitingNewVaultConfirmation) {
        authController.confirmPassphraseCtrl.text = _accountBPassphrase;
        await authController.verifyConnection(
          resolveL10n: _enL10n,
          isMounted: () => true,
          announce: (_) {},
          onConnected: () {},
        );
      }

      final postSwitchBaseline =
          (await mockServer.getRecordedRequests()).length;
      warmRelease.complete();
      final inFlightOutcome = await submitFuture;
      expect(inFlightOutcome, isA<PayloadStudioSubmitAborted>());

      final preEncOutcome = await studioPreEncrypted.submitUpload(
        'studio-preencrypted.bin',
      );
      expect(preEncOutcome, isA<PayloadStudioSubmitAborted>());

      final postRequests = (await mockServer.getRecordedRequests()).skip(
        postSwitchBaseline,
      );
      final accountBWrites = postRequests.where((req) {
        final auth = req.headers['authorization'] ?? '';
        return auth.contains('Credential=$_accountBAccessKey/') &&
            (req.method == 'PUT' || req.method == 'POST');
      }).toList();
      expect(accountBWrites, isEmpty);
      expect(
        session.listObjects().map((o) => o.key).toSet(),
        isNot(
          containsAll(<String>[
            'studio-inflight.bin',
            'studio-preencrypted.bin',
          ]),
        ),
      );
    });

    testWidgets(
      'SingleFileTransferService and FolderUploadCoordinator abort post-switch catalog and vault-epoch writes when switching to Account B mid-batch',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_coord_switch_',
        );
        addTearDown(() => tempDir.deleteSync(recursive: true));
        final file1 = File('${tempDir.path}/first-a.txt')
          ..writeAsStringSync('account A first file payload');
        final folderDir = Directory('${tempDir.path}/batch_folder')
          ..createSync();
        File('${folderDir.path}/item1.txt').writeAsStringSync('item1');
        File('${folderDir.path}/item2.txt').writeAsStringSync('item2');

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: _accountATenant,
            bucket: _sharedBucketName,
            accessKey: _accountAAccessKey,
            secretKey: _accountASecretKey,
            passphrase: _accountAPassphrase,
          ),
        );
        addTearDown(() {
          if (!session.isDisposed) session.dispose();
        });
        await tester.runAsync(() async {
          await session.addBucket(name: _sharedBucketName);
          session.selectBucket(name: _sharedBucketName);
          await session.warmVaultKey();
        });
        AppPersistenceService.markGatewaySessionAuthenticated(session);

        final explorerController = ExplorerCatalogController(
          session: session,
          explicitSelectedBucket: _sharedBucketName,
        );
        addTearDown(explorerController.dispose);
        final transferController = ExplorerTransferController();
        addTearDown(transferController.dispose);
        final authController = ConnectionAuthController(
          session: session,
          enableAutoPairingPollTimer: false,
        );
        addTearDown(authController.dispose);

        final host = ExplorerTransferHost(
          getSession: () => session,
          getBucketSwitchGeneration: () =>
              explorerController.bucketSwitchGeneration,
          getCurrentPrefix: () => '',
          setCurrentPrefixRaw: (_) {},
          getSubfolders: () => const <String>[],
          getFastMode: () => true,
          getSyncInProgress: () => false,
          getMaxWorkers: () => 2,
          isMounted: () => true,
          isSameBucketSession: explorerController.isSameBucketGeneration,
          refreshLocalState: explorerController.refreshLocalStateFromRust,
          loadStateFromRust: ({bool syncGateway = true}) async {},
          syncRemotePrefixIntoSession: (_, _) async {},
        );
        final singleService = SingleFileTransferService(
          host: host,
          controller: transferController,
        );
        final folderCoordinator = FolderUploadCoordinator(
          host: host,
          controller: transferController,
          singleFileService: singleService,
        );

        late BuildContext hostCtx;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: s3nomiSupportedLocales,
            home: Scaffold(
              body: Builder(
                builder: (ctx) {
                  hostCtx = ctx;
                  return const SizedBox.shrink();
                },
              ),
            ),
          ),
        );

        Future<void> switchSessionToAccountB({
          required String accessKey,
          required String secretKey,
          required String tenant,
          required String passphrase,
        }) async {
          authController.endpointCtrl.text = mockServer.endpoint;
          authController.tenantCtrl.text = tenant;
          authController.bucketCtrl.text = _sharedBucketName;
          authController.accessKeyCtrl.text = accessKey;
          authController.secretKeyCtrl.text = secretKey;
          authController.passphraseCtrl.text = passphrase;
          authController.confirmPassphraseCtrl.text = passphrase;
          await authController.verifyConnection(
            resolveL10n: _enL10n,
            isMounted: () => true,
            announce: (_) {},
            onConnected: () {},
          );
          if (authController.awaitingNewVaultConfirmation) {
            authController.confirmPassphraseCtrl.text = passphrase;
            await authController.verifyConnection(
              resolveL10n: _enL10n,
              isMounted: () => true,
              announce: (_) {},
              onConnected: () {},
            );
          }
        }

        // 1. SingleFileTransferService mid-batch switch after file 1 succeeds.
        var singleSwitchBaseline = 0;
        await tester.runAsync(() async {
          await singleService.pickAndUploadFiles(
            hostCtx,
            allowLinkSharing: false,
            pickNativeFilesOverride: () async => <PickedLocalFileEntry>[
              (
                name: 'first-a.txt',
                path: file1.path,
                readBytes: file1.readAsBytes,
              ),
              (
                name: 'second-never-b.txt',
                path: null,
                readBytes: () async {
                  await switchSessionToAccountB(
                    accessKey: _accountBAccessKey,
                    secretKey: _accountBSecretKey,
                    tenant: _accountBTenant,
                    passphrase: _accountBPassphrase,
                  );
                  singleSwitchBaseline =
                      (await mockServer.getRecordedRequests()).length;
                  return Uint8List.fromList(
                    utf8.encode('must-never-upload-under-b'),
                  );
                },
              ),
            ],
          );
        });

        final singlePostRequests = (await tester.runAsync(
          () => mockServer.getRecordedRequests(),
        ))!.skip(singleSwitchBaseline);
        expect(
          singlePostRequests.where((req) {
            final auth = req.headers['authorization'] ?? '';
            return auth.contains('Credential=$_accountBAccessKey/') &&
                (req.method == 'PUT' || req.method == 'POST');
          }),
          isEmpty,
        );
        expect(
          session.listObjects().map((o) => o.key).toSet(),
          isNot(contains('second-never-b.txt')),
        );

        // 2. FolderUploadCoordinator mid-batch switch during worker pool run.
        const accountCAccessKey = 'AKIA_SWITCH_ISO_C';
        const accountCSecretKey = 'SECRET_SWITCH_ISO_KEY_C_2026';
        var folderSwitchBaseline = 0;
        await tester.runAsync(() async {
          await folderCoordinator.pickAndUploadFolder(
            context: hostCtx,
            allowLinkSharing: false,
            onPickDirectory: () async => folderDir.path,
            directoryUploadPoolRunner:
                ({
                  required config,
                  required bucket,
                  required derivedVaultKey,
                  required filePaths,
                  required fileKeys,
                  required emptyFolderKeys,
                  required isFastMode,
                  required maxUploadWorkers,
                  required registerCancel,
                  required unregisterCancel,
                  required shouldAbort,
                  required onMessage,
                }) async {
                  // File 1 completes while still on Account B.
                  onMessage(
                    <String, Object?>{
                      'type': 'success',
                      'key': fileKeys.first,
                      'sizeBytes': 5,
                      'lastModifiedEpochMs': 1766232000000,
                      'dataMap': 'spooled',
                      'batchOffset': 0,
                      'fileLength': 5,
                      'isStandalone': false,
                    },
                    () {},
                    () => false,
                  );

                  // Switch in-place to Account C on `_sharedBucketName`.
                  await switchSessionToAccountB(
                    accessKey: accountCAccessKey,
                    secretKey: accountCSecretKey,
                    tenant: 'tenant-gamma',
                    passphrase: 'AccountGammaPassphrase!2026',
                  );
                  folderSwitchBaseline =
                      (await mockServer.getRecordedRequests()).length;

                  // Late worker messages from old pool must NOT mutate Account C's
                  // catalog or trigger `.s3nomi-vault-epoch.v3` advancement!
                  onMessage(
                    <String, Object?>{
                      'type': 'success',
                      'key': fileKeys.last,
                      'sizeBytes': 5,
                      'lastModifiedEpochMs': 1766232000000,
                      'dataMap': 'spooled',
                      'batchOffset': 0,
                      'fileLength': 5,
                      'isStandalone': false,
                    },
                    () {},
                    () => false,
                  );
                  onMessage(
                    <String, Object?>{
                      'type': 'done',
                      'uploadedCount': 1,
                      'errorCount': 0,
                      'totalCount': fileKeys.length,
                      'cancelled': true,
                      'createdEmptyFolders': <Map<String, Object?>>[
                        <String, Object?>{
                          'key': 'batch_folder/late_empty/',
                          'sizeBytes': 0,
                          'lastModifiedEpochMs': 1766232000000,
                          'dataMap': 'spooled',
                          'batchOffset': 0,
                          'fileLength': 0,
                        },
                      ],
                    },
                    () {},
                    () => true,
                  );
                  return true;
                },
          );
        });

        final folderPostRequests = (await tester.runAsync(
          () => mockServer.getRecordedRequests(),
        ))!.skip(folderSwitchBaseline);
        expect(
          folderPostRequests.where((req) {
            final auth = req.headers['authorization'] ?? '';
            return auth.contains('Credential=$accountCAccessKey/') &&
                (req.method == 'PUT' || req.method == 'POST');
          }),
          isEmpty,
        );
        final accountCKeys = session.listObjects().map((o) => o.key).toSet();
        expect(accountCKeys, isNot(contains(contains('item2.txt'))));
        expect(accountCKeys, isNot(contains('batch_folder/late_empty/')));
      },
    );
  });
}
