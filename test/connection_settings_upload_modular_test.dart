@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

// ignore: depend_on_referenced_packages
import 'package:cross_file/cross_file.dart';
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:file_picker/file_picker.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/shells/material_shell.dart';
import 'package:s3nomi_app/src/shells/shell_navigation_mixin.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/utils/multipart_housekeeping.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/connection/keyless_onboarding_card.dart'
    show KeylessOnboardingCard;
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/settings_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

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
    ConnectionAuthController.debugCustomSealedProfilePathOverride = null;
    KeychainPersistenceCard.debugColdKitPickerOverride = null;
    ColdRecoveryKitPosturePanel.debugGuardianSharesPickerOverride = null;
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
    mockServer.reset();
    AppPersistenceService.debugSetInstance(
      AppPersistenceService(
        prefs: InMemoryPreferencesBackend(),
        forceWebMode: false,
      ),
    );
  });

  tearDown(() {
    ConnectionView.debugDevServerEnabledOverride = null;
    ConnectionAuthController.debugCustomSealedProfilePathOverride = null;
    KeychainPersistenceCard.debugColdKitPickerOverride = null;
    ColdRecoveryKitPosturePanel.debugGuardianSharesPickerOverride = null;
    SaveCompleteRecoveryKitGateCard.debugSaveCompleteKitPathOverride = null;
    AppPersistenceService.debugSetInstance(null);
  });

  group('PayloadStudioController widget-free unit lifecycle & ingestion', () {
    test('defers S3NomiPayload disposal when disposed mid-warmVaultKey and disposes once idle', () async {
      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'studio-tenant',
          bucket: 'studio-bucket',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'StudioUnitPassphrase!2026',
        ),
      );
      addTearDown(session.dispose);

      final warmCompleter = Completer<void>();
      final controller = PayloadStudioController(
        session: session,
        bucket: 'studio-bucket',
        prefix: 'docs/',
        initialPlaintext: 'Confidential studio payload before warmVaultKey',
        warmVaultKeyOverride: () => warmCompleter.future,
      );

      expect(
        controller.defaultObjectKey(),
        equals('docs/confidential_document.txt'),
      );
      final initialHandle = controller.debugPayload;
      expect(initialHandle, isNotNull);
      expect(initialHandle!.isDisposed, isFalse);

      // Begin async encryption and dispose controller before warmVaultKey resolves
      final encryptFuture = controller.encryptInPlace();
      expect(controller.isPreparingCrypto, isTrue);
      expect(controller.isBusy, isTrue);

      controller.dispose();
      expect(controller.isDisposed, isTrue);
      // Handle MUST stay alive until the in-flight async operation exits!
      expect(
        initialHandle.isDisposed,
        isFalse,
        reason: 'S3NomiPayload must not dispose while warmVaultKey is still in flight',
      );

      warmCompleter.complete();
      final result = await encryptFuture;
      expect(result, isA<PayloadStudioCryptoAborted>());
      expect(
        initialHandle.isDisposed,
        isTrue,
        reason: 'S3NomiPayload must dispose deterministically once in-flight crypto exits',
      );
      expect(controller.hasPayload, isFalse);
    });

    test('defers S3NomiPayload disposal and scrubs mobile picker temp copy even when disposed mid-pick', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_studio_unit_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });
      final pickedFile = File('${tempDir.path}/picked_secret.txt')
        ..writeAsStringSync('Picked secret file contents');

      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);

      final pickCompleter = Completer<PlatformFile?>();
      final scrubCompleter = Completer<void>();
      final scrubbedPaths = <String>[];

      final controller = PayloadStudioController(
        session: session,
        bucket: 'studio-bucket',
        initialPlaintext: 'Initial buffer alive during picker',
        isWebOverride: () => false,
        pickNativeFileOverride: (_) => pickCompleter.future,
        scrubPickedTempPathOverride: (path) async {
          scrubbedPaths.add(path);
          await scrubCompleter.future;
        },
      );

      final initialHandle = controller.debugPayload!;
      final pickFuture = controller.browseLocalFile(dialogTitle: 'Select File');
      expect(controller.isPickingFile, isTrue);

      // Unmount/dispose while native OS file picker is still open
      controller.dispose();
      expect(initialHandle.isDisposed, isFalse);

      pickCompleter.complete(
        _UnitStubPlatformFile(
          name: 'picked_secret.txt',
          uri: Uri.file(pickedFile.path),
          syncLength: pickedFile.lengthSync(),
        ),
      );
      await Future<void>.delayed(Duration.zero);

      // Temp copy scrub MUST still be invoked and payload must wait until scrub finishes
      expect(scrubbedPaths, equals(<String>[pickedFile.path]));
      expect(initialHandle.isDisposed, isFalse);

      scrubCompleter.complete();
      final res = await pickFuture;
      expect(res, isA<PayloadStudioLoadCancelled>());
      expect(initialHandle.isDisposed, isTrue);

      // Also verify normal (mounted) pick keeps isBusy/isPickingFile true until scrub finishes,
      // and returns PayloadStudioLoadCancelled if disposed mid-scrub after fromFile succeeded!
      final scrubGate2 = Completer<void>();
      final controller2 = PayloadStudioController(
        session: session,
        bucket: 'studio-bucket',
        initialPlaintext: 'Initial buffer before mid-scrub dispose',
        isWebOverride: () => false,
        pickNativeFileOverride: (_) async => _UnitStubPlatformFile(
          name: 'picked_secret.txt',
          uri: Uri.file(pickedFile.path),
          syncLength: pickedFile.lengthSync(),
        ),
        scrubPickedTempPathOverride: (_) => scrubGate2.future,
      );
      final pickFuture2 = controller2.browseLocalFile(dialogTitle: 'Pick 2');
      await Future<void>.delayed(Duration.zero);
      expect(
        controller2.isPickingFile,
        isTrue,
        reason: 'isPickingFile must remain true while temp-copy scrub is still pending',
      );
      expect(controller2.isBusy, isTrue);
      expect(controller2.isExternalPayloadLoaded, isFalse);

      controller2.dispose();
      scrubGate2.complete();
      final res2 = await pickFuture2;
      expect(res2, isA<PayloadStudioLoadCancelled>());
      expect(controller2.hasPayload, isFalse);
    });

    test('enforces bounded stream cap, preserves filename whitespace, slices chunks, and uploads end-to-end without widgets', () async {
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_studio_e2e_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'studio-tenant',
          bucket: 'studio-bucket',
          accessKey: 'AKIA_MOCK_TEST',
          secretKey: 'SECRET_MOCK_TEST_KEY',
          passphrase: 'StudioUnitPassphrase!2026',
        ),
      );
      addTearDown(session.dispose);
      expect((await session.verifyAndConnect()).isConnected, isTrue);

      final controller = PayloadStudioController(
        session: session,
        bucket: 'studio-bucket',
        prefix: 'reports',
        initialPlaintext:
            'Low entropy repeating text AAAAAAAAAAAAAAAAAAAAAAAAAA',
        isWebOverride: () => false,
        maxPayloadBytesOverride: 4 * 1024 * 1024, // 4 MiB test cap
      );
      addTearDown(controller.dispose);

      // 1. Bounded stream halts immediately once > 4 MiB is observed and scrubs intermediate chunks
      var emitted = 0;
      final sourceChunk = Uint8List.fromList(
        List<int>.filled(1024 * 1024, 0x42),
      );
      final (merged, tooLarge) = await controller.readBoundedStreamBytes(
        Stream<List<int>>.fromIterable(
          Iterable<List<int>>.generate(10, (_) {
            emitted++;
            return sourceChunk;
          }),
        ),
        fileName: 'oversized.bin',
      );
      expect(merged, isNull);
      expect(tooLarge, isNotNull);
      expect(tooLarge!.maxMb, equals(4));
      expect(tooLarge.effectiveMb, equals(5));
      expect(emitted, equals(5));

      // 2. Low-entropy plaintext auto-seals in S3N\x03 envelope on submitUpload without entropy gating
      var plaintextAutoSealed = 0;
      final plaintextUpload = await controller.submitUpload(
        'reports/plaintext_auto_sealed.txt',
        onAutoEncrypted: () => plaintextAutoSealed++,
      );
      expect(plaintextUpload, isA<PayloadStudioSubmitUploaded>());
      expect(plaintextAutoSealed, equals(1));
      expect(controller.isEncrypted, isTrue);
      final downloadedPlain = await session.downloadObjectToPayload(
        key: 'reports/plaintext_auto_sealed.txt',
        bucket: 'studio-bucket',
      );
      try {
        expect(
          utf8.decode(downloadedPlain.intoBytes()),
          equals('Low entropy repeating text AAAAAAAAAAAAAAAAAAAAAAAAAA'),
        );
      } finally {
        if (!downloadedPlain.isDisposed) {
          downloadedPlain.dispose();
        }
      }

      // 3. Whitespace-padded local filename loads intact, slices preview chunk, and clears sliceInfo on encrypt
      final spacedPath = '${tempDir.path}/ spaced report .txt';
      final spacedPayload = List<int>.generate(
        512,
        (i) => (i * 37 + 11) & 0xFF,
      );
      File(spacedPath).writeAsBytesSync(spacedPayload, flush: true);

      final loaded = controller.loadLocalFileFromPath(spacedPath);
      expect(loaded, isA<PayloadStudioFileLoaded>());
      final loadedOk = loaded as PayloadStudioFileLoaded;
      expect(loadedOk.displayPathOrName, equals(spacedPath));
      expect(loadedOk.objectKey, equals('reports/ spaced report .txt'));

      final sliced = controller.slicePreviewChunk(
        formatSliceInfo: (prefix) => 'Chunk:$prefix',
      );
      expect(sliced, isA<PayloadStudioSliced>());
      expect(controller.sliceInfo, startsWith('Chunk:'));

      final encrypted = await controller.encryptInPlace();
      expect(encrypted, isA<PayloadStudioEncrypted>());
      expect(controller.isEncrypted, isTrue);
      expect(
        controller.sliceInfo,
        isNull,
        reason: 'Encrypting payload must clear stale slice preview info',
      );

      // 4. Invalid object key rejected before upload
      expect(
        await controller.submitUpload('.s3nomi-vault-canary.v3'),
        isA<PayloadStudioSubmitInvalidKey>(),
      );

      // 5. Valid upload round-trips cleanly
      final uploaded = await controller.submitUpload(loadedOk.objectKey);
      expect(uploaded, isA<PayloadStudioSubmitUploaded>());
      final item = (uploaded as PayloadStudioSubmitUploaded).item;
      expect(item.key, equals('reports/ spaced report .txt'));

      final downloaded = await session.downloadObjectToPayload(
        key: item.key,
        bucket: 'studio-bucket',
      );
      try {
        expect(
          downloaded.intoBytes(),
          equals(Uint8List.fromList(spacedPayload)),
        );
      } finally {
        if (!downloaded.isDisposed) {
          downloaded.dispose();
        }
      }

      // 6. High-entropy unencrypted file auto-seals via submitUpload and fires onAutoEncrypted once
      final highEntropyBytes = Uint8List.fromList(
        List<int>.generate(8192, (i) => i & 0xFF),
      );
      final highEntropyPath = '${tempDir.path}/raw_random.bin';
      File(highEntropyPath).writeAsBytesSync(highEntropyBytes, flush: true);
      expect(
        controller.loadLocalFileFromPath(highEntropyPath),
        isA<PayloadStudioFileLoaded>(),
      );
      expect(controller.isEncrypted, isFalse);

      var autoEncryptedCount = 0;
      final autoUploaded = await controller.submitUpload(
        'reports/raw_random.bin',
        onAutoEncrypted: () => autoEncryptedCount++,
      );
      expect(autoUploaded, isA<PayloadStudioSubmitUploaded>());
      expect(autoEncryptedCount, equals(1));

      // 7. Mid-upload syncTarget session swap aborts cleanly and resets isUploading/isBusy to false
      expect(
        controller.loadLocalFileFromPath(highEntropyPath),
        isA<PayloadStudioFileLoaded>(),
      );
      final swappedSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(swappedSession.dispose);

      final inFlightUpload = controller.submitUpload(
        'reports/mid_swap_upload.bin',
      );
      expect(controller.isUploading, isTrue);
      controller.syncTarget(
        session: swappedSession,
        bucket: 'other-bucket',
        prefix: 'other/',
      );
      final swapUploadRes = await inFlightUpload;
      expect(swapUploadRes, isA<PayloadStudioSubmitAborted>());
      expect(
        controller.isUploading,
        isFalse,
        reason: 'Mid-upload session swap must never wedge isUploading/isBusy',
      );
      expect(controller.isBusy, isFalse);
      expect(
        controller.isEncrypted,
        isFalse,
        reason: 'Old-session in-place ciphertext must be invalidated on session swap',
      );
      expect(
        await controller.submitUpload('other/contaminated.bin'),
        isA<PayloadStudioSubmitMissingVaultKey>(),
      );
    });
  });

  group('ConnectionAuthController & ConnectionView scoped per-field rebuilds', () {
    test('ConnectionAuthController performs zero structural notifications or FFI calls on unrelated field edits', () {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(session.dispose);

      final auth = ConnectionAuthController(
        session: session,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(auth.dispose);

      var structuralNotifications = 0;
      auth.addListener(() => structuralNotifications++);

      auth.tenantCtrl.text = 'tenant-one';
      auth.tenantCtrl.text = 'tenant-two';
      auth.bucketCtrl.text = 'bucket-alpha';
      auth.accessKeyCtrl.text = 'AKIA_123';
      auth.secretKeyCtrl.text = 'SK_456';
      auth.confirmPassphraseCtrl.text = 'confirm-typing';

      expect(
        structuralNotifications,
        equals(0),
        reason: 'Typing into form controllers must not trigger full-form ChangeNotifier rebuilds',
      );
      expect(auth.debugEndpointValidationCalls, equals(0));
      expect(auth.debugPassphraseStrengthCalls, equals(0));
      expect(auth.hasCredentialTextListenable.value, isTrue);
      expect(auth.hasPassphraseTextListenable.value, isFalse);

      // Repeated queries with unchanged text (e.g. cursor movement) hit memoized result
      expect(
        auth.isCleartextRemoteHttpEndpoint('http://198.51.100.42:9000'),
        isTrue,
      );
      expect(
        auth.isCleartextRemoteHttpEndpoint('http://198.51.100.42:9000'),
        isTrue,
      );
      expect(auth.debugEndpointValidationCalls, equals(1));

      final s1 = auth.evaluateStrengthCached('CorrectHorseBatteryStaple!99');
      final s2 = auth.evaluateStrengthCached('CorrectHorseBatteryStaple!99');
      expect(s1.rating, equals(PassphraseRating.strong));
      expect(s2.rating, equals(s1.rating));
      expect(auth.debugPassphraseStrengthCalls, equals(1));

      // Mid-flight session swap isolates stale sessionA verifyConnection from clobbering sessionB
      final sessionB = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'tenant-b',
          bucket: 'bucket-b',
          accessKey: 'AKIA_B',
          secretKey: 'SK_B',
          passphrase: 'PassphraseSessionB!2026',
        ),
      );
      addTearDown(sessionB.dispose);

      auth.endpointCtrl.text = mockServer.endpoint;
      auth.tenantCtrl.text = 'test-tenant';
      auth.bucketCtrl.text = 'swap-race-bucket';
      auth.accessKeyCtrl.text = 'AKIA_MOCK_TEST';
      auth.secretKeyCtrl.text = 'SECRET_MOCK_TEST_KEY';
      auth.passphraseCtrl.text = 'SwapRacePass!2026';

      var connectedCallbacks = 0;
      final inFlightConnect = auth.verifyConnection(
        resolveL10n: () => lookupAppLocalizations(const Locale('en')),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCallbacks++,
      );
      expect(auth.isConnecting, isTrue);

      // Swap sessionA -> sessionB before inFlightConnect resolves
      auth.syncWithWidgetUpdate(
        nextSession: sessionB,
        sessionOrRevisionChanged: true,
      );
      expect(auth.isConnecting, isFalse);
      expect(auth.tenantCtrl.text, equals('tenant-b'));
      expect(auth.bucketCtrl.text, equals('bucket-b'));

      return inFlightConnect.then((_) async {
        expect(connectedCallbacks, equals(0));
        expect(auth.tenantCtrl.text, equals('tenant-b'));
        expect(auth.bucketCtrl.text, equals('bucket-b'));
        expect(sessionB.getConfig().tenant, equals('tenant-b'));
        expect(sessionB.getConfig().bucket, equals('bucket-b'));
        expect(sessionB.getConfig().accessKey, equals('AKIA_B'));

        // Same-session securityRevision bump mid-flight also clears isConnecting without wedging isBusy
        auth.endpointCtrl.text = mockServer.endpoint;
        auth.tenantCtrl.text = 'test-tenant';
        auth.bucketCtrl.text = 'same-session-rev-bucket';
        auth.accessKeyCtrl.text = 'AKIA_MOCK_TEST';
        auth.secretKeyCtrl.text = 'SECRET_MOCK_TEST_KEY';
        auth.passphraseCtrl.text = 'SameSessionRevPass!2026';

        final sameSessionConnect = auth.verifyConnection(
          resolveL10n: () => lookupAppLocalizations(const Locale('en')),
          isMounted: () => true,
          announce: (_) {},
          onConnected: () => connectedCallbacks++,
        );
        expect(auth.isConnecting, isTrue);
        auth.syncWithWidgetUpdate(
          nextSession: sessionB,
          sessionOrRevisionChanged: true,
        );
        expect(auth.isConnecting, isFalse);
        expect(auth.isBusy, isFalse);
        await sameSessionConnect;
        expect(auth.isConnecting, isFalse);
        expect(auth.isBusy, isFalse);
        expect(connectedCallbacks, equals(0));

        // Stale-epoch completeResetLocalDevSandbox refuses to wipe swapped session
        expect(
          auth.completeResetLocalDevSandbox(
            expectedSession: session,
            expectedEpoch: auth.sessionEpoch - 1,
            port: 59999,
            l10n: lookupAppLocalizations(const Locale('en')),
          ),
          isFalse,
        );
      });
    });

    testWidgets(
      'ConnectionView incurs zero full-form rebuilds across keystrokes while updating endpoint, strength, match, and keychain buttons',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: '',
            bucket: '',
            accessKey: '',
            secretKey: '',
            passphrase: '',
          ),
        );
        addTearDown(session.dispose);

        var formBuilds = 0;
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                enableDevServerOverride: false,
                onFormBuilt: () => formBuilds++,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();

        var baselineBuilds = formBuilds;
        expect(find.byKey(AppKeys.insecureEndpointWarning), findsNothing);
        expect(find.byKey(AppKeys.radioPostureSealedProfile), findsNothing);
        expect(find.byKey(AppKeys.radioPostureEphemeral), findsNothing);
        expect(find.byKey(AppKeys.btnSaveSealedLocalProfile), findsNothing);
        expect(find.byKey(AppKeys.btnLockVault), findsNothing);
        expect(find.byKey(AppKeys.btnForgetCredentials), findsNothing);

        // Type cleartext remote HTTP endpoint -> warning appears with ZERO full-form rebuilds!
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();
        baselineBuilds = formBuilds;
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          'http://198.51.100.25:9000',
        );
        await tester.pump();
        expect(find.byKey(AppKeys.insecureEndpointWarning), findsOneWidget);
        expect(formBuilds, equals(baselineBuilds));

        // Type secure HTTPS endpoint -> warning disappears with ZERO full-form rebuilds!
        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.pump();
        expect(find.byKey(AppKeys.insecureEndpointWarning), findsNothing);
        expect(formBuilds, equals(baselineBuilds));

        // Type tenant, bucket, accessKey, secretKey, and strong passphrase -> ZERO full-form rebuilds!
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'test-tenant');
        await tester.pump();
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'fresh-modular-vault',
        );
        await tester.pump();
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MOCK_TEST',
        );
        await tester.pump();
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
        await tester.pump();
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'Modular-Strong-Passphrase!2026',
        );
        await tester.pump();

        expect(
          formBuilds,
          equals(baselineBuilds),
          reason: 'Keystrokes across all 6 fields must cause zero full-form ConnectionView rebuilds',
        );
        expect(
          find.descendant(
            of: find.byKey(AppKeys.passphraseStrengthBadge),
            matching: find.text('Strong Zero-Knowledge Vault'),
          ),
          findsOneWidget,
        );
        // Keychain Lock Vault button dynamically enabled without full-form rebuild; Forget Credentials removed!
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<OutlinedButton>(find.byKey(AppKeys.btnLockVault))
              .onPressed,
          isNotNull,
        );
        expect(find.byKey(AppKeys.btnForgetCredentials), findsNothing);

        // Connect to uninitialized bucket -> structural transition renders confirm field
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.inputConfirmPassphrase), findsOneWidget);
        expect(find.byKey(AppKeys.passphraseConfirmMatchBadge), findsOneWidget);
        final confirmPhaseBuilds = formBuilds;

        // Typing mismatch then exact match into confirm field -> badge updates with ZERO full-form rebuilds!
        await tester.enterText(
          find.byKey(AppKeys.inputConfirmPassphrase),
          'Wrong-Pass',
        );
        await tester.pump();
        expect(formBuilds, equals(confirmPhaseBuilds));
        expect(
          find.descendant(
            of: find.byKey(AppKeys.passphraseConfirmMatchBadge),
            matching: find.text('Passphrases Do Not Match'),
          ),
          findsOneWidget,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputConfirmPassphrase),
          'Modular-Strong-Passphrase!2026',
        );
        await tester.pump();
        expect(formBuilds, equals(confirmPhaseBuilds));
        expect(
          find.descendant(
            of: find.byKey(AppKeys.passphraseConfirmMatchBadge),
            matching: find.text('Passphrases Match'),
          ),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'SettingsView Lock Vault and Forget Credentials wipe RAM secrets across securityRevision bumps',
      (tester) async {
        addTearDown(() => AppPersistenceService.debugSetInstance(null));
        await tester.binding.setSurfaceSize(const Size(1024, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(
          prefs: prefs,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(service);

        final session = S3NomiSession(
          config: mockServer.config(bucket: 'lock-forget-bucket'),
        );
        addTearDown(session.dispose);
        await tester.runAsync(() => session.warmVaultKey());
        expect(session.hasVaultKey(), isTrue);

        var securityRevision = 0;
        var activeIndex = 1;
        late StateSetter setHostState;
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: StatefulBuilder(
              builder: (context, setState) {
                setHostState = setState;
                return Scaffold(
                  body: IndexedStack(
                    index: activeIndex,
                    children: [
                      ConnectionView(
                        session: session,
                        securityRevision: securityRevision,
                        enableDevServerOverride: false,
                        onVaultLocked: () => setHostState(() {
                          securityRevision++;
                          activeIndex = 0;
                        }),
                        onConnected: () {},
                      ),
                      SettingsView(
                        session: session,
                        onVaultLocked: () => setHostState(() {
                          securityRevision++;
                          activeIndex = 0;
                        }),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final securityTab = find.byKey(AppKeys.settingsCategorySecurity);
        await tester.ensureVisible(securityTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(securityTab);
        await tester.pumpAndSettleAsync();

        final lockBtn = find.byKey(AppKeys.btnSettingsLockVault);
        await tester.ensureVisible(lockBtn);
        await tester.tap(lockBtn);
        await tester.pumpAndSettleAsync();
        expect(securityRevision, equals(1));
        expect(activeIndex, equals(0));
        expect(session.hasVaultKey(), isFalse);
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.tap(find.byKey(AppKeys.connectionTabAdvanced));
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputPassphrase))
              .controller
              ?.text,
          isEmpty,
        );

        // Settings no longer exposes the removed Forget Credentials button.
        setHostState(() => activeIndex = 1);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnSettingsForgetCredentials), findsNothing);
        expect(find.byKey(AppKeys.btnSettingsLockVault), findsOneWidget);
        expect(securityRevision, equals(1));
        expect(session.hasVaultKey(), isFalse);
      },
    );

    testWidgets(
      'Active vault session reseal panel hides login tabs and posture radios across Material, Cupertino, and Fluent without 375dp/2.0x overflow and preserves >= 48dp hit targets',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: 'https://s3.example.test',
            tenant: 'ui-tenant',
            bucket: 'ui-bucket',
            accessKey: 'AKIA_UI_TEST',
            secretKey: 'SECRET_UI_TEST',
            passphrase: 'Strong-Ui-Test-Passphrase!2026',
          ),
        );
        addTearDown(session.dispose);
        await tester.runAsync(() => session.warmVaultKey());
        session.setGatewaySessionActive(active: true);

        for (final locale in const [Locale('en'), Locale('ar')]) {
          for (final brightness in const [Brightness.light, Brightness.dark]) {
            for (final system in const [
              AppDesignSystem.material,
              AppDesignSystem.cupertino,
              AppDesignSystem.fluent,
            ]) {
              session.setDesignSystem(system: system);
              final theme = ThemeColors.buildMaterialTheme(
                getPresetDetails(preset: AppColorPreset.oceanBlue),
                brightness,
              );
              final fluentTheme = ThemeColors.buildFluentTheme(
                getPresetDetails(preset: AppColorPreset.oceanBlue),
                brightness,
              );
              await tester.pumpWidget(
                MediaQuery(
                  data: const MediaQueryData(
                    size: Size(375, 812),
                    textScaler: TextScaler.linear(2.0),
                  ),
                  child: MaterialApp(
                    key: UniqueKey(),
                    locale: locale,
                    theme: theme,
                    localizationsDelegates: const [
                      fluent.FluentLocalizations.delegate,
                      cupertino.DefaultCupertinoLocalizations.delegate,
                      ...s3nomiLocalizationsDelegates,
                    ],
                    supportedLocales: AppLocalizations.supportedLocales,
                    home: fluent.FluentTheme(
                      data: fluentTheme,
                      child: Scaffold(
                        body: ConnectionView(
                          session: session,
                          isShellSessionAuthenticated: true,
                          enableDevServerOverride: false,
                          onConnected: () {},
                        ),
                      ),
                    ),
                  ),
                ),
              );
              await tester.pumpAndSettleAsync();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'Active vault session card must not overflow (${locale.languageCode}, ${brightness.name}, ${system.name})',
              );

              expect(find.byKey(AppKeys.radioPostureColdKit), findsNothing);
              expect(
                find.byKey(AppKeys.radioPostureSealedProfile),
                findsNothing,
              );
              expect(find.byKey(AppKeys.radioPostureEphemeral), findsNothing);
              expect(find.byKey(AppKeys.connectionTabSignIn), findsNothing);
              expect(find.byKey(AppKeys.connectionTabAdvanced), findsNothing);
              expect(find.byKey(AppKeys.connectionTabRecovery), findsNothing);
              expect(
                find.byKey(AppKeys.btnUnlockSealedLocalProfile),
                findsNothing,
              );
              expect(
                find.byKey(AppKeys.panelActiveVaultSession),
                findsOneWidget,
              );

              final l10n = AppLocalizations.of(
                tester.element(find.byType(ConnectionView)),
              )!;
              expect(
                find.text(l10n.allowLowEntropyTabletPinSwitchLabel),
                findsOneWidget,
              );
              expect(find.byKey(AppKeys.btnForgetCredentials), findsNothing);
              for (final controlKey in const [
                AppKeys.switchAllowLowEntropyTabletPin,
                AppKeys.btnSaveSealedLocalProfile,
                AppKeys.btnDeleteSealedLocalProfile,
                AppKeys.btnLockVault,
              ]) {
                final ctrlFinder = find.byKey(controlKey);
                expect(ctrlFinder, findsOneWidget);
                expect(
                  tester.getSize(ctrlFinder).height,
                  greaterThanOrEqualTo(48),
                );
              }
            }
          }
        }
      },
    );

    testWidgets(
      'SaveCompleteRecoveryKitGateCard & Web Posture 2 switch render cleanly across Material, Cupertino, and Fluent at 375dp / 2.0x in EN & AR RTL with >= 48dp targets',
      (tester) async {
        addTearDown(() => AppPersistenceService.debugSetInstance(null));
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final webService = AppPersistenceService(
          prefs: InMemoryPreferencesBackend(),
          forceWebMode: true,
        );
        AppPersistenceService.debugSetInstance(webService);

        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'gate-tenant',
            bucket: 'gate-bucket',
            accessKey: 'AKIA_GATE_KEY',
            secretKey: 'SECRET_GATE_KEY',
            passphrase: '',
          ),
        );
        addTearDown(session.dispose);
        final seededHex = List<String>.filled(64, 'b').join();
        final words = encodeVaultKeyBip39Words(vaultKeyHex: seededHex);
        await tester.runAsync(
          () => session.unlockWithBip39Phrase(
            endpoint: mockServer.endpoint,
            tenant: 'gate-tenant',
            bucket: 'gate-bucket',
            accessKey: 'AKIA_GATE_KEY',
            secretKey: 'SECRET_GATE_KEY',
            bip39Phrase: words.join(' '),
            posture: VaultUnlockPosture.sealedLocalProfile,
          ),
        );

        for (final locale in const [Locale('en'), Locale('ar')]) {
          for (final brightness in const [Brightness.light, Brightness.dark]) {
            for (final system in const [
              AppDesignSystem.material,
              AppDesignSystem.cupertino,
              AppDesignSystem.fluent,
            ]) {
              session.setDesignSystem(system: system);
              final theme = ThemeColors.buildMaterialTheme(
                getPresetDetails(preset: AppColorPreset.oceanBlue),
                brightness,
              );
              final fluentTheme = ThemeColors.buildFluentTheme(
                getPresetDetails(preset: AppColorPreset.oceanBlue),
                brightness,
              );
              await tester.pumpWidget(
                MediaQuery(
                  data: const MediaQueryData(
                    size: Size(375, 812),
                    textScaler: TextScaler.linear(2.0),
                  ),
                  child: MaterialApp(
                    key: UniqueKey(),
                    locale: locale,
                    theme: theme,
                    localizationsDelegates: const [
                      fluent.FluentLocalizations.delegate,
                      cupertino.DefaultCupertinoLocalizations.delegate,
                      ...s3nomiLocalizationsDelegates,
                    ],
                    supportedLocales: AppLocalizations.supportedLocales,
                    home: fluent.FluentTheme(
                      data: fluentTheme,
                      child: Scaffold(
                        body: SingleChildScrollView(
                          padding: const EdgeInsets.all(24),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              SaveCompleteRecoveryKitGateCard(
                                session: session,
                                isBusy: false,
                                onConfirmAndUnlock: () async {},
                              ),
                              const SizedBox(height: 16),
                              SealedLocalProfilePosturePanel(
                                session: session,
                                isBusy: false,
                                canSaveSealedProfileListenable:
                                    ValueNotifier<bool>(true),
                                allowLowEntropyTabletPin: false,
                                lowEntropyPinWarningActive: false,
                                webSealedProfileConsent: false,
                                hasSavedSealedProfile: false,
                                onAllowLowEntropyTabletPinChanged: (_) {},
                                onWebSealedProfileConsentChanged: (_) {},
                                onUnlockSealedProfile: (_) async {},
                                onSealAndSaveLocalProfile: (_) async => false,
                                onWipeSealedLocalProfile: () async {},
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              );
              await tester.pumpAndSettleAsync();
              expect(
                tester.takeException(),
                isNull,
                reason:
                    'Gate card and Web Sealed Profile panel must not overflow (${locale.languageCode}, ${brightness.name}, ${system.name})',
              );

              final l10n = AppLocalizations.of(
                tester.element(find.byType(SaveCompleteRecoveryKitGateCard)),
              )!;
              expect(
                find.text(l10n.webSealedProfileOptInSwitchLabel),
                findsOneWidget,
              );

              expect(
                find.byKey(AppKeys.btnShowBip39RecoveryWords),
                findsNothing,
              );
              expect(
                find.byKey(AppKeys.cardBip39RecoveryWordsList),
                findsNothing,
              );
              expect(
                find.byKey(AppKeys.bannerRecoveryKitPlaintextNotice),
                findsOneWidget,
              );

              for (final key in const [
                AppKeys.btnDownloadCompleteRecoveryKit,
                AppKeys.checkboxConfirmRecoveryKitSaved,
                AppKeys.btnConfirmAndUnlockUploads,
                AppKeys.switchWebSealedProfileOptIn,
              ]) {
                final finder = find.byKey(key);
                expect(finder, findsOneWidget);
                expect(tester.getSize(finder).height, greaterThanOrEqualTo(48));
              }

              // Tapping checkbox toggles across all 3 shells without error.
              await tester.ensureVisible(
                find.byKey(AppKeys.checkboxConfirmRecoveryKitSaved),
              );
              await tester.tap(
                find.byKey(AppKeys.checkboxConfirmRecoveryKitSaved),
              );
              await tester.pumpAndSettleAsync();
              expect(tester.takeException(), isNull);
            }
          }
        }
      },
    );

    testWidgets(
      'Posture 1 Guardian controls surface formatted guardianInsufficientShares and guardianShareCorrupt errors without unlocking',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final guardianSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(guardianSession.dispose);

        var connectedCount = 0;
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );
        final guardianAuth = ConnectionAuthController(
          session: guardianSession,
          enableAutoPairingPollTimer: false,
        );
        addTearDown(guardianAuth.dispose);
        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ListenableBuilder(
                listenable: guardianAuth,
                builder: (ctx, _) => SingleChildScrollView(
                  child: Column(
                    children: [
                      if (guardianAuth.statusMessage != null)
                        Container(
                          key: AppKeys.statusBanner,
                          child: Text(guardianAuth.statusMessage!),
                        ),
                      ColdRecoveryKitPosturePanel(
                        session: guardianSession,
                        isBusy: guardianAuth.isBusy,
                        onImportKitPath: (kitPath) =>
                            guardianAuth.importColdRecoveryKitFromPath(
                              kitPath: kitPath,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onImportKitBytes: (kitBytes) =>
                            guardianAuth.importColdRecoveryKitFromBytes(
                              kitBytes: kitBytes,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onUnlockWithBip39: (phrase) =>
                            guardianAuth.unlockWithBip39(
                              bip39Phrase: phrase,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onUnlockWithGuardianShares: (shareInputs) =>
                            guardianAuth.unlockWithGuardianShares(
                              shareInputs: shareInputs,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onLocalError: (msg) =>
                            guardianAuth.reportPostureError(msg, (_) {}),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.btnPickColdGuardianShares), findsOneWidget);
        expect(find.byKey(AppKeys.inputColdGuardianShares), findsOneWidget);
        expect(find.byKey(AppKeys.btnUnlockColdGuardianShares), findsOneWidget);

        // 1) Submitting < 2 shares (empty input) -> guardianInsufficientShares
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockColdGuardianShares),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockColdGuardianShares));
        await tester.pumpAndSettleAsync();

        expect(connectedCount, equals(0));
        expect(guardianSession.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining(
              'At least 2 guardian shares are required',
            ),
          ),
          findsOneWidget,
        );

        // 2) Picking 1 share via picker override -> surfaces formatted Guardian error
        ColdRecoveryKitPosturePanel.debugGuardianSharesPickerOverride =
            () async => <Uint8List>[
              Uint8List.fromList(utf8.encode('S3NOMI://GUARDIAN/V1/one')),
            ];
        await tester.ensureVisible(
          find.byKey(AppKeys.btnPickColdGuardianShares),
        );
        await tester.tap(find.byKey(AppKeys.btnPickColdGuardianShares));
        await tester.pumpAndSettleAsync();
        expect(
          find.textContaining('guardian-1.s3nomi-guardian'),
          findsOneWidget,
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockColdGuardianShares),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockColdGuardianShares));
        await tester.pumpAndSettleAsync();
        expect(connectedCount, equals(0));
        expect(guardianSession.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);

        // 3) Invalid share URI lines -> formatted guardianShareCorrupt error
        ColdRecoveryKitPosturePanel.debugGuardianSharesPickerOverride = null;
        await tester.ensureVisible(find.byKey(AppKeys.inputColdGuardianShares));
        await tester.enterText(
          find.byKey(AppKeys.inputColdGuardianShares),
          'S3NOMI://GUARDIAN/V1/corrupt-share-alpha\nS3NOMI://GUARDIAN/V1/corrupt-share-beta',
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockColdGuardianShares),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockColdGuardianShares));
        await tester.pumpAndSettleAsync();
        expect(connectedCount, equals(0));
        expect(guardianSession.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);

        // 4) Invalid JSON kit -> also parsed cleanly and surfaces guardianShareCorrupt
        await tester.enterText(
          find.byKey(AppKeys.inputColdGuardianShares),
          '{"v":1,"corrupt":true}',
        );
        await tester.pump();
        await tester.tap(find.byKey(AppKeys.btnUnlockColdGuardianShares));
        await tester.pumpAndSettleAsync();
        expect(connectedCount, equals(0));
        expect(guardianSession.hasVaultKey(), isFalse);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);

        // 5) Spanish locale verifies localizedSummary prefix for both guardianInsufficientShares and guardianShareCorrupt
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            locale: const Locale('es'),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ListenableBuilder(
                listenable: guardianAuth,
                builder: (ctx, _) => SingleChildScrollView(
                  child: Column(
                    children: [
                      if (guardianAuth.statusMessage != null)
                        Container(
                          key: AppKeys.statusBanner,
                          child: Text(guardianAuth.statusMessage!),
                        ),
                      ColdRecoveryKitPosturePanel(
                        session: guardianSession,
                        isBusy: guardianAuth.isBusy,
                        onImportKitPath: (kitPath) =>
                            guardianAuth.importColdRecoveryKitFromPath(
                              kitPath: kitPath,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onImportKitBytes: (kitBytes) =>
                            guardianAuth.importColdRecoveryKitFromBytes(
                              kitBytes: kitBytes,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onUnlockWithBip39: (phrase) =>
                            guardianAuth.unlockWithBip39(
                              bip39Phrase: phrase,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onUnlockWithGuardianShares: (shareInputs) =>
                            guardianAuth.unlockWithGuardianShares(
                              shareInputs: shareInputs,
                              resolveL10n: () => ctx.l10n,
                              isMounted: () => ctx.mounted,
                              announce: (_) {},
                              onConnected: () => connectedCount++,
                            ),
                        onLocalError: (msg) =>
                            guardianAuth.reportPostureError(msg, (_) {}),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        final esL10n = AppLocalizations.of(
          tester.element(find.byType(ColdRecoveryKitPosturePanel)),
        )!;

        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockColdGuardianShares),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockColdGuardianShares));
        await tester.pumpAndSettleAsync();
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining(
              S3nomiErrorFormatter.localizedSummary(
                S3nomiErrorCode.guardianInsufficientShares,
                esL10n,
              ),
            ),
          ),
          findsOneWidget,
        );

        await tester.ensureVisible(find.byKey(AppKeys.inputColdGuardianShares));
        await tester.enterText(
          find.byKey(AppKeys.inputColdGuardianShares),
          'S3NOMI://GUARDIAN/V1/invalid-share-es',
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockColdGuardianShares),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockColdGuardianShares));
        await tester.pumpAndSettleAsync();
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining(
              S3nomiErrorFormatter.localizedSummary(
                S3nomiErrorCode.guardianShareCorrupt,
                esL10n,
              ),
            ),
          ),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'Posture 1 unlocks with "m": "claim" kit token & BIP-39 words, blocks "m": "conn" split-brain against existing canary, and enforces mandatory Save Your Complete Recovery Kit Gate on empty bucket',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1024, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final initializedBucket = 'conn-split-brain-bucket';
        final seededHex = List<String>.filled(64, 'a').join();
        final seededWords = encodeVaultKeyBip39Words(vaultKeyHex: seededHex);
        final existingSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: initializedBucket,
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: '',
          ),
        );
        addTearDown(existingSession.dispose);
        mockServer.registerKey('AKIA_MOCK_TEST', 'SECRET_MOCK_TEST_KEY');
        await tester.runAsync(() async {
          await existingSession.unlockWithBip39Phrase(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: initializedBucket,
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            bip39Phrase: seededWords.join(' '),
            posture: VaultUnlockPosture.coldKitOrGuardian,
          );
          await existingSession.initializeBucketVaultCanary(
            bucket: initializedBucket,
          );
        });
        final bundle = existingSession.exportCompleteRecoveryKitBundle();

        // 1) "m": "claim" setup token + file picker + 24-word BIP-39 unlock
        final claimSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(claimSession.dispose);
        var claimConnected = 0;
        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );
        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: claimSession,
                enableDevServerOverride: false,
                onConnected: () => claimConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();

        final claimL10n = AppLocalizations.of(
          tester.element(find.byType(ConnectionView)),
        )!;
        final onboardingFinder = find.byKey(AppKeys.cardKeylessOnboarding);
        expect(
          find.byKey(AppKeys.bannerRecoveryKitPlaintextNotice),
          findsNothing,
        );
        expect(find.byKey(AppKeys.inputColdBip39Phrase), findsNothing);
        expect(find.byKey(AppKeys.btnUnlockWithBip39), findsNothing);
        await tester.enterText(
          find
              .descendant(
                of: onboardingFinder,
                matching: find.byType(TextField),
              )
              .first,
          bundle.setupToken,
        );
        final importKitBtn = find
            .descendant(
              of: onboardingFinder,
              matching: find.text(claimL10n.importColdRecoveryKitButton),
            )
            .last;
        await tester.ensureVisible(importKitBtn);
        await tester.tap(importKitBtn);
        await tester.pumpAndSettleAsync();

        expect(claimSession.hasVaultKey(), isTrue);
        expect(claimSession.isRecoveryKitBackupRequired(), isFalse);
        expect(
          claimSession.getUnlockPosture(),
          equals(VaultUnlockPosture.sealedLocalProfile),
        );
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.cardSaveCompleteRecoveryKitGate),
          findsNothing,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSkipInitialProfileSeal),
        );
        await tester.tap(find.byKey(AppKeys.btnSkipInitialProfileSeal));
        await tester.pumpAndSettleAsync();
        expect(claimConnected, equals(1));

        // 2) "m": "conn" against already-initialized bucket -> inline single-passphrase unlock card (no split-brain rejection!)
        final existingConnKitJson = jsonEncode(<String, Object?>{
          'v': 1,
          'm': 'conn',
          'ep': mockServer.endpoint,
          'tid': 'test-tenant',
          'bkt': initializedBucket,
          'ak': 'AKIA_MOCK_TEST',
          'sk': 'SECRET_MOCK_TEST_KEY',
          'pm': 'siv',
        });
        final connExistingSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(connExistingSession.dispose);
        var connExistingConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: connExistingSession,
                enableDevServerOverride: false,
                onConnected: () => connExistingConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find
              .descendant(
                of: onboardingFinder,
                matching: find.byType(TextField),
              )
              .first,
          existingConnKitJson,
        );
        final existingImportBtn = find
            .descendant(
              of: onboardingFinder,
              matching: find.text(claimL10n.importColdRecoveryKitButton),
            )
            .last;
        await tester.ensureVisible(existingImportBtn);
        await tester.tap(existingImportBtn);
        await tester.pumpAndSettleAsync();

        expect(connExistingConnected, equals(0));
        expect(connExistingSession.hasVaultKey(), isFalse);
        expect(
          find.byKey(AppKeys.cardSaveCompleteRecoveryKitGate),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.cardConnVaultPassphraseSetup),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          findsNothing,
        );
        // Entering a passphrase against a vk-initialized canary must fail closed and keep the card open.
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultPassphrase),
          'Correct-Horse-Battery-Staple-Claim-Test!',
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSubmitConnVaultPassphrase),
        );
        await tester.tap(find.byKey(AppKeys.btnSubmitConnVaultPassphrase));
        await tester.pumpAndSettleAsync();
        expect(connExistingConnected, equals(0));
        expect(connExistingSession.hasVaultKey(), isFalse);
        expect(
          find.byKey(AppKeys.cardConnVaultPassphraseSetup),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);

        // 3) "m": "conn" against fresh empty account/bucket -> inline new-vault passphrase setup with confirm + auto profile seal
        final freshConnServer = await tester.runAsync(
          () => MockS3Server.start(),
        );
        addTearDown(freshConnServer!.stop);
        const freshConnBucket = 'fresh-conn-gate-bucket';
        expect(
          await freshConnServer.getStoredObjectBytes(
            freshConnBucket,
            '.s3nomi-vault-canary.v3',
          ),
          isNull,
        );
        final freshConnKitJson = jsonEncode(<String, Object?>{
          'v': 1,
          'm': 'conn',
          'ep': freshConnServer.endpoint,
          'tid': 'test-tenant',
          'bkt': freshConnBucket,
          'ak': 'AKIA_MOCK_TEST',
          'sk': 'SECRET_MOCK_TEST_KEY',
          'pm': 'siv',
        });
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_conn_kit_gate_'),
        );
        final prevProfileOverride =
            ConnectionAuthController.debugCustomSealedProfilePathOverride;
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            '${tmpDir!.path}/conn-sealed.s3nomi-profile.v3';
        addTearDown(() async {
          ConnectionAuthController.debugCustomSealedProfilePathOverride =
              prevProfileOverride;
          if (tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        final pickedConnFile = File('${tmpDir.path}/provisioned.s3nomi-kit')
          ..writeAsStringSync(freshConnKitJson);
        KeylessOnboardingCard.debugKitFilePickerOverride = () async =>
            PickedColdRecoveryKitFile(
              fileName: 'provisioned.s3nomi-kit',
              filePath: pickedConnFile.path,
            );
        addTearDown(
          () => KeylessOnboardingCard.debugKitFilePickerOverride = null,
        );

        final freshSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(freshSession.dispose);
        var freshConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: freshSession,
                enableDevServerOverride: false,
                onConnected: () => freshConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();

        final pickKitBtn = find
            .descendant(
              of: onboardingFinder,
              matching: find.text(claimL10n.importColdRecoveryKitButton),
            )
            .last;
        await tester.ensureVisible(pickKitBtn);
        await tester.tap(pickKitBtn);
        await tester.pumpAndSettleAsync();

        expect(freshConnected, equals(0));
        expect(
          find.byKey(AppKeys.cardSaveCompleteRecoveryKitGate),
          findsNothing,
        );
        expect(
          find.byKey(AppKeys.cardConnVaultPassphraseSetup),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          findsOneWidget,
        );

        // Pre-canary seal validation guard rejects weak passphrase BEFORE writing canary!
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultPassphrase),
          'weak',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          'weak',
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSubmitConnVaultPassphrase),
        );
        await tester.tap(find.byKey(AppKeys.btnSubmitConnVaultPassphrase));
        await tester.pumpAndSettleAsync();
        expect(freshConnected, equals(0));
        expect(
          await freshConnServer.getStoredObjectBytes(
            freshConnBucket,
            '.s3nomi-vault-canary.v3',
          ),
          isNull,
        );

        // Strong matching passphrase initializes canary, auto-seals .s3nomi-profile.v3, and connects without double-prompt!
        const strongConnPassphrase = 'Cobalt-Harbor-Lantern-Compass-92!';
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultPassphrase),
          strongConnPassphrase,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          strongConnPassphrase,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSubmitConnVaultPassphrase),
        );
        await tester.tap(find.byKey(AppKeys.btnSubmitConnVaultPassphrase));
        await tester.pumpAndSettleAsync();

        expect(freshConnected, equals(1));
        expect(freshSession.isRecoveryKitBackupRequired(), isFalse);
        expect(
          find.byKey(AppKeys.bannerInitialProfileSealPrompt),
          findsNothing,
        );
        expect(
          await freshConnServer.getStoredObjectBytes(
            freshConnBucket,
            '.s3nomi-vault-canary.v3',
          ),
          isNotNull,
        );
        expect(
          File('${tmpDir.path}/conn-sealed.s3nomi-profile.v3').existsSync(),
          isTrue,
        );

        // 4) Reconnecting a 2nd device to that passphrase-initialized bucket shows single passphrase field and unlocks!
        final reconnectSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(reconnectSession.dispose);
        var reconnectConnected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: reconnectSession,
                enableDevServerOverride: false,
                onConnected: () => reconnectConnected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnOnboardingTabImportKit),
        );
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabImportKit));
        await tester.pumpAndSettleAsync();
        final reconnectPickBtn = find
            .descendant(
              of: onboardingFinder,
              matching: find.text(claimL10n.importColdRecoveryKitButton),
            )
            .last;
        await tester.ensureVisible(reconnectPickBtn);
        await tester.tap(reconnectPickBtn);
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.cardConnVaultPassphraseSetup),
          findsOneWidget,
        );
        expect(
          find.byKey(AppKeys.inputConnVaultConfirmPassphrase),
          findsNothing,
        );
        await tester.enterText(
          find.byKey(AppKeys.inputConnVaultPassphrase),
          strongConnPassphrase,
        );
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSubmitConnVaultPassphrase),
        );
        await tester.tap(find.byKey(AppKeys.btnSubmitConnVaultPassphrase));
        await tester.pumpAndSettleAsync();
        expect(reconnectConnected, equals(1));
        expect(reconnectSession.hasVaultKey(), isTrue);
      },
    );

    testWidgets(
      'Posture 2 seals/unlocks .s3nomi-profile.v3 with verbatim passphrase, warns on low-entropy tablet PIN & Web opt-in, surfaces epoch downgrade banner, and wipes profile cleanly',
      (tester) async {
        addTearDown(() => AppPersistenceService.debugSetInstance(null));
        await tester.binding.setSurfaceSize(const Size(1024, 1200));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_profile_widget_'),
        );
        addTearDown(() async {
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        final profilePath = '${tmpDir!.path}/custom.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            profilePath;

        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(
          prefs: prefs,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(service);

        final session1 = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'seal-tenant',
            bucket: 'seal-bucket',
            accessKey: 'AKIA_SEAL_KEY',
            secretKey: 'SECRET_SEAL_KEY',
            passphrase: 'Seal-Master-Passphrase!2026',
          ),
        );
        addTearDown(session1.dispose);
        await tester.runAsync(() => session1.warmVaultKey());
        session1.setGatewaySessionActive(active: true);

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session1,
                isShellSessionAuthenticated: true,
                enableDevServerOverride: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.panelActiveVaultSession), findsOneWidget);
        expect(find.byKey(AppKeys.connectionTabSignIn), findsNothing);
        expect(find.byKey(AppKeys.btnUnlockSealedLocalProfile), findsNothing);

        // Weak 6-digit PIN is blocked unless dedicated tablet toggle is enabled.
        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          '123456',
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSaveSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnSaveSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(File(profilePath).existsSync(), isFalse);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining('too weak'),
          ),
          findsOneWidget,
        );

        // Enabling tablet PIN toggle reveals visible low-entropy warning banner.
        await tester.ensureVisible(
          find.byKey(AppKeys.switchAllowLowEntropyTabletPin),
        );
        await tester.tap(find.byKey(AppKeys.switchAllowLowEntropyTabletPin));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.bannerLowEntropyTabletPinWarning),
          findsOneWidget,
        );

        // Turn off tablet PIN toggle and seal with a strong verbatim passphrase (leading & trailing spaces preserved).
        await tester.tap(find.byKey(AppKeys.switchAllowLowEntropyTabletPin));
        await tester.pumpAndSettleAsync();
        const verbatimLocalPass = '  LocalSeal-Pass!2026  ';
        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          verbatimLocalPass,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSaveSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnSaveSealedLocalProfile));
        await tester.pumpAndSettleAsync();

        expect(File(profilePath).existsSync(), isTrue);
        expect(
          (await service.loadSnapshot()).vaultUnlockPosture,
          equals(VaultUnlockPosture.sealedLocalProfile),
        );

        // Unlock into a brand-new amnesic session using exact verbatim passphrase.
        // Simulate unset/0 maxSeenSecurityEpoch before startup restore to verify
        // restorePreferencesIntoSession does NOT prematurely bump it before unlock.
        await prefs.setString(
          AppPersistenceService.prefKeyMaxSeenSecurityEpoch,
          '0',
        );
        final session2 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(session2.dispose);
        final preUnlockSnap = await service.restorePreferencesIntoSession(
          session2,
        );
        expect(preUnlockSnap.maxSeenSecurityEpoch, isNull);
        expect(await service.getPersistedMinAllowedUnlockEpoch(), isNull);
        var session2Connected = 0;
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session2,
                enableDevServerOverride: false,
                onConnected: () => session2Connected++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();

        // Wrong trimmed variant must NOT decrypt!
        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          verbatimLocalPass.trim(),
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(session2.hasVaultKey(), isFalse);
        expect(session2Connected, equals(0));

        // Exact verbatim passphrase unlocks RAM secrets + vault key (note mockServer stopped/unverified? no mockServer is running with registered key? Let's verify local profile offline unpack + fields!)
        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          verbatimLocalPass,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockSealedLocalProfile),
        );
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnUnlockSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(session2.hasVaultKey(), isTrue);
        expect(session2.getConfig().accessKey, equals('AKIA_SEAL_KEY'));
        expect(session2.getConfig().secretKey, equals('SECRET_SEAL_KEY'));
        expect(
          (await service.loadSnapshot()).maxSeenSecurityEpoch,
          equals(getCompiledSecurityEpoch()),
        );
        expect(
          await service.getPersistedMinAllowedUnlockEpoch(),
          equals(getCompiledSecurityEpoch()),
        );

        // Epoch downgrade scenario: persisted maxSeenSecurityEpoch > profile's SECURITY_EPOCH surfaces downgrade alert banner + dismiss!
        await prefs.setString(
          AppPersistenceService.prefKeyMaxSeenSecurityEpoch,
          '${getCompiledSecurityEpoch() + 50}',
        );
        final session3 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(session3.dispose);
        await service.restorePreferencesIntoSession(session3);
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session3,
                enableDevServerOverride: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          verbatimLocalPass,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockSealedLocalProfile));
        await tester.pumpAndSettleAsync();

        expect(session3.hasVaultKey(), isFalse);
        expect(
          find.byKey(AppKeys.bannerSecurityEpochDowngrade),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: find.byKey(AppKeys.statusBanner),
            matching: find.textContaining('security epoch'),
          ),
          findsOneWidget,
        );
        expect(
          (await service.loadSnapshot()).securityEpochDowngradeDetected,
          isTrue,
        );

        await tester.ensureVisible(
          find.byKey(AppKeys.btnDismissSecurityEpochDowngrade),
        );
        await tester.tap(find.byKey(AppKeys.btnDismissSecurityEpochDowngrade));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.bannerSecurityEpochDowngrade), findsNothing);
        expect(
          (await service.loadSnapshot()).securityEpochDowngradeDetected,
          isFalse,
        );

        // While logged out on the unlock-only saved-profile panel, Wipe Sealed Local Profile is hidden.
        expect(
          find.byKey(AppKeys.panelUnlockSavedLocalProfile),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.btnDeleteSealedLocalProfile), findsNothing);
        expect(File(profilePath).existsSync(), isTrue);

        // From an active logged-in session, Wipe opens confirmation warning dialog first; Cancel preserves the file.
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session1,
                isShellSessionAuthenticated: true,
                enableDevServerOverride: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDeleteSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnDeleteSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.dialogConfirmWipeSealedLocalProfile),
          findsOneWidget,
        );
        expect(File(profilePath).existsSync(), isTrue);
        await tester.tap(find.byKey(AppKeys.btnCancelWipeSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(
          find.byKey(AppKeys.dialogConfirmWipeSealedLocalProfile),
          findsNothing,
        );
        expect(File(profilePath).existsSync(), isTrue);

        // Confirming wipe deletes the file safely and shows positive acknowledgement.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDeleteSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnDeleteSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnConfirmWipeSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(File(profilePath).existsSync(), isFalse);
        expect(
          find.byKey(AppKeys.bannerSealedProfileWipeFeedback),
          findsOneWidget,
        );
        final wipeL10n = AppLocalizations.of(
          tester.element(find.byType(ConnectionView)),
        )!;
        expect(
          find.descendant(
            of: find.byKey(AppKeys.bannerSealedProfileWipeFeedback),
            matching: find.text(wipeL10n.wipeSealedProfileSuccessMessage),
          ),
          findsOneWidget,
        );

        // Wiping again when already absent shows the distinct already-clean acknowledgement.
        await tester.ensureVisible(
          find.byKey(AppKeys.btnDeleteSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnDeleteSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        await tester.tap(find.byKey(AppKeys.btnConfirmWipeSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(
          find.descendant(
            of: find.byKey(AppKeys.bannerSealedProfileWipeFeedback),
            matching: find.text(wipeL10n.wipeSealedProfileAlreadyCleanMessage),
          ),
          findsOneWidget,
        );

        // Active raw-ciphertext offline manifest recovery (sessionHasKey == false) hides reseal controls
        // while keeping Wipe Sealed Local Profile visible.
        final ciphertextManifestSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(ciphertextManifestSession.dispose);
        expect(ciphertextManifestSession.hasVaultKey(), isFalse);
        final passFlag = ValueNotifier<bool>(false);
        final credFlag = ValueNotifier<bool>(false);
        final saveFlag = ValueNotifier<bool>(false);
        addTearDown(() {
          passFlag.dispose();
          credFlag.dispose();
          saveFlag.dispose();
        });
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: KeychainPersistenceCard(
                  session: ciphertextManifestSession,
                  unlockPosture: VaultUnlockPosture.sealedLocalProfile,
                  isActiveSession: true,
                  isManifestRecoveryActive: true,
                  allowLowEntropyTabletPin: false,
                  lowEntropyPinWarningActive: false,
                  webSealedProfileConsent: false,
                  hasSavedSealedProfile: false,
                  isBusy: false,
                  hasPassphraseTextListenable: passFlag,
                  hasCredentialTextListenable: credFlag,
                  canSaveSealedProfileListenable: saveFlag,
                  onUnlockPostureChanged: (_) {},
                  onAllowLowEntropyTabletPinChanged: (_) {},
                  onWebSealedProfileConsentChanged: (_) {},
                  onUnlockSealedProfile: (_) async {},
                  onSealAndSaveLocalProfile: (_) async => false,
                  onWipeSealedLocalProfile: () async {},
                  onLockVault: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnDeleteSealedLocalProfile), findsOneWidget);
        expect(find.byKey(AppKeys.inputLocalUnlockPassphrase), findsNothing);
        expect(find.byKey(AppKeys.btnSaveSealedLocalProfile), findsNothing);
        expect(
          find.byKey(AppKeys.switchAllowLowEntropyTabletPin),
          findsNothing,
        );
        expect(find.byKey(AppKeys.switchWebSealedProfileOptIn), findsNothing);
        expect(
          find.byKey(AppKeys.btnExitOfflineRecoveryFromConnection),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.btnForgetCredentials), findsNothing);

        // Active decrypted offline manifest recovery (sessionHasKey == true) keeps both reseal
        // controls and Wipe Sealed Local Profile visible.
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: KeychainPersistenceCard(
                  session: session1,
                  unlockPosture: VaultUnlockPosture.sealedLocalProfile,
                  isActiveSession: true,
                  isManifestRecoveryActive: true,
                  allowLowEntropyTabletPin: false,
                  lowEntropyPinWarningActive: false,
                  webSealedProfileConsent: false,
                  hasSavedSealedProfile: false,
                  isBusy: false,
                  hasPassphraseTextListenable: passFlag,
                  hasCredentialTextListenable: credFlag,
                  canSaveSealedProfileListenable: saveFlag,
                  onUnlockPostureChanged: (_) {},
                  onAllowLowEntropyTabletPinChanged: (_) {},
                  onWebSealedProfileConsentChanged: (_) {},
                  onUnlockSealedProfile: (_) async {},
                  onSealAndSaveLocalProfile: (_) async => false,
                  onWipeSealedLocalProfile: () async {},
                  onLockVault: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnDeleteSealedLocalProfile), findsOneWidget);
        expect(find.byKey(AppKeys.inputLocalUnlockPassphrase), findsOneWidget);
        expect(find.byKey(AppKeys.btnSaveSealedLocalProfile), findsOneWidget);
        expect(find.byKey(AppKeys.btnForgetCredentials), findsNothing);

        // Web Posture 2 opt-in disclosure blocks save until explicit switch consent is toggled on.
        final webPrefs = InMemoryPreferencesBackend();
        final webService = AppPersistenceService(
          prefs: webPrefs,
          forceWebMode: true,
        );
        AppPersistenceService.debugSetInstance(webService);
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session1,
                isShellSessionAuthenticated: true,
                enableDevServerOverride: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.panelActiveVaultSession), findsOneWidget);
        expect(
          find.byKey(AppKeys.bannerWebSealedProfileDisclosure),
          findsOneWidget,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          verbatimLocalPass,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSaveSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnSaveSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(await webService.loadWebOptInSealedProfileBytes(), isNull);

        await tester.ensureVisible(
          find.byKey(AppKeys.switchWebSealedProfileOptIn),
        );
        await tester.tap(find.byKey(AppKeys.switchWebSealedProfileOptIn));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnSaveSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnSaveSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(await webService.loadWebOptInSealedProfileBytes(), isNotNull);

        // Web unlock with unset maxSeenSecurityEpoch succeeds and bumps epoch,
        // while persisted epoch > compiledEpoch still fails closed with downgrade banner.
        await webPrefs.remove(
          AppPersistenceService.prefKeyMaxSeenSecurityEpoch,
        );
        final webSession2 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(webSession2.dispose);
        final webPreUnlockSnap = await webService.restorePreferencesIntoSession(
          webSession2,
        );
        expect(webPreUnlockSnap.maxSeenSecurityEpoch, isNull);
        expect(await webService.getPersistedMinAllowedUnlockEpoch(), isNull);
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: webSession2,
                enableDevServerOverride: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          verbatimLocalPass,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(webSession2.hasVaultKey(), isTrue);
        expect(
          (await webService.loadSnapshot()).maxSeenSecurityEpoch,
          equals(getCompiledSecurityEpoch()),
        );

        await webPrefs.setString(
          AppPersistenceService.prefKeyMaxSeenSecurityEpoch,
          '${getCompiledSecurityEpoch() + 50}',
        );
        final webSession3 = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(webSession3.dispose);
        await webService.restorePreferencesIntoSession(webSession3);
        await tester.pumpWidget(
          MaterialApp(
            key: UniqueKey(),
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: webSession3,
                enableDevServerOverride: false,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.connectionTabSignIn));
        await tester.tap(find.byKey(AppKeys.connectionTabSignIn));
        await tester.pumpAndSettleAsync();
        await tester.enterText(
          find.byKey(AppKeys.inputLocalUnlockPassphrase),
          verbatimLocalPass,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnUnlockSealedLocalProfile),
        );
        await tester.tap(find.byKey(AppKeys.btnUnlockSealedLocalProfile));
        await tester.pumpAndSettleAsync();
        expect(webSession3.hasVaultKey(), isFalse);
        expect(
          find.byKey(AppKeys.bannerSecurityEpochDowngrade),
          findsOneWidget,
        );
      },
    );
  });

  group('SettingsView modular sub-cards, VaultSessionActions parity & 2.0x narrow responsiveness', () {
    testWidgets(
      'SettingsQuotaCard, SettingsRadioTile, SettingsDiagnosticsCard, and VaultSessionActions work across shells without overflow at 375dp / 2.0x in EN & ES',
      (tester) async {
        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: 'settings-bucket',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: 'SettingsVaultPass!2026',
          ),
        );
        addTearDown(session.dispose);
        await tester.runAsync(() async {
          await session.initializeBucketVaultCanary(bucket: 'settings-bucket');
          await session.verifyAndConnect();
        });

        final diagnosticScope =
            'modular_30_18_${DateTime.now().microsecondsSinceEpoch}';
        AppDiagnosticLogger.debugSetInstance(
          AppDiagnosticLogger(scope: diagnosticScope),
        );
        addTearDown(() {
          AppDiagnosticLogger.instance.clear();
          AppDiagnosticLogger.debugSetInstance(null);
        });

        final theme = ThemeColors.buildMaterialTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );
        final fluentTheme = ThemeColors.buildFluentTheme(
          getPresetDetails(preset: AppColorPreset.oceanBlue),
          Brightness.light,
        );

        // Verify narrow 375dp @ 2.0x text scaling across EN & ES and all 3 shells
        await tester.binding.setSurfaceSize(const Size(375, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        for (final locale in const [Locale('en'), Locale('es')]) {
          for (final system in [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            session.setDesignSystem(system: system);
            await tester.pumpWidget(
              MediaQuery(
                data: const MediaQueryData(
                  size: Size(375, 900),
                  textScaler: TextScaler.linear(2.0),
                ),
                child: MaterialApp(
                  key: UniqueKey(),
                  locale: locale,
                  theme: theme,
                  localizationsDelegates: const [
                    fluent.FluentLocalizations.delegate,
                    cupertino.DefaultCupertinoLocalizations.delegate,
                    ...s3nomiLocalizationsDelegates,
                  ],
                  supportedLocales: AppLocalizations.supportedLocales,
                  home: fluent.FluentTheme(
                    data: fluentTheme,
                    child: Scaffold(body: SettingsView(session: session)),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'SettingsView must not overflow at 375dp / 2.0x (${locale.languageCode}, ${system.name})',
            );
            expect(find.byKey(AppKeys.layoutPrefAuto), findsOneWidget);
            expect(find.byKey(AppKeys.designSystemAuto), findsOneWidget);

            final storageTab = find.byKey(AppKeys.settingsCategoryStorage);
            await tester.ensureVisible(storageTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(storageTab);
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'SettingsView Storage overflow at 375dp / 2.0x (${locale.languageCode}, ${system.name})',
            );
            expect(find.byKey(AppKeys.cardStorageQuota), findsOneWidget);
            expect(find.byKey(AppKeys.textQuotaStats), findsOneWidget);

            final diagTab = find.byKey(AppKeys.settingsCategoryDiagnostics);
            await tester.ensureVisible(diagTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(diagTab);
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  'SettingsView Diagnostics overflow at 375dp / 2.0x (${locale.languageCode}, ${system.name})',
            );
            expect(find.byKey(AppKeys.cardDiagnosticLogs), findsOneWidget);
          }
        }

        // Verify SettingsDiagnosticsCard scoped ListenableBuilder updates live when logs arrive
        await tester.binding.setSurfaceSize(const Size(900, 900));
        session.setDesignSystem(system: AppDesignSystem.material);
        var vaultLockedCalls = 0;
        var closedCalls = 0;

        await tester.pumpWidget(
          MaterialApp(
            theme: theme,
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SettingsView(
                session: session,
                onVaultLocked: () => vaultLockedCalls++,
                onClose: () => closedCalls++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        final diagTab = find.byKey(AppKeys.settingsCategoryDiagnostics);
        await tester.ensureVisible(diagTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(diagTab);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.textDiagnosticsEmpty), findsOneWidget);

        AppDiagnosticLogger.instance.record(
          source: 'modular_test',
          summary: 'Scoped diagnostic entry appeared without parent setState',
        );
        await tester.pump();
        expect(find.byKey(AppKeys.textDiagnosticsEmpty), findsNothing);
        expect(find.byKey(AppKeys.diagnosticLogEntry(0)), findsOneWidget);

        // Verify shared VaultSessionActions locks active vault from SettingsView
        expect(session.hasVaultKey(), isTrue);
        final securityTab = find.byKey(AppKeys.settingsCategorySecurity);
        await tester.ensureVisible(securityTab);
        await tester.pumpAndSettleAsync();
        await tester.tap(securityTab);
        await tester.pumpAndSettleAsync();
        final lockBtn = find.byKey(AppKeys.btnSettingsLockVault);
        await tester.ensureVisible(lockBtn);
        await tester.tap(lockBtn);
        await tester.pumpAndSettleAsync();

        expect(session.hasVaultKey(), isFalse);
        expect(vaultLockedCalls, equals(1));
        expect(closedCalls, equals(1));
      },
    );

    test('ConnectionAuthController.verifyConnection triggers non-blocking post-connect stale multipart cleanup', () async {
      final cfg = mockServer.config(
        bucket: 'post-connect-cleanup-bucket',
        tenant: 'test-tenant',
        accessKey: 'AKIA_POST_CONN',
        secretKey: 'SECRET_POST_CONN',
        passphrase: 'PostConnectPassphrase!2026',
      );
      mockServer.seedMultipartUpload(
        bucket: 'post-connect-cleanup-bucket',
        key: 'stale-leftover.bin',
        uploadId: 'uid-post-connect-stale',
        initiatedIso8601: DateTime.now()
            .toUtc()
            .subtract(const Duration(hours: 36))
            .toIso8601String(),
      );
      mockServer.seedMultipartUpload(
        bucket: 'post-connect-cleanup-bucket',
        key: 'fresh-leftover.bin',
        uploadId: 'uid-post-connect-fresh',
        initiatedIso8601: DateTime.now()
            .toUtc()
            .subtract(const Duration(minutes: 15))
            .toIso8601String(),
      );

      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      final auth = ConnectionAuthController(session: session);
      addTearDown(auth.dispose);

      auth.endpointCtrl.text = cfg.endpoint;
      auth.tenantCtrl.text = cfg.tenant;
      auth.bucketCtrl.text = cfg.bucket;
      auth.accessKeyCtrl.text = cfg.accessKey;
      auth.secretKeyCtrl.text = cfg.secretKey;
      auth.passphraseCtrl.text = cfg.passphrase;
      auth.confirmPassphraseCtrl.text = cfg.passphrase;

      var connected = 0;
      // First pass prompts to confirm new empty vault; second pass connects.
      await auth.verifyConnection(
        resolveL10n: () => lookupAppLocalizations(const Locale('en')),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connected++,
      );
      expect(connected, equals(0));
      expect(auth.awaitingNewVaultConfirmation, isTrue);

      await auth.verifyConnection(
        resolveL10n: () => lookupAppLocalizations(const Locale('en')),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connected++,
      );
      expect(connected, equals(1));

      // Poll briefly for the unawaited post-connect background cleanup to finish.
      for (int i = 0; i < 40; i++) {
        final remaining = await mockServer.getActiveMultipartUploads(
          bucket: cfg.bucket,
        );
        final ids = remaining.map((u) => u['uploadId'] as String).toSet();
        if (!ids.contains('uid-post-connect-stale')) {
          expect(ids, contains('uid-post-connect-fresh'));
          return;
        }
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      fail('Expected background post-connect cleanup to abort stale orphan');
    });
  });

  group('MultipartHousekeepingCoordinator & shell bucket-switch sweeps (32.8, 32.11)', () {
    late _HousekeepingProbeSession probe;

    setUp(() {
      MultipartHousekeepingCoordinator.instance.resetForTesting();
      probe = _HousekeepingProbeSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'housekeeping-tenant',
          bucket: 'alpha-bucket',
          accessKey: 'AKIA_HOUSEKEEPING',
          secretKey: 'SECRET_HOUSEKEEPING',
          passphrase: 'HousekeepingPassphrase!2026',
        ),
      );
    });

    tearDown(() {
      MultipartHousekeepingCoordinator.instance.resetForTesting();
    });

    test('cooldown window dispatches at most once and re-arms only after >= 24h elapsed', () async {
      final coordinator = MultipartHousekeepingCoordinator.instance;
      var fakeMs = 0;
      int clockMs() => fakeMs;

      expect(
        await coordinator.maybeSweep(probe, clockMs: clockMs),
        isTrue,
        reason: 'First sweep for a fresh (endpoint, tenant, bucket) key must dispatch',
      );
      expect(probe.cleanupCalls, equals(['alpha-bucket']));

      fakeMs += const Duration(hours: 23, minutes: 59).inMilliseconds;
      expect(
        await coordinator.maybeSweep(probe, clockMs: clockMs),
        isFalse,
        reason: 'Within the 24h cooldown window the sweep must be suppressed',
      );
      expect(probe.cleanupCalls.length, equals(1));

      fakeMs += const Duration(minutes: 2).inMilliseconds;
      expect(
        await coordinator.maybeSweep(probe, clockMs: clockMs),
        isTrue,
        reason: 'Once >= 24h elapsed since the last sweep it must re-dispatch',
      );
      expect(probe.cleanupCalls.length, equals(2));

      // force: true bypasses the cooldown but not the dedupe key bookkeeping.
      expect(
        await coordinator.maybeSweep(probe, force: true, clockMs: clockMs),
        isTrue,
      );
      expect(probe.cleanupCalls.length, equals(3));
    });

    test(
      'cooldown is clamped into [6h, 24h] regardless of caller-supplied window',
      () async {
        final coordinator = MultipartHousekeepingCoordinator.instance;
        var fakeMs = 0;
        int clockMs() => fakeMs;

        expect(
          await coordinator.maybeSweep(
            probe,
            cooldown: const Duration(minutes: 1),
            clockMs: clockMs,
          ),
          isTrue,
        );

        fakeMs += const Duration(hours: 5, minutes: 59).inMilliseconds;
        expect(
          await coordinator.maybeSweep(
            probe,
            cooldown: const Duration(minutes: 1),
            clockMs: clockMs,
          ),
          isFalse,
          reason: 'Sub-6h cooldown requests must clamp up to the 6h floor',
        );

        fakeMs += const Duration(hours: 18, minutes: 2).inMilliseconds;
        expect(
          await coordinator.maybeSweep(
            probe,
            cooldown: const Duration(days: 30),
            clockMs: clockMs,
          ),
          isTrue,
          reason:
              'Over-24h cooldown requests must clamp down to the 24h ceiling',
        );
        expect(probe.cleanupCalls.length, equals(2));
      },
    );

    test('in-flight guard dedupes concurrent sweeps for the same (endpoint, bucket) key', () async {
      final coordinator = MultipartHousekeepingCoordinator.instance;
      final gate = Completer<void>();
      probe.cleanupGate = gate;

      final first = coordinator.maybeSweep(probe);
      expect(
        coordinator.debugIsInFlight(
          MultipartHousekeepingCoordinator.sweepKey(probe, 'alpha-bucket'),
        ),
        isTrue,
      );

      final second = await coordinator.maybeSweep(probe);
      expect(second, isFalse, reason: 'Overlapping trigger must short-circuit');
      expect(probe.cleanupCalls.length, equals(1));

      gate.complete();
      expect(await first, isTrue);
      expect(
        coordinator.debugIsInFlight(
          MultipartHousekeepingCoordinator.sweepKey(probe, 'alpha-bucket'),
        ),
        isFalse,
      );
    });

    test('offline sweep failure never throws and does NOT burn the cooldown window (32.11)', () async {
      final coordinator = MultipartHousekeepingCoordinator.instance;
      var fakeMs = 0;
      int clockMs() => fakeMs;
      probe.cleanupError = Exception('offline wake-from-sleep');

      expect(
        await coordinator.maybeSweep(probe, clockMs: clockMs),
        isFalse,
        reason: 'A throwing sweep must be swallowed and report false',
      );

      // 1s later (wake from sleep): the failed sweep must NOT have stamped
      // the 24h window — once the gateway recovers, the retry dispatches.
      fakeMs += 1000;
      probe.cleanupError = null;
      expect(
        await coordinator.maybeSweep(probe, clockMs: clockMs),
        isTrue,
        reason:
            'Commit-after-await: only a SUCCESSFUL sweep arms the cooldown, '
            'so an offline-then-retry must recover immediately',
      );
      expect(probe.cleanupCalls.length, equals(2));

      // Now that the sweep succeeded, the cooldown window IS armed.
      fakeMs += 60 * 1000;
      expect(
        await coordinator.maybeSweep(probe, clockMs: clockMs),
        isFalse,
        reason: 'After a successful sweep the cooldown suppresses re-dispatch',
      );
    });

    test(
      'monotonic clock is immune to backward wall-clock jumps (32.11)',
      () async {
        final coordinator = MultipartHousekeepingCoordinator.instance;
        var fakeMs = const Duration(hours: 30).inMilliseconds;
        int clockMs() => fakeMs;

        expect(await coordinator.maybeSweep(probe, clockMs: clockMs), isTrue);

        // NTP correction rewinds the monotonic source by 10h: the elapsed
        // delta stays < 24h, so no spurious re-dispatch happens.
        fakeMs -= const Duration(hours: 10).inMilliseconds;
        expect(
          await coordinator.maybeSweep(probe, clockMs: clockMs),
          isFalse,
          reason: 'Backward clock jumps must never spuriously re-arm a sweep',
        );

        // Forward past the window relative to the committed stamp re-arms.
        fakeMs =
            const Duration(hours: 30).inMilliseconds +
            const Duration(hours: 24).inMilliseconds;
        expect(await coordinator.maybeSweep(probe, clockMs: clockMs), isTrue);
      },
    );

    test('sweepKey normalizes trailing slashes and scopes by tenant; registry is LRU-bounded (32.11)', () {
      final coordinator = MultipartHousekeepingCoordinator.instance;
      String keyWith({required String endpoint, required String tenant}) =>
          MultipartHousekeepingCoordinator.sweepKey(
            _HousekeepingProbeSession(
              config: ConnectionConfig(
                endpoint: endpoint,
                tenant: tenant,
                bucket: 'alpha-bucket',
                accessKey: 'AK',
                secretKey: 'SK',
                passphrase: 'P',
              ),
            ),
            'alpha-bucket',
          );

      expect(
        keyWith(endpoint: 'https://gw.example.com/', tenant: 't1'),
        equals(keyWith(endpoint: 'https://gw.example.com', tenant: 't1')),
        reason: 'Trailing endpoint slashes must normalize to one key',
      );
      expect(
        keyWith(endpoint: 'https://gw.example.com', tenant: 't1'),
        isNot(
          equals(keyWith(endpoint: 'https://gw.example.com', tenant: 't2')),
        ),
        reason: 'Two tenants on one endpoint must not share a cooldown window',
      );

      // LRU bound: inserting more than maxTrackedKeys entries evicts the
      // least-recently-committed key instead of growing unboundedly.
      for (
        int i = 0;
        i < MultipartHousekeepingCoordinator.maxTrackedKeys + 25;
        i++
      ) {
        coordinator.debugSeedCompletedForTesting('key-$i', i);
      }
      expect(
        coordinator.debugTrackedKeyCount,
        lessThanOrEqualTo(MultipartHousekeepingCoordinator.maxTrackedKeys),
      );
      expect(
        coordinator.debugLastSweepAt('key-0'),
        isNull,
        reason: 'Oldest committed key must be evicted at capacity',
      );
      expect(
        coordinator.debugLastSweepAt(
          'key-${MultipartHousekeepingCoordinator.maxTrackedKeys + 24}',
        ),
        isNotNull,
      );
    });

    test('inactive gateway does not consume the cooldown window', () async {
      final coordinator = MultipartHousekeepingCoordinator.instance;
      probe.gatewayActive = false;
      expect(await coordinator.maybeSweep(probe), isFalse);
      expect(probe.cleanupCalls, isEmpty);

      probe.gatewayActive = true;
      expect(
        await coordinator.maybeSweep(probe),
        isTrue,
        reason: 'Sweep must still fire once the gateway session activates',
      );
      expect(probe.cleanupCalls, equals(['alpha-bucket']));
    });

    testWidgets(
      'selectBucketFromShell sweeps the newly selected bucket once per cooldown window',
      (tester) async {
        final harnessKey = GlobalKey<_ShellHarnessState>();
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: _ShellHarness(key: harnessKey, session: probe),
          ),
        );
        final state = harnessKey.currentState!;
        final homeContext = harnessKey.currentContext!;

        state.selectBucketFromShell(homeContext, 'beta-bucket');
        await tester.pump();
        expect(
          probe.cleanupCalls,
          equals(['beta-bucket']),
          reason: 'Bucket switch must trigger a sweep for the NEW bucket',
        );

        state.selectBucketFromShell(homeContext, 'beta-bucket');
        await tester.pump();
        expect(
          probe.cleanupCalls.length,
          equals(1),
          reason:
              'Re-selecting the same bucket within the cooldown window '
              'must not re-dispatch the sweep',
        );

        state.selectBucketFromShell(homeContext, 'gamma-bucket');
        await tester.pump();
        expect(
          probe.cleanupCalls,
          equals(['beta-bucket', 'gamma-bucket']),
          reason:
              'A different (endpoint, bucket) key has its own cooldown window',
        );

        expect(state.selectedBucket, equals('gamma-bucket'));
      },
    );

    testWidgets(
      'selectBucketFromShell stays responsive when the sweep fails with 404/501/offline',
      (tester) async {
        final harnessKey = GlobalKey<_ShellHarnessState>();
        probe.cleanupError = Exception('404 NoSuchBucket');
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: _ShellHarness(key: harnessKey, session: probe),
          ),
        );
        final state = harnessKey.currentState!;
        final homeContext = harnessKey.currentContext!;

        state.selectBucketFromShell(homeContext, 'delta-bucket');
        await tester.pumpAndSettle();

        expect(state.selectedBucket, equals('delta-bucket'));
        expect(probe.cleanupCalls, equals(['delta-bucket']));
        expect(tester.takeException(), isNull);
      },
    );

    test('stale-epoch failure during passphrase setup does not overwrite locked or switched account credentials', () async {
      final warmGate = Completer<void>();
      final sessionA = _StaleEpochConnSession(
        config: const ConnectionConfig(
          endpoint: 'https://s3.example.test',
          tenant: 'tenant-a',
          bucket: 'bucket-a',
          accessKey: 'AKIA_ACCOUNT_A',
          secretKey: 'SECRET_ACCOUNT_A',
          passphrase: '',
        ),
        bucket: 'bucket-a',
        warmGate: warmGate,
      );
      final sessionB = _StaleEpochConnSession(
        config: const ConnectionConfig(
          endpoint: 'https://s3.example.test',
          tenant: 'tenant-b',
          bucket: 'bucket-b',
          accessKey: 'AKIA_ACCOUNT_B',
          secretKey: 'SECRET_ACCOUNT_B',
          passphrase: '',
        ),
        bucket: 'bucket-b',
      );
      final controller = ConnectionAuthController(
        session: sessionA,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);
      controller.setUnlockPosture(VaultUnlockPosture.ephemeralRamOnly);

      final submitFuture = controller.submitConnVaultPassphraseSetup(
        passphrase: 'Strong-Account-A-Passphrase-2026!',
        confirmPassphrase: '',
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () {},
      );

      // Wait until warmVaultKey() is in flight for Account A.
      await sessionA.warmStarted.future;
      final updatesBeforeSwitch = sessionA.updateConfigCalls;

      // Simulate user switching/clearing credentials while Argon2id is running.
      controller.syncWithWidgetUpdate(
        nextSession: sessionB,
        sessionOrRevisionChanged: true,
      );
      // Overwrite Account A's underlying config to prove scrubUnverifiedKey never restores it.
      sessionA.config = const ConnectionConfig(
        endpoint: '',
        tenant: '',
        bucket: '',
        accessKey: '',
        secretKey: '',
        passphrase: '',
      );

      warmGate.completeError(Exception('late derivation failure'));
      final ok = await submitFuture;
      expect(ok, isFalse);
      expect(sessionA.updateConfigCalls, equals(updatesBeforeSwitch));
      expect(sessionA.config.accessKey, isEmpty);
      expect(sessionB.updateConfigCalls, equals(0));
      expect(sessionB.config.accessKey, equals('AKIA_ACCOUNT_B'));
    });

    testWidgets(
      'wipe local sealed profile confirmation dialog renders without overflow across all three shells and reports redacted failure cleanly',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(375, 812));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
        final prevInstance = AppPersistenceService.instance;
        final failingPersistence = _FailingWipePersistenceService();
        AppPersistenceService.debugSetInstance(failingPersistence);
        addTearDown(() => AppPersistenceService.debugSetInstance(prevInstance));

        for (final system in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          final sess = S3NomiSession(config: ConnectionConfig.defaultConfig());
          sess.setDesignSystem(system: system);
          addTearDown(sess.dispose);

          final theme = ThemeColors.buildMaterialTheme(preset, Brightness.dark);
          final fluentTheme = ThemeColors.buildFluentTheme(
            preset,
            Brightness.dark,
          );
          final auth = ConnectionAuthController(
            session: sess,
            enableAutoPairingPollTimer: false,
            areDevBinariesAvailableOverride: () => false,
          );
          addTearDown(auth.dispose);

          await tester.pumpWidget(
            MediaQuery(
              data: const MediaQueryData(
                size: Size(375, 812),
                textScaler: TextScaler.linear(2.0),
              ),
              child: MaterialApp(
                key: UniqueKey(),
                theme: theme,
                localizationsDelegates: const [
                  fluent.FluentLocalizations.delegate,
                  cupertino.DefaultCupertinoLocalizations.delegate,
                  ...s3nomiLocalizationsDelegates,
                ],
                supportedLocales: AppLocalizations.supportedLocales,
                home: fluent.FluentTheme(
                  data: fluentTheme,
                  child: Scaffold(
                    body: SingleChildScrollView(
                      child: ListenableBuilder(
                        listenable: auth,
                        builder: (ctx, _) => SealedLocalProfilePosturePanel(
                          session: sess,
                          isBusy: auth.isBusy,
                          canSaveSealedProfileListenable:
                              auth.canSaveSealedProfileListenable,
                          allowLowEntropyTabletPin: false,
                          lowEntropyPinWarningActive: false,
                          webSealedProfileConsent: false,
                          hasSavedSealedProfile: true,
                          wipeFeedbackMessage: auth.sealedProfileWipeMessage,
                          wipeFeedbackSucceeded:
                              auth.sealedProfileWipeSucceeded,
                          onDismissWipeFeedback:
                              auth.clearSealedProfileWipeFeedback,
                          onAllowLowEntropyTabletPinChanged: (_) {},
                          onWebSealedProfileConsentChanged: (_) {},
                          onUnlockSealedProfile: (_) async {},
                          onSealAndSaveLocalProfile: (_) async => false,
                          onWipeSealedLocalProfile: () =>
                              auth.wipeSealedLocalProfile(
                                resolveL10n: () => AppLocalizationsEn(),
                                announce: (_) {},
                              ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnDeleteSealedLocalProfile),
          );
          await tester.tap(find.byKey(AppKeys.btnDeleteSealedLocalProfile));
          await tester.pumpAndSettleAsync();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'Wipe confirmation dialog overflowed on ${system.name} at 375x812 @ 2.0x',
          );
          expect(
            find.byKey(AppKeys.dialogConfirmWipeSealedLocalProfile),
            findsOneWidget,
          );
          await tester.ensureVisible(
            find.byKey(AppKeys.btnConfirmWipeSealedLocalProfile),
          );
          await tester.pumpAndSettleAsync();
          await tester.tap(
            find.byKey(AppKeys.btnConfirmWipeSealedLocalProfile),
          );
          await tester.pumpAndSettleAsync();

          expect(auth.sealedProfileWipeSucceeded, isFalse);
          expect(auth.isSuccess, isFalse);
          expect(
            find.byKey(AppKeys.bannerSealedProfileWipeFeedback),
            findsOneWidget,
          );
          expect(
            auth.sealedProfileWipeMessage,
            isNot(contains('AKIAIOSFODNN7EXAMPLE')),
          );
          expect(tester.takeException(), isNull);
        }
      },
    );

    test('scrubs unverified passphrase when verifyAndConnect populates blank tenant or bucket before failing', () async {
      final session = _PrefillFailingConnSession();
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);
      controller.setUnlockPosture(VaultUnlockPosture.ephemeralRamOnly);

      final ok = await controller.submitConnVaultPassphraseSetup(
        passphrase: 'Wrong-Passphrase-After-Prefill-2026!',
        confirmPassphrase: '',
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
        onConnected: () {},
      );

      expect(ok, isFalse);
      expect(session.config.tenant, equals('resolved-tenant'));
      expect(session.config.bucket, equals('resolved-bucket'));
      expect(session.config.passphrase, isEmpty);
    });

    testWidgets(
      'active server session hides login tabs until Lock Vault is tapped and unlocks saved profile card when logged out',
      (tester) async {
        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: 'https://s3.example.test',
            tenant: 'live-tenant',
            bucket: 'live-bucket',
            accessKey: 'AKIA_LIVE',
            secretKey: 'SECRET_LIVE',
            passphrase: 'Live-Strong-Passphrase!2026',
          ),
        );
        addTearDown(session.dispose);
        await tester.runAsync(() => session.warmVaultKey());
        session.setGatewaySessionActive(active: true);

        var lockedCalls = 0;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                isShellSessionAuthenticated: true,
                enableDevServerOverride: false,
                onVaultLocked: () => lockedCalls++,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byKey(AppKeys.panelActiveVaultSession), findsOneWidget);
        expect(find.byKey(AppKeys.btnSaveSealedLocalProfile), findsOneWidget);
        expect(find.byKey(AppKeys.btnUnlockSealedLocalProfile), findsNothing);
        expect(find.byKey(AppKeys.radioPostureSealedProfile), findsNothing);
        expect(find.byKey(AppKeys.radioPostureEphemeral), findsNothing);
        expect(find.byKey(AppKeys.connectionTabSignIn), findsNothing);
        expect(find.byKey(AppKeys.connectionTabAdvanced), findsNothing);
        expect(find.byKey(AppKeys.connectionTabRecovery), findsNothing);

        await tester.ensureVisible(find.byKey(AppKeys.btnLockVault));
        await tester.tap(find.byKey(AppKeys.btnLockVault));
        await tester.pumpAndSettleAsync();

        expect(lockedCalls, equals(1));
        expect(session.hasVaultKey(), isFalse);
        expect(session.isGatewaySessionActive(), isFalse);
        expect(find.byKey(AppKeys.panelActiveVaultSession), findsNothing);
        expect(find.byKey(AppKeys.connectionTabSignIn), findsOneWidget);
        expect(find.byKey(AppKeys.connectionTabAdvanced), findsOneWidget);
        expect(find.byKey(AppKeys.connectionTabRecovery), findsOneWidget);
      },
    );

    test('sealAndSaveLocalProfile during offline manifest recovery preserves previously saved endpoint', () async {
      final prevInstance = AppPersistenceService.instance;
      final prefs = InMemoryPreferencesBackend();
      await prefs.setString(
        AppPersistenceService.prefKeyEndpoint,
        'https://s3.s3nomi.net',
      );
      final service = AppPersistenceService(prefs: prefs, forceWebMode: false);
      AppPersistenceService.debugSetInstance(service);
      addTearDown(() => AppPersistenceService.debugSetInstance(prevInstance));

      final session = _OobManifestSealSession();
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final saved = await controller.sealAndSaveLocalProfile(
        localPassphrase: 'Strong-Oob-Reseal-Passphrase!2026',
        resolveL10n: () => AppLocalizationsEn(),
        isMounted: () => true,
        announce: (_) {},
      );

      expect(saved, isTrue);
      expect(session.saveCalls, equals(1));
      expect(
        await prefs.getString(AppPersistenceService.prefKeyEndpoint),
        equals('https://s3.s3nomi.net'),
      );
    });

    testWidgets(
      'standalone ConnectionView hides login tabs after Advanced Entry login completes',
      (tester) async {
        final mockServer = await tester.runAsync(() => MockS3Server.start());
        addTearDown(mockServer!.stop);
        mockServer.registerKey('AKIA_ADV_HIDE', 'SECRET_ADV_HIDE');

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        var connectedCount = 0;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: ConnectionView(
                session: session,
                initialTab: ConnectionTab.advanced,
                enableDevServerOverride: false,
                onConnected: () => connectedCount++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputEndpoint),
          mockServer.endpoint,
        );
        await tester.enterText(find.byKey(AppKeys.inputTenant), 'adv-tenant');
        await tester.enterText(find.byKey(AppKeys.inputBucket), 'adv-bucket');
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_ADV_HIDE',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_ADV_HIDE',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'Adv-Strong-Passphrase!2026',
        );
        await tester.pumpAndSettleAsync();

        // First Connect probes empty bucket and asks to confirm passphrase.
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettleAsync();

        await tester.enterText(
          find.byKey(AppKeys.inputConfirmPassphrase),
          'Adv-Strong-Passphrase!2026',
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.btnConnect));
        await tester.tap(find.byKey(AppKeys.btnConnect));
        await tester.pumpAndSettleAsync();

        expect(connectedCount, equals(1));
        expect(find.byKey(AppKeys.panelActiveVaultSession), findsOneWidget);
        expect(find.byKey(AppKeys.connectionTabSignIn), findsNothing);
        expect(find.byKey(AppKeys.connectionTabAdvanced), findsNothing);
        expect(find.byKey(AppKeys.connectionTabRecovery), findsNothing);
      },
    );

    testWidgets(
      'authenticated gateway session stays active across Material, Cupertino, and Fluent shell switches until locked',
      (tester) async {
        final session = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'tri-shell-auth-tenant',
            bucket: 'tri-shell-auth-bkt',
            accessKey: 'AKIA_MOCK_TEST',
            secretKey: 'SECRET_MOCK_TEST_KEY',
            passphrase: 'TriShellAuthPassphrase!2026',
          ),
        );
        addTearDown(session.dispose);

        // Pre-populated unverified session must still show login tabs before authenticating.
        await tester.pumpWidget(
          MaterialShell(
            key: const ValueKey('shell_unverified_mat'),
            session: session,
            onThemeChanged: () {},
            locale: const Locale('en'),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.connectionTabSignIn), findsOneWidget);
        expect(find.byKey(AppKeys.panelActiveVaultSession), findsNothing);

        // Authenticate the session (same transition performed by ConnectionAuthController on connect).
        final connectStatus = await tester.runAsync(
          () => session.verifyAndConnect(),
        );
        expect(connectStatus?.isConnected, isTrue);
        AppPersistenceService.markGatewaySessionAuthenticated(session);

        // Switch across MaterialShell -> CupertinoShell -> FluentShell over the same S3NomiSession.
        for (final shell in <Widget>[
          MaterialShell(
            key: const ValueKey('shell_auth_mat'),
            session: session,
            onThemeChanged: () {},
            locale: const Locale('en'),
          ),
          CupertinoShell(
            key: const ValueKey('shell_auth_cup'),
            session: session,
            onThemeChanged: () {},
            locale: const Locale('en'),
          ),
          FluentShell(
            key: const ValueKey('shell_auth_flu'),
            session: session,
            onThemeChanged: () {},
            locale: const Locale('en'),
          ),
        ]) {
          await tester.pumpWidget(shell);
          await tester.pumpAndSettleAsync();
          expect(find.byKey(AppKeys.panelActiveVaultSession), findsOneWidget);
          expect(find.byKey(AppKeys.connectionTabSignIn), findsNothing);
          expect(find.byKey(AppKeys.connectionTabAdvanced), findsNothing);
          expect(find.byKey(AppKeys.connectionTabRecovery), findsNothing);
        }

        // Locking the vault clears authentication and restores the login tabs.
        final lockBtn = find.byKey(AppKeys.btnLockVault);
        await tester.ensureVisible(lockBtn);
        await tester.tap(lockBtn);
        await tester.pumpAndSettleAsync();

        expect(
          AppPersistenceService.isGatewaySessionAuthenticated(session),
          isFalse,
        );
        expect(find.byKey(AppKeys.panelActiveVaultSession), findsNothing);
        expect(find.byKey(AppKeys.connectionTabSignIn), findsOneWidget);
      },
    );

    test('wipeSealedLocalProfile during active offline manifest recovery preserves in-memory vault key, tenant, and reseal eligibility', () async {
      final prevInstance = AppPersistenceService.instance;
      final prefs = InMemoryPreferencesBackend();
      final service = AppPersistenceService(prefs: prefs, forceWebMode: false);
      AppPersistenceService.debugSetInstance(service);
      addTearDown(() => AppPersistenceService.debugSetInstance(prevInstance));

      final session = _OobManifestSealSession();
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);
      expect(controller.canSaveSealedProfileListenable.value, isTrue);

      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_oob_wipe_');
      addTearDown(() {
        if (tmpDir.existsSync()) {
          tmpDir.deleteSync(recursive: true);
        }
      });
      final profilePath = '${tmpDir.path}/test.s3nomi-profile.v3';
      File(profilePath).writeAsBytesSync(<int>[0x53, 0x33, 0x50, 0x46, 0x03]);

      await controller.wipeSealedLocalProfile(
        resolveL10n: () => AppLocalizationsEn(),
        announce: (_) {},
        customPath: profilePath,
      );

      expect(File(profilePath).existsSync(), isFalse);
      expect(session.updateConfigCalls, equals(0));
      expect(session.hasVaultKey(), isTrue);
      expect(session.getConfig().tenant, equals('oob-tenant'));
      expect(session.getConfig().bucket, equals('oob-bucket'));
      expect(controller.canSaveSealedProfileListenable.value, isTrue);
      expect(controller.sealedProfileWipeSucceeded, isTrue);
    });

    testWidgets(
      'KeychainPersistenceCard unlock panel omits OS keychain disclaimer and sealed profile subtitle',
      (tester) async {
        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: '',
            tenant: 'unlock-card-tenant',
            bucket: 'unlock-card-bucket',
            accessKey: '',
            secretKey: '',
            passphrase: '',
          ),
        );
        addTearDown(session.dispose);
        final passFlag = ValueNotifier<bool>(false);
        final credFlag = ValueNotifier<bool>(false);
        final saveFlag = ValueNotifier<bool>(false);
        addTearDown(() {
          passFlag.dispose();
          credFlag.dispose();
          saveFlag.dispose();
        });

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: KeychainPersistenceCard(
                  session: session,
                  unlockPosture: VaultUnlockPosture.sealedLocalProfile,
                  isActiveSession: false,
                  isManifestRecoveryActive: false,
                  allowLowEntropyTabletPin: false,
                  lowEntropyPinWarningActive: false,
                  webSealedProfileConsent: false,
                  hasSavedSealedProfile: true,
                  isBusy: false,
                  hasPassphraseTextListenable: passFlag,
                  hasCredentialTextListenable: credFlag,
                  canSaveSealedProfileListenable: saveFlag,
                  onUnlockPostureChanged: (_) {},
                  onAllowLowEntropyTabletPinChanged: (_) {},
                  onWebSealedProfileConsentChanged: (_) {},
                  onUnlockSealedProfile: (_) async {},
                  onSealAndSaveLocalProfile: (_) async => false,
                  onWipeSealedLocalProfile: () async {},
                  onLockVault: () {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(
          find.byKey(AppKeys.panelUnlockSavedLocalProfile),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.inputLocalUnlockPassphrase), findsOneWidget);
        expect(find.byKey(AppKeys.noticeKeychainUnavailable), findsNothing);
        expect(
          find.textContaining('64 MiB Argon2id Local Unlock Passphrase'),
          findsNothing,
        );
      },
    );

    testWidgets(
      'tapping upload FAB in Material, Cupertino, and Fluent shells while locked redirects to ConnectionView and focuses Sealed Local Profile passphrase input',
      (tester) async {
        final prevInstance = AppPersistenceService.instance;
        final tmpDir = await tester.runAsync(
          () => Directory.systemTemp.createTemp('s3nomi_locked_fab_redirect_'),
        );
        addTearDown(() async {
          AppPersistenceService.debugSetInstance(prevInstance);
          ConnectionAuthController.debugCustomSealedProfilePathOverride = null;
          if (tmpDir != null && tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        });
        final profilePath = '${tmpDir!.path}/locked.s3nomi-profile.v3';
        ConnectionAuthController.debugCustomSealedProfilePathOverride =
            profilePath;

        final prefs = InMemoryPreferencesBackend();
        final service = AppPersistenceService(
          prefs: prefs,
          forceWebMode: false,
        );
        AppPersistenceService.debugSetInstance(service);

        final seedSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'redirect-tenant',
            bucket: 'redirect-bucket',
            accessKey: 'AKIA_REDIRECT',
            secretKey: 'SECRET_REDIRECT',
            passphrase: 'Redirect-Master-Passphrase!2026',
          ),
        );
        addTearDown(seedSession.dispose);
        await tester.runAsync(() async {
          await seedSession.warmVaultKey();
          await seedSession.saveSealedProfileToDisk(
            localPassphrase: 'Redirect-Local-Unlock!2026',
            allowLowEntropyTabletPin: false,
            minSecurityEpoch: 1,
            customPath: profilePath,
          );
        });
        expect(File(profilePath).existsSync(), isTrue);

        final lockedSession = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: '',
            tenant: 'redirect-tenant',
            bucket: 'redirect-bucket',
            accessKey: '',
            secretKey: '',
            passphrase: '',
          ),
        );
        addTearDown(lockedSession.dispose);
        expect(lockedSession.hasVaultKey(), isFalse);

        final cases = <(String, Widget)>[
          (
            'material',
            MaterialShell(
              key: const ValueKey('shell_locked_fab_mat'),
              session: lockedSession,
              onThemeChanged: () {},
              locale: const Locale('en'),
            ),
          ),
          (
            'cupertino',
            CupertinoShell(
              key: const ValueKey('shell_locked_fab_cup'),
              session: lockedSession,
              onThemeChanged: () {},
              locale: const Locale('en'),
            ),
          ),
          (
            'fluent',
            FluentShell(
              key: const ValueKey('shell_locked_fab_flu'),
              session: lockedSession,
              onThemeChanged: () {},
              locale: const Locale('en'),
            ),
          ),
        ];

        for (final (shellName, shellWidget) in cases) {
          await tester.pumpWidget(shellWidget);
          await tester.pumpAndSettleAsync();

          await tester.tap(find.byKey(AppKeys.navExplorer));
          await tester.pumpAndSettleAsync();

          expect(
            find.byKey(AppKeys.fabUpload),
            findsOneWidget,
            reason: shellName,
          );
          await tester.tap(find.byKey(AppKeys.fabUpload));
          await tester.pumpAndSettleAsync();

          expect(
            find.byKey(AppKeys.sheetUploadPicker),
            findsNothing,
            reason: shellName,
          );
          expect(
            find.byKey(AppKeys.panelUnlockSavedLocalProfile),
            findsOneWidget,
            reason: shellName,
          );
          expect(
            find.byKey(AppKeys.noticeKeychainUnavailable),
            findsNothing,
            reason: shellName,
          );
          expect(
            find.textContaining('64 MiB Argon2id Local Unlock Passphrase'),
            findsNothing,
            reason: shellName,
          );

          final inputFinder = find.byKey(AppKeys.inputLocalUnlockPassphrase);
          expect(inputFinder, findsOneWidget, reason: shellName);
          final inputWidget = tester.widget(inputFinder);
          final bool hasFocus = switch (inputWidget) {
            TextField f => f.focusNode?.hasFocus ?? false,
            cupertino.CupertinoTextField f => f.focusNode?.hasFocus ?? false,
            fluent.TextBox f => f.focusNode?.hasFocus ?? false,
            _ => false,
          };
          expect(hasFocus, isTrue, reason: shellName);
        }
      },
    );
  });
}

class _FailingWipePersistenceService extends AppPersistenceService {
  _FailingWipePersistenceService()
    : super(prefs: InMemoryPreferencesBackend(), forceWebMode: false);

  @override
  Future<bool> wipeSealedLocalProfileStrict({String? customPath}) async {
    throw StateError('Permission denied for AKIAIOSFODNN7EXAMPLE');
  }
}

class _OobManifestSealSession implements S3NomiSession {
  int saveCalls = 0;
  int updateConfigCalls = 0;
  VaultUnlockPosture posture = VaultUnlockPosture.ephemeralRamOnly;

  @override
  void updateConfig({required ConnectionConfig config}) {
    updateConfigCalls++;
  }

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => const ConnectionConfig(
    endpoint: '',
    tenant: 'oob-tenant',
    bucket: 'oob-bucket',
    accessKey: '',
    secretKey: '',
    passphrase: '',
  );

  @override
  String currentBucket() => 'oob-bucket';

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  bool hasVaultKey() => true;

  @override
  bool isOobRecoveryOnly() => true;

  @override
  bool isGatewaySessionActive() => false;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  VaultUnlockPosture getUnlockPosture() => posture;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {
    this.posture = posture;
  }

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  void setObjectPathEncryptionMode({required ObjectPathEncryptionMode mode}) {}

  @override
  AppDesignSystem getDesignSystem() => AppDesignSystem.material;

  @override
  AppThemeMode getThemeMode() => AppThemeMode.system;

  @override
  AppColorPreset getColorPreset() => AppColorPreset.oceanBlue;

  @override
  AppScreenLayoutPreference getScreenLayoutPreference() =>
      AppScreenLayoutPreference.auto;

  @override
  bool isFastMode() => false;

  @override
  bool allowEnterpriseOsRoots() => false;

  @override
  bool privacyProxyRead() => false;

  @override
  Future<String> saveSealedProfileToDisk({
    required String localPassphrase,
    required bool allowLowEntropyTabletPin,
    int? minSecurityEpoch,
    String? customPath,
  }) async {
    saveCalls++;
    return '/tmp/mock.s3nomi-profile.v3';
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _StaleEpochConnSession implements S3NomiSession {
  ConnectionConfig config;
  String bucket;
  int updateConfigCalls = 0;
  final Completer<void> warmStarted = Completer<void>();
  final Completer<void>? warmGate;

  _StaleEpochConnSession({
    required this.config,
    required this.bucket,
    this.warmGate,
  });

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => config;

  @override
  String currentBucket() => bucket;

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  bool hasVaultKey() => false;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  VaultUnlockPosture getUnlockPosture() => VaultUnlockPosture.ephemeralRamOnly;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {}

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  void setObjectPathEncryptionMode({required ObjectPathEncryptionMode mode}) {}

  @override
  void updateConfig({required ConnectionConfig config}) {
    updateConfigCalls++;
    this.config = config;
    if (config.bucket.trim().isNotEmpty) {
      bucket = config.bucket.trim();
    }
  }

  @override
  Future<BucketVaultStatus> probeBucketVaultStatus() async =>
      BucketVaultStatus.verifiedExistingVault;

  @override
  Future<U8Array32> warmVaultKey() async {
    if (!warmStarted.isCompleted) {
      warmStarted.complete();
    }
    if (warmGate != null) {
      await warmGate!.future;
    }
    throw Exception('warmVaultKey unexpected completion');
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _PrefillFailingConnSession implements S3NomiSession {
  ConnectionConfig config = const ConnectionConfig(
    endpoint: 'https://s3.example.test',
    tenant: '',
    bucket: '',
    accessKey: 'AKIA_PREFILL',
    secretKey: 'SECRET_PREFILL',
    passphrase: '',
  );
  String bucket = '';

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => config;

  @override
  String currentBucket() => bucket;

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  bool hasVaultKey() => false;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  VaultUnlockPosture getUnlockPosture() => VaultUnlockPosture.ephemeralRamOnly;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {}

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  void setObjectPathEncryptionMode({required ObjectPathEncryptionMode mode}) {}

  @override
  void updateConfig({required ConnectionConfig config}) {
    this.config = config;
    bucket = config.bucket.trim();
  }

  @override
  Future<BucketVaultStatus> probeBucketVaultStatus() async =>
      BucketVaultStatus.verifiedExistingVault;

  @override
  Future<U8Array32> warmVaultKey() async => U8Array32(Uint8List(32));

  @override
  Future<ConnectionStatus> verifyAndConnect() async {
    // Mimic Rust preflight resolving blank tenant/bucket prior to canary failure.
    config = ConnectionConfig(
      endpoint: config.endpoint,
      tenant: 'resolved-tenant',
      bucket: 'resolved-bucket',
      accessKey: config.accessKey,
      secretKey: config.secretKey,
      passphrase: config.passphrase,
    );
    bucket = 'resolved-bucket';
    throw StateError('vault canary mismatch');
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _HousekeepingProbeSession implements S3NomiSession {
  final ConnectionConfig config;
  String bucket;
  bool gatewayActive = true;
  final List<String> cleanupCalls = <String>[];
  Object? cleanupError;
  Completer<void>? cleanupGate;

  _HousekeepingProbeSession({required this.config, String? bucket})
    : bucket = bucket ?? 'alpha-bucket';

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => config;

  @override
  String currentBucket() => bucket;

  @override
  bool isGatewaySessionActive() => gatewayActive;

  @override
  bool isOobRecoveryOnly() => false;

  @override
  bool isOobRecoveryRawOnly() => false;

  @override
  bool selectBucket({required String name}) {
    bucket = name;
    return true;
  }

  @override
  Future<MultipartCleanupResult> cleanupStaleMultipartUploads({
    String? bucket,
    BigInt? minAgeSecs,
  }) async {
    cleanupCalls.add(bucket ?? this.bucket);
    await cleanupGate?.future;
    final error = cleanupError;
    if (error != null) {
      throw error;
    }
    return MultipartCleanupResult(
      listedCount: BigInt.zero,
      abortedCount: BigInt.zero,
      skippedActiveCount: BigInt.zero,
      skippedRecentCount: BigInt.zero,
      failedCount: BigInt.zero,
    );
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _ShellHarness extends StatefulWidget {
  final S3NomiSession session;

  const _ShellHarness({super.key, required this.session});

  @override
  State<_ShellHarness> createState() => _ShellHarnessState();
}

class _ShellHarnessState extends State<_ShellHarness>
    with ShellNavigationMixin<_ShellHarness> {
  @override
  S3NomiSession get shellSession => widget.session;

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}

final class _UnitStubPlatformFile extends PlatformFile {
  @override
  final String name;
  @override
  final Uri uri;
  final int? syncLength;

  _UnitStubPlatformFile({
    required this.name,
    required this.uri,
    this.syncLength,
  });

  @override
  XFile get xFile => XFile(uri.toString(), name: name);

  @override
  int? lengthSync() => syncLength;

  @override
  Future<int?> length() async => syncLength;

  @override
  Future<Uint8List> readAsBytes() async => Uint8List(0);

  @override
  Stream<Uint8List> readAsByteStream() => const Stream<Uint8List>.empty();
}
