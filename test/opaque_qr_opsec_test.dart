import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/deep_link_bridge.dart';
import 'package:s3nomi_app/src/utils/diagnostic_logger.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/connection/keyless_onboarding_card.dart';
import 'package:s3nomi_app/src/views/connection_view.dart';
import 'package:s3nomi_app/src/views/settings/guardian_safety_net_wizard.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

const List<String> _kForbiddenBrandTerms = <String>[
  's3nomi',
  'guardian',
  'claim',
  'vault',
  'safe',
  '://',
];

const List<Locale> _kAllLocales = <Locale>[
  Locale('en'),
  Locale('es'),
  Locale('ar'),
  Locale('zh'),
  Locale('ru'),
  Locale('hi'),
];

const String _kSvgNamespace = 'xmlns="http://www.w3.org/2000/svg"';

final RegExp _kSchemeFreeBase32Regex = RegExp(r'^[A-Z2-7]{128,}$');

Future<S3NomiSession> _createSeededSession(
  MockS3Server mockServer, {
  required String bucket,
  String tenant = 'opaque-qr-tenant',
  String accessKey = 'AKIA_OPAQUE_QR_OWNER',
  String secretKey = 'SK_OPAQUE_QR_OWNER',
}) async {
  mockServer.registerKey(accessKey, secretKey);
  final words = encodeVaultKeyBip39Words(
    vaultKeyHex:
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  );
  final session = S3NomiSession(
    config: ConnectionConfig(
      endpoint: mockServer.endpoint,
      tenant: tenant,
      bucket: bucket,
      accessKey: accessKey,
      secretKey: secretKey,
      passphrase: '',
    ),
  );
  await session.unlockWithBip39Phrase(
    endpoint: mockServer.endpoint,
    tenant: tenant,
    bucket: bucket,
    accessKey: accessKey,
    secretKey: secretKey,
    bip39Phrase: words.join(' '),
    posture: VaultUnlockPosture.coldKitOrGuardian,
  );
  session.setObjectPathEncryptionMode(
    mode: ObjectPathEncryptionMode.encryptedSiv,
  );
  await session.initializeBucketVaultCanary(bucket: bucket);
  final status = await session.verifyAndConnect();
  expect(status.isConnected, isTrue);
  return session;
}

Widget _wrapInShell({
  required AppDesignSystem shell,
  required Locale locale,
  required Widget child,
  double textScale = 1.0,
}) {
  final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
  final mq = MediaQueryData(
    size: const Size(375, 812),
    textScaler: TextScaler.linear(textScale),
  );
  final direction = locale.languageCode == 'ar'
      ? TextDirection.rtl
      : TextDirection.ltr;

  switch (shell) {
    case AppDesignSystem.cupertino:
      return cupertino.CupertinoApp(
        theme: ThemeColors.buildCupertinoTheme(preset, Brightness.light),
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: MediaQuery(
          data: mq,
          child: Directionality(
            textDirection: direction,
            child: Scaffold(body: child),
          ),
        ),
      );
    case AppDesignSystem.fluent:
      return fluent.FluentApp(
        theme: ThemeColors.buildFluentTheme(preset, Brightness.light),
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: MediaQuery(
          data: mq,
          child: Directionality(
            textDirection: direction,
            child: Scaffold(body: child),
          ),
        ),
      );
    case AppDesignSystem.material:
    case AppDesignSystem.auto:
      return MaterialApp(
        theme: ThemeColors.buildMaterialTheme(preset, Brightness.light),
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: MediaQuery(
          data: mq,
          child: Directionality(
            textDirection: direction,
            child: Scaffold(body: child),
          ),
        ),
      );
  }
}

void _assertNoBrandTerms(String value, {bool allowSvgNamespace = false}) {
  final normalized = allowSvgNamespace
      ? value.replaceAll(_kSvgNamespace, '')
      : value;
  final lower = normalized.toLowerCase();
  for (final term in _kForbiddenBrandTerms) {
    expect(
      lower,
      isNot(contains(term)),
      reason: 'Unexpected brand/scheme marker "$term" leaked in payload',
    );
  }
}

String _encodeLegacyGuardianUri(Uint8List rawWire) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  final out = StringBuffer('S3NOMI://GUARDIAN/V1/');
  var buffer = 0;
  var bitsLeft = 0;
  for (final byte in rawWire) {
    buffer = (buffer << 8) | byte;
    bitsLeft += 8;
    while (bitsLeft >= 5) {
      bitsLeft -= 5;
      out.write(alphabet[(buffer >> bitsLeft) & 0x1F]);
    }
  }
  if (bitsLeft > 0) {
    out.write(alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
  }
  return out.toString();
}

String _encodeLegacyClaimUri(String setupToken) {
  expect(setupToken, startsWith('s3nomi-kit-v1:'));
  return 's3nomi://claim/v1#${setupToken.substring('s3nomi-kit-v1:'.length)}';
}

Future<String> _extractRealGuardianShareToken(
  MintedGuardianSetHandle handle,
  int shareIndex,
) async {
  final kitBytes = await handle.exportShareFileBytes(
    shareIndex: shareIndex,
    includeManifestIfAvailable: true,
  );
  try {
    final decoded = jsonDecode(utf8.decode(kitBytes)) as Map<String, dynamic>;
    final token = (decoded['share_qr_uri'] as String).trim();
    expect(token, matches(_kSchemeFreeBase32Regex));
    _assertNoBrandTerms(token);
    return token;
  } finally {
    if (kitBytes.isNotEmpty) {
      kitBytes.fillRange(0, kitBytes.length, 0);
    }
  }
}

void main() {
  late MockS3Server mockServer;
  Directory? tempProfileDir;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() async {
    SharedPreferences.setMockInitialValues(<String, Object>{});
    tempProfileDir = await Directory.systemTemp.createTemp(
      's3nomi_opaque_qr_test_',
    );
    ConnectionAuthController.debugCustomSealedProfilePathOverride =
        '${tempProfileDir!.path}/vault.s3nomi-profile.v3';
    KeylessOnboardingCard.debugQrFilePickerOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    DeepLinkBridge.instance.consumePendingUri();
    AppDiagnosticLogger.instance.clear();
  });

  tearDown(() async {
    ConnectionAuthController.debugCustomSealedProfilePathOverride = null;
    KeylessOnboardingCard.debugQrFilePickerOverride = null;
    GuardianSetupWizardDialog.debugSaveExportedBytesOverride = null;
    DeepLinkBridge.instance.consumePendingUri();
    if (tempProfileDir != null && tempProfileDir!.existsSync()) {
      tempProfileDir!.deleteSync(recursive: true);
    }
  });

  group('Opaque QR codec & plain-matrix SVG invariants', () {
    test('Minted claim QR and share QR SVG omit brand terms and round-trip plain matrix sheet', () async {
      final owner = await _createSeededSession(
        mockServer,
        bucket: 'opaque-qr-codec-bkt',
      );
      addTearDown(owner.dispose);

      final bundle = owner.exportCompleteRecoveryKitBundle();
      expect(bundle.claimQrUri, matches(_kSchemeFreeBase32Regex));
      _assertNoBrandTerms(bundle.claimQrUri);

      final (mintHandle, _) = await owner.mintFamilyGuardianSet(
        threshold: 2,
        total: 3,
        includeManifestSnapshot: false,
      );
      addTearDown(() {
        mintHandle.close();
        mintHandle.dispose();
      });

      final rawShare1Svg = mintHandle.renderShareQrSvg(shareIndex: 1);
      final rawShare2Svg = mintHandle.renderShareQrSvg(shareIndex: 2);
      expect(rawShare1Svg, contains('aria-label="QR Code"'));
      _assertNoBrandTerms(rawShare1Svg, allowSvgNamespace: true);
      expect(rawShare2Svg, contains('aria-label="QR Code"'));
      _assertNoBrandTerms(rawShare2Svg, allowSvgNamespace: true);

      final plainSheet1 = mintHandle.renderSharePlainMatrixSheetSvg(
        shareIndex: 1,
      );
      final plainSheet2 = mintHandle.renderSharePlainMatrixSheetSvg(
        shareIndex: 2,
      );
      expect(plainSheet1, contains('width="180mm" height="240mm"'));
      expect(plainSheet1, contains('aria-label="QR Code"'));
      expect(plainSheet1, contains('fill="#ffffff"'));
      expect(plainSheet1, contains('fill="#000000"'));
      expect(plainSheet1, isNot(contains('<text')));
      expect(plainSheet1, isNot(contains('<title')));
      expect(plainSheet1, isNot(contains('<desc')));
      _assertNoBrandTerms(plainSheet1, allowSvgNamespace: true);
      _assertNoBrandTerms(plainSheet2, allowSvgNamespace: true);

      // Verify the Rust-rendered plain-matrix SVG sheet round-trips through quorum unlock.
      final receiver = S3NomiSession(config: ConnectionConfig.defaultConfig());
      addTearDown(receiver.dispose);
      final unlocked = await receiver.unlockWithGuardianShares(
        shareInputs: <Uint8List>[
          Uint8List.fromList(utf8.encode(plainSheet1)),
          Uint8List.fromList(utf8.encode(plainSheet2)),
        ],
        posture: VaultUnlockPosture.ephemeralRamOnly,
      );
      expect(unlocked.tenant, equals('opaque-qr-tenant'));
      expect(receiver.hasVaultKey(), isTrue);
    });

    test('Rust plain-matrix SVG file save enforces owner-only 0600 permissions, rejects symlinks, and tracks ACL disposition', () async {
      final owner = await _createSeededSession(
        mockServer,
        bucket: 'opaque-qr-save-svg-bkt',
      );
      addTearDown(owner.dispose);

      final (mintHandle, _) = await owner.mintFamilyGuardianSet(
        threshold: 2,
        total: 3,
        includeManifestSnapshot: false,
      );
      addTearDown(() {
        mintHandle.close();
        mintHandle.dispose();
      });

      final tempDir = Directory.systemTemp.createTempSync('opaque_qr_private_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final expectedSvg = mintHandle.renderSharePlainMatrixSheetSvg(
        shareIndex: 1,
      );
      final targetPath = '${tempDir.path}/qr-sheet-1.svg';
      final committed = await mintHandle.saveSharePlainMatrixSheetSvgToPath(
        shareIndex: 1,
        targetPath: targetPath,
        overwrite: true,
      );
      expect(File(committed).readAsStringSync(), equals(expectedSvg));
      expect(mintHandle.lastSaveNonPersistentAclVolume(), isFalse);
      if (!Platform.isWindows) {
        final mode = File(committed).statSync().mode & 0x1ff;
        expect(mode, equals(0x180)); // 0600 (rw-------)
      }

      await expectLater(
        () => mintHandle.saveSharePlainMatrixSheetSvgToPath(
          shareIndex: 1,
          targetPath: '   ',
          overwrite: true,
        ),
        throwsA(isA<S3nomiError>()),
      );

      final victimPath = '${tempDir.path}/victim.txt';
      File(victimPath).writeAsStringSync('untouched');
      final symlinkPath = '${tempDir.path}/link.svg';
      Link(symlinkPath).createSync(victimPath);
      await expectLater(
        () => mintHandle.saveSharePlainMatrixSheetSvgToPath(
          shareIndex: 1,
          targetPath: symlinkPath,
          overwrite: true,
        ),
        throwsA(isA<S3nomiError>()),
      );
      expect(File(victimPath).readAsStringSync(), equals('untouched'));
    });

    test('Guardian share classifier accepts real scheme-free and legacy tokens while rejecting claim tokens and multi-share input', () async {
      final owner = await _createSeededSession(
        mockServer,
        bucket: 'opaque-qr-classify-bkt',
      );
      addTearDown(owner.dispose);
      final bundle = owner.exportCompleteRecoveryKitBundle();
      final (mintHandle, _) = await owner.mintFamilyGuardianSet(
        threshold: 2,
        total: 3,
        includeManifestSnapshot: true,
      );
      addTearDown(() {
        mintHandle.close();
        mintHandle.dispose();
      });

      final share1Token = await _extractRealGuardianShareToken(mintHandle, 1);
      final share2Token = await _extractRealGuardianShareToken(mintHandle, 2);
      final share1Wire = await mintHandle.exportShareFileBytes(
        shareIndex: 1,
        includeManifestIfAvailable: false,
      );

      expect(isValidGuardianShareText(input: share1Token), isTrue);
      expect(
        isValidGuardianShareText(input: '  ${share1Token.toLowerCase()} \n'),
        isTrue,
      );
      expect(
        isValidGuardianShareText(input: _encodeLegacyGuardianUri(share1Wire)),
        isTrue,
      );
      expect(isValidGuardianShareText(input: bundle.claimQrUri), isFalse);
      expect(isValidGuardianShareText(input: ''), isFalse);
      expect(isValidGuardianShareText(input: '   '), isFalse);
      expect(
        isValidGuardianShareText(input: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' * 8),
        isFalse,
      );
      expect(
        isValidGuardianShareText(input: '$share1Token\n$share2Token'),
        isFalse,
      );
    });
  });

  group('Scheme-free QR inline classification & legacy URI compatibility', () {
    testWidgets(
      'KeylessOnboardingCard routes inline scheme-free uppercase and lowercase claim QR tokens without file reads',
      (tester) async {
        final owner = await tester.runAsync(
          () =>
              _createSeededSession(mockServer, bucket: 'opaque-qr-onboard-bkt'),
        );
        addTearDown(owner!.dispose);
        final bundle = owner.exportCompleteRecoveryKitBundle();
        expect(bundle.claimQrUri, matches(_kSchemeFreeBase32Regex));

        for (final variant in <String>[
          bundle.claimQrUri,
          bundle.claimQrUri.toLowerCase(),
          _encodeLegacyClaimUri(bundle.setupToken),
        ]) {
          final target = S3NomiSession(
            config: ConnectionConfig.defaultConfig(),
          );
          addTearDown(target.dispose);
          KeylessOnboardingCard.debugQrFilePickerOverride = () async => variant;

          await tester.pumpWidget(
            _wrapInShell(
              shell: AppDesignSystem.material,
              locale: const Locale('en'),
              child: ConnectionView(
                key: UniqueKey(),
                session: target,
                enableAutoPairingPollTimer: false,
                onConnected: () {},
              ),
            ),
          );
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnOnboardingTabScanQr),
          );
          await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
          await tester.pumpAndSettleAsync();

          await tester.ensureVisible(
            find.byKey(AppKeys.btnPickOnboardingQrFile),
          );
          await tester.tap(find.byKey(AppKeys.btnPickOnboardingQrFile));
          await tester.pumpAndSettleAsync();

          expect(target.hasVaultKey(), isTrue);
          expect(target.getConfig().tenant, equals('opaque-qr-tenant'));
        }
      },
    );

    testWidgets(
      'ConnectionView routes real scheme-free claim and guardian deep links accurately and stages 2-of-2 guardian quorum',
      (tester) async {
        final owner = await tester.runAsync(
          () => _createSeededSession(
            mockServer,
            bucket: 'opaque-qr-deeplink-bkt',
          ),
        );
        addTearDown(owner!.dispose);
        final bundle = owner.exportCompleteRecoveryKitBundle();

        final (mintHandle, _) = (await tester.runAsync(
          () => owner.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          ),
        ))!;
        addTearDown(() {
          mintHandle.close();
          mintHandle.dispose();
        });
        final share1Wire = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 1,
            includeManifestIfAvailable: false,
          ),
        ))!;
        final share2Svg = mintHandle.renderShareQrSvg(shareIndex: 2);
        final share1Token = (await tester.runAsync(
          () => _extractRealGuardianShareToken(mintHandle, 1),
        ))!;
        final share2Token = (await tester.runAsync(
          () => _extractRealGuardianShareToken(mintHandle, 2),
        ))!;

        // 1. Scheme-free opaque Base32 claim token via DeepLinkBridge unlocks directly.
        final opaqueClaimSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(opaqueClaimSession.dispose);
        await tester.pumpWidget(
          _wrapInShell(
            shell: AppDesignSystem.material,
            locale: const Locale('en'),
            child: ConnectionView(
              key: UniqueKey(),
              session: opaqueClaimSession,
              enableAutoPairingPollTimer: false,
              onConnected: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        DeepLinkBridge.instance.pendingUri.value = bundle.claimQrUri;
        await tester.pumpAndSettleAsync();
        expect(opaqueClaimSession.hasVaultKey(), isTrue);

        // 2. Real scheme-free Base32 Guardian share #1 routes to recovery tab & stages 1 of 2;
        //    share #2 completes 2-of-2 quorum unlock.
        final opaqueGuardianSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(opaqueGuardianSession.dispose);
        await tester.pumpWidget(
          _wrapInShell(
            shell: AppDesignSystem.material,
            locale: const Locale('en'),
            child: ConnectionView(
              key: UniqueKey(),
              session: opaqueGuardianSession,
              enableAutoPairingPollTimer: false,
              onConnected: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        DeepLinkBridge.instance.pendingUri.value = share1Token;
        await tester.pumpAndSettleAsync();
        expect(opaqueGuardianSession.hasVaultKey(), isFalse);
        expect(
          opaqueGuardianSession.stagedGuardianQuorumProgress()?.collectedShares,
          equals(1),
        );
        expect(
          find.byKey(AppKeys.btnOpenGuardianRecoverySheet),
          findsOneWidget,
        );

        DeepLinkBridge.instance.pendingUri.value = share2Token.toLowerCase();
        await tester.pumpAndSettleAsync();
        expect(opaqueGuardianSession.hasVaultKey(), isTrue);
        expect(
          opaqueGuardianSession.getConfig().tenant,
          equals('opaque-qr-tenant'),
        );

        // 3. Picking real scheme-free Guardian share #1 in KeylessOnboardingCard routes to recovery & stages 1 of 2.
        final pickedGuardianSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(pickedGuardianSession.dispose);
        KeylessOnboardingCard.debugQrFilePickerOverride = () async =>
            share1Token;
        await tester.pumpWidget(
          _wrapInShell(
            shell: AppDesignSystem.material,
            locale: const Locale('en'),
            child: ConnectionView(
              key: UniqueKey(),
              session: pickedGuardianSession,
              enableAutoPairingPollTimer: false,
              onConnected: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.tap(find.byKey(AppKeys.btnOnboardingTabScanQr));
        await tester.pumpAndSettleAsync();
        await tester.ensureVisible(find.byKey(AppKeys.btnPickOnboardingQrFile));
        await tester.tap(find.byKey(AppKeys.btnPickOnboardingQrFile));
        await tester.pumpAndSettleAsync();
        expect(pickedGuardianSession.hasVaultKey(), isFalse);
        expect(
          pickedGuardianSession.stagedGuardianQuorumProgress()?.collectedShares,
          equals(1),
        );
        expect(
          find.byKey(AppKeys.btnOpenGuardianRecoverySheet),
          findsOneWidget,
        );

        // 4. Legacy s3nomi://claim/v1# deep link remains supported.
        final legacyClaimSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(legacyClaimSession.dispose);
        await tester.pumpWidget(
          _wrapInShell(
            shell: AppDesignSystem.material,
            locale: const Locale('en'),
            child: ConnectionView(
              key: UniqueKey(),
              session: legacyClaimSession,
              enableAutoPairingPollTimer: false,
              onConnected: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        DeepLinkBridge.instance.pendingUri.value = _encodeLegacyClaimUri(
          bundle.setupToken,
        );
        await tester.pumpAndSettleAsync();
        expect(legacyClaimSession.hasVaultKey(), isTrue);

        // 5. Legacy S3NOMI://GUARDIAN/V1/ share URI stages and pairs with an opaque SVG share.
        final guardianSession = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(guardianSession.dispose);
        await tester.pumpWidget(
          _wrapInShell(
            shell: AppDesignSystem.material,
            locale: const Locale('en'),
            child: ConnectionView(
              key: UniqueKey(),
              session: guardianSession,
              enableAutoPairingPollTimer: false,
              onConnected: () {},
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        DeepLinkBridge.instance.pendingUri.value = _encodeLegacyGuardianUri(
          share1Wire,
        );
        await tester.pumpAndSettleAsync();
        expect(
          guardianSession.stagedGuardianQuorumProgress()?.collectedShares,
          equals(1),
        );

        final unlocked = await tester.runAsync(
          () => guardianSession.stageGuardianShareOrUnlock(
            rawShareInput: Uint8List.fromList(utf8.encode(share2Svg)),
            posture: VaultUnlockPosture.ephemeralRamOnly,
          ),
        );
        expect(unlocked?.unlockedProfile?.tenant, equals('opaque-qr-tenant'));
        expect(guardianSession.hasVaultKey(), isTrue);
      },
    );

    testWidgets(
      'GuardianRecoverySheet manual share field uses scheme-free hint and accepts both real scheme-free and legacy tokens',
      (tester) async {
        final owner = await tester.runAsync(
          () => _createSeededSession(
            mockServer,
            bucket: 'opaque-qr-guardian-sheet-bkt',
          ),
        );
        addTearDown(owner!.dispose);
        final (mintHandle, _) = (await tester.runAsync(
          () => owner.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          ),
        ))!;
        addTearDown(() {
          mintHandle.close();
          mintHandle.dispose();
        });
        final share1Token = (await tester.runAsync(
          () => _extractRealGuardianShareToken(mintHandle, 1),
        ))!;
        final share2Wire = (await tester.runAsync(
          () => mintHandle.exportShareFileBytes(
            shareIndex: 2,
            includeManifestIfAvailable: false,
          ),
        ))!;

        final receiver = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(receiver.dispose);
        final controller = ConnectionAuthController(session: receiver);
        addTearDown(controller.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            shell: AppDesignSystem.material,
            locale: const Locale('en'),
            child: SingleChildScrollView(
              child: GuardianRecoverySheet(
                session: receiver,
                controller: controller,
                initialWorkflow: GuardianRecoveryWorkflow.offlineScan,
                onConnected: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.text('S3NOMI://GUARDIAN/V1/...'), findsNothing);
        expect(find.textContaining('ABCD2345'), findsOneWidget);

        // Stage real scheme-free Base32 share #1.
        await tester.enterText(
          find.byKey(AppKeys.inputGuardianManualShareUri),
          share1Token,
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianStageManualShare),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianStageManualShare));
        await tester.pumpAndSettleAsync();

        expect(
          receiver.stagedGuardianQuorumProgress()?.collectedShares,
          equals(1),
        );

        // Pair with legacy S3NOMI://GUARDIAN/V1/ share #2 to reach quorum.
        await tester.enterText(
          find.byKey(AppKeys.inputGuardianManualShareUri),
          _encodeLegacyGuardianUri(share2Wire),
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(AppKeys.btnGuardianStageManualShare),
        );
        await tester.tap(find.byKey(AppKeys.btnGuardianStageManualShare));
        await tester.pumpAndSettleAsync();

        expect(receiver.hasVaultKey(), isTrue);
      },
    );

    testWidgets(
      'OfflineOobRecoveryCard displays scheme-free guardian hint and accepts pasted real scheme-free tokens',
      (tester) async {
        final owner = await tester.runAsync(
          () => _createSeededSession(mockServer, bucket: 'opaque-qr-oob-bkt'),
        );
        addTearDown(owner!.dispose);
        final (mintHandle, _) = (await tester.runAsync(
          () => owner.mintFamilyGuardianSet(
            threshold: 2,
            total: 3,
            includeManifestSnapshot: true,
          ),
        ))!;
        addTearDown(() {
          mintHandle.close();
          mintHandle.dispose();
        });
        final share1Token = (await tester.runAsync(
          () => _extractRealGuardianShareToken(mintHandle, 1),
        ))!;
        final share2Token = (await tester.runAsync(
          () => _extractRealGuardianShareToken(mintHandle, 2),
        ))!;

        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        await tester.pumpWidget(
          _wrapInShell(
            shell: AppDesignSystem.material,
            locale: const Locale('en'),
            child: SingleChildScrollView(
              child: OfflineOobRecoveryCard(
                session: session,
                isBusy: false,
                onRecoveryMounted: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog),
        );
        await tester.tap(find.byKey(AppKeys.btnOpenOfflineOobRecoveryDialog));
        await tester.pumpAndSettleAsync();

        await tester.ensureVisible(
          find.byKey(AppKeys.btnOfflineMethodGuardian),
        );
        await tester.tap(find.byKey(AppKeys.btnOfflineMethodGuardian));
        await tester.pumpAndSettleAsync();

        expect(find.text('S3NOMI://GUARDIAN/V1/...'), findsNothing);
        expect(find.textContaining('ABCD2345'), findsOneWidget);

        await tester.enterText(
          find.byKey(AppKeys.inputOfflineRecoveryGuardianShares),
          '$share1Token\n$share2Token',
        );
        await tester.pump();
        final field = tester.widget<TextField>(
          find.byKey(AppKeys.inputOfflineRecoveryGuardianShares),
        );
        expect(field.controller?.text, equals('$share1Token\n$share2Token'));
      },
    );
  });

  group(
    'Unbranded plain-matrix print-sheet toggle across shells and locales',
    () {
      testWidgets(
        'GuardianSetupWizardDialog exports unbranded plain-matrix SVG without overflow across all 3 shells and 6 locales at 2.0x text scale',
        (tester) async {
          tester.view.physicalSize = const Size(375, 812);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          final owner = await tester.runAsync(
            () => _createSeededSession(
              mockServer,
              bucket: 'opaque-qr-wizard-bkt',
            ),
          );
          addTearDown(owner!.dispose);

          final exportedFiles = <(String, String)>[];
          GuardianSetupWizardDialog.debugSaveExportedBytesOverride =
              (name, bytes) async {
                exportedFiles.add((name, utf8.decode(bytes)));
              };

          for (final shell in const <AppDesignSystem>[
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            for (final locale in _kAllLocales) {
              exportedFiles.clear();
              await tester.pumpWidget(
                _wrapInShell(
                  shell: shell,
                  locale: locale,
                  textScale: 2.0,
                  child: Builder(
                    builder: (ctx) => ElevatedButton(
                      key: AppKeys.btnOpenGuardianSetupWizard,
                      onPressed: () => unawaited(
                        showGuardianSetupWizardDialog(
                          context: ctx,
                          session: owner,
                          isCupertino: shell == AppDesignSystem.cupertino,
                          isFluent: shell == AppDesignSystem.fluent,
                        ),
                      ),
                      child: const Text('Wizard'),
                    ),
                  ),
                ),
              );
              await tester.pumpAndSettleAsync();
              await tester.tap(find.byKey(AppKeys.btnOpenGuardianSetupWizard));
              await tester.pumpUntilWidgetFound(
                find.byKey(AppKeys.dialogGuardianSetupWizard),
              );
              await tester.pumpAndSettleAsync();

              await tester.ensureVisible(
                find.byKey(AppKeys.btnMintFamilyGuardianSet),
              );
              await tester.tap(find.byKey(AppKeys.btnMintFamilyGuardianSet));
              await tester.pumpUntilWidgetFound(
                find.byKey(AppKeys.btnExportGuardianShare1FridgeSvg),
              );
              await tester.pumpAndSettleAsync();

              final toggleFinder = find.byKey(
                AppKeys.switchGuardianPlainMatrixSheet,
              );
              expect(
                toggleFinder,
                findsOneWidget,
                reason: 'Missing plain-matrix toggle in $shell / $locale',
              );
              await tester.ensureVisible(toggleFinder);
              await tester.tap(toggleFinder);
              await tester.pumpAndSettleAsync();

              final exportBtn = find.byKey(
                AppKeys.btnExportGuardianShare1FridgeSvg,
              );
              await tester.ensureVisible(exportBtn);
              await tester.tap(exportBtn);
              await tester.pumpAndSettleAsync();

              expect(
                exportedFiles,
                hasLength(1),
                reason: 'Expected plain-matrix SVG export in $shell / $locale',
              );
              final (filename, svgContent) = exportedFiles.single;
              _assertNoBrandTerms(filename);
              expect(filename, endsWith('.svg'));
              expect(svgContent, contains('width="180mm" height="240mm"'));
              expect(svgContent, contains('aria-label="QR Code"'));
              expect(svgContent, isNot(contains('<text')));
              expect(svgContent, isNot(contains('<title')));
              _assertNoBrandTerms(svgContent, allowSvgNamespace: true);

              // Dismiss wizard cleanly before next matrix iteration.
              final closeBtn = find.byKey(AppKeys.btnCloseGuardianSetupWizard);
              await tester.ensureVisible(closeBtn);
              await tester.tap(closeBtn);
              await tester.pumpAndSettleAsync();
              expect(tester.takeException(), isNull);
            }
          }
        },
      );
    },
  );

  group('Diagnostic logger scheme-free opaque QR token redaction', () {
    void assertOpaqueQrRedaction(String Function(String) redactFn) {
      final opaqueUpper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' * 8;
      final opaqueLower = opaqueUpper.toLowerCase();
      final opaqueZeroWidth =
          '${opaqueUpper.substring(0, 40)}\u200b${opaqueUpper.substring(40)}';
      final opaqueWithAkia = 'AKIA${opaqueUpper.substring(4)}';
      final upperHexB32Len128 = 'ABCDEF234567ABCDEF234567ABCDEF23' * 4;
      final lowerHexB32Len160 = 'abcdef234567abcdef234567abcdef23' * 5;
      final hex64 = '0123456789abcdef' * 4;
      final sha512Hex128 = '0123456789abcdef' * 8;

      expect(upperHexB32Len128.length, equals(128));
      expect(lowerHexB32Len160.length, equals(160));

      final log =
          'scan=$opaqueUpper low=$opaqueLower zw=$opaqueZeroWidth '
          'tok=$opaqueWithAkia u128=$upperHexB32Len128 l160=$lowerHexB32Len160 '
          'bad_uri=autonomi://$opaqueUpper '
          'dm=autonomi://$hex64 hex64=$hex64 sha=$sha512Hex128';

      final scrubbed = redactFn(log);

      expect(scrubbed, isNot(contains(opaqueUpper.substring(0, 32))));
      expect(scrubbed, isNot(contains(opaqueLower.substring(0, 32))));
      expect(scrubbed, isNot(contains(opaqueUpper.substring(40, 80))));
      expect(scrubbed, isNot(contains(opaqueWithAkia.substring(0, 32))));
      expect(scrubbed, isNot(contains(upperHexB32Len128.substring(0, 32))));
      expect(scrubbed, isNot(contains(lowerHexB32Len160.substring(0, 32))));
      expect(scrubbed, contains('bad_uri=autonomi://[REDACTED_QR_TOKEN]'));
      expect(scrubbed, contains('tok=[REDACTED_ACCESS_KEY]'));
      expect(
        RegExp(r'\[REDACTED_QR_TOKEN\]').allMatches(scrubbed).length,
        equals(6),
      );
      expect(scrubbed, contains('dm=autonomi://$hex64'));
      expect(scrubbed, contains('hex64=[REDACTED_HEX_KEY]'));
      expect(scrubbed, contains('sha=$sha512Hex128'));
      expect(redactFn(scrubbed), equals(scrubbed));
    }

    test('Rust redactor scrubs scheme-free Base32 QR tokens and autonomi URIs while preserving hex digests', () {
      assertOpaqueQrRedaction(AppDiagnosticLogger.instance.redact);
    });

    test('Pure-Dart fallback redactor matches Rust redaction parity on scheme-free Base32 QR tokens', () {
      assertOpaqueQrRedaction(AppDiagnosticLogger.debugFallbackRedactForTest);
    });

    test('Leaves 128-character lowercase hex-alphabet Base32 strings intact across Rust and Dart fallback redactors', () {
      final lowerHexB32Len128 = 'abcdef234567abcdef234567abcdef23' * 4;
      expect(lowerHexB32Len128.length, equals(128));
      final input = 'digest=$lowerHexB32Len128';
      expect(AppDiagnosticLogger.instance.redact(input), equals(input));
      expect(
        AppDiagnosticLogger.debugFallbackRedactForTest(input),
        equals(input),
      );
    });
  });
}
