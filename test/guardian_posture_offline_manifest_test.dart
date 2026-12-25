import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/views/connection/connection_auth_controller.dart';

class _InMemoryTestPersistenceService extends AppPersistenceService {
  int persistConnectionSuccessCalls = 0;

  _InMemoryTestPersistenceService()
    : super(prefs: InMemoryPreferencesBackend(), forceWebMode: false);

  @override
  Future<PersistedPreferenceSnapshot> loadSnapshot() async {
    return const PersistedPreferenceSnapshot(
      endpoint: 'https://s3.example.test',
      tenant: '',
      bucket: '',
      designSystem: AppDesignSystem.auto,
      themeMode: AppThemeMode.system,
      colorPreset: AppColorPreset.oceanBlue,
      screenLayoutPref: AppScreenLayoutPreference.auto,
      languagePreference: AppLanguagePreference.system,
      fastMode: true,
      allowEnterpriseOsRoots: false,
      privacyProxyRead: false,
      vaultUnlockPosture: VaultUnlockPosture.coldKitOrGuardian,
      hasExplicitVaultUnlockPosture: true,
      maxSeenSecurityEpoch: null,
      securityEpochDowngradeDetected: false,
      webSealedProfileConsent: false,
      hasWebSealedProfile: false,
    );
  }

  @override
  Future<void> persistConnectionSuccess({
    required S3NomiSession session,
    bool persistUnlockPosture = true,
  }) async {
    persistConnectionSuccessCalls++;
  }
}

class _FakeGuardianPostureSession implements S3NomiSession {
  ConnectionConfig _config;
  String _bucket;
  VaultUnlockPosture _posture = VaultUnlockPosture.ephemeralRamOnly;
  bool _hasKey = false;
  bool hasPendingManifest;
  bool oobRecoveryOnly = false;
  int verifyAndConnectCalls = 0;
  int mountOfflineManifestCalls = 0;
  int clearPendingManifestCalls = 0;
  int setPostureCalls = 0;
  List<bool> mountRawCiphertextArgs = <bool>[];
  List<VaultUnlockPosture> requestedUnlockPostures = <VaultUnlockPosture>[];
  ConnectionStatus? verifyAndConnectResult;
  Object? verifyAndConnectError;
  Future<void> Function()? beforeUnlockReturns;
  final OfflineManifestRecoverySummary offlineSummary;

  _FakeGuardianPostureSession({
    required ConnectionConfig config,
    this.hasPendingManifest = false,
    ConnectionStatus? verifyAndConnectResult,
    this.verifyAndConnectError,
    OfflineManifestRecoverySummary? offlineSummary,
  }) : _config = config,
       _bucket = config.bucket,
       verifyAndConnectResult =
           verifyAndConnectResult ??
           const ConnectionStatus(isConnected: true, message: 'Connected'),
       offlineSummary =
           offlineSummary ??
           OfflineManifestRecoverySummary(
             bucket: 'family-vault',
             objectCount: BigInt.from(7),
             skippedUncommittedCount: BigInt.zero,
             archiveFormat: 's3nomi-manifest-v3',
             rawCiphertextOnly: false,
             ingestCapped: false,
           );

  @override
  bool get isDisposed => false;

  @override
  ConnectionConfig getConfig() => _config;

  @override
  String currentBucket() => _bucket;

  @override
  bool hasVaultKey() => _hasKey;

  @override
  bool isGatewaySessionActive() => _hasKey && !oobRecoveryOnly;

  @override
  bool isOobRecoveryOnly() => oobRecoveryOnly;

  @override
  bool isOobRecoveryRawOnly() => false;

  @override
  bool isRecoveryKitBackupRequired() => false;

  @override
  ObjectPathEncryptionMode getObjectPathEncryptionMode() =>
      ObjectPathEncryptionMode.encryptedSiv;

  @override
  VaultUnlockPosture getUnlockPosture() => _posture;

  @override
  void setUnlockPosture({required VaultUnlockPosture posture}) {
    setPostureCalls++;
    _posture = posture;
  }

  @override
  String? visualVaultAndBuildFingerprint() => 'A1B2-C3D4';

  @override
  LocalServerInfo? getSpawnedServer() => null;

  @override
  GuardianQuorumProgress? stagedGuardianQuorumProgress() => null;

  @override
  bool hasPendingGuardianOfflineManifest() => hasPendingManifest;

  @override
  void clearPendingGuardianOfflineManifest() {
    clearPendingManifestCalls++;
    hasPendingManifest = false;
  }

  @override
  Future<UnlockedProfileSummary> unlockWithGuardianShares({
    required List<Uint8List> shareInputs,
    required VaultUnlockPosture posture,
  }) async {
    requestedUnlockPostures.add(posture);
    await beforeUnlockReturns?.call();
    _hasKey = true;
    _posture = posture;
    _bucket = offlineSummary.bucket;
    _config = ConnectionConfig(
      endpoint: 'https://s3.example.test',
      tenant: 'family-tenant',
      bucket: offlineSummary.bucket,
      accessKey: 'AKIAEXAMPLE',
      secretKey: 'SECRETEXAMPLE',
      passphrase: '',
    );
    return UnlockedProfileSummary(
      endpoint: _config.endpoint,
      tenant: _config.tenant,
      bucket: _config.bucket,
      accessKey: _config.accessKey,
      pathMode: KeylessPathMode.siv,
      posture: posture,
      requiresRecoveryKitBackup: false,
      requiresVaultPassphrase: false,
      vaultFingerprint: 'A1B2-C3D4',
      upgradedSecurityEpoch: false,
      lowEntropyPinWarning: false,
    );
  }

  @override
  Future<ConnectionStatus> verifyAndConnect() async {
    verifyAndConnectCalls++;
    final err = verifyAndConnectError;
    if (err != null) {
      throw err;
    }
    return verifyAndConnectResult!;
  }

  @override
  Future<OfflineManifestRecoverySummary> mountPendingGuardianOfflineManifest({
    required bool rawCiphertextOnly,
  }) async {
    mountOfflineManifestCalls++;
    mountRawCiphertextArgs.add(rawCiphertextOnly);
    hasPendingManifest = false;
    oobRecoveryOnly = true;
    _bucket = offlineSummary.bucket;
    return offlineSummary;
  }

  @override
  Future<MultipartCleanupResult> cleanupStaleMultipartUploads({
    String? bucket,
    BigInt? minAgeSecs,
  }) async {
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

void main() {
  late AppLocalizations enL10n;
  late _InMemoryTestPersistenceService persistence;

  setUpAll(() {
    enL10n = lookupAppLocalizations(const Locale('en'));
  });

  setUp(() {
    persistence = _InMemoryTestPersistenceService();
    AppPersistenceService.debugSetInstance(persistence);
  });

  ConnectionConfig emptyConfig() => const ConnectionConfig(
    endpoint: '',
    tenant: '',
    bucket: '',
    accessKey: '',
    secretKey: '',
    passphrase: '',
  );

  List<Uint8List> makeShareInputs() => <Uint8List>[
    Uint8List.fromList(List<int>.filled(32, 0x41)),
    Uint8List.fromList(List<int>.filled(32, 0x42)),
  ];

  void expectAllZeroed(List<Uint8List> buffers) {
    for (final buf in buffers) {
      expect(buf, everyElement(equals(0)));
    }
  }

  group('Posture 1 guardian unlock offline manifest fallback', () {
    test('falls back to embedded offline manifest and scrubs share buffers when gateway is unreachable', () async {
      final session = _FakeGuardianPostureSession(
        config: emptyConfig(),
        hasPendingManifest: true,
        verifyAndConnectError: const S3nomiError(
          code: S3nomiErrorCode.streamInterrupted,
          message: 'gateway unreachable',
        ),
      );
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final shareInputs = makeShareInputs();
      final announcements = <String>[];
      var connectedCount = 0;
      var offlineMountedCount = 0;

      await controller.unlockWithGuardianShares(
        shareInputs: shareInputs,
        resolveL10n: () => enL10n,
        isMounted: () => true,
        announce: announcements.add,
        onConnected: () => connectedCount++,
        onOfflineRecoveryMounted: () => offlineMountedCount++,
      );

      expectAllZeroed(shareInputs);
      expect(session.verifyAndConnectCalls, equals(1));
      expect(session.mountOfflineManifestCalls, equals(1));
      expect(session.mountRawCiphertextArgs, equals(<bool>[false]));
      expect(connectedCount, equals(0));
      expect(offlineMountedCount, equals(1));
      expect(controller.isSuccess, isTrue);
      expect(controller.isConfirmPromptBanner, isFalse);
      expect(controller.awaitingPostGuardianRestoreReview, isFalse);
      expect(controller.restoredViaGuardianRescue, isFalse);
      expect(controller.stolenDeviceAccessDeactivated, isFalse);
      expect(controller.bucketCtrl.text, equals('family-vault'));
      expect(
        controller.statusMessage,
        equals(enL10n.offlineRecoveryMountedAnnouncement('family-vault', 7)),
      );
      expect(announcements, contains(controller.statusMessage));
    });

    test('falls back to embedded offline manifest when verifyAndConnect returns disconnected status', () async {
      final session = _FakeGuardianPostureSession(
        config: emptyConfig(),
        hasPendingManifest: true,
        verifyAndConnectResult: const ConnectionStatus(
          isConnected: false,
          message: 'gateway offline',
        ),
      );
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final shareInputs = makeShareInputs();
      var connectedCount = 0;
      var offlineMountedCount = 0;

      await controller.unlockWithGuardianShares(
        shareInputs: shareInputs,
        resolveL10n: () => enL10n,
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCount++,
        onOfflineRecoveryMounted: () => offlineMountedCount++,
      );

      expectAllZeroed(shareInputs);
      expect(session.verifyAndConnectCalls, equals(1));
      expect(session.mountOfflineManifestCalls, equals(1));
      expect(connectedCount, equals(0));
      expect(offlineMountedCount, equals(1));
      expect(controller.isSuccess, isTrue);
      expect(controller.awaitingPostGuardianRestoreReview, isFalse);
    });

    test('mounts embedded manifest immediately without dialing gateway when offlineManifestOnly is true', () async {
      final session = _FakeGuardianPostureSession(
        config: emptyConfig(),
        hasPendingManifest: true,
      );
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final shareInputs = makeShareInputs();
      var connectedCount = 0;
      var offlineMountedCount = 0;

      await controller.unlockWithGuardianShares(
        shareInputs: shareInputs,
        offlineManifestOnly: true,
        resolveL10n: () => enL10n,
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCount++,
        onOfflineRecoveryMounted: () => offlineMountedCount++,
      );

      expectAllZeroed(shareInputs);
      expect(session.verifyAndConnectCalls, equals(0));
      expect(session.mountOfflineManifestCalls, equals(1));
      expect(session.mountRawCiphertextArgs, equals(<bool>[false]));
      expect(connectedCount, equals(0));
      expect(offlineMountedCount, equals(1));
      expect(
        controller.unlockPosture,
        equals(VaultUnlockPosture.sealedLocalProfile),
      );
      expect(controller.awaitingPostGuardianRestoreReview, isFalse);
      expect(controller.restoredViaGuardianRescue, isFalse);
      expect(controller.stolenDeviceAccessDeactivated, isFalse);
    });

    test('normalizes legacy coldKitOrGuardian posture to sealedLocalProfile on native when online', () async {
      final session = _FakeGuardianPostureSession(
        config: emptyConfig(),
        hasPendingManifest: true,
        verifyAndConnectResult: const ConnectionStatus(
          isConnected: true,
          message: 'Connected',
        ),
      );
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final shareInputs = makeShareInputs();
      var connectedCount = 0;
      var offlineMountedCount = 0;

      await controller.unlockWithGuardianShares(
        shareInputs: shareInputs,
        resolveL10n: () => enL10n,
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCount++,
        onOfflineRecoveryMounted: () => offlineMountedCount++,
      );

      expectAllZeroed(shareInputs);
      expect(
        session.requestedUnlockPostures,
        equals(<VaultUnlockPosture>[VaultUnlockPosture.sealedLocalProfile]),
      );
      expect(
        controller.unlockPosture,
        equals(VaultUnlockPosture.sealedLocalProfile),
      );
      expect(session.verifyAndConnectCalls, equals(1));
      expect(session.clearPendingManifestCalls, equals(1));
      expect(persistence.persistConnectionSuccessCalls, equals(1));
      expect(session.mountOfflineManifestCalls, equals(0));
      expect(controller.restoredViaGuardianRescue, isTrue);
      expect(controller.awaitingPostGuardianRestoreReview, isTrue);
      expect(controller.stolenDeviceAccessDeactivated, isFalse);
      expect(controller.isSuccess, isTrue);
      expect(connectedCount, equals(0));
      expect(offlineMountedCount, equals(0));
    });

    test('does not fall back to offline manifest when gateway rejects authentication', () async {
      final session = _FakeGuardianPostureSession(
        config: emptyConfig(),
        hasPendingManifest: true,
        verifyAndConnectError: const S3nomiError(
          code: S3nomiErrorCode.authFailed,
          message: 'invalid signature',
        ),
      );
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final shareInputs = makeShareInputs();
      var connectedCount = 0;
      var offlineMountedCount = 0;

      await controller.unlockWithGuardianShares(
        shareInputs: shareInputs,
        resolveL10n: () => enL10n,
        isMounted: () => true,
        announce: (_) {},
        onConnected: () => connectedCount++,
        onOfflineRecoveryMounted: () => offlineMountedCount++,
      );

      expectAllZeroed(shareInputs);
      expect(session.verifyAndConnectCalls, equals(1));
      expect(session.mountOfflineManifestCalls, equals(0));
      expect(controller.isSuccess, isFalse);
      expect(controller.statusMessage, isNotNull);
      expect(connectedCount, equals(0));
      expect(offlineMountedCount, equals(0));
    });

    test('skips post-unlock state mutations and scrubs share buffers when unmounted during unlock', () async {
      var mounted = true;
      final session =
          _FakeGuardianPostureSession(
              config: emptyConfig(),
              hasPendingManifest: true,
            )
            ..beforeUnlockReturns = () async {
              mounted = false;
            };
      final controller = ConnectionAuthController(
        session: session,
        enableAutoPairingPollTimer: false,
        areDevBinariesAvailableOverride: () => false,
      );
      addTearDown(controller.dispose);

      final shareInputs = makeShareInputs();
      var connectedCount = 0;
      var offlineMountedCount = 0;

      await controller.unlockWithGuardianShares(
        shareInputs: shareInputs,
        resolveL10n: () => enL10n,
        isMounted: () => mounted,
        announce: (_) {},
        onConnected: () => connectedCount++,
        onOfflineRecoveryMounted: () => offlineMountedCount++,
      );

      expectAllZeroed(shareInputs);
      expect(session.verifyAndConnectCalls, equals(0));
      expect(session.mountOfflineManifestCalls, equals(0));
      expect(connectedCount, equals(0));
      expect(offlineMountedCount, equals(0));
      expect(controller.awaitingPostGuardianRestoreReview, isFalse);
      expect(controller.restoredViaGuardianRescue, isFalse);
    });
  });
}
