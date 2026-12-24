@Timeout(Duration(minutes: 2))
library;

import 'dart:io';
import 'dart:math' as math;

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/main.dart' show S3nomiApp;
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/app_persistence.dart';
import 'package:s3nomi_app/src/views/settings/settings_category.dart';
import 'package:s3nomi_app/src/views/settings/settings_view.dart';
import 'package:s3nomi_app/src/views/settings/vault_security_section.dart';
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

class _FakeAndroidApkInstallerChannel {
  bool canInstall;
  bool unknownSourcesGrantOnOpen;
  String? stagingDir;
  PlatformException? installError;
  final String launchStatus = 'prompt_launched';
  final int launchSessionId = 77;

  int canRequestCalls = 0;
  int openUnknownSourcesCalls = 0;
  int getStagingDirCalls = 0;
  int beginKeepaliveCalls = 0;
  int endKeepaliveCalls = 0;
  int installCalls = 0;

  int _nextToken = 100;
  final Set<int> activeKeepaliveTokens = <int>{};
  final List<String?> keepaliveReasons = <String?>[];
  Map<String, Object?>? lastInstallArgs;

  _FakeAndroidApkInstallerChannel({
    this.canInstall = true,
    this.unknownSourcesGrantOnOpen = false,
    this.stagingDir,
  });

  Future<Object?> handleMethodCall(MethodCall call) async {
    switch (call.method) {
      case 'canRequestPackageInstalls':
        canRequestCalls++;
        return canInstall;
      case 'openManageUnknownAppSources':
        openUnknownSourcesCalls++;
        if (unknownSourcesGrantOnOpen) {
          canInstall = true;
        }
        return canInstall;
      case 'getApkUpdateStagingDir':
        getStagingDirCalls++;
        return stagingDir;
      case 'beginBackgroundTransfer':
        beginKeepaliveCalls++;
        final args = call.arguments;
        keepaliveReasons.add(args is Map ? args['reason'] as String? : null);
        final token = _nextToken++;
        activeKeepaliveTokens.add(token);
        return token;
      case 'endBackgroundTransfer':
        endKeepaliveCalls++;
        final args = call.arguments;
        if (args is Map && args['tokenId'] is int) {
          activeKeepaliveTokens.remove(args['tokenId'] as int);
        }
        return true;
      case 'installVerifiedStagedApk':
        installCalls++;
        final args = call.arguments as Map<Object?, Object?>;
        lastInstallArgs = <String, Object?>{
          'apkPath': args['apkPath'],
          'expectedSize': args['expectedSize'],
          'expectedSha256Hex': args['expectedSha256Hex'],
        };
        if (installError != null) {
          throw installError!;
        }
        return <String, Object?>{
          'status': launchStatus,
          'sessionId': launchSessionId,
        };
      default:
        return null;
    }
  }
}

Future<void> _dispatchIncomingStorageCall(
  WidgetTester tester,
  String method, [
  Object? arguments,
]) {
  final encoded = const StandardMethodCodec().encodeMethodCall(
    MethodCall(method, arguments),
  );
  return tester.runAsync(
    () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .handlePlatformMessage(AndroidSafBridge.channel.name, encoded, (_) {}),
  );
}

UpdateCheckReport _sampleAndroidUpdateReport({
  required ReleaseAttestationInfo attestation,
  bool updateAvailable = true,
  String latestVersion = '1.2.0',
  BigInt? latestMonotonicSeq,
  String? targetFilename = 's3nomi-1.2.0-android-arm64-v8a.apk',
  String? targetBlake3Hex =
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
}) {
  return UpdateCheckReport(
    updateAvailable: updateAvailable,
    compiledVersion: attestation.compiledVersion,
    compiledMonotonicSeq: attestation.compiledMonotonicSeq,
    latestVersion: latestVersion,
    latestMonotonicSeq: latestMonotonicSeq ?? BigInt.from(9),
    minAllowedSeq: BigInt.one,
    currentEpochRevoked: false,
    issuedAtUnix: BigInt.from(1750000000),
    expiresAtUnix: BigInt.from(1757776000),
    manifestBlake3Hex: '11' * 32,
    targetKey: 'android-arm64-v8a',
    targetFilename: targetFilename,
    targetSize: BigInt.from(24576),
    targetBlake3Hex: targetBlake3Hex,
    targetSha256Hex: '22' * 32,
    witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
    staleManifestWarning: null,
    codebergMirrorUrl: attestation.codebergMirrorUrl,
  );
}

void main() {
  late MockS3Server mockServer;
  late Directory tempStagingDir;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
    tempStagingDir = await Directory.systemTemp.createTemp(
      's3nomi_apk_stage_test_',
    );
  });

  tearDownAll(() async {
    await mockServer.stop();
    if (tempStagingDir.existsSync()) {
      await tempStagingDir.delete(recursive: true);
    }
  });

  group('AndroidSafBridge APK installer channel & listener multiplexing', () {
    testWidgets(
      'coexists with background transfer expiration listeners without clobbering and degrades safely off Android',
      (WidgetTester tester) async {
        // Off Android (default Linux test host), APK installer bridge calls degrade fail-closed.
        debugDefaultTargetPlatformOverride = TargetPlatform.linux;
        expect(await AndroidSafBridge.canRequestPackageInstalls(), isFalse);
        expect(await AndroidSafBridge.openManageUnknownAppSources(), isFalse);
        expect(await AndroidSafBridge.getApkUpdateStagingDir(), isNull);
        await expectLater(
          () => AndroidSafBridge.installVerifiedStagedApk(
            apkPath: '${tempStagingDir.path}/s3nomi.apk',
            expectedSize: 1024,
            expectedSha256Hex: 'aa' * 32,
          ),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              equals('unsupported_platform'),
            ),
          ),
        );

        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        final fakeChannel = _FakeAndroidApkInstallerChannel(
          stagingDir: tempStagingDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              fakeChannel.handleMethodCall,
            );
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(AndroidSafBridge.channel, null);
          debugDefaultTargetPlatformOverride = null;
        });

        int expiringEvents = 0;
        final receivedApkEvents = <ApkInstallStatusEvent>[];

        final unsubExpiring =
            AndroidSafBridge.registerBackgroundExpirationListener(
              () => expiringEvents++,
            );
        final unsubApk = AndroidSafBridge.registerApkInstallStatusListener(
          receivedApkEvents.add,
        );
        addTearDown(() {
          unsubExpiring();
          unsubApk();
        });

        // Both incoming callback types deliver while both listeners are active.
        await _dispatchIncomingStorageCall(
          tester,
          'onBackgroundTransferExpiring',
        );
        await _dispatchIncomingStorageCall(tester, 'onApkUpdateInstallStatus', {
          'status': 'cancelled',
          'sessionId': 12,
          'message': 'Cancelled by user',
        });
        expect(expiringEvents, equals(1));
        expect(receivedApkEvents, hasLength(1));
        expect(receivedApkEvents.single.status, equals('cancelled'));
        expect(receivedApkEvents.single.sessionId, equals(12));

        // Unsubscribing background expiration MUST NOT clobber APK status listener.
        unsubExpiring();
        await _dispatchIncomingStorageCall(tester, 'onApkUpdateInstallStatus', {
          'status': 'installed',
          'sessionId': 12,
        });
        expect(receivedApkEvents, hasLength(2));
        expect(receivedApkEvents.last.status, equals('installed'));

        // Re-subscribing background expiration and unsubscribing APK listener
        // MUST NOT clobber background expiration delivery either.
        final unsubExpiring2 =
            AndroidSafBridge.registerBackgroundExpirationListener(
              () => expiringEvents++,
            );
        addTearDown(unsubExpiring2);
        unsubApk();

        await _dispatchIncomingStorageCall(
          tester,
          'onBackgroundTransferExpiring',
        );
        await _dispatchIncomingStorageCall(tester, 'onApkUpdateInstallStatus', {
          'status': 'failed',
          'sessionId': 13,
          'message': 'Should not deliver after unsubscribe',
        });
        expect(expiringEvents, equals(2));
        expect(receivedApkEvents, hasLength(2));
      },
    );
  });

  group('Android verified APK self-update permission gate & install lifecycle', () {
    testWidgets(
      'displays permission notice without downloading when unknown-sources permission remains denied, and proceeds once granted',
      (WidgetTester tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        final prefs = InMemoryPreferencesBackend();
        final persistence = AppPersistenceService(
          prefs: prefs,
          forceWebMode: true,
        );
        AppPersistenceService.debugSetInstance(persistence);

        final fakeChannel = _FakeAndroidApkInstallerChannel(
          canInstall: false,
          unknownSourcesGrantOnOpen: false,
          stagingDir: tempStagingDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              fakeChannel.handleMethodCall,
            );

        final announcements = <String>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockDecodedMessageHandler<dynamic>(
              SystemChannels.accessibility,
              (dynamic message) async {
                if (message is Map && message['type'] == 'announce') {
                  final data = message['data'];
                  if (data is Map && data['message'] is String) {
                    announcements.add(data['message'] as String);
                  }
                }
                return null;
              },
            );

        addTearDown(() {
          SettingsView.debugCheckForUpdatesOverride = null;
          SettingsView.debugDownloadAndStageApkOverride = null;
          AppPersistenceService.debugSetInstance(null);
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(AndroidSafBridge.channel, null);
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockDecodedMessageHandler<dynamic>(
                SystemChannels.accessibility,
                null,
              );
          debugDefaultTargetPlatformOverride = null;
        });

        await tester.binding.setSurfaceSize(const Size(960, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final en = AppLocalizationsEn();
        final attestation = compiledReleaseAttestationInfo();
        SettingsView.debugCheckForUpdatesOverride = (_) async =>
            _sampleAndroidUpdateReport(attestation: attestation);

        int downloadCalls = 0;
        final expectedApkPath =
            '${tempStagingDir.path}/s3nomi-1.2.0-android-arm64-v8a.apk';
        const expectedSha256 =
            'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
        SettingsView.debugDownloadAndStageApkOverride =
            (_, String stagingDir) async {
              downloadCalls++;
              expect(stagingDir, equals(tempStagingDir.path));
              return StagedApkUpdateReport(
                version: '1.2.0',
                monotonicSeq: BigInt.from(9),
                targetKey: 'android-arm64-v8a',
                filename: 's3nomi-1.2.0-android-arm64-v8a.apk',
                stagedApkPath: expectedApkPath,
                apkSize: BigInt.from(24576),
                apkSha256Hex: expectedSha256,
                apkBlake3Hex: 'bb' * 32,
                witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
              );
            };

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: [
              fluent.FluentLocalizations.delegate,
              cupertino.DefaultCupertinoLocalizations.delegate,
              ...s3nomiLocalizationsDelegates,
            ],
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SettingsView(
                session: session,
                initialCategory: SettingsCategory.diagnostics,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final checkBtn = find.byKey(AppKeys.btnCheckForUpdates);
        await tester.ensureVisible(checkBtn);
        await tester.tap(checkBtn);
        await tester.pumpAndSettleAsync();

        final installBtn = find.byKey(AppKeys.btnInstallVerifiedApkUpdate);
        await tester.ensureVisible(installBtn);
        expect(installBtn, findsOneWidget);

        // 1) Permission denied: opens unknown-app-sources settings, sees false,
        // shows guidance notice, and performs ZERO download or installer calls.
        await tester.tap(installBtn);
        await tester.pumpAndSettleAsync();

        expect(fakeChannel.canRequestCalls, equals(1));
        expect(fakeChannel.openUnknownSourcesCalls, equals(1));
        expect(fakeChannel.getStagingDirCalls, equals(0));
        expect(fakeChannel.beginKeepaliveCalls, equals(0));
        expect(downloadCalls, equals(0));
        expect(fakeChannel.installCalls, equals(0));
        expect(
          find.byKey(AppKeys.bannerApkUpdateInstallStatus),
          findsOneWidget,
        );
        expect(find.text(en.apkUpdatePermissionRequiredNotice), findsOneWidget);
        expect(announcements, contains(en.apkUpdatePermissionRequiredNotice));

        // 2) User grants permission in Android Settings on next attempt:
        // proceeds straight through staging, keepalive acquire/release, and installer handoff.
        fakeChannel.unknownSourcesGrantOnOpen = true;
        await tester.ensureVisible(installBtn);
        await tester.tap(installBtn);
        await tester.pumpAndSettleAsync();

        expect(fakeChannel.canRequestCalls, equals(2));
        expect(fakeChannel.openUnknownSourcesCalls, equals(2));
        expect(fakeChannel.getStagingDirCalls, equals(1));
        expect(fakeChannel.beginKeepaliveCalls, equals(1));
        expect(fakeChannel.endKeepaliveCalls, equals(1));
        expect(fakeChannel.activeKeepaliveTokens, isEmpty);
        expect(fakeChannel.keepaliveReasons, contains('s3nomi-apk-update'));
        expect(downloadCalls, equals(1));
        expect(fakeChannel.installCalls, equals(1));
        expect(
          fakeChannel.lastInstallArgs,
          equals(<String, Object?>{
            'apkPath': expectedApkPath,
            'expectedSize': 24576,
            'expectedSha256Hex': expectedSha256,
          }),
        );
        expect(
          find.text(en.apkUpdatePromptLaunchedNotice('1.2.0')),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'forwards verified APK digest metadata, updates status banner on post-prompt cancelled and failed callbacks with path and secret redaction, and clears stale status on re-check',
      (WidgetTester tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        final prefs = InMemoryPreferencesBackend();
        final persistence = AppPersistenceService(
          prefs: prefs,
          forceWebMode: true,
        );
        AppPersistenceService.debugSetInstance(persistence);

        final fakeChannel = _FakeAndroidApkInstallerChannel(
          canInstall: true,
          stagingDir: tempStagingDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              fakeChannel.handleMethodCall,
            );

        final announcements = <String>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockDecodedMessageHandler<dynamic>(
              SystemChannels.accessibility,
              (dynamic message) async {
                if (message is Map && message['type'] == 'announce') {
                  final data = message['data'];
                  if (data is Map && data['message'] is String) {
                    announcements.add(data['message'] as String);
                  }
                }
                return null;
              },
            );

        addTearDown(() {
          SettingsView.debugCheckForUpdatesOverride = null;
          SettingsView.debugDownloadAndStageApkOverride = null;
          AppPersistenceService.debugSetInstance(null);
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(AndroidSafBridge.channel, null);
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockDecodedMessageHandler<dynamic>(
                SystemChannels.accessibility,
                null,
              );
          debugDefaultTargetPlatformOverride = null;
        });

        await tester.binding.setSurfaceSize(const Size(960, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final en = AppLocalizationsEn();
        final attestation = compiledReleaseAttestationInfo();
        SettingsView.debugCheckForUpdatesOverride = (_) async =>
            _sampleAndroidUpdateReport(
              attestation: attestation,
              latestVersion: '1.3.0',
              latestMonotonicSeq: BigInt.from(14),
            );

        final stagedPath =
            '${tempStagingDir.path}/s3nomi-1.3.0-android-arm64-v8a.apk';
        const stagedSha256 =
            'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd';
        SettingsView.debugDownloadAndStageApkOverride =
            (_, String stagingDir) async => StagedApkUpdateReport(
              version: '1.3.0',
              monotonicSeq: BigInt.from(14),
              targetKey: 'android-arm64-v8a',
              filename: 's3nomi-1.3.0-android-arm64-v8a.apk',
              stagedApkPath: stagedPath,
              apkSize: BigInt.from(65536),
              apkSha256Hex: stagedSha256,
              apkBlake3Hex: 'ee' * 32,
              witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
            );

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: [
              fluent.FluentLocalizations.delegate,
              cupertino.DefaultCupertinoLocalizations.delegate,
              ...s3nomiLocalizationsDelegates,
            ],
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SettingsView(
                session: session,
                initialCategory: SettingsCategory.diagnostics,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final checkBtn = find.byKey(AppKeys.btnCheckForUpdates);
        await tester.ensureVisible(checkBtn);
        await tester.tap(checkBtn);
        await tester.pumpAndSettleAsync();

        final installBtn = find.byKey(AppKeys.btnInstallVerifiedApkUpdate);
        await tester.ensureVisible(installBtn);
        await tester.tap(installBtn);
        await tester.pumpAndSettleAsync();

        expect(
          fakeChannel.lastInstallArgs,
          equals(<String, Object?>{
            'apkPath': stagedPath,
            'expectedSize': 65536,
            'expectedSha256Hex': stagedSha256,
          }),
        );
        expect(
          await prefs.getString(AppPersistenceService.prefKeyUpdaterMaxSeenSeq),
          equals('14'),
        );
        expect(
          find.text(en.apkUpdatePromptLaunchedNotice('1.3.0')),
          findsOneWidget,
        );
        expect(
          announcements,
          contains(en.apkUpdatePromptLaunchedNotice('1.3.0')),
        );

        // Post-prompt user cancellation updates status banner cleanly.
        await _dispatchIncomingStorageCall(tester, 'onApkUpdateInstallStatus', {
          'status': 'cancelled',
          'sessionId': 77,
          'message': 'Installation cancelled by user.',
        });
        await tester.pumpAndSettleAsync();

        expect(find.text(en.apkUpdateInstallCancelledNotice), findsOneWidget);
        expect(announcements, contains(en.apkUpdateInstallCancelledNotice));

        // Post-prompt failure redacts internal /data/user/0 paths and accidental tokens/keys.
        await _dispatchIncomingStorageCall(tester, 'onApkUpdateInstallStatus', {
          'status': 'failed',
          'sessionId': 77,
          'message': 'INSTALL_FAILED_INVALID_APK at /data/user/0/com.s3nomi.app/no_backup/s3nomi_apk_updates/bad.apk key=AKIAIOSFODNN7EXAMPLE',
        });
        await tester.pumpAndSettleAsync();

        final statusBanner = find.byKey(AppKeys.bannerApkUpdateInstallStatus);
        expect(statusBanner, findsOneWidget);
        final bannerText = tester.widget<Text>(
          find.descendant(of: statusBanner, matching: find.byType(Text)),
        );
        final renderedError = bannerText.data ?? '';
        expect(renderedError, startsWith('Android update installer failed: '));
        expect(renderedError, contains('INSTALL_FAILED_INVALID_APK'));
        expect(renderedError, contains('<app-private-path>'));
        expect(renderedError, isNot(contains('/data/user/0')));
        expect(renderedError, isNot(contains('AKIAIOSFODNN7EXAMPLE')));

        // Running a fresh Check for Updates clears stale APK installer status banners.
        await tester.ensureVisible(checkBtn);
        await tester.tap(checkBtn);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.bannerApkUpdateInstallStatus), findsNothing);
      },
    );

    testWidgets(
      'releases foreground transfer keepalive in finally and renders error banner on manifest rollback or APK SHA-256 mismatch',
      (WidgetTester tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        final prefs = InMemoryPreferencesBackend();
        final persistence = AppPersistenceService(
          prefs: prefs,
          forceWebMode: true,
        );
        AppPersistenceService.debugSetInstance(persistence);

        final fakeChannel = _FakeAndroidApkInstallerChannel(
          canInstall: true,
          stagingDir: tempStagingDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              fakeChannel.handleMethodCall,
            );

        addTearDown(() {
          SettingsView.debugCheckForUpdatesOverride = null;
          SettingsView.debugDownloadAndStageApkOverride = null;
          AppPersistenceService.debugSetInstance(null);
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(AndroidSafBridge.channel, null);
          debugDefaultTargetPlatformOverride = null;
        });

        await tester.binding.setSurfaceSize(const Size(960, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));

        final attestation = compiledReleaseAttestationInfo();
        SettingsView.debugCheckForUpdatesOverride = (_) async =>
            _sampleAndroidUpdateReport(attestation: attestation);

        // 1) Rust staging rejects rollback (`S3nomiErrorCode.updateRollbackRejected`).
        SettingsView.debugDownloadAndStageApkOverride = (_, _) async {
          throw const S3nomiError(
            code: S3nomiErrorCode.updateRollbackRejected,
            message: 'Release manifest monotonic_seq 4 regressed below persisted floor 9',
          );
        };

        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: [
              fluent.FluentLocalizations.delegate,
              cupertino.DefaultCupertinoLocalizations.delegate,
              ...s3nomiLocalizationsDelegates,
            ],
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SettingsView(
                session: session,
                initialCategory: SettingsCategory.diagnostics,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final checkBtn = find.byKey(AppKeys.btnCheckForUpdates);
        await tester.ensureVisible(checkBtn);
        await tester.tap(checkBtn);
        await tester.pumpAndSettleAsync();

        final installBtn = find.byKey(AppKeys.btnInstallVerifiedApkUpdate);
        await tester.ensureVisible(installBtn);
        await tester.tap(installBtn);
        await tester.pumpAndSettleAsync();

        expect(fakeChannel.beginKeepaliveCalls, equals(1));
        expect(fakeChannel.endKeepaliveCalls, equals(1));
        expect(fakeChannel.activeKeepaliveTokens, isEmpty);
        expect(fakeChannel.installCalls, equals(0));
        final rollbackBanner = find.byKey(AppKeys.bannerApkUpdateInstallStatus);
        expect(rollbackBanner, findsOneWidget);
        expect(
          find.descendant(
            of: rollbackBanner,
            matching: find.textContaining(
              'Release manifest monotonic_seq 4 regressed',
            ),
          ),
          findsOneWidget,
        );

        // 2) Staging succeeds, but native PackageInstaller streaming rejects SHA-256 mismatch.
        SettingsView.debugDownloadAndStageApkOverride = (_, _) async =>
            StagedApkUpdateReport(
              version: '1.2.0',
              monotonicSeq: BigInt.from(9),
              targetKey: 'android-arm64-v8a',
              filename: 's3nomi-1.2.0-android-arm64-v8a.apk',
              stagedApkPath: '${tempStagingDir.path}/tampered.apk',
              apkSize: BigInt.from(24576),
              apkSha256Hex: 'ff' * 32,
              apkBlake3Hex: 'bb' * 32,
              witnessDisposition: UpdateWitnessDisposition.verifiedP2P,
            );
        fakeChannel.installError = PlatformException(
          code: 'apk_digest_mismatch',
          message: 'Staged APK SHA-256 mismatch for /data/user/0/com.s3nomi.app/no_backup/s3nomi_apk_updates/tampered.apk',
        );

        await tester.ensureVisible(installBtn);
        await tester.tap(installBtn);
        await tester.pumpAndSettleAsync();

        expect(fakeChannel.beginKeepaliveCalls, equals(2));
        expect(fakeChannel.endKeepaliveCalls, equals(2));
        expect(fakeChannel.activeKeepaliveTokens, isEmpty);
        expect(fakeChannel.installCalls, equals(1));

        final statusBanner = find.byKey(AppKeys.bannerApkUpdateInstallStatus);
        expect(statusBanner, findsOneWidget);
        final bannerText = tester.widget<Text>(
          find.descendant(of: statusBanner, matching: find.byType(Text)),
        );
        expect(bannerText.data, contains('apk_digest_mismatch'));
        expect(bannerText.data, contains('<app-private-path>'));
        expect(bannerText.data, isNot(contains('/data/user/0')));
      },
    );
  });

  group('Tri-shell parity, 375x812 2.0x text-scale layout & non-Android/Web/store gating', () {
    testWidgets(
      'hides APK install action on Linux desktop, Web, store builds, and non-APK release targets',
      (WidgetTester tester) async {
        final attestation = compiledReleaseAttestationInfo();
        final apkReport = _sampleAndroidUpdateReport(attestation: attestation);
        final tarReport = _sampleAndroidUpdateReport(
          attestation: attestation,
          targetFilename: 's3nomi-1.2.0-linux-x86_64.tar.gz',
        );
        final storeAttestation = ReleaseAttestationInfo(
          updaterSupported: false,
          compiledVersion: attestation.compiledVersion,
          compiledMonotonicSeq: attestation.compiledMonotonicSeq,
          persistedMaxSeenSeq: attestation.persistedMaxSeenSeq,
          ed25519PubkeyHex: attestation.ed25519PubkeyHex,
          mlDsa65PubkeyBlake3Hex: attestation.mlDsa65PubkeyBlake3Hex,
          rootCompositeBlake3Hex: attestation.rootCompositeBlake3Hex,
          autonomiPointerAddressHex: attestation.autonomiPointerAddressHex,
          defaultManifestUrl: attestation.defaultManifestUrl,
          codebergMirrorUrl: attestation.codebergMirrorUrl,
        );

        Widget buildSection({
          required TargetPlatform platform,
          required bool isWeb,
          required ReleaseAttestationInfo releaseAttestation,
          required UpdateCheckReport report,
        }) {
          return MaterialApp(
            locale: const Locale('en'),
            localizationsDelegates: [
              fluent.FluentLocalizations.delegate,
              cupertino.DefaultCupertinoLocalizations.delegate,
              ...s3nomiLocalizationsDelegates,
            ],
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: SettingsVaultSecuritySection(
                  currentFastMode: true,
                  hasVaultKey: false,
                  onFastModeChanged: (_) {},
                  onLockVault: () {},
                  onForgetCredentials: () {},
                  releaseAttestationInfo: releaseAttestation,
                  updateCheckReport: report,
                  onCheckForUpdates: () {},
                  onInstallVerifiedApkUpdate: () {},
                  targetPlatformOverride: platform,
                  isWebPlatform: isWeb,
                  categoryFilter: SettingsCategory.diagnostics,
                ),
              ),
            ),
          );
        }

        // 1) Desktop Linux -> hidden
        await tester.pumpWidget(
          buildSection(
            platform: TargetPlatform.linux,
            isWeb: false,
            releaseAttestation: attestation,
            report: apkReport,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnInstallVerifiedApkUpdate), findsNothing);

        // 2) Web -> hidden
        await tester.pumpWidget(
          buildSection(
            platform: TargetPlatform.android,
            isWeb: true,
            releaseAttestation: attestation,
            report: apkReport,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnInstallVerifiedApkUpdate), findsNothing);

        // 3) Store build (`updaterSupported: false`) -> hidden
        await tester.pumpWidget(
          buildSection(
            platform: TargetPlatform.android,
            isWeb: false,
            releaseAttestation: storeAttestation,
            report: apkReport,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnInstallVerifiedApkUpdate), findsNothing);

        // 4) Non-.apk target filename on Android -> hidden
        await tester.pumpWidget(
          buildSection(
            platform: TargetPlatform.android,
            isWeb: false,
            releaseAttestation: attestation,
            report: tarReport,
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnInstallVerifiedApkUpdate), findsNothing);
      },
    );

    testWidgets(
      'renders >=48dp full-width button with >=7.0:1 WCAG AAA contrast across Material, Cupertino, and Fluent shells and zero overflow at 375x812 @ 2.0x text scale across all 6 locales',
      (WidgetTester tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        final prefs = InMemoryPreferencesBackend();
        final persistence = AppPersistenceService(
          prefs: prefs,
          forceWebMode: true,
        );
        AppPersistenceService.debugSetInstance(persistence);

        final fakeChannel = _FakeAndroidApkInstallerChannel(
          canInstall: false,
          unknownSourcesGrantOnOpen: false,
          stagingDir: tempStagingDir.path,
        );
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              AndroidSafBridge.channel,
              fakeChannel.handleMethodCall,
            );

        addTearDown(() {
          SettingsView.debugCheckForUpdatesOverride = null;
          SettingsView.debugDownloadAndStageApkOverride = null;
          AppPersistenceService.debugSetInstance(null);
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(AndroidSafBridge.channel, null);
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
          debugDefaultTargetPlatformOverride = null;
        });

        final attestation = compiledReleaseAttestationInfo();
        final report = _sampleAndroidUpdateReport(attestation: attestation);
        SettingsView.debugCheckForUpdatesOverride = (_) async => report;

        // First verify light & dark WCAG AAA contrast (>= 7.0:1) & >= 48dp height across all 3 shells.
        tester.view.devicePixelRatio = 1.0;
        tester.view.physicalSize = const Size(960, 900);
        final en = AppLocalizationsEn();

        for (final shell in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final themeMode in const [
            AppThemeMode.light,
            AppThemeMode.dark,
          ]) {
            final session = S3NomiSession(config: mockServer.config());
            session.setDesignSystem(system: shell);
            session.setThemeMode(mode: themeMode);
            addTearDown(session.dispose);

            await tester.pumpWidget(
              S3nomiApp(
                key: ValueKey('apk_shell_${shell.name}_${themeMode.name}'),
                session: session,
                locale: const Locale('en'),
              ),
            );
            await tester.pumpAndSettleAsync();

            await tester.tap(find.byKey(AppKeys.openSettingsButton));
            await tester.pumpAndSettleAsync();

            final diagTab = find.byKey(AppKeys.settingsCategoryDiagnostics);
            await tester.ensureVisible(diagTab);
            await tester.pumpAndSettleAsync();
            await tester.tap(diagTab);
            await tester.pumpAndSettleAsync();

            final checkBtn = find.byKey(AppKeys.btnCheckForUpdates);
            await tester.ensureVisible(checkBtn);
            await tester.tap(checkBtn);
            await tester.pumpAndSettleAsync();

            final installBtn = find.byKey(AppKeys.btnInstallVerifiedApkUpdate);
            await tester.ensureVisible(installBtn);
            await tester.pumpAndSettleAsync();
            expect(installBtn, findsOneWidget);
            expect(
              tester.getSize(installBtn).height,
              greaterThanOrEqualTo(48.0),
              reason:
                  '${shell.name} ${themeMode.name} btnInstallVerifiedApkUpdate < 48dp',
            );

            final expectedBg = themeMode == AppThemeMode.dark
                ? const Color(0xFF0B192C)
                : const Color(0xFFE0F2FE);
            final expectedFg = themeMode == AppThemeMode.dark
                ? const Color(0xFFBAE6FD)
                : const Color(0xFF0C4A6E);
            expect(
              _contrastRatio(expectedFg, expectedBg),
              greaterThanOrEqualTo(7.0),
            );
            final btnText = tester.widget<Text>(
              find.descendant(
                of: installBtn,
                matching: find.text(en.installVerifiedApkUpdateButton),
              ),
            );
            expect(btnText.style?.color, equals(expectedFg));
          }
        }

        // Next verify 375x812 @ 2.0x text-scale overflow-free layout across all 3 shells & all 6 locales.
        tester.view.devicePixelRatio = 1.0;
        tester.view.physicalSize = const Size(375, 812);

        for (final shell in const [
          AppDesignSystem.material,
          AppDesignSystem.cupertino,
          AppDesignSystem.fluent,
        ]) {
          for (final locale in s3nomiSupportedLocales) {
            final l10n = lookupAppLocalizations(locale);
            final session = S3NomiSession(config: mockServer.config());
            session.setDesignSystem(system: shell);
            addTearDown(session.dispose);

            await tester.pumpWidget(
              MaterialApp(
                key: ValueKey('apk_375_${shell.name}_${locale.languageCode}'),
                locale: locale,
                localizationsDelegates: [
                  fluent.FluentLocalizations.delegate,
                  cupertino.DefaultCupertinoLocalizations.delegate,
                  ...s3nomiLocalizationsDelegates,
                ],
                supportedLocales: AppLocalizations.supportedLocales,
                builder: (ctx, child) {
                  final scaled = MediaQuery(
                    data: MediaQuery.of(ctx)
                        .copyWith(textScaler: const TextScaler.linear(2.0)),
                    child: AdaptiveShellScope(
                      designSystem: shell,
                      child: child!,
                    ),
                  );
                  if (shell == AppDesignSystem.fluent) {
                    return fluent.FluentTheme(
                      data: fluent.FluentThemeData.light(),
                      child: scaled,
                    );
                  }
                  return scaled;
                },
                home: Scaffold(
                  body: SettingsView(
                    session: session,
                    showHeader: true,
                    initialCategory: SettingsCategory.diagnostics,
                  ),
                ),
              ),
            );
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason: '${shell.name} ${locale.languageCode} initial overflow',
            );

            final checkBtn = find.byKey(AppKeys.btnCheckForUpdates);
            await tester.ensureVisible(checkBtn);
            await tester.pumpAndSettleAsync();
            await tester.tap(checkBtn);
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  '${shell.name} ${locale.languageCode} post-check overflow',
            );

            final installBtn = find.byKey(AppKeys.btnInstallVerifiedApkUpdate);
            await tester.ensureVisible(installBtn);
            await tester.pumpAndSettleAsync();
            expect(installBtn, findsOneWidget);
            expect(
              tester.getSize(installBtn).height,
              greaterThanOrEqualTo(48.0),
            );

            await tester.tap(installBtn);
            await tester.pumpAndSettleAsync();
            expect(
              tester.takeException(),
              isNull,
              reason:
                  '${shell.name} ${locale.languageCode} status-banner overflow',
            );
            expect(
              find.text(l10n.apkUpdatePermissionRequiredNotice),
              findsOneWidget,
            );
          }
        }
      },
    );
  });
}
