import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/transfer_engine/oob_router.dart';
import 'package:s3nomi_app/src/utils/oob_wasm_error_parser.dart';
import 'package:s3nomi_app/src/views/settings/vault_security_section.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';

import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

Widget _wrapInShell({
  required AppDesignSystem designSystem,
  required Widget child,
  Locale locale = const Locale('en'),
  double textScale = 2.0,
}) {
  final scaledChild = MediaQuery(
    data: MediaQueryData(
      size: const Size(375, 812),
      textScaler: TextScaler.linear(textScale),
    ),
    child: child,
  );
  switch (designSystem) {
    case AppDesignSystem.material:
      return MaterialApp(
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: AdaptiveShellScope(
          designSystem: designSystem,
          child: Scaffold(
            body: SingleChildScrollView(
              padding: const EdgeInsets.all(12),
              child: scaledChild,
            ),
          ),
        ),
      );
    case AppDesignSystem.cupertino:
      return cupertino.CupertinoApp(
        locale: locale,
        localizationsDelegates: const [
          ...s3nomiLocalizationsDelegates,
          DefaultMaterialLocalizations.delegate,
        ],
        supportedLocales: AppLocalizations.supportedLocales,
        home: AdaptiveShellScope(
          designSystem: designSystem,
          child: cupertino.CupertinoPageScaffold(
            child: SafeArea(
              child: Material(
                type: MaterialType.transparency,
                child: SingleChildScrollView(
                  padding: const EdgeInsets.all(12),
                  child: scaledChild,
                ),
              ),
            ),
          ),
        ),
      );
    case AppDesignSystem.fluent:
      return fluent.FluentApp(
        locale: locale,
        localizationsDelegates: const [
          ...s3nomiLocalizationsDelegates,
          DefaultMaterialLocalizations.delegate,
        ],
        supportedLocales: AppLocalizations.supportedLocales,
        home: AdaptiveShellScope(
          designSystem: designSystem,
          child: fluent.NavigationView(
            content: Material(
              type: MaterialType.transparency,
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(12),
                child: scaledChild,
              ),
            ),
          ),
        ),
      );
    case AppDesignSystem.auto:
      return MaterialApp(
        locale: locale,
        localizationsDelegates: s3nomiLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: AdaptiveShellScope(
          designSystem: designSystem,
          child: Scaffold(
            body: SingleChildScrollView(
              padding: const EdgeInsets.all(12),
              child: scaledChild,
            ),
          ),
        ),
      );
  }
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start(verifySigV4: true);
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  setUp(() {
    mockServer.reset();
  });

  group('Tenant-sealed DataMap Web routing and blind chunk streaming', () {
    test('privacy proxy read routes sealed objects through blind chunks with zero GetObject calls and unseals datamap inside Rust', () async {
      const bucket = 'web-sealed-proxy';
      const key = 'docs/report.txt';
      mockServer.registerKey(
        'AK_WEB_SEALED',
        'SK_WEB_SEALED',
        tenant: 'tenant-web-sealed',
      );
      final plainBytes = Uint8List.fromList(
        utf8.encode('zero-knowledge hybrid-PQ client-sealed payload ' * 64),
      );

      final session = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'tenant-web-sealed',
          bucket: bucket,
          accessKey: 'AK_WEB_SEALED',
          secretKey: 'SK_WEB_SEALED',
          passphrase: 'WebSealedPassphrase!2026',
        ),
      );
      try {
        await session.warmVaultKey();
        await session.verifyAndConnect();
        await session.verifyBucketVault(
          createCanaryIfEmpty: true,
          bucket: bucket,
        );
        await session.verifyActiveBucketVaultEpoch(bucket: bucket);
        session.setPrivacyProxyRead(enabled: true);

        final payload = S3NomiPayload(data: plainBytes);
        try {
          final meta = await session.uploadPayloadMode(
            key: key,
            payload: payload,
            isSync: true,
            bucket: bucket,
          );
          expect(meta.dataMap, startsWith('autonomi-sealed://s3dm1:'));
        } finally {
          payload.dispose();
        }

        final posture = session.activeBucketDatamapPosture(bucket: bucket);
        expect(posture.mode, DataMapEncryptionPostureMode.tenantSealed);
        expect(posture.keyFingerprintShort, isNotNull);
        expect(posture.keyFingerprintShort!.length, equals(16));

        mockServer.clearRecordedRequests();

        final plan = await session.resolveWebObjectReadPlan(
          key: key,
          bucket: bucket,
          rawCiphertext: false,
        );
        expect(plan.route, WebObjectReadRouteKind.blindGatewayChunks);
        expect(plan.datamapSealed, isTrue);
        expect(plan.datamap, startsWith('autonomi://{'));

        // Extract first chunk xorname hash from the unsealed DataMap JSON and verify
        // S3NomiSession.fetchEncryptedAutonomiChunk returns verified bytes.
        final dmJson = jsonDecode(
          plan.datamap.substring('autonomi://'.length),
        ) as Map<String, Object?>;
        final chunks = dmJson['chunk_identifiers'] as List<Object?>;
        final firstChunk = chunks.first as Map<String, Object?>;
        final firstXorname = firstChunk['dst_hash'] as String;
        final fetchedChunk = await session.fetchEncryptedAutonomiChunk(
          xornameHex: firstXorname,
        );
        expect(fetchedChunk, isNotEmpty);

        // Full streaming download uses blind /_s3nomi/chunks/{xorname} with zero GetObject calls.
        mockServer.clearRecordedRequests();
        final dl = await session.beginStreamingDownloadMode(
          key: key,
          bucket: bucket,
          rawCiphertext: false,
        );
        final out = BytesBuilder(copy: true);
        try {
          while (true) {
            final chunk = await session.readNextStreamingDownloadChunk(
              download: dl,
            );
            if (chunk == null) break;
            out.add(chunk);
            chunk.fillRange(0, chunk.length, 0);
          }
        } finally {
          dl.dispose();
        }
        expect(out.toBytes(), equals(plainBytes));

        final recorded = await mockServer.getRecordedRequests();
        final getObjectCalls = recorded.where(
          (r) =>
              r.method == 'GET' &&
              r.path.startsWith('/$bucket/') &&
              !r.path.contains('canary') &&
              !r.path.contains('vault-epoch'),
        );
        final blindChunkCalls = recorded.where(
          (r) => r.method == 'GET' && r.path.startsWith('/_s3nomi/chunks/'),
        );
        expect(getObjectCalls, isEmpty);
        expect(blindChunkCalls, isNotEmpty);
      } finally {
        session.dispose();
      }
    });

    test('direct P2P opt-in unseals sealed datamap to autonomi JSON and locked sessions fail closed', () async {
      const bucket = 'web-sealed-direct';
      const key = 'docs/direct.bin';
      mockServer.registerKey(
        'AK_WEB_DIRECT',
        'SK_WEB_DIRECT',
        tenant: 'tenant-web-direct',
      );
      final plainBytes = Uint8List.fromList(
        utf8.encode('direct-webrtc-unsealed-datamap-check' * 100),
      );

      final unlocked = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'tenant-web-direct',
          bucket: bucket,
          accessKey: 'AK_WEB_DIRECT',
          secretKey: 'SK_WEB_DIRECT',
          passphrase: 'WebDirectPassphrase!2026',
        ),
      );
      try {
        await unlocked.warmVaultKey();
        unlocked.setObjectPathEncryptionMode(
          mode: ObjectPathEncryptionMode.cleartext,
        );
        await unlocked.verifyAndConnect();
        await unlocked.verifyBucketVault(
          createCanaryIfEmpty: true,
          bucket: bucket,
        );
        await unlocked.verifyActiveBucketVaultEpoch(bucket: bucket);
        final payload = S3NomiPayload(data: plainBytes);
        try {
          final meta = await unlocked.uploadPayloadMode(
            key: key,
            payload: payload,
            isSync: true,
            bucket: bucket,
          );
          expect(meta.dataMap, startsWith('autonomi-sealed://s3dm1:'));
        } finally {
          payload.dispose();
        }

        unlocked.setPrivacyProxyRead(enabled: false);
        unlocked.setCustomOobBootstrapSeeds(
          seeds: const ['/ip4/127.0.0.1/udp/12000/quic'],
        );
        final plan = await unlocked.resolveWebObjectReadPlan(
          key: key,
          bucket: bucket,
          rawCiphertext: false,
        );
        expect(plan.route, WebObjectReadRouteKind.committedOob);
        expect(plan.datamapSealed, isTrue);
        expect(plan.datamap, startsWith('autonomi://{'));
      } finally {
        unlocked.dispose();
      }

      // Locked session cannot unseal s3dm1: even when requesting rawCiphertext.
      final locked = S3NomiSession(
        config: ConnectionConfig(
          endpoint: mockServer.endpoint,
          tenant: 'tenant-web-direct',
          bucket: bucket,
          accessKey: 'AK_WEB_DIRECT',
          secretKey: 'SK_WEB_DIRECT',
          passphrase: '',
        ),
      );
      try {
        locked.setObjectPathEncryptionMode(
          mode: ObjectPathEncryptionMode.cleartext,
        );
        locked.setPrivacyProxyRead(enabled: true);
        final lockedPosture = locked.activeBucketDatamapPosture(bucket: bucket);
        expect(lockedPosture.mode, DataMapEncryptionPostureMode.tenantSealed);
        expect(lockedPosture.keyFingerprintShort, isNull);

        await expectLater(
          () => locked.resolveWebObjectReadPlan(
            key: key,
            bucket: bucket,
            rawCiphertext: true,
          ),
          throwsA(
            isA<S3nomiError>().having(
              (e) => e.code,
              'code',
              S3nomiErrorCode.missingVaultKey,
            ),
          ),
        );
      } finally {
        locked.dispose();
      }
    });
  });

  group('Tri-shell DataMap encryption posture indicator', () {
    for (final shell in [
      AppDesignSystem.material,
      AppDesignSystem.cupertino,
      AppDesignSystem.fluent,
    ]) {
      testWidgets(
        'renders tenant-sealed and gateway-interop postures without overflow at 375x812 2.0x scale on ${shell.name}',
        (tester) async {
          tester.view.physicalSize = const Size(375, 812);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: shell,
              child: SettingsVaultSecuritySection(
                currentFastMode: false,
                hasVaultKey: true,
                onFastModeChanged: (_) {},
                onLockVault: () {},
                datamapEncryptionPosture: const ActiveBucketDataMapPosture(
                  bucket: 'prod-vault',
                  mode: DataMapEncryptionPostureMode.tenantSealed,
                  keyFingerprintShort: '0123456789abcdef',
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(
            find.byKey(AppKeys.cardDatamapEncryptionPosture),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.badgeDatamapEncryptionPosture),
            findsOneWidget,
          );
          expect(find.textContaining('s3dm1:'), findsWidgets);
          expect(find.textContaining('0123456789abcdef'), findsOneWidget);
          expect(tester.takeException(), isNull);

          // Switch to gateway-interop posture and Arabic RTL locale at 2.0x text scale.
          await tester.pumpWidget(
            _wrapInShell(
              designSystem: shell,
              locale: const Locale('ar'),
              child: SettingsVaultSecuritySection(
                currentFastMode: false,
                hasVaultKey: true,
                onFastModeChanged: (_) {},
                onLockVault: () {},
                datamapEncryptionPosture: const ActiveBucketDataMapPosture(
                  bucket: 'interop-vault',
                  mode: DataMapEncryptionPostureMode.gatewayInterop,
                  keyFingerprintShort: null,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(
            find.byKey(AppKeys.cardDatamapEncryptionPosture),
            findsOneWidget,
          );
          expect(
            find.descendant(
              of: find.byKey(AppKeys.cardDatamapEncryptionPosture),
              matching: find.textContaining('rclone'),
            ),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
        },
      );

      testWidgets(
        'renders unconfigured and unkeyed postures without overflow at 375x812 2.0x scale on ${shell.name}',
        (tester) async {
          tester.view.physicalSize = const Size(375, 812);
          tester.view.devicePixelRatio = 1.0;
          addTearDown(() {
            tester.view.resetPhysicalSize();
            tester.view.resetDevicePixelRatio();
          });

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: shell,
              child: SettingsVaultSecuritySection(
                currentFastMode: false,
                hasVaultKey: true,
                onFastModeChanged: (_) {},
                onLockVault: () {},
                datamapEncryptionPosture: const ActiveBucketDataMapPosture(
                  bucket: 'pending-vault',
                  mode: DataMapEncryptionPostureMode.unconfigured,
                  keyFingerprintShort: null,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          final unconfiguredCtx = tester.element(
            find.byKey(AppKeys.cardDatamapEncryptionPosture),
          );
          final enL10n = AppLocalizations.of(unconfiguredCtx)!;
          expect(
            find.byKey(AppKeys.cardDatamapEncryptionPosture),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.badgeDatamapEncryptionPosture),
            findsOneWidget,
          );
          expect(
            find.descendant(
              of: find.byKey(AppKeys.cardDatamapEncryptionPosture),
              matching: find.text(enL10n.datamapEncryptionUnconfiguredSubtitle),
            ),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);

          await tester.pumpWidget(
            _wrapInShell(
              designSystem: shell,
              child: SettingsVaultSecuritySection(
                currentFastMode: false,
                hasVaultKey: false,
                onFastModeChanged: (_) {},
                onLockVault: () {},
                datamapEncryptionPosture: const ActiveBucketDataMapPosture(
                  bucket: 'locked-vault',
                  mode: DataMapEncryptionPostureMode.unkeyed,
                  keyFingerprintShort: null,
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();

          expect(
            find.byKey(AppKeys.cardDatamapEncryptionPosture),
            findsOneWidget,
          );
          expect(
            find.byKey(AppKeys.badgeDatamapEncryptionPosture),
            findsOneWidget,
          );
          expect(
            find.descendant(
              of: find.byKey(AppKeys.cardDatamapEncryptionPosture),
              matching: find.text(enL10n.datamapEncryptionUnkeyedSubtitle),
            ),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
        },
      );
    }
  });

  group('Structured blind-chunk HTTP error prefix parsing and boundary guards', () {
    test('parses trusted status and optional code before colon-space while stripping leading wire tags', () {
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          '[s3nomi:notFound] GET /_s3nomi/chunks/abc returned status 404 (ChunkNotFound): chunk missing',
        ),
        equals((status: 404, code: 'ChunkNotFound')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          '[s3nomi:outOfBandP2PFailed] [s3nomi:notFound] GET /_s3nomi/chunks/abc returned status 404',
        ),
        equals((status: 404, code: null)),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 405 (MethodNotAllowed): disallowed',
        ),
        equals((status: 405, code: 'MethodNotAllowed')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 501',
        ),
        equals((status: 501, code: null)),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 404 (NoSuchBucket): bucket gone',
        ),
        equals((status: 404, code: 'NoSuchBucket')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'S3 GET /_s3nomi/chunks returned status 404 Not Found (ChunkNotFound): Chunk missing',
        ),
        equals((status: 404, code: 'ChunkNotFound')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'S3 GET /_s3nomi/chunks returned status 404 Not Found: Not Found',
        ),
        equals((status: 404, code: null)),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'S3 GET /_s3nomi/chunks returned status 404 Not Found (NotFound): route absent',
        ),
        equals((status: 404, code: 'NotFound')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'S3 GET /_s3nomi/chunks returned status 404 Not Found (NoSuchKey): key missing',
        ),
        equals((status: 404, code: 'NoSuchKey')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'S3 GET /_s3nomi/chunks returned status 501 Not Implemented (NotImplemented): unsupported',
        ),
        equals((status: 501, code: 'NotImplemented')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'S3 GET /_s3nomi/chunks returned status 405 Method Not Allowed: disallowed',
        ),
        equals((status: 405, code: null)),
      );
    });

    test('ignores untrusted server message text after colon-space on HTTP 500 and 403 responses', () {
      final spoofed501 =
          OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
            'GET /_s3nomi/chunks/abc returned status 500 (InternalError): backend said returned status 501',
          );
      expect(spoofed501, equals((status: 500, code: 'InternalError')));

      final spoofedChunkNotFound =
          OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
            'GET /_s3nomi/chunks/abc returned status 403 (AccessDenied): fake returned status 404 (ChunkNotFound)',
          );
      expect(spoofedChunkNotFound, equals((status: 403, code: 'AccessDenied')));

      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'Unrelated transport error: returned status 501 (NotImplemented)',
        ),
        isNull,
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 4049 (ChunkNotFound)',
        ),
        isNull,
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 404 (bad!code)',
        ),
        equals((status: 404, code: '')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 404 extra! (ChunkNotFound)',
        ),
        equals((status: 404, code: '')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 404 (unclosed',
        ),
        equals((status: 404, code: '')),
      );
      expect(
        OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(
          'GET /_s3nomi/chunks/abc returned status 999 Not Found',
        ),
        isNull,
      );
    });

    test('web blind-chunk stream pump uses structured prefix parsing and checks shouldAbort inside fetchChunk', () {
      final pumpSrc = File('lib/src/utils/web/web_oob_stream_pump.dart')
          .readAsStringSync();
      expect(
        pumpSrc,
        contains('parseStructuredBlindChunkHttpErrorPrefix(msg)'),
      );
      expect(
        pumpSrc,
        contains('e is S3nomiError && e.code == S3nomiErrorCode.notFound'),
      );
      expect(
        pumpSrc,
        contains('parseStructuredBlindChunkHttpErrorPrefix(e.message)'),
      );
      expect(pumpSrc, contains('error is S3nomiError &&'));
      expect(pumpSrc, contains('error.code == S3nomiErrorCode.notFound &&'));
      expect(
        pumpSrc,
        contains("(parsed.code == null || parsed.code == 'NotFound')"),
      );
      expect(pumpSrc, contains("parsed.code == 'ChunkNotFound'"));
      expect(pumpSrc, isNot(contains("lower.contains('returned status")));
      expect(pumpSrc, isNot(contains("msg.contains('ChunkNotFound')")));

      final tryOpenBlindIdx = pumpSrc.indexOf('_tryOpenBlindChunks(');
      expect(tryOpenBlindIdx, isNonNegative);
      final fetchChunkIdx = pumpSrc.indexOf(
        'fetchChunk: (hex) async {',
        tryOpenBlindIdx,
      );
      expect(fetchChunkIdx, greaterThan(tryOpenBlindIdx));
      final fetchCallIdx = pumpSrc.indexOf(
        'return _fetchBlindChunkForSession(session, hex);',
        fetchChunkIdx,
      );
      expect(fetchCallIdx, greaterThan(fetchChunkIdx));
      expect(
        pumpSrc.substring(fetchChunkIdx, fetchCallIdx),
        contains('if (shouldAbort != null && shouldAbort())'),
      );
    });

    test('JS promise boundary preserves structured wire tags and Rust anchors tag matching to start of string', () {
      final clientSrc = File('lib/src/utils/web/web_oob_webrtc_client.dart')
          .readAsStringSync();
      expect(
        clientSrc,
        contains("'[s3nomi:cancelled] Transfer cancelled'.toJS"),
      );
      expect(
        clientSrc,
        contains("'[s3nomi:\${e.code.name}] \${e.message}'.toJS"),
      );

      final wasmApiSrc = File('rust/s3nomi_oob_wasm/src/wasm_api.rs')
          .readAsStringSync();
      expect(wasmApiSrc, contains('let trimmed = raw.trim_start();'));
      expect(wasmApiSrc, contains('trimmed.starts_with("[s3nomi:cancelled]")'));
      expect(
        wasmApiSrc,
        contains('trimmed.starts_with("[s3nomi:serverFakeCommitDetected]")'),
      );
      expect(
        wasmApiSrc,
        contains('trimmed.starts_with("[s3nomi:outOfBandCoordinateInvalid]")'),
      );
      expect(
        wasmApiSrc,
        contains('trimmed.starts_with("[s3nomi:aeadDecryptionFailed]")'),
      );
      expect(wasmApiSrc, isNot(contains('raw.contains("[s3nomi:')));
    });
  });
}
