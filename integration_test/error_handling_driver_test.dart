import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';

import '../test/support/web_fsa_mock_verifier.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/spawned_server_driver_helper.dart';

import 'package:s3nomi_app/src/constants/widget_keys.dart';

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;

  late MockS3Server mockServer;

  setUpAll(() async {
    await RustLib.init();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Exhaustive Panic & Exception Handling Driver Tests', () {
    testWidgets(
      'Verify Gateway, Payload, Slicing, and Download Exception Resilience',
      (tester) async {
        await binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() async {
          await binding.setSurfaceSize(null);
          await Future<void>.delayed(const Duration(milliseconds: 50));
        });
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);
        if (!kIsWeb) {
          final tempDriverDownloadsDir = createLocalTempDirectorySync(
            's3nomi_err_driver_dl_',
          );
          addTearDown(() => deleteLocalDirectorySync(tempDriverDownloadsDir));
          session.setDownloadsDirOverride(path: tempDriverDownloadsDir);
        }

        // 0. Unconfigured session must reject remote S3 operations instead of silent offline fallback
        final unconfigured = S3NomiSession(
          config: ConnectionConfig.defaultConfig(),
        );
        addTearDown(unconfigured.dispose);
        unconfigured.addObject(
          item: ObjectMetadata(
            key: 'unconfigured.bin',
            sizeBytes: BigInt.from(28),
            lastModifiedEpochMs: toPlatformInt64(1000),
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(28),
          ),
        );
        await expectLater(
          () => unconfigured.createFolder(folderPath: 'unconfigured/'),
          throwsA(
            predicate(
              (e) =>
                  e.toString().contains('Not connected to an S3nomi gateway'),
            ),
          ),
        );
        await expectLater(
          () => unconfigured.removeObject(key: 'unconfigured.bin'),
          throwsA(
            predicate(
              (e) =>
                  e.toString().contains('Not connected to an S3nomi gateway'),
            ),
          ),
        );
        await expectLater(
          () => unconfigured.deleteFolder(folderPrefix: 'unconfigured/'),
          throwsA(
            predicate(
              (e) =>
                  e.toString().contains('Not connected to an S3nomi gateway'),
            ),
          ),
        );
        await expectLater(
          () => unconfigured.deleteBucket(name: 'unconfigured-bucket'),
          throwsA(
            predicate(
              (e) =>
                  e.toString().contains('Not connected to an S3nomi gateway'),
            ),
          ),
        );

        // 0b. SSRF endpoint filtering (IPv4 link-local, IPv6 link-local/metadata, IPv4-mapped IPv6, unspecified, multicast, alternate IPv4, metadata hostnames, and path-bearing URLs)
        for (final ssrfEndpoint in [
          'http://169.254.169.254',
          'http://100.100.100.200',
          'http://[fe80::1]:8080',
          'http://[fd00:ec2::254]',
          'http://[::ffff:169.254.169.254]',
          'http://0.0.0.0:8080',
          'http://[::]:8080',
          'http://224.0.0.1:8080',
          'http://2852039166',
          'http://0251.0376.0251.0376',
          'http://metadata.google.internal',
          'http://169.254.169.254/latest/meta-data/',
        ]) {
          expect(
            () => validateEndpoint(endpoint: ssrfEndpoint),
            throwsA(
              predicate(
                (e) =>
                    e.toString().contains('Forbidden') ||
                    e.toString().contains('SSRF') ||
                    e.toString().contains('HTTPS') ||
                    e.toString().contains('Invalid') ||
                    e.toString().contains('path component'),
              ),
            ),
            reason: 'Expected SSRF endpoint "$ssrfEndpoint" to be rejected',
          );
          expect(isEndpointSecure(endpoint: ssrfEndpoint), isFalse);
        }

        await tester.pumpWidget(S3nomiApp(session: session));
        await tester.pumpAndSettle();

        // 1. Empty passphrase & Unreachable / Invalid Gateway handling in ConnectionView
        final endpointField = find.byKey(AppKeys.inputEndpoint);
        await tester.enterText(
          endpointField,
          'http://127.0.0.1:1',
        ); // Closed port
        await tester.enterText(
          find.byKey(AppKeys.inputTenant),
          'driver-tenant',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputBucket),
          'driver-bucket',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputAccessKey),
          'AKIA_MOCK_TEST',
        );
        await tester.enterText(
          find.byKey(AppKeys.inputSecretKey),
          'SECRET_MOCK_TEST_KEY',
        );
        final connectBtn = find.byKey(AppKeys.btnConnect);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(
          find.textContaining(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ),
          findsOneWidget,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputPassphrase),
          'DriverVaultPass!2026',
        );
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        for (int i = 0; i < 30; i++) {
          await tester.pump(const Duration(milliseconds: 100));
          if (find.byKey(AppKeys.statusBanner).evaluate().isNotEmpty) {
            break;
          }
        }
        await tester.pumpAndSettle();

        // Ensure no crash or uncaught exception and UI continues safely without offline sandbox demo button
        expect(tester.takeException(), isNull);
        expect(find.byKey(AppKeys.statusBanner), findsOneWidget);
        expect(find.byKey(const Key('btn_offline_demo')), findsNothing);

        // Connect to live local mock S3nomi server to transition into BucketExplorerView
        await tester.ensureVisible(endpointField);
        await tester.enterText(endpointField, mockServer.endpoint);
        await tester.ensureVisible(connectBtn);
        await tester.tap(connectBtn);
        for (int i = 0; i < 30; i++) {
          await tester.pump(const Duration(milliseconds: 100));
          if (find
                  .byKey(AppKeys.inputConfirmPassphrase)
                  .evaluate()
                  .isNotEmpty ||
              find.byKey(AppKeys.viewStorageExplorer).evaluate().isNotEmpty) {
            break;
          }
        }
        await tester.pumpAndSettle();
        if (find.byKey(AppKeys.inputConfirmPassphrase).evaluate().isNotEmpty) {
          await tester.enterText(
            find.byKey(AppKeys.inputConfirmPassphrase),
            'DriverVaultPass!2026',
          );
          await tester.ensureVisible(connectBtn);
          await tester.tap(connectBtn);
          for (int i = 0; i < 30; i++) {
            await tester.pump(const Duration(milliseconds: 100));
            if (find.byKey(AppKeys.viewStorageExplorer).evaluate().isNotEmpty) {
              break;
            }
          }
          await tester.pumpAndSettle();
        }

        // 2. Upload Dialog: low-entropy warning, missing local file, invalid object key, random 4KB binary, and close button
        final uploadFab = find.byKey(AppKeys.fabUpload);
        expect(uploadFab, findsOneWidget);
        await tester.ensureVisible(uploadFab);
        await tester.tap(uploadFab);
        await tester.pumpAndSettle();

        final studioBtn = find.byKey(AppKeys.btnOpenCustomPayload);
        expect(studioBtn, findsOneWidget);
        await tester.tap(studioBtn);
        await tester.pumpAndSettle();

        // Verify initial plaintext fails entropy requirement
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);

        // Submit button is disabled because zero-knowledge entropy requirement (>= 7.9) is not met
        final submitBtn = tester.widget<ElevatedButton>(
          find.byKey(AppKeys.btnSubmitUpload),
        );
        expect(submitBtn.onPressed, isNull);

        // Verify 70..500B unencrypted ASCII text with 20+ distinct characters still fails entropy check
        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          'The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA-99.',
        );
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNull,
        );

        // Verify 1..35B plaintext (e.g. 12B -> 40B encrypted envelope) rejects encryption when passphrase is empty,
        // and passes after a valid passphrase is configured on the session
        final curCfg = session.getConfig();
        session.updateConfig(
          config: ConnectionConfig(
            endpoint: curCfg.endpoint,
            tenant: curCfg.tenant,
            bucket: curCfg.bucket,
            accessKey: curCfg.accessKey,
            secretKey: curCfg.secretKey,
            passphrase: '',
          ),
        );
        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          'short_sec_12',
        );
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarEncryptionError), findsOneWidget);
        expect(
          find.textContaining(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ),
          findsOneWidget,
        );
        expect(find.byKey(AppKeys.entropyWarningBadge), findsOneWidget);
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNull,
        );

        session.updateConfig(
          config: ConnectionConfig(
            endpoint: curCfg.endpoint,
            tenant: curCfg.tenant,
            bucket: curCfg.bucket,
            accessKey: curCfg.accessKey,
            secretKey: curCfg.secretKey,
            passphrase: 'DriverVaultPass!2026',
          ),
        );
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropySuccessBadge), findsOneWidget);
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNotNull,
        );

        // Missing local file error handling
        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          '/tmp/nonexistent_driver_test_file_987654.bin',
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);

        // Generate 4KB random binary and test invalid object key rejection
        final genBtn = find.byKey(AppKeys.btnGenerateRandom);
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.entropySuccessBadge), findsOneWidget);

        for (final invalidKey in [
          '../invalid_traversal.bin',
          'folder/report..v2.txt',
          'folder/./invalid_dot_segment.bin',
          '...',
          'bad\x7fkey.bin',
        ]) {
          await tester.enterText(
            find.byKey(AppKeys.inputObjectName),
            invalidKey,
          );
          final submitFinder = find.byKey(AppKeys.btnSubmitUpload);
          await tester.ensureVisible(submitFinder);
          await tester.tap(submitFinder);
          await tester.pumpAndSettle();
          expect(
            find.byKey(AppKeys.snackbarInvalidObjectKey),
            findsOneWidget,
            reason: 'Expected key "$invalidKey" to be rejected by UploadDialog',
          );
        }

        // Close upload dialog via header close icon button
        final closeBtn = find.byKey(AppKeys.btnCloseUploadDialog);
        await tester.ensureVisible(closeBtn);
        await tester.tap(closeBtn);
        await tester.pumpAndSettle();

        // 3. Download Error Handling: downloading non-existent key & symlink/TOCTOU path rejection in Rust
        await expectLater(
          () => session.downloadObjectToDownloadsFolder(
            key: 'completely_missing_key.bin',
          ),
          throwsA(
            predicate(
              (e) =>
                  e.toString().contains('404') &&
                  !e.toString().contains('Path traversal'),
            ),
          ),
        );
        if (!kIsWeb) {
          final driverTempDirPath = createLocalTempDirectorySync(
            's3nomi_driver_symlink_test_',
          );
          try {
            final victimFilePath = '$driverTempDirPath/victim.txt';
            writeLocalFileStringSync(
              victimFilePath,
              'DRIVER_PROTECTED_HOST_FILE',
            );
            final fileLinkPath = '$driverTempDirPath/evil_link.txt';
            createLocalSymlinkSync(fileLinkPath, victimFilePath);
            final outsideDirPath = '$driverTempDirPath/outside';
            createLocalDirectorySync(outsideDirPath);
            final dirLinkPath = '$driverTempDirPath/linked_dir';
            createLocalSymlinkSync(dirLinkPath, outsideDirPath);
            session.addObject(
              item: ObjectMetadata(
                key: 'driver_dl_sec.bin',
                sizeBytes: BigInt.from(48),
                lastModifiedEpochMs: toPlatformInt64(1700000000000),
                dataMap: 'spooled',
                batchOffset: BigInt.zero,
                fileLength: BigInt.from(48),
              ),
            );
            await expectLater(
              () => session.downloadObjectToPath(
                key: 'driver_dl_sec.bin',
                targetPath: fileLinkPath,
                overwrite: true,
              ),
              throwsA(predicate((e) => e.toString().contains('symlink'))),
            );
            await expectLater(
              () => session.downloadObjectToPath(
                key: 'driver_dl_sec.bin',
                targetPath: '$dirLinkPath/escaped.bin',
                overwrite: true,
              ),
              throwsA(predicate((e) => e.toString().contains('symlink'))),
            );
            expect(
              readLocalFileStringSync(victimFilePath),
              equals('DRIVER_PROTECTED_HOST_FILE'),
            );
            session.removeLocalObjects(keys: ['driver_dl_sec.bin']);
          } finally {
            clearLocalSymlinksSync();
            deleteLocalDirectorySync(driverTempDirPath);
          }
        }

        if (kIsWeb) {
          final capturedChunks = <String, List<int>>{};
          final completedFiles = <String, (int, String)>{};
          addTearDown(() {
            setDebugWebDownloadObserver(null);
          });
          setDebugWebDownloadObserver(
            WebDownloadObserver(
              onDownloadChunk: (fileName, chunkIndex, frameBytes) {
                capturedChunks
                    .putIfAbsent(fileName, () => <int>[])
                    .addAll(frameBytes);
              },
              onDownloadComplete: (fileName, totalBytes, blake3Hex) {
                completedFiles[fileName] = (totalBytes, blake3Hex);
              },
            ),
          );
          final webDlBytes = Uint8List.fromList(
            List<int>.generate(8192, (i) => (i * 37 + 11) & 0xFF),
          );
          final webDlPayload = S3NomiPayload(data: webDlBytes);
          addTearDown(webDlPayload.dispose);
          final expectedHash = webDlPayload.blake3Digest();
          await session.uploadPayloadMode(
            key: 'driver_web_stream_dl.bin',
            payload: webDlPayload,
            isSync: false,
          );
          await streamDownloadObjectOnWeb(
            session: session,
            key: 'driver_web_stream_dl.bin',
            targetPathOrName: 'driver_web_stream_dl.bin',
          );
          expect(
            capturedChunks['driver_web_stream_dl.bin'],
            equals(webDlBytes),
          );
          expect(
            completedFiles['driver_web_stream_dl.bin']?.$1,
            equals(webDlBytes.length),
          );
          expect(
            completedFiles['driver_web_stream_dl.bin']?.$2,
            equals(expectedHash),
          );

          // Also verify triggerBrowserDownload observer notifications and Worker DOM guard
          capturedChunks.clear();
          completedFiles.clear();
          final directInput = Uint8List.fromList(webDlBytes);
          expect(
            triggerBrowserDownload('driver_direct_save.bin', directInput),
            isTrue,
          );
          expect(capturedChunks['driver_direct_save.bin'], equals(webDlBytes));
          expect(directInput.every((b) => b == 0), isTrue);
          expect(
            completedFiles['driver_direct_save.bin']?.$1,
            equals(webDlBytes.length),
          );
          await expectLater(
            () => session.downloadObjectToDownloadsFolder(
              key: 'driver_web_stream_dl.bin',
            ),
            throwsA(predicate((e) => e.toString().contains('Worker context'))),
          );

          // Verify Web folder download single `.zip` streaming fallback (29.3 #4)
          final nestedA = Uint8List.fromList(
            'Alpha nested file on Web'.codeUnits,
          );
          final nestedB = Uint8List.fromList('Deep beta file on Web'.codeUnits);
          final pA = S3NomiPayload(data: nestedA);
          final pB = S3NomiPayload(data: nestedB);
          addTearDown(pA.dispose);
          addTearDown(pB.dispose);
          await session.uploadPayloadMode(
            key: 'web_zip_bundle/alpha.txt',
            payload: pA,
            isSync: false,
          );
          await session.uploadPayloadMode(
            key: 'web_zip_bundle/sub/beta.txt',
            payload: pB,
            isSync: false,
          );
          await session.createFolder(folderPath: 'web_zip_bundle/empty_sub/');
          capturedChunks.clear();
          completedFiles.clear();
          final zipOutcome = await downloadFolderOnWeb(
            session: session,
            folderDirName: 'web_zip_bundle',
            files: const <WebFolderFileEntry>[
              WebFolderFileEntry(
                key: 'web_zip_bundle/alpha.txt',
                relPath: 'alpha.txt',
                expectedSizeBytes: 24,
              ),
              WebFolderFileEntry(
                key: 'web_zip_bundle/sub/beta.txt',
                relPath: 'sub/beta.txt',
                expectedSizeBytes: 21,
              ),
            ],
            emptySubdirs: const <String>['empty_sub/'],
            maxWorkers: 2,
            confirmOverwrite: (_, _) async => true,
            onProgress: (_, _, _) {},
            shouldAbort: () => false,
          );
          expect(zipOutcome, isNotNull);
          expect(zipOutcome!.usedZipArchive, isTrue);
          expect(zipOutcome.downloadedFiles, equals(2));
          expect(zipOutcome.failedFiles, equals(0));
          final zipBytes = Uint8List.fromList(
            capturedChunks['web_zip_bundle.zip'] ?? const <int>[],
          );
          expect(zipBytes.length, greaterThan(120));
          // PK\x03\x04 local header signature & embedded relative paths + plaintext bytes
          expect(zipBytes.sublist(0, 4), equals(<int>[0x50, 0x4B, 0x03, 0x04]));
          final zipAscii = String.fromCharCodes(zipBytes);
          expect(zipAscii, contains('web_zip_bundle/alpha.txt'));
          expect(zipAscii, contains('web_zip_bundle/sub/beta.txt'));
          expect(zipAscii, contains('web_zip_bundle/empty_sub/'));
          expect(zipAscii, contains('Alpha nested file on Web'));
          expect(zipAscii, contains('Deep beta file on Web'));

          // Verify Chromium File System Access showSaveFilePicker AbortError & showDirectoryPicker tree download
          final fsaCheckFailure = await debugVerifyWebFileSystemAccessMocks(
            session,
          );
          expect(fsaCheckFailure, isNull, reason: fsaCheckFailure);

          await session.deleteFolder(folderPrefix: 'web_zip_bundle/');
          await session.removeObject(key: 'driver_web_stream_dl.bin');
          setDebugWebDownloadObserver(null);
        }

        // 4. Rust allocation cap resilience (> 64 MB buffer request is safely rejected)
        expect(
          () => S3NomiPayload.randomBytes(len: BigInt.from(65 * 1024 * 1024)),
          throwsA(anything),
        );

        // 5. Rust slicing out-of-bounds resilience & opaque uploadPayloadMode verification
        final smallPayload = S3NomiPayload(data: Uint8List.fromList([1, 2, 3]));
        addTearDown(smallPayload.dispose);
        expect(
          () => smallPayload.sliceChunk(
            offset: BigInt.from(100),
            length: BigInt.from(10),
          ),
          throwsA(anything),
        );
        final emptySyncPayload = S3NomiPayload(data: Uint8List(0));
        addTearDown(emptySyncPayload.dispose);
        final emptySyncMeta = await session.uploadPayloadMode(
          key: 'driver_empty_sync.bin',
          payload: emptySyncPayload,
          isSync: true,
        );
        expect(emptySyncMeta.key, equals('driver_empty_sync.bin'));
        expect(emptySyncMeta.sizeBytes, equals(BigInt.from(48)));
        session.removeLocalObjects(keys: ['driver_empty_sync.bin']);

        // 5b. Single-allocation in-place envelope encryption & Bytes upload pipeline in live driver:
        //     Verify borrowed unencrypted S3NomiPayload is not mutated by uploadPayloadMode,
        //     already-encrypted S3NomiPayload is not double-encrypted, and uploadFileFromPathMode
        //     reads and encrypts in-place with exact 48-byte v3 envelope overhead.
        final driverPt = Uint8List.fromList(
          List<int>.generate(4096, (i) => (i * 41 + 7) & 0xFF),
        );
        final driverBorrowedPayload = S3NomiPayload(data: driverPt);
        addTearDown(driverBorrowedPayload.dispose);
        final driverBorrowedHash = driverBorrowedPayload.blake3Digest();
        final borrowedMeta = await session.uploadPayloadMode(
          key: 'driver_borrowed_payload.bin',
          payload: driverBorrowedPayload,
          isSync: false,
        );
        expect(
          borrowedMeta.sizeBytes,
          equals(BigInt.from(driverPt.length + 48)),
        );
        expect(
          driverBorrowedPayload.len(),
          equals(BigInt.from(driverPt.length)),
        );
        expect(
          driverBorrowedPayload.blake3Digest(),
          equals(driverBorrowedHash),
        );

        final driverPreEncPayload = S3NomiPayload(data: driverPt);
        addTearDown(driverPreEncPayload.dispose);
        session.encryptPayloadEnvelope(payload: driverPreEncPayload);
        final preEncMeta = await session.uploadPayloadMode(
          key: 'driver_pre_enc_payload.bin',
          payload: driverPreEncPayload,
          isSync: false,
        );
        expect(preEncMeta.sizeBytes, equals(BigInt.from(driverPt.length + 48)));

        if (!kIsWeb) {
          final driverUploadTempPath = createLocalTempDirectorySync(
            's3nomi_driver_in_place_test_',
          );
          try {
            final driverDiskFilePath =
                '$driverUploadTempPath/driver_source.bin';
            writeLocalFileBytesSync(driverDiskFilePath, driverPt);
            final diskMeta = await session.uploadFileFromPathMode(
              key: 'driver_disk_in_place.bin',
              filePath: driverDiskFilePath,
              isSync: false,
            );
            expect(
              diskMeta.sizeBytes,
              equals(BigInt.from(driverPt.length + 48)),
            );
          } finally {
            deleteLocalDirectorySync(driverUploadTempPath);
          }
        }
        session.removeLocalObjects(
          keys: [
            'driver_borrowed_payload.bin',
            'driver_pre_enc_payload.bin',
            'driver_disk_in_place.bin',
          ],
        );

        // 5c. Verify fetchGatewayMetadata returns only buckets + /metrics without buffering objects
        //     or datamap updates, and streamGatewayObjects serves as the single paginated listing source.
        final driverMeta = await session.fetchGatewayMetadata();
        expect(driverMeta.buckets, isNotEmpty);
        expect(driverMeta.objects, isEmpty);
        expect(driverMeta.objectsListed, isFalse);
        expect(driverMeta.datamapUpdates, isEmpty);
        session.applyGatewaySnapshot(snapshot: driverMeta);
        session.beginObjectSync();
        final driverSource = session.objectStreamSource();
        try {
          await for (final page in streamGatewayObjects(source: driverSource)) {
            session.applyObjectPage(page: page);
          }
        } finally {
          driverSource.dispose();
        }
        session.finishObjectSync(complete: true);
        session.removeLocalObjects(
          keys: [
            'driver_empty_sync.bin',
            'driver_borrowed_payload.bin',
            'driver_pre_enc_payload.bin',
            'driver_disk_in_place.bin',
          ],
        );

        // 5d. Verify setSpawnedServer terminates any previously tracked server process
        //     when re-spawned with a new PID or port and cleans up on null reset,
        //     and stopLocalS3NomiGateway polls kill -0 every 50ms up to 3s so a daemon
        //     flushing its Fjall journal (>250ms) finishes cleanly before SIGKILL.
        await verifySpawnedServerFlushAndCleanup(session);

        // 5e. Verify shared s3_utils key, folder, prefix, and datamap normalization across session operations in live driver
        expect(
          await session.createFolder(folderPath: '///driver_norm_dir/sub'),
          isTrue,
        );
        final normPayload = S3NomiPayload(
          data: Uint8List.fromList([1, 3, 5, 7]),
        );
        addTearDown(normPayload.dispose);
        final normUploaded = await session.uploadPayloadMode(
          key: '///driver_norm_dir/sub/item name.bin',
          payload: normPayload,
          isSync: false,
        );
        expect(normUploaded.key, equals('driver_norm_dir/sub/item name.bin'));
        final normListing = session.listFoldersAndFiles(
          prefix: '///driver_norm_dir/sub/',
        );
        expect(normListing.currentPrefix, equals('driver_norm_dir/sub/'));
        expect(
          normListing.files.map((f) => f.key).toList(),
          equals(['driver_norm_dir/sub/item name.bin']),
        );
        final appliedNorm = session.applyDatamapUpdates(
          updates: [
            ObjectMetadata(
              key: '///driver_norm_dir/sub/item name.bin',
              sizeBytes: normUploaded.sizeBytes,
              lastModifiedEpochMs: normUploaded.lastModifiedEpochMs,
              dataMap: 'autonomi://{"chunks":["driver_norm_chunk"]}',
              batchOffset: BigInt.from(16),
              fileLength: normUploaded.sizeBytes,
            ),
          ],
        );
        expect(appliedNorm, equals(BigInt.one));
        final updatedNormObj = session.listObjects().firstWhere(
          (o) => o.key == 'driver_norm_dir/sub/item name.bin',
        );
        expect(
          updatedNormObj.dataMap,
          equals('autonomi://{"chunks":["driver_norm_chunk"]}'),
        );
        expect(updatedNormObj.batchOffset, equals(BigInt.from(16)));
        expect(updatedNormObj.fileLength, equals(normUploaded.sizeBytes));
        final deletedNorm = await session.deleteFolder(
          folderPrefix: '///driver_norm_dir',
        );
        expect(deletedNorm, equals(BigInt.from(2)));

        // 5f. Verify s3nomi bucket naming rules, metrics token handling, and per-tenant metrics parsing in driver
        expect(() => validateBucketName(name: 'b_test'), returnsNormally);
        expect(() => validateBucketName(name: 'vault_1'), returnsNormally);
        expect(() => validateBucketName(name: '__batch__'), throwsA(anything));
        expect(() => validateBucketName(name: '__system__'), throwsA(anything));
        session.setMetricsToken(token: '  driver-metrics-token  ');
        expect(session.getMetricsToken(), equals('driver-metrics-token'));
        session.setMetricsToken(token: null);
        expect(session.getMetricsToken(), isNull);
        final driverTenantMetrics = parseMetricsResponseForTenant(
          statusCode: 200,
          body:
              's3nomi_spool_used_bytes 1024\n'
              's3nomi_spool_max_bytes 21474836480\n'
              's3nomi_tenant_used_bytes{tenant_id="driver-tenant"} 4096\n'
              's3nomi_tenant_quota_bytes{tenant_id="driver-tenant"} 10737418240\n',
          tenantId: 'driver-tenant',
        );
        expect(driverTenantMetrics.isConnected, isTrue);
        expect(driverTenantMetrics.tenantUsedBytes, equals(BigInt.from(4096)));
        expect(
          driverTenantMetrics.tenantQuotaBytes,
          equals(BigInt.from(10737418240)),
        );

        // 5g. Verify DRM Code Vault split-XOR key shares, per-file nonces, and runtime integrity guards in live driver
        final driverVaultFiles = listVaultFiles();
        expect(driverVaultFiles, isNotEmpty);
        final driverVaultFrame = await renderDrmViewportFromVault(
          filePath: 'src/db.rs',
          tenantId: 'driver-drm-tenant',
          lineOffset: BigInt.zero,
          viewportWidth: 640,
          viewportHeight: 360,
          fontSize: 14.0,
        );
        expect(driverVaultFrame.watermarkDetected, isTrue);
        expect(driverVaultFrame.totalLines.toInt(), greaterThan(0));
        final driverWatermark = verifyForensicWatermark(
          frame: driverVaultFrame,
          expectedTenantId: 'driver-drm-tenant',
        );
        expect(driverWatermark.verified, isTrue);
        await expectLater(
          () => renderDrmViewportFromVault(
            filePath: 'nonexistent_driver_vault_file.rs',
            tenantId: 'driver-drm-tenant',
            lineOffset: BigInt.zero,
            viewportWidth: 640,
            viewportHeight: 360,
            fontSize: 14.0,
          ),
          throwsA(
            predicate(
              (e) =>
                  e.toString().contains('File not found in S3nomi DRM vault'),
            ),
          ),
        );
        if (!kIsWeb) {
          expect(
            readLocalFileStringSync('rust/build.rs'),
            isNot(contains('S3NOMI_DRM_PROTECTED_VAULT_KEY__')),
          );
          expect(
            readLocalFileStringSync('rust/src/drm/vault.rs'),
            isNot(contains('S3NOMI_DRM_PROTECTED_VAULT_KEY__')),
          );
        }

        // 6. Gateway Sync & Delete Error Propagation: configure session with unreachable endpoint
        //    and verify refresh surfaces banner_gateway_sync_error + snackbar_gateway_sync_error,
        //    and file delete failure surfaces snackbar_file_delete_error while keeping local object intact.
        session.updateConfig(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:1',
            tenant: 'driver-tenant',
            bucket: session.currentBucket(),
            accessKey: 'AKIA_DRIVER_UNREACHABLE',
            secretKey: 'SECRET_DRIVER_UNREACHABLE',
            passphrase: 'MasterVaultPassphrase!2026',
          ),
        );
        session.addObject(
          item: ObjectMetadata(
            key: 'driver_protected.bin',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: toPlatformInt64(1700000000000),
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );

        final refreshBtn = find.byKey(AppKeys.btnRefreshObjects);
        await tester.ensureVisible(refreshBtn);
        await tester.tap(refreshBtn);
        for (int i = 0; i < 30; i++) {
          await tester.pump(const Duration(milliseconds: 100));
          if (find
              .byKey(AppKeys.snackbarGatewaySyncError)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.bannerGatewaySyncError), findsOneWidget);
        expect(find.byKey(AppKeys.snackbarGatewaySyncError), findsOneWidget);
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);

        ScaffoldMessenger.maybeOf(
          tester.element(find.byKey(AppKeys.viewBucketExplorer)),
        )?.clearSnackBars();
        await tester.pumpAndSettle();

        final objOptionsBtn = find.byKey(AppKeys.fileOptions(0));
        await tester.ensureVisible(objOptionsBtn);
        await tester.tap(objOptionsBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.menuItemDeleteFile));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnConfirmDeleteFile));
        for (int i = 0; i < 30; i++) {
          await tester.pump(const Duration(milliseconds: 100));
          if (find
              .byKey(AppKeys.snackbarFileDeleteError)
              .evaluate()
              .isNotEmpty) {
            break;
          }
        }
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.snackbarFileDeleteError), findsOneWidget);
        expect(find.byKey(AppKeys.fileTile(0)), findsOneWidget);
        expect(
          session.listObjects().any((o) => o.key == 'driver_protected.bin'),
          isTrue,
        );

        ScaffoldMessenger.maybeOf(
          tester.element(find.byKey(AppKeys.viewBucketExplorer)),
        )?.clearSnackBars();
        await tester.pumpAndSettle();

        // Dismiss gateway sync error banner
        final dismissBannerBtn = find.byKey(AppKeys.btnDismissGatewaySyncError);
        await tester.ensureVisible(dismissBannerBtn);
        await tester.tap(dismissBannerBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.bannerGatewaySyncError), findsNothing);

        // Verify the app remains completely alive and responsive
        expect(find.byKey(AppKeys.viewBucketExplorer), findsOneWidget);
        expect(tester.takeException(), isNull);
        FocusManager.instance.primaryFocus?.unfocus();
        await tester.pumpWidget(const SizedBox.shrink());
        await Future<void>.delayed(const Duration(milliseconds: 50));
        await tester.pump();
      },
    );
  });
}
