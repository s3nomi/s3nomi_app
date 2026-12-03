import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/models/folder_transfer_models.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/transfers/explorer_transfer_controller.dart';
import 'package:s3nomi_app/src/transfers/folder_download_coordinator.dart';
import 'package:s3nomi_app/src/transfers/folder_upload_coordinator.dart';
import 'package:s3nomi_app/src/transfers/single_file_transfer_service.dart';
import 'package:s3nomi_app/src/transfers/worker_batch_runner.dart';
import 'package:s3nomi_app/src/utils/android_saf_bridge.dart';
import 'package:s3nomi_app/src/utils/background_transfer_keepalive.dart';
import 'package:s3nomi_app/src/utils/folder_transfer_workers.dart';
import 'package:s3nomi_app/src/utils/platform_io.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/views/upload_studio/payload_studio_controller.dart';

import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

class _TestHost extends StatelessWidget {
  final Widget Function(BuildContext context) builder;
  final Locale locale;
  final double textScale;

  const _TestHost({
    required this.builder,
    this.locale = const Locale('en'),
    this.textScale = 1.0,
  });

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      locale: locale,
      localizationsDelegates: s3nomiLocalizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      builder: (ctx, child) => MediaQuery(
        data: MediaQuery.of(ctx)
            .copyWith(textScaler: TextScaler.linear(textScale)),
        child: child!,
      ),
      home: Scaffold(body: Builder(builder: builder)),
    );
  }
}

class _FakeDownloadSink implements DownloadFolderSink {
  final Future<FolderDownloadRunOutcome?> Function(
    FolderDownloadExecutionContext ctx,
  )
  onExecute;

  const _FakeDownloadSink(this.onExecute);

  @override
  Future<FolderDownloadRunOutcome?> execute(
    FolderDownloadExecutionContext ctx,
  ) => onExecute(ctx);
}

ExplorerTransferHost _makeHost({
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
  );
}

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('Worker Batch Runner Scan Helpers, Key Scrubbing & Pool Slot Safety', () {
    test('scan path helpers normalize slashes, discover ancestor prefixes, build O(N) counts, and reject traversal segments', () {
      expect(
        normalizeCleanScanDirPath(r'C:\Users\dev\\vault\project///'),
        equals('C:/Users/dev/vault/project'),
      );
      expect(normalizeCleanScanDirPath('/'), equals('/'));

      final discovered = <String>{'root/'};
      addDiscoveredAncestorFolders(discovered, 'root/a/b/c.txt', 0);
      expect(discovered, equals({'root/', 'root/a/', 'root/a/b/'}));

      final counts = buildFolderFileCountMap([
        'pfx/pkg/a.txt',
        'pfx/pkg/sub/b.txt',
        'pfx/pkg/sub/c.txt',
      ], 'pfx/'.length);
      expect(counts, equals({'pfx/pkg/': 3, 'pfx/pkg/sub/': 2}));
      expect(counts.containsKey('pfx/'), isFalse);

      expect(isSafeDownloadRelativePath('docs/sub/report.pdf'), isTrue);
      expect(isSafeDownloadRelativePath('docs/.../dots_name.txt'), isTrue);
      expect(isSafeDownloadRelativePath('../escape.bin'), isFalse);
      expect(isSafeDownloadRelativePath('docs/../escape.bin'), isFalse);
      expect(isSafeDownloadRelativePath(r'docs\..\escape.bin'), isFalse);
      expect(isSafeDownloadRelativePath('./local.bin'), isFalse);
    });

    test('collectCatalogObjectsUnderPrefix / collectCatalogKeysUnderPrefixForDelete walk the sorted index recursively without listObjects clones (32.12)', () {
      final session = S3NomiSession(
        config: mockServer.config(bucket: 'prefix-walk-bucket'),
      );
      addTearDown(session.dispose);

      ObjectMetadata meta(String key) => ObjectMetadata(
        key: key,
        sizeBytes: BigInt.from(4),
        lastModifiedEpochMs: 7,
        dataMap: 'autonomi://$key',
        batchOffset: BigInt.zero,
        fileLength: BigInt.from(4),
      );
      session.addObjectsBatch(
        items: [
          meta('docs/'),
          meta('docs/a.txt'),
          meta('docs/sub/'),
          meta('docs/sub/deep.txt'),
          meta('docs/sub/empty/'),
          meta('docs/other/'),
          meta('docs/other/nested/'),
          meta('docs/other/nested/b.bin'),
          meta('docs/../evil.txt'),
          meta('outside/x.txt'),
        ],
      );

      final discovered = collectCatalogObjectsUnderPrefix(
        session,
        normalizedPrefix: 'docs/',
      );
      expect(
        discovered.files.map((o) => o.key).toSet(),
        equals({'docs/a.txt', 'docs/sub/deep.txt', 'docs/other/nested/b.bin'}),
      );
      expect(
        discovered.emptySubdirs.toSet(),
        equals({'sub/', 'other/', 'other/nested/', 'sub/empty/'}),
      );

      final deleteKeys = collectCatalogKeysUnderPrefixForDelete(
        session,
        normalizedPrefix: 'docs/',
      );
      expect(
        deleteKeys.toSet(),
        equals({
          'docs/a.txt',
          'docs/sub/',
          'docs/other/',
          'docs/sub/deep.txt',
          'docs/sub/empty/',
          'docs/other/nested/',
          'docs/other/nested/b.bin',
        }),
      );
      expect(deleteKeys.any((k) => k.contains('..')), isFalse);
      expect(deleteKeys.any((k) => k.startsWith('outside/')), isFalse);

      // Virtual common prefixes without a 0-byte `/` marker object (`Bug #6`)
      // must still be traversed to delete descendants, without emitting
      // phantom `DELETE` requests for non-existent folder marker keys.
      session.addObjectsBatch(
        items: [meta('docs/virtual_no_marker/nested_virtual/leaf.bin')],
      );
      final withVirtualKeys = collectCatalogKeysUnderPrefixForDelete(
        session,
        normalizedPrefix: 'docs/',
      );
      expect(
        withVirtualKeys,
        contains('docs/virtual_no_marker/nested_virtual/leaf.bin'),
      );
      expect(withVirtualKeys, isNot(contains('docs/virtual_no_marker/')));
      expect(
        withVirtualKeys,
        isNot(contains('docs/virtual_no_marker/nested_virtual/')),
      );

      // Streamed remote items past `MAX_ACTIVE_BUCKET_OBJECTS` (`E-3(2)`) merge
      // cleanly without overwriting confirmed local `autonomi://` datamaps.
      final merged = mergeDiscoveredRemotePrefixObjects(
        normalizedPrefix: 'docs/',
        base: discovered,
        remoteItems: [
          ObjectMetadata(
            key: 'docs/a.txt',
            sizeBytes: BigInt.from(4),
            lastModifiedEpochMs: 99,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(4),
          ),
          meta('docs/past_cap_sub/z_report.pdf'),
          meta('docs/past_cap_empty/'),
        ],
      );
      expect(
        merged.files.firstWhere((o) => o.key == 'docs/a.txt').dataMap,
        equals('autonomi://docs/a.txt'),
      );
      expect(
        merged.files.map((o) => o.key),
        contains('docs/past_cap_sub/z_report.pdf'),
      );
      expect(
        merged.emptySubdirs,
        containsAll(['past_cap_sub/', 'past_cap_empty/']),
      );

      // Empty prefix walk yields nothing for a missing subtree.
      expect(
        collectCatalogObjectsUnderPrefix(
          session,
          normalizedPrefix: 'missing/',
        ).files,
        isEmpty,
      );
    });

    test('runUploadWorkerBatchSlice scrubs short/valid derivedKey, batches successes, flushes before >=256KiB files, and halts on cancellation or 50 errors', () async {
      final shortKey = Uint8List.fromList(List<int>.filled(16, 0xAA));
      final shortEvents = <Map<String, dynamic>>[];
      await runUploadWorkerBatchSlice(
        sendMessage: shortEvents.add,
        derivedKey: shortKey,
        filePaths: const ['a.bin'],
        fileKeys: const ['pkg/a.bin'],
        emptyFolderKeys: const [],
        bucket: 'b1',
        isFastMode: true,
        workerId: 1,
        shouldStop: () => false,
        readFileSize: (_) => 4,
        uploadSingleFile: (_, _, _) => throw UnimplementedError(),
      );
      expect(shortKey.every((b) => b == 0), isTrue);
      expect(shortEvents.single['type'], equals('fatal_error'));
      expect(
        shortEvents.single['errorCode'],
        equals(S3nomiErrorCode.missingVaultKey.name),
      );

      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);

      final batchEvents = <Map<String, dynamic>>[];
      await runUploadWorkerBatchSlice(
        sendMessage: batchEvents.add,
        borrowedSession: session,
        filePaths: const ['p0', 'p1', 'p2', 'p3'],
        fileKeys: const [
          'skip/already.bin',
          'pkg/small_1.bin',
          'pkg/small_2.bin',
          'pkg/large_300k.bin',
        ],
        emptyFolderKeys: const ['pkg/empty_leaf/'],
        skipKeys: const {'skip/already.bin'},
        bucket: session.currentBucket(),
        isFastMode: true,
        workerId: 0,
        shouldStop: () => false,
        readFileSize: (p) => p == 'p3' ? 300 * 1024 : 32,
        uploadSingleFile: (_, key, _) async => ObjectMetadata(
          key: key,
          sizeBytes: BigInt.from(32),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(32),
        ),
      );

      expect(session.isDisposed, isFalse);
      expect(
        batchEvents.any(
          (m) =>
              m['type'] == 'batch_success' && (m['items'] as List).length == 2,
        ),
        isTrue,
      );
      final doneEvent = batchEvents.lastWhere((m) => m['type'] == 'done');
      expect(doneEvent['uploadedCount'], equals(3));
      expect(
        (doneEvent['createdEmptyFolders'] as List).single['key'],
        equals('pkg/empty_leaf/'),
      );

      final cancelEvents = <Map<String, dynamic>>[];
      await runUploadWorkerBatchSlice(
        sendMessage: cancelEvents.add,
        borrowedSession: session,
        filePaths: const ['c0', 'c1'],
        fileKeys: const ['cancel_pkg/c0.bin', 'cancel_pkg/c1.bin'],
        emptyFolderKeys: const ['cancel_pkg/never_created/'],
        bucket: session.currentBucket(),
        isFastMode: true,
        workerId: 0,
        shouldStop: () => false,
        readFileSize: (_) => 10,
        uploadSingleFile: (_, _, _) async =>
            throw const TransferCancelledException(),
      );
      final cancelDone = cancelEvents.lastWhere((m) => m['type'] == 'done');
      expect(cancelDone['uploadedCount'], equals(0));
      expect(cancelDone['createdEmptyFolders'], isEmpty);

      int attempted = 0;
      final circuitEvents = <Map<String, dynamic>>[];
      await runUploadWorkerBatchSlice(
        sendMessage: circuitEvents.add,
        borrowedSession: session,
        filePaths: List<String>.generate(65, (i) => 'f_$i'),
        fileKeys: List<String>.generate(65, (i) => 'err/f_$i.bin'),
        emptyFolderKeys: const ['err/never_created/'],
        bucket: session.currentBucket(),
        isFastMode: true,
        workerId: 0,
        immediateFlush: true,
        shouldStop: () => false,
        readFileSize: (_) => 10,
        uploadSingleFile: (_, _, _) async {
          attempted++;
          throw const S3nomiError(
            code: S3nomiErrorCode.streamInterrupted,
            message: 'Gateway offline',
          );
        },
      );
      expect(attempted, equals(50));
      final circuitErrors = circuitEvents
          .where((m) => m['type'] == 'file_error')
          .toList();
      expect(circuitErrors.length, equals(65));
      final circuitDone = circuitEvents.lastWhere((m) => m['type'] == 'done');
      expect(circuitDone['uploadedCount'], equals(0));
      expect(circuitDone['errorCount'], equals(65));
      expect(circuitDone['cancelled'], isFalse);
      expect(circuitDone['createdEmptyFolders'], isEmpty);

      // Mid-flight cancellation via shouldStop() after a successful upload must count the
      // already-committed upload AND emit file_error(cancelled) for remaining non-skipped files.
      var stopAfterSecond = false;
      final midStopEvents = <Map<String, dynamic>>[];
      await runUploadWorkerBatchSlice(
        sendMessage: midStopEvents.add,
        borrowedSession: session,
        filePaths: const ['p0', 'p1', 'p2', 'p3', 'p4', 'p5'],
        fileKeys: const [
          'mid/skip.bin',
          'mid/ok_1.bin',
          'mid/ok_2_flip.bin',
          'mid/rem_3.bin',
          'mid/rem_4.bin',
          'mid/rem_5.bin',
        ],
        emptyFolderKeys: const ['mid/never_empty/'],
        skipKeys: const {'mid/skip.bin'},
        bucket: session.currentBucket(),
        isFastMode: true,
        workerId: 0,
        immediateFlush: true,
        shouldStop: () => stopAfterSecond,
        readFileSize: (_) => 16,
        uploadSingleFile: (_, key, _) async {
          if (key == 'mid/ok_2_flip.bin') {
            stopAfterSecond = true;
          }
          return ObjectMetadata(
            key: key,
            sizeBytes: BigInt.from(16),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(16),
          );
        },
      );
      final midSuccesses = midStopEvents
          .where((m) => m['type'] == 'success')
          .toList();
      final midErrors = midStopEvents
          .where((m) => m['type'] == 'file_error')
          .toList();
      final midDone = midStopEvents.lastWhere((m) => m['type'] == 'done');
      expect(midSuccesses.length, equals(2));
      expect(midErrors.length, equals(3));
      expect(
        midErrors.every(
          (m) => m['errorCode'] == S3nomiErrorCode.cancelled.name,
        ),
        isTrue,
      );
      expect(midDone['uploadedCount'], equals(2));
      expect(midDone['errorCount'], equals(3));
      expect(midDone['cancelled'], isTrue);
      expect(midDone['createdEmptyFolders'], isEmpty);

      // Mid-flight cancellation via TransferCancelledException on file 2 of 6 (with 1 skipKey)
      final cancelMidEvents = <Map<String, dynamic>>[];
      await runUploadWorkerBatchSlice(
        sendMessage: cancelMidEvents.add,
        borrowedSession: session,
        filePaths: const ['q0', 'q1', 'q2', 'q3', 'q4', 'q5'],
        fileKeys: const [
          'cmid/skip.bin',
          'cmid/ok_1.bin',
          'cmid/cancel_2.bin',
          'cmid/rem_3.bin',
          'cmid/rem_4.bin',
          'cmid/rem_5.bin',
        ],
        emptyFolderKeys: const ['cmid/never_empty/'],
        skipKeys: const {'cmid/skip.bin'},
        bucket: session.currentBucket(),
        isFastMode: true,
        workerId: 0,
        immediateFlush: true,
        shouldStop: () => false,
        readFileSize: (_) => 16,
        uploadSingleFile: (_, key, _) async {
          if (key == 'cmid/cancel_2.bin') {
            throw const TransferCancelledException();
          }
          return ObjectMetadata(
            key: key,
            sizeBytes: BigInt.from(16),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(16),
          );
        },
      );
      final cmidErrors = cancelMidEvents
          .where((m) => m['type'] == 'file_error')
          .toList();
      final cmidDone = cancelMidEvents.lastWhere((m) => m['type'] == 'done');
      expect(cmidDone['uploadedCount'], equals(1));
      expect(cmidDone['errorCount'], equals(4));
      expect(cmidErrors.length, equals(4));
      expect(cmidDone['cancelled'], isTrue);
      expect(cmidDone['createdEmptyFolders'], isEmpty);
    });

    test('runSharedUploadWorkerPool & runDirectoryUploadIsolatePool never deadlock or leak slots when shouldAbort flips mid-flight before shutdownAll', () async {
      TransferWorkerPoolLimiter.resetForTesting();
      addTearDown(TransferWorkerPoolLimiter.resetForTesting);

      // 1. Simulated Web StreamController path where shouldAbort flips true BEFORE shutdownAll runs:
      //    worker emits 'done' while isPoolShutDown() is still false -> message must NOT be dropped!
      final cfg = mockServer.config();
      final streamCtrl = StreamController<Map<dynamic, dynamic>>();
      final keyBytes = Uint8List.fromList(List<int>.filled(32, 0x5C));
      var abortFlag = false;

      final ran = await runSharedUploadWorkerPool(
        config: cfg,
        derivedVaultKey: keyBytes,
        filePaths: const ['p0', 'p1'],
        fileKeys: const ['k0', 'k1'],
        emptyFolderKeys: const [],
        maxUploadWorkers: 2,
        registerCancel: (_) {},
        unregisterCancel: (_) {},
        shouldAbort: () => abortFlag,
        messageStream: streamCtrl.stream,
        closeMessageChannel: () {
          if (!streamCtrl.isClosed) unawaited(streamCtrl.close());
        },
        launchWorkerSlice:
            ({
              required workerId,
              required slicePaths,
              required sliceKeys,
              required emptyFolderKeys,
              required workerKeyCopy,
              required isPoolShutDown,
              required isWorkerCompletedOrShutDown,
              required shouldStopWorker,
            }) async {
              workerKeyCopy?.fillRange(0, workerKeyCopy.length, 0);
              if (workerId == 1) {
                unawaited(
                  Future<void>.delayed(const Duration(milliseconds: 20), () {
                    // Flip shouldAbort true mid-flight before shutdownAll has run!
                    abortFlag = true;
                    expect(shouldStopWorker(), isTrue);
                    expect(isPoolShutDown(), isFalse);
                    expect(isWorkerCompletedOrShutDown(), isFalse);
                    if (!streamCtrl.isClosed && !isPoolShutDown()) {
                      streamCtrl.add({'type': 'done', 'workerId': 0});
                    }
                  }),
                );
              }
              return true;
            },
        onMessage: (_, shutdownAll, decrementAndCheckDone) {
          if (decrementAndCheckDone()) shutdownAll();
        },
      ).timeout(const Duration(seconds: 3));

      expect(ran, isTrue);
      expect(keyBytes.every((b) => b == 0), isTrue);
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(0));

      // 2. Real IO Isolate pool abort mid-flight releases all worker slots without hanging
      final tempDir = Directory.systemTemp.createTempSync('s3nomi_iso_abort_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });
      final files = <String>[];
      final keys = <String>[];
      for (var i = 0; i < 4; i++) {
        final p = '${tempDir.path}/f_$i.txt';
        File(p).writeAsStringSync('payload_$i');
        files.add(p);
        keys.add('abort_pkg/f_$i.txt');
      }
      final session = S3NomiSession(config: cfg);
      addTearDown(session.dispose);
      final rawKey = await session.warmVaultKey();
      var ioAbort = false;

      await runDirectoryUploadIsolatePool(
        config: cfg,
        bucket: cfg.bucket,
        derivedVaultKey: Uint8List.fromList(rawKey),
        filePaths: files,
        fileKeys: keys,
        emptyFolderKeys: const [],
        isFastMode: true,
        maxUploadWorkers: 2,
        registerCancel: (_) {},
        unregisterCancel: (_) {},
        shouldAbort: () => ioAbort,
        onMessage: (msg, shutdownAll, dec) {
          if (msg['type'] == 'starting') {
            ioAbort = true;
          }
          if ((msg['type'] == 'done' || msg['type'] == 'fatal_error') &&
              dec()) {
            shutdownAll();
          }
        },
      ).timeout(const Duration(seconds: 5));
      expect(TransferWorkerPoolLimiter.activeWorkers, equals(0));
    });
  });

  group('ExplorerTransferController Progress Isolation, Overlap Guards & Feedback', () {
    test('isolates in-place progress ticks from structural rebuilds, enforces overlap guards, and disambiguates reserved target dirs', () {
      final ctrl = ExplorerTransferController();
      addTearDown(ctrl.dispose);

      int structuralCount = 0, progressCount = 0;
      ctrl.addListener(() => structuralCount++);
      ctrl.progressListenable.addListener(() => progressCount++);

      ctrl.recordRenderedStructure();
      final item = UploadingFolderItem(
        key: 'project/',
        totalFiles: 2,
        phase: FolderTransferPhase.inProgress,
      );

      ctrl.mutate(() => ctrl.uploadingFolders.add(item));
      expect(structuralCount, equals(1));
      expect(progressCount, equals(1));
      ctrl.recordRenderedStructure();

      ctrl.mutate(() {
        item.completedFiles = 1;
        item.progress = 0.5;
      });
      expect(structuralCount, equals(1));
      expect(progressCount, equals(2));

      expect(ctrl.hasAnyOverlappingFolderTransfer('project/sub/'), isTrue);
      expect(ctrl.hasAnyOverlappingFolderTransfer('project_v2/'), isFalse);
      expect(ctrl.hasAnyActiveObjectTransfer('project/sub/doc.txt'), isTrue);
      expect(ctrl.hasAnyActiveObjectTransfer('project_v2/doc.txt'), isFalse);

      final tempDir = Directory.systemTemp.createTempSync('s3nomi_res_dir_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });
      final existingForeign = Directory('${tempDir.path}/reports')
        ..createSync();
      ctrl.downloadedTargetDirOwners[existingForeign.path] =
          'bucket-a::team1/reports/';

      final sameOwnerDir = ctrl.reserveDownloadTargetDirectory(
        selectedDirectory: tempDir.path,
        folderDirName: 'reports',
        ownerKey: 'bucket-a::team1/reports/',
      );
      expect(sameOwnerDir, equals('${tempDir.path}/reports'));

      final secondDir = ctrl.reserveDownloadTargetDirectory(
        selectedDirectory: tempDir.path,
        folderDirName: 'reports',
        ownerKey: 'bucket-a::team2/reports/',
      );
      expect(secondDir, equals('${tempDir.path}/reports (1)'));
    });

    test(
      'reserveDownloadTargetDirectory enforces pure in-memory true-LRU '
      'promotion & bounded cap with zero UI-thread stat() syscalls (32.12)',
      () {
        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);

        const cap = ExplorerTransferController.maxDownloadedTargetDirOwners;

        // 1. True-LRU promotion: touching an existing key via
        //    `reserveDownloadTargetDirectory` / `touchDownloadedTargetDirOwner`
        //    moves it to the most-recently-used tail so it survives eviction
        //    while an untouched older key is evicted first.
        ctrl.recordDownloadedTargetDirOwner(
          '/virtual/dir_promoted',
          'bucket-a::promoted/',
        );
        ctrl.recordDownloadedTargetDirOwner(
          '/virtual/dir_older',
          'bucket-a::older/',
        );
        ctrl.reserveDownloadTargetDirectory(
          selectedDirectory: '/virtual',
          folderDirName: 'dir_promoted',
          ownerKey: 'bucket-a::promoted/',
        );
        expect(
          ctrl.downloadedTargetDirOwners.keys.last,
          equals('/virtual/dir_promoted'),
          reason: 'reserve must promote the existing key (remove + re-insert)',
        );
        ctrl.touchDownloadedTargetDirOwner('/virtual/dir_promoted');
        expect(
          ctrl.downloadedTargetDirOwners.keys.last,
          equals('/virtual/dir_promoted'),
        );

        // 2. Bounded true-LRU cap: eviction happens BEFORE insertion so the
        //    map never exceeds `cap`, least-recently-used entries evict first,
        //    and promoted entries survive.
        for (var i = 0; i < cap; i++) {
          ctrl.recordDownloadedTargetDirOwner(
            '/virtual/lru_$i',
            'bucket-a::owner/$i/',
          );
        }
        expect(ctrl.downloadedTargetDirOwners.length, equals(cap));
        // Promote the oldest key so it must survive the next insertion.
        ctrl.touchDownloadedTargetDirOwner('/virtual/lru_0');
        ctrl.recordDownloadedTargetDirOwner(
          '/virtual/lru_new',
          'bucket-a::owner/new/',
        );
        expect(
          ctrl.downloadedTargetDirOwners.length,
          lessThanOrEqualTo(cap),
          reason: 'downloadedTargetDirOwners must stay bounded by the LRU cap',
        );
        expect(
          ctrl.downloadedTargetDirOwners.containsKey('/virtual/lru_1'),
          isFalse,
          reason: 'least-recently-used entry must be evicted first',
        );
        expect(
          ctrl.downloadedTargetDirOwners.containsKey('/virtual/lru_0'),
          isTrue,
          reason:
              'promoted entry must survive LRU eviction (true LRU, not FIFO)',
        );
        expect(
          ctrl.downloadedTargetDirOwners.containsKey('/virtual/lru_new'),
          isTrue,
          reason: 'newest entry must be retained',
        );

        // 3. Foreign-owner collision disambiguation stays purely in-memory
        //    (no `directoryExistsSync` parameter / stat syscalls).
        ctrl.recordDownloadedTargetDirOwner(
          '/virtual/selected/reports',
          'bucket-a::team1/reports/',
        );
        final secondDir = ctrl.reserveDownloadTargetDirectory(
          selectedDirectory: '/virtual/selected',
          folderDirName: 'reports',
          ownerKey: 'bucket-a::team2/reports/',
        );
        expect(secondDir, equals('/virtual/selected/reports (1)'));
      },
    );

    testWidgets(
      'completeFolderDownloadWithFeedback renders all 4 outcome states in EN & ES at 2.0x text scale and cleans up after 2500ms',
      (tester) async {
        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);

        for (final locale in const [Locale('en'), Locale('es')]) {
          late BuildContext hostCtx;
          await tester.pumpWidget(
            _TestHost(
              locale: locale,
              textScale: 2.0,
              builder: (ctx) {
                hostCtx = ctx;
                return const SizedBox.expand();
              },
            ),
          );
          ScaffoldMessenger.of(hostCtx).removeCurrentSnackBar();
          await tester.pumpAndSettle();

          // 1. Partial warning (downloaded > 0 && failed > 0)
          final partialItem = DownloadingFolderItem(key: 'docs/');
          ctrl.downloadingFolders.add(partialItem);
          ctrl.completeFolderDownloadWithFeedback(
            hostCtx,
            downloadItem: partialItem,
            folderDirName: 'docs',
            targetLabel: '/tmp/docs',
            downloadedFiles: 2,
            failedFiles: 1,
            lastError: const S3nomiError(
              code: S3nomiErrorCode.rateLimited,
              message: 'SlowDown',
            ),
            isExplorerMounted: () => true,
          );
          await tester.pump();
          expect(
            find.byKey(AppKeys.snackbarDownloadFolderWarning),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
          await tester.pump(const Duration(milliseconds: 2600));
          expect(ctrl.downloadingFolders, isEmpty);

          // 2. Total failure (downloaded == 0 && failed > 0)
          ScaffoldMessenger.of(hostCtx).removeCurrentSnackBar();
          await tester.pumpAndSettle();
          final failedItem = DownloadingFolderItem(key: 'broken/');
          ctrl.downloadingFolders.add(failedItem);
          ctrl.completeFolderDownloadWithFeedback(
            hostCtx,
            downloadItem: failedItem,
            folderDirName: 'broken',
            targetLabel: '/tmp/broken',
            downloadedFiles: 0,
            failedFiles: 2,
            lastError: 'AccessDenied',
            lastErrorCode: S3nomiErrorCode.authFailed,
            isExplorerMounted: () => true,
          );
          await tester.pump();
          expect(
            find.byKey(AppKeys.snackbarDownloadFolderFailed),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
          await tester.pump(const Duration(milliseconds: 2600));
          expect(ctrl.downloadingFolders, isEmpty);

          // 3. Full success (downloaded > 0 && failed == 0) & 4. Empty folder (0 && 0)
          for (final dlCount in [1, 0]) {
            ScaffoldMessenger.of(hostCtx).removeCurrentSnackBar();
            await tester.pumpAndSettle();
            final okItem = DownloadingFolderItem(key: 'ok_$dlCount/');
            ctrl.downloadingFolders.add(okItem);
            ctrl.completeFolderDownloadWithFeedback(
              hostCtx,
              downloadItem: okItem,
              folderDirName: 'ok_$dlCount',
              targetLabel: '/tmp/ok_$dlCount',
              downloadedFiles: dlCount,
              failedFiles: 0,
              lastError: null,
              isExplorerMounted: () => true,
            );
            await tester.pump();
            expect(
              find.byKey(AppKeys.snackbarDownloadFolderSuccess),
              findsOneWidget,
            );
            expect(tester.takeException(), isNull);
            await tester.pump(const Duration(milliseconds: 2600));
            expect(ctrl.downloadingFolders, isEmpty);
          }
        }
      },
    );
  });

  group('Folder Upload/Download Coordinators & SingleFileTransferService', () {
    testWidgets(
      'WebSliceTreeUploadSource uploads slice streams + empty folders with zero dwell timer, rejects unkeyed sessions, and surfaces snackbarFolderUploadPartial on partial failure',
      (tester) async {
        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);

        final unkeyedSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: mockServer.endpoint,
            tenant: 'test-tenant',
            bucket: 'web-slice-bucket',
            accessKey: 'AKIA_TEST',
            secretKey: 'SECRET_TEST',
            passphrase: '',
          ),
        );
        addTearDown(unkeyedSession.dispose);

        final keyedSession = S3NomiSession(
          config: mockServer.config(bucket: 'web-slice-bucket'),
        );
        addTearDown(keyedSession.dispose);

        var activeSession = unkeyedSession;
        late BuildContext hostCtx;
        await tester.pumpWidget(
          _TestHost(
            builder: (ctx) {
              hostCtx = ctx;
              return const SizedBox.expand();
            },
          ),
        );

        final host = _makeHost(
          getSession: () => activeSession,
          prefix: 'team/',
        );
        final singleService = SingleFileTransferService(
          host: host,
          controller: ctrl,
        );
        final uploadCoord = FolderUploadCoordinator(
          host: host,
          controller: ctrl,
          singleFileService: singleService,
        );

        final helloBytes = Uint8List.fromList(
          utf8.encode('Web slice payload!'),
        );
        final picked = WebPickedDirectoryForUpload(
          folderName: 'browser_drop',
          files: [
            WebUploadFileSliceSource(
              relPath: 'sub/hello.txt',
              sizeBytes: helloBytes.length,
              getLength: () async => helloBytes.length,
              openRead: ([start, end]) => Stream<List<int>>.value(
                helloBytes.sublist(start ?? 0, end ?? helloBytes.length),
              ),
            ),
            WebUploadFileSliceSource(
              relPath: 'sub/fail_me.txt',
              sizeBytes: 4,
              getLength: () async => 4,
              openRead: ([start, end]) =>
                  Stream<List<int>>.value(const [1, 2, 3, 4]),
            ),
          ],
          emptyDirs: const ['empty_notes/'],
        );

        // 1. Negative: unkeyed session throws structured missingVaultKey error
        await expectLater(
          () => uploadCoord.uploadFromSource(
            context: hostCtx,
            source: WebSliceTreeUploadSource(picked: picked),
          ),
          throwsA(
            isA<S3nomiError>().having(
              (e) => e.code,
              'code',
              S3nomiErrorCode.missingVaultKey,
            ),
          ),
        );

        // 2. Partial upload (1 ok + 1 error): surfaces snackbarFolderUploadPartial when emitCompletionSnackbars == true,
        //    and suppresses snackbar when emitCompletionSnackbars == false (Web multi-drop batch mode).
        activeSession = keyedSession;
        await tester.runAsync(() => keyedSession.warmVaultKey());

        Future<ObjectMetadata> partialSliceUploader({
          required S3NomiSession session,
          required Future<int> Function() getLength,
          required Stream<List<int>> Function([int? start, int? end]) openRead,
          required String key,
          required bool isSync,
          required String bucket,
          required bool Function() shouldAbort,
        }) async {
          if (key.endsWith('fail_me.txt')) {
            throw const S3nomiError(
              code: S3nomiErrorCode.rateLimited,
              message: 'SlowDown',
            );
          }
          final builder = BytesBuilder(copy: false);
          await for (final chunk in openRead()) {
            builder.add(chunk);
          }
          return session.uploadObjectMode(
            key: key,
            rawBytes: builder.takeBytes(),
            isSync: isSync,
            bucket: bucket,
          );
        }

        // 2a. Silent Web drop mode (`emitCompletionSnackbars: false`): zero snackbar emitted
        var silentDone = false;
        late ({int uploadedCount, int errorCount}) silentRes;
        unawaited(
          uploadCoord
              .uploadFromSource(
                context: hostCtx,
                source: WebSliceTreeUploadSource(
                  picked: picked,
                  streamUploader: partialSliceUploader,
                ),
                syncGatewayOnComplete: false,
                emitCompletionSnackbars: false,
              )
              .then((r) {
                silentRes = r;
                silentDone = true;
              }),
        );
        for (int i = 0; i < 40 && !silentDone; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 25)),
          );
          await tester.pump();
        }
        await tester.pump();
        expect(silentDone, isTrue);
        expect(silentRes.uploadedCount, equals(1));
        expect(silentRes.errorCount, equals(1));
        expect(find.byKey(AppKeys.snackbarFolderUploadPartial), findsNothing);

        // 2b. Interactive Web picker mode (`emitCompletionSnackbars: true`): surfaces snackbarFolderUploadPartial
        ScaffoldMessenger.of(hostCtx).removeCurrentSnackBar();
        await tester.pumpAndSettle();
        var interactiveDone = false;
        late ({int uploadedCount, int errorCount}) interactiveRes;
        unawaited(
          uploadCoord
              .uploadFromSource(
                context: hostCtx,
                source: WebSliceTreeUploadSource(
                  picked: picked,
                  streamUploader: partialSliceUploader,
                ),
                syncGatewayOnComplete: false,
                emitCompletionSnackbars: true,
              )
              .then((r) {
                interactiveRes = r;
                interactiveDone = true;
              }),
        );
        for (int i = 0; i < 40 && !interactiveDone; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 25)),
          );
          await tester.pump();
        }
        await tester.pump();
        expect(interactiveDone, isTrue);
        expect(interactiveRes.uploadedCount, equals(1));
        expect(interactiveRes.errorCount, equals(1));
        expect(find.byKey(AppKeys.snackbarFolderUploadPartial), findsOneWidget);
        expect(
          keyedSession.listObjects().any(
            (o) => o.key == 'team/browser_drop/empty_notes/',
          ),
          isTrue,
        );
      },
    );

    testWidgets(
      'SingleFileTransferService scrubs mobile temp copies eagerly AND passes full pickedPaths list to native wipe bridges on completion & error',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_pick_wipe_',
        );
        addTearDown(() {
          debugDefaultTargetPlatformOverride = null;
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        debugDefaultTargetPlatformOverride = TargetPlatform.android;

        final filePickerCached =
            File('${tempDir.path}/cache/file_picker/eager_copy.txt')
              ..createSync(recursive: true)
              ..writeAsStringSync('SENSITIVE_PICKER_CACHE_1');
        // Staged file outside `/file_picker/` (e.g. OEM provider cache path) that MUST still reach wipeAndroidFiles!
        final nonStandardCached =
            File('${tempDir.path}/cache/oem_staged/external_copy.txt')
              ..createSync(recursive: true)
              ..writeAsStringSync('SENSITIVE_OEM_CACHE_2');

        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        late BuildContext hostCtx;
        await tester.pumpWidget(
          _TestHost(
            builder: (ctx) {
              hostCtx = ctx;
              return const SizedBox.expand();
            },
          ),
        );

        final service = SingleFileTransferService(
          host: _makeHost(getSession: () => session),
          controller: ctrl,
        );

        List<String?>? androidWipedPaths;
        List<String?>? iosWipedPaths;
        var done = false;
        unawaited(
          service
              .pickAndUploadFiles(
                hostCtx,
                pickNativeFilesOverride: () async => [
                  (
                    name: 'eager_copy.txt',
                    path: filePickerCached.path,
                    readBytes: filePickerCached.readAsBytes,
                  ),
                  (
                    name: 'external_copy.txt',
                    path: nonStandardCached.path,
                    readBytes: nonStandardCached.readAsBytes,
                  ),
                ],
                wipeAndroidFiles: (paths) async {
                  androidWipedPaths = paths.toList();
                },
                wipeIOSFiles: (paths) async {
                  iosWipedPaths = paths.toList();
                },
              )
              .then((_) => done = true),
        );
        for (int i = 0; i < 40 && !done; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 25)),
          );
          await tester.pump();
        }
        expect(done, isTrue);
        // Eager per-file scrub already deleted `/file_picker/` copy:
        expect(filePickerCached.existsSync(), isFalse);
        // Full `pickedPaths` (including `nonStandardCached.path`) was passed to native wipe bridges:
        expect(
          androidWipedPaths,
          equals([filePickerCached.path, nonStandardCached.path]),
        );
        expect(
          iosWipedPaths,
          equals([filePickerCached.path, nonStandardCached.path]),
        );
      },
    );

    testWidgets(
      'SingleFileTransferService & FolderDownloadCoordinator unify saver/sink cancellation, leaf extraction, overlap locks, and structured error formatting',
      (tester) async {
        final ctrl = ExplorerTransferController();
        addTearDown(ctrl.dispose);
        final session = S3NomiSession(config: mockServer.config());
        addTearDown(session.dispose);

        late BuildContext hostCtx;
        await tester.pumpWidget(
          _TestHost(
            builder: (ctx) {
              hostCtx = ctx;
              return const SizedBox.expand();
            },
          ),
        );

        String? capturedLeaf;
        int mode = 0;
        final host = _makeHost(getSession: () => session);
        final service = SingleFileTransferService(
          host: host,
          controller: ctrl,
          downloadSaver:
              ({
                required session,
                required key,
                required leafName,
                required bucket,
              }) async {
                capturedLeaf = leafName;
                if (mode == 0) return null;
                if (mode == 1) return '/tmp/saved/$leafName';
                throw const S3nomiError(
                  code: S3nomiErrorCode.vaultPassphraseMismatch,
                  message: 'Vault passphrase mismatch',
                );
              },
        );

        await service.downloadObject(hostCtx, '/vault/reports/q4.pdf');
        await tester.pump();
        expect(capturedLeaf, equals('q4.pdf'));
        expect(find.byKey(AppKeys.snackbarDownloadFailed), findsNothing);
        expect(find.byKey(AppKeys.snackbarDownloadSuccess), findsNothing);
        expect(ctrl.inFlightObjectDownloadKeys, isEmpty);

        mode = 1;
        await service.downloadObject(hostCtx, 'vault/reports/q4.pdf');
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarDownloadSuccess), findsOneWidget);
        expect(ctrl.inFlightObjectDownloadKeys, isEmpty);

        ScaffoldMessenger.of(hostCtx).removeCurrentSnackBar();
        await tester.pumpAndSettle();
        mode = 2;
        await service.downloadObject(hostCtx, 'vault/reports/q4.pdf');
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarDownloadFailed), findsOneWidget);

        ScaffoldMessenger.of(hostCtx).removeCurrentSnackBar();
        await tester.pumpAndSettle();
        final dlCoord = FolderDownloadCoordinator(host: host, controller: ctrl);
        await dlCoord.downloadFolder(
          context: hostCtx,
          folderPrefix: 'vault/reports/',
          confirmOverwrite: ({
            required conflictCount,
            required targetBaseDirPath,
          }) async => false,
          sinkOverride: _FakeDownloadSink((_) async => null),
        );
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarDownloadFolderFailed), findsNothing);
        expect(ctrl.inFlightDownloadKeys, isEmpty);
      },
    );
  });

  group('BackgroundTransferKeepalive & ExplorerTransferController Lease Lifecycle (31.8)', () {
    test('overlapping acquireTransferKeepalive tokens refcount a single native lease and release idempotently', () async {
      int beginCalls = 0;
      int endCalls = 0;
      final endedHandles = <int?>[];
      final keepalive = BackgroundTransferKeepalive(
        beginLease: ({reason}) async {
          beginCalls++;
          return 700 + beginCalls;
        },
        endLease: (handleId) async {
          endCalls++;
          endedHandles.add(handleId);
        },
      );

      final ctrl = ExplorerTransferController(keepalive: keepalive);
      addTearDown(ctrl.dispose);

      final t1 = ctrl.acquireTransferKeepalive(reason: 'upload_1');
      final t2 = ctrl.acquireTransferKeepalive(reason: 'upload_2');
      await keepalive.debugPendingTransitions;

      expect(beginCalls, equals(1));
      expect(endCalls, equals(0));
      expect(keepalive.hasActiveLeases, isTrue);

      ctrl.releaseTransferKeepalive(t1);
      await keepalive.debugPendingTransitions;
      expect(endCalls, equals(0));
      expect(keepalive.hasActiveLeases, isTrue);

      ctrl.releaseTransferKeepalive(t2);
      await keepalive.debugPendingTransitions;
      expect(endCalls, equals(1));
      expect(endedHandles, equals(<int?>[701]));
      expect(keepalive.hasActiveLeases, isFalse);

      // Duplicate release is an idempotent no-op.
      ctrl.releaseTransferKeepalive(t2);
      await keepalive.debugPendingTransitions;
      expect(endCalls, equals(1));
    });

    test('dispose() mid-flight aborts active transfers and releases lease once without double-ending in finally', () async {
      int beginCalls = 0;
      int endCalls = 0;
      final keepalive = BackgroundTransferKeepalive(
        beginLease: ({reason}) async {
          beginCalls++;
          return 801;
        },
        endLease: (handleId) async {
          endCalls++;
        },
      );

      final ctrl = ExplorerTransferController(keepalive: keepalive);
      bool aborted = false;
      ctrl.registerCancel(() => aborted = true);

      final t1 = ctrl.acquireTransferKeepalive(reason: 'long_sync');
      await keepalive.debugPendingTransitions;
      expect(beginCalls, equals(1));
      expect(keepalive.hasActiveLeases, isTrue);

      ctrl.dispose();
      await keepalive.debugPendingTransitions;
      expect(aborted, isTrue);
      expect(endCalls, equals(1));
      expect(keepalive.hasActiveLeases, isFalse);

      // Late finally release and duplicate dispose must not double-end.
      ctrl.releaseTransferKeepalive(t1);
      ctrl.dispose();
      await keepalive.debugPendingTransitions;
      expect(endCalls, equals(1));

      // runWithBackgroundKeepalive also releases on thrown exception.
      final ctrl2 = ExplorerTransferController(keepalive: keepalive);
      addTearDown(ctrl2.dispose);
      await expectLater(
        () => ctrl2.runWithBackgroundKeepalive<void>(
          () async => throw StateError('boom'),
          reason: 'failing_op',
        ),
        throwsStateError,
      );
      await keepalive.debugPendingTransitions;
      expect(beginCalls, equals(2));
      expect(endCalls, equals(2));
      expect(keepalive.hasActiveLeases, isFalse);
    });

    test('release before in-flight begin resolves cancels native handle cleanly without leaking', () async {
      final beginCompleter = Completer<int?>();
      int beginCalls = 0;
      final endedHandles = <int?>[];
      final keepalive = BackgroundTransferKeepalive(
        beginLease: ({reason}) {
          beginCalls++;
          return beginCompleter.future;
        },
        endLease: (handleId) async {
          endedHandles.add(handleId);
        },
      );

      final ctrl = ExplorerTransferController(keepalive: keepalive);
      addTearDown(ctrl.dispose);

      final token = ctrl.acquireTransferKeepalive(reason: 'race_test');
      // Let microtask enter beginLease and suspend on beginCompleter.future.
      await Future<void>.delayed(Duration.zero);
      expect(beginCalls, equals(1));
      expect(endedHandles, isEmpty);

      ctrl.releaseTransferKeepalive(token);
      expect(keepalive.hasActiveLeases, isFalse);

      beginCompleter.complete(99);
      await keepalive.debugPendingTransitions;

      expect(endedHandles, equals(<int?>[99]));
      expect(keepalive.hasActiveLeases, isFalse);
      expect(keepalive.isNativeLeaseActive, isFalse);
    });

    testWidgets(
      'BackgroundTransferKeepalive handles MissingPluginException cleanly on iOS and Android',
      (tester) async {
        final keepalive = BackgroundTransferKeepalive();
        for (final platform in <TargetPlatform>[
          TargetPlatform.iOS,
          TargetPlatform.android,
        ]) {
          debugDefaultTargetPlatformOverride = platform;
          try {
            final result = await tester.runAsync(
              () => keepalive.runWithLease<String>(() async {
                expect(keepalive.hasActiveLeases, isTrue);
                return 'ok_${platform.name}';
              }, reason: 'missing_plugin_check'),
            );
            expect(result, equals('ok_${platform.name}'));
            expect(keepalive.hasActiveLeases, isFalse);
          } finally {
            debugDefaultTargetPlatformOverride = null;
          }
        }
      },
    );

    test('PayloadStudioController acquires keepalive during submitUpload and cancels on expiration', () async {
      int beginCalls = 0;
      int endCalls = 0;
      VoidCallback? triggerExpiration;
      final keepalive = BackgroundTransferKeepalive(
        beginLease: ({reason}) async {
          beginCalls++;
          return beginCalls;
        },
        endLease: (_) async {
          endCalls++;
        },
        registerExpirationListener: (listener) {
          triggerExpiration = listener;
          return () {
            if (identical(triggerExpiration, listener)) {
              triggerExpiration = null;
            }
          };
        },
      );

      final session = S3NomiSession(config: mockServer.config());
      addTearDown(session.dispose);

      final studio = PayloadStudioController(
        session: session,
        bucket: session.currentBucket(),
        initialPlaintext:
            'Payload Studio background keepalive regression check!',
        keepalive: keepalive,
      );
      addTearDown(studio.dispose);

      // 1. Normal upload acquires and releases keepalive cleanly.
      final encRes = await studio.encryptInPlace();
      expect(encRes, isA<PayloadStudioEncrypted>());
      final okResult = await studio.submitUpload('studio/keepalive_ok.txt');
      await keepalive.debugPendingTransitions;
      expect(okResult, isA<PayloadStudioSubmitUploaded>());
      expect(beginCalls, equals(1));
      expect(endCalls, equals(1));
      expect(keepalive.hasActiveLeases, isFalse);

      // 2. Expiration callback during warmVaultKey/encrypt phase cancels cleanly and releases lease.
      final tempDir = Directory.systemTemp.createTempSync(
        's3nomi_studio_expire_',
      );
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });
      final highEntropyFile = File('${tempDir.path}/entropy_16k.bin')
        ..writeAsBytesSync(
          Uint8List.fromList(
            List<int>.generate(16 * 1024, (i) => (i * 131 + 17) & 0xff),
          ),
        );
      final warmStarted = Completer<void>();
      final warmHold = Completer<void>();
      final studioExpire = PayloadStudioController(
        session: session,
        bucket: session.currentBucket(),
        warmVaultKeyOverride: () async {
          if (!warmStarted.isCompleted) warmStarted.complete();
          await warmHold.future;
        },
        keepalive: keepalive,
      );
      addTearDown(studioExpire.dispose);
      final loaded = studioExpire.loadLocalFileFromPath(highEntropyFile.path);
      expect(loaded, isA<PayloadStudioFileLoaded>());

      final submitFuture = studioExpire.submitUpload(
        'studio/keepalive_expired.txt',
      );
      await warmStarted.future;
      await Future<void>.delayed(Duration.zero);
      expect(beginCalls, equals(2));
      expect(triggerExpiration, isNotNull);

      triggerExpiration!.call();
      warmHold.complete();
      final expiredResult = await submitFuture;
      await keepalive.debugPendingTransitions;
      expect(expiredResult, isA<PayloadStudioSubmitAborted>());
      expect(endCalls, equals(2));
      expect(keepalive.hasActiveLeases, isFalse);
    });

    testWidgets(
      'Android dataSync quota onTimeout dispatches onBackgroundTransferExpiring, cancels transfers, and never re-ends or re-promotes the dead native lease (32.2)',
      (tester) async {
        debugDefaultTargetPlatformOverride = TargetPlatform.android;

        int beginCalls = 0;
        int endCalls = 0;
        final endedHandles = <int?>[];
        final keepalive = BackgroundTransferKeepalive(
          beginLease: ({reason}) async {
            beginCalls++;
            return 4200 + beginCalls;
          },
          endLease: (handleId) async {
            endCalls++;
            endedHandles.add(handleId);
          },
        );

        final ctrl = ExplorerTransferController(keepalive: keepalive);
        addTearDown(ctrl.dispose);
        bool aborted = false;
        ctrl.registerCancel(() => aborted = true);

        final token = ctrl.acquireTransferKeepalive(
          reason: 'cellular_folder_sync',
        );
        await keepalive.debugPendingTransitions;
        expect(beginCalls, equals(1));
        expect(keepalive.isNativeLeaseActive, isTrue);

        // Simulate TransferForegroundService.onTimeout (Android 15+ 6h/24h
        // dataSync quota) -> MainActivity invokeMethod(
        // "onBackgroundTransferExpiring", null) on com.s3nomi.app/storage.
        final encoded = const StandardMethodCodec().encodeMethodCall(
          const MethodCall('onBackgroundTransferExpiring'),
        );
        await tester.runAsync(
          () => TestDefaultBinaryMessengerBinding
              .instance
              .defaultBinaryMessenger
              .handlePlatformMessage(
                AndroidSafBridge.channel.name,
                encoded,
                (_) {},
              ),
        );
        await tester.runAsync(() => Future<void>.delayed(Duration.zero));

        expect(aborted, isTrue);
        expect(keepalive.isNativeLeaseActive, isFalse);
        expect(endCalls, equals(1));
        expect(endedHandles, equals(<int?>[4201]));

        // The transfer's finally block releases the lease; because the
        // expiration handler already dropped the stale native handle, the
        // release must not double-end or re-promote the dead service.
        ctrl.releaseTransferKeepalive(token);
        await keepalive.debugPendingTransitions;
        expect(endCalls, equals(1));
        expect(keepalive.hasActiveLeases, isFalse);
        expect(keepalive.isNativeLeaseActive, isFalse);
        debugDefaultTargetPlatformOverride = null;
      },
    );
  });
}
