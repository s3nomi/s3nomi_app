import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:desktop_drop/desktop_drop.dart';
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/utils/multipart_housekeeping.dart';
import 'package:s3nomi_app/src/utils/theme_colors.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_breadcrumbs.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_catalog_controller.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_drop_handler.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_focus_registry.dart';
import 'package:s3nomi_app/src/views/explorer/explorer_item_tiles_and_menus.dart';
import 'package:s3nomi_app/src/views/settings/quota_card.dart';
import 'package:s3nomi_app/src/widgets/adaptive/adaptive_context.dart';

import 'test_helpers/async_pump.dart';
import 'test_helpers/mock_s3_server.dart';
import 'test_helpers/test_rust_lib.dart';

class _InMemoryDropItem extends DropItemFile {
  final Uint8List _raw;

  _InMemoryDropItem(String path, String name, this._raw)
    : super.fromData(_raw, name: name, path: path);

  @override
  Future<int> length() async => _raw.length;

  @override
  Stream<Uint8List> openRead([int? start, int? end]) {
    final s = start ?? 0;
    final e = end ?? _raw.length;
    return Stream<Uint8List>.value(Uint8List.sublistView(_raw, s, e));
  }

  @override
  Future<Uint8List> readAsBytes() async => Uint8List.fromList(_raw);
}

class _MacPromiseDropItem extends DropItemFile {
  final Uint8List? _bookmark;

  @override
  Uint8List? get extraAppleBookmark => _bookmark;

  _MacPromiseDropItem(String path, String name, {Uint8List? extraAppleBookmark})
    : _bookmark = extraAppleBookmark,
      super.fromData(
        Uint8List.fromList(const [1, 2, 3]),
        name: name,
        path: path,
        fromPromise: true,
      );
}

class _SharedBufferDropItem extends DropItemFile {
  final Uint8List sharedBuffer;

  _SharedBufferDropItem(String path, String name, this.sharedBuffer)
    : super.fromData(sharedBuffer, name: name, path: path);

  @override
  Future<Uint8List> readAsBytes() async => sharedBuffer;
}

Widget _wrapWithL10nAndThemes(
  Widget child, {
  AppDesignSystem system = AppDesignSystem.material,
  Brightness brightness = Brightness.light,
  double textScale = 1.0,
  Locale locale = const Locale('en'),
}) {
  final preset = getPresetDetails(preset: AppColorPreset.oceanBlue);
  final matTheme = ThemeColors.buildMaterialTheme(preset, brightness);
  final cupTheme = ThemeColors.buildCupertinoTheme(preset, brightness);
  final fluTheme = ThemeColors.buildFluentTheme(preset, brightness);

  return MaterialApp(
    theme: matTheme,
    locale: locale,
    localizationsDelegates: const [
      ...s3nomiLocalizationsDelegates,
      fluent.FluentLocalizations.delegate,
    ],
    supportedLocales: AppLocalizations.supportedLocales,
    builder: (context, appChild) {
      return MediaQuery(
        data: MediaQuery.of(context)
            .copyWith(textScaler: TextScaler.linear(textScale)),
        child: cupertino.CupertinoTheme(
          data: cupTheme,
          child: fluent.FluentTheme(
            data: fluTheme,
            child: AdaptiveShellScope(designSystem: system, child: appChild!),
          ),
        ),
      );
    },
    home: Scaffold(body: child),
  );
}

Future<void> _waitUntilPollCondition(
  bool Function() predicate, {
  Duration timeout = const Duration(seconds: 5),
  Duration step = const Duration(milliseconds: 5),
  String? reason,
}) async {
  final deadline = Stopwatch()..start();
  while (!predicate()) {
    if (deadline.elapsed >= timeout) {
      fail(
        reason ??
            'Timed out after ${timeout.inMilliseconds}ms waiting for poll condition.',
      );
    }
    await Future<void>.delayed(step);
  }
}

Future<void> _waitForActivePollTicks(
  ExplorerCatalogController controller, {
  required int startTicks,
  int minAdditionalTicks = 3,
  Duration timeout = const Duration(seconds: 5),
  bool Function()? extraCondition,
  String? reason,
}) => _waitUntilPollCondition(
  () =>
      controller.debugDatamapPollTickCount >= startTicks + minAdditionalTicks &&
      !controller.datamapPollInProgress &&
      (extraCondition?.call() ?? true),
  timeout: timeout,
  reason: reason,
);

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('ExplorerFocusRegistry Focus Node Caching & Lifecycle', () {
    testWidgets(
      'caches nodes per (slot, id), tracks row focus transitions, prunes stale nodes post-frame, and avoids double-dispose',
      (tester) async {
        final registry = ExplorerFocusRegistry();

        final folderScope = registry.nodeFor(
          ExplorerFocusSlot.folderScope,
          'docs/',
        );
        final folderTile = registry.nodeFor(
          ExplorerFocusSlot.folderTile,
          'docs/',
        );
        final folderOptions = registry.nodeFor(
          ExplorerFocusSlot.folderOptions,
          'docs/',
        );
        final objectScope = registry.nodeFor(
          ExplorerFocusSlot.objectScope,
          'a.txt',
        );
        final objectTile = registry.nodeFor(
          ExplorerFocusSlot.objectTile,
          'a.txt',
        );
        final objectOptions = registry.nodeFor(
          ExplorerFocusSlot.objectOptions,
          'a.txt',
        );

        expect(
          identical(
            folderTile,
            registry.nodeFor(ExplorerFocusSlot.folderTile, 'docs/'),
          ),
          isTrue,
        );
        expect(folderScope.skipTraversal, isTrue);
        expect(folderTile.skipTraversal, isFalse);
        expect(objectScope.skipTraversal, isTrue);
        expect(objectOptions.skipTraversal, isFalse);
        expect(registry.cachedNodeCount, equals(6));

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Column(
                children: [
                  Focus(
                    focusNode: folderScope,
                    child: Row(
                      children: [
                        Focus(
                          focusNode: folderTile,
                          child: const SizedBox(width: 20, height: 20),
                        ),
                        Focus(
                          focusNode: folderOptions,
                          child: const SizedBox(width: 20, height: 20),
                        ),
                      ],
                    ),
                  ),
                  Focus(
                    focusNode: objectScope,
                    child: Row(
                      children: [
                        Focus(
                          focusNode: objectTile,
                          child: const SizedBox(width: 20, height: 20),
                        ),
                        Focus(
                          focusNode: objectOptions,
                          child: const SizedBox(width: 20, height: 20),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
        );

        folderTile.requestFocus();
        await tester.pump();
        expect(registry.doesFolderRowHaveFocus('docs/'), isTrue);
        expect(registry.resolveFocusedFolderPrefix(), equals('docs/'));
        expect(registry.resolveFocusedObjectKey(), isNull);

        // Moving focus from folderTile -> folderOptions keeps 'docs/' row focused
        folderOptions.requestFocus();
        await tester.pump();
        expect(registry.doesFolderRowHaveFocus('docs/'), isTrue);
        expect(registry.focusedFolderPrefix, equals('docs/'));

        // Moving focus to objectTile switches focused target to 'a.txt'
        objectTile.requestFocus();
        await tester.pump();
        expect(registry.doesFolderRowHaveFocus('docs/'), isFalse);
        expect(registry.focusedFolderPrefix, isNull);
        expect(registry.doesObjectRowHaveFocus('a.txt'), isTrue);
        expect(registry.resolveFocusedObjectKey(), equals('a.txt'));

        // Unmount 'docs/' nodes and prune stale nodes
        registry.lastTriggerFocusNode = folderOptions;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Focus(
                focusNode: objectScope,
                child: Row(
                  children: [
                    Focus(
                      focusNode: objectTile,
                      child: const SizedBox(width: 20, height: 20),
                    ),
                    Focus(
                      focusNode: objectOptions,
                      child: const SizedBox(width: 20, height: 20),
                    ),
                  ],
                ),
              ),
            ),
          ),
        );

        registry.pruneStaleNodes(const <String>{}, const <String>{'a.txt'});
        expect(registry.cachedNodeCount, equals(3));
        expect(registry.lastTriggerFocusNode, isNull);
        expect(registry.pendingDeferredDisposeCount, equals(3));

        // Pumping the frame executes the post-frame deferred disposal cleanly
        await tester.pump();
        expect(registry.pendingDeferredDisposeCount, equals(0));

        // Now prune 'a.txt' AND call dispose() BEFORE pumping a frame: must not double-dispose!
        await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
        registry.pruneStaleNodes(const <String>{}, const <String>{});
        expect(registry.pendingDeferredDisposeCount, equals(3));
        registry.dispose();
        expect(registry.isDisposed, isTrue);
        await tester.pump();
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'restores primaryFocus onto the target object options node when explorer transitions from inactive to active',
      (tester) async {
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);
        await tester.runAsync(() => session.addBucket(name: 'focus-vault'));
        session.addObject(
          item: ObjectMetadata(
            key: 'alpha.txt',
            sizeBytes: BigInt.from(128),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128),
          ),
        );

        ExplorerFocusRegistry.recordPendingObjectRestore(
          session,
          'alpha.txt',
          bucket: 'focus-vault',
        );
        expect(ExplorerFocusRegistry.hasPendingObjectRestore(session), isTrue);

        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            StorageExplorerView(
              session: session,
              isActive: false,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        // Inactive view must preserve pending restore entry and exclude focus
        expect(ExplorerFocusRegistry.hasPendingObjectRestore(session), isTrue);
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          isNot(equals('btn_object_options_alpha.txt')),
        );

        // Add a brand-new object while inactive and record it as pending restore target:
        // didUpdateWidget(becameActive) must refresh & build BEFORE restoring focus!
        session.addObject(
          item: ObjectMetadata(
            key: 'added_while_inactive.txt',
            sizeBytes: BigInt.from(64),
            lastModifiedEpochMs: 1700000000001,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(64),
          ),
        );
        ExplorerFocusRegistry.recordPendingObjectRestore(
          session,
          'added_while_inactive.txt',
          bucket: 'focus-vault',
        );

        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            StorageExplorerView(
              session: session,
              isActive: true,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(ExplorerFocusRegistry.hasPendingObjectRestore(session), isFalse);
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          equals('btn_object_options_added_while_inactive.txt'),
        );

        // Simultaneous `isActive: false -> true` + bucket switch (`focus-vault -> other-vault`)
        // must NOT misroute `focus-vault`'s pending key onto a colliding key in `other-vault`!
        await tester.runAsync(() => session.addBucket(name: 'other-vault'));
        session.addObject(
          bucket: 'other-vault',
          item: ObjectMetadata(
            key: 'added_while_inactive.txt',
            sizeBytes: BigInt.from(64),
            lastModifiedEpochMs: 1700000000002,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(64),
          ),
        );
        session.selectBucket(name: 'focus-vault');
        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            StorageExplorerView(
              session: session,
              selectedBucket: 'focus-vault',
              isActive: false,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        ExplorerFocusRegistry.recordPendingObjectRestore(
          session,
          'added_while_inactive.txt',
          bucket: 'focus-vault',
        );
        session.selectBucket(name: 'other-vault');
        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            StorageExplorerView(
              session: session,
              selectedBucket: 'other-vault',
              isActive: true,
              onInspectDurability: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(ExplorerFocusRegistry.hasPendingObjectRestore(session), isFalse);
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          equals('storage_explorer'),
        );
      },
    );

    testWidgets(
      'bounds cached row FocusNodes via LRU eviction without evicting attached, focused, trigger, or pending-restore rows',
      (tester) async {
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        // 1. Verify small custom bound (maxCachedRows: 3) evicts oldest unattached rows via post-frame queue
        final bounded = ExplorerFocusRegistry(maxCachedRows: 3);
        addTearDown(bounded.dispose);

        final attachedScope = bounded.nodeFor(
          ExplorerFocusSlot.objectScope,
          'attached.txt',
        );
        final attachedTile = bounded.nodeFor(
          ExplorerFocusSlot.objectTile,
          'attached.txt',
        );
        final attachedOptions = bounded.nodeFor(
          ExplorerFocusSlot.objectOptions,
          'attached.txt',
        );
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: Focus(
                focusNode: attachedScope,
                child: Row(
                  children: [
                    Focus(
                      focusNode: attachedTile,
                      child: const SizedBox(width: 10, height: 10),
                    ),
                    Focus(
                      focusNode: attachedOptions,
                      child: const SizedBox(width: 10, height: 10),
                    ),
                  ],
                ),
              ),
            ),
          ),
        );
        await tester.pump();
        expect(attachedTile.context, isNotNull);

        final focusedTile = bounded.nodeFor(
          ExplorerFocusSlot.objectTile,
          'focused.txt',
        );
        bounded.markObjectFocused('focused.txt');
        final triggerOptions = bounded.nodeFor(
          ExplorerFocusSlot.objectOptions,
          'trigger.txt',
        );
        bounded.lastTriggerFocusNode = triggerOptions;
        ExplorerFocusRegistry.recordPendingObjectRestore(
          session,
          'pending.txt',
        );
        bounded.nodeFor(ExplorerFocusSlot.objectTile, 'pending.txt');
        expect(focusedTile.context, isNull);

        // Insert unattached, unprotected rows; oldest unattached rows must evict while all 4 protected rows stay intact
        bounded.nodeFor(ExplorerFocusSlot.objectTile, 'evict_1.txt');
        bounded.nodeFor(ExplorerFocusSlot.objectOptions, 'evict_1.txt');
        bounded.nodeFor(ExplorerFocusSlot.objectTile, 'evict_2.txt');
        bounded.nodeFor(ExplorerFocusSlot.objectTile, 'keep_mru.txt');

        expect(
          bounded.peekNode(ExplorerFocusSlot.objectTile, 'evict_1.txt'),
          isNull,
        );
        expect(
          bounded.peekNode(ExplorerFocusSlot.objectOptions, 'evict_1.txt'),
          isNull,
        );
        expect(
          bounded.peekNode(ExplorerFocusSlot.objectTile, 'evict_2.txt'),
          isNull,
        );
        expect(
          bounded.peekNode(ExplorerFocusSlot.objectTile, 'keep_mru.txt'),
          isNotNull,
        );

        expect(
          bounded.peekNode(ExplorerFocusSlot.objectTile, 'attached.txt'),
          isNotNull,
        );
        expect(
          bounded.peekNode(ExplorerFocusSlot.objectTile, 'focused.txt'),
          isNotNull,
        );
        expect(bounded.resolveFocusedObjectKey(), equals('focused.txt'));
        expect(
          bounded.peekNode(ExplorerFocusSlot.objectOptions, 'trigger.txt'),
          same(triggerOptions),
        );
        expect(
          bounded.peekNode(ExplorerFocusSlot.objectTile, 'pending.txt'),
          isNotNull,
        );
        expect(bounded.pendingDeferredDisposeCount, greaterThan(0));

        await tester.pump();
        expect(bounded.pendingDeferredDisposeCount, equals(0));
        expect(
          ExplorerFocusRegistry.takePendingObjectRestore(session),
          equals('pending.txt'),
        );

        // 2. Verify default cap (512 rows = 1,536 nodes) bounds scrolling through 600 unattached rows
        final defaultRegistry = ExplorerFocusRegistry();
        addTearDown(defaultRegistry.dispose);
        for (int i = 0; i < 600; i++) {
          final key = 'scroll_row_$i.bin';
          defaultRegistry.nodeFor(ExplorerFocusSlot.objectScope, key);
          defaultRegistry.nodeFor(ExplorerFocusSlot.objectTile, key);
          defaultRegistry.nodeFor(ExplorerFocusSlot.objectOptions, key);
        }
        expect(
          defaultRegistry.cachedRowCount,
          equals(ExplorerFocusRegistry.defaultMaxCachedRows),
        );
        expect(
          defaultRegistry.cachedNodeCount,
          equals(ExplorerFocusRegistry.defaultMaxCachedRows * 3),
        );
        expect(
          defaultRegistry.peekNode(
            ExplorerFocusSlot.objectTile,
            'scroll_row_0.bin',
          ),
          isNull,
        );
        expect(
          defaultRegistry.peekNode(
            ExplorerFocusSlot.objectTile,
            'scroll_row_599.bin',
          ),
          isNotNull,
        );
        await tester.pump();
        expect(defaultRegistry.pendingDeferredDisposeCount, equals(0));
        expect(tester.takeException(), isNull);
      },
    );
  });

  group('ExplorerCatalogController Prefix Navigation, Pagination & Session Reset', () {
    test('pure prefix helpers, navigation, fast-mode sync, paginated loadStateFromRust, gatewaySyncError, datamap polling, and cross-bucket/cross-session reset lifecycles', () async {
      expect(
        ExplorerCatalogController.isDirectChildFolder('docs/', ''),
        isTrue,
      );
      expect(
        ExplorerCatalogController.isDirectChildFolder('docs/sub/', ''),
        isFalse,
      );
      expect(
        ExplorerCatalogController.isDirectChildFolder('docs/sub/', 'docs/'),
        isTrue,
      );
      expect(
        ExplorerCatalogController.isDirectChildFile('readme.md', ''),
        isTrue,
      );
      expect(
        ExplorerCatalogController.isDirectChildFile('docs/readme.md', ''),
        isFalse,
      );
      expect(
        ExplorerCatalogController.isDirectChildFile('docs/readme.md', 'docs/'),
        isTrue,
      );
      expect(
        ExplorerCatalogController.parentPrefixOf('a/b/c/'),
        equals('a/b/'),
      );
      expect(ExplorerCatalogController.parentPrefixOf('a/'), equals(''));
      expect(ExplorerCatalogController.parentPrefixOf(''), equals(''));

      final cfg = mockServer.config(bucket: 'catalog-unit-bucket');
      final session = S3NomiSession(config: cfg);
      final remoteWriter = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
        if (!remoteWriter.isDisposed) remoteWriter.dispose();
      });
      await session.addBucket(name: 'catalog-unit-bucket');
      await session.addBucket(name: 'second-unit-bucket');
      session.selectBucket(name: 'catalog-unit-bucket');
      await session.createFolder(folderPath: 'team/reports/');

      var bucketsChangedCalls = 0;
      var prunedListingCalls = 0;
      final controller = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: 'catalog-unit-bucket',
        onBucketsChanged: () => bucketsChangedCalls++,
        onListingUpdated: (_, _) => prunedListingCalls++,
      );
      addTearDown(controller.dispose);

      expect(controller.selectedBucket, equals('catalog-unit-bucket'));
      expect(controller.subfolders, equals(['team/']));
      expect(bucketsChangedCalls, equals(1));
      expect(prunedListingCalls, greaterThanOrEqualTo(1));

      // Upload an object via remoteWriter (not yet in local `session`), then run `loadStateFromRust`
      await remoteWriter.uploadObject(
        key: 'remote_synced.txt',
        rawBytes: utf8.encode('Gateway synced payload'),
      );
      expect(
        controller.files.any((f) => f.key == 'remote_synced.txt'),
        isFalse,
      );
      await controller.loadStateFromRust(syncGateway: true);
      expect(controller.hasCompletedInitialSync, isTrue);
      expect(controller.gatewaySyncError, isNull);
      expect(controller.files.any((f) => f.key == 'remote_synced.txt'), isTrue);

      controller.navigateToPrefix('team/');
      expect(controller.currentPrefix, equals('team/'));
      expect(controller.subfolders, equals(['team/reports/']));

      expect(controller.navigateUp(), equals(''));
      expect(controller.currentPrefix, equals(''));
      expect(controller.navigateUp(), isNull);

      controller.setFastMode(false);
      expect(controller.fastMode, isFalse);
      expect(session.isFastMode(), isFalse);

      // Seed remote committed datamap for locally spooled item and test pollDatamapsFromGateway
      mockServer.seedObject(
        session,
        ObjectMetadata(
          key: 'spooled_doc.bin',
          sizeBytes: BigInt.from(256),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'autonomi://{"chunks":["confirmed_99"]}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(256),
        ),
        addToSession: false,
      );
      session.addObject(
        item: ObjectMetadata(
          key: 'spooled_doc.bin',
          sizeBytes: BigInt.from(256),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(256),
        ),
      );

      int? confirmedCount;
      final updated = await controller.pollDatamapsFromGateway(
        onDatamapsConfirmed: (c) => confirmedCount = c,
      );
      expect(updated, equals(1));
      expect(confirmedCount, equals(1));
      expect(
        controller.files.singleWhere((f) => f.key == 'spooled_doc.bin').dataMap,
        equals('autonomi://{"chunks":["confirmed_99"]}'),
      );

      // Resetting for empty `second-unit-bucket` MUST immediately clear stale subfolders/files
      // before any async gateway sync runs (preventing cross-bucket chimera state)
      final oldGen = controller.bucketSwitchGeneration;
      var abortCalled = false;
      controller.navigateToPrefix('team/');
      controller.resetForSessionOrBucketChange(
        previousSession: session,
        newSession: session,
        explicitSelectedBucket: 'second-unit-bucket',
        nextBucket: 'second-unit-bucket',
        onAbortViewTransfers: () => abortCalled = true,
      );
      expect(abortCalled, isTrue);
      expect(controller.bucketSwitchGeneration, equals(oldGen + 1));
      expect(
        controller.isSameBucketGeneration('catalog-unit-bucket', oldGen),
        isFalse,
      );
      expect(controller.selectedBucket, equals('second-unit-bucket'));
      expect(controller.currentPrefix, isEmpty);
      expect(controller.subfolders, isEmpty);
      expect(controller.files, isEmpty);
      // Same-session bucket switch (`['catalog-unit-bucket', 'second-unit-bucket']` unchanged)
      // must NOT fire spurious `onBucketsChanged` callbacks!
      expect(bucketsChangedCalls, equals(1));

      // Swap to a session pointing at an closed/unreachable local port to test gatewaySyncError + dismiss
      final deadServer = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final deadPort = deadServer.port;
      await deadServer.close();
      final deadSession = S3NomiSession(
        config: ConnectionConfig(
          endpoint: 'http://127.0.0.1:$deadPort',
          tenant: 'err-tenant',
          bucket: 'err-bucket',
          accessKey: 'AKIA_ERR',
          secretKey: 'SECRET_ERR',
          passphrase: 'UnitVaultPassphrase!2026',
        ),
      );
      addTearDown(() {
        if (!deadSession.isDisposed) deadSession.dispose();
      });
      deadSession.setFastMode(enabled: false);

      controller.resetForSessionOrBucketChange(
        previousSession: session,
        newSession: deadSession,
        explicitSelectedBucket: 'err-bucket',
        nextBucket: 'err-bucket',
      );
      expect(identical(controller.session, deadSession), isTrue);
      expect(controller.buckets, equals(['err-bucket']));
      expect(controller.fastMode, isFalse);
      // Switching from `['catalog-unit-bucket', 'second-unit-bucket']` -> `['err-bucket']` fires `onBucketsChanged`
      expect(bucketsChangedCalls, equals(2));

      String? reportedErr;
      bool? reportedChanged;
      await controller.loadStateFromRust(
        syncGateway: true,
        showSyncErrorSnackBar: true,
        onSyncError: (err, {required changed, required showSnackBar}) {
          reportedErr = err;
          reportedChanged = changed;
        },
      );
      expect(controller.gatewaySyncError, isNotNull);
      expect(reportedErr, equals(controller.gatewaySyncError));
      expect(reportedChanged, isTrue);

      controller.dismissGatewaySyncError();
      expect(controller.gatewaySyncError, isNull);

      // Swapping from 1-bucket `deadSession` -> 0-bucket live `emptyLiveSession` MUST fire `onBucketsChanged`!
      final emptyLiveSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      addTearDown(() {
        if (!emptyLiveSession.isDisposed) emptyLiveSession.dispose();
      });
      controller.resetForSessionOrBucketChange(
        previousSession: deadSession,
        newSession: emptyLiveSession,
        explicitSelectedBucket: null,
        nextBucket: '',
      );
      expect(controller.buckets, isEmpty);
      expect(bucketsChangedCalls, equals(3));

      // Swapping from 0-bucket `emptyLiveSession` -> already-disposed session keeps `buckets` empty (no spurious increment)
      final disposedSession = S3NomiSession(
        config: ConnectionConfig.defaultConfig(),
      );
      disposedSession.dispose();
      controller.resetForSessionOrBucketChange(
        previousSession: emptyLiveSession,
        newSession: disposedSession,
        explicitSelectedBucket: null,
        nextBucket: '',
      );
      expect(controller.buckets, isEmpty);
      expect(controller.subfolders, isEmpty);
      expect(controller.files, isEmpty);
      expect(controller.fastMode, isTrue);
      expect(bucketsChangedCalls, equals(3));
    });

    test('ExplorerCatalogController guards overlapping datamap polling ticks and isolates poll generation across bucket switches', () async {
      final cfg = mockServer.config(bucket: 'poll-guard-bucket');
      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: 'poll-guard-bucket');
      await session.addBucket(name: 'other-poll-bucket');
      session.selectBucket(name: 'poll-guard-bucket');
      await session.warmVaultKey();

      session.addObject(
        item: ObjectMetadata(
          key: 'slow_spooled.bin',
          sizeBytes: BigInt.from(256),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(256),
        ),
      );

      final slowWireKey = session.encodeWireObjectKey(
        key: 'slow_spooled.bin',
        bucket: 'poll-guard-bucket',
      );
      mockServer.clearFaultRules();
      mockServer.addFaultRule(
        S3MockFaultRule(
          method: 'GET',
          exactPath: '/_s3nomi/manifest/poll-guard-bucket',
          statusCode: 200,
          contentType: 'application/json',
          delayMs: 260,
          rawBody: jsonEncode([
            <String, Object?>{
              'key': slowWireKey,
              'size': 256,
              'etag': '"etag-slow"',
              'datamap': 'autonomi://{"chunks":["slow_confirmed_1"]}',
              'datamap_json': <String, Object?>{
                'chunks': List<String>.filled(32, 'deadbeef'),
              },
              'batch_offset': 0,
              'file_length': 256,
              'is_latest': true,
            },
          ]),
        ),
      );
      addTearDown(mockServer.clearFaultRules);
      mockServer.clearRecordedRequests();

      final controller = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: 'poll-guard-bucket',
      );
      addTearDown(controller.dispose);

      var confirmedTotal = 0;
      var pollingActive = true;
      controller.startDatamapPolling(
        interval: const Duration(milliseconds: 25),
        isViewActive: () => pollingActive,
        onDatamapsConfirmed: (c) => confirmedTotal += c,
      );

      // Wait long enough (~130ms) for 4-5 periodic 25ms ticks to fire while the
      // 260ms manifest HTTP response is still in flight.
      await Future<void>.delayed(const Duration(milliseconds: 130));
      expect(controller.datamapPollInProgress, isTrue);

      // An explicit overlapping poll invocation must also short-circuit cleanly.
      final skippedOverlap = await controller.pollDatamapsFromGateway();
      expect(skippedOverlap, equals(0));

      final midFlightManifestRequests = (await mockServer.getRecordedRequests())
          .where((r) => r.path == '/_s3nomi/manifest/poll-guard-bucket')
          .toList();
      expect(
        midFlightManifestRequests.length,
        equals(1),
        reason: 'Overlapping timer ticks must not dispatch concurrent fetchPendingDatamaps calls while a poll is in flight',
      );

      // Stop further ticks and let the in-flight 260ms poll finish.
      pollingActive = false;
      await _waitUntilPollCondition(
        () => !controller.datamapPollInProgress,
        reason: 'In-flight datamap poll should finish after polling stops',
      );
      expect(controller.datamapPollInProgress, isFalse);
      expect(confirmedTotal, equals(1));
      expect(
        controller.files
            .singleWhere((f) => f.key == 'slow_spooled.bin')
            .dataMap,
        equals('autonomi://{"chunks":["slow_confirmed_1"]}'),
      );

      // Verify bucket switch mid-poll resets `datamapPollInProgress` immediately and
      // prevents the aborted poll's `finally` from clobbering a new bucket's in-flight poll.
      session.addObject(
        item: ObjectMetadata(
          key: 'switch_spooled.bin',
          sizeBytes: BigInt.from(128),
          lastModifiedEpochMs: 1700000001000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(128),
        ),
      );
      session.addObject(
        bucket: 'other-poll-bucket',
        item: ObjectMetadata(
          key: 'other_spooled.bin',
          sizeBytes: BigInt.from(128),
          lastModifiedEpochMs: 1700000002000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(128),
        ),
      );
      mockServer.addFaultRule(
        S3MockFaultRule(
          method: 'GET',
          exactPath: '/_s3nomi/manifest/other-poll-bucket',
          statusCode: 200,
          contentType: 'application/json',
          delayMs: 320,
          rawBody: '[]',
        ),
      );

      final staleBucketPoll = controller.pollDatamapsFromGateway();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(controller.datamapPollInProgress, isTrue);

      controller.resetForSessionOrBucketChange(
        previousSession: session,
        newSession: session,
        explicitSelectedBucket: 'other-poll-bucket',
        nextBucket: 'other-poll-bucket',
      );
      expect(controller.datamapPollInProgress, isFalse);

      final freshBucketPoll = controller.pollDatamapsFromGateway();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(controller.datamapPollInProgress, isTrue);

      expect(await staleBucketPoll, equals(0));
      // Stale poll #1 completed, while poll #2 (`other-poll-bucket`, 320ms) is still running:
      expect(
        controller.datamapPollInProgress,
        isTrue,
        reason: 'Aborted prior-generation poll finally block must not clear datamapPollInProgress of a newer poll',
      );

      await freshBucketPoll;
      expect(controller.datamapPollInProgress, isFalse);
    });

    test('throttles mid-stream refreshFromSession in loadStateFromRust and hoists existingKeys in multi-page syncRemotePrefixIntoSession', () async {
      final cfg = mockServer.config(bucket: 'throttle-sync-bucket');
      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
        mockServer.setListPageSize(null);
      });
      await session.addBucket(name: 'throttle-sync-bucket');

      // Seed 25 remote objects and paginate at 2 items/page -> 13 streamed pages
      for (int i = 0; i < 25; i++) {
        final key = i < 7
            ? 'deep/sub/file_${i.toString().padLeft(2, '0')}.bin'
            : 'other/file_${i.toString().padLeft(2, '0')}.bin';
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: key,
            sizeBytes: BigInt.from(128 + i),
            lastModifiedEpochMs: 1700000000000 + i,
            dataMap: 'autonomi://{"c":$i}',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(128 + i),
          ),
          addToSession: false,
        );
      }
      mockServer.setListPageSize(2);

      // Clock advances 0ms for pages 1..5, then +250ms once mid-stream, then 0ms for remaining pages:
      // Expect initial refresh + page 1 immediate + 1 mid-stream throttled tick + finally flush + post-sync flush
      final startTime = DateTime(2026, 1, 1, 0, 0, 0);
      var currentNow = startTime;
      var listingCallbackCount = 0;
      final controller = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: 'throttle-sync-bucket',
        midStreamRefreshInterval: const Duration(milliseconds: 220),
        clock: () => currentNow,
        onListingUpdated: (subfolders, _) {
          listingCallbackCount++;
          // Simulate >= 220ms elapsed right after the first streamed page refreshes
          if (subfolders.isNotEmpty && currentNow == startTime) {
            currentNow = currentNow.add(const Duration(milliseconds: 250));
          }
        },
      );
      addTearDown(controller.dispose);
      listingCallbackCount = 0;

      await controller.loadStateFromRust(syncGateway: true);
      expect(controller.hasCompletedInitialSync, isTrue);
      expect(controller.subfolders, equals(['deep/', 'other/']));
      expect(
        listingCallbackCount,
        lessThanOrEqualTo(5),
        reason:
            '13 streamed pages must throttle mid-stream refreshes instead of refreshing on every page (got $listingCallbackCount)',
      );
      expect(session.listObjects().length, equals(25));

      // Verify multi-page syncRemotePrefixIntoSession with hoisted existingKeys
      final prefixSession = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!prefixSession.isDisposed) prefixSession.dispose();
      });
      await prefixSession.addBucket(name: 'throttle-sync-bucket');
      prefixSession.addObject(
        item: ObjectMetadata(
          key: 'deep/sub/file_00.bin',
          sizeBytes: BigInt.from(128),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'autonomi://{"c":0}',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(128),
        ),
      );
      final prefixController = ExplorerCatalogController(
        session: prefixSession,
        explicitSelectedBucket: 'throttle-sync-bucket',
      );
      addTearDown(prefixController.dispose);

      await prefixController.syncRemotePrefixIntoSession(
        'deep/sub/',
        'throttle-sync-bucket',
      );
      final syncedKeys = prefixSession.listObjects().map((o) => o.key).toSet();
      expect(syncedKeys.length, equals(7));
      for (int i = 0; i < 7; i++) {
        expect(
          syncedKeys.contains(
            'deep/sub/file_${i.toString().padLeft(2, '0')}.bin',
          ),
          isTrue,
        );
      }
      expect(syncedKeys.any((k) => k.startsWith('other/')), isFalse);

      // Concurrent mid-stream upload/commit of a later-page key must not be downgraded to "spooled"
      final concurrentSession = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!concurrentSession.isDisposed) concurrentSession.dispose();
      });
      await concurrentSession.addBucket(name: 'throttle-sync-bucket');
      final concurrentController = ExplorerCatalogController(
        session: concurrentSession,
        explicitSelectedBucket: 'throttle-sync-bucket',
      );
      addTearDown(concurrentController.dispose);

      var injectedMidStream = false;
      await concurrentController.syncRemotePrefixIntoSession(
        'deep/sub/',
        'throttle-sync-bucket',
        shouldContinue: () {
          if (!injectedMidStream) {
            injectedMidStream = true;
            concurrentSession.addObject(
              item: ObjectMetadata(
                key: 'deep/sub/file_06.bin',
                sizeBytes: BigInt.from(134),
                lastModifiedEpochMs: 1700000000006,
                dataMap: 'autonomi://{"c":"concurrent_commit"}',
                batchOffset: BigInt.zero,
                fileLength: BigInt.from(134),
              ),
            );
          }
          return true;
        },
      );
      expect(injectedMidStream, isTrue);
      final concurrentItem = concurrentSession.listObjects().singleWhere(
        (o) => o.key == 'deep/sub/file_06.bin',
      );
      expect(
        concurrentItem.dataMap,
        equals('autonomi://{"c":"concurrent_commit"}'),
      );
    });
  });

  group('ExplorerDropHandler Desktop & Web Directory Drop Flows', () {
    test('collectWebDroppedDirectory flattens nested directories and records empty folders', () async {
      final fileA = _InMemoryDropItem(
        '/virtual/pkg/main.rs',
        'main.rs',
        Uint8List.fromList(utf8.encode('fn main() {}')),
      );
      final fileB = _InMemoryDropItem(
        '/virtual/pkg/src/lib.rs',
        'lib.rs',
        Uint8List.fromList(utf8.encode('pub fn ok() {}')),
      );
      final emptySub = DropItemDirectory(
        '/virtual/pkg/empty_sub',
        const [],
        name: 'empty_sub',
      );
      final srcDir = DropItemDirectory('/virtual/pkg/src', [
        fileB,
      ], name: 'src');
      final rootDir = DropItemDirectory('/virtual/pkg', [
        fileA,
        srcDir,
        emptySub,
      ], name: 'pkg');

      final collected = await ExplorerDropHandler.collectWebDroppedDirectory(
        rootDir,
      );
      expect(
        collected.files.map((f) => f.relPath).toList(),
        equals(['main.rs', 'src/lib.rs']),
      );
      expect(collected.emptyDirs, equals(['empty_sub/']));
    });

    testWidgets(
      'handleDropDone uploads files/directories with snackbarDropSuccess, aborts mid-batch on bucket switch, ignores inactive views, and zeroizes fallback bytes on error',
      (tester) async {
        final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
        addTearDown(session.dispose);

        var uploadFileKeys = <String>[];
        var uploadDirNames = <String>[];
        var uploadWebDirNames = <String>[];
        var uploadBytesCalls = 0;
        var syncedAfterDropCount = 0;
        var activeBucketSame = true;

        late BuildContext hostContext;
        ExplorerDropHandler buildHandler({
          required bool isWebMode,
          required bool Function(String) dirExists,
          required bool Function(String) fileExists,
        }) {
          return ExplorerDropHandler(
            getSession: () => session,
            isMounted: () => true,
            isSameBucketSession: (_, _) => activeBucketSame,
            uploadDirectoryRecursive:
                (
                  dirPath,
                  baseDirName, {
                  required bucket,
                  required prefix,
                  required syncGatewayOnComplete,
                }) async {
                  uploadDirNames.add('$prefix$baseDirName/');
                  return (uploadedCount: 2, errorCount: 0);
                },
            uploadWebSliceEntriesRecursive:
                ({
                  required picked,
                  required bucket,
                  required prefix,
                  required emitCompletionSnackbars,
                }) async {
                  uploadWebDirNames.add('$prefix${picked.folderName}/');
                  return (uploadedCount: picked.files.length, errorCount: 0);
                },
            uploadFile: (key, path, {required isSync, required bucket}) async {
              uploadFileKeys.add(key);
            },
            uploadBytes: (_, bytes, {required isSync, required bucket}) async {
              uploadBytesCalls++;
              expect(bytes, isNot(everyElement(0)));
              throw StateError('Simulated upload failure');
            },
            refreshLocalState: () {},
            syncGatewayAfterDrop: () async {
              syncedAfterDropCount++;
            },
            directoryExistsSync: dirExists,
            fileExistsSync: fileExists,
            isWeb: isWebMode,
          );
        }

        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            Builder(
              builder: (ctx) {
                hostContext = ctx;
                return const SizedBox.expand();
              },
            ),
          ),
        );

        // 1. Positive local file + directory drop -> snackbarDropSuccess + syncGatewayAfterDrop
        final positiveHandler = buildHandler(
          isWebMode: false,
          dirExists: (p) => p.endsWith('/my_dir'),
          fileExists: (p) => p.endsWith('/notes.txt'),
        );
        await positiveHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              _InMemoryDropItem(
                '/tmp/notes.txt',
                'notes.txt',
                Uint8List.fromList([1, 2, 3]),
              ),
              DropItemDirectory('/tmp/my_dir', const [], name: 'my_dir'),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: 'docs/',
          fastMode: true,
        );
        await tester.pump();
        expect(uploadFileKeys, equals(['docs/notes.txt']));
        expect(uploadDirNames, equals(['docs/my_dir/']));
        expect(syncedAfterDropCount, equals(1));
        expect(find.byKey(AppKeys.snackbarDropSuccess), findsOneWidget);
        ScaffoldMessenger.of(hostContext).clearSnackBars();
        await tester.pump();

        // 2. Positive Web DropItemDirectory path
        final webHandler = buildHandler(
          isWebMode: true,
          dirExists: (_) => false,
          fileExists: (_) => false,
        );
        await webHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              DropItemDirectory('/web/assets', [
                _InMemoryDropItem(
                  '/web/assets/logo.png',
                  'logo.png',
                  Uint8List.fromList([9, 8, 7]),
                ),
              ], name: 'assets'),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );
        await tester.pump();
        expect(uploadWebDirNames, equals(['assets/']));
        expect(syncedAfterDropCount, equals(2));
        expect(find.byKey(AppKeys.snackbarDropSuccess), findsOneWidget);
        ScaffoldMessenger.of(hostContext).clearSnackBars();
        await tester.pump();

        // 3. Mid-drop bucket switch aborts remaining items and suppresses post-drop sync/snackbar
        uploadFileKeys.clear();
        var itemCount = 0;
        final abortingHandler = ExplorerDropHandler(
          getSession: () => session,
          isMounted: () => true,
          isSameBucketSession: (_, _) => activeBucketSame,
          uploadDirectoryRecursive: (
            _,
            _, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (key, _, {required isSync, required bucket}) async {
            uploadFileKeys.add(key);
            if (++itemCount == 1) {
              activeBucketSame = false;
            }
          },
          uploadBytes: (_, _, {required isSync, required bucket}) async {},
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {
            syncedAfterDropCount++;
          },
          directoryExistsSync: (_) => false,
          fileExistsSync: (_) => true,
          isWeb: false,
        );
        await abortingHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              _InMemoryDropItem('/tmp/one.bin', 'one.bin', Uint8List(1)),
              _InMemoryDropItem('/tmp/two.bin', 'two.bin', Uint8List(1)),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );
        await tester.pump();
        expect(uploadFileKeys, equals(['one.bin']));
        expect(syncedAfterDropCount, equals(2));
        expect(find.byKey(AppKeys.snackbarDropSuccess), findsNothing);
        activeBucketSame = true;

        // 4. Inactive view & error zeroization checks
        final secretPlaintext = Uint8List.fromList([0xDE, 0xAD, 0xBE, 0xEF, 7]);
        final droppedSecret = _SharedBufferDropItem(
          '/nonexistent/in_memory_secret.bin',
          'in_memory_secret.bin',
          secretPlaintext,
        );
        final fallbackHandler = buildHandler(
          isWebMode: false,
          dirExists: (_) => false,
          fileExists: (_) => false,
        );

        await fallbackHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [droppedSecret],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: false,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: 'sub/',
          fastMode: true,
        );
        expect(uploadBytesCalls, equals(0));

        await fallbackHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [droppedSecret],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: 'sub/',
          fastMode: true,
        );
        await tester.pump();

        expect(uploadBytesCalls, equals(1));
        expect(secretPlaintext, everyElement(equals(0)));
        expect(find.byKey(AppKeys.snackbarDropError), findsOneWidget);
        ScaffoldMessenger.of(hostContext).clearSnackBars();
        await tester.pump();

        // 5. Web single-file slice streaming (`streamWebSlices` + `shouldAbort`)
        final webStreamedKeys = <String>[];
        bool? capturedAbortBeforeSwitch;
        bool? capturedAbortAfterSwitch;
        final webFileHandler = ExplorerDropHandler(
          getSession: () => session,
          isMounted: () => true,
          isSameBucketSession: (_, _) => activeBucketSame,
          uploadDirectoryRecursive: (
            _,
            _, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (_, _, {required isSync, required bucket}) async {},
          uploadBytes: (_, _, {required isSync, required bucket}) async {},
          streamWebSlices:
              ({
                required session,
                required getLength,
                required openRead,
                required key,
                required isSync,
                required bucket,
                required shouldAbort,
              }) async {
                capturedAbortBeforeSwitch = shouldAbort();
                activeBucketSame = false;
                capturedAbortAfterSwitch = shouldAbort();
                activeBucketSame = true;
                webStreamedKeys.add(key);
                final len = await getLength();
                return ObjectMetadata(
                  key: key,
                  sizeBytes: BigInt.from(len),
                  lastModifiedEpochMs: 1700000000000,
                  dataMap: 'spooled',
                  batchOffset: BigInt.zero,
                  fileLength: BigInt.from(len),
                );
              },
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
          directoryExistsSync: (_) => false,
          fileExistsSync: (_) => false,
          isWeb: true,
        );
        await webFileHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              _InMemoryDropItem(
                '/browser/clip.bin',
                'clip.bin',
                Uint8List.fromList([4, 5, 6, 7]),
              ),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: 'web/',
          fastMode: false,
        );
        await tester.pump();
        expect(webStreamedKeys, equals(['web/clip.bin']));
        expect(capturedAbortBeforeSwitch, isFalse);
        expect(capturedAbortAfterSwitch, isTrue);

        // 6. macOS security-scoped bookmark release + `/Drops/` file-promise scrubbing
        // across normal completion, `!isActive` early return, AND mid-batch abort!
        final startedBookmarks = <List<int>>[];
        final stoppedBookmarks = <List<int>>[];
        final scrubbedPaths = <String>[];
        final deletedDirs = <String>[];
        var macItemIdx = 0;

        DropItemFile makeMacPromiseItem(
          String path,
          String name, {
          Uint8List? bookmark,
        }) {
          return _MacPromiseDropItem(path, name, extraAppleBookmark: bookmark);
        }

        final macHandler = ExplorerDropHandler(
          getSession: () => session,
          isMounted: () => true,
          isSameBucketSession: (_, _) => activeBucketSame,
          uploadDirectoryRecursive: (
            _,
            _, {
            required bucket,
            required prefix,
            required syncGatewayOnComplete,
          }) async => (uploadedCount: 1, errorCount: 0),
          uploadWebSliceEntriesRecursive: ({
            required picked,
            required bucket,
            required prefix,
            required emitCompletionSnackbars,
          }) async => (uploadedCount: 0, errorCount: 0),
          uploadFile: (_, _, {required isSync, required bucket}) async {
            if (++macItemIdx == 1) {
              activeBucketSame = false;
            }
          },
          uploadBytes: (_, _, {required isSync, required bucket}) async {},
          refreshLocalState: () {},
          syncGatewayAfterDrop: () async {},
          directoryExistsSync: (p) => p.endsWith('/promised_dir'),
          fileExistsSync: (p) => !p.endsWith('/promised_dir'),
          listDirectoryFilesSync: (d) => ['$d/inner.txt'],
          scrubTempFileSync: scrubbedPaths.add,
          deleteDirectorySync: deletedDirs.add,
          startAccessingBookmark: (bm) async {
            startedBookmarks.add(bm.toList());
            return true;
          },
          stopAccessingBookmark: (bm) async {
            stoppedBookmarks.add(bm.toList());
          },
          isWeb: false,
          isMacOSOverride: true,
        );

        // 6a. `!isActive` early return still scrubs all promised `/Drops/` files & directories!
        await macHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              makeMacPromiseItem(
                '/var/folders/xx/T/Drops/inactive_a.txt',
                'a.txt',
              ),
              DropItemDirectory(
                '/var/folders/xx/T/Drops/promised_dir',
                const [],
                name: 'promised_dir',
                fromPromise: true,
              ),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: false,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );
        expect(
          scrubbedPaths,
          equals([
            '/var/folders/xx/T/Drops/inactive_a.txt',
            '/var/folders/xx/T/Drops/promised_dir/inner.txt',
          ]),
        );
        expect(deletedDirs, equals(['/var/folders/xx/T/Drops/promised_dir']));

        // 6b. Mid-batch abort after item 1 stops bookmark on item 1 AND scrubs BOTH item 1 and skipped item 2!
        scrubbedPaths.clear();
        deletedDirs.clear();
        activeBucketSame = true;
        macItemIdx = 0;
        await macHandler.handleDropDone(
          context: hostContext,
          detail: DropDoneDetails(
            files: [
              makeMacPromiseItem(
                '/var/folders/xx/T/Drops/first.txt',
                'first.txt',
                bookmark: Uint8List.fromList([0xAA, 0xBB]),
              ),
              makeMacPromiseItem(
                '/var/folders/xx/T/Drops/second_skipped.txt',
                'second_skipped.txt',
                bookmark: Uint8List.fromList([0xCC, 0xDD]),
              ),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
          isActive: true,
          initialBucket: 'vault',
          initialBucketGen: 0,
          initialPrefix: '',
          fastMode: true,
        );
        expect(
          startedBookmarks,
          equals([
            [0xAA, 0xBB],
          ]),
        );
        expect(
          stoppedBookmarks,
          equals([
            [0xAA, 0xBB],
          ]),
        );
        expect(
          scrubbedPaths,
          equals([
            '/var/folders/xx/T/Drops/first.txt',
            '/var/folders/xx/T/Drops/second_skipped.txt',
          ]),
        );
      },
    );
  });

  group('Standalone Explorer Row, Toolbar, and FAB Widgets', () {
    testWidgets(
      'ExplorerFolderRow, ExplorerObjectRow, ExplorerHeaderToolbar, and ExplorerUploadFab meet >= 48x48dp at 1.0x and render with zero overflow at 2.0x across all 6 locales and all 3 shells',
      (tester) async {
        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final fScope = FocusNode();
        final fTile = FocusNode();
        final fOpts = FocusNode();
        final oScope = FocusNode();
        final oTile = FocusNode();
        final oOpts = FocusNode();
        final newFolderNode = FocusNode();
        final fastNode = FocusNode();
        final refreshNode = FocusNode();
        final fabNode = FocusNode();
        addTearDown(() {
          for (final n in [
            fScope,
            fTile,
            fOpts,
            oScope,
            oTile,
            oOpts,
            newFolderNode,
            fastNode,
            refreshNode,
            fabNode,
          ]) {
            n.dispose();
          }
        });

        final sampleObj = ObjectMetadata(
          key: 'docs/architecture_notes.rs',
          sizeBytes: BigInt.from(4096),
          lastModifiedEpochMs: 1700000000000,
          dataMap: 'spooled',
          batchOffset: BigInt.zero,
          fileLength: BigInt.from(4096),
        );

        for (final locale in const [
          Locale('en'),
          Locale('es'),
          Locale('ar'),
          Locale('zh'),
          Locale('ru'),
          Locale('hi'),
        ]) {
          for (final textScale in const [1.0, 2.0]) {
            for (final system in const [
              AppDesignSystem.material,
              AppDesignSystem.cupertino,
              AppDesignSystem.fluent,
            ]) {
              Offset? folderMenuAnchor;
              Offset? fileMenuAnchor;
              var newFolderClicks = 0;
              bool? toggledFastMode;
              var refreshCount = 0;
              var fabClicks = 0;
              var retryBannerClicks = 0;
              var dismissBannerClicks = 0;
              final ctxTag =
                  'locale=${locale.languageCode} scale=$textScale system=$system';

              await tester.pumpWidget(
                _wrapWithL10nAndThemes(
                  system: system,
                  locale: locale,
                  textScale: textScale,
                  SingleChildScrollView(
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          ExplorerHeaderToolbar(
                            selectedBucket: 'vault-bucket',
                            currentPrefix: 'docs/',
                            totalFolderCount: 1,
                            fileCount: 1,
                            availableWidth: 351,
                            fastMode: true,
                            newFolderFocusNode: newFolderNode,
                            fastModeFocusNode: fastNode,
                            refreshButtonFocusNode: refreshNode,
                            onNewFolder: () => newFolderClicks++,
                            onFastModeChanged: (v) => toggledFastMode = v,
                            onRefresh: () => refreshCount++,
                          ),
                          ExplorerGatewaySyncErrorBanner(
                            syncError: 'Connection refused (os error 111)',
                            onRetry: () => retryBannerClicks++,
                            onDismiss: () => dismissBannerClicks++,
                          ),
                          ExplorerFolderRow(
                            index: 0,
                            folder: 'docs/specs/',
                            currentPrefix: 'docs/',
                            scopeFocusNode: fScope,
                            tileFocusNode: fTile,
                            optionsFocusNode: fOpts,
                            onOpenFolder: (_) {},
                            onShowContextMenu: (_, pos, _) =>
                                folderMenuAnchor = pos,
                          ),
                          ExplorerObjectRow(
                            index: 0,
                            item: sampleObj,
                            currentPrefix: 'docs/',
                            scopeFocusNode: oScope,
                            tileFocusNode: oTile,
                            optionsFocusNode: oOpts,
                            onShowContextMenu: (_, pos, _) =>
                                fileMenuAnchor = pos,
                          ),
                          Align(
                            alignment: Alignment.centerRight,
                            child: ExplorerUploadFab(
                              selectedBucket: 'vault-bucket',
                              focusNode: fabNode,
                              onPressed: () => fabClicks++,
                              isCupertino: system == AppDesignSystem.cupertino,
                              isFluent: system == AppDesignSystem.fluent,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              );
              await tester.pumpAndSettle();
              final err = tester.takeException();
              expect(
                err,
                isNull,
                reason:
                    '$ctxTag: ${err is FlutterError ? err.toStringDeep() : err}',
              );

              for (final key in [
                AppKeys.btnNewFolder,
                AppKeys.btnToggleFastMode,
                AppKeys.btnRefreshObjects,
                AppKeys.btnRetryGatewaySync,
                AppKeys.btnDismissGatewaySyncError,
                AppKeys.folderOptions(0),
                AppKeys.fileOptions(0),
                AppKeys.fabUpload,
              ]) {
                final size = tester.getSize(find.byKey(key));
                expect(
                  size.width,
                  greaterThanOrEqualTo(48.0),
                  reason: '$ctxTag $key width',
                );
                expect(
                  size.height,
                  greaterThanOrEqualTo(48.0),
                  reason: '$ctxTag $key height',
                );
              }

              if (locale.languageCode == 'en' && textScale == 1.0) {
                await tester.ensureVisible(
                  find.byKey(AppKeys.btnRetryGatewaySync),
                );
                await tester.tap(find.byKey(AppKeys.btnRetryGatewaySync));
                await tester.pump(const Duration(milliseconds: 200));
                expect(retryBannerClicks, equals(1), reason: ctxTag);

                await tester.ensureVisible(
                  find.byKey(AppKeys.btnDismissGatewaySyncError),
                );
                await tester.tap(
                  find.byKey(AppKeys.btnDismissGatewaySyncError),
                );
                await tester.pump(const Duration(milliseconds: 200));
                expect(dismissBannerClicks, equals(1), reason: ctxTag);
              }

              if (locale.languageCode == 'en' && textScale == 2.0) {
                await tester.ensureVisible(find.byKey(AppKeys.btnNewFolder));
                await tester.tap(find.byKey(AppKeys.btnNewFolder));
                await tester.pump();
                expect(newFolderClicks, equals(1), reason: ctxTag);

                await tester.ensureVisible(
                  find.byKey(AppKeys.btnToggleFastMode),
                );
                await tester.tap(find.byKey(AppKeys.btnToggleFastMode));
                await tester.pump();
                expect(toggledFastMode, isFalse, reason: ctxTag);

                await tester.ensureVisible(
                  find.byKey(AppKeys.btnRefreshObjects),
                );
                await tester.tap(find.byKey(AppKeys.btnRefreshObjects));
                await tester.pump();
                expect(refreshCount, equals(1), reason: ctxTag);

                await tester.ensureVisible(
                  find.byKey(AppKeys.folderOptions(0)),
                );
                await tester.tap(find.byKey(AppKeys.folderOptions(0)));
                await tester.pump();
                expect(folderMenuAnchor, isNotNull, reason: ctxTag);

                await tester.ensureVisible(find.byKey(AppKeys.fileOptions(0)));
                await tester.tap(find.byKey(AppKeys.fileOptions(0)));
                await tester.pump();
                expect(fileMenuAnchor, isNotNull, reason: ctxTag);

                await tester.ensureVisible(find.byKey(AppKeys.fabUpload));
                await tester.tap(find.byKey(AppKeys.fabUpload));
                await tester.pump(const Duration(milliseconds: 200));
                expect(fabClicks, equals(1), reason: ctxTag);
              }
            }
          }
        }

        // Also mount the FULL `StorageExplorerView` at `375 dp` / `2.0x` text scale in BOTH `en`
        // and `es` across all 3 shells with BOTH `bannerGatewaySyncError` ("REINTENTAR" / "RETRY")
        // AND `ExplorerDropHoverBanner` visible simultaneously!
        final deadPort = await tester.runAsync(() async {
          final deadSrv = await ServerSocket.bind(
            InternetAddress.loopbackIPv4,
            0,
          );
          final p = deadSrv.port;
          await deadSrv.close();
          return p;
        });
        final errSession = S3NomiSession(
          config: ConnectionConfig(
            endpoint: 'http://127.0.0.1:$deadPort',
            tenant: 'err-tenant',
            bucket: 'err-vault',
            accessKey: 'AKIA_ERR',
            secretKey: 'SECRET_ERR',
            passphrase: 'UnitVaultPassphrase!2026',
          ),
        );
        addTearDown(errSession.dispose);

        var syncedInitialDeadGateway = false;
        for (final locale in const [Locale('en'), Locale('es')]) {
          for (final system in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            errSession.setDesignSystem(system: system);
            final fullViewTag =
                'fullView locale=${locale.languageCode} system=$system';
            await tester.pumpWidget(
              _wrapWithL10nAndThemes(
                system: system,
                locale: locale,
                textScale: 2.0,
                StorageExplorerView(
                  session: errSession,
                  onInspectDurability: (_) {},
                ),
              ),
            );
            if (!syncedInitialDeadGateway) {
              syncedInitialDeadGateway = true;
              for (
                int attempt = 0;
                attempt < 40 &&
                    find
                        .byKey(AppKeys.bannerGatewaySyncError)
                        .evaluate()
                        .isEmpty;
                attempt++
              ) {
                await tester.runAsync(
                  () => Future<void>.delayed(const Duration(milliseconds: 50)),
                );
                await tester.pump();
              }
            }
            await tester.pumpAndSettle();

            final dropTarget = tester.widget<DropTarget>(
              find.byType(DropTarget),
            );
            dropTarget.onDragEntered!(
              DropEventDetails(
                localPosition: Offset.zero,
                globalPosition: Offset.zero,
              ),
            );
            await tester.pump();

            final fullViewErr = tester.takeException();
            expect(
              fullViewErr,
              isNull,
              reason:
                  '$fullViewTag: ${fullViewErr is FlutterError ? fullViewErr.toStringDeep() : fullViewErr}',
            );
            expect(
              find.byKey(AppKeys.bannerGatewaySyncError),
              findsOneWidget,
              reason: fullViewTag,
            );
            expect(
              find.byType(ExplorerDropHoverBanner),
              findsOneWidget,
              reason: fullViewTag,
            );
            for (final bannerKey in const [
              AppKeys.btnRetryGatewaySync,
              AppKeys.btnDismissGatewaySyncError,
            ]) {
              final btnSize = tester.getSize(find.byKey(bannerKey));
              expect(
                btnSize.width,
                greaterThanOrEqualTo(48.0),
                reason: '$fullViewTag $bannerKey width',
              );
              expect(
                btnSize.height,
                greaterThanOrEqualTo(48.0),
                reason: '$fullViewTag $bannerKey height',
              );
            }
          }
        }

        // Verify dismissing the live sync error banner in `StorageExplorerView` hides it cleanly
        await tester.drag(
          find.byKey(AppKeys.viewBucketExplorer),
          const Offset(0, -260),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnDismissGatewaySyncError));
        await tester.pump(const Duration(milliseconds: 200));
        expect(find.byKey(AppKeys.bannerGatewaySyncError), findsNothing);
      },
    );
  });

  group('ListenableBuilder Transfer Progress Scoping & Keyboard Shortcuts', () {
    testWidgets(
      '80-100ms transfer progress ticks and drag hover toggles repaint ONLY their scoped builders without rebuilding static ExplorerFolderRow, ExplorerObjectRow, ExplorerHeaderToolbar, or ExplorerBreadcrumbBar',
      (tester) async {
        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: '',
            tenant: 'default',
            bucket: 'scoped-progress-bucket',
            accessKey: '',
            secretKey: '',
            passphrase: 'UnitVaultPassphrase!2026',
          ),
        );
        addTearDown(session.dispose);
        await tester.runAsync(() => session.warmVaultKey());
        session.addObjectsBatch(
          items: [
            ObjectMetadata(
              key: 'static_folder/',
              sizeBytes: BigInt.zero,
              lastModifiedEpochMs: 1700000000000,
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.zero,
            ),
            ObjectMetadata(
              key: 'static_file.txt',
              sizeBytes: BigInt.from(512),
              lastModifiedEpochMs: 1700000000000,
              dataMap: 'spooled',
              batchOffset: BigInt.zero,
              fileLength: BigInt.from(512),
            ),
          ],
          bucket: 'scoped-progress-bucket',
        );

        final tempSrc = Directory.systemTemp.createTempSync(
          's3nomi_scoped_progress_',
        );
        addTearDown(() {
          if (tempSrc.existsSync()) {
            tempSrc.deleteSync(recursive: true);
          }
        });
        final uploadDir = Directory('${tempSrc.path}/batch_upload')
          ..createSync();
        for (int i = 0; i < 4; i++) {
          File('${uploadDir.path}/f_$i.txt').writeAsStringSync('payload $i');
        }

        final stepGate = <Completer<void>>[
          for (int i = 0; i < 4; i++) Completer<void>(),
        ];
        final workerReady = Completer<void>();

        Future<bool> controlledRunner({
          required ConnectionConfig config,
          required String bucket,
          required Uint8List? derivedVaultKey,
          required List<String> filePaths,
          required List<String> fileKeys,
          required List<String> emptyFolderKeys,
          required bool isFastMode,
          required int maxUploadWorkers,
          required void Function(void Function() cancel) registerCancel,
          required void Function(void Function() cancel) unregisterCancel,
          required bool Function() shouldAbort,
          required void Function(
            Map<dynamic, dynamic> msg,
            void Function() shutdownAll,
            bool Function() decrementAndCheckDone,
          )
          onMessage,
        }) async {
          derivedVaultKey?.fillRange(0, derivedVaultKey.length, 0);
          if (!workerReady.isCompleted) {
            workerReady.complete();
          }
          for (int i = 0; i < fileKeys.length; i++) {
            await stepGate[i].future;
            if (shouldAbort()) return true;
            onMessage(
              {
                'type': 'starting',
                'key': fileKeys[i],
                'fileName': 'f_$i.txt',
                'fileSize': 64,
              },
              () {},
              () => false,
            );
          }
          onMessage(
            {
              'type': 'batch_success',
              'items': [
                for (int i = 0; i < fileKeys.length; i++)
                  {
                    'key': fileKeys[i],
                    'sizeBytes': 64,
                    'lastModifiedEpochMs': 1700000000100 + i,
                    'dataMap': 'spooled',
                    'batchOffset': 0,
                    'fileLength': 64,
                  },
              ],
            },
            () {},
            () => false,
          );
          onMessage(
            {
              'type': 'done',
              'workerId': 0,
              'uploadedCount': fileKeys.length,
              'totalCount': fileKeys.length,
              'lastError': null,
              'lastErrorCode': null,
              'createdEmptyFolders': 0,
            },
            () {},
            () => true,
          );
          return true;
        }

        var explorerViewBuilds = 0;
        var folderRowBuilds = 0;
        var objectRowBuilds = 0;
        var headerBuilds = 0;
        var breadcrumbBuilds = 0;
        var exactTransferSliverBuilds = 0;

        final prevOnBuild = debugOnRebuildDirtyWidget;
        addTearDown(() {
          debugOnRebuildDirtyWidget = prevOnBuild;
        });

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
                onPickDirectory: () async => uploadDir.path,
                directoryUploadPoolRunner: controlledRunner,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byType(ExplorerFolderRow), findsOneWidget);
        expect(find.byType(ExplorerObjectRow), findsOneWidget);

        final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));

        // Verify drag hover toggles ValueListenableBuilder<bool> banner without rebuilding static rows
        debugOnRebuildDirtyWidget = (Element el, bool builtOnce) {
          final w = el.widget;
          if (w is StorageExplorerView) explorerViewBuilds++;
          if (w is ExplorerFolderRow) folderRowBuilds++;
          if (w is ExplorerObjectRow) objectRowBuilds++;
          if (w is ExplorerHeaderToolbar) headerBuilds++;
          if (w is ExplorerBreadcrumbBar) breadcrumbBuilds++;
        };
        dropTarget.onDragEntered!(
          DropEventDetails(
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
        );
        await tester.pump();
        expect(find.byType(ExplorerDropHoverBanner), findsOneWidget);
        dropTarget.onDragExited!(
          DropEventDetails(
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
        );
        await tester.pump();
        expect(find.byType(ExplorerDropHoverBanner), findsNothing);
        expect(explorerViewBuilds, equals(0));
        expect(folderRowBuilds, equals(0));
        expect(objectRowBuilds, equals(0));
        expect(headerBuilds, equals(0));
        expect(breadcrumbBuilds, equals(0));
        debugOnRebuildDirtyWidget = prevOnBuild;

        // Kick off folder upload directly via DropTarget and advance past 60ms pre-scan delay
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [DropItemDirectory(uploadDir.path, const [])],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
        );
        await tester.pump(const Duration(milliseconds: 100));
        await tester.pump();
        expect(workerReady.isCompleted, isTrue);

        expect(
          find.byKey(AppKeys.uploadingFolderTile('batch_upload/')),
          findsOneWidget,
        );

        // Count dirty rebuilds strictly on exact `ListenableBuilder` (`w.runtimeType == ListenableBuilder`,
        // excluding `AnimatedBuilder` subclasses inside progress spinners) vs static explorer widgets!
        debugOnRebuildDirtyWidget = (Element el, bool builtOnce) {
          final w = el.widget;
          if (w is StorageExplorerView) explorerViewBuilds++;
          if (w is ExplorerFolderRow) folderRowBuilds++;
          if (w is ExplorerObjectRow) objectRowBuilds++;
          if (w is ExplorerHeaderToolbar) headerBuilds++;
          if (w is ExplorerBreadcrumbBar) breadcrumbBuilds++;
          if (w.runtimeType == ListenableBuilder) exactTransferSliverBuilds++;
        };

        for (int i = 0; i < 3; i++) {
          stepGate[i].complete();
          await tester.pump(const Duration(milliseconds: 120));
          expect(find.textContaining('f_$i.txt'), findsWidgets);
        }

        debugOnRebuildDirtyWidget = prevOnBuild;

        // Finish final file so upload completes cleanly
        stepGate[3].complete();
        await tester.pump(const Duration(milliseconds: 200));
        await tester.pump();

        // Positive: exact transfer-sliver ListenableBuilder rebuilt once per progress tick (3 ticks)
        expect(exactTransferSliverBuilds, equals(3));
        // Negative: StorageExplorerView, static rows, header toolbar, and breadcrumbs incurred ZERO rebuilds!
        expect(explorerViewBuilds, equals(0));
        expect(folderRowBuilds, equals(0));
        expect(objectRowBuilds, equals(0));
        expect(headerBuilds, equals(0));
        expect(breadcrumbBuilds, equals(0));
      },
    );

    testWidgets(
      'Backspace, Alt+Up, Delete (file & folder), F5, Ctrl+R, EditableText guard, and context-menu dismiss focus restoration',
      (tester) async {
        final cfg = mockServer.config(bucket: 'shortcut-bucket');
        final session = S3NomiSession(config: cfg);
        final remoteWriter = S3NomiSession(config: cfg);
        addTearDown(() {
          session.dispose();
          remoteWriter.dispose();
        });
        await tester.runAsync(() async {
          await session.createFolder(folderPath: 'alpha/nested/');
        });
        mockServer.seedObject(
          session,
          ObjectMetadata(
            key: 'alpha/target_doc.txt',
            sizeBytes: BigInt.from(256),
            lastModifiedEpochMs: 1700000000000,
            dataMap: 'spooled',
            batchOffset: BigInt.zero,
            fileLength: BigInt.from(256),
          ),
        );

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        // Wait deterministically for the initial Rust FFI gateway sync to finish
        // before uploading remote-only objects via remoteWriter for the F5/Ctrl+R checks.
        final dynamic explorerState = tester.state(
          find.byType(StorageExplorerView),
        );
        for (
          var attempt = 0;
          attempt < 60 &&
              !((explorerState.debugHasCompletedInitialSync as bool) &&
                  !(explorerState.debugSyncInProgress as bool));
          attempt++
        ) {
          await tester.pumpAndSettleAsync();
        }
        expect(explorerState.debugHasCompletedInitialSync, isTrue);
        expect(explorerState.debugSyncInProgress, isFalse);

        // 1. Context-menu dismiss restores focus to options button vs folder tile
        await tester.tap(find.byKey(AppKeys.folderOptions(0)));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.menuItemOpenFolder), findsOneWidget);
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          equals('btn_folder_options_alpha/'),
        );

        await tester.tap(
          find.byKey(AppKeys.folderTile(0)),
          buttons: kSecondaryMouseButton,
        );
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.menuItemOpenFolder), findsOneWidget);
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          equals('tile_folder_alpha/'),
        );

        // 2. Delete shortcut on focused folder row opens confirmDeleteFolderDialog & Cancel restores focus
        await tester.sendKeyEvent(LogicalKeyboardKey.delete);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogConfirmDeleteFolder), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFolder));
        await tester.pumpAndSettle();
        expect(
          FocusManager.instance.primaryFocus?.debugLabel,
          equals('tile_folder_alpha/'),
        );

        // 3. F5 and Ctrl+R refresh remote objects into explorer
        await tester.runAsync(
          () => remoteWriter.uploadObject(
            key: 'f5_synced.txt',
            rawBytes: utf8.encode('f5 content'),
          ),
        );
        expect(find.text('f5_synced.txt'), findsNothing);
        await tester.sendKeyEvent(LogicalKeyboardKey.f5);
        await tester.pumpAndSettleAsync();
        expect(find.text('f5_synced.txt'), findsOneWidget);

        await tester.runAsync(
          () => remoteWriter.uploadObject(
            key: 'ctrl_r_synced.txt',
            rawBytes: utf8.encode('ctrl+r content'),
          ),
        );
        expect(find.text('ctrl_r_synced.txt'), findsNothing);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.keyR);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await tester.pumpAndSettleAsync();
        expect(find.text('ctrl_r_synced.txt'), findsOneWidget);

        // 4. Navigate into alpha/ -> nested/
        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.breadcrumbSegment('alpha')), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.breadcrumbSegment('nested')), findsOneWidget);

        // 5. Open New Folder dialog (focuses EditableText) and press Backspace: must NOT navigate up!
        await tester.tap(find.byKey(AppKeys.btnNewFolder));
        await tester.pumpAndSettle();
        await tester.enterText(find.byKey(AppKeys.inputNewFolderName), 'abc');
        await tester.sendKeyEvent(LogicalKeyboardKey.backspace);
        await tester.pump();
        expect(find.byKey(AppKeys.inputNewFolderName), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelNewFolder));
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.breadcrumbSegment('nested')), findsOneWidget);

        // 6. Press Backspace outside EditableText -> navigates up to alpha/
        await tester.sendKeyEvent(LogicalKeyboardKey.backspace);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.breadcrumbSegment('nested')), findsNothing);
        expect(find.byKey(AppKeys.breadcrumbSegment('alpha')), findsOneWidget);

        // 7. Tap object row to focus it, then press Delete -> opens confirmDeleteFileDialog
        await tester.tap(find.byKey(AppKeys.fileTile(0)));
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.delete);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.dialogConfirmDeleteFile), findsOneWidget);
        await tester.tap(find.byKey(AppKeys.btnCancelDeleteFile));
        await tester.pumpAndSettle();

        // 8. Press Alt+Up -> navigates up to root
        await tester.sendKeyDownEvent(LogicalKeyboardKey.altLeft);
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.altLeft);
        await tester.pumpAndSettleAsync();
        expect(find.byKey(AppKeys.btnNavigateUp), findsNothing);
      },
    );
  });

  group('Long-lived session stale-multipart housekeeping during datamap polling (32.8)', () {
    setUp(() {
      MultipartHousekeepingCoordinator.instance.resetForTesting();
    });

    tearDown(() {
      MultipartHousekeepingCoordinator.instance.resetForTesting();
    });

    test('polling ticks re-sweep the active bucket only once per >= 24h clock window', () async {
      final cfg = mockServer.config(bucket: 'housekeeping-poll-bucket');
      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: 'housekeeping-poll-bucket');
      session.selectBucket(name: 'housekeeping-poll-bucket');

      final sweepCalls = <String>[];
      final coordinator = MultipartHousekeepingCoordinator.instance;
      coordinator.sweepOverride = (target, bucket) async {
        sweepCalls.add(bucket);
      };

      var fakeNow = DateTime.utc(2026, 4, 1, 9);
      // Drive the coordinator's monotonic-ms clock from the test's fake
      // timeline so 24h-window assertions stay deterministic (`32.11`).
      coordinator.clockMsOverride = () => fakeNow.millisecondsSinceEpoch;
      final controller = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: 'housekeeping-poll-bucket',
        clock: () => fakeNow,
      );
      addTearDown(controller.dispose);

      var pollingActive = true;
      controller.startDatamapPolling(
        interval: const Duration(milliseconds: 20),
        isViewActive: () => pollingActive,
      );
      addTearDown(() => pollingActive = false);

      final sweepKey = MultipartHousekeepingCoordinator.sweepKey(
        session,
        'housekeeping-poll-bucket',
      );

      // Several active poll ticks fire, but the coordinator's cooldown admits
      // only the very first sweep for this (endpoint, bucket) key.
      await _waitForActivePollTicks(
        controller,
        startTicks: controller.debugDatamapPollTickCount,
        extraCondition: () => !coordinator.debugIsInFlight(sweepKey),
        reason: 'Expected at least 3 active poll ticks during initial cooldown window',
      );
      expect(
        sweepCalls,
        equals(['housekeeping-poll-bucket']),
        reason: 'Many poll ticks within the cooldown window dispatch exactly one sweep',
      );

      // Long-lived session: clock advances past the 24h window -> the next
      // opportunistic tick re-dispatches the sweep.
      fakeNow = fakeNow.add(const Duration(hours: 24));
      await _waitUntilPollCondition(
        () => sweepCalls.length >= 2 && !coordinator.debugIsInFlight(sweepKey),
        reason: 'Once >= 24h elapsed, polling must re-sweep the active bucket',
      );
      expect(
        sweepCalls.length,
        equals(2),
        reason: 'Once >= 24h elapsed, polling must re-sweep the active bucket',
      );

      // Further ticks stay suppressed until the next window.
      await _waitForActivePollTicks(
        controller,
        startTicks: controller.debugDatamapPollTickCount,
        reason: 'Expected at least 3 active poll ticks inside second cooldown window',
      );
      expect(sweepCalls.length, equals(2));

      // A failing sweep (404/501/offline) must never surface out of the
      // polling tick and must NOT consume the cooldown window (`32.11`):
      // EVERY subsequent tick retries until a sweep succeeds.
      fakeNow = fakeNow.add(const Duration(hours: 24));
      final beforeFailure = sweepCalls.length;
      coordinator.sweepOverride = (target, bucket) async {
        sweepCalls.add(bucket);
        throw Exception('501 NotImplemented');
      };
      await _waitUntilPollCondition(
        () =>
            sweepCalls.length - beforeFailure > 1 &&
            !coordinator.debugIsInFlight(sweepKey),
        reason:
            'Commit-after-await: a failed sweep must retry on EVERY next '
            'tick instead of burning the 24h window',
      );
      expect(
        sweepCalls.length - beforeFailure,
        greaterThan(1),
        reason:
            'Commit-after-await: a failed sweep must retry on EVERY next '
            'tick instead of burning the 24h window',
      );
      // Once a sweep succeeds again, the window re-arms and suppresses.
      final beforeSuccess = sweepCalls.length;
      coordinator.sweepOverride = (target, bucket) async {
        sweepCalls.add(bucket);
      };
      await _waitUntilPollCondition(
        () =>
            sweepCalls.length > beforeSuccess &&
            !coordinator.debugIsInFlight(sweepKey),
        reason: 'A successful sweep must dispatch and commit the cooldown',
      );
      final afterSuccessWindow = sweepCalls.length;
      expect(
        afterSuccessWindow,
        greaterThan(beforeFailure),
        reason: 'A successful sweep must dispatch and commit the cooldown',
      );
      await _waitForActivePollTicks(
        controller,
        startTicks: controller.debugDatamapPollTickCount,
        reason: 'Expected at least 3 active poll ticks after sweep recovery',
      );
      expect(
        sweepCalls.length,
        equals(afterSuccessWindow),
        reason: 'After a successful sweep the cooldown suppresses re-dispatch',
      );
      pollingActive = false;
      await _waitUntilPollCondition(
        () => !controller.datamapPollInProgress,
        reason: 'In-flight datamap poll should finish after polling stops',
      );
      expect(controller.datamapPollInProgress, isFalse);
      expect(controller.isDisposed, isFalse);
    });
  });

  group('UTC month-rollover gateway metadata refresh (32.9)', () {
    setUp(() {
      MultipartHousekeepingCoordinator.instance.resetForTesting();
    });

    tearDown(() {
      MultipartHousekeepingCoordinator.instance.resetForTesting();
    });

    test('background poll re-fetches /metrics exactly once on UTC month transition', () async {
      final cfg = mockServer.config(bucket: 'rollover-dart-bucket');
      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });
      await session.addBucket(name: 'rollover-dart-bucket');
      session.selectBucket(name: 'rollover-dart-bucket');

      final coordinator = MultipartHousekeepingCoordinator.instance;
      coordinator.sweepOverride = (target, bucket) async {};

      String metricsBody(int monthlyUsed) =>
          's3nomi_spool_used_bytes 4096\n'
          's3nomi_spool_max_bytes 21474836480\n'
          's3nomi_pending_uploads 0\n'
          's3nomi_tenant_used_bytes{tenant_id="test-tenant"} 5000\n'
          's3nomi_tenant_quota_bytes{tenant_id="test-tenant"} 107374182400\n'
          's3nomi_tenant_monthly_used_bytes{tenant_id="test-tenant"} $monthlyUsed\n'
          's3nomi_tenant_monthly_quota_bytes{tenant_id="test-tenant"} 107374182400\n';

      mockServer.setMetricsAuth(metricsBodyOverride: metricsBody(5000));

      var fakeNow = DateTime.utc(2026, 1, 31, 23, 59);
      final controller = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: 'rollover-dart-bucket',
        clock: () => fakeNow,
      );
      addTearDown(controller.dispose);

      // Seed the tracker with the Month 1 `/metrics` baseline.
      final meta1 = await session.fetchGatewayMetadata();
      session.applyGatewaySnapshot(snapshot: meta1);
      expect(session.getQuotaInfo().monthlyUsedBytes, BigInt.from(5000));

      // (`32.11`) The controller's own stamp stays `null` until IT applies a
      // snapshot commit-after-await, so the helper reports a refresh is
      // required (non-mutating: calling it never burns the window).
      expect(controller.hasUtcMonthRolledOver(), isTrue);
      expect(controller.hasUtcMonthRolledOver(), isTrue);

      var pollingActive = true;
      controller.startDatamapPolling(
        interval: const Duration(milliseconds: 20),
        isViewActive: () => pollingActive,
      );
      addTearDown(() => pollingActive = false);

      // Ticks still inside Month 1 must not re-fetch metadata.
      await _waitForActivePollTicks(
        controller,
        startTicks: controller.debugDatamapPollTickCount,
        extraCondition: () => !controller.hasUtcMonthRolledOver(),
        reason:
            'Expected at least 3 active poll ticks and Month 1 metadata commit',
      );
      expect(session.getQuotaInfo().monthlyUsedBytes, BigInt.from(5000));

      // UTC rollover: gateway resets its monthly counter. The next poll
      // tick must fire a non-blocking `fetchGatewayMetadata` ->
      // `applyGatewaySnapshot`, replacing the stale baseline with the
      // fresh gateway value (12345 is only reachable via the re-fetch).
      mockServer.setMetricsAuth(metricsBodyOverride: metricsBody(12345));
      fakeNow = DateTime.utc(2026, 2, 1, 0, 1);
      await _waitUntilPollCondition(
        () =>
            session.getQuotaInfo().monthlyUsedBytes == BigInt.from(12345) &&
            !controller.hasUtcMonthRolledOver(),
        reason:
            'Poll tick across the UTC month boundary must apply the fresh '
            '/metrics snapshot instead of accumulating onto Month 1',
      );
      expect(
        session.getQuotaInfo().monthlyUsedBytes,
        BigInt.from(12345),
        reason:
            'Poll tick across the UTC month boundary must apply the fresh '
            '/metrics snapshot instead of accumulating onto Month 1',
      );

      // Exactly-once: further ticks inside the new month do not re-fetch.
      mockServer.setMetricsAuth(metricsBodyOverride: metricsBody(999));
      await _waitForActivePollTicks(
        controller,
        startTicks: controller.debugDatamapPollTickCount,
        reason: 'Expected at least 3 active poll ticks in Month 2',
      );
      expect(session.getQuotaInfo().monthlyUsedBytes, BigInt.from(12345));

      pollingActive = false;
      await _waitUntilPollCondition(
        () => !controller.datamapPollInProgress,
        reason: 'In-flight datamap poll should finish after polling stops',
      );
      expect(controller.datamapPollInProgress, isFalse);
      expect(controller.isDisposed, isFalse);
    });

    testWidgets(
      'SettingsQuotaCard refreshes across UTC month rollover via clock seam and drops stale snapshot if credentials are wiped mid-flight',
      (tester) async {
        final cfg = mockServer.config(bucket: 'quota-card-rollover-bucket');
        final session = S3NomiSession(config: cfg);
        addTearDown(() {
          if (!session.isDisposed) session.dispose();
        });

        String metricsBody(int monthlyUsed) =>
            's3nomi_spool_used_bytes 0\n'
            's3nomi_spool_max_bytes 21474836480\n'
            's3nomi_pending_uploads 0\n'
            's3nomi_tenant_used_bytes{tenant_id="test-tenant"} 5000\n'
            's3nomi_tenant_quota_bytes{tenant_id="test-tenant"} 107374182400\n'
            's3nomi_tenant_monthly_used_bytes{tenant_id="test-tenant"} $monthlyUsed\n'
            's3nomi_tenant_monthly_quota_bytes{tenant_id="test-tenant"} 107374182400\n';

        mockServer.setMetricsAuth(metricsBodyOverride: metricsBody(2222));
        var fakeNow = DateTime.utc(2026, 5, 31, 23, 58);

        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            system: AppDesignSystem.material,
            locale: const Locale('en'),
            textScale: 1.0,
            SettingsQuotaCard(
              session: session,
              activeDesignSystem: AppDesignSystem.material,
              clock: () => fakeNow,
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(session.getQuotaInfo().monthlyUsedBytes, BigInt.from(2222));

        // Rebuild in June: `clock` crosses UTC month boundary -> refreshes once.
        mockServer.setMetricsAuth(metricsBodyOverride: metricsBody(7777));
        fakeNow = DateTime.utc(2026, 6, 1, 0, 2);
        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            system: AppDesignSystem.material,
            locale: const Locale('en'),
            textScale: 1.0,
            SettingsQuotaCard(
              session: session,
              activeDesignSystem: AppDesignSystem.material,
              clock: () => fakeNow,
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(session.getQuotaInfo().monthlyUsedBytes, BigInt.from(7777));

        // Crossing into July while `forgetCredentials()` wipes the singleton
        // session in place MUST NOT resurrect wiped quota/buckets.
        mockServer.setMetricsAuth(metricsBodyOverride: metricsBody(99999));
        fakeNow = DateTime.utc(2026, 7, 1, 0, 1);
        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            system: AppDesignSystem.material,
            locale: const Locale('en'),
            textScale: 1.0,
            SettingsQuotaCard(
              session: session,
              activeDesignSystem: AppDesignSystem.material,
              clock: () => fakeNow,
            ),
          ),
        );
        session.forgetCredentials();
        await tester.pumpAndSettleAsync();
        expect(session.isGatewaySessionActive(), isFalse);
        expect(session.getQuotaInfo().monthlyUsedBytes, BigInt.zero);
      },
    );
  });

  group('ExplorerCatalogController active-bucket ingest cap diagnostic (32.14)', () {
    ObjectMetadata meta(String key) => ObjectMetadata(
      key: key,
      sizeBytes: BigInt.from(10),
      lastModifiedEpochMs: 1,
      dataMap: 'autonomi://{"c":1}',
      batchOffset: BigInt.zero,
      fileLength: BigInt.from(10),
    );

    test('isActiveBucketIngestCapped surfaces through refreshFromSession and suppresses pruning', () {
      final cfg = mockServer.config(bucket: 'cap-dart-bucket');
      final session = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!session.isDisposed) session.dispose();
      });

      session.addObject(item: meta('past-cap-a.bin'));
      session.addObject(item: meta('past-cap-b.bin'));
      expect(session.isActiveBucketIngestCapped(), isFalse);

      // Streamed sync halted at MAX_ACTIVE_BUCKET_OBJECTS after one page:
      // finishObjectSync(complete: true, streamCapped: true) must keep the
      // unseen local objects AND latch the diagnostic.
      session.beginObjectSync();
      session.applyObjectPage(page: [meta('seen-1.bin')]);
      expect(
        session.finishObjectSync(complete: true, streamCapped: true),
        BigInt.from(3),
      );
      expect(session.isActiveBucketIngestCapped(), isTrue);

      final controller = ExplorerCatalogController(
        session: session,
        explicitSelectedBucket: 'cap-dart-bucket',
      );
      addTearDown(controller.dispose);

      // The controller constructor refreshes from the session, so the
      // partial-catalog diagnostic must be visible to the UI layer.
      expect(controller.activeBucketIngestCapped, isTrue);
      expect(
        controller.files.map((f) => f.key),
        containsAll(['past-cap-a.bin', 'past-cap-b.bin']),
      );

      // Same-session recovery (`E-1`): when remote deletions shrink the bucket
      // below `MAX_ACTIVE_BUCKET_OBJECTS`, a subsequent complete uncapped sync
      // on the SAME `session` MUST clear the sticky cap latch, prune deleted
      // ghosts (`past-cap-*`), and merge newly discovered keys (`fresh.bin`).
      session.beginObjectSync();
      session.applyObjectPage(page: [meta('seen-1.bin'), meta('fresh.bin')]);
      expect(
        session.finishObjectSync(complete: true, streamCapped: false),
        BigInt.from(2),
      );
      expect(session.isActiveBucketIngestCapped(), isFalse);
      controller.refreshLocalStateFromRust();
      expect(controller.activeBucketIngestCapped, isFalse);
      expect(
        controller.files.map((f) => f.key).toList(),
        equals(['fresh.bin', 'seen-1.bin']),
      );

      // Control: on a FRESH session (never capped) the identical complete +
      // uncapped stream prunes unseen keys and the diagnostic stays false —
      // proving the capped session above skipped pruning purely because of
      // the partial-catalog latch, not a stuck getter.
      final controlSession = S3NomiSession(config: cfg);
      addTearDown(() {
        if (!controlSession.isDisposed) controlSession.dispose();
      });
      controlSession.addObject(item: meta('past-cap-a.bin'));
      controlSession.addObject(item: meta('past-cap-b.bin'));
      controlSession.beginObjectSync();
      controlSession.applyObjectPage(page: [meta('seen-1.bin')]);
      expect(
        controlSession.finishObjectSync(complete: true, streamCapped: false),
        BigInt.from(1),
      );
      expect(controlSession.isActiveBucketIngestCapped(), isFalse);

      final controlController = ExplorerCatalogController(
        session: controlSession,
        explicitSelectedBucket: 'cap-dart-bucket',
      );
      addTearDown(controlController.dispose);
      expect(controlController.activeBucketIngestCapped, isFalse);
      expect(controlController.files.map((f) => f.key), equals(['seen-1.bin']));
    });

    test(
      'diagnostic stays false after a normal uncapped loadStateFromRust sync',
      () async {
        final cfg = mockServer.config(bucket: 'cap-dart-clean-bucket');
        final session = S3NomiSession(config: cfg);
        addTearDown(() {
          if (!session.isDisposed) session.dispose();
        });
        await session.addBucket(name: 'cap-dart-clean-bucket');
        session.selectBucket(name: 'cap-dart-clean-bucket');
        await session.createFolder(folderPath: 'clean/');

        final controller = ExplorerCatalogController(
          session: session,
          explicitSelectedBucket: 'cap-dart-clean-bucket',
        );
        addTearDown(controller.dispose);

        await controller.loadStateFromRust(syncGateway: true);
        expect(controller.hasCompletedInitialSync, isTrue);
        expect(
          controller.activeBucketIngestCapped,
          isFalse,
          reason:
              'A gateway sync below MAX_ACTIVE_BUCKET_OBJECTS must never '
              'raise the partial-catalog ingest-cap diagnostic',
        );
      },
    );
  });

  group('Explorer Header Toolbar Consolidation & Locked Drop Redirect', () {
    testWidgets(
      'ExplorerHeaderToolbar displays only folder and file counts at root, aligns New Folder, Fast Mode, and Refresh on one row on wide viewports, and hides New Folder when read-only',
      (tester) async {
        tester.view.physicalSize = const Size(1024, 768);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final newFolderNode = FocusNode();
        final fastNode = FocusNode();
        final refreshNode = FocusNode();
        addTearDown(() {
          newFolderNode.dispose();
          fastNode.dispose();
          refreshNode.dispose();
        });

        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            system: AppDesignSystem.material,
            locale: const Locale('en'),
            textScale: 1.0,
            Padding(
              padding: const EdgeInsets.all(16),
              child: ExplorerHeaderToolbar(
                selectedBucket: 'alpha-vault',
                currentPrefix: '',
                totalFolderCount: 2,
                fileCount: 5,
                availableWidth: 960,
                fastMode: false,
                newFolderFocusNode: newFolderNode,
                fastModeFocusNode: fastNode,
                refreshButtonFocusNode: refreshNode,
                onNewFolder: () {},
                onFastModeChanged: (_) {},
                onRefresh: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('2 folders, 5 files'), findsOneWidget);
        expect(find.textContaining('Root Contents in'), findsNothing);
        expect(find.textContaining('alpha-vault'), findsNothing);

        final countCenter = tester.getCenter(find.text('2 folders, 5 files'));
        final newFolderCenter = tester.getCenter(
          find.byKey(AppKeys.btnNewFolder),
        );
        final fastCenter = tester.getCenter(
          find.byKey(AppKeys.btnToggleFastMode),
        );
        final refreshCenter = tester.getCenter(
          find.byKey(AppKeys.btnRefreshObjects),
        );

        expect((countCenter.dy - newFolderCenter.dy).abs(), lessThan(6.0));
        expect((newFolderCenter.dy - fastCenter.dy).abs(), lessThan(6.0));
        expect((fastCenter.dy - refreshCenter.dy).abs(), lessThan(6.0));
        expect(newFolderCenter.dx, lessThan(fastCenter.dx));
        expect(fastCenter.dx, lessThan(refreshCenter.dx));

        await tester.pumpWidget(
          _wrapWithL10nAndThemes(
            system: AppDesignSystem.material,
            locale: const Locale('en'),
            textScale: 1.0,
            Padding(
              padding: const EdgeInsets.all(16),
              child: ExplorerHeaderToolbar(
                selectedBucket: 'alpha-vault',
                currentPrefix: '',
                totalFolderCount: 2,
                fileCount: 5,
                availableWidth: 960,
                fastMode: false,
                isReadOnly: true,
                newFolderFocusNode: newFolderNode,
                fastModeFocusNode: fastNode,
                refreshButtonFocusNode: refreshNode,
                onNewFolder: () {},
                onFastModeChanged: (_) {},
                onRefresh: () {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('2 folders, 5 files'), findsOneWidget);
        expect(find.byKey(AppKeys.btnNewFolder), findsNothing);
        expect(find.byKey(AppKeys.btnToggleFastMode), findsNothing);
        expect(find.byKey(AppKeys.btnRefreshObjects), findsNothing);
      },
    );

    testWidgets(
      'ExplorerHeaderToolbar renders root counts cleanly with zero overflow across all 6 locales and 3 shells at 375 dp and 2.0x text scale',
      (tester) async {
        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final newFolderNode = FocusNode();
        final fastNode = FocusNode();
        final refreshNode = FocusNode();
        addTearDown(() {
          newFolderNode.dispose();
          fastNode.dispose();
          refreshNode.dispose();
        });

        const expectedHeaders = <String, String>{
          'en': '3 folders, 4 files',
          'es': '3 carpetas, 4 archivos',
          'ar': '3 مجلدات، 4 ملفات',
          'zh': '3 个文件夹，4 个文件',
          'ru': 'Папок: 3, файлов: 4',
          'hi': '3 फ़ोल्डर, 4 फ़ाइलें',
        };

        for (final entry in expectedHeaders.entries) {
          for (final system in const [
            AppDesignSystem.material,
            AppDesignSystem.cupertino,
            AppDesignSystem.fluent,
          ]) {
            final tag = 'locale=${entry.key} system=$system';
            await tester.pumpWidget(
              _wrapWithL10nAndThemes(
                system: system,
                locale: Locale(entry.key),
                textScale: 2.0,
                SingleChildScrollView(
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: ExplorerHeaderToolbar(
                      selectedBucket: 'hidden-bucket-name',
                      currentPrefix: '',
                      totalFolderCount: 3,
                      fileCount: 4,
                      availableWidth: 351,
                      fastMode: false,
                      newFolderFocusNode: newFolderNode,
                      fastModeFocusNode: fastNode,
                      refreshButtonFocusNode: refreshNode,
                      onNewFolder: () {},
                      onFastModeChanged: (_) {},
                      onRefresh: () {},
                    ),
                  ),
                ),
              ),
            );
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull, reason: tag);
            expect(find.text(entry.value), findsOneWidget, reason: tag);
            expect(
              find.textContaining('hidden-bucket-name'),
              findsNothing,
              reason: tag,
            );
            for (final key in [
              AppKeys.btnNewFolder,
              AppKeys.btnToggleFastMode,
              AppKeys.btnRefreshObjects,
            ]) {
              final size = tester.getSize(find.byKey(key));
              expect(size.width, greaterThanOrEqualTo(48.0), reason: tag);
              expect(size.height, greaterThanOrEqualTo(48.0), reason: tag);
            }
          }
        }
      },
    );

    testWidgets(
      'StorageExplorerView omits ExplorerBreadcrumbBar at root and displays rootCrumbLabel inside a subfolder',
      (tester) async {
        final cfg = mockServer.config(bucket: 'hdr-nav-bucket');
        final session = S3NomiSession(config: cfg);
        addTearDown(session.dispose);
        await tester.runAsync(() => session.createFolder(folderPath: 'docs/'));

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                selectedBucket: 'hdr-nav-bucket',
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        expect(find.byType(ExplorerBreadcrumbBar), findsNothing);
        expect(find.byKey(AppKeys.crumbRoot), findsNothing);
        expect(find.text('1 folders, 0 files'), findsOneWidget);
        expect(find.textContaining('Root Contents in'), findsNothing);
        expect(find.byKey(AppKeys.btnNewFolder), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.folderTile(0)));
        await tester.pumpAndSettleAsync();

        expect(find.byType(ExplorerBreadcrumbBar), findsOneWidget);
        expect(find.byKey(AppKeys.crumbRoot), findsOneWidget);
        expect(
          find.descendant(
            of: find.byKey(AppKeys.crumbRoot),
            matching: find.text('root'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: find.byKey(AppKeys.crumbRoot),
            matching: find.text('hdr-nav-bucket'),
          ),
          findsNothing,
        );
        expect(find.byKey(AppKeys.breadcrumbSegment('docs')), findsOneWidget);

        await tester.tap(find.byKey(AppKeys.btnNavigateUp));
        await tester.pumpAndSettleAsync();

        expect(find.byType(ExplorerBreadcrumbBar), findsNothing);
        expect(find.byKey(AppKeys.crumbRoot), findsNothing);
      },
    );

    testWidgets(
      'StorageExplorerView redirects locked drop attempts via onRequireUnlock without starting an upload',
      (tester) async {
        final session = S3NomiSession(
          config: const ConnectionConfig(
            endpoint: '',
            tenant: 'locked-drop-tenant',
            bucket: 'locked-drop-bucket',
            accessKey: '',
            secretKey: '',
            passphrase: '',
          ),
        );
        addTearDown(session.dispose);
        expect(session.hasVaultKey(), isFalse);

        var unlockRequests = 0;
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: StorageExplorerView(
                session: session,
                selectedBucket: 'locked-drop-bucket',
                onInspectDurability: (_) {},
                onRequireUnlock: () => unlockRequests++,
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();

        final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
        dropTarget.onDragDone!(
          DropDoneDetails(
            files: [
              _InMemoryDropItem(
                '/tmp/locked.txt',
                'locked.txt',
                Uint8List.fromList(utf8.encode('hello')),
              ),
            ],
            localPosition: Offset.zero,
            globalPosition: Offset.zero,
          ),
        );
        await tester.pump(const Duration(milliseconds: 100));

        expect(unlockRequests, equals(1));
        expect(find.byKey(AppKeys.sheetUploadPicker), findsNothing);
        expect(find.byKey(AppKeys.progressSyncUpload), findsNothing);
      },
    );
  });
}
