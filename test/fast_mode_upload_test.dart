import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';

void main() {
  setUpAll(() async {
    await RustLib.init();
  });

  group('Fast Mode and Datamap Polling Tests', () {
    test('Session default is Fast Mode enabled and can be toggled', () {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      expect(session.isFastMode(), isTrue);

      session.setFastMode(enabled: false);
      expect(session.isFastMode(), isFalse);

      session.setFastMode(enabled: true);
      expect(session.isFastMode(), isTrue);
    });

    test('updatePendingDatamaps executes cleanly on mock/offline session', () async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      final pending = await session.fetchPendingDatamaps();
      final updated = session.applyDatamapUpdates(updates: pending);
      expect(updated, isA<BigInt>());
    });

    testWidgets('Bucket Explorer renders Fast Mode FilterChip and toggles state', (tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      expect(session.isFastMode(), isTrue);

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: StorageExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Find the Fast Mode filter chip
      final fastModeChipFinder = find.byKey(const Key('btn_toggle_fast_mode'));
      expect(fastModeChipFinder, findsOneWidget);
      expect(find.text('Fast Mode'), findsOneWidget);

      // Tap to switch to Sync Mode
      await tester.tap(fastModeChipFinder);
      await tester.pumpAndSettle();

      expect(session.isFastMode(), isFalse);
      expect(find.text('Sync Mode'), findsOneWidget);

      // Tap to switch back to Fast Mode
      await tester.tap(fastModeChipFinder);
      await tester.pumpAndSettle();

      expect(session.isFastMode(), isTrue);
      expect(find.text('Fast Mode'), findsOneWidget);
    });

    testWidgets('Object with spooled datamap displays On Disk (Spooled) badge in explorer', (tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      // In fast mode, upload object returns spooled
      await tester.runAsync(() => session.uploadObject(
            key: 'offline_draft.txt',
            rawBytes: utf8.encode('Offline spooled test content'),
          ));

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: StorageExplorerView(
              session: session,
              onInspectDurability: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Look for the On Disk (Spooled) badge
      expect(find.text('On Disk (Spooled)'), findsOneWidget);
      expect(find.byIcon(Icons.hourglass_top), findsOneWidget);
    });
  });
}
