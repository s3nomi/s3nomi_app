import 'dart:io';
import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/material.dart';
import 'test_helpers/async_pump.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';

void main() {
  setUpAll(() async {
    await RustLib.init();
  });

  group('Off-thread Folder Scan & Loading Circle Tests', () {
    testWidgets('Folder scan displays loading circle and message before uploading begins', (tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());

      final tempDir = Directory.systemTemp.createTempSync('s3nomi_scan_test_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final baseDir = Directory('${tempDir.path}/test_scan_pkg')..createSync();
      File('${baseDir.path}/main.dart').writeAsStringSync('void main() {}\n');
      final subDir = Directory('${baseDir.path}/lib')..createSync();
      File('${subDir.path}/helper.dart').writeAsStringSync('void helper() {}\n');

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

      final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
      expect(dropTarget.onDragDone, isNotNull);

      // Trigger folder drop asynchronously without pumpAndSettle immediately
      dropTarget.onDragDone!(
        DropDoneDetails(
          files: [DropItemDirectory(baseDir.path, const [])],
          localPosition: Offset.zero,
          globalPosition: Offset.zero,
        ),
      );

      // Pump 1 frame to inspect the immediate scanning state with loading circle
      await tester.pump();

      // Check for the scanning card and circular progress indicator
      final cardFinder = find.byKey(const Key('card_scanning_test_scan_pkg'));
      final spinnerFinder = find.byKey(const Key('progress_scanning_test_scan_pkg'));

      expect(cardFinder, findsOneWidget);
      expect(spinnerFinder, findsOneWidget);
      expect(find.text('Scanning directory structure off UI thread...'), findsOneWidget);
      expect(find.text('Scanning...'), findsOneWidget);

      // Complete execution
      await tester.pumpAndSettleAsync();

      // After scan and upload complete, the scanning card is removed
      expect(find.byKey(const Key('card_scanning_test_scan_pkg')), findsNothing);
      expect(find.byKey(const Key('progress_scanning_test_scan_pkg')), findsNothing);

      // Files are now present
      final listing = session.listFoldersAndFiles(prefix: 'test_scan_pkg/');
      expect(listing.files.length, equals(1)); // main.dart
      expect(listing.subfolders.length, equals(1)); // test_scan_pkg/lib/

      final libListing = session.listFoldersAndFiles(prefix: 'test_scan_pkg/lib/');
      expect(libListing.files.length, equals(1)); // helper.dart
    });

    testWidgets('Folder scan indicator is scoped to its target prefix and cleared on bucket switch', (tester) async {
      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      session.addBucket(name: 'bucket-one');
      session.addBucket(name: 'bucket-two');
      session.selectBucket(name: 'bucket-one');
      session.createFolder(folderPath: 'other_dir/');

      final tempDir = Directory.systemTemp.createTempSync('s3nomi_scan_scope_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final baseDir = Directory('${tempDir.path}/scoped_pkg')..createSync();
      File('${baseDir.path}/app.dart').writeAsStringSync('void app() {}\n');

      String activeBucket = 'bucket-one';
      late StateSetter setHostState;
      await tester.pumpWidget(
        MaterialApp(
          home: StatefulBuilder(
            builder: (ctx, setState) {
              setHostState = setState;
              return Scaffold(
                body: StorageExplorerView(
                  session: session,
                  selectedBucket: activeBucket,
                  onInspectDurability: (_) {},
                ),
              );
            },
          ),
        ),
      );
      await tester.pumpAndSettleAsync();

      final dropTarget = tester.widget<DropTarget>(find.byType(DropTarget));
      dropTarget.onDragDone!(
        DropDoneDetails(
          files: [DropItemDirectory(baseDir.path, const [])],
          localPosition: Offset.zero,
          globalPosition: Offset.zero,
        ),
      );

      await tester.pump();
      expect(find.byKey(const Key('card_scanning_scoped_pkg')), findsOneWidget);

      // Navigate into other_dir/ while scan is in progress; scanning card should not appear in other_dir/
      await tester.tap(find.byKey(const Key('tile_folder_0')));
      await tester.pump();
      expect(find.byKey(const Key('card_scanning_scoped_pkg')), findsNothing);

      // Switch buckets; scanning state and prefix reset cleanly
      session.selectBucket(name: 'bucket-two');
      setHostState(() {
        activeBucket = 'bucket-two';
      });
      await tester.pumpAndSettleAsync();
      expect(find.byKey(const Key('card_scanning_scoped_pkg')), findsNothing);
      expect(session.getConfig().bucket, equals('bucket-two'));
    });
  });
}
