import 'dart:typed_data';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:s3nomi_app/main.dart';
import 'package:s3nomi_app/src/models/app_state.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() async {
    await RustLib.init();
  });

  group('Exhaustive Panic & Exception Handling Driver Tests', () {
    testWidgets('Verify Gateway, Payload, Slicing, and Download Exception Resilience', (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final session = S3NomiSession(config: ConnectionConfig.defaultConfig());
      await tester.pumpWidget(S3nomiApp(session: session));
      await tester.pumpAndSettle();

      // 1. Unreachable / Invalid Gateway handling in ConnectionView
      final endpointField = find.byKey(const Key('input_endpoint'));
      await tester.enterText(endpointField, 'http://127.0.0.1:1'); // Closed port
      final connectBtn = find.byKey(const Key('btn_connect'));
      await tester.ensureVisible(connectBtn);
      await tester.tap(connectBtn);
      await tester.pump(const Duration(milliseconds: 300));
      await tester.pumpAndSettle();

      // Ensure no crash or uncaught exception and UI continues safely
      expect(tester.takeException(), isNull);
      expect(find.byKey(const Key('status_banner')), findsOneWidget);

      final offlineBtn = find.byKey(const Key('btn_offline_demo'));
      expect(offlineBtn, findsOneWidget);
      await tester.ensureVisible(offlineBtn);
      await tester.tap(offlineBtn);
      await tester.pumpAndSettle();

      // 2. Upload Dialog: low-entropy warning, missing local file, invalid object key, random 4KB binary, and close button
      final uploadFab = find.byKey(const Key('fab_upload'));
      expect(uploadFab, findsOneWidget);
      await tester.ensureVisible(uploadFab);
      await tester.tap(uploadFab);
      await tester.pumpAndSettle();

      final studioBtn = find.byKey(const Key('btn_open_custom_payload'));
      expect(studioBtn, findsOneWidget);
      await tester.tap(studioBtn);
      await tester.pumpAndSettle();

      // Verify initial plaintext fails entropy requirement
      expect(find.byKey(const Key('entropy_warning_badge')), findsOneWidget);

      // Submit button is disabled because zero-knowledge entropy requirement (>= 7.9) is not met
      final submitBtn = tester.widget<ElevatedButton>(find.byKey(const Key('btn_submit_upload')));
      expect(submitBtn.onPressed, isNull);

      // Verify 70..500B unencrypted ASCII text with 20+ distinct characters still fails entropy check
      await tester.enterText(
        find.byKey(const Key('input_payload_content')),
        'The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA-99.',
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('entropy_warning_badge')), findsOneWidget);
      expect(
        tester.widget<ElevatedButton>(find.byKey(const Key('btn_submit_upload'))).onPressed,
        isNull,
      );

      // Verify 1..35B plaintext (e.g. 12B -> 40B encrypted envelope) passes after Encrypt in Rust
      await tester.enterText(find.byKey(const Key('input_payload_content')), 'short_sec_12');
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('entropy_warning_badge')), findsOneWidget);
      final encryptBtn = find.byKey(const Key('btn_encrypt'));
      await tester.ensureVisible(encryptBtn);
      await tester.tap(encryptBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('entropy_success_badge')), findsOneWidget);
      expect(
        tester.widget<ElevatedButton>(find.byKey(const Key('btn_submit_upload'))).onPressed,
        isNotNull,
      );

      // Missing local file error handling
      await tester.enterText(
        find.byKey(const Key('input_local_file_path')),
        '/tmp/nonexistent_driver_test_file_987654.bin',
      );
      await tester.tap(find.byKey(const Key('btn_load_local_file')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('snackbar_local_file_error')), findsOneWidget);

      // Generate 4KB random binary and test invalid object key rejection
      final genBtn = find.byKey(const Key('btn_generate_random'));
      await tester.ensureVisible(genBtn);
      await tester.tap(genBtn);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('entropy_success_badge')), findsOneWidget);

      for (final invalidKey in [
        '../invalid_traversal.bin',
        'folder/report..v2.txt',
        'folder/./invalid_dot_segment.bin',
        '...',
        'bad\x7fkey.bin',
      ]) {
        await tester.enterText(find.byKey(const Key('input_object_name')), invalidKey);
        final submitFinder = find.byKey(const Key('btn_submit_upload'));
        await tester.ensureVisible(submitFinder);
        await tester.tap(submitFinder);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('snackbar_invalid_object_key')),
          findsOneWidget,
          reason: 'Expected key "$invalidKey" to be rejected by UploadDialog',
        );
      }

      // Close upload dialog via header close icon button
      final closeBtn = find.byKey(const Key('btn_close_upload_dialog'));
      await tester.ensureVisible(closeBtn);
      await tester.tap(closeBtn);
      await tester.pumpAndSettle();

      // 3. Download Error Handling: downloading non-existent key in Rust
      await expectLater(
        () => session.downloadObjectToDownloadsFolder(key: 'completely_missing_key.bin'),
        throwsA(anything),
      );

      // 4. Rust allocation cap resilience (> 100 MB buffer request is safely rejected)
      expect(
        () => S3NomiPayload.randomBytes(len: BigInt.from(150 * 1024 * 1024)),
        throwsA(anything),
      );

      // 5. Rust slicing out-of-bounds resilience
      final smallPayload = S3NomiPayload(data: Uint8List.fromList([1, 2, 3]));
      expect(
        () => smallPayload.sliceChunk(offset: BigInt.from(100), length: BigInt.from(10)),
        throwsA(anything),
      );

      // Verify the app remains completely alive and responsive
      expect(find.byKey(const Key('view_bucket_explorer')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });
}
