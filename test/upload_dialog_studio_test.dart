import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

// ignore: depend_on_referenced_packages
import 'package:cross_file/cross_file.dart';
// ignore: depend_on_referenced_packages
import 'package:file_picker_platform_interface/file_picker_platform_interface.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';
import 'package:s3nomi_app/src/l10n/l10n.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';
import 'package:s3nomi_app/src/shells/cupertino_shell.dart';
import 'package:s3nomi_app/src/shells/fluent_shell.dart';
import 'package:s3nomi_app/src/shells/material_shell.dart';
import 'package:s3nomi_app/src/utils/s3nomi_ffi_validators.dart';
import 'package:s3nomi_app/src/views/bucket_explorer_view.dart';
import 'package:s3nomi_app/src/views/upload_dialog.dart';

import 'support/async_pump.dart';
import 'support/s3_mock_server.dart';
import 'support/test_rust_lib.dart';

void main() {
  late MockS3Server mockServer;

  setUpAll(() async {
    await initTestRustLib();
    mockServer = await MockS3Server.start();
  });

  tearDownAll(() async {
    await mockServer.stop();
  });

  group('UploadDialog & Payload Studio Widget Tests', () {
    testWidgets(
      'UploadDialog encrypts exact UTF-8 bytes without 4KB NUL-padding or truncation and prevents double encryption',
      (tester) async {
        ObjectMetadata? uploadedItem;
        const defaultText =
            'This is plaintext company data that must never be sent in the clear.';
        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'DialogTestPass!2026'),
        );
        addTearDown(session.dispose);

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedItem, isNotNull);
        expect(
          uploadedItem!.sizeBytes.toInt(),
          equals(defaultText.length + 48),
        );

        ObjectMetadata? largeUploadedItem;
        final largeText = 'A' * 6000;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('large_app'),
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('large_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => largeUploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          largeText,
        );
        await tester.pumpAndSettle();

        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(largeUploadedItem, isNotNull);
        expect(largeUploadedItem!.sizeBytes.toInt(), equals(6000 + 48));

        ObjectMetadata? smallUploadedItem;
        const smallText = 'tiny_secret_123';
        const diverseAscii =
            'The quick brown fox jumps over 13 lazy dogs! Confidential s3nomi record #2026-ALPHA-99.';
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('small_app'),
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('small_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => smallUploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          diverseAscii,
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNotNull,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          smallText,
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNotNull,
        );

        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<ElevatedButton>(find.byKey(AppKeys.btnSubmitUpload))
              .onPressed,
          isNotNull,
        );

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();
        expect(smallUploadedItem, isNotNull);
        expect(
          smallUploadedItem!.sizeBytes.toInt(),
          equals(smallText.length + 48),
        );
      },
    );

    testWidgets(
      'UploadDialog local file loader, random 4KB generator, read-only protection, and validation paths',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_upload_dialog_test_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final localFile = File('${tempDir.path}/local_secret.txt');
        const fileContent =
            'Exact local file content without padding or placeholder overwrite!';
        localFile.writeAsStringSync(fileContent);

        final session = S3NomiSession(
          config: mockServer.config(passphrase: 'DialogTestPass!2026'),
        );
        addTearDown(session.dispose);
        session.setFastMode(enabled: false);
        ObjectMetadata? uploadedItem;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'team/reports',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.text('team/reports/confidential_document.txt'),
          findsOneWidget,
        );

        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          '${tempDir.path}/missing_file.bin',
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .hideCurrentSnackBar();
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          localFile.path,
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        expect(find.text('team/reports/local_secret.txt'), findsOneWidget);
        final contentField = tester.widget<TextField>(
          find.byKey(AppKeys.inputPayloadContent),
        );
        expect(contentField.readOnly, isTrue);
        expect(find.byKey(AppKeys.btnClearExternalPayload), findsOneWidget);

        await tester.enterText(
          find.byKey(AppKeys.inputPayloadContent),
          'accidental edit',
        );
        await tester.pumpAndSettle();

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputObjectName),
          '../bad_key.txt',
        );
        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarInvalidObjectKey), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputObjectName),
          'team/reports/local_secret.txt',
        );
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedItem, isNotNull);
        expect(uploadedItem!.key, equals('team/reports/local_secret.txt'));
        expect(
          uploadedItem!.sizeBytes.toInt(),
          equals(fileContent.length + 48),
        );

        ObjectMetadata? randomUploadedItem;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('random_app'),
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('random_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => randomUploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final genBtn = find.byKey(AppKeys.btnGenerateRandom);
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();

        final hashTextWidget = tester.widget<Text>(
          find.byKey(AppKeys.textBlake3Hash),
        );
        final displayedHash = hashTextWidget.data!
            .replaceFirst('BLAKE3 Hash: ', '')
            .trim();
        expect(displayedHash.length, greaterThanOrEqualTo(24));

        final clearBtn = find.byKey(AppKeys.btnClearExternalPayload);
        await tester.ensureVisible(clearBtn);
        await tester.tap(clearBtn);
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputPayloadContent))
              .readOnly,
          isFalse,
        );

        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();
        final secondDisplayedHash = tester
            .widget<Text>(find.byKey(AppKeys.textBlake3Hash))
            .data!
            .replaceFirst('BLAKE3 Hash: ', '')
            .trim();

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(randomUploadedItem, isNotNull);
        expect(randomUploadedItem!.sizeBytes.toInt(), equals(4096 + 48));
        expect(secondDisplayedHash.length, greaterThanOrEqualTo(24));
        expect(
          s3IsCommittedDatamap(randomUploadedItem!.dataMap),
          isTrue,
          reason: randomUploadedItem!.dataMap,
        );
        expect(
          randomUploadedItem!.dataMap,
          isNot(startsWith('autonomi://datamap/')),
        );
      },
    );

    testWidgets(
      'UploadDialog commits payload through S3NomiSession to gateway and surfaces gateway upload errors',
      (tester) async {
        final cfg = mockServer.config(
          bucket: 'test-bucket',
          tenant: 'test-tenant',
          accessKey: 'AKIA_UPLOAD_DIALOG',
          secretKey: 'SECRET_UPLOAD_DIALOG',
          passphrase: 'DialogSessionPassphrase!2026',
        );
        mockServer.setDefaultPutBatchOffset(128);
        mockServer.addFaultRule(
          S3MockFaultRule(
            method: 'PUT',
            excludeKey: '.s3nomi-vault-canary.v3',
            statusCode: 403,
            s3ErrorCode: 'AccessDenied',
            s3ErrorMessage: 'Bucket quota exceeded',
          ),
        );
        final session = S3NomiSession(config: cfg);
        session.setFastMode(enabled: false);
        addTearDown(() {
          mockServer.reset();
          session.dispose();
        });

        ObjectMetadata? uploadedItem;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedItem, isNull);
        expect(find.byKey(AppKeys.snackbarUploadError), findsOneWidget);
        expect(session.listObjects(), isEmpty);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        mockServer.clearFaultRules();

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedItem, isNotNull);
        expect(uploadedItem!.key, equals('confidential_document.txt'));
        expect(
          s3IsCommittedDatamap(uploadedItem!.dataMap),
          isTrue,
          reason: uploadedItem!.dataMap,
        );
        expect(uploadedItem!.batchOffset, equals(BigInt.from(128)));
        expect(session.listObjects().length, equals(1));
        expect(
          s3IsCommittedDatamap(session.listObjects().first.dataMap),
          isTrue,
          reason: session.listObjects().first.dataMap,
        );

        final downloaded = await tester.runAsync(
          () =>
              session.downloadObjectToPayload(key: 'confidential_document.txt'),
        );
        addTearDown(() => downloaded?.dispose());
        expect(
          String.fromCharCodes(downloaded!.intoBytes()),
          equals(
            'This is plaintext company data that must never be sent in the clear.',
          ),
        );
      },
    );

    testWidgets(
      'UploadDialog rejects encryption and random generation when vault passphrase is empty',
      (tester) async {
        final session = S3NomiSession(
          config: mockServer.config(passphrase: '   '),
        );
        addTearDown(session.dispose);
        ObjectMetadata? uploadedItem;

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (item) => uploadedItem = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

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
        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        expect(tester.widget<ElevatedButton>(submitBtn).onPressed, isNotNull);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarEncryptionError), findsOneWidget);
        expect(uploadedItem, isNull);

        final genBtn = find.byKey(AppKeys.btnGenerateRandom);
        await tester.ensureVisible(genBtn);
        await tester.tap(genBtn);
        await tester.pumpAndSettle();

        expect(find.byKey(AppKeys.snackbarEncryptionError), findsOneWidget);
        expect(
          find.textContaining(
            'Vault passphrase is required for zero-knowledge encryption/decryption',
          ),
          findsOneWidget,
        );
        expect(uploadedItem, isNull);
      },
    );

    testWidgets(
      'UploadDialog preserves valid leading/trailing spaces in local file paths and StorageExplorerView refreshes fastMode on session swap',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_spaced_local_path_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final spacedFile = File('${tempDir.path}/ spaced_local.txt ');
        const spacedContent =
            'Local file with valid leading and trailing spaces in filename!';
        spacedFile.writeAsStringSync(spacedContent);

        final sessionA = S3NomiSession(
          config: mockServer.config(passphrase: 'SpacedLocalPass!2026'),
        );
        addTearDown(sessionA.dispose);
        sessionA.setFastMode(enabled: true);

        ObjectMetadata? uploadedSpaced;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'spaced_dir',
                session: sessionA,
                onUploaded: (item) => uploadedSpaced = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          spacedFile.path,
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        expect(find.text('spaced_dir/ spaced_local.txt '), findsOneWidget);
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploadedSpaced, isNotNull);
        expect(uploadedSpaced!.key, equals('spaced_dir/ spaced_local.txt '));
        expect(
          uploadedSpaced!.sizeBytes.toInt(),
          equals(spacedContent.length + 48),
        );

        final sessionB = S3NomiSession(
          config: mockServer.config(
            passphrase: 'SecondSessionPass!2026',
            reset: false,
          ),
        );
        addTearDown(sessionB.dispose);
        sessionB.setFastMode(enabled: false);

        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('explorer_session_swap_app'),
            home: Scaffold(
              body: StorageExplorerView(
                session: sessionA,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<FilterChip>(find.byKey(AppKeys.btnToggleFastMode))
              .selected,
          isTrue,
        );

        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('explorer_session_swap_app'),
            home: Scaffold(
              body: StorageExplorerView(
                session: sessionB,
                onInspectDurability: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettleAsync();
        expect(
          tester
              .widget<FilterChip>(find.byKey(AppKeys.btnToggleFastMode))
              .selected,
          isFalse,
        );
      },
    );

    testWidgets(
      'UploadDialog one-click Commit Upload encrypts unencrypted high-entropy loaded file on first click, rejects trailing-slash/canary keys, and scales cleanly at 2.0x',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_29_7_regression_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final rawSample = S3NomiPayload.randomBytes(len: BigInt.from(4096));
        final rawHighEntropyBytes = Uint8List.fromList(rawSample.intoBytes());
        rawSample.dispose();
        rawHighEntropyBytes[0] = 0xDE;
        rawHighEntropyBytes[1] = 0xAD;
        rawHighEntropyBytes[2] = 0xBE;
        rawHighEntropyBytes[3] = 0xEF;
        final highEntropyFile = File(
          '${tempDir.path}/unencrypted_high_entropy.bin',
        );
        highEntropyFile.writeAsBytesSync(rawHighEntropyBytes, flush: true);

        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'test-bucket',
            passphrase: 'OneClickHighEntropyPass!2026',
          ),
        );
        addTearDown(session.dispose);
        session.setFastMode(enabled: false);

        final uploadedItems = <ObjectMetadata>[];
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'vault/bin',
                session: session,
                onUploaded: uploadedItems.add,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(AppKeys.inputLocalFilePath),
          highEntropyFile.path,
        );
        await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        expect(tester.widget<ElevatedButton>(submitBtn).onPressed, isNotNull);

        final preEncryptHash = tester
            .widget<Text>(find.byKey(AppKeys.textBlake3Hash))
            .data!;

        for (final badFileKey in const [
          'vault/bin/',
          '.s3nomi-vault-canary.v3',
          '/.s3nomi-vault-canary.v3',
        ]) {
          await tester.enterText(
            find.byKey(AppKeys.inputObjectName),
            badFileKey,
          );
          await tester.ensureVisible(submitBtn);
          await tester.tap(submitBtn);
          await tester.pumpAndSettle();

          expect(
            find.byKey(AppKeys.snackbarInvalidObjectKey),
            findsOneWidget,
            reason:
                'Expected "$badFileKey" to be rejected as invalid file object key in UploadDialog',
          );
          expect(uploadedItems, isEmpty);
          expect(
            tester.widget<Text>(find.byKey(AppKeys.textBlake3Hash)).data,
            equals(preEncryptHash),
          );
          ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
              .clearSnackBars();
          await tester.pumpAndSettle();
        }

        await tester.enterText(
          find.byKey(AppKeys.inputObjectName),
          'vault/bin/unencrypted_high_entropy.bin',
        );
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(
          uploadedItems.length,
          equals(1),
          reason: 'Single click on btn_submit_upload must await in-place encryption and complete upload',
        );
        expect(
          uploadedItems.single.key,
          equals('vault/bin/unencrypted_high_entropy.bin'),
        );
        expect(
          uploadedItems.single.sizeBytes.toInt(),
          equals(rawHighEntropyBytes.length + 48),
        );

        final roundTripPayload = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: 'vault/bin/unencrypted_high_entropy.bin',
            bucket: 'test-bucket',
          ),
        );
        try {
          expect(roundTripPayload!.intoBytes(), equals(rawHighEntropyBytes));
        } finally {
          if (roundTripPayload != null && !roundTripPayload.isDisposed) {
            roundTripPayload.dispose();
          }
        }

        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('unmount_mid_encrypt_app'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('unmount_mid_encrypt_dialog'),
                bucket: 'test-bucket',
                session: session,
                onUploaded: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        for (final locale in const [Locale('en'), Locale('es')]) {
          await tester.pumpWidget(
            MaterialApp(
              key: ValueKey('scale_2x_${locale.languageCode}'),
              locale: locale,
              localizationsDelegates: s3nomiLocalizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              builder: (ctx, child) => MediaQuery(
                data: MediaQuery.of(ctx)
                    .copyWith(textScaler: const TextScaler.linear(2.0)),
                child: child!,
              ),
              home: Scaffold(
                body: UploadDialog(
                  bucket: 'test-bucket',
                  session: session,
                  onUploaded: (_) {},
                ),
              ),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            tester.takeException(),
            isNull,
            reason:
                'UploadDialog must not overflow at 375dp width under 2.0x text scale (${locale.languageCode})',
          );
        }
      },
    );

    testWidgets(
      'UploadDialog Browse File button handles cancel, pre-read 64 MiB cap, pathless stream files, keyboard Enter, and mid-pick unmount cleanly',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_29_23_browse_',
        );
        final prevPicker = FilePickerPlatform.instance;
        final fakePicker = _StubFilePickerPlatform();
        FilePickerPlatform.instance = fakePicker;
        addTearDown(() {
          FilePickerPlatform.instance = prevPicker;
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });

        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'test-bucket',
            passphrase: 'BrowseStudioPass!2026',
          ),
        );
        addTearDown(session.dispose);
        session.setFastMode(enabled: false);

        final uploaded = <ObjectMetadata>[];
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                prefix: 'studio/picks',
                session: session,
                onUploaded: uploaded.add,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final browseBtn = find.byKey(AppKeys.btnBrowseLocalFile);
        expect(browseBtn, findsOneWidget);
        final browseSize = tester.getSize(browseBtn);
        expect(browseSize.width, greaterThanOrEqualTo(48.0));
        expect(browseSize.height, greaterThanOrEqualTo(48.0));

        fakePicker.onPickFile = () async => null;
        await tester.tap(browseBtn);
        await tester.pumpAndSettle();
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsNothing);
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsNothing);

        final maxCap = S3NomiPayload.maxBufferBytes().toInt();
        expect(maxCap, equals(64 * 1024 * 1024));
        int forbiddenReads = 0;
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'huge_dataset.parquet',
          uri: Uri.parse('content://provider/huge_dataset.parquet'),
          syncLength: maxCap + 1,
          onReadTriggered: () => forbiddenReads++,
        );
        await tester.tap(browseBtn);
        await tester.pumpAndSettle();
        expect(
          forbiddenReads,
          equals(0),
          reason: '64 MiB cap must reject before reading bytes',
        );
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);
        expect(find.textContaining('64 MB'), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        int emittedChunks = 0;
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'unbounded_stream.bin',
          uri: Uri.parse('content://provider/unbounded_stream.bin'),
          syncLength: null,
          asyncLength: null,
          streamFactory: () async* {
            final oneMib = Uint8List(1024 * 1024);
            for (int i = 0; i < 80; i++) {
              emittedChunks++;
              yield oneMib;
            }
          },
        );
        await tester.tap(browseBtn);
        await tester.pumpAndSettle();
        expect(
          emittedChunks,
          equals(65),
          reason: 'Bounded stream reader must stop immediately once > 64 MiB is observed',
        );
        expect(find.byKey(AppKeys.snackbarLocalFileError), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        final nativePickedBytes = Uint8List.fromList(
          utf8.encode(
            'Native picked Payload Studio contents — verified roundtrip!',
          ),
        );
        final nativePickedFile = File('${tempDir.path}/native_picked.txt')
          ..writeAsBytesSync(nativePickedBytes, flush: true);
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'native_picked.txt',
          uri: Uri.file(nativePickedFile.path),
          syncLength: nativePickedBytes.length,
        );
        await tester.tap(browseBtn);
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputLocalFilePath))
              .controller!
              .text,
          equals(nativePickedFile.path),
        );
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputObjectName))
              .controller!
              .text,
          equals('studio/picks/native_picked.txt'),
        );

        await tester.tap(find.byKey(AppKeys.inputLocalFilePath));
        await tester.pump();
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        final streamPickedBytes = Uint8List.fromList(
          utf8.encode('Stream-only picked Payload Studio secret bytes!'),
        );
        fakePicker.onPickFile = () async => _StubPlatformFile(
          name: 'cloud_secret.txt',
          uri: Uri.parse('content://cloud.provider/doc/99'),
          syncLength: streamPickedBytes.length,
          streamFactory: () => Stream<Uint8List>.fromIterable(<Uint8List>[
            Uint8List.sublistView(streamPickedBytes, 0, 15),
            Uint8List.sublistView(streamPickedBytes, 15),
          ]),
        );
        await tester.tap(browseBtn);
        await tester.pump();
        expect(find.byKey(AppKeys.snackbarLocalFileLoaded), findsOneWidget);
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();

        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputLocalFilePath))
              .controller!
              .text,
          equals('cloud_secret.txt'),
        );
        expect(
          tester
              .widget<TextField>(find.byKey(AppKeys.inputObjectName))
              .controller!
              .text,
          equals('studio/picks/cloud_secret.txt'),
        );

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(uploaded.length, equals(1));
        expect(uploaded.single.key, equals('studio/picks/cloud_secret.txt'));
        final rtPayload = await tester.runAsync(
          () => session.downloadObjectToPayload(
            key: 'studio/picks/cloud_secret.txt',
            bucket: 'test-bucket',
          ),
        );
        try {
          expect(rtPayload!.intoBytes(), equals(streamPickedBytes));
        } finally {
          if (rtPayload != null && !rtPayload.isDisposed) {
            rtPayload.dispose();
          }
        }

        final pendingPick = Completer<PlatformFile?>();
        fakePicker.onPickFile = () => pendingPick.future;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('unmount_mid_pick_app'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                bucket: 'test-bucket',
                session: session,
                onUploaded: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(AppKeys.btnBrowseLocalFile));
        await tester.pump();
        await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
        pendingPick.complete(
          _StubPlatformFile(
            name: 'late_pick.txt',
            uri: Uri.file(nativePickedFile.path),
            syncLength: nativePickedBytes.length,
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'UploadDialog enforces vault canary verification on mismatched buckets and initializes canary on empty lazy buckets',
      (tester) async {
        mockServer.reset();

        final otherSession = S3NomiSession(
          config: mockServer.config(
            bucket: 'mismatched-canary-bucket',
            passphrase: 'OtherBucketPassphrase!2026',
            reset: false,
          ),
        );
        addTearDown(otherSession.dispose);
        expect(
          await tester.runAsync(
            () => otherSession.initializeBucketVaultCanary(
              bucket: 'mismatched-canary-bucket',
            ),
          ),
          isTrue,
        );
        expect(
          await tester.runAsync(
            () => mockServer.getStoredObjectBytes(
              'mismatched-canary-bucket',
              '.s3nomi-vault-canary.v3',
            ),
          ),
          isNotNull,
        );

        final session = S3NomiSession(
          config: mockServer.config(
            bucket: 'lazy-studio-bucket',
            passphrase: 'PrimaryStudioPassphrase!2026',
            reset: false,
          ),
        );
        addTearDown(session.dispose);
        final connStatus = await tester.runAsync(
          () => session.verifyAndConnect(),
        );
        expect(connStatus!.isConnected, isTrue);
        expect(session.isVaultCanaryEnforcementActive(), isTrue);
        expect(
          await tester.runAsync(
            () => mockServer.getStoredObjectBytes(
              'lazy-studio-bucket',
              '.s3nomi-vault-canary.v3',
            ),
          ),
          isNull,
          reason: 'Lazy unmaterialized bucket must not create .s3nomi-vault-canary.v3 before first write',
        );

        ObjectMetadata? mismatchedUpload;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('canary_mismatch_app'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('canary_mismatch_dialog'),
                bucket: 'mismatched-canary-bucket',
                session: session,
                onUploaded: (item) => mismatchedUpload = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        final encryptBtn = find.byKey(AppKeys.btnEncrypt);
        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(
          mismatchedUpload,
          isNull,
          reason: 'Payload Studio must reject uploads to a bucket with a mismatched .s3nomi-vault-canary.v3',
        );
        expect(find.byKey(AppKeys.snackbarUploadError), findsOneWidget);
        expect(
          find.textContaining('Vault passphrase mismatch'),
          findsOneWidget,
        );
        ScaffoldMessenger.of(tester.element(find.byType(UploadDialog)))
            .clearSnackBars();
        await tester.pumpAndSettle();
        expect(
          await tester.runAsync(
            () => mockServer.getStoredObjectBytes(
              'mismatched-canary-bucket',
              'confidential_document.txt',
            ),
          ),
          isNull,
        );
        expect(
          await tester.runAsync(
            () => mockServer.getStoredObjectBytes(
              'mismatched-canary-bucket',
              session.encodeWireObjectKey(
                key: 'confidential_document.txt',
                bucket: 'mismatched-canary-bucket',
              ),
            ),
          ),
          isNull,
        );
        expect(
          session.listObjects(bucket: 'mismatched-canary-bucket'),
          isEmpty,
        );

        ObjectMetadata? lazyUpload;
        await tester.pumpWidget(
          MaterialApp(
            key: const ValueKey('canary_lazy_init_app'),
            localizationsDelegates: s3nomiLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: UploadDialog(
                key: const ValueKey('canary_lazy_init_dialog'),
                bucket: 'lazy-studio-bucket',
                session: session,
                onUploaded: (item) => lazyUpload = item,
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.ensureVisible(encryptBtn);
        await tester.tap(encryptBtn);
        await tester.pumpAndSettle();

        await tester.ensureVisible(submitBtn);
        await tester.tap(submitBtn);
        await tester.pumpAndSettleAsync();

        expect(lazyUpload, isNotNull);
        expect(lazyUpload!.key, equals('confidential_document.txt'));
        expect(
          await tester.runAsync(
            () => mockServer.getStoredObjectBytes(
              'lazy-studio-bucket',
              '.s3nomi-vault-canary.v3',
            ),
          ),
          isNotNull,
          reason: 'First Payload Studio write to an empty lazy bucket must initialize .s3nomi-vault-canary.v3',
        );
        expect(
          await tester.runAsync(
            () => mockServer.getStoredObjectBytes(
              'lazy-studio-bucket',
              'confidential_document.txt',
            ),
          ),
          isNull,
        );
        expect(
          await tester.runAsync(
            () => mockServer.getStoredObjectBytes(
              'lazy-studio-bucket',
              session.encodeWireObjectKey(
                key: 'confidential_document.txt',
                bucket: 'lazy-studio-bucket',
              ),
            ),
          ),
          isNotNull,
        );

        final wrongPassSession = S3NomiSession(
          config: mockServer.config(
            bucket: 'lazy-studio-bucket',
            passphrase: 'WrongLazyPassphrase!2026',
            reset: false,
          ),
        );
        addTearDown(wrongPassSession.dispose);
        final wrongPassErr = await tester.runAsync<Object?>(() async {
          try {
            await wrongPassSession.probeBucketVaultStatus();
            return null;
          } catch (e) {
            return e;
          }
        });
        expect(wrongPassErr, isNotNull);
        expect(wrongPassErr.toString(), contains('Vault passphrase mismatch'));
      },
    );

    testWidgets(
      'UploadDialog seals low-entropy plaintext files in S3N v3 envelopes with zero entropy badges across Material, Cupertino, and Fluent shells at 375dp 2.0x scale',
      (tester) async {
        final tempDir = Directory.systemTemp.createTempSync(
          's3nomi_tri_shell_plain_upload_',
        );
        addTearDown(() {
          if (tempDir.existsSync()) {
            tempDir.deleteSync(recursive: true);
          }
        });
        const plainText =
            'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
        final plainFile = File('${tempDir.path}/notes.txt')
          ..writeAsStringSync(plainText, flush: true);

        tester.view.physicalSize = const Size(375, 812);
        tester.view.devicePixelRatio = 1.0;
        tester.platformDispatcher.textScaleFactorTestValue = 2.0;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);

        for (final shellName in const <String>[
          'material',
          'cupertino',
          'fluent',
        ]) {
          final bucket = 'studio-shell-$shellName';
          final session = S3NomiSession(
            config: mockServer.config(
              bucket: bucket,
              passphrase: 'TriShellPlainUpload!2026',
            ),
          );
          addTearDown(session.dispose);
          final status = await tester.runAsync(
            () => session.verifyAndConnect(),
          );
          expect(status?.isConnected, isTrue);

          final shellWidget = switch (shellName) {
            'cupertino' => CupertinoShell(
              key: ValueKey('shell_upload_$shellName'),
              session: session,
              onThemeChanged: () {},
              locale: const Locale('en'),
            ),
            'fluent' => FluentShell(
              key: ValueKey('shell_upload_$shellName'),
              session: session,
              onThemeChanged: () {},
              locale: const Locale('en'),
            ),
            _ => MaterialShell(
              key: ValueKey('shell_upload_$shellName'),
              session: session,
              onThemeChanged: () {},
              locale: const Locale('en'),
            ),
          };
          await tester.pumpWidget(shellWidget);
          await tester.pumpAndSettleAsync();

          final hostContext = tester.element(find.byType(Navigator).first);
          ObjectMetadata? uploadedItem;
          showDialog<void>(
            context: hostContext,
            builder: (_) => UploadDialog(
              bucket: bucket,
              session: session,
              onUploaded: (item) => uploadedItem = item,
            ),
          );
          await tester.pumpAndSettleAsync();

          expect(find.byKey(AppKeys.dialogUpload), findsOneWidget);
          expect(find.byKey(const Key('entropy_gauge')), findsNothing);
          expect(find.byKey(const Key('entropy_warning_badge')), findsNothing);
          expect(find.byKey(const Key('entropy_success_badge')), findsNothing);

          await tester.enterText(
            find.byKey(AppKeys.inputLocalFilePath),
            plainFile.path,
          );
          await tester.ensureVisible(find.byKey(AppKeys.btnLoadLocalFile));
          await tester.tap(find.byKey(AppKeys.btnLoadLocalFile));
          await tester.pumpAndSettleAsync();

          expect(find.byKey(const Key('entropy_gauge')), findsNothing);
          expect(find.byKey(const Key('entropy_warning_badge')), findsNothing);
          expect(find.byKey(const Key('entropy_success_badge')), findsNothing);

          final submitBtn = find.byKey(AppKeys.btnSubmitUpload);
          expect(tester.widget<ElevatedButton>(submitBtn).onPressed, isNotNull);
          await tester.ensureVisible(submitBtn);
          await tester.tap(submitBtn);
          await tester.pumpAndSettleAsync();

          expect(
            tester.takeException(),
            isNull,
            reason: 'Expected zero RenderFlex overflows in $shellName shell',
          );
          expect(uploadedItem, isNotNull);
          expect(
            uploadedItem!.sizeBytes.toInt(),
            equals(plainText.length + 48),
          );

          final wireKey = session.encodeWireObjectKey(
            key: 'notes.txt',
            bucket: bucket,
          );
          final storedWire = await tester.runAsync(
            () => mockServer.getStoredObjectBytes(bucket, wireKey),
          );
          expect(storedWire, isNotNull);
          expect(storedWire!.length, equals(plainText.length + 48));
          expect(
            storedWire.sublist(0, 4),
            equals(const [0x53, 0x33, 0x4E, 0x03]),
          );
        }
      },
    );
  });
}

class _StubFilePickerPlatform extends FilePickerPlatform {
  Future<PlatformFile?> Function()? onPickFile;

  @override
  Future<PlatformFile?> pickFile({
    String? dialogTitle,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Function(FilePickerStatus)? onFileLoading,
    int compressionQuality = 0,
    AndroidOptions androidOptions = const AndroidOptions(),
    DarwinOptions darwinOptions = const DarwinOptions(),
    WindowsOptions windowsOptions = const WindowsOptions(),
    LinuxOptions linuxOptions = const LinuxOptions(),
    WebOptions webOptions = const WebOptions(),
  }) async {
    final handler = onPickFile;
    if (handler != null) {
      return await handler();
    }
    return null;
  }
}

final class _StubPlatformFile extends PlatformFile {
  @override
  final String name;
  @override
  final Uri uri;
  final int? syncLength;
  final int? asyncLength;
  final Stream<Uint8List> Function()? streamFactory;
  final void Function()? onReadTriggered;

  _StubPlatformFile({
    required this.name,
    required this.uri,
    this.syncLength,
    int? asyncLength,
    this.streamFactory,
    this.onReadTriggered,
  }) : asyncLength = asyncLength ?? syncLength;

  @override
  XFile get xFile => XFile(uri.toString(), name: name);

  @override
  int? lengthSync() => syncLength;

  @override
  Future<int?> length() async => asyncLength;

  @override
  Future<Uint8List> readAsBytes() async {
    onReadTriggered?.call();
    final builder = BytesBuilder(copy: false);
    await for (final chunk in readAsByteStream()) {
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  @override
  Stream<Uint8List> readAsByteStream() {
    onReadTriggered?.call();
    final factory = streamFactory;
    if (factory != null) {
      return factory();
    }
    throw StateError('Unexpected stream read on _StubPlatformFile($name)');
  }
}
