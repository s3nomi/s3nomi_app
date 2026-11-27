import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/utils/web_runtime_config.dart';
import 'package:s3nomi_app/src/utils/zip_stream_writer.dart';

void main() {
  group('29.3, 29.17 & 29.25-29.28: Web Worker Caps, FSA Error Classification & ZIP Streaming', () {
    test('Mobile Safari / iPadOS / low-memory Web worker concurrency cap & File System Access error classification (29.3 #2, 29.17)', () {
      // iPhone Safari (6 cores) -> capped to 2
      expect(
        resolveRecommendedWebWorkerCount(
          userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1',
          hardwareConcurrency: 6,
          maxTouchPoints: 5,
        ),
        equals(2),
      );
      // iPadOS desktop-class UA ("Macintosh" + maxTouchPoints > 1) -> capped to 2
      expect(
        resolveRecommendedWebWorkerCount(
          userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15',
          hardwareConcurrency: 10,
          maxTouchPoints: 5,
        ),
        equals(2),
      );
      // Low-memory device (<= 4 GiB) -> capped to 2
      expect(
        resolveRecommendedWebWorkerCount(
          userAgent: 'Mozilla/5.0 (X11; CrOS x86_64) Chrome/131.0',
          hardwareConcurrency: 8,
          deviceMemoryGb: 4.0,
        ),
        equals(2),
      );
      // 32-core desktop -> capped to 4
      expect(
        resolveRecommendedWebWorkerCount(
          userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0',
          hardwareConcurrency: 32,
          deviceMemoryGb: 64.0,
        ),
        equals(4),
      );
      // Missing hardwareConcurrency (privacy browser) -> defaults safely without throwing
      expect(
        resolveRecommendedWebWorkerCount(
          userAgent: 'Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0',
          hardwareConcurrency: null,
        ),
        equals(4),
      );

      // 29.17: AbortError from showSaveFilePicker / showDirectoryPicker is userCancelled (no error snackbar)
      expect(
        classifyWebPickerFailure(
          errorName: 'AbortError',
          errorMessage: 'The user aborted a request.',
        ),
        equals(WebPickerFailureKind.userCancelled),
      );
      // SecurityError / expired user gesture / NotSupportedError -> fallback to Blob / webkitdirectory
      expect(
        classifyWebPickerFailure(
          errorName: 'SecurityError',
          errorMessage:
              'Must be handling a user gesture to show a file picker.',
        ),
        equals(WebPickerFailureKind.unsupportedOrBlocked),
      );
      expect(
        classifyWebPickerFailure(
          errorName: 'NotSupportedError',
          errorMessage: 'showDirectoryPicker is not supported',
        ),
        equals(WebPickerFailureKind.unsupportedOrBlocked),
      );
      // 29.66: NotAllowedError (Brave / enterprise FSA block) & showOpenFilePicker type errors fall back cleanly
      expect(
        classifyWebPickerFailure(
          errorName: 'NotAllowedError',
          errorMessage: 'The request is not allowed by the user agent or the platform in the current context.',
        ),
        equals(WebPickerFailureKind.unsupportedOrBlocked),
      );
      expect(
        classifyWebPickerFailure(
          errorName: 'TypeError',
          errorMessage: 'window.showOpenFilePicker is not a function',
        ),
        equals(WebPickerFailureKind.unsupportedOrBlocked),
      );
      // Genuine disk full / QuotaExceededError -> surfaced as real error
      expect(
        classifyWebPickerFailure(
          errorName: 'QuotaExceededError',
          errorMessage: 'The requested operation would exceed storage quota.',
        ),
        equals(WebPickerFailureKind.otherError),
      );
    });

    test('ZipStreamWriter streams nested UTF-8 files, empty folders, zeroizes input chunks, and extracts cleanly via Python zipfile', () async {
      // IEEE 802.3 standard CRC-32 check vector: "123456789" -> 0xCBF43926
      final crc = Crc32Accumulator()
        ..add(Uint8List.fromList('1234'.codeUnits))
        ..add(Uint8List.fromList('56789'.codeUnits));
      expect(crc.value, equals(0xCBF43926));

      // Path traversal rejection
      expect(
        () => sanitizeZipEntryPath('../etc/passwd', isDirectory: false),
        throwsArgumentError,
      );
      expect(
        () => sanitizeZipEntryPath('vault/./secret.txt', isDirectory: false),
        throwsArgumentError,
      );
      expect(
        sanitizeZipEntryPath(
          '/vault//nested\\rapport_été.txt',
          isDirectory: false,
        ),
        equals('vault/nested/rapport_été.txt'),
      );

      final outBuilder = BytesBuilder(copy: false);
      final writer = ZipStreamWriter(onChunk: (seg) => outBuilder.add(seg));

      await writer.addDirectory('project_vault/');
      await writer.addDirectory('project_vault/empty_dir/');

      final chunk1 = Uint8List.fromList(utf8.encode('Hello from chunk 1 — '));
      final chunk2 = Uint8List.fromList(
        utf8.encode('and UTF-8 chunk 2 (été 🔒)!'),
      );
      final expectedText = 'Hello from chunk 1 — and UTF-8 chunk 2 (été 🔒)!';
      final expectedBytes = utf8.encode(expectedText);

      int step = 0;
      await writer.writeFileFromChunkReader(
        relativeFilePath: 'project_vault/docs/sub/rapport_été.txt',
        expectedUncompressedSize: expectedBytes.length,
        readNextChunk: () async {
          step++;
          if (step == 1) return chunk1;
          if (step == 2) return chunk2;
          return null;
        },
      );

      // Caller plaintext chunks must be zeroized immediately after consumption!
      expect(chunk1.every((b) => b == 0), isTrue);
      expect(chunk2.every((b) => b == 0), isTrue);

      // Also include a 0-byte file
      await writer.writeFileFromChunkReader(
        relativeFilePath: 'project_vault/zero.bin',
        expectedUncompressedSize: 0,
        readNextChunk: () async => null,
      );

      await writer.finish();
      final zipArchiveBytes = outBuilder.takeBytes();

      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_zip_verify_');
      try {
        final zipPath = '${tmpDir.path}/bundle.zip';
        File(zipPath).writeAsBytesSync(zipArchiveBytes);

        final pyRes = Process.runSync('python3', <String>[
          '-c',
          '''
import json, sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'r') as zf:
    bad = zf.testzip()
    assert bad is None, f"CRC mismatch on {bad}"
    names = zf.namelist()
    txt = zf.read('project_vault/docs/sub/rapport_été.txt').decode('utf-8')
    zero = zf.read('project_vault/zero.bin')
    print(json.dumps({"names": names, "txt": txt, "zero_len": len(zero)}))
''',
          zipPath,
        ]);
        expect(
          pyRes.exitCode,
          equals(0),
          reason: 'python3 zipfile failed: ${pyRes.stderr}',
        );
        final decoded =
            jsonDecode((pyRes.stdout as String).trim()) as Map<String, dynamic>;
        final names = (decoded['names'] as List<dynamic>).cast<String>();
        expect(names, contains('project_vault/'));
        expect(names, contains('project_vault/empty_dir/'));
        expect(names, contains('project_vault/docs/sub/rapport_été.txt'));
        expect(names, contains('project_vault/zero.bin'));
        expect(decoded['txt'], equals(expectedText));
        expect(decoded['zero_len'], equals(0));
      } finally {
        tmpDir.deleteSync(recursive: true);
      }
    });

    test('ZipStreamWriter emits valid ZIP64 EOCD + Locator when entry count >= 65535', () async {
      final outBuilder = BytesBuilder(copy: false);
      final writer = ZipStreamWriter(onChunk: (seg) => outBuilder.add(seg));

      for (int i = 0; i < 65536; i++) {
        await writer.addDirectory('d/$i/');
      }
      await writer.finish();
      final zip64Bytes = outBuilder.takeBytes();

      final tmpDir = Directory.systemTemp.createTempSync(
        's3nomi_zip64_verify_',
      );
      try {
        final zipPath = '${tmpDir.path}/many_entries.zip';
        File(zipPath).writeAsBytesSync(zip64Bytes);

        final pyRes = Process.runSync('python3', <String>[
          '-c',
          '''
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'r') as zf:
    names = zf.namelist()
    assert len(names) == 65536, f"expected 65536, got {len(names)}"
    assert names[0] == "d/0/" and names[-1] == "d/65535/"
print("OK_ZIP64_65536")
''',
          zipPath,
        ]);
        expect(
          pyRes.exitCode,
          equals(0),
          reason: 'python3 ZIP64 check failed: ${pyRes.stderr}',
        );
        expect((pyRes.stdout as String).trim(), equals('OK_ZIP64_65536'));
      } finally {
        tmpDir.deleteSync(recursive: true);
      }
    });
  });
}
