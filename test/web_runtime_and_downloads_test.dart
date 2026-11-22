import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/utils/web_runtime_config.dart';
import 'package:s3nomi_app/src/utils/zip_stream_writer.dart';

/// Parses the WASM binary Import Section (`sectionId == 2`) to extract the imported
/// shared `WebAssembly.Memory` `(flags, initialPages, maxPages)` limits directly from
/// `web/pkg/rust_lib_s3nomi_app_bg.wasm`.
({int flags, int initialPages, int? maxPages})? _readWasmImportedMemoryLimits(
  Uint8List wasmBytes,
) {
  if (wasmBytes.length < 8) return null;
  // Magic `\0asm` + version `1`
  if (wasmBytes[0] != 0x00 ||
      wasmBytes[1] != 0x61 ||
      wasmBytes[2] != 0x73 ||
      wasmBytes[3] != 0x6D) {
    return null;
  }

  int offset = 8;
  int readUleb128() {
    int result = 0;
    int shift = 0;
    while (offset < wasmBytes.length) {
      final byte = wasmBytes[offset++];
      result |= (byte & 0x7F) << shift;
      if ((byte & 0x80) == 0) break;
      shift += 7;
    }
    return result;
  }

  String readName() {
    final len = readUleb128();
    final str = utf8.decode(wasmBytes.sublist(offset, offset + len));
    offset += len;
    return str;
  }

  while (offset < wasmBytes.length) {
    final sectionId = wasmBytes[offset++];
    final sectionSize = readUleb128();
    final sectionEnd = offset + sectionSize;
    if (sectionId == 2) {
      final importCount = readUleb128();
      for (int i = 0; i < importCount; i++) {
        readName(); // module name
        final fieldName = readName();
        final descKind = wasmBytes[offset++];
        if (descKind == 0x02) {
          // Memory type: flags (0x00=min, 0x01=min+max, 0x03=shared min+max)
          final flags = readUleb128();
          final initial = readUleb128();
          final hasMax = (flags & 0x01) != 0;
          final max = hasMax ? readUleb128() : null;
          if (fieldName == 'memory') {
            return (flags: flags, initialPages: initial, maxPages: max);
          }
        } else if (descKind == 0x00) {
          readUleb128(); // func typeidx
        } else if (descKind == 0x01) {
          offset++; // reftype
          final tFlags = readUleb128();
          readUleb128();
          if ((tFlags & 0x01) != 0) readUleb128();
        } else if (descKind == 0x03) {
          offset += 2; // valtype + mutability
        }
      }
    }
    offset = sectionEnd;
  }
  return null;
}

void main() {
  group('29.3, 29.17 & 29.25-29.28: Web Runtime, COI Service Worker, 256 MiB WASM, CORS & ZIP Streaming', () {
    test('web/mini-coi.js, web/flutter_service_worker.js, web/index.html, and web/manifest.json prevent SW eviction & premature boot', () {
      final indexHtml = File('web/index.html').readAsStringSync();
      final miniCoi = File('web/mini-coi.js').readAsStringSync();
      final customFlutterSw = File('web/flutter_service_worker.js').readAsStringSync();
      final manifestJson =
          jsonDecode(File('web/manifest.json').readAsStringSync()) as Map<String, dynamic>;

      // 1. Custom flutter_service_worker.js overrides Flutter's self-unregistering stub with COI
      expect(customFlutterSw, contains("importScripts('mini-coi.js')"));
      expect(customFlutterSw.contains('registration.unregister'), isFalse);

      // 2. mini-coi.js purges legacy Flutter offline caches without unregistering itself and injects COOP/COEP
      expect(miniCoi, contains('flutter-app-manifest'));
      expect(miniCoi, contains('flutter-temp-cache'));
      expect(miniCoi, contains('flutter-app-cache'));
      expect(miniCoi.contains('registration.unregister'), isFalse);
      expect(miniCoi, contains("'Cross-Origin-Opener-Policy', 'same-origin'"));
      expect(miniCoi, contains("'Cross-Origin-Embedder-Policy', 'require-corp'"));
      expect(miniCoi, contains('reqUrl.origin !== globalScope.location.origin'));

      // 3. index.html does NOT boot prematurely merely because an old non-COI SW controller is attached
      expect(indexHtml.contains('navigator.serviceWorker.controller != null'), isFalse);
      expect(
        indexHtml,
        contains('if (window.crossOriginIsolated || !navigator.serviceWorker || coiReloadAttempted)'),
      );

      // 4. Production S3nomi Web metadata (no boilerplate s3nomi_app / "A new Flutter project.")
      expect(indexHtml, contains('<title>S3nomi</title>'));
      expect(indexHtml, contains('content="S3nomi"'));
      expect(indexHtml.contains('A new Flutter project.'), isFalse);
      expect(manifestJson['name'], equals('S3nomi'));
      expect(manifestJson['short_name'], equals('S3nomi'));
      expect('${manifestJson['description']}'.contains('A new Flutter project'), isFalse);
    });

    test('Shared WebAssembly.Memory is bounded to 4096 pages (256 MiB) in both JS glue and compiled .wasm binary', () {
      final buildScript = File('tool/build_web_wasm.sh');
      expect(buildScript.existsSync(), isTrue);
      final buildScriptSrc = buildScript.readAsStringSync();
      expect(buildScriptSrc, contains('MAX_WASM_MEMORY_BYTES=268435456'));
      expect(buildScriptSrc, contains('--max-memory=\${MAX_WASM_MEMORY_BYTES}'));

      final syntaxCheck = Process.runSync('bash', <String>['-n', 'tool/build_web_wasm.sh']);
      expect(syntaxCheck.exitCode, equals(0), reason: '${syntaxCheck.stderr}');
      final driveSyntax = Process.runSync('bash', <String>['-n', 'tool/drive_chrome.sh']);
      expect(driveSyntax.exitCode, equals(0), reason: '${driveSyntax.stderr}');

      final wasmJs = File('web/pkg/rust_lib_s3nomi_app.js').readAsStringSync();
      expect(wasmJs.contains('maximum:16384'), isFalse);
      expect(
        RegExp(r'new WebAssembly\.Memory\(\{[^}]*maximum:\s*4096\b[^}]*shared:\s*true').hasMatch(wasmJs),
        isTrue,
        reason: 'web/pkg/rust_lib_s3nomi_app.js must cap shared WebAssembly.Memory to 4096 pages (256 MiB)',
      );

      final wasmBytes = File('web/pkg/rust_lib_s3nomi_app_bg.wasm').readAsBytesSync();
      final memLimits = _readWasmImportedMemoryLimits(wasmBytes);
      expect(memLimits, isNotNull, reason: 'Expected imported shared memory in .wasm binary');
      // flags == 0x03 means shared (0x02) + has maximum (0x01)
      expect(memLimits!.flags & 0x03, equals(0x03));
      expect(memLimits.maxPages, equals(kExpectedSharedWasmMaxPages));
    });

    test('Production Nginx and Caddy reverse-proxy configs enforce COOP/COEP and expose all required S3nomi CORS headers', () {
      final nginxConf = File('deploy/nginx/s3nomi.conf').readAsStringSync();
      final caddyConf = File('deploy/caddy/Caddyfile').readAsStringSync();
      final webTestServers = File('test_driver/web_test_servers.dart').readAsStringSync();

      const requiredExposedHeaders = <String>[
        'etag',
        'content-range',
        'accept-ranges',
        'content-length',
        'x-amz-request-id',
        'x-amz-meta-datamap',
        'x-amz-meta-batch-offset',
        'x-amz-meta-file-length',
        'x-s3nomi-tenant-id',
        'x-s3nomi-tenant-used-bytes',
        'x-s3nomi-tenant-quota-bytes',
        'x-s3nomi-tenant-monthly-used-bytes',
        'x-s3nomi-tenant-monthly-quota-bytes',
      ];

      for (final (label, conf) in <_NamedConf>[
        ('deploy/nginx/s3nomi.conf', nginxConf),
        ('deploy/caddy/Caddyfile', caddyConf),
      ]) {
        final lower = conf.toLowerCase();
        expect(lower, contains('cross-origin-opener-policy'), reason: label);
        expect(lower, contains('same-origin'), reason: label);
        expect(lower, contains('cross-origin-embedder-policy'), reason: label);
        expect(lower, contains('require-corp'), reason: label);
        expect(lower, contains('cross-origin-resource-policy'), reason: label);
        expect(lower, contains('cross-origin'), reason: label);
        expect(lower, contains('cache-control'), reason: label);
        expect(lower, contains('access-control-expose-headers'), reason: label);
        // Must NEVER rely on non-standard `x-s3nomi-*` prefix wildcard in header directives
        for (final line in conf.split('\n')) {
          final trimmed = line.trim();
          if (trimmed.startsWith('#')) continue;
          expect(
            trimmed.toLowerCase().contains('x-s3nomi-*'),
            isFalse,
            reason: '$label must enumerate x-s3nomi-tenant-* headers explicitly instead of x-s3nomi-*',
          );
        }
        for (final h in requiredExposedHeaders) {
          expect(lower, contains(h), reason: '$label missing exposed header $h');
        }
      }

      final lowerMock = webTestServers.toLowerCase();
      for (final h in requiredExposedHeaders) {
        expect(lowerMock, contains(h), reason: 'web_test_servers.dart missing exposed header $h');
      }
    });

    test('Mobile Safari / iPadOS / low-memory Web worker concurrency cap & File System Access error classification (29.3 #2, 29.17)', () {
      // iPhone Safari (6 cores) -> capped to 2
      expect(
        resolveRecommendedWebWorkerCount(
          userAgent:
              'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1',
          hardwareConcurrency: 6,
          maxTouchPoints: 5,
        ),
        equals(2),
      );
      // iPadOS desktop-class UA ("Macintosh" + maxTouchPoints > 1) -> capped to 2
      expect(
        resolveRecommendedWebWorkerCount(
          userAgent:
              'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15',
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
          errorMessage: 'Must be handling a user gesture to show a file picker.',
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
          errorMessage:
              'The request is not allowed by the user agent or the platform in the current context.',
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
        sanitizeZipEntryPath('/vault//nested\\rapport_été.txt', isDirectory: false),
        equals('vault/nested/rapport_été.txt'),
      );

      final outBuilder = BytesBuilder(copy: false);
      final writer = ZipStreamWriter(
        onChunk: (seg) => outBuilder.add(seg),
      );

      await writer.addDirectory('project_vault/');
      await writer.addDirectory('project_vault/empty_dir/');

      final chunk1 = Uint8List.fromList(utf8.encode('Hello from chunk 1 — '));
      final chunk2 = Uint8List.fromList(utf8.encode('and UTF-8 chunk 2 (été 🔒)!'));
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
        expect(pyRes.exitCode, equals(0), reason: 'python3 zipfile failed: ${pyRes.stderr}');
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
      final writer = ZipStreamWriter(
        onChunk: (seg) => outBuilder.add(seg),
      );

      for (int i = 0; i < 65536; i++) {
        await writer.addDirectory('d/$i/');
      }
      await writer.finish();
      final zip64Bytes = outBuilder.takeBytes();

      final tmpDir = Directory.systemTemp.createTempSync('s3nomi_zip64_verify_');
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
        expect(pyRes.exitCode, equals(0), reason: 'python3 ZIP64 check failed: ${pyRes.stderr}');
        expect((pyRes.stdout as String).trim(), equals('OK_ZIP64_65536'));
      } finally {
        tmpDir.deleteSync(recursive: true);
      }
    });
  });
}

typedef _NamedConf = (String, String);
