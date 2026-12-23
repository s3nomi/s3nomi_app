import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/errors.dart';
import 'package:s3nomi_app/src/utils/oob_wasm_error_parser.dart';
import 'package:s3nomi_app/src/utils/s3nomi_error_formatter.dart';
import 'package:s3nomi_app/src/utils/web_runtime_config.dart';
import 'package:s3nomi_app/src/utils/zip_stream_writer.dart';

void main() {
  group('Web Worker Caps, File System Access Error Classification & ZIP Streaming', () {
    test('Mobile Safari / iPadOS / low-memory Web worker concurrency cap & File System Access error classification', () {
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

    test('web/mini-coi.js captures currentScript synchronously, bypasses HTTP cache on register, and handles SW lifecycle in Node VM', () {
      final checkRes = Process.runSync('node', const [
        '--check',
        'web/mini-coi.js',
      ]);
      expect(
        checkRes.exitCode,
        equals(0),
        reason: 'node --check web/mini-coi.js failed: ${checkRes.stderr}',
      );

      final nodeRes = Process.runSync('node', <String>[
        '-e',
        r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const miniCoiSrc = fs.readFileSync(process.argv[1], 'utf8');

function makeStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem(k) { return map.has(k) ? map.get(k) : null; },
    setItem(k, v) { map.set(k, String(v)); },
    removeItem(k) { map.delete(k); },
    _map: map,
  };
}

async function flushMicrotasks() {
  await new Promise((r) => setTimeout(r, 15));
}

(async () => {
  // 1. When crossOriginIsolated === true, reload marker is cleared and no legacy SW migration runs (45.4).
  {
    const registerCalls = [];
    const storage = makeStorage({ __s3nomi_coi_reloaded: '1' });
    const ctx = {
      crossOriginIsolated: true,
      sessionStorage: storage,
      location: { reload() { throw new Error('unexpected reload'); } },
      document: {
        currentScript: {
          src: 'https://app.example/mini-coi.js',
          getAttribute: (name) => (name === 'scope' ? '/vault/' : null),
        },
      },
      navigator: {
        serviceWorker: {
          register: (url, opts) => {
            registerCalls.push({ url, opts });
            return Promise.resolve({});
          },
        },
      },
    };
    ctx.self = ctx;
    vm.runInNewContext(miniCoiSrc, ctx);
    ctx.document.currentScript = null;
    await flushMicrotasks();

    assert.equal(storage.getItem('__s3nomi_coi_reloaded'), null);
    assert.equal(registerCalls.length, 0);
  }

  // 2. When mini-coi.js is already the active SW under crossOriginIsolated, do not re-register.
  {
    const registerCalls = [];
    const ctx = {
      crossOriginIsolated: true,
      sessionStorage: makeStorage(),
      location: { reload() {} },
      document: {
        currentScript: {
          src: 'https://app.example/mini-coi.js',
          getAttribute: () => null,
        },
      },
      navigator: {
        serviceWorker: {
          getRegistration: () => Promise.resolve({
            active: { scriptURL: 'https://app.example/mini-coi.js' },
          }),
          register: (url, opts) => {
            registerCalls.push({ url, opts });
            return Promise.resolve({});
          },
        },
      },
    };
    ctx.self = ctx;
    vm.runInNewContext(miniCoiSrc, ctx);
    ctx.document.currentScript = null;
    await flushMicrotasks();
    assert.equal(registerCalls.length, 0);
  }

  // 3. Null currentScript is safely tolerated in both isolated and non-isolated branches.
  for (const isolated of [true, false]) {
    const registerCalls = [];
    const ctx = {
      crossOriginIsolated: isolated,
      sessionStorage: makeStorage(),
      location: { reload() {} },
      document: { currentScript: null },
      navigator: {
        serviceWorker: {
          addEventListener() {},
          getRegistration: () => Promise.resolve({
            active: { scriptURL: 'https://app.example/flutter_service_worker.js' },
          }),
          register: (url, opts) => {
            registerCalls.push({ url, opts });
            return Promise.resolve({});
          },
        },
      },
    };
    ctx.self = ctx;
    vm.runInNewContext(miniCoiSrc, ctx);
    await flushMicrotasks();
    assert.equal(registerCalls.length, 0);
  }

  // 4. Non-isolated registration passes updateViaCache: 'none', exposes registration promise,
  // and reloads at most once across active-without-controller and controllerchange.
  {
    const registerCalls = [];
    const listeners = {};
    let reloadCount = 0;
    const storage = makeStorage();
    const ctx = {
      crossOriginIsolated: false,
      sessionStorage: storage,
      location: { reload() { reloadCount += 1; } },
      document: {
        currentScript: {
          src: 'https://app.example/mini-coi.js',
          getAttribute: () => null,
        },
      },
      navigator: {
        serviceWorker: {
          controller: null,
          addEventListener(type, fn) {
            listeners[type] = listeners[type] || [];
            listeners[type].push(fn);
          },
          register: (url, opts) => {
            registerCalls.push({ url, opts });
            return Promise.resolve({ active: { scriptURL: url } });
          },
        },
      },
    };
    ctx.self = ctx;
    vm.runInNewContext(miniCoiSrc, ctx);
    ctx.document.currentScript = null;
    await flushMicrotasks();
    for (const fn of listeners.controllerchange || []) {
      fn();
    }

    assert.equal(registerCalls.length, 1);
    assert.equal(registerCalls[0].url, 'https://app.example/mini-coi.js');
    assert.equal(registerCalls[0].opts.scope, '.');
    assert.equal(registerCalls[0].opts.updateViaCache, 'none');
    assert.equal(typeof ctx.__s3nomiCoiRegistration?.then, 'function');
    assert.equal(reloadCount, 1);
    assert.equal(storage.getItem('__s3nomi_coi_reloaded'), '1');
  }

  // 5. WorkerGlobalScope (document === undefined): install, activate cache purge, and COOP/COEP fetch headers.
  {
    const swListeners = {};
    const deletedCaches = [];
    let skipWaitingCalled = false;
    let claimed = false;

    class MockHeaders {
      constructor(init = {}) {
        this._map = new Map();
        if (init instanceof MockHeaders) {
          for (const [k, v] of init._map.entries()) this._map.set(k, v);
        } else {
          for (const [k, v] of Object.entries(init)) this._map.set(k.toLowerCase(), v);
        }
      }
      has(k) { return this._map.has(k.toLowerCase()); }
      set(k, v) { this._map.set(k.toLowerCase(), v); }
      get(k) { return this._map.get(k.toLowerCase()) || null; }
    }

    class MockResponse {
      constructor(body, init = {}) {
        this.body = body;
        this.status = init.status ?? 200;
        this.statusText = init.statusText ?? 'OK';
        this.headers = init.headers instanceof MockHeaders ? init.headers : new MockHeaders(init.headers);
      }
      static error() { return new MockResponse(null, { status: 0 }); }
    }

    const ctx = {
      URL,
      Headers: MockHeaders,
      Response: MockResponse,
      location: { origin: 'https://app.example' },
      caches: {
        delete(name) {
          deletedCaches.push(name);
          return Promise.resolve(true);
        },
      },
      skipWaiting() { skipWaitingCalled = true; },
      clients: {
        claim() {
          claimed = true;
          return Promise.resolve();
        },
      },
      addEventListener(type, fn) { swListeners[type] = fn; },
      fetch: () => Promise.resolve(new MockResponse('wasm-bytes', {
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'application/wasm' },
      })),
    };
    ctx.self = ctx;
    vm.runInNewContext(miniCoiSrc, ctx);

    swListeners.install();
    assert.equal(skipWaitingCalled, true);

    let activateWait;
    swListeners.activate({ waitUntil(p) { activateWait = p; } });
    await activateWait;
    assert.deepEqual([...deletedCaches], []);
    assert.equal(claimed, true);

    let sameOriginPromise;
    swListeners.fetch({
      request: { url: 'https://app.example/pkg/rust_lib_s3nomi_app_bg.wasm', mode: 'cors', cache: 'default' },
      respondWith(p) { sameOriginPromise = p; },
    });
    const sameOriginResp = await sameOriginPromise;
    assert.equal(sameOriginResp.headers.get('Cross-Origin-Opener-Policy'), 'same-origin');
    assert.equal(sameOriginResp.headers.get('Cross-Origin-Embedder-Policy'), 'require-corp');
    assert.equal(sameOriginResp.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
    assert.equal(sameOriginResp.headers.get('Cache-Control'), 'no-cache, must-revalidate');

    let oobSidecarPromise;
    swListeners.fetch({
      request: { url: 'https://app.example/pkg-oob/s3nomi_oob_wasm_bg.wasm', mode: 'cors', cache: 'default' },
      respondWith(p) { oobSidecarPromise = p; },
    });
    const oobSidecarResp = await oobSidecarPromise;
    assert.equal(oobSidecarResp.headers.get('Cross-Origin-Opener-Policy'), 'same-origin');
    assert.equal(oobSidecarResp.headers.get('Cross-Origin-Embedder-Policy'), 'require-corp');
    assert.equal(oobSidecarResp.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
    assert.equal(oobSidecarResp.headers.get('Cache-Control'), 'no-cache, must-revalidate');

    let crossOriginResponded = false;
    swListeners.fetch({
      request: { url: 'https://other.example/file.js', mode: 'cors', cache: 'default' },
      respondWith() { crossOriginResponded = true; },
    });
    assert.equal(crossOriginResponded, false);
  }

  console.log('OK_MINI_COI_BEHAVIOR');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
''',
        'web/mini-coi.js',
      ]);
      expect(
        nodeRes.exitCode,
        equals(0),
        reason:
            'Node mini-coi.js behavioral test failed:\n${nodeRes.stdout}\n${nodeRes.stderr}',
      );
      expect((nodeRes.stdout as String).trim(), equals('OK_MINI_COI_BEHAVIOR'));
    });

    test('web/coi_bootstrap.js & web/index.html COI bootstrap avoids 1800ms race, awaits SW readiness/rejection, and surfaces DOM diagnostic when non-isolated', () {
      final indexHtml = File('web/index.html').readAsStringSync();
      final scriptTags = RegExp(
        r'<script\b([^>]*)>([\s\S]*?)</script>',
        caseSensitive: false,
      ).allMatches(indexHtml).toList();
      expect(scriptTags, isNotEmpty);
      for (final m in scriptTags) {
        expect(
          RegExp(r'\bsrc\s*=', caseSensitive: false).hasMatch(m.group(1)!),
          isTrue,
          reason: 'web/index.html <script> tag must have src=: ${m.group(0)}',
        );
        expect(
          m.group(2)!.trim(),
          isEmpty,
          reason: 'web/index.html <script> tags must not contain inline code',
        );
      }
      expect(
        RegExp(
          r'<[a-z][^>]*\bon[a-z]+\s*=',
          caseSensitive: false,
        ).hasMatch(indexHtml),
        isFalse,
        reason: 'web/index.html must contain zero inline on*= event handlers',
      );
      expect(
        indexHtml,
        contains('<script src="coi_bootstrap.js" defer></script>'),
      );

      final coiBootstrapFile = File('web/coi_bootstrap.js');
      expect(coiBootstrapFile.existsSync(), isTrue);
      final checkRes = Process.runSync('node', <String>[
        '--check',
        'web/coi_bootstrap.js',
      ]);
      expect(
        checkRes.exitCode,
        equals(0),
        reason: 'node --check web/coi_bootstrap.js failed: ${checkRes.stderr}',
      );
      final bodyScript = coiBootstrapFile.readAsStringSync();

      final nodeRes = Process.runSync('node', <String>[
        '-e',
        r'''
const assert = require('node:assert/strict');
const vm = require('node:vm');

const scriptSrc = process.argv[1];
// Compile check first
new vm.Script(scriptSrc);

function createFakeEnv(options = {}) {
  let nextTimerId = 1;
  const timers = new Map();
  let nowMs = 0;

  function makeEl(tagName) {
    const el = {
      tagName: tagName.toUpperCase(),
      id: '',
      src: '',
      async: false,
      type: '',
      textContent: '',
      style: {},
      attributes: {},
      children: [],
      listeners: {},
      parentNode: null,
      setAttribute(k, v) { this.attributes[k] = String(v); },
      getAttribute(k) { return this.attributes[k] ?? null; },
      addEventListener(t, fn) {
        this.listeners[t] = this.listeners[t] || [];
        this.listeners[t].push(fn);
      },
      appendChild(child) {
        child.parentNode = this;
        this.children.push(child);
        return child;
      },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx >= 0) {
          this.children.splice(idx, 1);
          child.parentNode = null;
        }
        return child;
      },
    };
    return el;
  }

  function findById(node, id) {
    if (node.id === id) return node;
    for (const c of node.children) {
      const found = findById(c, id);
      if (found) return found;
    }
    return null;
  }

  const body = makeEl('body');
  const document = {
    body,
    documentElement: body,
    createElement: (tag) => makeEl(tag),
    getElementById: (id) => findById(body, id),
  };

  const sessionMap = new Map(Object.entries(options.sessionStorage || {}));
  const ctx = {
    document,
    sessionStorage: {
      getItem: (k) => (sessionMap.has(k) ? sessionMap.get(k) : null),
      setItem: (k, v) => sessionMap.set(k, String(v)),
      removeItem: (k) => sessionMap.delete(k),
    },
    navigator: options.navigator ?? {},
    setTimeout(fn, delay) {
      const id = nextTimerId++;
      timers.set(id, { id, fn, delay, runAt: nowMs + (delay || 0) });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
  };
  ctx.window = ctx;
  ctx.window.crossOriginIsolated = Boolean(options.crossOriginIsolated);
  if (options.coiRegistration !== undefined) {
    ctx.window.__s3nomiCoiRegistration = options.coiRegistration;
  }

  function runAtOrBefore(targetMs) {
    nowMs = targetMs;
    const due = [...timers.values()]
      .filter((t) => t.runAt <= nowMs)
      .sort((a, b) => a.runAt - b.runAt);
    for (const t of due) {
      if (timers.has(t.id)) {
        timers.delete(t.id);
        t.fn();
      }
    }
  }

  vm.runInNewContext(scriptSrc, ctx);

  return {
    ctx,
    body,
    timers,
    runAtOrBefore,
    bootScripts: () => body.children.filter((c) => c.tagName === 'SCRIPT' && c.src === 'flutter_bootstrap.js'),
    diagnostic: () => document.getElementById('s3nomi-coi-diagnostic'),
  };
}

async function flushMicrotasks() {
  await new Promise((r) => setTimeout(r, 10));
}

(async () => {
  // 1. crossOriginIsolated === true boots immediately with zero diagnostic and zero timers.
  {
    const env = createFakeEnv({
      crossOriginIsolated: true,
      navigator: { serviceWorker: { ready: new Promise(() => {}) } },
    });
    assert.equal(env.bootScripts().length, 1);
    assert.equal(env.diagnostic(), null);
    assert.equal(env.timers.size, 0);
  }

  // 2. coiReloadAttempted === true while still !crossOriginIsolated boots AND shows dismissible alert diagnostic.
  {
    const env = createFakeEnv({
      crossOriginIsolated: false,
      sessionStorage: { __s3nomi_coi_reloaded: '1' },
      navigator: { serviceWorker: { ready: new Promise(() => {}) } },
    });
    assert.equal(env.bootScripts().length, 1);
    const diag = env.diagnostic();
    assert.ok(diag);
    assert.equal(diag.getAttribute('role'), 'alert');
    assert.equal(diag.getAttribute('aria-live'), 'assertive');
    assert.equal(diag.style.backgroundColor, '#1b1f24');
    assert.equal(diag.style.color, '#ffffff');
    const titleEl = diag.children[0].children[0];
    assert.equal(titleEl.style.color, '#ffd54f');
    const dismissBtn = diag.children[0].children[1];
    assert.equal(dismissBtn.type, 'button');
    assert.equal(dismissBtn.textContent, 'Dismiss');
    assert.equal(dismissBtn.style.minWidth, '48px');
    assert.equal(dismissBtn.style.minHeight, '48px');
    dismissBtn.listeners.click[0]();
    assert.equal(env.diagnostic(), null);
  }

  // 3. !navigator.serviceWorker while !crossOriginIsolated boots AND shows diagnostic.
  {
    const env = createFakeEnv({
      crossOriginIsolated: false,
      navigator: {},
    });
    assert.equal(env.bootScripts().length, 1);
    assert.ok(env.diagnostic());
  }

  // 4. Slow SW (> 1800ms): does NOT schedule 1800ms timer, does NOT boot at 2500ms, falls back at 8000ms.
  {
    const never = new Promise(() => {});
    const env = createFakeEnv({
      crossOriginIsolated: false,
      coiRegistration: never,
      navigator: { serviceWorker: { ready: never } },
    });
    assert.equal(env.bootScripts().length, 0);
    const scheduledDelays = [...env.timers.values()].map((t) => t.delay);
    assert.ok(!scheduledDelays.includes(1800));
    assert.ok(scheduledDelays.includes(8000));

    env.runAtOrBefore(2500);
    assert.equal(env.bootScripts().length, 0);
    assert.equal(env.diagnostic(), null);

    env.runAtOrBefore(8000);
    assert.equal(env.bootScripts().length, 1);
    assert.ok(env.diagnostic());
  }

  // 5. Installing SW waits for statechange -> 'activated' + ready, clears 8000ms fallback, then falls back after post-ready grace if still not isolated.
  {
    let resolveReady;
    const readyPromise = new Promise((r) => { resolveReady = r; });
    const workerListeners = {};
    const worker = {
      state: 'installing',
      addEventListener(t, fn) { workerListeners[t] = fn; },
      removeEventListener(t) { delete workerListeners[t]; },
    };
    const env = createFakeEnv({
      crossOriginIsolated: false,
      coiRegistration: Promise.resolve({ installing: worker }),
      navigator: { serviceWorker: { ready: readyPromise } },
    });
    await flushMicrotasks();
    assert.equal(env.bootScripts().length, 0);

    worker.state = 'activated';
    workerListeners.statechange();
    resolveReady({});
    await flushMicrotasks();

    // Still waits 150ms grace for location.reload() before falling back
    assert.equal(env.bootScripts().length, 0);
    env.runAtOrBefore(150);
    assert.equal(env.bootScripts().length, 1);
    assert.ok(env.diagnostic());
    assert.equal(env.timers.size, 0);
  }

  // 6. Registration rejection falls back immediately without waiting 8000ms.
  {
    const rejected = Promise.reject(new Error('SW blocked'));
    rejected.catch(() => {});
    const env = createFakeEnv({
      crossOriginIsolated: false,
      coiRegistration: rejected,
      navigator: { serviceWorker: { ready: new Promise(() => {}) } },
    });
    await flushMicrotasks();
    assert.equal(env.bootScripts().length, 1);
    assert.ok(env.diagnostic());
    assert.equal(env.timers.size, 0);
  }

  console.log('OK_INDEX_HTML_COI_BOOTSTRAP');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
''',
        bodyScript,
      ]);
      expect(
        nodeRes.exitCode,
        equals(0),
        reason:
            'Node index.html COI bootstrap test failed:\n${nodeRes.stdout}\n${nodeRes.stderr}',
      );
      expect(
        (nodeRes.stdout as String).trim(),
        equals('OK_INDEX_HTML_COI_BOOTSTRAP'),
      );
    });

    test('platform_io_web.dart <= 15 lines, zero dart:js_interop_unsafe, and web_lifecycle.dart wires pagehide/beforeunload keepalive DELETE', () {
      final platformWebLines = File('lib/src/utils/platform_io_web.dart')
          .readAsLinesSync();
      expect(platformWebLines.length, lessThanOrEqualTo(15));
      expect(
        platformWebLines.join('\n'),
        contains("export 'web/web_lifecycle.dart';"),
      );

      final lifecycleSrc = File('lib/src/utils/web/web_lifecycle.dart')
          .readAsStringSync();
      expect(lifecycleSrc, contains('registerWebUnloadCancelHook'));
      expect(lifecycleSrc, contains("'pagehide'"));
      expect(lifecycleSrc, contains("'beforeunload'"));
      expect(lifecycleSrc, contains("method: 'DELETE'"));
      expect(lifecycleSrc, contains('keepalive: true'));
      expect(lifecycleSrc, contains('prepareActiveMultipartAbortRequests'));
      expect(lifecycleSrc, contains('cancelActiveTransfers'));
      expect(lifecycleSrc, isNot(contains('dart:js_interop_unsafe')));

      final domTypesSrc = File('lib/src/utils/web/fsa_dom_types.dart')
          .readAsStringSync();
      expect(domTypesSrc, contains('FetchHeaders'));
      expect(domTypesSrc, contains('FetchRequestInit'));
      expect(domTypesSrc, contains('jsFetch'));
      expect(domTypesSrc, isNot(contains('dart:js_interop_unsafe')));
    });

    test('32.1 compiled web/pkg WASM artifact streams XHR bodies in bounded windows under wasm32 ceilings', () {
      // Real-artifact integration test — no source-string inspection, no re-implementation
      // simulation. It exercises TWO compiled artifacts in Node with a mock `XMLHttpRequest`
      // on `globalThis`:
      //   * the SHIPPED `web/pkg/` bundle for release-surface hygiene: no `instanceof String`
      //     in the glue and ZERO `s3nomiIt*` test-hook exports in the shipped glue/WASM bytes
      //     (the `--cfg s3nomi_it_hooks` hooks must never leak into production artifacts),
      //   * the TEST-ONLY `test/web/pkg-it/` bundle (identical source compiled with
      //     `--cfg s3nomi_it_hooks` via `./tool/build_web_wasm_it.sh`, same 256 MiB
      //     shared-memory rustflags), whose thin hooks drive the genuine compiled Rust code
      //     paths end-to-end:
      //       - `wasm_http::RequestBuilder::send()` -> `ResponseBody` classification, including
      //         the primitive-string `Window` `x-user-defined` fallback discriminated by
      //         `typeof` (an `instanceof String` check yields an empty body),
      //       - `std::io::Read::read` streaming via bounded `Uint8Array::subarray(..).copy_to(..)`
      //         windows with observable WASM linear-memory headroom (a 24 MiB body streamed in
      //         64 KiB windows must grow the heap by < 4 MiB, while the same body buffered via
      //         `Response::bytes()` must grow it — proving the probe is meaningful),
      //       - `Response::bytes()` / `Response::text()` wasm32 ceilings (32 MiB control-plane /
      //         64 MiB buffered object) returning clean `objectTooLargeForBuffer` errors with the
      //         worker still responsive afterwards (no `panic = "abort"` allocator trap).
      final wasmPkg = File('web/pkg/rust_lib_s3nomi_app_bg.wasm');
      final glue = File('web/pkg/rust_lib_s3nomi_app.js');
      expect(
        wasmPkg.existsSync(),
        isTrue,
        reason:
            'web/pkg artifact missing — run ./tool/build_web_wasm.sh '
            '(or ./tool/dev.sh wasm) before the test suite',
      );
      expect(glue.existsSync(), isTrue);

      // `test/web/pkg-it/` is `.gitignore`d (ephemeral test-only bundle), so a fresh
      // developer checkout or the GitHub Actions `dart-analyze-and-test` job never has it
      // pre-built. Auto-build it here when the WASM toolchain is available, and defer
      // cleanly (skip) when `wasm-pack` / `flutter_rust_bridge_codegen` are absent or
      // `S3NOMI_SKIP_WASM=1` — `tool/dev.sh cmd_wasm --check` (CI `wasm-verification`,
      // which HAS wasm-pack) also runs `build_web_wasm_it.sh` + the Node test directly,
      // so the real-artifact path is always exercised somewhere in CI (`32.1`).
      final skipWasm = Platform.environment['S3NOMI_SKIP_WASM'] == '1';
      bool onPath(String exe) {
        final pathVar = Platform.environment['PATH'] ?? '';
        // NOTE: split on ':' (the PATH separator), NOT `Platform.pathSeparator`
        // (the FILE separator '/') — the latter yields one bogus entry, makes
        // `onPath` always false, and silently skips the auto-build (the exact
        // "silent-skip theater" the release gate rejects, `32.1`).
        return pathVar.split(':').any((dir) => File('$dir/$exe').existsSync());
      }

      final itWasmPkg = File('test/web/pkg-it/rust_lib_s3nomi_app_bg.wasm');
      final itGlue = File('test/web/pkg-it/rust_lib_s3nomi_app.js');
      final toolchainReady =
          onPath('wasm-pack') && onPath('flutter_rust_bridge_codegen');
      if (!itWasmPkg.existsSync() || !itGlue.existsSync()) {
        if (skipWasm || !toolchainReady) {
          return; // Deferred: no WASM toolchain in this environment (native-only CI).
        }
        final build = Process.runSync(
          './tool/build_web_wasm_it.sh',
          <String>[],
          runInShell: true,
        );
        expect(
          build.exitCode,
          equals(0),
          reason:
              './tool/build_web_wasm_it.sh failed while auto-building the test-only '
              'pkg-it artifact:\n${build.stdout}\n${build.stderr}',
        );
      }
      expect(itWasmPkg.existsSync(), isTrue);
      expect(itGlue.existsSync(), isTrue);

      final itRes = Process.runSync('node', <String>[
        'test/web/wasm_xhr_stream_it.mjs',
      ]);
      expect(
        itRes.exitCode,
        equals(0),
        reason:
            'Real-artifact WASM XHR integration test failed:\n'
            '${itRes.stdout}\n${itRes.stderr}',
      );
      expect((itRes.stdout as String).trim(), equals('OK_WASM_XHR_STREAM_IT'));
    });

    test('34.3 WebOobWebrtcClient uses typed dart:js_interop importModule without dart:js_interop_unsafe and OobWasmInteropCodec decodes wire tags & subpath URLs', () {
      final oobClientSrc = File('lib/src/utils/web/web_oob_webrtc_client.dart')
          .readAsStringSync();
      expect(oobClientSrc, contains('importModule('));
      expect(oobClientSrc, contains('openOobRangeReader'));
      expect(oobClientSrc, contains('readOobWireRange'));
      expect(oobClientSrc, contains('closeOobRangeReader'));
      expect(oobClientSrc, contains('scrubOobWebrtcCaches'));
      expect(oobClientSrc, isNot(contains('dart:js_interop_unsafe')));

      final subpathUrls = OobWasmInteropCodec.resolvePkgOobAssetUrls(
        documentBaseUri: 'https://vault.example.com/subpath/app/',
      );
      expect(
        subpathUrls.jsModuleUrl,
        equals(
          'https://vault.example.com/subpath/app/pkg-oob/s3nomi_oob_wasm.js',
        ),
      );
      expect(
        subpathUrls.wasmBinaryUrl,
        equals(
          'https://vault.example.com/subpath/app/pkg-oob/s3nomi_oob_wasm_bg.wasm',
        ),
      );

      final defaultUrls = OobWasmInteropCodec.resolvePkgOobAssetUrls();
      expect(defaultUrls.jsModuleUrl, equals('./pkg-oob/s3nomi_oob_wasm.js'));
      expect(
        defaultUrls.wasmBinaryUrl,
        equals('./pkg-oob/s3nomi_oob_wasm_bg.wasm'),
      );

      expect(
        OobWasmInteropCodec.normalizeCustomWebrtcSeeds(<String>[
          ' /ip4/1.2.3.4/udp/10001/webrtc-direct , /ip4/5.6.7.8/udp/10001/webrtc-direct\n/ip4/1.2.3.4/udp/10001/webrtc-direct ; ',
        ]),
        equals(<String>[
          '/ip4/1.2.3.4/udp/10001/webrtc-direct',
          '/ip4/5.6.7.8/udp/10001/webrtc-direct',
        ]),
      );

      for (final (wire, expectedCode) in <(String, S3nomiErrorCode)>[
        (
          '[s3nomi:outOfBandNotCommitted] Object still spooled',
          S3nomiErrorCode.outOfBandNotCommitted,
        ),
        (
          '[s3nomi:outOfBandUdpBlocked] All WebRTC seeds failed',
          S3nomiErrorCode.outOfBandUdpBlocked,
        ),
        (
          '[s3nomi:outOfBandP2PFailed] Chunk missing',
          S3nomiErrorCode.outOfBandP2PFailed,
        ),
        (
          '[s3nomi:outOfBandCoordinateInvalid] Window out of range',
          S3nomiErrorCode.outOfBandCoordinateInvalid,
        ),
        (
          '[s3nomi:invalidEndpoint] SSRF seed rejected',
          S3nomiErrorCode.invalidEndpoint,
        ),
        (
          'Error: [s3nomi:outOfBandUdpBlocked] All seeds failed',
          S3nomiErrorCode.outOfBandUdpBlocked,
        ),
        (
          'JavaScriptError: Error: [s3nomi:outOfBandNotCommitted] Object still spooled',
          S3nomiErrorCode.outOfBandNotCommitted,
        ),
      ]) {
        final decoded = OobWasmInteropCodec.decodeOobWasmException(
          rawMessage: wire,
        );
        expect(decoded, isA<S3nomiError>());
        expect((decoded as S3nomiError).code, equals(expectedCode));
        expect(decoded.message, isNot(contains('[s3nomi:')));
        expect(decoded.message, isNot(startsWith('Error:')));
      }

      final wrappedUdp = OobWasmInteropCodec.decodeOobWasmException(
        rawMessage: 'Error: [s3nomi:outOfBandUdpBlocked] All seeds failed',
      ) as S3nomiError;
      expect(wrappedUdp.code, equals(S3nomiErrorCode.outOfBandUdpBlocked));
      expect(wrappedUdp.message, equals('All seeds failed'));

      expect(
        OobWasmInteropCodec.decodeOobWasmException(
          rawMessage: '[s3nomi:cancelled] Transfer cancelled',
        ),
        isA<TransferCancelledException>(),
      );
      expect(
        OobWasmInteropCodec.decodeOobWasmException(
          rawMessage:
              'JavaScriptError: Error: [s3nomi:cancelled] Transfer cancelled',
        ),
        isA<TransferCancelledException>(),
      );
      expect(
        OobWasmInteropCodec.decodeOobWasmException(
          rawMessage: 'AbortError: The operation was aborted',
        ),
        isA<TransferCancelledException>(),
      );
      expect(
        OobWasmInteropCodec.decodeOobWasmException(
          errorName: 'AbortError',
          rawMessage: 'The operation was aborted',
        ),
        isA<TransferCancelledException>(),
      );
    });

    test('34.3 compiled web/pkg-oob WebRTC Direct WASM sidecar enforces <1.4 MiB single-threaded isolation, OutOfBandUdpBlocked detection, child DataMap unwrapping, and 4-chunk selective range reads', () {
      final oobWasm = File('web/pkg-oob/s3nomi_oob_wasm_bg.wasm');
      final oobGlue = File('web/pkg-oob/s3nomi_oob_wasm.js');
      expect(
        oobWasm.existsSync(),
        isTrue,
        reason:
            'web/pkg-oob artifact missing — run ./tool/build_oob_wasm.sh '
            '(or ./tool/dev.sh wasm) before the test suite',
      );
      expect(oobGlue.existsSync(), isTrue);
      expect(oobWasm.lengthSync(), lessThanOrEqualTo(1468006));

      final skipWasm = Platform.environment['S3NOMI_SKIP_WASM'] == '1';
      bool onPath(String exe) {
        final pathVar = Platform.environment['PATH'] ?? '';
        return pathVar.split(':').any((dir) => File('$dir/$exe').existsSync());
      }

      final itOobWasm = File('test/web/pkg-oob-it/s3nomi_oob_wasm_bg.wasm');
      final itOobGlue = File('test/web/pkg-oob-it/s3nomi_oob_wasm.js');
      if (!itOobWasm.existsSync() || !itOobGlue.existsSync()) {
        if (skipWasm || !onPath('wasm-pack')) {
          return;
        }
        final build = Process.runSync(
          './tool/build_oob_wasm_it.sh',
          <String>[],
          runInShell: true,
        );
        expect(
          build.exitCode,
          equals(0),
          reason:
              './tool/build_oob_wasm_it.sh failed while auto-building test-only '
              'pkg-oob-it artifact:\n${build.stdout}\n${build.stderr}',
        );
      }
      expect(itOobWasm.existsSync(), isTrue);
      expect(itOobGlue.existsSync(), isTrue);

      final itRes = Process.runSync('node', <String>[
        'test/web/wasm_oob_range_it.mjs',
      ]);
      expect(
        itRes.exitCode,
        equals(0),
        reason:
            'Real-artifact WebRTC OOB WASM integration test failed:\n'
            '${itRes.stdout}\n${itRes.stderr}',
      );
      expect((itRes.stdout as String).trim(), equals('OK_WASM_OOB_RANGE_IT'));
    });

    test('35.2 standalone web/share.{html,js} enforces 6-locale parity, OpSec Tor/VPN notice, HTTP 451 notice, zero gateway fallback, and LAN-SSRF guard', () {
      final html = File('web/share.html').readAsStringSync();
      final js = File('web/share.js').readAsStringSync();
      final shareCapsuleRs = File('rust/s3nomi_oob_wasm/src/share_capsule.rs')
          .readAsStringSync();

      for (final locale in const <String>['en', 'es', 'ar', 'zh', 'ru', 'hi']) {
        expect(html, contains('value="$locale"'));
        expect(js, contains("\n$locale:'"));
      }
      expect(js, contains("new Set(['ar'])"));
      expect(js, contains("referrerPolicy:'no-referrer'"));
      expect(js, contains("credentials:'omit'"));
      expect(js, contains('res.status === 451'));
      expect(js, contains('ShareLinkDisabledLegal'));
      expect(js, contains('outOfBandUdpBlocked'));
      expect(js, contains('s3nomi://share/'));
      expect(js, contains('validateShareSdpAndIce'));
      expect(js, contains("'setRemoteDescription'"));
      expect(js, contains("'addIceCandidate'"));
      expect(js, contains('Promise.reject(err)'));
      expect(js, contains('MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES = 8192'));
      expect(js, contains('capsule_b64'));
      expect(js, contains('streamBusy = true'));
      expect(js, contains('.fill(0)'));
      expect(js, contains('rawCiphertext'));
      expect(js, contains('showSaveFilePicker'));

      expect(shareCapsuleRs, contains('unwrap_json_share_capsule'));
      expect(shareCapsuleRs, contains('capsule_b64'));
      expect(shareCapsuleRs, contains('decode_base64url_nopad_bounded'));
      expect(
        shareCapsuleRs,
        contains('MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES: usize = 8192'),
      );

      final nginxConf = File('deploy/nginx/s3nomi.conf').readAsStringSync();
      final caddyConf = File('deploy/caddy/Caddyfile').readAsStringSync();
      expect(nginxConf, contains('proxy_set_header Authorization     "";'));
      expect(nginxConf, contains('proxy_hide_header Cache-Control;'));
      expect(caddyConf, contains('header_up -Authorization'));
      expect(caddyConf, contains('header_down -Cache-Control'));

      // Extract positional `|`-delimited slot tables for all 6 locales and verify exact slot parity.
      final localeSlotCounts = <String, int>{};
      for (final locale in const <String>['en', 'es', 'ar', 'zh', 'ru', 'hi']) {
        final match = RegExp(
          "^$locale:'(.*)',\$",
          multiLine: true,
        ).firstMatch(js);
        expect(
          match,
          isNotNull,
          reason: 'Missing locale row for $locale in web/share.js',
        );
        final slots = match!.group(1)!.split('|');
        expect(
          slots.every((s) => s.trim().isNotEmpty),
          isTrue,
          reason: 'Locale $locale in web/share.js contains an empty slot',
        );
        localeSlotCounts[locale] = slots.length;
      }
      final enSlots = localeSlotCounts['en']!;
      expect(enSlots, greaterThanOrEqualTo(42));
      for (final locale in const <String>['es', 'ar', 'zh', 'ru', 'hi']) {
        expect(
          localeSlotCounts[locale],
          equals(enSlots),
          reason:
              'Locale $locale in web/share.js drifted from English slot count ($enSlots)',
        );
      }
      expect(html, contains('<span id=f0>'));
      expect(html, contains('<span id=f1>'));
      expect(html, contains('<span id=f2>'));
      expect(html, contains('<a id=ft href="https://s3nomi.net/terms"'));
      expect(html, contains('mailto:stop@s3nomi.net'));
      expect(html, contains('mailto:dmca@s3nomi.net'));
      expect(js, contains(r'for(let i=0;i<3;i++)tx(`f${i}`,t[38+i])'));
      expect(
        js,
        contains(
          r"tx('ft',t[41]);$('ft').href=l==='en'?'https://s3nomi.net/terms':`https://s3nomi.net/${l}/terms`",
        ),
      );
      expect(js, isNot(contains('innerHTML')));
    });

    test('standalone share drop page warns and confirms after WebRTC probe before burning a single-open link in non-Chromium RAM mode', () {
      final js = File('web/share.js').readAsStringSync();
      expect(js, contains("rm==='1'"));
      expect(js, contains('ok1=1;return sh(0,\'ready\',14,37,\'w\',0,35);'));
      final probeIdx = js.indexOf(
        'probeShareWebrtcReachability(ab.signal,null)',
      );
      final confirmIdx = js.indexOf("if(!w&&rm==='1'&&!ok1)");
      final getIdx = js.indexOf("fetch(su,fO('GET'))");
      expect(probeIdx, isNonNegative);
      expect(confirmIdx, greaterThan(probeIdx));
      expect(getIdx, greaterThan(confirmIdx));
    });

    test('resolveDefaultPairingRelayOrigin selects local relay on loopback Web and s3nomi.net elsewhere', () {
      expect(
        resolveDefaultPairingRelayOrigin(
          isWeb: true,
          baseUri: Uri.parse('http://127.0.0.1:18088/'),
        ),
        equals('http://127.0.0.1:13000'),
      );
      expect(
        resolveDefaultPairingRelayOrigin(
          isWeb: true,
          baseUri: Uri.parse('http://localhost:18088/'),
        ),
        equals('http://localhost:13000'),
      );
      expect(
        resolveDefaultPairingRelayOrigin(
          isWeb: true,
          baseUri: Uri.parse('http://[::1]:18088/'),
        ),
        equals('http://[::1]:13000'),
      );
      expect(
        resolveDefaultPairingRelayOrigin(
          isWeb: true,
          baseUri: Uri.parse('https://app.s3nomi.net/'),
        ),
        equals('https://s3nomi.net'),
      );
      expect(
        resolveDefaultPairingRelayOrigin(
          isWeb: false,
          baseUri: Uri.parse('http://127.0.0.1:18088/'),
        ),
        equals('https://s3nomi.net'),
      );
    });

    test('isLoopbackEndpointUrl and shouldSkipWebOobForLoopback match Rust loopback semantics and skip Mainnet WebRTC only when custom seeds are empty', () {
      for (final loopbackUrl in const <String>[
        'http://127.0.0.1:18090',
        'http://127.255.0.42:9120/',
        'http://localhost:18090',
        'http://LOCALHOST.:18090',
        'http://[::1]:18090',
        'http://[0:0:0:0:0:0:0:1]:18090',
        'http://[::ffff:127.0.0.1]:18090',
        'http://[::ffff:7f00:1]:18090',
        'http://[64:ff9b::127.0.0.1]:18090',
      ]) {
        expect(
          isLoopbackEndpointUrl(loopbackUrl),
          isTrue,
          reason: 'Expected loopback: $loopbackUrl',
        );
        expect(
          shouldSkipWebOobForLoopback(endpoint: loopbackUrl),
          isTrue,
          reason: 'Expected skip with null seeds: $loopbackUrl',
        );
        expect(
          shouldSkipWebOobForLoopback(
            endpoint: loopbackUrl,
            customWebrtcSeeds: const <String>['', ' , ; \n '],
          ),
          isTrue,
          reason: 'Expected skip with blank seeds: $loopbackUrl',
        );
        expect(
          shouldSkipWebOobForLoopback(
            endpoint: loopbackUrl,
            customWebrtcSeeds: const <String>[
              '/ip4/127.0.0.1/udp/12345/webrtc-direct/p2p/12D3KooWExample',
            ],
          ),
          isFalse,
          reason:
              'Expected WebRTC spot-check when custom seeds are configured: $loopbackUrl',
        );
      }

      for (final remoteUrl in const <String>[
        '',
        'https://s3.s3nomi.net',
        'https://127.0.0.1.evil.example',
        'https://192.168.1.10:9000',
        'http://[::2]:18090',
      ]) {
        expect(
          isLoopbackEndpointUrl(remoteUrl),
          isFalse,
          reason: 'Expected non-loopback: $remoteUrl',
        );
        expect(
          shouldSkipWebOobForLoopback(endpoint: remoteUrl),
          isFalse,
          reason: 'Expected remote OOB to run: $remoteUrl',
        );
      }

      // Verify both Web OOB entrypoints short-circuit via shouldSkipWebOobForLoopback
      // before loading or dialing Mainnet WebRTC peers.
      final webrtcClientSrc = File(
        'lib/src/utils/web/web_oob_webrtc_client.dart',
      ).readAsStringSync();
      final spotSkipIdx = webrtcClientSrc.indexOf(
        'shouldSkipWebOobForLoopback(',
      );
      final spotCallIdx = webrtcClientSrc.indexOf(
        'WebOobWebrtcClient.verifyCommittedDatamapSpotCheck(',
      );
      expect(spotSkipIdx, isNonNegative);
      expect(spotCallIdx, greaterThan(spotSkipIdx));
      expect(
        webrtcClientSrc.substring(spotSkipIdx, spotCallIdx),
        contains('CommitVerificationDisposition.committedUnverifiedNoUdp'),
      );

      final pumpSrc = File('lib/src/utils/web/web_oob_stream_pump.dart')
          .readAsStringSync();
      final leaseSkipIdx = pumpSrc.indexOf('shouldSkipWebOobForLoopback(');
      final leaseCallIdx = pumpSrc.indexOf(
        'WebOobWebrtcClient.openRangeReader(',
      );
      expect(leaseSkipIdx, isNonNegative);
      expect(leaseCallIdx, greaterThan(leaseSkipIdx));
    });

    test(
      'remote devnet gateway skips Mainnet WebRTC unless custom seeds exist',
      () {
        const remoteUrl = 'https://s3.s3nomi.net';
        expect(
          shouldSkipWebOobForLoopback(
            endpoint: remoteUrl,
            isDevnetGateway: false,
          ),
          isFalse,
        );
        expect(
          shouldSkipWebOobForLoopback(
            endpoint: remoteUrl,
            isDevnetGateway: true,
          ),
          isTrue,
        );
        expect(
          shouldSkipWebOobForLoopback(
            endpoint: remoteUrl,
            isDevnetGateway: true,
            customWebrtcSeeds: <String>['   ', ''],
          ),
          isTrue,
        );
        expect(
          shouldSkipWebOobForLoopback(
            endpoint: remoteUrl,
            isDevnetGateway: true,
            customWebrtcSeeds: <String>['/ip4/198.51.100.5/udp/12000/quic'],
          ),
          isFalse,
        );
      },
    );

    test(
      'resolves default Web S3 endpoint from hosted and loopback page URIs',
      () {
        expect(
          resolveDefaultWebS3Endpoint(Uri.parse('https://app.s3nomi.net/')),
          equals('https://s3.s3nomi.net'),
        );
        expect(
          resolveDefaultWebS3Endpoint(
            Uri.parse('https://alpha.s3nomi.net/vault'),
          ),
          equals('https://s3.s3nomi.net'),
        );
        expect(
          resolveDefaultWebS3Endpoint(Uri.parse('http://127.0.0.1:18088/')),
          equals('http://127.0.0.1:18090'),
        );
        expect(
          resolveDefaultWebS3Endpoint(Uri.parse('http://localhost:18088/')),
          equals('http://localhost:18090'),
        );
        expect(
          resolveDefaultWebS3Endpoint(Uri.parse('http://[::1]:18088/')),
          equals('http://[::1]:18090'),
        );
        expect(
          resolveDefaultWebS3Endpoint(Uri.parse('http://127.0.0.1:3000/')),
          equals('http://127.0.0.1:8080'),
        );
        expect(
          resolveDefaultWebS3Endpoint(Uri.parse('https://example.org/')),
          equals('http://127.0.0.1:8080'),
        );
      },
    );
  });
}
