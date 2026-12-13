#!/usr/bin/env node
// Real-artifact integration test for TODO 32.1.
//
// Two artifacts are exercised:
//   1. The SHIPPED production bundle `web/pkg/` — release-surface hygiene only: its glue
//      must contain no `instanceof String` and ZERO `s3nomiIt*` test-hook exports (the
//      `--cfg s3nomi_it_hooks` integration hooks must never leak into shipped bytes).
//   2. The TEST-ONLY bundle `test/web/pkg-it/` — the identical source compiled with
//      `--cfg s3nomi_it_hooks` (tool/build_web_wasm_it.sh), same 256 MiB shared-memory
//      rustflags. Its thin hooks let this script inject a mock `XMLHttpRequest` on
//      `globalThis` and execute the genuine compiled Rust code paths:
//        * `wasm_http::RequestBuilder::send()` -> `ResponseBody` classification (ArrayBuffer
//          view vs. primitive-string `Window` `x-user-defined` fallback via `typeof`, never
//          `instanceof String`),
//        * `std::io::Read::read` streaming through bounded `Uint8Array::subarray(..).copy_to(..)`
//          windows with observable WASM linear-memory headroom (no full-body materialization),
//        * `Response::bytes()` / `Response::text()` wasm32 ceilings (64 MiB control-plane /
//          64 MiB buffered object, matching the 64 MiB post-expiry manifest rescue allowance)
//          returning clean `objectTooLargeForBuffer` errors instead of `panic = "abort"`
//          allocator traps.
//
// Exits 0 and prints `OK_WASM_XHR_STREAM_IT` on success.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const prodGluePath = path.join(repoRoot, 'web', 'pkg', 'rust_lib_s3nomi_app.js');
const prodWasmPath = path.join(repoRoot, 'web', 'pkg', 'rust_lib_s3nomi_app_bg.wasm');
const itGluePath = path.join(repoRoot, 'test', 'web', 'pkg-it', 'rust_lib_s3nomi_app.js');
const itWasmPath = path.join(repoRoot, 'test', 'web', 'pkg-it', 'rust_lib_s3nomi_app_bg.wasm');

const MAX_WASM_CONTROL_PLANE_BODY_BYTES = 64 * 1024 * 1024;
const MAX_WASM_BUFFERED_OBJECT_BYTES = 64 * 1024 * 1024;
const MIB = 1024 * 1024;

function fnv1a32(bytes) {
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i += 1) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function makeBytes(len, seed) {
  const u = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) u[i] = (i * 31 + seed) & 0xff;
  return u;
}

function bytesToLatin1String(bytes) {
  // Primitive string whose code units are exactly the byte values (x-user-defined style).
  const parts = [];
  for (let i = 0; i < bytes.length; i += 8192) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + 8192)));
  }
  return parts.join('');
}

// ---------------------------------------------------------------------------
// 1. Release-surface hygiene of the SHIPPED production bundle (`web/pkg/`):
//    no `instanceof String` in the glue, and ZERO `s3nomiIt*` test-hook
//    exports in the shipped glue or WASM bytes (`32.1`).
// ---------------------------------------------------------------------------
const prodGlueSrc = fs.readFileSync(prodGluePath, 'utf8');
assert.ok(
  !prodGlueSrc.includes('instanceof String'),
  'compiled production glue must not use `instanceof String` (false for primitive strings; breaks the ' +
    'Window x-user-defined XHR fallback)',
);
const prodWasmBytes = fs.readFileSync(prodWasmPath);
for (const hook of ['s3nomiItLimits', 's3nomiItStreamXhr', 's3nomiItBufferXhr']) {
  assert.ok(
    !prodGlueSrc.includes(hook),
    `shipped web/pkg glue must NOT export test-only integration hook ${hook} ` +
      '(--cfg s3nomi_it_hooks leaked into the production build)',
  );
  assert.ok(
    !prodWasmBytes.includes(Buffer.from(hook, 'utf8')),
    `shipped web/pkg WASM binary must NOT export test-only integration hook ${hook} ` +
      '(--cfg s3nomi_it_hooks leaked into the production build)',
  );
}

// ---------------------------------------------------------------------------
// 2. Load the TEST-ONLY artifact (`test/web/pkg-it/`, same source compiled
//    with --cfg s3nomi_it_hooks; glue is a classic-script IIFE assigning
//    `let wasm_bindgen`; evaluate it as a function body and capture the value).
// ---------------------------------------------------------------------------
const itGlueSrc = fs.readFileSync(itGluePath, 'utf8');
assert.ok(
  !itGlueSrc.includes('instanceof String'),
  'compiled IT glue must not use `instanceof String` (false for primitive strings; breaks the ' +
    'Window x-user-defined XHR fallback)',
);
const itWasmBytes = fs.readFileSync(itWasmPath);
const wb = new Function(`${itGlueSrc}\nreturn wasm_bindgen;`)();

// Own the shared WebAssembly.Memory (matching the glue's declared initial pages) so
// linear-memory growth is observable.
const initialPagesMatch = itGlueSrc.match(/new WebAssembly\.Memory\(\{\s*initial:\s*(\d+)/);
const initialPages = initialPagesMatch ? Number(initialPagesMatch[1]) : 32;
const memory = new WebAssembly.Memory({ initial: initialPages, maximum: 4096, shared: true });
await wb({ module_or_path: itWasmBytes, memory });

// ---------------------------------------------------------------------------
// 3. Mock XMLHttpRequest (synchronous, WHATWG-shaped) with URL-routed bodies.
// ---------------------------------------------------------------------------
const routes = new Map();
class MockXHR {
  constructor() {
    this.status = 0;
    this.response = null;
    this.responseURL = '';
    this.readyState = 0;
    this._url = '';
    this._route = null;
  }
  open(_method, url) {
    this._url = url;
    this._route = routes.get(url) ?? null;
  }
  setRequestHeader() {}
  overrideMimeType(mime) {
    this._mime = mime;
  }
  send(_body) {
    const route = this._route;
    if (route === null) {
      this.status = 404;
      this.response = new ArrayBuffer(0);
      this.responseURL = this._url;
      return;
    }
    this.status = route.status ?? 200;
    // `response` is an ArrayBuffer on the worker path and a PRIMITIVE string on the
    // Window `x-user-defined` path — exactly what the real XHR returns.
    this.response = route.kind === 'arraybuffer' ? route.bytes.buffer : route.text;
    this.responseURL = this._url;
  }
  getAllResponseHeaders() {
    const route = this._route;
    if (route === null) return '';
    const len = route.declaredLen ?? (route.kind === 'arraybuffer' ? route.bytes.byteLength : route.text.length);
    return `content-length: ${len}\r\ncontent-type: application/octet-stream\r\n`;
  }
}
globalThis.XMLHttpRequest = MockXHR;

// ---------------------------------------------------------------------------
// 4. Compiled-in wasm32 ceilings must be 64 MiB / 64 MiB (not 256 MiB / 1 GiB).
// ---------------------------------------------------------------------------
const limits = wb.s3nomiItLimits();
assert.equal(
  limits,
  `cp=${MAX_WASM_CONTROL_PLANE_BODY_BYTES};obj=${MAX_WASM_BUFFERED_OBJECT_BYTES}`,
  'compiled wasm32 control-plane/buffered-object ceilings mismatch',
);

// ---------------------------------------------------------------------------
// 5. Streaming a 24 MiB manifest through 64 KiB `Read::read` windows must be
//    byte-exact AND must NOT grow the WASM linear memory by the body size.
// ---------------------------------------------------------------------------
const streamLen = 24 * MIB;
const streamBytes = makeBytes(streamLen, 7);
const streamHash = fnv1a32(streamBytes);
const streamUrl = 'https://gateway.invalid/_s3nomi/manifest/bucket?versions=true';
routes.set(streamUrl, { kind: 'arraybuffer', bytes: streamBytes });

const memBeforeStream = memory.buffer.byteLength;
const streamRes = wb.s3nomiItStreamXhr(streamUrl, 64 * 1024);
assert.equal(
  streamRes,
  `ok:200:${streamLen}:${streamHash.toString(16).padStart(8, '0')}`,
  'bounded 64 KiB subarray streaming must reassemble the 24 MiB body byte-exactly',
);
const streamGrowth = memory.buffer.byteLength - memBeforeStream;
assert.ok(
  streamGrowth <= 4 * MIB,
  `streaming a ${streamLen}-byte body in 64 KiB windows grew the WASM heap by ` +
    `${streamGrowth} bytes — the full body was materialized into linear memory`,
);

// ---------------------------------------------------------------------------
// 6. Positive control: buffering the same 24 MiB body via `Response::bytes()`
//    MUST grow the WASM heap — proving the growth probe above is meaningful.
// ---------------------------------------------------------------------------
const bufferUrl = 'https://gateway.invalid/it/buffer-24mib';
routes.set(bufferUrl, { kind: 'arraybuffer', bytes: streamBytes });
const memBeforeBuffer = memory.buffer.byteLength;
const bufferRes = wb.s3nomiItBufferXhr(bufferUrl, false);
assert.equal(bufferRes, `ok:${streamLen}`, 'buffered GET below the 64 MiB ceiling must succeed');
const bufferGrowth = memory.buffer.byteLength - memBeforeBuffer;
assert.ok(
  bufferGrowth >= 16 * MIB,
  `memory-growth probe is blind: buffering a ${streamLen}-byte body only grew the heap by ` +
    `${bufferGrowth} bytes`,
);

// ---------------------------------------------------------------------------
// 7. `Window` fallback: with `document` present, `xhr.response` is a PRIMITIVE
//    string; the compiled Rust must classify it via `typeof` (an
//    `instanceof String` check yields ResponseBody::Empty -> 0 bytes).
// ---------------------------------------------------------------------------
globalThis.document = {};
try {
  const textLen = 1 * MIB;
  const textBytes = makeBytes(textLen, 11);
  const textUrl = 'https://gateway.invalid/it/text-1mib';
  routes.set(textUrl, { kind: 'text', text: bytesToLatin1String(textBytes) });
  const textRes = wb.s3nomiItStreamXhr(textUrl, 64 * 1024);
  assert.equal(
    textRes,
    `ok:200:${textLen}:${fnv1a32(textBytes).toString(16).padStart(8, '0')}`,
    'primitive-string Window x-user-defined fallback must stream byte-exactly ' +
      '(instanceof String would yield an empty body)',
  );

  // 65 MiB primitive string > 64 MiB control-plane ceiling -> clean ceiling error.
  const cpLen = 65 * MIB;
  const cpUrl = 'https://gateway.invalid/it/text-65mib';
  routes.set(cpUrl, { kind: 'text', text: bytesToLatin1String(makeBytes(cpLen, 13)) });
  const cpRes = wb.s3nomiItBufferXhr(cpUrl, true);
  assert.ok(
    cpRes.startsWith('err:objectTooLargeForBuffer:'),
    `65 MiB text() above the 64 MiB wasm32 ceiling must fail with objectTooLargeForBuffer, got: ${cpRes}`,
  );
} finally {
  delete globalThis.document;
}

// ---------------------------------------------------------------------------
// 8. 70 MiB ArrayBuffer > 64 MiB buffered-object ceiling -> clean
//    `objectTooLargeForBuffer` error (byte_length checked BEFORE any Vec
//    reservation), and the worker must remain alive (no allocator trap).
// ---------------------------------------------------------------------------
const tooBigLen = 70 * MIB;
const tooBigUrl = 'https://gateway.invalid/it/buffer-70mib';
routes.set(tooBigUrl, { kind: 'arraybuffer', bytes: makeBytes(tooBigLen, 17) });
const memBeforeTooBig = memory.buffer.byteLength;
const tooBigRes = wb.s3nomiItBufferXhr(tooBigUrl, false);
assert.ok(
  tooBigRes.startsWith('err:objectTooLargeForBuffer:'),
  `70 MiB bytes() above the 64 MiB wasm32 ceiling must fail with objectTooLargeForBuffer, got: ${tooBigRes}`,
);
assert.ok(
  memory.buffer.byteLength - memBeforeTooBig <= 1 * MIB,
  'oversized buffered GET must be rejected before allocating the body',
);
assert.equal(
  wb.s3nomiItLimits(),
  `cp=${MAX_WASM_CONTROL_PLANE_BODY_BYTES};obj=${MAX_WASM_BUFFERED_OBJECT_BYTES}`,
  'worker must remain responsive after a ceiling rejection (no unreachable trap)',
);

// ---------------------------------------------------------------------------
// 9. LYING understated identity `Content-Length: 16` on a 70 MiB body must NOT
//    bypass the O(1) pre-read ceiling: `content_length()` clamps the header UP
//    to `Uint8Array::byte_length()`, so `bytes()` fails with
//    `objectTooLargeForBuffer` BEFORE copying 64 MiB into linear memory (`32.1`).
// ---------------------------------------------------------------------------
const lyingLen = 70 * MIB;
const lyingUrl = 'https://gateway.invalid/it/lying-content-length';
routes.set(lyingUrl, { kind: 'arraybuffer', bytes: makeBytes(lyingLen, 19), declaredLen: 16 });
const memBeforeLying = memory.buffer.byteLength;
const lyingRes = wb.s3nomiItBufferXhr(lyingUrl, false);
assert.ok(
  lyingRes.startsWith('err:objectTooLargeForBuffer:'),
  `understated Content-Length (16) on a ${lyingLen}-byte identity body must be clamped up and \
rejected by the 64 MiB ceiling, got: ${lyingRes}`,
);
assert.ok(
  memory.buffer.byteLength - memBeforeLying <= 1 * MIB,
  'lying understated Content-Length must be rejected in O(1) BEFORE materializing the body',
);

console.log('OK_WASM_XHR_STREAM_IT');
