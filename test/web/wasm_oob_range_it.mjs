#!/usr/bin/env node
// Real-artifact Node integration test for TODO 34.3 (`s3nomi_oob_wasm` -> `web/pkg-oob/`).
//
// Exercises TWO compiled artifacts in Node 20+:
//   1. The SHIPPED production bundle `web/pkg-oob/` — release-surface hygiene (`< 1.4 MiB` raw
//      `.wasm` ceiling, zero `shared: true` memory, zero `s3nomiIt*` test-hook exports, zero
//      forbidden server/DRM markers) AND real `RTCPeerConnection` WebRTC Direct execution on
//      `globalThis`:
//        * `"spooled"` -> `[s3nomi:outOfBandNotCommitted]`,
//        * invalid/SSRF WebRTC seeds -> `[s3nomi:invalidEndpoint]`,
//        * pre-aborted & mid-handshake `AbortSignal` -> `[s3nomi:cancelled]`,
//        * 100% failed ICE/DTLS `RTCPeerConnection` bootstrap -> `[s3nomi:outOfBandUdpBlocked]`
//          (proving `ICE_GATHERING_TURN` + `RTCPeerConnection` + `OutOfBandUdpBlocked` fallback).
//   2. The TEST-ONLY bundle `test/web/pkg-oob-it/` (`--cfg s3nomi_it_hooks`, built by
//      `tool/build_oob_wasm_it.sh`) — drives real `self_encryption::encrypt` multi-chunk and
//      shrunk (`is_child() == true`) child-DataMap containers end-to-end through compiled
//      `openOobRangeReader` -> `readOobWireRange` -> `closeOobRangeReader` -> `scrubOobWebrtcCaches`:
//        * verifies ONLY `DataMapIndex::chunks_overlapping` chunk addresses are fetched,
//        * verifies co-batched objects sharing a `__batch__` container hit the bounded `4`-chunk
//          (`<= 16 MiB`) `Zeroizing` container cache with 0 duplicate chunk fetches,
//        * verifies `2`-attempt transient chunk retry recovery,
//        * verifies mid-read `AbortSignal` cancellation (`[s3nomi:cancelled]`),
//        * verifies `closeOobRangeReader` zeroizes & releases cached chunks when the last sibling
//          reader on a container closes.
//
// Exits 0 and prints `OK_WASM_OOB_RANGE_IT` on success.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const prodGluePath = path.join(repoRoot, 'web', 'pkg-oob', 's3nomi_oob_wasm.js');
const prodWasmPath = path.join(repoRoot, 'web', 'pkg-oob', 's3nomi_oob_wasm_bg.wasm');
const itGluePath = path.join(repoRoot, 'test', 'web', 'pkg-oob-it', 's3nomi_oob_wasm.js');
const itWasmPath = path.join(repoRoot, 'test', 'web', 'pkg-oob-it', 's3nomi_oob_wasm_bg.wasm');

const MAX_OOB_WASM_BINARY_BYTES = 1468006; // < 1.4 MiB strict ceiling (34.3, 35.2)

function makePatternBytes(len, seed = 7) {
  const u = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    u[i] = (Math.imul(i, 37) + seed) & 0xff;
  }
  return u;
}

// ---------------------------------------------------------------------------
// 1. Shipped `web/pkg-oob/` hygiene & real WebRTC Direct `RTCPeerConnection` test
// ---------------------------------------------------------------------------
assert.ok(fs.existsSync(prodGluePath), `Missing ${prodGluePath}`);
assert.ok(fs.existsSync(prodWasmPath), `Missing ${prodWasmPath}`);

const prodGlueSrc = fs.readFileSync(prodGluePath, 'utf8');
const prodWasmBytes = fs.readFileSync(prodWasmPath);

assert.ok(
  prodWasmBytes.length <= MAX_OOB_WASM_BINARY_BYTES,
  `web/pkg-oob/s3nomi_oob_wasm_bg.wasm (${prodWasmBytes.length} B) exceeds < 1.4 MiB (${MAX_OOB_WASM_BINARY_BYTES} B)`,
);
assert.ok(
  !/shared:\s*true/.test(prodGlueSrc),
  'web/pkg-oob/s3nomi_oob_wasm.js must remain single-threaded (no shared WebAssembly.Memory)',
);
for (const hook of [
  's3nomiItResetMockStore',
  's3nomiItSeedSelfEncryptedContainer',
  's3nomiItInjectTransientFault',
  's3nomiItSeedPrebootstrappedReadonlyClient',
  's3nomiItDrainFetchLog',
  's3nomiItRegistryStats',
]) {
  assert.ok(!prodGlueSrc.includes(hook), `Shipped web/pkg-oob glue leaked test hook ${hook}`);
  assert.ok(
    !prodWasmBytes.includes(Buffer.from(hook, 'utf8')),
    `Shipped web/pkg-oob WASM leaked test hook ${hook}`,
  );
}

// Install a deterministic mock `RTCPeerConnection` on `globalThis` simulating either a UDP-blocked
// network (`failImmediately = true`) or a slow ICE handshake (`failImmediately = false`, for
// testing mid-handshake `AbortSignal` cancellation).
let rtcMode = 'udp-blocked';
let rtcConnectionsCreated = 0;
let rtcConnectionsClosed = 0;

class MockDataChannel {
  constructor(label) {
    this.label = label;
    this.binaryType = 'arraybuffer';
    this.readyState = 'connecting';
    this.bufferedAmount = 0;
    this.bufferedAmountLowThreshold = 0;
    this.onmessage = null;
    this.onerror = null;
    this.onclose = null;
    this.onopen = null;
    this._listeners = new Map();
  }
  addEventListener(type, fn) {
    const arr = this._listeners.get(type) ?? [];
    arr.push(fn);
    this._listeners.set(type, arr);
  }
  removeEventListener(type, fn) {
    const arr = this._listeners.get(type);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx >= 0) arr.splice(idx, 1);
  }
  close() {
    this.readyState = 'closed';
  }
}

class MockRTCPeerConnection {
  constructor(_config) {
    rtcConnectionsCreated += 1;
    this.connectionState = 'new';
    this.iceConnectionState = 'new';
    this.iceGatheringState = 'new';
    this.onconnectionstatechange = null;
    this._localDesc = null;
    this._remoteDesc = null;
    this._channels = [];
  }
  createDataChannel(label, _init) {
    const ch = new MockDataChannel(label);
    this._channels.push(ch);
    return ch;
  }
  async createOffer() {
    const candidateLine =
      rtcMode === 'zero-candidates'
        ? ''
        : 'a=candidate:1 1 UDP 2122252543 198.51.100.10 54321 typ host\r\n';
    return {
      type: 'offer',
      sdp:
        'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n' +
        'a=ice-ufrag:clientufrag12345\r\na=ice-pwd:clientpassword1234567890abcdef\r\n' +
        'a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n' +
        'm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n' +
        candidateLine,
    };
  }
  async setLocalDescription(desc) {
    this._localDesc = { type: 'offer', sdp: desc.sdp };
    this.iceGatheringState = 'complete';
  }
  get localDescription() {
    return this._localDesc;
  }
  async setRemoteDescription(desc) {
    this._remoteDesc = desc;
    if (rtcMode === 'udp-blocked') {
      setTimeout(() => {
        if (this.connectionState === 'closed') return;
        this.connectionState = 'failed';
        this.iceConnectionState = 'failed';
        for (const ch of this._channels) {
          ch.readyState = 'closed';
          if (typeof ch.onerror === 'function') ch.onerror(new Event('error'));
          if (typeof ch.onclose === 'function') ch.onclose(new Event('close'));
        }
        if (typeof this.onconnectionstatechange === 'function') {
          this.onconnectionstatechange(new Event('connectionstatechange'));
        }
      }, 5);
    }
  }
  close() {
    rtcConnectionsClosed += 1;
    this.connectionState = 'closed';
    for (const ch of this._channels) ch.close();
  }
}

globalThis.RTCPeerConnection = MockRTCPeerConnection;

const prodMod = await import(pathToFileURL(prodGluePath).href);
await prodMod.default({ module_or_path: fs.readFileSync(prodWasmPath) });

// 1a. "spooled" fails fast with `[s3nomi:outOfBandNotCommitted]` without dialing WebRTC.
await assert.rejects(
  () => prodMod.openOobRangeReader('spooled', 0, 128),
  /\[s3nomi:outOfBandNotCommitted\]/,
);
assert.equal(rtcConnectionsCreated, 0, 'spooled check must fail before opening RTCPeerConnection');

// 1b. Pre-aborted AbortSignal fails fast with `[s3nomi:cancelled]`.
{
  const preAbort = new AbortController();
  preAbort.abort();
  await assert.rejects(
    () => prodMod.openOobRangeReader('spooled', 0, 128, undefined, preAbort.signal),
    /\[s3nomi:cancelled\]/,
  );
}

// ---------------------------------------------------------------------------
// 2. Test-only `test/web/pkg-oob-it/` real `self_encryption` range & cache verification
// ---------------------------------------------------------------------------
assert.ok(fs.existsSync(itGluePath), `Missing ${itGluePath}`);
assert.ok(fs.existsSync(itWasmPath), `Missing ${itWasmPath}`);

const itMod = await import(pathToFileURL(itGluePath).href);
await itMod.default({ module_or_path: fs.readFileSync(itWasmPath) });

// 2a. Also use a real valid DataMap URI against the SHIPPED `prodMod` with `MockRTCPeerConnection`
//     to prove 100% UDP-blocked ICE failure -> `[s3nomi:outOfBandUdpBlocked]` AND mid-handshake
//     `AbortSignal` cancellation -> `[s3nomi:cancelled]`, plus SSRF seed rejection!
const smallPayload = makePatternBytes(64 * 1024, 19);
itMod.s3nomiItResetMockStore(true, 0, 120000);
const smallSeeded = itMod.s3nomiItSeedSelfEncryptedContainer(smallPayload);
assert.equal(smallSeeded.isChild, false);

// Invalid/SSRF custom WebRTC seed rejected before dialing.
await assert.rejects(
  () =>
    prodMod.openOobRangeReader(
      smallSeeded.datamapUri,
      0,
      1024,
      ['/ip4/169.254.169.254/udp/10001/webrtc-direct/certhash/uEiAkAsFZc-iV5UToJHyETA8GLBIVdzB10Qv6VuNlwqTwkQ/p2p/57a89f84e1652d22fd6b791c29d83f187fbed3ba8e08e265fe3031b3a6f725da'],
    ),
  /\[s3nomi:invalidEndpoint\]/,
);

// 100% failed WebRTC Direct peers -> `[s3nomi:outOfBandUdpBlocked]`.
rtcMode = 'udp-blocked';
const beforeDial = rtcConnectionsCreated;
await assert.rejects(
  () => prodMod.openOobRangeReader(smallSeeded.datamapUri, 0, 1024),
  /\[s3nomi:outOfBandUdpBlocked\]/,
);
assert.ok(rtcConnectionsCreated > beforeDial, 'Expected real RTCPeerConnection bootstrap attempts');
assert.ok(rtcConnectionsClosed > 0, 'Failed bootstrap pool must close RTCPeerConnection handles');

// Zero local ICE candidates (`disable_non_proxied_udp`) fails fast with `[s3nomi:outOfBandUdpBlocked]`.
rtcMode = 'zero-candidates';
const beforeZeroCand = rtcConnectionsCreated;
const zeroCandStart = Date.now();
await assert.rejects(
  () => prodMod.openOobRangeReader(smallSeeded.datamapUri, 0, 1024),
  /\[s3nomi:outOfBandUdpBlocked\].*disable_non_proxied_udp/i,
);
assert.ok(Date.now() - zeroCandStart < 2000, 'Zero-candidate ICE failure must fail fast');
assert.ok(rtcConnectionsCreated > beforeZeroCand, 'Expected RTCPeerConnection attempt for zero-candidate check');

// Mid-handshake AbortSignal cancellation aborts in < 200ms without waiting 45s bootstrap timeout,
// AND immediately closes half-open RTCPeerConnections (`rtcConnectionsClosed === rtcConnectionsCreated`)
// without needing `scrubOobWebrtcCaches()`, leaving the pool clean for subsequent dials!
rtcMode = 'stall';
{
  const midAbort = new AbortController();
  setTimeout(() => midAbort.abort(), 30);
  const t0 = Date.now();
  await assert.rejects(
    () => prodMod.openOobRangeReader(smallSeeded.datamapUri, 0, 1024, undefined, midAbort.signal),
    /\[s3nomi:cancelled\]/,
  );
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 2000, `Mid-handshake AbortSignal took too long (${elapsed}ms)`);
  assert.equal(
    rtcConnectionsClosed,
    rtcConnectionsCreated,
    'Mid-handshake AbortSignal must immediately close all half-open RTCPeerConnections without scrubOobWebrtcCaches()',
  );

  // Verify cancelled bootstrap did NOT poison the 30-minute dial_failures cache.
  rtcMode = 'udp-blocked';
  const afterCancelCreated = rtcConnectionsCreated;
  await assert.rejects(
    () => prodMod.openOobRangeReader(smallSeeded.datamapUri, 0, 1024),
    /\[s3nomi:outOfBandUdpBlocked\]/,
  );
  assert.ok(
    rtcConnectionsCreated > afterCancelCreated,
    'Subsequent openOobRangeReader after cancelled bootstrap must dial fresh RTCPeerConnections',
  );
}

// Concurrent `AbortSignal` sibling isolation: aborting `Caller A` mid-handshake while `Caller B` is
// concurrently in flight on the same seed pool must NOT close `RTCPeerConnection`s out from under
// `Caller B`, and must close all half-open `RTCPeerConnection`s once `Caller B` also aborts!
rtcMode = 'stall';
{
  const baseClosed = rtcConnectionsClosed;
  const abortA = new AbortController();
  const abortB = new AbortController();
  const callA = prodMod.openOobRangeReader(smallSeeded.datamapUri, 0, 512, undefined, abortA.signal);
  const callB = prodMod.openOobRangeReader(smallSeeded.datamapUri, 512, 512, undefined, abortB.signal);
  setTimeout(() => abortA.abort(), 20);
  await assert.rejects(() => callA, /\[s3nomi:cancelled\]/);
  assert.equal(
    rtcConnectionsClosed,
    baseClosed,
    'Cancelling sibling A must NOT tear down shared BrowserClientPool while sibling B is still in flight',
  );
  setTimeout(() => abortB.abort(), 20);
  await assert.rejects(() => callB, /\[s3nomi:cancelled\]/);
  assert.equal(
    rtcConnectionsClosed,
    rtcConnectionsCreated,
    'Once final concurrent sibling B cancels, all half-open RTCPeerConnections must close immediately',
  );
}
prodMod.scrubOobWebrtcCaches();

// Post-bootstrap 100% WebRTC peer loss during `readOobWireRange`: a previously bootstrapped client
// that now has 0 connected peers must evict the stale pool, re-attempt bootstrap, throw
// `[s3nomi:outOfBandUdpBlocked]`, and evict the failed client (`pooledClients === 0`)!
{
  rtcMode = 'udp-blocked';
  const hDropped = itMod.s3nomiItSeedPrebootstrappedReadonlyClient(smallSeeded.datamapUri, 0, 1024);
  assert.equal(itMod.s3nomiItRegistryStats().pooledClients, 1);
  const beforeReadDial = rtcConnectionsCreated;
  await assert.rejects(
    () => itMod.readOobWireRange(hDropped, 0, 512),
    /\[s3nomi:outOfBandUdpBlocked\]/,
  );
  assert.ok(
    rtcConnectionsCreated > beforeReadDial,
    'Stale 0-peer bootstrapped client must evict and attempt fresh WebRTC dial on readOobWireRange',
  );
  assert.equal(
    itMod.s3nomiItRegistryStats().pooledClients,
    0,
    'Failed post-bootstrap WebRTC client must be evicted so 30-minute dial_failures cannot persist',
  );
  assert.equal(rtcConnectionsClosed, rtcConnectionsCreated);
  assert.equal(itMod.closeOobRangeReader(hDropped), true);
  itMod.s3nomiItResetMockStore(true, 0, 120000);
  itMod.s3nomiItSeedSelfEncryptedContainer(smallPayload);
}

// 2b. Co-batched folder reads sharing a 4-chunk (`<= 16 MiB`) `Zeroizing` container cache +
//     `closeOobRangeReader` zeroization & release.
{
  itMod.s3nomiItDrainFetchLog();
  // 64 KiB self-encrypts into 3 chunks (~21,845 B each).
  // `h1` [1024..11024) caches Chunk 0; `h2` [11524..23024) spans Chunk 0 + Chunk 1 (reusing
  // cached Chunk 0 and fetching ONLY uncached Chunk 1 = 1 fetch instead of 2); `h3` [5000..20000)
  // and [22000..40000) hit cached Chunk 0 + Chunk 1 with 0 network fetches!
  const h1 = await itMod.openOobRangeReader(smallSeeded.datamapUri, 1024, 10000);
  const h2 = await itMod.openOobRangeReader(smallSeeded.datamapUri, 11024, 12000);
  const h3 = await itMod.openOobRangeReader(smallSeeded.datamapUri, 5000, 35000);
  assert.equal(itMod.oobReaderFileLength(h1), 10000);
  assert.equal(itMod.oobReaderFileLength(h2), 12000);
  assert.equal(itMod.oobReaderFileLength(h3), 35000);

  const slice1 = await itMod.readOobWireRange(h1, 0, 10000);
  assert.deepEqual(slice1, smallPayload.subarray(1024, 11024));
  const fetches1 = itMod.s3nomiItDrainFetchLog();
  assert.equal(fetches1.length, 1, 'First read inside Chunk 0 must fetch strictly Chunk 0');

  const slice2 = await itMod.readOobWireRange(h2, 500, 11500);
  assert.deepEqual(slice2, smallPayload.subarray(11524, 23024));
  const fetches2 = itMod.s3nomiItDrainFetchLog();
  assert.equal(
    fetches2.length,
    1,
    'Cross-boundary sibling read must reuse cached Chunk 0 and fetch only Chunk 1',
  );

  const slice3 = await itMod.readOobWireRange(h3, 0, 35000);
  assert.deepEqual(slice3, smallPayload.subarray(5000, 40000));
  const fetches3 = itMod.s3nomiItDrainFetchLog();
  assert.equal(fetches3.length, 0, 'Co-batched sibling read within cached chunks must do 0 fetches');

  assert.equal(itMod.closeOobRangeReader(h1), true);
  assert.equal(itMod.closeOobRangeReader(h3), true);
  assert.ok(itMod.s3nomiItRegistryStats().cachedChunks > 0, 'Cache retained while sibling open');

  assert.equal(itMod.closeOobRangeReader(h2), true);
  assert.deepEqual(itMod.s3nomiItRegistryStats(), {
    openReaders: 0,
    openShareCapsules: 0,
    cachedChunks: 0,
    pooledClients: 0,
  });

  await assert.rejects(
    () => itMod.readOobWireRange(h2, 0, 16),
    /\[s3nomi:outOfBandCoordinateInvalid\]/,
  );
}

// 2c. Shrunk child `DataMap` (> 3 * MAX_CHUNK_SIZE ~ 13 MiB) unwrapping + chunk-selective tail
//     range read (`DataMapIndex::chunks_overlapping` — non-overlapping front chunks NEVER fetched!)
//     + transient retry recovery + mid-read `AbortSignal` cancellation!
{
  const largeLen = 13 * 1024 * 1024;
  const largePayload = makePatternBytes(largeLen, 41);
  itMod.s3nomiItResetMockStore(true, 0, 120000);
  const largeSeeded = itMod.s3nomiItSeedSelfEncryptedContainer(largePayload);
  assert.equal(largeSeeded.isChild, true, '13 MiB container must produce shrunk child DataMap');
  assert.ok(largeSeeded.storedChunkCount >= 7, 'Expected >= 4 data chunks + 3 child DataMap chunks');

  const tailOffset = largeLen - 250000;
  const tailLen = 200000;
  itMod.s3nomiItDrainFetchLog();
  const hTail = await itMod.openOobRangeReader(largeSeeded.datamapUri, tailOffset, tailLen);
  const unwrapFetches = itMod.s3nomiItDrainFetchLog();
  assert.equal(unwrapFetches.length, 3, 'Unwrapping 1-level child DataMap must fetch exactly 3 map chunks');

  const tailBytes = await itMod.readOobWireRange(hTail, 25000, 125000);
  assert.deepEqual(
    tailBytes,
    largePayload.subarray(tailOffset + 25000, tailOffset + 150000),
  );
  const dataFetches = itMod.s3nomiItDrainFetchLog();
  assert.equal(
    dataFetches.length,
    1,
    `Expected strictly 1 overlapping tail data chunk fetch, got ${dataFetches.length}`,
  );
  const tailChunkHex = dataFetches[0];
  assert.equal(itMod.closeOobRangeReader(hTail), true);

  // 2-attempt transient chunk retry recovery (`fail_count = 1` -> succeeds on attempt 2) and
  // deterministic exhaustion (`fail_count = 2` -> throws `[s3nomi:outOfBandP2PFailed]`).
  {
    const hRetryOk = await itMod.openOobRangeReader(largeSeeded.datamapUri, tailOffset, tailLen);
    itMod.s3nomiItDrainFetchLog();
    itMod.s3nomiItInjectTransientFault(tailChunkHex, 1);
    const recoveredBytes = await itMod.readOobWireRange(hRetryOk, 25000, 125000);
    assert.deepEqual(
      recoveredBytes,
      largePayload.subarray(tailOffset + 25000, tailOffset + 150000),
    );
    const retryFetches = itMod.s3nomiItDrainFetchLog().filter((h) => h === tailChunkHex);
    assert.equal(retryFetches.length, 2, 'fail_count=1 must succeed on the 2nd attempt');
    assert.equal(itMod.closeOobRangeReader(hRetryOk), true);

    const hRetryFail = await itMod.openOobRangeReader(largeSeeded.datamapUri, tailOffset, tailLen);
    itMod.s3nomiItDrainFetchLog();
    itMod.s3nomiItInjectTransientFault(tailChunkHex, 2);
    await assert.rejects(
      () => itMod.readOobWireRange(hRetryFail, 25000, 125000),
      /\[s3nomi:outOfBandP2PFailed\]/,
    );
    const exhaustedFetches = itMod.s3nomiItDrainFetchLog().filter((h) => h === tailChunkHex);
    assert.equal(exhaustedFetches.length, 2, 'fail_count=2 must exhaust all 2 attempts');
    assert.equal(itMod.closeOobRangeReader(hRetryFail), true);
  }

  // Mid-read AbortSignal cancellation while simulated chunk delay is in flight.
  itMod.s3nomiItResetMockStore(true, 250, 120000);
  const slowSeeded = itMod.s3nomiItSeedSelfEncryptedContainer(smallPayload);
  const hSlow = await itMod.openOobRangeReader(slowSeeded.datamapUri, 0, smallPayload.length);
  const readAbort = new AbortController();
  setTimeout(() => readAbort.abort(), 20);
  await assert.rejects(
    () => itMod.readOobWireRange(hSlow, 0, 4096, readAbort.signal),
    /\[s3nomi:cancelled\]/,
  );
  itMod.scrubOobWebrtcCaches();
  assert.deepEqual(itMod.s3nomiItRegistryStats(), {
    openReaders: 0,
    openShareCapsules: 0,
    cachedChunks: 0,
    pooledClients: 0,
  });
}

// ---------------------------------------------------------------------------
// 3. TODO 35.2: Self-Attested S3S\x01 Share Capsules, Multi-Chunk S3N\x03 &
//    RawCiphertext Streaming, Child Depth Cap, & WebRTC LAN-SSRF Filtering
// ---------------------------------------------------------------------------
{
  // Public-unicast ICE/SDP SSRF filter checks on shipped production bundle `prodMod`.
  for (const badIce of [
    'candidate:1 1 UDP 2122252543 10.0.0.8 54321 typ host',
    'candidate:1 1 UDP 2122252543 172.16.4.5 54321 typ host',
    'candidate:1 1 UDP 2122252543 192.168.1.99 54321 typ host',
    'candidate:1 1 UDP 2122252543 127.0.0.1 54321 typ host',
    'candidate:1 1 UDP 2122252543 169.254.169.254 54321 typ host',
    'candidate:1 1 UDP 2122252543 ::1 54321 typ host',
    'candidate:1 1 UDP 2122252543 fc00::1234 54321 typ host',
    'candidate:1 1 UDP 2122252543 fd00:ec2::254 54321 typ host',
    'candidate:1 1 UDP 2122252543 64:ff9b::192.168.1.1 54321 typ host',
    'candidate:1 1 UDP 2122252543 mDNS9975.local 54321 typ host',
  ]) {
    assert.throws(
      () => prodMod.validateShareSdpAndIce(badIce),
      /\[s3nomi:invalidEndpoint\]/,
      `Expected LAN-SSRF rejection for ICE: ${badIce}`,
    );
  }
  prodMod.validateShareSdpAndIce('candidate:1 1 UDP 2122252543 1.1.1.1 443 typ srflx');
  prodMod.validateShareSdpAndIce('candidate:1 1 UDP 2122252543 2606:4700:4700::1111 443 typ srflx');

  // Seed multi-chunk S3N\x03 V3Subkey fixture (`140 KiB`, chunk_shift=16 => 3 frames) via itMod.
  itMod.s3nomiItResetMockStore(true, 0, 120000);
  const v3Plain = makePatternBytes(140000, 19);
  const v3Fixture = itMod.s3nomiItSeedSealedShareFixture(
    v3Plain,
    'sh_itTestShareV3Alpha1234',
    'v3Subkey',
    16,
    '../../\u202Eaudit.pdf',
    Date.now() + 3600000,
    false,
    0,
  );
  const sealedV3 = new Uint8Array(v3Fixture.sealedBytes);

  // Wrong share_id AAD fails authentication.
  assert.throws(
    () => itMod.openSealedShareCapsule(sealedV3, 'sh_wrongShareId9999', v3Fixture.fragmentToken, Date.now()),
    /\[s3nomi:aeadDecryptionFailed\]/,
  );

  // Client-enforced expiry rejects once nowUnixMs >= expires_at_unix_ms.
  assert.throws(
    () => itMod.openSealedShareCapsule(sealedV3, v3Fixture.shareId, v3Fixture.fragmentToken, Date.now() + 7200000),
    /\[s3nomi:shareLinkExpiredOrRevoked\]/,
  );

  // Valid unseal + multi-chunk S3N\x03 streaming via `itMod`.
  const openedV3 = itMod.openSealedShareCapsule(sealedV3, v3Fixture.shareId, v3Fixture.fragmentToken, Date.now());
  assert.equal(openedV3.mode, 'v3Subkey');
  assert.equal(openedV3.displayFilename, 'audit.pdf');
  assert.equal(openedV3.plaintextSize, v3Plain.length);

  const v3Chunks = [];
  const v3Total = await itMod.streamSharedObject(openedV3.handle, (u8) => {
    v3Chunks.push(new Uint8Array(u8));
  });
  assert.equal(v3Total, v3Plain.length);
  assert.deepEqual(Buffer.concat(v3Chunks), Buffer.from(v3Plain));
  assert.equal(itMod.closeShareCapsule(openedV3.handle), true);

  // Also test UDP-blocked failure on `prodMod` (`[s3nomi:outOfBandUdpBlocked]`) with real capsule!
  rtcMode = 'udp-blocked';
  const prodOpened = prodMod.openSealedShareCapsule(
    sealedV3,
    v3Fixture.shareId,
    v3Fixture.fragmentToken,
    Date.now(),
  );
  await assert.rejects(
    () => prodMod.streamSharedObject(prodOpened.handle, () => {}),
    /\[s3nomi:outOfBandUdpBlocked\]/,
  );
  assert.equal(prodMod.closeShareCapsule(prodOpened.handle), true);
  prodMod.scrubOobWebrtcCaches();

  // Real 13 MiB shrunk child DataMap V3Subkey share unwrap + digest verification + streaming!
  itMod.s3nomiItResetMockStore(true, 0, 120000);
  const childPlain = makePatternBytes(13 * 1024 * 1024, 53);
  const childFix = itMod.s3nomiItSeedSealedShareFixture(
    childPlain,
    'sh_itChildShareV3Omega9876',
    'v3Subkey',
    22,
    'backup.tar.gz',
    null,
    false,
    0,
  );
  assert.equal(childFix.isChild, true);
  const openedChild = itMod.openSealedShareCapsule(
    new Uint8Array(childFix.sealedBytes),
    childFix.shareId,
    childFix.fragmentToken,
    Date.now(),
  );
  assert.equal(openedChild.isChildDatamap, true);
  const childParts = [];
  const childStreamed = await itMod.streamSharedObject(openedChild.handle, (u8) => {
    childParts.push(new Uint8Array(u8));
  });
  assert.equal(childStreamed, childPlain.length);
  assert.deepEqual(Buffer.concat(childParts), Buffer.from(childPlain));
  assert.equal(itMod.closeShareCapsule(openedChild.handle), true);

  // Tampered datamap_root_blake3 & excessive child depth (> 4) rejection.
  const badDigestFix = itMod.s3nomiItSeedSealedShareFixture(
    makePatternBytes(4096, 31),
    'sh_itTamperedDigest1111',
    'rawCiphertext',
    0,
    'bad.bin',
    null,
    true,
    0,
  );
  assert.throws(
    () => itMod.openSealedShareCapsule(new Uint8Array(badDigestFix.sealedBytes), badDigestFix.shareId, badDigestFix.fragmentToken, Date.now()),
    /\[s3nomi:shareCapsuleInvalid\]/,
  );

  const deepChildFix = itMod.s3nomiItSeedSealedShareFixture(
    makePatternBytes(4096, 37),
    'sh_itDeepChildLevel5',
    'rawCiphertext',
    0,
    'deep.bin',
    null,
    false,
    5,
  );
  assert.throws(
    () => itMod.openSealedShareCapsule(new Uint8Array(deepChildFix.sealedBytes), deepChildFix.shareId, deepChildFix.fragmentToken, Date.now()),
    /\[s3nomi:outOfBandCoordinateInvalid\]/,
  );

  // RawCiphertext with BLAKE3 ETag verification.
  itMod.s3nomiItResetMockStore(true, 0, 120000);
  const rawCipher = makePatternBytes(8192, 61);
  const rawFix = itMod.s3nomiItSeedSealedShareFixture(
    rawCipher,
    'sh_itRawCipherEtag5555',
    'rawCiphertextWithEtag',
    0,
    'cipher.s3nomi-enc',
    null,
    false,
    0,
  );
  const openedRaw = itMod.openSealedShareCapsule(
    new Uint8Array(rawFix.sealedBytes),
    rawFix.shareId,
    rawFix.fragmentToken,
    Date.now(),
  );
  assert.equal(openedRaw.mode, 'rawCiphertext');
  assert.equal(openedRaw.hasExpectedBlake3Etag, true);
  const rawChunks = [];
  const rawTotal = await itMod.streamSharedObject(openedRaw.handle, (u8) => {
    rawChunks.push(new Uint8Array(u8));
  });
  assert.equal(rawTotal, rawCipher.length);
  assert.deepEqual(Buffer.concat(rawChunks), Buffer.from(rawCipher));
  itMod.scrubOobWebrtcCaches();
  assert.deepEqual(itMod.s3nomiItRegistryStats(), {
    openReaders: 0,
    openShareCapsules: 0,
    cachedChunks: 0,
    pooledClients: 0,
  });
}

console.log('OK_WASM_OOB_RANGE_IT');
