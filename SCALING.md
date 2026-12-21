# S3nomi App (`s3nomi_app`) — Client, P2P Swarm & Web-Vault Scaling Guide (`SCALING.md`)

Architectural scaling properties and operational tuning guide for **`s3nomi_app`** across millions of client downloads, viral `https://s3nomi.link/s/<share_id>` shared-file drops, 100k+ object bucket catalogs, multi-ten-gigabyte streaming transfers, and zero-state `app.s3nomi.net` / `s3nomi.link` hosting.

---

## 1. Why `s3nomi_app` & `s3nomi.link/s/<share_id>` Scale Horizontally at Near-Zero Server Cost

Unlike cloud-storage clients that funnel every encryption task, catalog render, and viral share download through a central application server:

1. **100% Static Web-Vault (`https://app.s3nomi.net`) & Isolated `< 15 KiB` Share Drop-Page (`https://s3nomi.link`):**
   - `build/web/` is purely static HTML, JS, CSS, and two bounded WebAssembly binaries (`web/pkg/rust_lib_s3nomi_app_bg.wasm` `< 3.5 MiB` and `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` `< 1.4 MiB`, `1,468,006` bytes ceiling), split cleanly across two separate eTLD+1 origins: `https://app.s3nomi.net` (authenticated Web Vault; returns `404` on `/s/*`, `/share.html`, `/share.js`, `/_s3nomi/shares/*`) and `https://s3nomi.link` (isolated share drop origin; returns `404` on `/index.html` and `/main.dart.*`).
   - Hosting both origins requires **zero server-side compute, zero sessions, and zero database**. When a subscriber shares a link (`https://s3nomi.link/s/<share_id>#<capsule_key>`), recipients load **only** `web/share.html` + `web/share.js` (`< 15 KiB`) and `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` (`< 1.4 MiB`, `<= 32 MiB` peak WASM RAM, zero Flutter/CanvasKit/`COOP`/`COEP` reload), fetch a single `48..=4096 B` `S3S\x01` sealed capsule (`GET /_s3nomi/shares/<share_id>` — with non-burning `HEAD /_s3nomi/shares/<share_id>` + WebRTC preflight), and stream file chunks **100% directly from the decentralized Autonomi P2P swarm over WebRTC Direct (`0` gateway `GetObject` egress)**.
2. **Client-Side Cryptography & `< 1 µs` Keyless Vault Unlock (`0` Gateway Crypto CPU):**
   - Keyless 256-bit Vault Key (`vk`) sessions derive `MasterKey` in **`< 1 µs`** via keyed `BLAKE3` (`b"s3nomi-v3-keyless-master-v1:"`), bypassing `64 MiB` Argon2id pauses on low-power devices while retaining $\ge 128$-bit Grover post-quantum margin.
   - Manual `64 MiB` Argon2id v0x13 key derivation, prefix-preserving `"pm": "siv"` path encryption, `256 KiB` pre-flight Shannon entropy + MIME inspection, `SLOT4-SAS4-PIN4` `X-Wing` pairing (`1 MiB` max relay box), `S3G\x01` `2-of-3` $\text{GF}(2^8)$ Shamir Family Guardian interpolation, and `8 MiB` `S3N\x03` STREAM ChaCha20-Poly1305 encryption/decryption run **100% on the user's device**.
3. **Zero-Egress Out-of-Band Autonomi P2P Downloads Across All 6 Platforms:**
   - Committed downloads stream directly from the global Autonomi P2P network (`rust/src/oob_read/` multi-peer QUIC on Linux/macOS/Windows/iOS/Android; `web/pkg-oob/` certificate-pinned WebRTC Direct on Web).
   - More concurrent `s3nomi_app` users downloading files **do not increase payload download bandwidth on your `s3nomi` gateway**; gateway HTTP `GetObject` (`Range` + `If-Match`) is used strictly for brand-new uncommitted `"spooled"` files or networks blocking 100% of outbound UDP (`OutOfBandUdpBlocked`).

---

## 2. Client Memory, Catalog & Transfer Scaling Envelopes

| Dimension | Enforced Bound | Mechanism & Code Reference |
| :--- | :--- | :--- |
| **Max Single File Size (Streaming)** | `~80 GiB` (`10,000` × `8 MiB` frames) | `StreamingUploadCore` (S3 Multipart Upload) & `StreamingDownloadCore` / OOB P2P chunked readers (`MAX_STREAM_PARTS = 10,000`), keeping constant `~8–32 MiB` frame memory regardless of file size. |
| **Web Vault Shared WASM Memory** | `256 MiB` (`maximum: 4096` pages) | Bounded in `tool/build_web_wasm.sh` and enforced by `test/repo_hygiene_test.dart`; WorkerPool adapts automatically (`2` workers on mobile/low-RAM browsers, `4` on desktop). |
| **`/s/<share_id>` Drop-Page Peak RAM** | `<= 32 MiB` single-threaded WASM (`< 1.4 MiB` binary) | `s3nomi_oob_wasm` streams `8 MiB` `StreamDecryptorV3` frames (with `s3nomi-v3-share-child-datamap-b3-v1:` verification on `> 12 MiB` Child-`DataMap` shares) directly into `FileSystemWritableFileStream` / `Blob` without loading Flutter. |
| **Concurrent Folder Transfer Workers** | `4` global workers (`maxGlobalWorkers = 4`) | `TransferWorkerPoolLimiter` (`lib/src/models/folder_transfer_models.dart`) warms `64 MiB` Argon2id once off the UI thread and distributes derived `32B` keys across `Isolate.spawn` / Web slices so concurrent folder drops never OOM mobile/Web devices. |
| **Large Bucket Catalogs (`10,000`–`100,000+` Objects)** | `O(S log N + F)` prefix jump-seeking + LRU inactive buckets | `BucketCatalogStore` uses `BTreeSet` prefix seeking for instant virtual-folder navigation, caps cached inactive buckets (`MAX_CACHED_INACTIVE_BUCKETS = 4`, `MAX_CACHED_INACTIVE_OBJECTS = 50_000`), paginates `/_s3nomi/manifest` via `?limit=10000&cursor=sn1:...` / streaming `?format=ndjson` (skipping `datamap_json` via `IgnoredAny` when polling status), and caps round-robin `HEAD` sweeps at `128` probes/tick. |
| **Gateway Backpressure Adaptation** | Automatic jittered exponential backoff | `execute_with_retry` (`100ms * 2^attempt` + jitter via zero-CPU `Atomics.wait` / `cancellable_sleep`) absorbs HTTP `429` and `503 SlowDown` responses smoothly during gateway spool bursts. |

---

## 3. Scaling With Multi-Cell `s3nomi` Gateways & Gateway-Offline Recovery

1. **Multi-Cell Gateway Routing & Keyless Rotation:** Because every claim kit (`.s3nomi-kit`, `s3nomi://claim/v1#...`, or `12`-character `SLOT4-SAS4-PIN4` `X-Wing` pairing envelope) binds `{ ep, tid, bkt, ak, sk, vk, pm }` directly to the subscriber's assigned cell URL (e.g., `https://s3-eu1.s3nomi.net`, `https://s3-eu2.s3nomi.net`, `https://s3-us1.s3nomi.net`) and `"m": "rotate"` tokens update `{ ep, ak, sk }` while preserving `vk`, `s3nomi_app` works across an arbitrary number of independent `s3nomi` gateway cells with zero client changes.
2. **Sovereign Gateway-Offline Scalability:** Even if a gateway cell is under maintenance or permanently offline, subscribers holding an exported `.s3nomi-manifest.v3` (or `.ndjson`, or a $K_{\text{rec}}$-sealed `.s3nomi-manifest.v3` unlocked via 2 `S3G\x01` Family Guardian cards) mount **Read-Only Out-of-Band Autonomi Recovery** from `ConnectionView` (`OfflineOobRecoveryCard`) and download their files directly from the decentralized Autonomi P2P swarm.
