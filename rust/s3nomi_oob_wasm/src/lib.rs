//! Standalone single-threaded WebRTC Direct sidecar (`s3nomi_oob_wasm` -> `web/pkg-oob/`) for
//! Zero-Egress Web Vault Out-of-Band Autonomi reads (`34.3`).
//!
//! Compiled separately from `rust/` without `+atomics` / `--shared-memory` so `web/pkg/rust_lib_s3nomi_app_bg.wasm`
//! stays `< 3.5 MiB` and `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` stays strictly `< 1.4 MiB`.

pub mod error;
pub mod reader;
pub mod seeds;
pub mod share_capsule;

#[cfg(target_arch = "wasm32")]
pub mod wasm_api;

#[allow(long_running_const_eval)]
const fn fnv1a_32_step(mut hash: u32, bytes: &[u8]) -> u32 {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\r' {
            hash ^= b as u32;
            hash = hash.wrapping_mul(0x0100_0193);
        }
        i += 1;
    }
    hash ^= 0xff;
    hash.wrapping_mul(0x0100_0193)
}

/// Deterministic compile-time 32-bit FNV-1a source hash across `rust/s3nomi_oob_wasm/` and the
/// patched `ant-core` browser transport files (`34.3`).
#[allow(long_running_const_eval)]
pub const S3NOMI_OOB_RUST_CONTENT_HASH: i32 = {
    let mut h: u32 = 0x811c_9dc5;
    h = fnv1a_32_step(h, include_bytes!("../Cargo.toml"));
    h = fnv1a_32_step(h, include_bytes!("../Cargo.lock"));
    h = fnv1a_32_step(h, include_bytes!("lib.rs"));
    h = fnv1a_32_step(h, include_bytes!("error.rs"));
    h = fnv1a_32_step(h, include_bytes!("reader.rs"));
    h = fnv1a_32_step(h, include_bytes!("seeds.rs"));
    h = fnv1a_32_step(h, include_bytes!("share_capsule.rs"));
    h = fnv1a_32_step(h, include_bytes!("wasm_api.rs"));
    h = fnv1a_32_step(h, include_bytes!("../../patches/ant-core/Cargo.toml"));
    h = fnv1a_32_step(h, include_bytes!("../../patches/ant-core/src/browser.rs"));
    h = fnv1a_32_step(
        h,
        include_bytes!("../../patches/ant-core/src/browser/wasm_transport.rs"),
    );
    h as i32
};

#[cfg(test)]
mod tests {
    use crate::error::{
        classify_webrtc_connect_error, classify_webrtc_fetch_error, map_chunk_get_outcome,
        redact_oob_diagnostic, OobWasmError, OobWasmErrorCode,
    };
    use crate::reader::{
        open_oob_range_reader_with_fetcher, parse_autonomi_datamap_uri,
        read_oob_wire_range_with_fetcher, verify_committed_datamap_spot_check_with_fetcher,
        CancelSignal, LocalBoxFuture, NoCancel, OobSidecarRegistry, OobWasmRetryPolicy,
        OpenOobRangeReaderSpec, WasmChunkFetcher, MAX_WASM_SINGLE_RANGE_READ_BYTES,
        OOB_WASM_CONTAINER_CACHE_CHUNKS,
    };
    use crate::seeds::{parse_custom_webrtc_seeds, resolve_effective_webrtc_seeds};
    use bytes::Bytes;
    use futures_util::FutureExt;
    use self_encryption::DataMap;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::rc::Rc;

    struct InMemoryFetcher {
        chunks: HashMap<[u8; 32], Bytes>,
        fetches: RefCell<Vec<[u8; 32]>>,
        transient_failures: RefCell<HashMap<[u8; 32], usize>>,
        evicted_raw: RefCell<usize>,
    }

    impl InMemoryFetcher {
        fn from_payload(payload: &[u8]) -> (DataMap, Self) {
            let (dm, encrypted_chunks) =
                self_encryption::encrypt(Bytes::copy_from_slice(payload)).expect("encrypt");
            let mut chunks = HashMap::new();
            for chunk in encrypted_chunks {
                let addr = ant_core::data::compute_address(&chunk.content);
                chunks.insert(addr, chunk.content);
            }
            (
                dm,
                Self {
                    chunks,
                    fetches: RefCell::new(Vec::new()),
                    transient_failures: RefCell::new(HashMap::new()),
                    evicted_raw: RefCell::new(0),
                },
            )
        }

        fn fetch_count(&self) -> usize {
            self.fetches.borrow().len()
        }
    }

    impl WasmChunkFetcher for InMemoryFetcher {
        fn fetch_chunk(
            &self,
            addr: [u8; 32],
        ) -> LocalBoxFuture<'_, Result<Option<Bytes>, OobWasmError>> {
            self.fetches.borrow_mut().push(addr);
            if let Some(rem) = self.transient_failures.borrow_mut().get_mut(&addr) {
                if *rem > 0 {
                    *rem -= 1;
                    return async { Err(OobWasmError::p2p_failed("transient peer drop")) }
                        .boxed_local();
                }
            }
            let found = self.chunks.get(&addr).cloned();
            async move { Ok(found) }.boxed_local()
        }

        fn sleep_ms(&self, _ms: u32) -> LocalBoxFuture<'_, ()> {
            async {}.boxed_local()
        }

        fn evict_raw_chunk(&self, _addr: &[u8; 32]) {
            *self.evicted_raw.borrow_mut() += 1;
        }
    }

    struct FlagCancel(Cell<bool>);

    impl CancelSignal for FlagCancel {
        fn is_cancelled(&self) -> bool {
            self.0.get()
        }
    }

    fn make_pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xff) as u8)
            .collect()
    }

    #[test]
    fn error_wire_tags_match_frb_s3nomi_error_codes_and_redact_bearer_datamap() {
        assert_eq!(
            OobWasmErrorCode::OutOfBandNotCommitted.as_wire_tag(),
            "outOfBandNotCommitted"
        );
        assert_eq!(
            OobWasmErrorCode::OutOfBandUdpBlocked.as_wire_tag(),
            "outOfBandUdpBlocked"
        );
        assert_eq!(
            OobWasmErrorCode::OutOfBandP2pFailed.as_wire_tag(),
            "outOfBandP2PFailed"
        );
        assert_eq!(
            OobWasmErrorCode::OutOfBandCoordinateInvalid.as_wire_tag(),
            "outOfBandCoordinateInvalid"
        );
        assert_eq!(
            OobWasmErrorCode::InvalidEndpoint.as_wire_tag(),
            "invalidEndpoint"
        );
        assert_eq!(
            OobWasmErrorCode::ObjectTooLargeForBuffer.as_wire_tag(),
            "objectTooLargeForBuffer"
        );
        assert_eq!(OobWasmErrorCode::Cancelled.as_wire_tag(), "cancelled");
        assert_eq!(
            OobWasmErrorCode::ServerFakeCommitDetected.as_wire_tag(),
            "serverFakeCommitDetected"
        );

        let scrubbed = redact_oob_diagnostic(
            "bad coord autonomi://{\"infos\":[{\"src_hash\":\"deadbeef\"}]} in open",
        );
        assert_eq!(scrubbed, "bad coord autonomi://[REDACTED] in open");

        // Uppercase URI / token schemes, malformed/unclosed JSON coordinates, and bare DataMap JSON.
        assert_eq!(
            redact_oob_diagnostic(
                "upper AUTONOMI://{\"infos\":[{\"dst_hash\":\"cafebabe\"}]} ENC:secret123 RAW:abcd"
            ),
            "upper autonomi://[REDACTED] enc:[REDACTED] raw:[REDACTED]"
        );
        let unclosed =
            redact_oob_diagnostic("unclosed autonomi://{\"infos\":[{\"src_hash\":\"deadbeef\"");
        assert_eq!(unclosed, "unclosed autonomi://[REDACTED]");
        let bare_json = redact_oob_diagnostic(
            "failed decoding {\"child\":null,\"infos\":[{\"src_hash\":\"deadbeef\"}]} payload",
        );
        assert_eq!(bare_json, "failed decoding [REDACTED_DATAMAP] payload");
        let multi_redaction_json = redact_oob_diagnostic(
            "ctx {\"token\":\"enc:very_long_secret_token_1234567890\",\"infos\":[{\"dst_hash\":\"feedface\"}]} tail",
        );
        assert_eq!(multi_redaction_json, "ctx [REDACTED_DATAMAP] tail");

        // URL userinfo, Authorization headers, and sensitive key-value assignments (e.g. accidental
        // S3 URL / secret key / passphrase pasted into custom WebRTC seed overrides).
        let seed_leak = redact_oob_diagnostic(
            "Invalid custom Autonomi WebRTC Direct multiaddr 'https://alice:hunter2@s3.example.com/b?passphrase=topsecret&secret_key=myawssecret'",
        );
        assert!(!seed_leak.contains("hunter2"));
        assert!(!seed_leak.contains("topsecret"));
        assert!(!seed_leak.contains("myawssecret"));
        assert!(seed_leak.contains("https://[REDACTED]@s3.example.com"));
        assert!(seed_leak.contains("passphrase=[REDACTED]"));
        assert!(seed_leak.contains("secret_key=[REDACTED]"));

        let auth_leak = redact_oob_diagnostic(
            "headers Authorization: Bearer supersecretjwt {\"vault_key\":\"0123456789abcdef\"}",
        );
        assert!(!auth_leak.contains("supersecretjwt"));
        assert!(!auth_leak.contains("0123456789abcdef"));
        assert!(auth_leak.contains("Authorization: [REDACTED]"));
        assert!(auth_leak.contains("\"vault_key\":\"[REDACTED]\""));

        // Standalone Bearer tokens, AKIA/ASIA AWS access keys, and bare 64-hex derived vault keys
        // must be redacted while preserving `/p2p/<64-hex>` peer IDs and `chunk <64-hex>` diagnostics.
        let standalone_leak = redact_oob_diagnostic(
            "bad seed AKIAIOSFODNN7EXAMPLE or ASIAIOSFODNN7EXAMPLE or Bearer myrawjwt or 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        assert!(!standalone_leak.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!standalone_leak.contains("ASIAIOSFODNN7EXAMPLE"));
        assert!(!standalone_leak.contains("myrawjwt"));
        assert!(!standalone_leak
            .contains("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
        assert!(standalone_leak.contains("[REDACTED_ACCESS_KEY]"));
        assert!(standalone_leak.contains("Bearer [REDACTED]"));
        assert!(standalone_leak.contains("[REDACTED_HEX_KEY]"));

        let preserved_public_ids = redact_oob_diagnostic(
            "Autonomi chunk 57a89f84e1652d22fd6b791c29d83f187fbed3ba8e08e265fe3031b3a6f725da on /p2p/57a89f84e1652d22fd6b791c29d83f187fbed3ba8e08e265fe3031b3a6f725da not found",
        );
        assert!(preserved_public_ids
            .contains("chunk 57a89f84e1652d22fd6b791c29d83f187fbed3ba8e08e265fe3031b3a6f725da"));
        assert!(preserved_public_ids
            .contains("/p2p/57a89f84e1652d22fd6b791c29d83f187fbed3ba8e08e265fe3031b3a6f725da"));

        let udp = classify_webrtc_connect_error(
            "could not connect to any WebRtcDirect seed: WebRTC peer connection failed",
        );
        assert_eq!(udp.code, OobWasmErrorCode::OutOfBandUdpBlocked);

        // Post-bootstrap 100% peer loss (`connected_peers == 0`) must classify both `Ok(None)` and
        // `Err(Network / Timeout / InsufficientPeers)` as `OutOfBandUdpBlocked`, whereas `Ok(None)`
        // or `Err(NotFound)` with `connected_peers > 0` remains `Ok(None)` / `OutOfBandP2pFailed`.
        let none_disconnected = map_chunk_get_outcome::<Vec<u8>>(Ok(None), true, 0)
            .expect_err("Ok(None) with 0 connected peers must be OutOfBandUdpBlocked");
        assert_eq!(
            none_disconnected.code,
            OobWasmErrorCode::OutOfBandUdpBlocked
        );
        assert_eq!(
            map_chunk_get_outcome::<Vec<u8>>(Ok(None), true, 2).expect("connected Ok(None)"),
            None
        );
        let post_boot_net = classify_webrtc_fetch_error(
            &ant_core::data::Error::Network("WebRTC peer connection failed".into()),
            true,
            0,
        );
        assert_eq!(post_boot_net.code, OobWasmErrorCode::OutOfBandUdpBlocked);
        let post_boot_insufficient = classify_webrtc_fetch_error(
            &ant_core::data::Error::InsufficientPeers("0 peers".into()),
            true,
            0,
        );
        assert_eq!(
            post_boot_insufficient.code,
            OobWasmErrorCode::OutOfBandUdpBlocked
        );
        let healthy_not_found = classify_webrtc_fetch_error(
            &ant_core::data::Error::NotFound("record missing".into()),
            true,
            3,
        );
        assert_eq!(healthy_not_found.code, OobWasmErrorCode::OutOfBandP2pFailed);
    }

    #[test]
    fn classify_webrtc_connect_error_maps_zero_candidates_and_disable_non_proxied_udp_to_udp_blocked()
    {
        for raw in [
            "zero local ICE candidates gathered (disable_non_proxied_udp or non-proxied UDP blocked)",
            "WebRTC policy error: disable_non_proxied_udp",
            "no local ICE candidates returned after gathering completed",
            "ICE candidate gathering blocked by browser extension",
            "non-proxied UDP is blocked",
        ] {
            let err = classify_webrtc_connect_error(raw);
            assert_eq!(
                err.code,
                OobWasmErrorCode::OutOfBandUdpBlocked,
                "expected OutOfBandUdpBlocked for {raw:?}"
            );
            assert!(
                err.to_wire_string()
                    .starts_with("[s3nomi:outOfBandUdpBlocked]"),
                "expected wire tag prefix for {raw:?}, got {}",
                err.to_wire_string()
            );
            assert!(
                err.message.contains("disable_non_proxied_udp"),
                "expected diagnostic detail for {raw:?}, got {}",
                err.message
            );
        }

        let policy_fetch = classify_webrtc_fetch_error(
            &ant_core::data::Error::Network("zero local ICE candidates gathered".into()),
            true,
            2,
        );
        assert_eq!(policy_fetch.code, OobWasmErrorCode::OutOfBandUdpBlocked);
        assert!(policy_fetch
            .to_wire_string()
            .starts_with("[s3nomi:outOfBandUdpBlocked]"));

        let mismatch = classify_webrtc_connect_error(
            "network_mismatch: peer does not support the shared storage protocol",
        );
        assert_eq!(mismatch.code, OobWasmErrorCode::OutOfBandP2pFailed);
    }

    #[test]
    fn bundled_and_custom_webrtc_seeds_enforce_certhash_pins_and_ssrf_guards() {
        let bundled = resolve_effective_webrtc_seeds(&[]).expect("bundled webrtc seeds");
        assert!(!bundled.is_empty());
        for seed in &bundled {
            assert!(seed.contains("/webrtc-direct/certhash/"));
            assert!(seed.contains("/p2p/"));
        }

        // Reject QUIC multiaddr passed as WebRTC seed.
        let bad_quic =
            parse_custom_webrtc_seeds(&["/ip4/207.148.94.42/udp/10000/quic".to_string()])
                .expect_err("must reject non-webrtc multiaddr");
        assert_eq!(bad_quic.code, OobWasmErrorCode::InvalidEndpoint);

        // Reject cloud metadata link-local IMDS IPv4 (`169.254.169.254`) and Alibaba (`100.100.100.200`).
        let valid_tail = bundled[0]
            .split_once("/webrtc-direct/")
            .map(|(_, tail)| format!("/webrtc-direct/{tail}"))
            .expect("webrtc tail");
        for forbidden_ip in ["169.254.169.254", "0.0.0.0", "100.100.100.200"] {
            let imds_seed = format!("/ip4/{forbidden_ip}/udp/10001{valid_tail}");
            let err = parse_custom_webrtc_seeds(&[imds_seed]).expect_err("must block SSRF IP");
            assert_eq!(err.code, OobWasmErrorCode::InvalidEndpoint);
        }

        // Reject mixed loopback + public WebRTC seeds (including NAT64 / embedded IPv4 loopback).
        let loopback_seed = format!("/ip4/127.0.0.1/udp/24000{valid_tail}");
        let mixed = parse_custom_webrtc_seeds(&[loopback_seed.clone(), bundled[0].clone()])
            .expect_err("must reject mixed loopback + public seeds");
        assert_eq!(mixed.code, OobWasmErrorCode::InvalidEndpoint);
        let nat64_loopback_seed = format!("/ip6/64:ff9b::7f00:1/udp/24000{valid_tail}");
        let mixed_nat64 =
            parse_custom_webrtc_seeds(&[nat64_loopback_seed.clone(), bundled[0].clone()])
                .expect_err("must reject NAT64 loopback mixed with public seeds");
        assert_eq!(mixed_nat64.code, OobWasmErrorCode::InvalidEndpoint);

        // Verify ant_core::browser::validate_browser_peer_multiaddr enforces DHT peer referral SSRF
        // and blocks loopback referrals unless allow_loopback == true.
        assert!(
            ant_core::browser::validate_browser_peer_multiaddr(&loopback_seed, false).is_err(),
            "public pool must block loopback DHT peer referrals"
        );
        assert!(
            ant_core::browser::validate_browser_peer_multiaddr(&nat64_loopback_seed, false)
                .is_err(),
            "public pool must block NAT64 loopback DHT peer referrals"
        );
        assert!(
            ant_core::browser::validate_browser_peer_multiaddr(&loopback_seed, true).is_ok(),
            "100%-loopback devnet pool must allow loopback peers"
        );
        let imds_referral = format!("/ip4/169.254.169.254/udp/24000{valid_tail}");
        assert!(
            ant_core::browser::validate_browser_peer_multiaddr(&imds_referral, true).is_err(),
            "IMDS link-local peer referral must be blocked even on loopback devnet"
        );

        // Pure loopback custom seed list is accepted for local WebRTC devnet testing.
        let pure_loop = parse_custom_webrtc_seeds(&[loopback_seed]).expect("loopback devnet");
        assert_eq!(pure_loop.len(), 1);
    }

    #[test]
    fn datamap_parser_distinguishes_spooled_from_invalid_and_supports_json_and_hex() {
        let spooled = parse_autonomi_datamap_uri("spooled").expect_err("spooled");
        assert_eq!(spooled.code, OobWasmErrorCode::OutOfBandNotCommitted);

        let empty = parse_autonomi_datamap_uri("   ").expect_err("empty");
        assert_eq!(empty.code, OobWasmErrorCode::OutOfBandNotCommitted);

        for invalid in [
            "enc:v1:secret",
            "raw:abc",
            "autonomi://",
            "autonomi://datamap/123",
            "autonomi://folder-marker/abc",
            "https://example.com",
            "autonomi://{not-json",
        ] {
            let err = parse_autonomi_datamap_uri(invalid).expect_err(invalid);
            assert_eq!(err.code, OobWasmErrorCode::OutOfBandCoordinateInvalid);
        }

        let payload = make_pattern_bytes(32 * 1024);
        let (dm, _) = InMemoryFetcher::from_payload(&payload);
        let json_uri = format!("autonomi://{}", serde_json::to_string(&dm).unwrap());
        let parsed_json = parse_autonomi_datamap_uri(&json_uri).expect("json uri");
        assert_eq!(parsed_json.original_file_size(), payload.len());

        let hex_uri = format!("autonomi://{}", hex::encode(dm.to_bytes().unwrap()));
        let parsed_hex = parse_autonomi_datamap_uri(&hex_uri).expect("hex bincode uri");
        assert_eq!(parsed_hex.original_file_size(), payload.len());
    }

    #[test]
    fn cobatched_readers_share_4_chunk_cache_and_zeroize_on_last_close() {
        futures::executor::block_on(async {
            let payload = make_pattern_bytes(96 * 1024);
            let (dm, fetcher) = InMemoryFetcher::from_payload(&payload);
            let uri = format!("autonomi://{}", serde_json::to_string(&dm).unwrap());
            let reg = Rc::new(RefCell::new(OobSidecarRegistry::new()));
            let policy = OobWasmRetryPolicy::default();

            // Open two co-batched objects sharing the same Autonomi container.
            let h1 = open_oob_range_reader_with_fetcher(
                &reg,
                OpenOobRangeReaderSpec {
                    datamap_uri: &uri,
                    batch_offset: 1000,
                    file_length: 12_000,
                    seed_profile_key: "seed-a".into(),
                },
                &fetcher,
                &policy,
                &NoCancel,
            )
            .await
            .expect("open h1");
            let h2 = open_oob_range_reader_with_fetcher(
                &reg,
                OpenOobRangeReaderSpec {
                    datamap_uri: &uri,
                    batch_offset: 13_000,
                    file_length: 15_000,
                    seed_profile_key: "seed-a".into(),
                },
                &fetcher,
                &policy,
                &NoCancel,
            )
            .await
            .expect("open h2");

            let r1 =
                read_oob_wire_range_with_fetcher(&reg, h1, 0, 12_000, &fetcher, &policy, &NoCancel)
                    .await
                    .expect("read h1");
            assert_eq!(r1.as_slice(), &payload[1000..13_000]);
            let fetches_after_r1 = fetcher.fetch_count();
            assert!(fetches_after_r1 >= 1);
            assert!(*fetcher.evicted_raw.borrow() >= 1);

            // Second co-batched object residing in the already-cached chunk(s) must hit the
            // 4-chunk Zeroizing container cache with ZERO duplicate chunk fetches!
            let r2 =
                read_oob_wire_range_with_fetcher(&reg, h2, 0, 15_000, &fetcher, &policy, &NoCancel)
                    .await
                    .expect("read h2");
            assert_eq!(r2.as_slice(), &payload[13_000..28_000]);
            assert_eq!(fetcher.fetch_count(), fetches_after_r1);

            // Closing h1 keeps cache alive while sibling h2 is still open.
            assert!(reg.borrow_mut().close_reader(h1));
            assert!(reg.borrow().cached_chunk_count() > 0);

            // Closing the final sibling h2 immediately purges & zeroizes the container's cached chunks.
            assert!(reg.borrow_mut().close_reader(h2));
            assert_eq!(reg.borrow().cached_chunk_count(), 0);
            assert_eq!(reg.borrow().open_reader_count(), 0);

            // Reading a closed handle fails cleanly with OutOfBandCoordinateInvalid.
            let closed_err =
                read_oob_wire_range_with_fetcher(&reg, h2, 0, 16, &fetcher, &policy, &NoCancel)
                    .await
                    .expect_err("closed handle");
            assert_eq!(
                closed_err.code,
                OobWasmErrorCode::OutOfBandCoordinateInvalid
            );
        });
    }

    #[test]
    fn shrunk_child_datamap_unwraps_and_fetches_only_overlapping_data_chunks() {
        futures::executor::block_on(async {
            // `> 3 * MAX_CHUNK_SIZE` (~12.6 MiB) causes `self_encryption::encrypt` to shrink the
            // root DataMap into an `is_child() == true` DataMap (`5` data chunks + `3` map chunks).
            let total_len = 3 * self_encryption::MAX_CHUNK_SIZE + 500_000;
            let payload = make_pattern_bytes(total_len);
            let (published_dm, fetcher) = InMemoryFetcher::from_payload(&payload);
            assert!(published_dm.is_child(), "expected shrunk child DataMap");

            let uri = format!(
                "autonomi://{}",
                serde_json::to_string(&published_dm).unwrap()
            );
            let reg = Rc::new(RefCell::new(OobSidecarRegistry::new()));
            let policy = OobWasmRetryPolicy::default();

            // Slice an object near the end of the 13 MiB container so chunk 0 and chunk 1 of the
            // data payload must NEVER be fetched!
            let obj_offset = (total_len - 200_000) as u64;
            let obj_len = 150_000u64;
            let h = open_oob_range_reader_with_fetcher(
                &reg,
                OpenOobRangeReaderSpec {
                    datamap_uri: &uri,
                    batch_offset: obj_offset,
                    file_length: obj_len,
                    seed_profile_key: "seed-a".into(),
                },
                &fetcher,
                &policy,
                &NoCancel,
            )
            .await
            .expect("open child datamap reader");

            let map_unwrap_fetches = fetcher.fetch_count();
            assert_eq!(map_unwrap_fetches, 3, "child DataMap has 3 wrapper chunks");

            // Inject 1 transient fault on the target tail chunk to verify 3-attempt retry recovery.
            let reader_entry = reg.borrow().get_reader(h).unwrap();
            let tail_idx = reader_entry.index.infos().len() - 1;
            let tail_addr = reader_entry.index.infos()[tail_idx].dst_hash.0;
            fetcher.transient_failures.borrow_mut().insert(tail_addr, 1);

            let slice = read_oob_wire_range_with_fetcher(
                &reg, h, 10_000, 90_000, &fetcher, &policy, &NoCancel,
            )
            .await
            .expect("selective tail range read");
            let expected_start = (obj_offset + 10_000) as usize;
            assert_eq!(
                slice.as_slice(),
                &payload[expected_start..expected_start + 90_000]
            );

            // Only the 1 overlapping tail data chunk (+ 1 retry) should have been fetched after
            // child DataMap unwrap — chunks 0, 1, 2 were never touched!
            assert_eq!(fetcher.fetch_count(), map_unwrap_fetches + 2);
            assert!(reg.borrow().cached_chunk_count() <= OOB_WASM_CONTAINER_CACHE_CHUNKS);

            // Verify out-of-bounds window, per-call 16 MiB ceiling, and cancellation.
            let oob_err = read_oob_wire_range_with_fetcher(
                &reg,
                h,
                obj_len - 10,
                20,
                &fetcher,
                &policy,
                &NoCancel,
            )
            .await
            .expect_err("past file_length");
            assert_eq!(oob_err.code, OobWasmErrorCode::OutOfBandCoordinateInvalid);

            let cancel = FlagCancel(Cell::new(true));
            let cancel_err =
                read_oob_wire_range_with_fetcher(&reg, h, 0, 32, &fetcher, &policy, &cancel)
                    .await
                    .expect_err("cancelled");
            assert_eq!(cancel_err.code, OobWasmErrorCode::Cancelled);

            reg.borrow_mut().scrub_all();
            assert_eq!(reg.borrow().cached_chunk_count(), 0);
            assert_eq!(MAX_WASM_SINGLE_RANGE_READ_BYTES, 16 * 1024 * 1024);
        });
    }

    struct VecSink(Vec<u8>);

    impl crate::share_capsule::SharePlaintextSink for VecSink {
        fn emit_chunk<'a>(
            &'a mut self,
            chunk: &'a [u8],
        ) -> LocalBoxFuture<'a, Result<(), OobWasmError>> {
            self.0.extend_from_slice(chunk);
            async { Ok(()) }.boxed_local()
        }
    }

    #[test]
    fn share_capsule_unseal_stream_v3_and_raw_ciphertext_and_child_depth_bounds() {
        use crate::reader::resolve_root_datamap_with_limits;
        use crate::share_capsule::{
            compute_datamap_root_blake3_from_index, encrypt_v3_stream_envelope_for_test,
            seal_share_capsule_v1, stream_shared_object_with_fetcher, unseal_share_capsule_v1,
            ShareCapsuleRegistry, SharePayloadMode,
        };
        use self_encryption::DataMapIndex;
        use zeroize::Zeroizing;

        futures::executor::block_on(async {
            // 13 MiB multi-chunk S3N\x03 (`chunk_shift = 22` = 4 MiB chunks -> 4 frames) produces
            // a real shrunk (`is_child() == true, child() == Some(1)`) DataMap.
            let plaintext = make_pattern_bytes(3 * self_encryption::MAX_CHUNK_SIZE + 500_000);
            let payload_key = *blake3::hash(b"v3-share-payload-key").as_bytes();
            let capsule_key = *blake3::hash(b"s3s-share-capsule-key").as_bytes();
            let nonce = [0x55u8; 12];
            let wire = encrypt_v3_stream_envelope_for_test(
                &plaintext,
                &payload_key,
                22, // 4 MiB chunks
                [0x11u8; 16],
                [0x22u8; 8],
            )
            .expect("encrypt S3N\\x03 multi-chunk");

            let (child_dm, fetcher) = InMemoryFetcher::from_payload(&wire);
            assert!(child_dm.is_child(), "expected real shrunk child DataMap");
            let root_digest = crate::share_capsule::compute_datamap_child_blake3_from_datamap(
                &child_dm,
                wire.len() as u64,
            )
            .expect("child datamap digest");

            let dm_uri = format!("autonomi://{}", serde_json::to_string(&child_dm).unwrap());
            let mut key_z = Zeroizing::new([0u8; 32]);
            key_z.copy_from_slice(&payload_key);
            let share_id = "sh_testCapsuleAlpha12345";
            let sealed = seal_share_capsule_v1(
                share_id,
                &capsule_key,
                &nonce,
                &dm_uri,
                wire.len() as u64,
                Some(2_000_000_000_000),
                root_digest,
                Some("../../evil/\u{202E}report.pdf"),
                &SharePayloadMode::V3Subkey {
                    payload_key: key_z,
                    plaintext_size: plaintext.len() as u64,
                },
            )
            .expect("seal S3S\\x01");

            // Wrong share_id AAD fails!
            let aad_err = unseal_share_capsule_v1(
                &sealed,
                "sh_wrongShareId999",
                &capsule_key,
                1_700_000_000_000,
            )
            .expect_err("wrong share_id AAD must fail");
            assert_eq!(aad_err.code, OobWasmErrorCode::AeadDecryptionFailed);

            // Expired TTL fails client-side!
            let exp_err =
                unseal_share_capsule_v1(&sealed, share_id, &capsule_key, 2_000_000_000_000)
                    .expect_err("expired timestamp must fail");
            assert_eq!(exp_err.code, OobWasmErrorCode::ShareLinkExpiredOrRevoked);

            // Valid unseal strips path traversal and bidi overrides from display_filename!
            let unsealed =
                unseal_share_capsule_v1(&sealed, share_id, &capsule_key, 1_700_000_000_000)
                    .expect("unseal valid S3S\\x01");
            assert_eq!(unsealed.display_filename.as_deref(), Some("report.pdf"));

            let share_reg = Rc::new(RefCell::new(ShareCapsuleRegistry::new()));
            let oob_reg = Rc::new(RefCell::new(OobSidecarRegistry::new()));
            let handle = share_reg
                .borrow_mut()
                .register(unsealed, "share:seed".to_string())
                .expect("register");

            let mut sink = VecSink(Vec::new());
            let streamed = stream_shared_object_with_fetcher(
                &share_reg,
                &oob_reg,
                handle,
                1_700_000_000_000,
                &fetcher,
                &OobWasmRetryPolicy::default(),
                &NoCancel,
                &mut sink,
            )
            .await
            .expect("stream V3Subkey");
            assert_eq!(streamed, plaintext.len() as u64);
            assert_eq!(blake3::hash(&sink.0), blake3::hash(&plaintext));

            // Tampered datamap_root_blake3 on child DataMap fails BEFORE unwrap (0 wrapper fetches) and BEFORE streaming!
            let mut bad_digest = root_digest;
            bad_digest[0] ^= 0xff;
            let mut key_z2 = Zeroizing::new([0u8; 32]);
            key_z2.copy_from_slice(&payload_key);
            let bad_sealed = seal_share_capsule_v1(
                share_id,
                &capsule_key,
                &nonce,
                &dm_uri,
                wire.len() as u64,
                None,
                bad_digest,
                None,
                &SharePayloadMode::V3Subkey {
                    payload_key: key_z2,
                    plaintext_size: plaintext.len() as u64,
                },
            )
            .expect("seal tampered digest");
            let bad_unsealed =
                unseal_share_capsule_v1(&bad_sealed, share_id, &capsule_key, 1_700_000_000_000)
                    .expect("child dm defers digest check until unwrap");
            let bad_h = share_reg
                .borrow_mut()
                .register(bad_unsealed, "share:seed".to_string())
                .expect("reg");
            let mut sink2 = VecSink(Vec::new());
            let tamper_err = stream_shared_object_with_fetcher(
                &share_reg,
                &oob_reg,
                bad_h,
                1_700_000_000_000,
                &fetcher,
                &OobWasmRetryPolicy::default(),
                &NoCancel,
                &mut sink2,
            )
            .await
            .expect_err("tampered datamap_root_blake3 must fail before unwrap");
            assert_eq!(tamper_err.code, OobWasmErrorCode::ShareCapsuleInvalid);
            assert!(sink2.0.is_empty());

            // Child depth ceiling loop check + level > MAX_SHARE_DATAMAP_CHILD_DEPTH (4) check.
            let loop_err = resolve_root_datamap_with_limits(
                child_dm.clone(),
                0,
                16 * 1024 * 1024,
                1_048_576,
                &fetcher,
                &OobWasmRetryPolicy::default(),
                &NoCancel,
            )
            .await
            .expect_err("depth > max_depth fails");
            assert_eq!(loop_err.code, OobWasmErrorCode::OutOfBandCoordinateInvalid);

            let mut dm5_val = serde_json::to_value(&child_dm).unwrap();
            dm5_val
                .as_object_mut()
                .unwrap()
                .insert("child".into(), serde_json::json!(5));
            let dm_uri5 = format!("autonomi://{}", serde_json::to_string(&dm5_val).unwrap());
            let mut key_z3 = Zeroizing::new([0u8; 32]);
            key_z3.copy_from_slice(&payload_key);
            let deep_sealed = seal_share_capsule_v1(
                share_id,
                &capsule_key,
                &nonce,
                &dm_uri5,
                wire.len() as u64,
                None,
                root_digest,
                None,
                &SharePayloadMode::V3Subkey {
                    payload_key: key_z3,
                    plaintext_size: plaintext.len() as u64,
                },
            )
            .expect("seal deep child dm");
            let depth_err =
                unseal_share_capsule_v1(&deep_sealed, share_id, &capsule_key, 1_700_000_000_000)
                    .expect_err("depth 5 exceeds limit 4");
            assert_eq!(depth_err.code, OobWasmErrorCode::OutOfBandCoordinateInvalid);

            // RawCiphertext + BLAKE3 ETag roundtrip + mismatch rejection.
            let raw_bytes = make_pattern_bytes(4096);
            let raw_etag = *blake3::hash(&raw_bytes).as_bytes();
            let (raw_dm, raw_fetcher) = InMemoryFetcher::from_payload(&raw_bytes);
            let raw_idx = DataMapIndex::new(&raw_dm).expect("raw idx");
            let raw_root = compute_datamap_root_blake3_from_index(&raw_idx, raw_bytes.len() as u64);
            let raw_uri = format!("autonomi://{}", serde_json::to_string(&raw_dm).unwrap());
            let raw_sealed = seal_share_capsule_v1(
                share_id,
                &capsule_key,
                &nonce,
                &raw_uri,
                raw_bytes.len() as u64,
                None,
                raw_root,
                Some("cipher.bin"),
                &SharePayloadMode::RawCiphertext {
                    expected_blake3_etag: Some(raw_etag),
                },
            )
            .expect("seal raw");
            let raw_unsealed =
                unseal_share_capsule_v1(&raw_sealed, share_id, &capsule_key, 1_700_000_000_000)
                    .expect("unseal raw");
            let raw_h = share_reg
                .borrow_mut()
                .register(raw_unsealed, "share:seed".to_string())
                .expect("reg raw");
            let mut raw_sink = VecSink(Vec::new());
            let raw_streamed = stream_shared_object_with_fetcher(
                &share_reg,
                &oob_reg,
                raw_h,
                1_700_000_000_000,
                &raw_fetcher,
                &OobWasmRetryPolicy::default(),
                &NoCancel,
                &mut raw_sink,
            )
            .await
            .expect("stream RawCiphertext");
            assert_eq!(raw_streamed, raw_bytes.len() as u64);
            assert_eq!(raw_sink.0, raw_bytes);

            let mut bad_etag = raw_etag;
            bad_etag[0] ^= 0xff;
            let bad_raw_sealed = seal_share_capsule_v1(
                share_id,
                &capsule_key,
                &nonce,
                &raw_uri,
                raw_bytes.len() as u64,
                None,
                raw_root,
                Some("cipher.bin"),
                &SharePayloadMode::RawCiphertext {
                    expected_blake3_etag: Some(bad_etag),
                },
            )
            .expect("seal bad raw");
            let bad_raw_unsealed =
                unseal_share_capsule_v1(&bad_raw_sealed, share_id, &capsule_key, 1_700_000_000_000)
                    .expect("unseal bad raw");
            let bad_raw_h = share_reg
                .borrow_mut()
                .register(bad_raw_unsealed, "share:seed".to_string())
                .expect("reg bad raw");
            let mut bad_raw_sink = VecSink(Vec::new());
            let etag_err = stream_shared_object_with_fetcher(
                &share_reg,
                &oob_reg,
                bad_raw_h,
                1_700_000_000_000,
                &raw_fetcher,
                &OobWasmRetryPolicy::default(),
                &NoCancel,
                &mut bad_raw_sink,
            )
            .await
            .expect_err("etag mismatch fails");
            assert_eq!(etag_err.code, OobWasmErrorCode::AeadDecryptionFailed);

            // Strict `validate_capsule_share_id` whitespace/length parity & all-zero root digest guard.
            use crate::share_capsule::{
                encode_base64url_nopad, unwrap_json_share_capsule, validate_capsule_share_id,
            };
            assert!(validate_capsule_share_id(" sh_valid123").is_err());
            assert!(validate_capsule_share_id("sh_valid123 ").is_err());
            assert!(validate_capsule_share_id("sh_").is_err());
            assert!(validate_capsule_share_id("sh_a").is_ok());

            // JSON `{"capsule_b64": ...}` canonical wrapper unwrapping & abuse bounds.
            let b64 = encode_base64url_nopad(&sealed).expect("b64");
            let json_ok = format!(r#"  {{"capsule_b64":"{}"}}  "#, b64.as_str());
            let unwrapped = unwrap_json_share_capsule(json_ok.as_bytes()).expect("json unwrap");
            assert_eq!(unwrapped.as_slice(), sealed.as_slice());
            assert!(unwrap_json_share_capsule(br#"{"capsule_b64":"AAAA="}"#).is_err());
            assert!(unwrap_json_share_capsule(br#"{"capsule_b64":"not_valid"}"#).is_err());
            assert!(unwrap_json_share_capsule(&vec![b' '; 8193]).is_err());
            assert!(unwrap_json_share_capsule(br#"{"other":"x"}"#).is_err());

            let zero_digest_child = seal_share_capsule_v1(
                share_id,
                &capsule_key,
                &nonce,
                &dm_uri,
                wire.len() as u64,
                None,
                [0u8; 32],
                None,
                &SharePayloadMode::V3Subkey {
                    payload_key: Zeroizing::new(payload_key),
                    plaintext_size: plaintext.len() as u64,
                },
            )
            .expect("seal zero digest");
            let zero_err = unseal_share_capsule_v1(
                &zero_digest_child,
                share_id,
                &capsule_key,
                1_700_000_000_000,
            )
            .expect_err("all-zero datamap_root_blake3 on is_child() must fail upfront");
            assert_eq!(zero_err.code, OobWasmErrorCode::ShareCapsuleInvalid);

            // Active reader handle guard refuses overwrite so open readers cannot be orphaned.
            let active_reader = share_reg
                .borrow()
                .get(raw_h)
                .expect("open raw_h")
                .oob_reader_handle
                .expect("bound oob reader");
            assert_eq!(
                share_reg
                    .borrow_mut()
                    .set_oob_reader_handle(raw_h, 999, &oob_reg),
                Err(Some(active_reader))
            );
            assert!(oob_reg.borrow().is_reader_open(active_reader));

            // Closed handle race guard returns Err(None) and closes the bound reader.
            assert!(share_reg.borrow_mut().close(raw_h, &oob_reg));
            assert!(!oob_reg.borrow().is_reader_open(active_reader));
            assert_eq!(
                share_reg
                    .borrow_mut()
                    .set_oob_reader_handle(raw_h, 999, &oob_reg),
                Err(None)
            );
        });
    }

    #[test]
    fn share_webrtc_public_unicast_filter_blocks_private_lan_imds_and_nat64() {
        use crate::seeds::{validate_share_ice_or_sdp, validate_share_webrtc_peer_multiaddr};

        let bundled = resolve_effective_webrtc_seeds(&[]).expect("bundled webrtc seeds");
        let suffix = bundled[0]
            .split_once("/webrtc-direct/")
            .expect("bundled seed must have /webrtc-direct/ suffix")
            .1;
        let make_maddr =
            |proto: &str, host: &str| format!("/{proto}/{host}/udp/443/webrtc-direct/{suffix}");

        for bad_v4 in [
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.50",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            let err =
                validate_share_webrtc_peer_multiaddr(&make_maddr("ip4", bad_v4)).expect_err(bad_v4);
            assert_eq!(err.code, OobWasmErrorCode::InvalidEndpoint, "{bad_v4}");
        }

        for bad_v6 in [
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1234",
            "::ffff:192.168.1.1",
            "::ffff:10.0.0.5",
            "64:ff9b::169.254.169.254",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::127.0.0.1",
            "2002:0a00:0001::1",
        ] {
            let err =
                validate_share_webrtc_peer_multiaddr(&make_maddr("ip6", bad_v6)).expect_err(bad_v6);
            assert_eq!(err.code, OobWasmErrorCode::InvalidEndpoint, "{bad_v6}");
            let ice_err = validate_share_ice_or_sdp(&format!(
                "candidate:1 1 UDP 2122252543 {bad_v6} 54321 typ host"
            ))
            .expect_err(bad_v6);
            assert_eq!(ice_err.code, OobWasmErrorCode::InvalidEndpoint, "{bad_v6}");
        }

        assert!(
            validate_share_ice_or_sdp("candidate:1 1 UDP 1234 99757c4b.local 54321 typ host")
                .is_err()
        );
        assert!(validate_share_webrtc_peer_multiaddr(&make_maddr("ip4", "198.51.100.25")).is_ok());
        assert!(validate_share_webrtc_peer_multiaddr(&make_maddr("ip4", "1.1.1.1")).is_ok());
        assert!(
            validate_share_webrtc_peer_multiaddr(&make_maddr("ip6", "2606:4700:4700::1111"))
                .is_ok()
        );
    }

    mod share_proptests {
        use super::*;
        use crate::seeds::validate_public_unicast_ip;
        use crate::share_capsule::{
            compute_datamap_root_blake3_from_index, seal_share_capsule_v1, unseal_share_capsule_v1,
            SharePayloadMode,
        };
        use proptest::prelude::*;
        use self_encryption::DataMapIndex;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use zeroize::Zeroizing;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            #[test]
            fn prop_rfc1918_and_nat64_private_ips_rejected_in_share_mode(
                a in any::<u8>(),
                b in any::<u8>(),
                c in any::<u8>(),
                d in any::<u8>(),
            ) {
                let rfc1918 = match a % 5 {
                    0 => Ipv4Addr::new(10, b, c, d),
                    1 => Ipv4Addr::new(172, 16 + (b % 16), c, d),
                    2 => Ipv4Addr::new(192, 168, c, d),
                    3 => Ipv4Addr::new(127, b, c, d),
                    _ => Ipv4Addr::new(169, 254, c, d),
                };
                prop_assert!(validate_public_unicast_ip(IpAddr::V4(rfc1918)).is_err());

                let oct = rfc1918.octets();
                let mapped = Ipv6Addr::new(
                    0, 0, 0, 0, 0, 0xffff,
                    ((oct[0] as u16) << 8) | (oct[1] as u16),
                    ((oct[2] as u16) << 8) | (oct[3] as u16),
                );
                prop_assert!(validate_public_unicast_ip(IpAddr::V6(mapped)).is_err());

                let nat64 = Ipv6Addr::new(
                    0x0064, 0xff9b, 0, 0, 0, 0,
                    ((oct[0] as u16) << 8) | (oct[1] as u16),
                    ((oct[2] as u16) << 8) | (oct[3] as u16),
                );
                prop_assert!(validate_public_unicast_ip(IpAddr::V6(nat64)).is_err());
            }

            #[test]
            fn prop_share_capsule_aad_ttl_and_root_digest_binding(
                capsule_key in any::<[u8; 32]>(),
                nonce in any::<[u8; 12]>(),
                suffix in "[A-Za-z0-9_-]{8,24}",
                exp_ms in 1000u64..9_000_000_000_000u64,
                delta in 0u64..10_000u64,
                flip_idx in 0usize..32usize,
                flip_mask in 1u8..=255u8,
            ) {
                prop_assume!(capsule_key != [0u8; 32]);
                let raw = vec![0x7Au8; 64];
                let (dm, chunks) = self_encryption::encrypt(Bytes::from(raw.clone())).expect("enc");
                let _ = chunks;
                let dm_idx = DataMapIndex::new(&dm).expect("idx");
                let root_digest = compute_datamap_root_blake3_from_index(&dm_idx, raw.len() as u64);
                let dm_uri = format!("autonomi://{}", serde_json::to_string(&dm).expect("json"));

                let share_id = format!("sh_{suffix}");
                let wrong_id = format!("sh_x{suffix}");

                let mut etag = [0x33u8; 32];
                etag[0] ^= capsule_key[0];
                let sealed = seal_share_capsule_v1(
                    &share_id,
                    &capsule_key,
                    &nonce,
                    &dm_uri,
                    raw.len() as u64,
                    Some(exp_ms),
                    root_digest,
                    Some("payload.bin"),
                    &SharePayloadMode::RawCiphertext {
                        expected_blake3_etag: Some(etag),
                    },
                )
                .expect("seal");

                // Wrong share_id AAD always fails AEAD auth.
                prop_assert_eq!(
                    unseal_share_capsule_v1(&sealed, &wrong_id, &capsule_key, exp_ms.saturating_sub(1))
                        .expect_err("aad mismatch")
                        .code,
                    OobWasmErrorCode::AeadDecryptionFailed
                );

                // Client clock >= exp_ms always fails with ShareLinkExpiredOrRevoked.
                prop_assert_eq!(
                    unseal_share_capsule_v1(&sealed, &share_id, &capsule_key, exp_ms.saturating_add(delta))
                        .expect_err("expired")
                        .code,
                    OobWasmErrorCode::ShareLinkExpiredOrRevoked
                );

                // Tampered datamap_root_blake3 always fails upfront on root DataMap.
                let mut bad_digest = root_digest;
                bad_digest[flip_idx] ^= flip_mask;
                let bad_sealed = seal_share_capsule_v1(
                    &share_id,
                    &capsule_key,
                    &nonce,
                    &dm_uri,
                    raw.len() as u64,
                    Some(exp_ms),
                    bad_digest,
                    Some("payload.bin"),
                    &SharePayloadMode::V3Subkey {
                        payload_key: Zeroizing::new([0x44u8; 32]),
                        plaintext_size: 16,
                    },
                )
                .expect("seal bad digest");
                prop_assert_eq!(
                    unseal_share_capsule_v1(&bad_sealed, &share_id, &capsule_key, exp_ms.saturating_sub(1))
                        .expect_err("bad digest")
                        .code,
                    OobWasmErrorCode::ShareCapsuleInvalid
                );
            }
        }
    }

    #[test]
    fn verify_committed_datamap_spot_check_wasm_passes_valid_and_rejects_fake_or_corrupt_chunks() {
        use crate::error::OobWasmErrorCode;

        futures::executor::block_on(async {
            let raw = make_pattern_bytes(48 * 1024);
            let (dm, mut base) = InMemoryFetcher::from_payload(&raw);
            let dm_uri = format!(
                "autonomi://{}",
                serde_json::to_string(&dm).expect("serialize datamap")
            );
            let policy = OobWasmRetryPolicy::default();

            let addr = verify_committed_datamap_spot_check_with_fetcher(
                &dm_uri,
                0,
                raw.len() as u64,
                0x1234_5678_9abc_def0,
                &base,
                &policy,
                &NoCancel,
            )
            .await
            .expect("valid wasm spot check");
            assert!(dm.infos().iter().any(|i| i.dst_hash.0 == addr));
            assert_eq!(base.fetch_count(), 1);

            let fake_err = verify_committed_datamap_spot_check_with_fetcher(
                "autonomi://{\"infos\":[]}",
                0,
                100,
                1,
                &base,
                &policy,
                &NoCancel,
            )
            .await
            .unwrap_err();
            assert_eq!(fake_err.code, OobWasmErrorCode::ServerFakeCommitDetected);

            struct UdpBlockedFetcher;
            impl WasmChunkFetcher for UdpBlockedFetcher {
                fn fetch_chunk(
                    &self,
                    _addr: [u8; 32],
                ) -> LocalBoxFuture<'_, Result<Option<Bytes>, OobWasmError>> {
                    async { Err(OobWasmError::udp_blocked("webrtc ice failed")) }.boxed_local()
                }
                fn sleep_ms(&self, _ms: u32) -> LocalBoxFuture<'_, ()> {
                    async {}.boxed_local()
                }
                fn evict_raw_chunk(&self, _addr: &[u8; 32]) {}
            }
            let udp_err = verify_committed_datamap_spot_check_with_fetcher(
                &dm_uri,
                0,
                raw.len() as u64,
                1,
                &UdpBlockedFetcher,
                &policy,
                &NoCancel,
            )
            .await
            .unwrap_err();
            assert_eq!(udp_err.code, OobWasmErrorCode::OutOfBandUdpBlocked);

            if let Some(buf) = base.chunks.get_mut(&addr) {
                let mut tampered = buf.to_vec();
                tampered[0] ^= 0xAA;
                *buf = Bytes::from(tampered);
            }
            let corrupt_err = verify_committed_datamap_spot_check_with_fetcher(
                &dm_uri,
                0,
                raw.len() as u64,
                0x1234_5678_9abc_def0,
                &base,
                &policy,
                &NoCancel,
            )
            .await
            .unwrap_err();
            assert_eq!(corrupt_err.code, OobWasmErrorCode::ServerFakeCommitDetected);
        });
    }
}
