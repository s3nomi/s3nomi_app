//! Standalone single-threaded WebRTC Direct sidecar (`s3nomi_oob_wasm` -> `web/pkg-oob/`) for
//! Zero-Egress Web Vault Out-of-Band Autonomi reads (`34.3`).
//!
//! Compiled separately from `rust/` without `+atomics` / `--shared-memory` so `web/pkg/rust_lib_s3nomi_app_bg.wasm`
//! stays `< 3.5 MiB` and `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` stays strictly `< 1.2 MiB`.

pub mod error;
pub mod reader;
pub mod seeds;

#[cfg(target_arch = "wasm32")]
pub mod wasm_api;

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
pub const S3NOMI_OOB_RUST_CONTENT_HASH: i32 = {
    let mut h: u32 = 0x811c_9dc5;
    h = fnv1a_32_step(h, include_bytes!("../Cargo.toml"));
    h = fnv1a_32_step(h, include_bytes!("../Cargo.lock"));
    h = fnv1a_32_step(h, include_bytes!("lib.rs"));
    h = fnv1a_32_step(h, include_bytes!("error.rs"));
    h = fnv1a_32_step(h, include_bytes!("reader.rs"));
    h = fnv1a_32_step(h, include_bytes!("seeds.rs"));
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
        read_oob_wire_range_with_fetcher, CancelSignal, LocalBoxFuture, NoCancel,
        OobSidecarRegistry, OobWasmRetryPolicy, OpenOobRangeReaderSpec, WasmChunkFetcher,
        MAX_WASM_SINGLE_RANGE_READ_BYTES, OOB_WASM_CONTAINER_CACHE_CHUNKS,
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
}
