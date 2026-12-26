use super::*;
use crate::crypto_v3::{
    seal_single_chunk_v3_slice, seal_v3_in_place, ENVELOPE_HEADER_LEN, STREAM_FRAME_WIRE_LEN,
};
use crate::errors::S3nomiErrorCode;
use ant_core::data::{DevnetManifest, MultiAddr, XorName};
use bytes::Bytes;
use self_encryption::DataMap;
use std::collections::HashMap;
use std::future::Future;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct InMemoryChunkStore {
    chunks: Arc<Mutex<HashMap<XorName, Bytes>>>,
    total_fetches: Arc<AtomicUsize>,
    fetches_by_addr: Arc<Mutex<HashMap<XorName, usize>>>,
    transient_failures_remaining: Arc<Mutex<HashMap<XorName, usize>>>,
    forced_error: Arc<Mutex<Option<S3nomiError>>>,
    artificial_delay: Arc<Mutex<Option<Duration>>>,
    transient_timeouts_remaining: Arc<Mutex<HashMap<XorName, (usize, Duration)>>>,
}

impl InMemoryChunkStore {
    fn new() -> Self {
        Self::default()
    }

    fn insert_encrypted_chunks(&self, chunks: Vec<self_encryption::EncryptedChunk>) {
        let mut guard = self.chunks.lock().unwrap();
        for chunk in chunks {
            let addr = self_encryption::hash::content_hash(&chunk.content).0;
            guard.insert(addr, chunk.content);
        }
    }

    fn encrypt_and_store(&self, wire_bytes: &[u8]) -> (DataMap, String) {
        let (dm, chunks) =
            self_encryption::encrypt(Bytes::copy_from_slice(wire_bytes)).expect("self_encryption");
        self.insert_encrypted_chunks(chunks);
        let uri = format!(
            "autonomi://{}",
            serde_json::to_string(&dm).expect("datamap json")
        );
        (dm, uri)
    }

    fn fetch_count(&self, addr: &XorName) -> usize {
        self.fetches_by_addr
            .lock()
            .unwrap()
            .get(addr)
            .copied()
            .unwrap_or(0)
    }

    fn total_fetch_calls(&self) -> usize {
        self.total_fetches.load(Ordering::SeqCst)
    }
}

impl ChunkFetcher for InMemoryChunkStore {
    fn fetch_chunk<'a>(
        &'a self,
        addr: XorName,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
        Box::pin(async move {
            self.total_fetches.fetch_add(1, Ordering::SeqCst);
            {
                let mut counts = self.fetches_by_addr.lock().unwrap();
                *counts.entry(addr).or_insert(0) += 1;
            }
            let delay = *self.artificial_delay.lock().unwrap();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            let per_attempt_timeout_delay = {
                let mut map = self.transient_timeouts_remaining.lock().unwrap();
                if let Some((rem, d)) = map.get_mut(&addr) {
                    if *rem > 0 {
                        *rem -= 1;
                        Some(*d)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(d) = per_attempt_timeout_delay {
                tokio::time::sleep(d).await;
            }
            if let Some(err) = self.forced_error.lock().unwrap().clone() {
                return Err(err);
            }
            {
                let mut rem = self.transient_failures_remaining.lock().unwrap();
                if let Some(left) = rem.get_mut(&addr) {
                    if *left > 0 {
                        *left -= 1;
                        return Ok(None);
                    }
                }
            }
            Ok(self.chunks.lock().unwrap().get(&addr).cloned())
        })
    }
}

fn fast_test_policy() -> OobRangeRetryPolicy {
    OobRangeRetryPolicy {
        max_attempts: 3,
        base_backoff: Duration::from_millis(2),
        idle_timeout: Duration::from_millis(80),
        prefetch_chunks: 4,
    }
}

fn make_temp_test_dir(tag: &str) -> std::path::PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "s3nomi_oob_test_{tag}_{}_{:016x}",
        std::process::id(),
        u64::from_le_bytes(rnd)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

#[test]
fn test_client_pool_constants_config_and_bootstrap_resolution() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        assert_eq!(OOB_CHUNK_CACHE_CAPACITY, 8);
        assert_eq!(OOB_ADAPTIVE_MAX_FETCH, 8);
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        assert_eq!(OOB_CHUNK_CACHE_CAPACITY, 4);
        assert_eq!(OOB_ADAPTIVE_MAX_FETCH, 4);
    }

    let mainnet_cfg = build_oob_client_config(false, true);
    assert!(!mainnet_cfg.allow_loopback);
    assert!(mainnet_cfg.ipv6);
    assert_eq!(mainnet_cfg.adaptive.max.fetch, OOB_ADAPTIVE_MAX_FETCH);
    assert!(mainnet_cfg.adaptive.min_concurrency <= OOB_ADAPTIVE_MAX_FETCH);

    let devnet_cfg = build_oob_client_config(true, false);
    assert!(devnet_cfg.allow_loopback);
    assert!(!devnet_cfg.ipv6);
    assert_eq!(devnet_cfg.adaptive.max.fetch, OOB_ADAPTIVE_MAX_FETCH);

    assert_eq!(
        OobBootstrapSource::from_endpoint_and_custom_seeds(Some("https://s3.s3nomi.net"), &[])
            .unwrap(),
        OobBootstrapSource::Mainnet
    );
    assert_eq!(
        OobBootstrapSource::from_endpoint_and_custom_seeds(None, &[]).unwrap(),
        OobBootstrapSource::Mainnet
    );
    assert_eq!(
        OobBootstrapSource::from_endpoint_and_custom_seeds(Some("http://127.0.0.1:8080"), &[])
            .unwrap(),
        OobBootstrapSource::LocalDevnet {
            port_hint: Some(8080)
        }
    );
    assert_eq!(
        OobBootstrapSource::from_endpoint_and_custom_seeds(Some("http://localhost:9000"), &[])
            .unwrap(),
        OobBootstrapSource::LocalDevnet {
            port_hint: Some(9000)
        }
    );

    let parsed = parse_custom_quic_seeds(&[
        "127.0.0.1:12000, /ip4/127.0.0.1/udp/12001/quic".to_string(),
        "127.0.0.1:12000".to_string(),
    ])
    .unwrap();
    assert_eq!(parsed.len(), 2);

    let bad_seed = parse_custom_quic_seeds(&["127.0.0.1:0".to_string()]).unwrap_err();
    assert_eq!(bad_seed.code, S3nomiErrorCode::InvalidEndpoint);

    let pool = OobClientPool::new();
    assert_eq!(pool.pooled_client_count(), 0);
    assert_eq!(pool.scrub_chunk_caches(), 0);
    assert_eq!(pool.evict_incompatible_ipv6(false), 0);
    assert_eq!(pool.evict_incompatible_ipv6(true), 0);
    assert_eq!(pool.evict_and_retire_all(), 0);
    assert_eq!(scrub_oob_chunk_caches(), 0);
    assert_eq!(evict_incompatible_ipv6_oob_clients(false), 0);
}

#[test]
fn test_devnet_discovery_and_udp_error_classification() {
    let dir = make_temp_test_dir("devnet_disc");
    let srv_dir = dir.join("s3nomi_srv_18443");
    std::fs::create_dir_all(&srv_dir).unwrap();

    // 1. No manifest and no server.log -> fails immediately with OutOfBandUdpBlocked (zero mainnet leakage).
    let missing_err =
        client_pool::discover_local_devnet_peers_with_dirs(None, Some(18443), &dir, None, None)
            .unwrap_err();
    assert_eq!(missing_err.code, S3nomiErrorCode::OutOfBandUdpBlocked);

    // 2. Bind an active loopback UDP socket and write a DevnetManifest pointing to it + a dead port.
    let active_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let active_addr = active_udp.local_addr().unwrap();
    let dead_probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_probe.local_addr().unwrap();
    drop(dead_probe);

    let manifest = DevnetManifest {
        base_port: active_addr.port(),
        node_count: 2,
        bootstrap: vec![MultiAddr::quic(dead_addr), MultiAddr::quic(active_addr)],
        data_dir: srv_dir.clone(),
        created_at: "2026-12-07T00:00:00Z".to_string(),
        evm: None,
    };
    let manifest_path = srv_dir.join("devnet-manifest.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let discovered =
        client_pool::discover_local_devnet_peers_with_dirs(None, Some(18443), &dir, None, None)
            .unwrap();
    assert_eq!(discovered, vec![MultiAddr::quic(active_addr)]);

    // 3. Remove manifest and verify `server.log` bootstrap multiaddr fallback discovery.
    std::fs::remove_file(&manifest_path).unwrap();
    let log_line = format!(
        "2026-12-07T01:00:00Z INFO ant_core::node::devnet: Devnet running: 5 nodes, bootstrap: [\"/ip4/127.0.0.1/udp/{}/quic\"]\n",
        active_addr.port()
    );
    std::fs::write(srv_dir.join("server.log"), log_line).unwrap();
    let from_log =
        client_pool::discover_local_devnet_peers_with_dirs(None, Some(18443), &dir, None, None)
            .unwrap();
    assert_eq!(from_log, vec![MultiAddr::quic(active_addr)]);

    drop(active_udp);
    let _ = std::fs::remove_dir_all(&dir);

    // 4. Error classification: 0 connected peers vs >0 connected peers.
    let connect_blocked =
        classify_ant_connect_error(ant_core::data::Error::Timeout("handshake timed out".into()));
    assert_eq!(connect_blocked.code, S3nomiErrorCode::OutOfBandUdpBlocked);

    let chunk_blocked = client_pool::classify_ant_chunk_error(
        ant_core::data::Error::Network("all QUIC streams closed".into()),
        0,
    );
    assert_eq!(chunk_blocked.code, S3nomiErrorCode::OutOfBandUdpBlocked);

    let chunk_p2p = client_pool::classify_ant_chunk_error(
        ant_core::data::Error::NotFound("chunk missing".into()),
        5,
    );
    assert_eq!(chunk_p2p.code, S3nomiErrorCode::OutOfBandP2pFailed);
}

#[test]
fn test_datamap_uri_parsing_encodings_and_bearer_redaction() {
    assert_eq!(
        parse_autonomi_datamap_uri("").unwrap_err().code,
        S3nomiErrorCode::OutOfBandNotCommitted
    );
    assert_eq!(
        parse_autonomi_datamap_uri("  spooled ").unwrap_err().code,
        S3nomiErrorCode::OutOfBandNotCommitted
    );
    assert_eq!(
        parse_autonomi_datamap_uri("autonomi://").unwrap_err().code,
        S3nomiErrorCode::OutOfBandCoordinateInvalid
    );
    assert_eq!(
        parse_autonomi_datamap_uri("enc:deadbeef").unwrap_err().code,
        S3nomiErrorCode::OutOfBandCoordinateInvalid
    );

    let secret_marker = "SUPER_SECRET_BEARER_SRC_HASH_MARKER_9911";
    let bad_err =
        parse_autonomi_datamap_uri(&format!("autonomi://{{\"broken\":\"{secret_marker}\""))
            .unwrap_err();
    assert_eq!(bad_err.code, S3nomiErrorCode::OutOfBandCoordinateInvalid);
    assert!(
        !bad_err.message.contains(secret_marker),
        "Bearer DataMap payload leaked into error diagnostic: {}",
        bad_err.message
    );

    // Real self_encryption DataMap round-trips via both JSON and hex-encoded bincode!
    let sample = vec![0x42u8; 8 * 1024];
    let (dm, _chunks) = self_encryption::encrypt(Bytes::from(sample)).unwrap();
    let json_uri = format!("autonomi://{}", serde_json::to_string(&dm).unwrap());
    let hex_uri = format!("autonomi://{}", hex::encode(dm.to_bytes().unwrap()));

    let parsed_json = parse_autonomi_datamap_uri(&json_uri).unwrap();
    let parsed_hex = parse_autonomi_datamap_uri(&hex_uri).unwrap();
    assert_eq!(parsed_json, dm);
    assert_eq!(parsed_hex, dm);
}

#[test]
fn test_chunk_selective_batched_container_reads_only_overlapping_chunks() {
    let store = InMemoryChunkStore::new();
    let policy = fast_test_policy();
    let master_key = [0x5Au8; 32];

    // Build 3 distinct encrypted v3 objects packed into a ~17 MiB multi-chunk container
    // (`self_encryption` MAX_CHUNK_SIZE = 4 MiB -> >= 5 distinct chunks).
    let plain_a = vec![0x11u8; 24 * 1024];
    let plain_b = (0..(96 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect::<Vec<u8>>();
    let plain_c = vec![0x33u8; 32 * 1024];

    let env_a = seal_single_chunk_v3_slice(&plain_a, master_key).unwrap();
    let env_b = seal_single_chunk_v3_slice(&plain_b, master_key).unwrap();
    let env_c = seal_single_chunk_v3_slice(&plain_c, master_key).unwrap();

    let mut container = Vec::with_capacity(17_200_000);
    let _off_a = 0u64;
    container.extend_from_slice(&env_a);
    container.resize(8_600_000, 0xAA);
    let off_b = container.len() as u64;
    container.extend_from_slice(&env_b);
    container.resize(17_100_000, 0xBB);
    let off_c = container.len() as u64;
    container.extend_from_slice(&env_c);

    let (dm, uri) = store.encrypt_and_store(&container);
    assert!(
        dm.is_child(),
        "Expected >12.5 MiB container DataMap to be shrunk (`is_child() == true`)"
    );
    let root_dm = block_on_oob(resolve_root_datamap(dm.clone(), &store, &policy, None)).unwrap();
    let index = self_encryption::DataMapIndex::new(&root_dm).unwrap();
    assert!(
        index.infos().len() >= 4,
        "Expected >= 4 root self_encryption chunks, got {}",
        index.infos().len()
    );
    // Reset fetch counters after inspecting root_dm so we measure strictly the File B download.
    store.total_fetches.store(0, Ordering::SeqCst);
    store.fetches_by_addr.lock().unwrap().clear();

    // Download ONLY File B from the middle of the batched container.
    let coords_b = OobObjectCoordinates {
        datamap: uri.clone(),
        batch_offset: off_b,
        file_length: env_b.len() as u64,
        etag: None,
    };
    let mut out_b = Vec::new();
    let outcome = stream_oob_object_to_writer(
        &coords_b,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut out_b,
    )
    .unwrap();
    assert_eq!(outcome.wire_bytes_read, env_b.len() as u64);
    assert_eq!(outcome.output_bytes_written, plain_b.len() as u64);
    assert_eq!(out_b, plain_b);

    // Non-overlapping root Chunk 0 (holding File A) and final root chunk (holding File C) MUST have 0 fetches!
    let first_chunk_addr = index.infos()[0].dst_hash.0;
    let last_chunk_addr = index.infos().last().unwrap().dst_hash.0;
    assert_eq!(store.fetch_count(&first_chunk_addr), 0);
    assert_eq!(store.fetch_count(&last_chunk_addr), 0);
    // Only the 3 tiny child-map chunks + 1-2 overlapping data chunks are fetched (never all 5 root chunks!).
    assert!(store.total_fetch_calls() >= 4 && store.total_fetch_calls() <= 5);

    // Out-of-bounds and u64 overflow coordinates fail closed with OutOfBandCoordinateInvalid.
    let oob_coords = OobObjectCoordinates {
        datamap: uri.clone(),
        batch_offset: off_c,
        file_length: (env_c.len() as u64) + 1,
        etag: None,
    };
    let mut sink = Vec::new();
    let err = stream_oob_object_to_writer(
        &oob_coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::OutOfBandCoordinateInvalid);
    assert!(sink.is_empty());

    let overflow_coords = OobObjectCoordinates {
        datamap: uri,
        batch_offset: u64::MAX - 10,
        file_length: 20,
        etag: None,
    };
    let overflow_err = stream_oob_object_to_writer(
        &overflow_coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(
        overflow_err.code,
        S3nomiErrorCode::OutOfBandCoordinateInvalid
    );
}

#[test]
fn test_hierarchical_shrunk_child_datamap_unwrap_and_depth_cap() {
    let store = InMemoryChunkStore::new();
    let policy = fast_test_policy();
    let master_key = [0x77u8; 32];

    // Encrypt a > 16 MiB (`16 MiB + 128 KiB` = 3 `8 MiB` v3 STREAM frames, >= 5 `4 MiB`
    // `self_encryption` chunks) object and shrink its root DataMap via real `shrink_data_map`!
    let big_wire = {
        let mut multi_plain = Zeroizing::new(
            (0..(16 * 1024 * 1024 + 128 * 1024))
                .map(|i| ((i * 17 + 5) & 0xFF) as u8)
                .collect::<Vec<u8>>(),
        );
        let expected_plain = multi_plain.clone();
        seal_v3_in_place(&mut multi_plain, master_key).unwrap();
        (expected_plain, std::mem::take(&mut *multi_plain))
    };
    let (shrunk_child_dm, child_uri) = store.encrypt_and_store(&big_wire.1);
    assert!(
        shrunk_child_dm.is_child(),
        "Expected >12.5 MiB self_encryption::encrypt output to be shrunk (`is_child() == true`)"
    );
    let unwrapped_root_dm = block_on_oob(resolve_root_datamap(
        shrunk_child_dm.clone(),
        &store,
        &policy,
        None,
    ))
    .unwrap();
    assert!(
        !unwrapped_root_dm.is_child() && unwrapped_root_dm.len() >= 4,
        "Expected unwrapped root DataMap to have >= 4 chunks, got {}",
        unwrapped_root_dm.len()
    );

    let coords = OobObjectCoordinates {
        datamap: child_uri,
        batch_offset: 0,
        file_length: big_wire.1.len() as u64,
        etag: None,
    };

    // Full 3-frame (`> 16 MiB`) download through genuine bincode-shrunk child DataMap!
    let mut out = Vec::new();
    let outcome = stream_oob_object_to_writer(
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut out,
    )
    .unwrap();
    assert_eq!(outcome.output_bytes_written, big_wire.0.len() as u64);
    assert_eq!(out, *big_wire.0);

    // Chunk 0 preview reads ONLY Chunk 0 (`8 MiB`) without fetching later v3 frames!
    let preview =
        read_oob_first_v3_chunk_preview(&coords, &master_key, &store, &policy, None).unwrap();
    assert_eq!(
        preview.get_data(),
        &big_wire.0[..(STREAM_FRAME_WIRE_LEN - 16)]
    );

    // Depth > MAX_DATAMAP_CHILD_DEPTH (8) fails closed with OutOfBandCoordinateInvalid.
    // (`child = Some(0)` marks `is_child() == true` while matching `encrypt`'s `child_level = 0`.)
    let mut deep_dm = unwrapped_root_dm;
    for _depth in 1..=(MAX_DATAMAP_CHILD_DEPTH + 1) {
        let mut ser = serde_json::to_vec(&deep_dm).unwrap();
        if ser.len() < 3200 {
            ser.resize(3200, b' ');
        }
        let (enc_dm, enc_chunks) = self_encryption::encrypt(Bytes::from(ser)).unwrap();
        store.insert_encrypted_chunks(enc_chunks);
        deep_dm = DataMap::with_child(enc_dm.infos().to_vec(), 0);
    }
    let depth_err = block_on_oob(resolve_root_datamap(deep_dm, &store, &policy, None)).unwrap_err();
    assert_eq!(depth_err.code, S3nomiErrorCode::OutOfBandCoordinateInvalid);
}

#[test]
fn test_strict_v3_bespoke_rejection_anti_truncation_and_raw_ciphertext_blake3_atomic_commit() {
    let store = InMemoryChunkStore::new();
    let policy = fast_test_policy();
    let master_key = [0x99u8; 32];
    let dir = make_temp_test_dir("modes_atomic");

    // 1. 0-byte plaintext encrypted as 48-byte `S3N\x03` envelope succeeds in StrictV3!
    let empty_v3 = seal_single_chunk_v3_slice(&[], master_key).unwrap();
    assert_eq!(empty_v3.len(), 48);
    // Pad inside a batched container >= 3 KiB for `self_encryption::encrypt`.
    let mut batch_buf = vec![0xEEu8; 4096];
    let empty_off = 128u64;
    batch_buf[empty_off as usize..empty_off as usize + 48].copy_from_slice(&empty_v3);

    // 2. Bespoke `.age` pre-encrypted ciphertext (`file_length > 0`, no `S3N\x03` magic).
    let bespoke_age =
        b"age-encryption.org/v1\n-> X25519 abcdef1234567890\n--- payloadciphertext9876543210";
    let bespoke_off = 512u64;
    batch_buf[bespoke_off as usize..bespoke_off as usize + bespoke_age.len()]
        .copy_from_slice(bespoke_age);
    let bespoke_blake3_hex = blake3::hash(bespoke_age).to_hex().to_string();

    // 3. Truncated `S3N\x03` header (`20` bytes starting with `S3N\x03` magic) -> AeadDecryptionFailed!
    let trunc_off = 1024u64;
    batch_buf[trunc_off as usize..trunc_off as usize + 20].copy_from_slice(&empty_v3[..20]);

    let (_dm, uri) = store.encrypt_and_store(&batch_buf);

    // Verify 0-byte `S3N\x03` object commits cleanly via `AtomicPartFile`.
    let empty_target = dir.join("zero_plain.bin");
    let empty_res = stream_oob_object_to_atomic_path(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: empty_off,
            file_length: 48,
            etag: None,
        },
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &empty_target,
        false,
    )
    .unwrap();
    assert_eq!(empty_res.output_bytes_written, 0);
    assert_eq!(std::fs::read(&empty_target).unwrap(), Vec::<u8>::new());

    // Verify bespoke `.age` ciphertext FAILS CLOSED in default `StrictV3` with `NonV3BespokeCiphertext`
    // and leaves ZERO target or `.s3nomi.part` files on disk!
    let bespoke_strict_target = dir.join("backup.age");
    let bespoke_err = stream_oob_object_to_atomic_path(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: bespoke_off,
            file_length: bespoke_age.len() as u64,
            etag: Some(format!("\"{bespoke_blake3_hex}\"")),
        },
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &bespoke_strict_target,
        false,
    )
    .unwrap_err();
    assert_eq!(bespoke_err.code, S3nomiErrorCode::NonV3BespokeCiphertext);
    assert!(!bespoke_strict_target.exists());

    // Verify truncated `S3N\x03` (`20B` WITH `S3N\x03` magic) fails with `AeadDecryptionFailed` (NOT bespoke!).
    let mut trunc_out = Vec::new();
    let trunc_err = stream_oob_object_to_writer(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: trunc_off,
            file_length: 20,
            etag: None,
        },
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut trunc_out,
    )
    .unwrap_err();
    assert_eq!(trunc_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    // Verify `file_length == 0` in `StrictV3` fails closed with `AeadDecryptionFailed` (anti-truncation).
    let zero_wire_err = stream_oob_object_to_writer(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: 0,
            file_length: 0,
            etag: None,
        },
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut trunc_out,
    )
    .unwrap_err();
    assert_eq!(zero_wire_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    // Verify explicit `RawCiphertextPassthrough` with wrong 64-hex BLAKE3 ETag fails BEFORE commit!
    let wrong_etag = "00".repeat(32);
    let bad_etag_err = stream_oob_object_to_atomic_path(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: bespoke_off,
            file_length: bespoke_age.len() as u64,
            etag: Some(wrong_etag),
        },
        OobReadMode::raw_ciphertext(None),
        &store,
        &policy,
        None,
        &bespoke_strict_target,
        false,
    )
    .unwrap_err();
    assert_eq!(bad_etag_err.code, S3nomiErrorCode::AeadDecryptionFailed);
    assert!(!bespoke_strict_target.exists());

    // Verify zero orphaned `.s3nomi.part` files remain after failed downloads!
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.ends_with(".s3nomi.part"),
            "Orphaned part file leaked: {name}"
        );
    }

    // Verify explicit `RawCiphertextPassthrough` with valid single-part 64-hex BLAKE3 ETag commits `0600` file!
    let raw_ok = stream_oob_object_to_atomic_path(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: bespoke_off,
            file_length: bespoke_age.len() as u64,
            etag: Some(format!("\"{bespoke_blake3_hex}\"")),
        },
        OobReadMode::raw_ciphertext(None),
        &store,
        &policy,
        None,
        &bespoke_strict_target,
        false,
    )
    .unwrap();
    assert!(raw_ok.verified_blake3_etag);
    assert_eq!(std::fs::read(&bespoke_strict_target).unwrap(), bespoke_age);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&bespoke_strict_target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify composite multipart ETag (`<64-hex>-3`) is ignored cleanly (`verified_blake3_etag == false`).
    let multipart_target = dir.join("multipart_raw.age");
    let mp_ok = stream_oob_object_to_atomic_path(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: bespoke_off,
            file_length: bespoke_age.len() as u64,
            etag: Some(format!("{}-3", "ff".repeat(32))),
        },
        OobReadMode::raw_ciphertext(None),
        &store,
        &policy,
        None,
        &multipart_target,
        false,
    )
    .unwrap();
    assert!(!mp_ok.verified_blake3_etag);
    assert_eq!(std::fs::read(&multipart_target).unwrap(), bespoke_age);

    // Verify `is_final == 0` frame truncation attack on a 2-frame `S3N\x03` stream fails closed!
    let mut two_frame = Zeroizing::new(vec![0xCDu8; (8 * 1024 * 1024) + 512]);
    seal_v3_in_place(&mut two_frame, master_key).unwrap();
    let (_tf_dm, tf_uri) = store.encrypt_and_store(&two_frame);
    let frame0_only_len = (ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64;
    let mut truncated_frame_out = Vec::new();
    let trunc_frame_err = stream_oob_object_to_writer(
        &OobObjectCoordinates {
            datamap: tf_uri,
            batch_offset: 0,
            file_length: frame0_only_len,
            etag: None,
        },
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut truncated_frame_out,
    )
    .unwrap_err();
    assert_eq!(trunc_frame_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_retry_backoff_udp_blocked_fast_exit_idle_timeout_and_cancellation() {
    let store = InMemoryChunkStore::new();
    let policy = fast_test_policy();
    let master_key = [0x31u8; 32];

    let plain = vec![0x7Eu8; 16 * 1024];
    let sealed = seal_single_chunk_v3_slice(&plain, master_key).unwrap();
    let (dm, uri) = store.encrypt_and_store(&sealed);
    let chunk0_addr = dm.infos()[0].dst_hash.0;

    // 1. Transient failure on first 2 attempts succeeds on attempt 3 (`max_attempts = 3`).
    store
        .transient_failures_remaining
        .lock()
        .unwrap()
        .insert(chunk0_addr, 2);
    let coords = OobObjectCoordinates {
        datamap: uri.clone(),
        batch_offset: 0,
        file_length: sealed.len() as u64,
        etag: None,
    };
    let mut out = Vec::new();
    stream_oob_object_to_writer(
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut out,
    )
    .unwrap();
    assert_eq!(out, plain);
    assert_eq!(store.fetch_count(&chunk0_addr), 3);

    // 2. `OutOfBandUdpBlocked` short-circuits retries immediately (1 attempt only).
    *store.forced_error.lock().unwrap() = Some(S3nomiError::out_of_band_udp_blocked("UDP blocked"));
    let before_calls = store.total_fetch_calls();
    let blocked_err = stream_oob_object_to_writer(
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(blocked_err.code, S3nomiErrorCode::OutOfBandUdpBlocked);
    assert_eq!(store.total_fetch_calls() - before_calls, 1);
    *store.forced_error.lock().unwrap() = None;

    // 3. Idle timeout triggers `OutOfBandP2pFailed` when chunk fetches stall past `idle_timeout`.
    *store.artificial_delay.lock().unwrap() = Some(Duration::from_millis(200));
    let timeout_policy = OobRangeRetryPolicy {
        max_attempts: 1,
        base_backoff: Duration::from_millis(1),
        idle_timeout: Duration::from_millis(25),
        prefetch_chunks: 2,
    };
    let timeout_err = stream_oob_object_to_writer(
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &timeout_policy,
        None,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(timeout_err.code, S3nomiErrorCode::OutOfBandP2pFailed);
    *store.artificial_delay.lock().unwrap() = None;

    // 4. Cooperative `AtomicBool` cancellation aborts with `S3nomiErrorCode::Cancelled`.
    let cancel_flag = AtomicBool::new(true);
    let cancel_err = stream_oob_object_to_writer(
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        Some(&cancel_flag),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(cancel_err.code, S3nomiErrorCode::Cancelled);
}

#[test]
fn test_vault_auth_lifecycle_scrubs_oob_caches_and_preserves_worker_sessions() {
    use crate::api::client::config::ConnectionConfig;
    use crate::session_core::VaultAuthState;

    let base_cfg = ConnectionConfig {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "tenant-oob-scrub".to_string(),
        bucket: "vault-bucket".to_string(),
        access_key: "AKIAIOSFODNN7EXAMPLE".to_string(),
        secret_key: "secret".to_string(),
        passphrase: "StrongPassphrase!2026".to_string(),
    };

    let before = client_pool::oob_cache_scrub_invocation_count();
    let mut primary = VaultAuthState::new(base_cfg.clone());

    primary.lock_vault();
    let after_lock = client_pool::oob_cache_scrub_invocation_count();
    assert_eq!(
        after_lock,
        before + 1,
        "Expected VaultAuthState::lock_vault to scrub OOB chunk caches"
    );

    primary.forget_credentials();
    let after_forget = client_pool::oob_cache_scrub_invocation_count();
    assert_eq!(
        after_forget,
        after_lock + 1,
        "Expected VaultAuthState::forget_credentials to scrub OOB chunk caches"
    );

    // Dropping a background worker session (`is_worker_session == true`) must NOT wipe sibling
    // download workers' shared OOB ChunkCache!
    let mut worker = VaultAuthState::new(base_cfg);
    worker.mark_as_worker_session();
    let before_worker_drop = client_pool::oob_cache_scrub_invocation_count();
    drop(worker);
    let after_worker_drop = client_pool::oob_cache_scrub_invocation_count();
    assert_eq!(
        after_worker_drop, before_worker_drop,
        "Worker session drop must not clear shared OOB chunk cache"
    );

    // Dropping a primary UI session (`!is_worker_session`) MUST scrub OOB chunk caches!
    let before_primary_drop = client_pool::oob_cache_scrub_invocation_count();
    drop(primary);
    let after_primary_drop = client_pool::oob_cache_scrub_invocation_count();
    assert_eq!(
        after_primary_drop,
        before_primary_drop + 1,
        "Primary session drop must scrub OOB chunk caches"
    );
}

#[test]
fn test_discovery_file_symlink_foreign_uid_and_path_redaction_guards() {
    let dir = make_temp_test_dir("disc_sec");
    let target_file = dir.join("real_manifest.json");
    std::fs::write(&target_file, b"{}").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 1. Leaf symlink rejected by `open_verified_regular_file_read`.
        let leaf_link = dir.join("symlink_manifest.json");
        symlink(&target_file, &leaf_link).unwrap();
        let leaf_err = client_pool::read_verified_discovery_file_utf8(
            &leaf_link,
            client_pool::DiscoveryFileTrust::CurrentUidOnly,
        )
        .unwrap_err();
        assert!(
            leaf_err.to_lowercase().contains("symlink"),
            "Expected symlink rejection, got: {leaf_err}"
        );

        // 2. Parent directory symlink (`/tmp/s3nomi_srv_<port> -> /attacker/dir`) rejected!
        let real_srv = dir.join("real_srv");
        std::fs::create_dir_all(&real_srv).unwrap();
        std::fs::write(real_srv.join("devnet-manifest.json"), b"{}").unwrap();
        let symlink_srv = dir.join("s3nomi_srv_19443");
        symlink(&real_srv, &symlink_srv).unwrap();
        let disc_err =
            client_pool::discover_local_devnet_peers_with_dirs(None, Some(19443), &dir, None, None)
                .unwrap_err();
        assert_eq!(disc_err.code, S3nomiErrorCode::OutOfBandUdpBlocked);

        // 3. Foreign UID ownership rejected (`CurrentUidOnly` rejects both `euid + 1` and `0` when
        //    `euid != 0`; `CurrentUidOrRoot` accepts `euid` and `0`, rejects `euid + 1`).
        assert!(client_pool::verify_discovery_file_uid_meta(
            1001,
            1000,
            client_pool::DiscoveryFileTrust::CurrentUidOnly,
            "manifest"
        )
        .is_err());
        assert!(client_pool::verify_discovery_file_uid_meta(
            0,
            1000,
            client_pool::DiscoveryFileTrust::CurrentUidOnly,
            "tmp_manifest"
        )
        .is_err());
        assert!(client_pool::verify_discovery_file_uid_meta(
            0,
            1000,
            client_pool::DiscoveryFileTrust::CurrentUidOrRoot,
            "service_manifest"
        )
        .is_ok());
        assert!(client_pool::verify_discovery_file_uid_meta(
            1002,
            1000,
            client_pool::DiscoveryFileTrust::CurrentUidOrRoot,
            "service_manifest"
        )
        .is_err());
    }

    // 4. Secret token inside `S3NOMI_DEVNET_MANIFEST` path is redacted in error messages!
    let secret_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let secret_manifest_path = dir.join(format!("missing_{secret_hex}_manifest.json"));
    let redacted_err = client_pool::discover_local_devnet_peers_with_dirs(
        Some(&secret_manifest_path),
        None,
        &dir,
        None,
        None,
    )
    .unwrap_err();
    assert!(!redacted_err.message.contains(secret_hex));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_loopback_fqdn_ipv6_mapped_devnet_isolation_and_quic_seed_ssrf_guards() {
    // 1. Trailing-dot FQDN `localhost.` and IPv4-mapped IPv6 `[::ffff:127.0.0.1]` NEVER leak to Mainnet!
    for ep in [
        "http://localhost.:8080",
        "http://LOCALHOST...:8080",
        "http://[::1]:8080",
        "http://[::ffff:127.0.0.1]:8080",
    ] {
        assert_eq!(
            OobBootstrapSource::from_endpoint_and_custom_seeds(Some(ep), &[]).unwrap(),
            OobBootstrapSource::LocalDevnet {
                port_hint: Some(8080)
            },
            "Loopback endpoint {ep} leaked out of LocalDevnet"
        );
    }

    // 2. `is_local_devnet_peer_reachable` rejects ALL non-loopback IPs (public, LAN, IMDS).
    for non_loopback in [
        "/ip4/1.1.1.1/udp/10000/quic",
        "/ip4/192.168.1.25/udp/10000/quic",
        "/ip4/169.254.169.254/udp/10000/quic",
    ] {
        let addr = ant_core::network_defaults::parse_quic_seed(non_loopback).unwrap();
        assert!(
            !client_pool::is_local_devnet_peer_reachable(&addr),
            "Non-loopback peer {non_loopback} must never be accepted in LocalDevnet"
        );
    }

    // 3. `parse_custom_quic_seeds` blocks SSRF IPs and mixed loopback + remote lists.
    for forbidden_seed in [
        "0.0.0.0:10000",
        "[::]:10000",
        "169.254.169.254:10000",
        "100.100.100.200:10000",
        "[fe80::1]:10000",
        "[fd00:ec2::254]:10000",
        "224.0.0.1:10000",
        "255.255.255.255:10000",
        "127.0.0.1:10000, 134.199.138.183:10000",
    ] {
        let err = parse_custom_quic_seeds(&[forbidden_seed.to_string()]).unwrap_err();
        assert_eq!(
            err.code,
            S3nomiErrorCode::InvalidEndpoint,
            "Expected InvalidEndpoint for '{forbidden_seed}', got {err:?}"
        );
    }

    // 4. `bootstrap_peers.toml` rejects loopback and SSRF addresses on Mainnet.
    let loopback_toml = "peers = [\"127.0.0.1:10000\"]\n";
    assert_eq!(
        client_pool::parse_and_validate_mainnet_bootstrap_toml(loopback_toml)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidEndpoint
    );
    let ssrf_toml = "peers = [\"169.254.169.254:10000\"]\n";
    assert_eq!(
        client_pool::parse_and_validate_mainnet_bootstrap_toml(ssrf_toml)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidEndpoint
    );
    let valid_toml = "peers = [\"134.199.138.183:10000\"]\n";
    assert_eq!(
        client_pool::parse_and_validate_mainnet_bootstrap_toml(valid_toml)
            .unwrap()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn test_oob_runtime_bridge_never_panics_across_nested_tokio_contexts() {
    let store = InMemoryChunkStore::new();
    let policy = fast_test_policy();
    let master_key = [0x44u8; 32];
    let plain = vec![0x6Bu8; 8 * 1024];
    let sealed = seal_single_chunk_v3_slice(&plain, master_key).unwrap();
    let (_dm, uri) = store.encrypt_and_store(&sealed);
    let coords = OobObjectCoordinates {
        datamap: uri,
        batch_offset: 0,
        file_length: sealed.len() as u64,
        etag: None,
    };

    // 1. Inside a CurrentThread Tokio runtime (`#[tokio::test]` default flavor).
    let current_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    current_rt.block_on(async {
        let mut out = Vec::new();
        stream_oob_object_to_writer(
            &coords,
            OobReadMode::strict_v3_from_key_ref(&master_key),
            &store,
            &policy,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, plain);
        let v = block_on_oob(async { 42usize });
        assert_eq!(v, 42);
    });

    // 2. Inside a MultiThread Tokio runtime worker + `spawn_blocking` + non-worker `Handle::enter()`.
    let multi_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    multi_rt.block_on(async {
        let mut out = Vec::new();
        stream_oob_object_to_writer(
            &coords,
            OobReadMode::strict_v3_from_key_ref(&master_key),
            &store,
            &policy,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, plain);

        let coords_sb = coords.clone();
        let store_sb = store.clone();
        let plain_sb = plain.clone();
        tokio::task::spawn_blocking(move || {
            let mut sb_out = Vec::new();
            stream_oob_object_to_writer(
                &coords_sb,
                OobReadMode::strict_v3_from_key_ref(&master_key),
                &store_sb,
                &policy,
                None,
                &mut sb_out,
            )
            .unwrap();
            assert_eq!(sb_out, plain_sb);
        })
        .await
        .unwrap();
    });

    // Entered multi-thread handle on a plain OS thread (where `block_in_place` would panic!).
    {
        let _entered = multi_rt.enter();
        let mut out = Vec::new();
        stream_oob_object_to_writer(
            &coords,
            OobReadMode::strict_v3_from_key_ref(&master_key),
            &store,
            &policy,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, plain);
    }
}

#[test]
fn test_mid_flight_atomic_cancellation_aborts_stalled_120s_fetch_promptly() {
    let store = InMemoryChunkStore::new();
    let master_key = [0x51u8; 32];
    let plain = vec![0x23u8; 16 * 1024];
    let sealed = seal_single_chunk_v3_slice(&plain, master_key).unwrap();
    let (_dm, uri) = store.encrypt_and_store(&sealed);

    // Simulate a stalled QUIC peer (`10s` delay) under the production `120s` idle timeout.
    *store.artificial_delay.lock().unwrap() = Some(Duration::from_secs(10));
    let prod_timeout_policy = OobRangeRetryPolicy {
        max_attempts: 3,
        base_backoff: Duration::from_millis(50),
        idle_timeout: OOB_DOWNLOAD_IDLE_TIMEOUT,
        prefetch_chunks: 4,
    };
    let coords = OobObjectCoordinates {
        datamap: uri,
        batch_offset: 0,
        file_length: sealed.len() as u64,
        etag: None,
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_flag);
    let flipper = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(35));
        cancel_trigger.store(true, Ordering::Relaxed);
    });

    let started = std::time::Instant::now();
    let err = stream_oob_object_to_writer(
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &prod_timeout_policy,
        Some(cancel_flag.as_ref()),
        &mut Vec::new(),
    )
    .unwrap_err();
    let elapsed = started.elapsed();
    flipper.join().unwrap();

    assert_eq!(err.code, S3nomiErrorCode::Cancelled);
    assert!(
        elapsed < Duration::from_secs(2),
        "Mid-flight cancellation took too long ({elapsed:?}); expected < 200ms"
    );
}

#[test]
fn test_first_chunk_preview_shift24_error_codes_and_upfront_atomic_path_precheck() {
    use crate::crypto_v3::{StreamEncryptorV3, MAX_STREAM_CHUNK_SHIFT};

    let store = InMemoryChunkStore::new();
    let policy = fast_test_policy();
    let master_key = [0x88u8; 32];

    // 1. `read_oob_first_v3_chunk_preview` validates `datamap` & window BEFORE `file_length == 0`!
    let spooled_err = read_oob_first_v3_chunk_preview(
        &OobObjectCoordinates {
            datamap: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            etag: None,
        },
        &master_key,
        &store,
        &policy,
        None,
    )
    .unwrap_err();
    assert_eq!(spooled_err.code, S3nomiErrorCode::OutOfBandNotCommitted);

    // Build a container with a truncated 20B `S3N\x03` header to verify preview error mapping.
    let valid_empty = seal_single_chunk_v3_slice(&[], master_key).unwrap();
    let mut small_container = vec![0xAAu8; 4096];
    small_container[0..20].copy_from_slice(&valid_empty[..20]);
    let (_sm_dm, sm_uri) = store.encrypt_and_store(&small_container);

    let oob_zero_err = read_oob_first_v3_chunk_preview(
        &OobObjectCoordinates {
            datamap: sm_uri.clone(),
            batch_offset: 5000,
            file_length: 0,
            etag: None,
        },
        &master_key,
        &store,
        &policy,
        None,
    )
    .unwrap_err();
    assert_eq!(
        oob_zero_err.code,
        S3nomiErrorCode::OutOfBandCoordinateInvalid
    );

    let trunc_preview_err = read_oob_first_v3_chunk_preview(
        &OobObjectCoordinates {
            datamap: sm_uri.clone(),
            batch_offset: 0,
            file_length: 20,
            etag: None,
        },
        &master_key,
        &store,
        &policy,
        None,
    )
    .unwrap_err();
    assert_eq!(
        trunc_preview_err.code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // 2. `chunk_shift == 24` (`16 MiB` Chunk 0 > `8 MiB` initial probe) preview succeeds!
    let chunk0_16mib: Vec<u8> = (0..(1usize << (MAX_STREAM_CHUNK_SHIFT as usize)))
        .map(|i| ((i * 29 + 11) & 0xFF) as u8)
        .collect();
    let chunk1_tail = vec![0xF0u8; 4096];
    let mut enc24 = StreamEncryptorV3::new(master_key, MAX_STREAM_CHUNK_SHIFT).unwrap();
    let mut shift24_wire = enc24.encrypt_chunk(&chunk0_16mib, false).unwrap();
    let frame1_wire = enc24.encrypt_chunk(&chunk1_tail, true).unwrap();
    shift24_wire.extend_from_slice(&frame1_wire);
    let (_s24_dm, s24_uri) = store.encrypt_and_store(&shift24_wire);

    let preview24 = read_oob_first_v3_chunk_preview(
        &OobObjectCoordinates {
            datamap: s24_uri,
            batch_offset: 0,
            file_length: shift24_wire.len() as u64,
            etag: None,
        },
        &master_key,
        &store,
        &policy,
        None,
    )
    .unwrap();
    assert_eq!(preview24.get_data(), chunk0_16mib.as_slice());

    // 3. `stream_oob_object_to_atomic_path` with `overwrite = false` rejects pre-existing target
    //    UPFRONT before fetching ANY chunks from Autonomi (`0` fetch calls, `0` `.part` files)!
    let dir = make_temp_test_dir("precheck_exists");
    let existing_target = dir.join("already_there.bin");
    std::fs::write(&existing_target, b"original-bytes").unwrap();
    store.total_fetches.store(0, Ordering::SeqCst);

    let exists_err = stream_oob_object_to_atomic_path(
        &OobObjectCoordinates {
            datamap: sm_uri,
            batch_offset: 0,
            file_length: 48,
            etag: None,
        },
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        &existing_target,
        false,
    )
    .unwrap_err();
    assert_eq!(exists_err.code, S3nomiErrorCode::AlreadyExists);
    assert_eq!(
        store.total_fetch_calls(),
        0,
        "Pre-existing destination with overwrite=false must fail BEFORE fetching P2P chunks"
    );
    assert_eq!(std::fs::read(&existing_target).unwrap(), b"original-bytes");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_r2_off_thread_retire_endpoint_validation_and_downloads_dir_key_guards() {
    let store = InMemoryChunkStore::new();
    let policy = fast_test_policy();
    let master_key = [0x61u8; 32];

    // 1. Off-thread retirement runs final `Drop` strictly on `"s3nomi-oob-retire"` even when an
    //    in-flight handle drops LAST after eviction (`2 -> 1` on evict, `1 -> 0` on handle drop).
    struct DropThreadProbe {
        tx: std::sync::mpsc::SyncSender<String>,
    }
    impl Drop for DropThreadProbe {
        fn drop(&mut self) {
            let name = std::thread::current()
                .name()
                .unwrap_or("<unnamed>")
                .to_string();
            let _ = self.tx.send(name);
        }
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let pooled_arc = Arc::new(DropThreadProbe { tx });
    let inflight_clone = Arc::clone(&pooled_arc);
    // Simulate pool eviction while `inflight_clone` is still borrowed (`2 -> 1`).
    client_pool::retire_arc_off_thread(pooled_arc);
    assert!(
        rx.recv_timeout(Duration::from_millis(30)).is_err(),
        "Drop must not run while in-flight clone is still alive"
    );
    // Now simulate `AntCoreChunkFetcher::drop` handing the unpooled last reference to
    // `retire_arc_off_thread` (`1 -> 0`).
    client_pool::retire_arc_off_thread(inflight_clone);
    let dropped_on_thread = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(dropped_on_thread, "s3nomi-oob-retire");

    // 2. Scheme-less loopback (`localhost:8080`, `127.0.0.1:8080`, `[::1]:8080`) and SSRF/malformed
    //    endpoints fail closed with `InvalidEndpoint` instead of leaking to `Mainnet`!
    for invalid_ep in [
        "localhost:8080",
        "127.0.0.1:8080",
        "[::1]:8080",
        "http://169.254.169.254:8080",
        "not-a-valid-url",
    ] {
        let err =
            OobBootstrapSource::from_endpoint_and_custom_seeds(Some(invalid_ep), &[]).unwrap_err();
        assert_eq!(
            err.code,
            S3nomiErrorCode::InvalidEndpoint,
            "Expected InvalidEndpoint for '{invalid_ep}', got {err:?}"
        );
    }

    // 3. `stream_oob_object_to_downloads_dir` rejects `.s3nomi-vault-canary.v3`, empty/slash keys,
    //    folder markers, and empty `dl_dir` BEFORE fetching any P2P chunks, and auto-deduplicates
    //    `stem (1).ext` filenames inside a validated `dl_dir`!
    let plain = b"hello out-of-band downloads dir";
    let sealed = seal_single_chunk_v3_slice(plain, master_key).unwrap();
    let mut padded = vec![0xCCu8; 4096];
    padded[..sealed.len()].copy_from_slice(&sealed);
    let (_dm, uri) = store.encrypt_and_store(&padded);
    let coords = OobObjectCoordinates {
        datamap: uri,
        batch_offset: 0,
        file_length: sealed.len() as u64,
        etag: None,
    };

    let dl_dir = make_temp_test_dir("dl_dir_guards");
    let dl_dir_str = dl_dir.to_str().unwrap();
    store.total_fetches.store(0, Ordering::SeqCst);

    for bad_key in [
        "",
        "   ",
        "/",
        ".s3nomi-vault-canary.v3",
        ".s3nomi-vault-epoch.v3",
        "nested/folder/",
    ] {
        let key_err = stream_oob_object_to_downloads_dir(
            bad_key,
            &coords,
            OobReadMode::strict_v3_from_key_ref(&master_key),
            &store,
            &policy,
            None,
            dl_dir_str,
        )
        .unwrap_err();
        assert_eq!(
            key_err.code,
            S3nomiErrorCode::InvalidObjectKey,
            "Expected InvalidObjectKey for '{bad_key}', got {key_err:?}"
        );
    }

    let empty_dir_err = stream_oob_object_to_downloads_dir(
        "report.txt",
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        "   ",
    )
    .unwrap_err();
    assert_eq!(empty_dir_err.code, S3nomiErrorCode::FilesystemSecurity);
    assert_eq!(store.total_fetch_calls(), 0);

    // Valid downloads commit `report.txt` and `report (1).txt` without clobbering.
    let first = stream_oob_object_to_downloads_dir(
        "docs/report.txt",
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        dl_dir_str,
    )
    .unwrap();
    let second = stream_oob_object_to_downloads_dir(
        "docs/report.txt",
        &coords,
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &policy,
        None,
        dl_dir_str,
    )
    .unwrap();
    let p1 = std::path::PathBuf::from(first.committed_path.unwrap());
    let p2 = std::path::PathBuf::from(second.committed_path.unwrap());
    assert_eq!(p1.file_name().unwrap().to_str().unwrap(), "report.txt");
    assert_eq!(p2.file_name().unwrap().to_str().unwrap(), "report (1).txt");
    assert_eq!(std::fs::read(&p1).unwrap(), plain);
    assert_eq!(std::fs::read(&p2).unwrap(), plain);

    let _ = std::fs::remove_dir_all(&dl_dir);
}

#[test]
fn test_r3_timeout_retry_recovery_empty_etag_fallback_and_oversized_fixture_server_log() {
    let store = InMemoryChunkStore::new();
    let master_key = [0xA4u8; 32];

    // 1. Attempt 0 stalls past `idle_timeout` (`30ms`), Attempt 1 succeeds immediately (`max_attempts = 3`)!
    //    Proves `FuturesOrdered` wave drain never aborts on Attempt 0's per-chunk `idle_timeout`.
    let plain = vec![0x5Eu8; 16 * 1024];
    let sealed = seal_single_chunk_v3_slice(&plain, master_key).unwrap();
    let (dm, uri) = store.encrypt_and_store(&sealed);
    let chunk0_addr = dm.infos()[0].dst_hash.0;
    store
        .transient_timeouts_remaining
        .lock()
        .unwrap()
        .insert(chunk0_addr, (1, Duration::from_millis(120)));

    let retry_timeout_policy = OobRangeRetryPolicy {
        max_attempts: 3,
        base_backoff: Duration::from_millis(2),
        idle_timeout: Duration::from_millis(30),
        prefetch_chunks: 4,
    };
    let mut recovered = Vec::new();
    stream_oob_object_to_writer(
        &OobObjectCoordinates {
            datamap: uri.clone(),
            batch_offset: 0,
            file_length: sealed.len() as u64,
            etag: None,
        },
        OobReadMode::strict_v3_from_key_ref(&master_key),
        &store,
        &retry_timeout_policy,
        None,
        &mut recovered,
    )
    .unwrap();
    assert_eq!(recovered, plain);
    assert_eq!(store.fetch_count(&chunk0_addr), 2);

    // 2. Empty/quote-only `Some("")` or `Some("\"\"")` in `OobReadMode::raw_ciphertext` MUST NOT
    //    shadow a 64-hex BLAKE3 `coords.etag`!
    let wrong_blake3_etag = "11".repeat(32);
    for blank_override in [Some(String::new()), Some("  \"\"  ".to_string())] {
        let mut raw_sink = Vec::new();
        let err = stream_oob_object_to_writer(
            &OobObjectCoordinates {
                datamap: uri.clone(),
                batch_offset: 0,
                file_length: sealed.len() as u64,
                etag: Some(wrong_blake3_etag.clone()),
            },
            OobReadMode::raw_ciphertext(blank_override),
            &store,
            &retry_timeout_policy,
            None,
            &mut raw_sink,
        )
        .unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::AeadDecryptionFailed);
    }

    // 3. `s3nomi_fixture_{port}/server.log` > 4 MiB (`5 MiB`) containing invalid UTF-8 bytes
    //    discovers the active loopback devnet QUIC peer cleanly within bounded `<= 4 MiB` RAM!
    let dir = make_temp_test_dir("fixture_big_log");
    let fixture_dir = dir.join("s3nomi_fixture_20443");
    std::fs::create_dir_all(&fixture_dir).unwrap();
    let active_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let active_addr = active_udp.local_addr().unwrap();

    let mut big_log = Vec::with_capacity(5 * 1024 * 1024 + 512);
    big_log.extend_from_slice(
        format!(
            "2026-12-07T01:00:00Z INFO ant_core::node::devnet: Devnet running: 5 nodes, bootstrap: [\"/ip4/127.0.0.1/udp/{}/quic\"]\n",
            active_addr.port()
        )
        .as_bytes(),
    );
    // Inject non-UTF-8 byte sequence (`0xFF 0xFE`) + `5 MiB` of log lines (> 4 MiB)!
    big_log.extend_from_slice(&[0xFF, 0xFE, b'\n']);
    big_log.resize(5 * 1024 * 1024, b'x');
    big_log.push(b'\n');
    std::fs::write(fixture_dir.join("server.log"), &big_log).unwrap();

    let discovered =
        client_pool::discover_local_devnet_peers_with_dirs(None, Some(20443), &dir, None, None)
            .unwrap();
    assert_eq!(discovered, vec![MultiAddr::quic(active_addr)]);

    drop(active_udp);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(target_arch = "wasm32"))]
mod oob_read_proptests {
    use super::*;
    use proptest::prelude::*;
    use self_encryption::DataMapIndex;
    use std::sync::LazyLock;

    struct ProptestContainerFixture {
        container_bytes: Vec<u8>,
        datamap: DataMap,
        index: DataMapIndex,
        store: InMemoryChunkStore,
        rt: tokio::runtime::Runtime,
    }

    static CONTAINER_FIXTURE: LazyLock<ProptestContainerFixture> = LazyLock::new(|| {
        let container_bytes: Vec<u8> = (0usize..(128 * 1024 + 321))
            .map(|i| ((i.wrapping_mul(193).wrapping_add(17)) & 0xFF) as u8)
            .collect();
        let store = InMemoryChunkStore::new();
        let (datamap, _) = store.encrypt_and_store(&container_bytes);
        let index = DataMapIndex::new(&datamap).expect("DataMapIndex");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("single-threaded tokio runtime");
        ProptestContainerFixture {
            container_bytes,
            datamap,
            index,
            store,
            rt,
        }
    });

    fn boundary_u64(max_local: u64) -> impl Strategy<Value = u64> {
        prop_oneof![
            Just(0u64),
            Just(1u64),
            0u64..=max_local,
            Just(max_local),
            Just(max_local.saturating_add(1)),
            Just(u64::MAX / 2),
            Just(u64::MAX - 1),
            Just(u64::MAX),
            any::<u64>(),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_datamap_range_window_arithmetic_overflow_and_bounds_safety(
            batch_offset in boundary_u64(132 * 1024),
            file_length in boundary_u64(132 * 1024),
            range_start in boundary_u64(132 * 1024),
            range_len in boundary_u64(132 * 1024),
        ) {
            let fix = &*CONTAINER_FIXTURE;
            let total_size = fix.index.file_size();
            let policy = OobRangeRetryPolicy {
                max_attempts: 1,
                base_backoff: Duration::from_millis(1),
                idle_timeout: Duration::from_secs(2),
                prefetch_chunks: 4,
            };

            // 1. `validate_container_window` never overflows or panics.
            let win_res = datamap_range::validate_container_window(&fix.index, batch_offset, file_length);
            let expected_end = batch_offset.checked_add(file_length).filter(|&end| end <= total_size);
            match expected_end {
                Some(end) => prop_assert_eq!(win_res.unwrap(), end),
                None => prop_assert_eq!(
                    win_res.unwrap_err().code,
                    S3nomiErrorCode::OutOfBandCoordinateInvalid
                ),
            }

            // 2. Arbitrary `(batch_offset, file_length, range_start, range_len)` into `stream_indexed_root_subrange_async`.
            if let Some(range_end) = range_start.checked_add(range_len) {
                let mut collected = Vec::new();
                let res = fix.rt.block_on(datamap_range::stream_indexed_root_subrange_async(
                    datamap_range::IndexedSubrangeSpec {
                        index: &fix.index,
                        batch_offset,
                        file_length,
                        rel_range: range_start..range_end,
                    },
                    &fix.store,
                    &policy,
                    None,
                    |slice| {
                        collected.extend_from_slice(slice);
                        Ok(())
                    },
                ));

                if let Some(container_end) = expected_end {
                    if range_end <= file_length {
                        let streamed = res.expect("in-bounds container subrange must succeed");
                        prop_assert_eq!(streamed, range_len);
                        let abs_start = (batch_offset + range_start) as usize;
                        let abs_end = (batch_offset + range_end) as usize;
                        prop_assert!(abs_end <= container_end as usize);
                        prop_assert_eq!(&collected[..], &fix.container_bytes[abs_start..abs_end]);
                    } else {
                        prop_assert_eq!(
                            res.unwrap_err().code,
                            S3nomiErrorCode::OutOfBandCoordinateInvalid
                        );
                    }
                } else {
                    prop_assert_eq!(
                        res.unwrap_err().code,
                        S3nomiErrorCode::OutOfBandCoordinateInvalid
                    );
                }
            } else {
                // Overflowing `range_start + range_len`: also verify `stream_container_subrange_async`
                // rejects `start > end` or out-of-bounds cleanly without panic.
                let mut collected = Vec::new();
                let inverted = fix.rt.block_on(datamap_range::stream_container_subrange_async(
                    datamap_range::OobContainerSubrangeRequest {
                        initial_datamap: fix.datamap.clone(),
                        batch_offset,
                        file_length,
                        rel_range: range_start..range_start.saturating_sub(1),
                    },
                    &fix.store,
                    &policy,
                    None,
                    |slice| {
                        collected.extend_from_slice(slice);
                        Ok(())
                    },
                ));
                if range_start > 0 {
                    prop_assert_eq!(
                        inverted.unwrap_err().code,
                        S3nomiErrorCode::OutOfBandCoordinateInvalid
                    );
                }
            }
        }
    }
}

#[test]
fn test_strict_v3_payload_key_mode_single_and_multi_chunk_and_redaction() {
    use crate::crypto_v3::{derive_payload_key_v3, EnvelopeHeaderV3};

    let master_key = [0x42u8; 32];
    let store = InMemoryChunkStore::new();

    // 1. Single-chunk S3N\x03 payload decrypted strictly via pre-derived payload_key.
    let small_plain = b"StrictV3PayloadKey single-chunk share payload!".repeat(32);
    let small_wire = seal_single_chunk_v3_slice(&small_plain, master_key).unwrap();
    let small_hdr = EnvelopeHeaderV3::decode(&small_wire[..ENVELOPE_HEADER_LEN]).unwrap();
    let small_subkey = derive_payload_key_v3(
        &master_key,
        small_hdr.kdf_profile,
        small_hdr.chunk_shift,
        &small_hdr.salt,
    );
    let (_, small_dm) = store.encrypt_and_store(&small_wire);
    let small_coords = OobObjectCoordinates {
        datamap: small_dm,
        batch_offset: 0,
        file_length: small_wire.len() as u64,
        etag: None,
    };

    let mode = OobReadMode::strict_v3_payload_key_from_ref(&small_subkey);
    assert!(!format!("{mode:?}").contains("42"));
    assert!(format!("{mode:?}").contains("***REDACTED***"));

    let mut out_small = Vec::new();
    let outcome = stream_oob_object_to_writer(
        &small_coords,
        mode,
        &store,
        &fast_test_policy(),
        None,
        &mut out_small,
    )
    .expect("StrictV3PayloadKey single-chunk decrypt");
    assert_eq!(out_small, small_plain);
    assert_eq!(outcome.output_bytes_written, small_plain.len() as u64);

    // 2. Wrong payload_key fails Poly1305 authentication.
    let wrong_subkey = [0x99u8; 32];
    let mut bad_out = Vec::new();
    let err = stream_oob_object_to_writer(
        &small_coords,
        OobReadMode::strict_v3_payload_key_from_ref(&wrong_subkey),
        &store,
        &fast_test_policy(),
        None,
        &mut bad_out,
    )
    .unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::AeadDecryptionFailed);
    assert!(bad_out.is_empty());

    // 3. Multi-chunk (> 8 MiB) S3N\x03 payload decrypted strictly via payload_key.
    let multi_plain = vec![0xABu8; 8 * 1024 * 1024 + 1337];
    let mut multi_wire = Zeroizing::new(multi_plain.clone());
    seal_v3_in_place(&mut multi_wire, master_key).unwrap();
    let multi_hdr = EnvelopeHeaderV3::decode(&multi_wire[..ENVELOPE_HEADER_LEN]).unwrap();
    let multi_subkey = derive_payload_key_v3(
        &master_key,
        multi_hdr.kdf_profile,
        multi_hdr.chunk_shift,
        &multi_hdr.salt,
    );
    let (_, multi_dm) = store.encrypt_and_store(&multi_wire);
    let multi_coords = OobObjectCoordinates {
        datamap: multi_dm,
        batch_offset: 0,
        file_length: multi_wire.len() as u64,
        etag: None,
    };
    let mut out_multi = Vec::new();
    let multi_outcome = stream_oob_object_to_writer(
        &multi_coords,
        OobReadMode::strict_v3_payload_key_from_ref(&multi_subkey),
        &store,
        &fast_test_policy(),
        None,
        &mut out_multi,
    )
    .expect("StrictV3PayloadKey multi-chunk decrypt");
    assert_eq!(out_multi, multi_plain);
    assert_eq!(multi_outcome.output_bytes_written, multi_plain.len() as u64);
}

#[test]
fn test_verify_committed_datamap_spot_check_valid_fake_tampered_and_udp_blocked() {
    let store = InMemoryChunkStore::new();
    let payload = vec![0x5Au8; 64 * 1024];
    let mut batch = vec![0xAAu8; 256];
    let batch_offset = batch.len() as u64;
    batch.extend_from_slice(&payload);
    batch.extend_from_slice(&[0xBBu8; 128]);
    let (root_dm, dm_uri) = store.encrypt_and_store(&batch);
    let file_length = payload.len() as u64;
    let policy = fast_test_policy();

    // 1. Valid multi-chunk batched DataMap spot-checks 1 overlapping chunk and succeeds.
    store.total_fetches.store(0, Ordering::SeqCst);
    let checked_addr = crate::oob_read::client_pool::run_on_oob_runtime(
        verify_committed_datamap_spot_check_async(
            &dm_uri,
            batch_offset,
            file_length,
            &store,
            &policy,
            None,
        ),
    )
    .expect("valid spot-check should succeed");
    assert!(root_dm.infos().iter().any(|i| i.dst_hash.0 == checked_addr));
    assert_eq!(
        store.total_fetches.load(Ordering::SeqCst),
        1,
        "spot-check must fetch exactly 1 overlapping chunk"
    );

    // 2. Spooled / uncommitted returns OutOfBandNotCommitted; fabricated URIs return ServerFakeCommitDetected.
    let spooled_err = crate::oob_read::client_pool::run_on_oob_runtime(
        verify_committed_datamap_spot_check_async("spooled", 0, 100, &store, &policy, None),
    )
    .unwrap_err();
    assert_eq!(spooled_err.code, S3nomiErrorCode::OutOfBandNotCommitted);

    for fake_dm in [
        "autonomi://bogus-non-json",
        "autonomi://{\"infos\":[]}",
        "autonomi://datamap/synthetic",
    ] {
        let fake_err = crate::oob_read::client_pool::run_on_oob_runtime(
            verify_committed_datamap_spot_check_async(
                fake_dm,
                batch_offset,
                file_length,
                &store,
                &policy,
                None,
            ),
        )
        .unwrap_err();
        assert_eq!(fake_err.code, S3nomiErrorCode::ServerFakeCommitDetected);
    }

    // 3. Window exceeding DataMap container size fails with ServerFakeCommitDetected.
    let oob_window_err = crate::oob_read::client_pool::run_on_oob_runtime(
        verify_committed_datamap_spot_check_async(
            &dm_uri,
            batch_offset,
            batch.len() as u64 + 1024,
            &store,
            &policy,
            None,
        ),
    )
    .unwrap_err();
    assert_eq!(
        oob_window_err.code,
        S3nomiErrorCode::ServerFakeCommitDetected
    );

    // 4. OutOfBandUdpBlocked is preserved cleanly for offline graceful degradation.
    *store.forced_error.lock().unwrap() = Some(S3nomiError::out_of_band_udp_blocked("udp blocked"));
    let udp_err = crate::oob_read::client_pool::run_on_oob_runtime(
        verify_committed_datamap_spot_check_async(
            &dm_uri,
            batch_offset,
            file_length,
            &store,
            &policy,
            None,
        ),
    )
    .unwrap_err();
    assert_eq!(udp_err.code, S3nomiErrorCode::OutOfBandUdpBlocked);
    *store.forced_error.lock().unwrap() = None;

    // 5. Corrupt chunk payload on peer fails XorName content-hash check with ServerFakeCommitDetected.
    {
        let mut map = store.chunks.lock().unwrap();
        for entry in map.values_mut() {
            let mut bad = entry.to_vec();
            bad[0] ^= 0xFF;
            *entry = Bytes::from(bad);
        }
    }
    let corrupt_err = crate::oob_read::client_pool::run_on_oob_runtime(
        verify_committed_datamap_spot_check_async(
            &dm_uri,
            batch_offset,
            file_length,
            &store,
            &policy,
            None,
        ),
    )
    .unwrap_err();
    assert_eq!(corrupt_err.code, S3nomiErrorCode::ServerFakeCommitDetected);

    // 6. Missing chunk across all overlapping chunks while peers are reachable -> ServerFakeCommitDetected.
    store.chunks.lock().unwrap().clear();
    let missing_err = crate::oob_read::client_pool::run_on_oob_runtime(
        verify_committed_datamap_spot_check_async(
            &dm_uri,
            batch_offset,
            file_length,
            &store,
            &policy,
            None,
        ),
    )
    .unwrap_err();
    assert_eq!(missing_err.code, S3nomiErrorCode::ServerFakeCommitDetected);
}

#[test]
fn non_default_port_excludes_unscoped_host_devnet_manifest() {
    use std::path::PathBuf;

    let temp_dir = PathBuf::from("/tmp/s3nomi-test-tmp");
    let ant_dir = PathBuf::from("/home/tester/.local/share/autonomi");
    let cwd = PathBuf::from("/home/tester/work");

    let custom_port_paths = client_pool::candidate_devnet_manifest_paths_for_port(
        None,
        Some(18090),
        &temp_dir,
        Some(&ant_dir),
        Some(&cwd),
    );
    assert!(custom_port_paths.contains(&ant_dir.join("devnet-manifest-18090.json")));
    assert!(
        custom_port_paths.contains(&temp_dir.join("s3nomi_srv_18090/devnet-manifest-18090.json"))
    );
    assert!(custom_port_paths.contains(&temp_dir.join("s3nomi_srv_18090/devnet-manifest.json")));
    assert!(
        !custom_port_paths.contains(&ant_dir.join("devnet-manifest.json")),
        "non-default port must never fall back to unscoped user devnet-manifest.json"
    );
    assert!(
        !custom_port_paths.contains(&PathBuf::from(client_pool::SERVICE_DEVNET_MANIFEST_PATH)),
        "non-default port must never fall back to unscoped service devnet-manifest.json"
    );
    assert!(
        !custom_port_paths.contains(&cwd.join(".local/share/autonomi/devnet-manifest.json")),
        "non-default port must never fall back to unscoped cwd devnet-manifest.json"
    );

    let default_port_paths = client_pool::candidate_devnet_manifest_paths_for_port(
        None,
        Some(8080),
        &temp_dir,
        Some(&ant_dir),
        Some(&cwd),
    );
    assert!(default_port_paths.contains(&ant_dir.join("devnet-manifest.json")));

    let unspecified_port_paths = client_pool::candidate_devnet_manifest_paths_for_port(
        None,
        None,
        &temp_dir,
        Some(&ant_dir),
        Some(&cwd),
    );
    assert!(unspecified_port_paths.contains(&ant_dir.join("devnet-manifest.json")));

    let explicit = PathBuf::from("/etc/custom/explicit-manifest.json");
    assert_eq!(
        client_pool::candidate_devnet_manifest_paths_for_port(
            Some(&explicit),
            Some(18090),
            &temp_dir,
            Some(&ant_dir),
            Some(&cwd),
        ),
        vec![explicit]
    );
}

#[test]
fn build_oob_client_config_sets_explicit_ipv6_flag() {
    let dual_stack = build_oob_client_config(false, true);
    assert!(dual_stack.ipv6);
    assert!(!dual_stack.allow_loopback);

    let ipv4_only_mainnet = build_oob_client_config(false, false);
    assert!(!ipv4_only_mainnet.ipv6);
    assert!(!ipv4_only_mainnet.allow_loopback);

    let ipv4_only_devnet = build_oob_client_config(true, false);
    assert!(!ipv4_only_devnet.ipv6);
    assert!(ipv4_only_devnet.allow_loopback);
}

#[test]
fn tunnel_interface_classifier_recognizes_vpn_devices_and_excludes_physical_nics() {
    for iface in [
        "tun0",
        "tun1",
        "wg0",
        "wg-mullvad",
        "tap0",
        "ppp0",
        "tailscale0",
        "proton0",
        "nordlynx",
        "mullvad0",
        "utun0",
        "utun4",
        "ipsec0",
        "WireGuard Tunnel",
        "Wintun Userspace Tunnel",
        "TAP-Windows Adapter V9",
        "OpenVPN Data Channel Offload",
    ] {
        assert!(
            is_tunnel_interface_name(iface),
            "expected tunnel interface classification for '{iface}'"
        );
    }

    for physical in [
        "",
        "   ",
        "eth0",
        "ens33",
        "enp0s3",
        "eno1",
        "en0",
        "wlan0",
        "wlp2s0",
        "rmnet_data0",
        "pdp_ip0",
        "lo",
        "lo0",
        "docker0",
        "br-abcdef",
        "veth1234",
        "Ethernet",
        "Wi-Fi",
    ] {
        assert!(
            !is_tunnel_interface_name(physical),
            "unexpected tunnel interface classification for '{physical}'"
        );
    }
}

#[test]
fn linux_sysfs_arphrd_type_classifies_tunnel_link_types() {
    assert!(parse_linux_sysfs_arphrd_type("65534\n"));
    assert!(parse_linux_sysfs_arphrd_type("512"));
    assert!(parse_linux_sysfs_arphrd_type("65535"));

    assert!(!parse_linux_sysfs_arphrd_type("1\n"));
    assert!(!parse_linux_sysfs_arphrd_type("772"));
    assert!(!parse_linux_sysfs_arphrd_type("519"));
    assert!(!parse_linux_sysfs_arphrd_type("530"));
    assert!(!parse_linux_sysfs_arphrd_type("not-a-number"));
}

#[test]
fn windows_adapter_classifier_matches_tunnel_types_and_descriptions() {
    assert!(is_likely_windows_tunnel_adapter(
        "if0",
        "Corp Adapter",
        Some(131)
    ));
    assert!(is_likely_windows_tunnel_adapter("if0", "Dial-Up", Some(23)));
    assert!(is_likely_windows_tunnel_adapter(
        "if0",
        "Virtual NIC",
        Some(53)
    ));
    assert!(is_likely_windows_tunnel_adapter(
        "Ethernet 2",
        "WireGuard Tunnel",
        Some(6)
    ));
    assert!(!is_likely_windows_tunnel_adapter(
        "Ethernet",
        "Intel(R) Ethernet Connection",
        Some(6)
    ));
    assert!(!is_likely_windows_tunnel_adapter(
        "Wi-Fi",
        "MediaTek Wi-Fi 6",
        Some(71)
    ));
}

#[test]
fn parse_env_bool_flag_accepts_truthy_tokens_and_rejects_others() {
    for truthy in ["1", "true", "TRUE", "True", "yes", "YES", "on", " ON "] {
        assert!(
            parse_env_bool_flag(Some(truthy)),
            "expected truthy parse for '{truthy}'"
        );
    }
    for falsy in [
        None,
        Some(""),
        Some("  "),
        Some("0"),
        Some("false"),
        Some("no"),
        Some("off"),
        Some("2"),
    ] {
        assert!(
            !parse_env_bool_flag(falsy),
            "expected falsy parse for {falsy:?}"
        );
    }
}

#[test]
fn ipv4_tunnel_with_native_global_ipv6_disables_dual_stack_socket() {
    let asymmetric_linux = OutboundRouteProbe {
        ipv4_egress: Some(OutboundEgress {
            local_ip: "10.64.0.2".parse().unwrap(),
            interface_name: Some("wg0".to_string()),
            is_tunnel_hint: true,
        }),
        ipv6_egress: Some(OutboundEgress {
            local_ip: "2001:db8::42".parse().unwrap(),
            interface_name: Some("enp0s3".to_string()),
            is_tunnel_hint: false,
        }),
    };
    assert!(detect_ipv4_tunnel_ipv6_asymmetry(&asymmetric_linux));
    assert!(!resolve_effective_oob_ipv6_from_policy(
        false,
        None,
        &asymmetric_linux
    ));

    let asymmetric_macos = OutboundRouteProbe {
        ipv4_egress: Some(OutboundEgress {
            local_ip: "10.8.0.6".parse().unwrap(),
            interface_name: Some("utun3".to_string()),
            is_tunnel_hint: false,
        }),
        ipv6_egress: Some(OutboundEgress {
            local_ip: "2606:4700::99".parse().unwrap(),
            interface_name: Some("en0".to_string()),
            is_tunnel_hint: false,
        }),
    };
    assert!(detect_ipv4_tunnel_ipv6_asymmetry(&asymmetric_macos));
    assert!(!resolve_effective_oob_ipv6_from_policy(
        false,
        None,
        &asymmetric_macos
    ));
}

#[test]
fn dual_stack_tunnel_and_non_vpn_hosts_preserve_ipv6_enabled() {
    let dual_stack_tunnel = OutboundRouteProbe {
        ipv4_egress: Some(OutboundEgress {
            local_ip: "10.64.0.2".parse().unwrap(),
            interface_name: Some("wg0".to_string()),
            is_tunnel_hint: true,
        }),
        ipv6_egress: Some(OutboundEgress {
            local_ip: "2001:db8::2".parse().unwrap(),
            interface_name: Some("wg0".to_string()),
            is_tunnel_hint: true,
        }),
    };
    assert!(!detect_ipv4_tunnel_ipv6_asymmetry(&dual_stack_tunnel));
    assert!(resolve_effective_oob_ipv6_from_policy(
        false,
        None,
        &dual_stack_tunnel
    ));

    let non_vpn_dual_stack = OutboundRouteProbe {
        ipv4_egress: Some(OutboundEgress {
            local_ip: "192.168.1.50".parse().unwrap(),
            interface_name: Some("wlan0".to_string()),
            is_tunnel_hint: false,
        }),
        ipv6_egress: Some(OutboundEgress {
            local_ip: "2001:db8::50".parse().unwrap(),
            interface_name: Some("wlan0".to_string()),
            is_tunnel_hint: false,
        }),
    };
    assert!(!detect_ipv4_tunnel_ipv6_asymmetry(&non_vpn_dual_stack));
    assert!(resolve_effective_oob_ipv6_from_policy(
        false,
        None,
        &non_vpn_dual_stack
    ));
}

#[test]
fn ipv4_tunnel_without_global_ipv6_route_preserves_ipv6_enabled() {
    let no_v6 = OutboundRouteProbe {
        ipv4_egress: Some(OutboundEgress {
            local_ip: "10.8.0.2".parse().unwrap(),
            interface_name: Some("tun0".to_string()),
            is_tunnel_hint: true,
        }),
        ipv6_egress: None,
    };
    assert!(!detect_ipv4_tunnel_ipv6_asymmetry(&no_v6));
    assert!(resolve_effective_oob_ipv6_from_policy(false, None, &no_v6));

    let link_local_v6 = OutboundRouteProbe {
        ipv4_egress: Some(OutboundEgress {
            local_ip: "10.8.0.2".parse().unwrap(),
            interface_name: Some("tun0".to_string()),
            is_tunnel_hint: true,
        }),
        ipv6_egress: Some(OutboundEgress {
            local_ip: "fe80::1".parse().unwrap(),
            interface_name: Some("eth0".to_string()),
            is_tunnel_hint: false,
        }),
    };
    assert!(!detect_ipv4_tunnel_ipv6_asymmetry(&link_local_v6));
    assert!(resolve_effective_oob_ipv6_from_policy(
        false,
        None,
        &link_local_v6
    ));
}

#[test]
fn explicit_and_env_ipv4_only_override_symmetric_route_probe() {
    let non_vpn = OutboundRouteProbe {
        ipv4_egress: Some(OutboundEgress {
            local_ip: "192.168.1.5".parse().unwrap(),
            interface_name: Some("eth0".to_string()),
            is_tunnel_hint: false,
        }),
        ipv6_egress: Some(OutboundEgress {
            local_ip: "2001:db8::5".parse().unwrap(),
            interface_name: Some("eth0".to_string()),
            is_tunnel_hint: false,
        }),
    };

    assert!(!resolve_effective_oob_ipv6_from_policy(
        true, None, &non_vpn
    ));
    assert!(!resolve_effective_oob_ipv6_from_policy(
        false,
        Some("1"),
        &non_vpn
    ));
    assert!(!resolve_effective_oob_ipv6_from_policy(
        false,
        Some("true"),
        &non_vpn
    ));
    assert!(resolve_effective_oob_ipv6_from_policy(
        false,
        Some("0"),
        &non_vpn
    ));
}

#[test]
fn filter_bootstrap_seeds_strips_ipv6_multiaddrs_when_ipv4_only() {
    let v4 =
        ant_core::network_defaults::parse_quic_seed("/ip4/198.51.100.10/udp/12000/quic").unwrap();
    let v6 =
        ant_core::network_defaults::parse_quic_seed("/ip6/2001:db8::10/udp/12000/quic").unwrap();
    let v4_mapped =
        ant_core::network_defaults::parse_quic_seed("/ip6/::ffff:198.51.100.11/udp/12000/quic")
            .unwrap();

    let kept =
        filter_bootstrap_seeds_for_ipv6(vec![v4.clone(), v6.clone(), v4_mapped.clone()], false);
    assert_eq!(kept, vec![v4.clone()]);

    let kept_dual = filter_bootstrap_seeds_for_ipv6(vec![v4.clone(), v6.clone()], true);
    assert_eq!(kept_dual, vec![v4, v6]);
}

#[test]
fn custom_seed_resolution_rejects_ipv6_only_seeds_in_ipv4_only_mode() {
    let source = OobBootstrapSource::CustomSeeds(vec![
        "/ip6/2001:db8::1/udp/12000/quic".to_string(),
        "/ip6/2001:db8::2/udp/12001/quic".to_string(),
    ]);
    let err = resolve_oob_bootstrap_peers_for_ipv6(&source, false).unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::InvalidEndpoint);
    assert!(err.message.contains("/ip6/"));
}

#[test]
fn custom_seed_resolution_filters_ipv6_from_mixed_seeds_in_ipv4_only_mode() {
    let source = OobBootstrapSource::CustomSeeds(vec![
        "/ip6/2001:db8::1/udp/12000/quic".to_string(),
        "/ip4/198.51.100.20/udp/12001/quic".to_string(),
    ]);
    let (peers, allow_loopback) = resolve_oob_bootstrap_peers_for_ipv6(&source, false).unwrap();
    assert!(!allow_loopback);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].to_string(), "/ip4/198.51.100.20/udp/12001/quic");
}

#[test]
fn custom_seed_resolution_keeps_ipv6_seeds_in_dual_stack_mode() {
    let source =
        OobBootstrapSource::CustomSeeds(vec!["/ip6/2001:db8::1/udp/12000/quic".to_string()]);
    let (peers, allow_loopback) = resolve_oob_bootstrap_peers_for_ipv6(&source, true).unwrap();
    assert!(!allow_loopback);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].to_string(), "/ip6/2001:db8::1/udp/12000/quic");
}

#[test]
fn pool_get_or_connect_rejects_ipv6_only_custom_seeds_before_dialing() {
    let pool = OobClientPool::new();
    let source =
        OobBootstrapSource::CustomSeeds(vec!["/ip6/2001:db8::99/udp/12000/quic".to_string()]);
    let err = match block_on_oob(pool.get_or_connect_with_ipv6(&source, false)) {
        Ok(_) => panic!("expected InvalidEndpoint for IPv6-only custom seeds"),
        Err(err) => err,
    };
    assert_eq!(err.code, S3nomiErrorCode::InvalidEndpoint);
    assert_eq!(pool.pooled_client_count(), 0);
}

#[test]
fn pool_refuses_cached_and_newly_connected_clients_under_explicit_privacy_proxy() {
    use crate::s3_utils::{explicit_privacy_proxy_read_global, set_privacy_proxy_read_global};

    struct PrivacyProxyGuard(bool);
    impl Drop for PrivacyProxyGuard {
        fn drop(&mut self) {
            set_privacy_proxy_read_global(self.0);
        }
    }

    let _pp_write = crate::s3_utils::privacy_proxy_test_write_lock();
    let _restore = PrivacyProxyGuard(explicit_privacy_proxy_read_global());
    set_privacy_proxy_read_global(false);

    let pool = OobClientPool::new();
    let source = OobBootstrapSource::LocalDevnet {
        port_hint: Some(19125),
    };
    let client = block_on_oob(async {
        let net = ant_core::data::Network::new(&[], true, false)
            .await
            .expect("bind loopback client node");
        Arc::new(ant_core::data::Client::from_network(
            net,
            ant_core::data::ClientConfig::default(),
        ))
    });

    // 1. Cached entry must be evicted and rejected with OutOfBandUdpBlocked once the explicit
    //    privacy proxy toggle becomes true.
    pool.insert_test_client(source.clone(), false, Arc::clone(&client));
    assert_eq!(pool.pooled_client_count(), 1);

    set_privacy_proxy_read_global(true);
    let cached_err = match block_on_oob(pool.get_or_connect_with_ipv6(&source, false)) {
        Ok(_) => panic!("expected OutOfBandUdpBlocked for cached client under privacy proxy"),
        Err(err) => err,
    };
    assert_eq!(cached_err.code, S3nomiErrorCode::OutOfBandUdpBlocked);
    assert_eq!(pool.pooled_client_count(), 0);

    // 2. Post-connect commit must refuse to retain a newly connected client when the explicit
    //    toggle flips to true between post-dial probing and lock acquisition.
    let commit_err = match pool.commit_connected_client_if_allowed(
        &source,
        (source.clone(), false),
        false,
        false,
        false,
        false,
        /* proxy_blocked_after_dial */ false,
        client,
    ) {
        Ok(_) => panic!("expected OutOfBandUdpBlocked when privacy proxy toggled pre-commit"),
        Err(err) => err,
    };
    assert_eq!(commit_err.code, S3nomiErrorCode::OutOfBandUdpBlocked);
    assert_eq!(pool.pooled_client_count(), 0);
}

#[test]
fn pool_eviction_removes_only_entries_with_incompatible_ipv6_policy() {
    let mut entries: HashMap<(OobBootstrapSource, bool), &'static str> = HashMap::new();
    entries.insert((OobBootstrapSource::Mainnet, true), "mainnet-dual-stack");
    entries.insert((OobBootstrapSource::Mainnet, false), "mainnet-v4-only");
    entries.insert(
        (
            OobBootstrapSource::LocalDevnet {
                port_hint: Some(8080),
            },
            true,
        ),
        "devnet-dual-stack",
    );

    let evicted_dual = client_pool::drain_incompatible_ipv6_entries(&mut entries, false);
    assert_eq!(evicted_dual.len(), 2);
    assert!(evicted_dual.contains(&"mainnet-dual-stack"));
    assert!(evicted_dual.contains(&"devnet-dual-stack"));
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries.get(&(OobBootstrapSource::Mainnet, false)),
        Some(&"mainnet-v4-only")
    );

    let evicted_v4 = client_pool::drain_incompatible_ipv6_entries(&mut entries, true);
    assert_eq!(evicted_v4, vec!["mainnet-v4-only"]);
    assert!(entries.is_empty());
}

#[test]
fn global_ipv4_only_toggle_enforces_ipv4_only_resolution_and_rejects_ipv6_seeds() {
    struct RestoreGlobalIpv4Only;
    impl Drop for RestoreGlobalIpv4Only {
        fn drop(&mut self) {
            let _ = set_oob_ipv4_only_global(false);
        }
    }

    assert!(!set_oob_ipv4_only_global(true));
    let _restore = RestoreGlobalIpv4Only;
    assert!(oob_ipv4_only_explicit_global());
    assert!(!resolve_effective_oob_ipv6());

    let source =
        OobBootstrapSource::CustomSeeds(vec!["/ip6/2001:db8::77/udp/12000/quic".to_string()]);
    let err = resolve_oob_bootstrap_peers(&source).unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::InvalidEndpoint);
}

#[test]
fn windows_mib_ifrow_layout_and_metadata_decoding_classifies_tunnel_and_physical_adapters() {
    assert_eq!(std::mem::size_of::<client_pool::WinSockAddrIn>(), 16);
    assert_eq!(std::mem::size_of::<client_pool::WinSockAddrIn6>(), 28);
    assert_eq!(std::mem::size_of::<client_pool::MibIfRow>(), 860);

    fn write_utf16(dst: &mut [u16; 256], s: &str) {
        for (slot, unit) in dst.iter_mut().zip(s.encode_utf16()) {
            *slot = unit;
        }
    }

    fn write_descr(row: &mut client_pool::MibIfRow, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(row.bDescr.len());
        row.bDescr[..n].copy_from_slice(&bytes[..n]);
        row.dwDescrLen = n as u32;
    }

    // Synthetic WireGuard / Wintun adapter (`IF_TYPE_PROP_VIRTUAL = 53`).
    let mut wg = client_pool::MibIfRow::zeroed();
    wg.dwIndex = 12;
    wg.dwType = 53;
    write_utf16(&mut wg.wszName, r"\DEVICE\TCPIP_{WIREGUARD-GUID}");
    write_descr(&mut wg, "WireGuard Tunnel\0trailing-ignored");
    assert_eq!(
        client_pool::decode_windows_mib_ifrow_metadata(&wg),
        (Some("WireGuard Tunnel".to_string()), true)
    );

    // Synthetic `IF_TYPE_TUNNEL` (`131`) with generic name/description.
    let mut tun = client_pool::MibIfRow::zeroed();
    tun.dwType = 131;
    write_descr(&mut tun, "Corp Adapter");
    assert_eq!(
        client_pool::decode_windows_mib_ifrow_metadata(&tun),
        (Some("Corp Adapter".to_string()), true)
    );

    // Synthetic `IF_TYPE_PPP` (`23`) with oversized `dwDescrLen` clamped safely to 256.
    let mut ppp = client_pool::MibIfRow::zeroed();
    ppp.dwType = 23;
    write_utf16(&mut ppp.wszName, "Dial-Up Link");
    ppp.bDescr.fill(b'A');
    ppp.dwDescrLen = u32::MAX;
    let (ppp_name, ppp_is_tunnel) = client_pool::decode_windows_mib_ifrow_metadata(&ppp);
    assert!(ppp_is_tunnel);
    assert_eq!(ppp_name.as_deref().map(str::len), Some(256));

    // Synthetic TAP-Windows adapter identified solely via `wszName` with `dwType = 6` (Ethernet).
    let mut tap = client_pool::MibIfRow::zeroed();
    tap.dwType = 6;
    write_utf16(&mut tap.wszName, "TAP-Windows Adapter V9");
    assert_eq!(
        client_pool::decode_windows_mib_ifrow_metadata(&tap),
        (Some("TAP-Windows Adapter V9".to_string()), true)
    );

    // Synthetic physical Intel Ethernet adapter (`IF_TYPE_ETHERNET_CSMACD = 6`).
    let mut eth = client_pool::MibIfRow::zeroed();
    eth.dwType = 6;
    write_utf16(&mut eth.wszName, r"\DEVICE\TCPIP_{ETH-GUID}");
    write_descr(&mut eth, "Intel(R) Ethernet Connection");
    assert_eq!(
        client_pool::decode_windows_mib_ifrow_metadata(&eth),
        (Some("Intel(R) Ethernet Connection".to_string()), false)
    );
}

#[test]
fn post_connect_policy_revalidation_retires_dual_stack_after_concurrent_ipv4_only_flip() {
    use client_pool::{revalidate_post_connect_ipv6_policy, PostConnectPolicyDecision};

    // Concurrent explicit IPv4-only flip retires an in-flight dual-stack connect for both dynamic
    // and explicit-ipv6 callers so it cannot survive or overwrite `(source, false)`.
    assert_eq!(
        revalidate_post_connect_ipv6_policy(true, true, true, false),
        PostConnectPolicyDecision::RetireAndRetryIpv4Only
    );
    assert_eq!(
        revalidate_post_connect_ipv6_policy(true, false, true, true),
        PostConnectPolicyDecision::RetireAndRetryIpv4Only
    );

    // Concurrent route-asymmetry flip retires an in-flight dynamic dual-stack connect, while a
    // caller that explicitly requested dual-stack keeps it if explicit IPv4-only remained false.
    assert_eq!(
        revalidate_post_connect_ipv6_policy(true, true, false, false),
        PostConnectPolicyDecision::RetireAndRetryIpv4Only
    );
    assert_eq!(
        revalidate_post_connect_ipv6_policy(true, false, false, false),
        PostConnectPolicyDecision::Accept
    );

    // Dual-stack stays accepted when policy remains dual-stack, and IPv4-only is always accepted.
    assert_eq!(
        revalidate_post_connect_ipv6_policy(true, true, false, true),
        PostConnectPolicyDecision::Accept
    );
    assert_eq!(
        revalidate_post_connect_ipv6_policy(false, true, true, false),
        PostConnectPolicyDecision::Accept
    );
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_sysfs_tunnel_classification_rejects_symlink_leaf_files() {
    use std::os::unix::fs::symlink;

    let dir = make_temp_test_dir("sysfs_nofollow");
    let external_type = dir.join("external_type");
    std::fs::write(&external_type, "65534\n").unwrap();
    let external_tun_flags = dir.join("external_tun_flags");
    std::fs::write(&external_tun_flags, "0x101\n").unwrap();

    // Symlinked `type` pointing at ARPHRD_NONE (65534) must be rejected by O_NOFOLLOW.
    let sym_type_dir = dir.join("iface_sym_type");
    std::fs::create_dir(&sym_type_dir).unwrap();
    symlink(&external_type, sym_type_dir.join("type")).unwrap();
    assert!(!client_pool::classify_linux_sysfs_tunnel_in_dir(
        &sym_type_dir
    ));

    // Symlinked `tun_flags` must be rejected by symlink_metadata + O_NOFOLLOW.
    let sym_tun_dir = dir.join("iface_sym_tun");
    std::fs::create_dir(&sym_tun_dir).unwrap();
    symlink(&external_tun_flags, sym_tun_dir.join("tun_flags")).unwrap();
    assert!(!client_pool::classify_linux_sysfs_tunnel_in_dir(
        &sym_tun_dir
    ));

    // Regular `type` = 65534 and regular `tun_flags` classify as tunnel interfaces.
    let reg_type_dir = dir.join("iface_reg_type");
    std::fs::create_dir(&reg_type_dir).unwrap();
    std::fs::write(reg_type_dir.join("type"), "65534\n").unwrap();
    assert!(client_pool::classify_linux_sysfs_tunnel_in_dir(
        &reg_type_dir
    ));

    let reg_tun_dir = dir.join("iface_reg_tun");
    std::fs::create_dir(&reg_tun_dir).unwrap();
    std::fs::write(reg_tun_dir.join("tun_flags"), "0x101\n").unwrap();
    assert!(client_pool::classify_linux_sysfs_tunnel_in_dir(
        &reg_tun_dir
    ));

    // Regular Ethernet `type` = 1 without `tun_flags` does not classify as tunnel.
    let reg_eth_dir = dir.join("iface_reg_eth");
    std::fs::create_dir(&reg_eth_dir).unwrap();
    std::fs::write(reg_eth_dir.join("type"), "1\n").unwrap();
    assert!(!client_pool::classify_linux_sysfs_tunnel_in_dir(
        &reg_eth_dir
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_route_symmetry_probe_executes_without_panicking() {
    let probe = probe_outbound_route_symmetry();
    if let Some(v6) = probe.ipv6_egress {
        assert!(matches!(v6.local_ip, std::net::IpAddr::V6(_)));
    }
    if let Some(v4) = probe.ipv4_egress {
        assert!(matches!(v4.local_ip, std::net::IpAddr::V4(_)));
    }
}

#[test]
fn http_gateway_chunk_fetcher_streams_subrange_and_child_datamap_chunks() {
    use crate::s3_client::S3HttpClient;
    use crate::test_support::mock_s3::TestS3Server;

    let srv = TestS3Server::start();
    let client = S3HttpClient::new(srv.endpoint(), "AK_OOB".into(), "SK_OOB".into());
    let fetcher = HttpGatewayChunkFetcher::new(client);
    let policy = OobRangeRetryPolicy {
        max_attempts: 2,
        base_backoff: Duration::from_millis(1),
        idle_timeout: Duration::from_secs(10),
        prefetch_chunks: 4,
    };

    // Build a > 13 MiB payload so self_encryption produces a hierarchical Child DataMap.
    let large_len = 13 * 1024 * 1024 + 4096;
    let plaintext: Vec<u8> = (0usize..large_len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
        .collect();
    let (data_map, chunks) =
        self_encryption::encrypt(Bytes::from(plaintext.clone())).expect("self_encryption encrypt");
    assert!(
        data_map.is_child(),
        "expected > 13 MiB payload to produce a Child DataMap"
    );
    srv.with_store(|st| {
        for chunk in &chunks {
            let expected = self_encryption::hash::content_hash(&chunk.content).0;
            let addr = st.store_blind_chunk(chunk.content.to_vec());
            assert_eq!(addr, expected);
        }
    });

    let root_dm = block_on_oob(resolve_root_datamap(data_map, &fetcher, &policy, None))
        .expect("resolve Child DataMap via HttpGatewayChunkFetcher");
    assert!(!root_dm.is_child());

    let slice_start = 4 * 1024 * 1024 + 123;
    let slice_end = slice_start + 65_536;
    let mut out = Vec::new();
    block_on_oob(stream_container_subrange_async(
        OobContainerSubrangeRequest {
            initial_datamap: root_dm,
            batch_offset: 0,
            file_length: large_len as u64,
            rel_range: slice_start..slice_end,
        },
        &fetcher,
        &policy,
        None,
        |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        },
    ))
    .expect("stream subrange via HttpGatewayChunkFetcher");
    assert_eq!(out, plaintext[slice_start as usize..slice_end as usize]);
}

#[test]
fn http_gateway_chunk_fetcher_maps_missing_chunk_to_none_and_tampered_chunk_to_error() {
    use crate::s3_client::S3HttpClient;
    use crate::test_support::mock_s3::TestS3Server;

    let srv = TestS3Server::start();
    let missing_addr: XorName = [0x22u8; 32];
    let corrupt_addr: XorName = [0x77u8; 32];
    srv.with_store(|st| {
        st.blind_chunks
            .insert(hex::encode(corrupt_addr), b"corrupt-bytes".to_vec());
    });

    let client = S3HttpClient::new(srv.endpoint(), "AK_OOB".into(), "SK_OOB".into());
    let fetcher = HttpGatewayChunkFetcher::new(client);

    let missing =
        block_on_oob(fetcher.fetch_chunk(missing_addr)).expect("missing maps to Ok(None)");
    assert!(missing.is_none());

    let err = block_on_oob(fetcher.fetch_chunk(corrupt_addr))
        .expect_err("tampered chunk must fail closed");
    assert_eq!(err.code, S3nomiErrorCode::ServerFakeCommitDetected);
}

#[test]
fn blind_chunks_error_classifiers_ignore_untrusted_message_body_and_require_structured_code() {
    use crate::s3_client::S3HttpClient;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let srv = TestS3Server::start();
    let client = S3HttpClient::new(srv.endpoint(), "AK_CLS".into(), "SK_CLS".into());
    let fetcher = HttpGatewayChunkFetcher::new(client);
    let addr: XorName = [0x33u8; 32];

    // 404 with NoSuchBucket code and "ChunkNotFound" inside untrusted error text must fail closed.
    srv.enqueue_response(
        MockHttpResponse::status(404)
            .with_json(r#"{"code":"NoSuchBucket","error":"ChunkNotFound spoofed in message"}"#),
    );
    let bucket_err = block_on_oob(fetcher.fetch_chunk(addr))
        .expect_err("NoSuchBucket 404 mentioning ChunkNotFound must not map to Ok(None)");
    assert_eq!(bucket_err.code, S3nomiErrorCode::NotFound);
    assert!(!is_blind_chunks_endpoint_unsupported(&bucket_err));

    // 500 and 409 JSON bodies whose error text mentions "returned status 501" / "405" must fail closed.
    for status in [500u16, 409u16] {
        srv.enqueue_response(
            MockHttpResponse::status(status).with_json(
                r#"{"code":"Internal","error":"proxy returned status 501 (NotImplemented) and returned status 405"}"#,
            ),
        );
        let spoof_err = block_on_oob(fetcher.fetch_chunk(addr))
            .expect_err("spoofed 501/405 in error message must fail closed");
        assert!(!is_blind_chunks_endpoint_unsupported(&spoof_err));
    }

    // Real HTTP 501 and 405 and plain 404 are still recognized as unsupported endpoints.
    for status in [501u16, 405u16, 404u16] {
        srv.enqueue_response(MockHttpResponse::status(status));
        let err = block_on_oob(fetcher.fetch_chunk(addr)).expect_err("HTTP error expected");
        assert!(
            is_blind_chunks_endpoint_unsupported(&err),
            "expected status {status} to classify as unsupported: {}",
            err.message
        );
    }

    // Structured 404 with code "ChunkNotFound" maps to Ok(None) and is not treated as unsupported.
    let err_chunk_missing = S3nomiError::not_found(
        "S3 GET /_s3nomi/chunks returned status 404 Not Found (ChunkNotFound): missing",
    );
    assert!(!is_blind_chunks_endpoint_unsupported(&err_chunk_missing));

    // Structured 500 with spoofed "(ChunkNotFound)" code in message prefix must NOT map to Ok(None).
    srv.enqueue_response(
        MockHttpResponse::status(500)
            .with_json(r#"{"code":"ChunkNotFound","error":"fake missing chunk"}"#),
    );
    let fake_500_missing = block_on_oob(fetcher.fetch_chunk(addr))
        .expect_err("HTTP 500 with ChunkNotFound code must fail closed");
    assert!(!is_blind_chunks_endpoint_unsupported(&fake_500_missing));
}
