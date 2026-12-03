use super::*;
use crate::api::client::config::ConnectionConfig;
use crate::api::client::metrics::ObjectMetadata;
use crate::errors::S3nomiErrorCode;
use crate::s3_client::ManifestEntry;
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_client::S3HttpClient;
use crate::session_core::{BucketCatalogStore, VaultAuthState};
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
const TEST_KEY: [u8; 32] = [0x5Au8; 32];

fn configured_vault_and_catalog(
    endpoint: &str,
    bucket: &str,
    with_passphrase: bool,
) -> (VaultAuthState, BucketCatalogStore) {
    let cfg = ConnectionConfig {
        endpoint: endpoint.to_string(),
        tenant: "test-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_TEST".to_string(),
        secret_key: "SK_TEST".to_string(),
        passphrase: if with_passphrase {
            "TestPassphrase!2026".to_string()
        } else {
            String::new()
        },
    };
    (
        VaultAuthState::new(cfg),
        BucketCatalogStore::new(bucket.to_string()),
    )
}

#[cfg(not(target_arch = "wasm32"))]
struct MiniTransferServer {
    inner: crate::test_support::mock_s3::TestS3Server,
    truncate_range_after_first: Arc<AtomicBool>,
}

#[cfg(not(target_arch = "wasm32"))]
impl MiniTransferServer {
    fn start(listed_keys: Vec<&'static str>) -> Self {
        use crate::test_support::mock_s3::{
            HookAction, MockHttpResponse, MockS3Store, TestS3Server,
        };

        let mut store = MockS3Store {
            permissive_unmaterialized_buckets: true,
            sync_datamap_uri: "autonomi://mp_dm_1234567890".to_string(),
            ..MockS3Store::default()
        };
        for key in listed_keys {
            store.put_object("b1", key, vec![0u8; 10], "spooled");
        }

        let truncate_range = Arc::new(AtomicBool::new(false));
        let trunc_bg = Arc::clone(&truncate_range);
        let inner = TestS3Server::start_with_store_and_hook(
            store,
            Some(Arc::new(move |req, store| {
                if trunc_bg.load(Ordering::Acquire) && req.method == "GET" {
                    if let Some(spec) = req.header("range").and_then(|r| r.strip_prefix("bytes=")) {
                        let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", "0"));
                        let start = s_str.parse::<usize>().unwrap_or(0);
                        if start > 0 {
                            let trimmed = req.path.trim_start_matches('/');
                            let (bucket, obj_key) =
                                trimmed.split_once('/').unwrap_or((trimmed, ""));
                            if let Some(obj) = store.get_object(bucket, obj_key) {
                                let end_incl = e_str
                                    .parse::<usize>()
                                    .unwrap_or(obj.bytes.len().saturating_sub(1))
                                    .min(obj.bytes.len().saturating_sub(1));
                                let mut slice = obj.bytes[start..=end_incl].to_vec();
                                slice.truncate(slice.len() / 2);
                                return HookAction::Respond(
                                    MockHttpResponse::status(206)
                                        .with_header("ETag", format!("\"{}\"", obj.etag))
                                        .with_header(
                                            "Content-Range",
                                            format!("bytes {start}-{end_incl}/{}", obj.bytes.len()),
                                        )
                                        .with_body(slice),
                                );
                            }
                        }
                    }
                }
                HookAction::Delegate
            })),
        );

        Self {
            inner,
            truncate_range_after_first: truncate_range,
        }
    }

    fn endpoint(&self) -> String {
        self.inner.endpoint()
    }
}

#[test]
fn test_prepare_upload_target_enforces_canary_folder_vault_key_ssrf_and_bucket_guards() {
    let (vault_no_key, catalog) =
        configured_vault_and_catalog("http://127.0.0.1:9000", "valid-bucket", false);

    assert_eq!(
        prepare_upload_target(
            &vault_no_key,
            &catalog,
            ".s3nomi-vault-canary.v3",
            None,
            true,
            false,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InvalidObjectKey
    );

    assert_eq!(
        prepare_upload_target(&vault_no_key, &catalog, "docs/", None, true, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidObjectKey
    );

    assert_eq!(
        prepare_upload_target(
            &vault_no_key,
            &catalog,
            "docs/readme.txt",
            None,
            true,
            false
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::MissingVaultKey
    );
    let folder_target =
        prepare_upload_target(&vault_no_key, &catalog, "/docs/sub/", None, true, false).unwrap();
    assert_eq!(folder_target.clean_key, "docs/sub/");
    assert_eq!(folder_target.target_bucket, "valid-bucket");

    let (vault_insecure, catalog_ins) =
        configured_vault_and_catalog("http://example.com:9000", "valid-bucket", true);
    assert_eq!(
        prepare_upload_target(
            &vault_insecure,
            &catalog_ins,
            "docs/readme.txt",
            None,
            true,
            false,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InsecureEndpoint
    );

    let (vault_ok, catalog_ok) =
        configured_vault_and_catalog("http://127.0.0.1:9000", "valid-bucket", true);
    assert_eq!(
        prepare_upload_target(
            &vault_ok,
            &catalog_ok,
            "docs/readme.txt",
            Some("BAD..BUCKET".to_string()),
            true,
            false,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InvalidBucketName
    );
}

#[test]
fn test_prepare_download_target_unifies_key_vault_offline_catalog_and_size_hint_checks() {
    let (vault_no_key, catalog) =
        configured_vault_and_catalog("http://127.0.0.1:9000", "dl-bucket", false);

    assert_eq!(
        prepare_download_target(&vault_no_key, &catalog, "   ", None, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidObjectKey
    );
    assert_eq!(
        prepare_download_target(
            &vault_no_key,
            &catalog,
            ".s3nomi-vault-canary.v3",
            None,
            true
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InvalidObjectKey
    );
    assert_eq!(
        prepare_download_target(&vault_no_key, &catalog, "folder/", None, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidObjectKey
    );
    assert_eq!(
        prepare_download_target(&vault_no_key, &catalog, "doc.bin", None, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );

    let offline_vault = VaultAuthState::new(ConnectionConfig::default());
    let mut seeded_catalog = BucketCatalogStore::new("dl-bucket".to_string());
    let mut quota = crate::session_core::QuotaTracker::new();
    seeded_catalog.upsert_objects(
        "dl-bucket",
        vec![ObjectMetadata {
            key: "present.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 4096,
        }],
        &mut quota,
    );
    assert_eq!(
        prepare_download_target(&offline_vault, &seeded_catalog, "missing.bin", None, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::NotFound
    );

    let (vault_ok, _) = configured_vault_and_catalog("http://127.0.0.1:9000", "dl-bucket", true);
    let prepared =
        prepare_download_target(&vault_ok, &seeded_catalog, "/present.bin", None, true).unwrap();
    assert_eq!(prepared.clean_key, "present.bin");
    assert_eq!(prepared.target_bucket, "dl-bucket");
    assert_eq!(prepared.expected_size, 4096);

    let empty_bucket_catalog = BucketCatalogStore::new(String::new());
    assert_eq!(
        prepare_download_target(&vault_ok, &empty_bucket_catalog, "present.bin", None, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidBucketName
    );
}

#[test]
fn test_reconcile_manifest_datamap_entries_rejects_stale_overwrites_and_marks_uncommitted() {
    let pending = vec![
        ObjectMetadata {
            key: "fresh.bin".to_string(),
            size_bytes: 100,
            last_modified_epoch_ms: 1,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
        },
        ObjectMetadata {
            key: "overwritten.bin".to_string(),
            size_bytes: 250,
            last_modified_epoch_ms: 2,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
        },
        ObjectMetadata {
            key: "still_spooled.bin".to_string(),
            size_bytes: 300,
            last_modified_epoch_ms: 3,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
        },
    ];

    let mut overwritten = HashMap::new();
    overwritten.insert(
        ("b1".to_string(), "overwritten.bin".to_string()),
        "autonomi://old_hash_1111111111111111".to_string(),
    );

    let manifest = vec![
        ManifestEntry {
            key: "fresh.bin".to_string(),
            size: 100,
            datamap: "autonomi://new_hash_2222222222222222".to_string(),
            batch_offset: 64,
            file_length: 100,
            is_latest: Some(true),
            ..ManifestEntry::default()
        },
        ManifestEntry {
            key: "overwritten.bin".to_string(),
            size: 250,
            datamap: "autonomi://old_hash_1111111111111111".to_string(),
            batch_offset: 0,
            file_length: 250,
            is_latest: Some(true),
            ..ManifestEntry::default()
        },
        ManifestEntry {
            key: "still_spooled.bin".to_string(),
            size: 300,
            datamap: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_latest: Some(true),
            ..ManifestEntry::default()
        },
    ];

    let outcome = reconcile_manifest_datamap_entries("b1", &pending, &overwritten, manifest);
    assert_eq!(outcome.updates.len(), 1);
    assert_eq!(outcome.updates[0].key, "fresh.bin");
    assert_eq!(
        outcome.updates[0].data_map,
        "autonomi://new_hash_2222222222222222"
    );
    assert_eq!(outcome.updates[0].batch_offset, 64);
    assert_eq!(
        outcome.verified_uncommitted_keys,
        vec![
            "overwritten.bin".to_string(),
            "still_spooled.bin".to_string()
        ]
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_single_transfer_validates_target_before_kdf_rewinds_grown_file_and_commits_unique_downloads(
) {
    use std::io::Seek;

    let srv = MiniTransferServer::start(vec![]);
    let http_client = S3HttpClient::new(
        srv.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );

    let sandbox = crate::test_support::TempTestDir::new("te_single");

    // 1. `execute_download_to_path` MUST reject existing files (`overwrite == false`) BEFORE
    //    invoking `derive_key` (avoiding 64 MiB Argon2id DoS and preserving error precedence).
    let existing_target = sandbox.join("already_there.bin");
    std::fs::write(&existing_target, b"keep").unwrap();
    let dl_target = PreparedDownloadTarget {
        http_client: http_client.clone(),
        target_bucket: "b1".to_string(),
        clean_key: "report.bin".to_string(),
        expected_size: 64,
    };
    let kdf_called = AtomicBool::new(false);
    let err = execute_download_to_path(
        &dl_target,
        "test-tenant",
        &existing_target.to_string_lossy(),
        false,
        || {
            kdf_called.store(true, Ordering::SeqCst);
            Ok(TEST_KEY)
        },
    )
    .unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::AlreadyExists);
    assert!(
        !kdf_called.load(Ordering::SeqCst),
        "derive_key must not execute when destination validation fails"
    );

    // 2. `ensure_download_fits_in_memory` enforces 64 MiB payload buffer ceiling.
    assert!(ensure_download_fits_in_memory(max_in_memory_wire_bytes()).is_ok());
    assert_eq!(
        ensure_download_fits_in_memory(max_in_memory_wire_bytes() + 1)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ObjectTooLargeForBuffer
    );

    // 3. `try_seal_small_file_single_chunk` rewinds `file` to offset 0 if file grew past 8 MiB
    //    after initial metadata stat (`file_len <= 8 MiB`).
    let grown_path = sandbox.join("grown.bin");
    let over_8m = vec![0xABu8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN + 17];
    std::fs::write(&grown_path, &over_8m).unwrap();
    let mut grown_file = std::fs::File::open(&grown_path).unwrap();
    let sealed_opt = try_seal_small_file_single_chunk(
        &mut grown_file,
        &grown_path.to_string_lossy(),
        1024, // stale stat <= 8 MiB
        TEST_KEY,
    )
    .unwrap();
    assert!(sealed_opt.is_none());
    assert_eq!(
        grown_file.stream_position().unwrap(),
        0,
        "grown file must be rewound to byte 0 for multipart fallback"
    );

    // 4. `stream_download_to_downloads_dir` streams into `.part` and commits `stem (1).ext`
    //    when `stem.ext` already exists.
    let plaintext = b"verified-downloads-payload-v3".to_vec();
    let sealed = seal_raw_object_bytes(zeroize::Zeroizing::new(plaintext.clone()), TEST_KEY)
        .expect("seal_raw_object_bytes");
    srv.inner
        .put_object("b1", "nested/report.txt", sealed.to_vec(), "spooled");

    let dl_dir = sandbox.join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    std::fs::write(dl_dir.join("report.txt"), b"original").unwrap();

    let dl_nested = PreparedDownloadTarget {
        http_client,
        target_bucket: "b1".to_string(),
        clean_key: "nested/report.txt".to_string(),
        expected_size: sealed.len() as u64,
    };
    let committed_path = stream_download_to_downloads_dir(
        &dl_nested,
        "test-tenant",
        TEST_KEY,
        &dl_dir.to_string_lossy(),
    )
    .unwrap();
    assert!(
        committed_path.ends_with("report (1).txt"),
        "expected collision suffix, got {committed_path}"
    );
    assert_eq!(std::fs::read(&committed_path).unwrap(), plaintext);
    assert_eq!(
        std::fs::read(dl_dir.join("report.txt")).unwrap(),
        b"original"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_streaming_upload_download_roundtrip_abort_and_folder_ops_canary_preservation() {
    let srv = MiniTransferServer::start(vec![
        "docs/a.txt",
        "docs/sub/b.txt",
        ".s3nomi-vault-canary.v3",
    ]);
    let http_client = S3HttpClient::new(
        srv.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );

    // 1. `StreamingUploadCore`: declared <= 8 MiB promoted dynamically to Multipart on >1 chunks,
    //    then `StreamingDownloadCore` authenticates chunks via Range + BLAKE3 digest.
    let up_target = PreparedUploadTarget {
        http_client: http_client.clone(),
        target_bucket: "b1".to_string(),
        clean_key: "streamed.bin".to_string(),
    };
    let upload = StreamingUploadCore::begin(up_target, TEST_KEY, 16, true).unwrap();
    let c0 = vec![0x11u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN];
    let c1 = b"tail-frame-bytes".to_vec();
    let mut expected_hasher = blake3::Hasher::new();
    expected_hasher.update(&c0);
    expected_hasher.update(&c1);

    assert!(upload.upload_chunk(c0, false).unwrap().is_none());
    let done = upload
        .upload_chunk(c1.clone(), true)
        .unwrap()
        .expect("final chunk completes multipart");
    assert_eq!(done.put_result.data_map, "autonomi://mp_dm_1234567890");

    let dl_target = PreparedDownloadTarget {
        http_client: http_client.clone(),
        target_bucket: "b1".to_string(),
        clean_key: "streamed.bin".to_string(),
        expected_size: done.total_wire_bytes,
    };
    let download =
        StreamingDownloadCore::begin(dl_target.clone(), "test-tenant", TEST_KEY).unwrap();
    assert_eq!(download.total_chunks(), 2);
    let out0 = download.read_next_chunk().unwrap().unwrap();
    assert_eq!(out0.len(), crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN);
    let out1 = download.read_next_chunk().unwrap().unwrap();
    assert_eq!(out1, c1);
    assert!(download.read_next_chunk().unwrap().is_none());
    assert_eq!(
        download.blake3_hex(),
        expected_hasher.finalize().to_hex().to_string()
    );

    // Truncated Range response on chunk 1 surfaces `StreamInterrupted`.
    srv.truncate_range_after_first
        .store(true, Ordering::Release);
    let dl_trunc = StreamingDownloadCore::begin(dl_target, "test-tenant", TEST_KEY).unwrap();
    let _ = dl_trunc.read_next_chunk().unwrap().unwrap();
    assert_eq!(
        dl_trunc.read_next_chunk().unwrap_err().code,
        S3nomiErrorCode::StreamInterrupted
    );

    // Explicit `abort()` on multi-chunk upload fires `AbortMultipartUpload`.
    let abort_target = PreparedUploadTarget {
        http_client: http_client.clone(),
        target_bucket: "b1".to_string(),
        clean_key: "aborted.bin".to_string(),
    };
    let aborted_up = StreamingUploadCore::begin(
        abort_target,
        TEST_KEY,
        (crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN as u64) + 100,
        false,
    )
    .unwrap();
    aborted_up.abort().unwrap();
    assert_eq!(srv.inner.aborted_upload_ids(), vec!["mpu-2".to_string()]);

    // 2. `folder_ops`: `collect_folder_keys_for_remote_delete` merges local + remote prefix keys,
    //    and `delete_remote_objects_batch` preserves `.s3nomi-vault-canary.v3`.
    let merged_keys = collect_folder_keys_for_remote_delete(
        &http_client,
        "b1",
        "docs/",
        vec!["docs/local_only.txt".to_string(), "docs/a.txt".to_string()],
    )
    .unwrap();
    assert_eq!(
        merged_keys,
        vec![
            "docs/a.txt".to_string(),
            "docs/local_only.txt".to_string(),
            "docs/sub/b.txt".to_string(),
        ]
    );

    delete_remote_objects_batch(
        &http_client,
        "b1",
        &[
            ".s3nomi-vault-canary.v3".to_string(),
            "   ".to_string(),
            "/docs/a.txt".to_string(),
        ],
    )
    .unwrap();
    let deleted_paths: Vec<String> = srv
        .inner
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "DELETE" && r.query.is_empty())
        .map(|r| r.path)
        .collect();
    assert_eq!(
        deleted_paths,
        vec!["/b1/docs/a.txt".to_string()],
        "delete_remote_objects_batch must never delete .s3nomi-vault-canary.v3"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_datamap_sync_stream_filters_large_manifest_and_bounds_round_robin_head_fallback() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, MockS3Store, TestS3Server};

    // 1. Streaming manifest path: serve a >2 MiB manifest with large `datamap_json` trees and 200
    //    unrelated objects; verify zero `HEAD` fallback requests and exact pending reconciliation.
    let chunk_pad = "0123456789abcdef".repeat(768);
    let mut big_manifest = String::with_capacity(3 * 1024 * 1024);
    big_manifest.push('[');
    for i in 0..200usize {
        if i > 0 {
            big_manifest.push(',');
        }
        big_manifest.push_str(&format!(
            r#"{{"key":"archive/obj-{i:04}.bin","size":1024,"etag":"\"e-{i}\"","datamap":"autonomi://arch-{i}","datamap_json":{{"pad":"{chunk_pad}"}},"is_latest":true}}"#
        ));
    }
    big_manifest.push_str(&format!(
        r#",{{"key":"pending_committed.bin","size":512,"etag":"\"pc\"","datamap":"autonomi://committed_ok","datamap_json":{{"pad":"{chunk_pad}"}},"batch_offset":32,"file_length":512,"is_latest":true}}"#
    ));
    big_manifest.push_str(
        r#",{"key":"pending_spooled.bin","size":768,"etag":"\"ps\"","datamap":"spooled","datamap_json":null,"is_latest":true}]"#,
    );

    let manifest_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_header("content-type", "application/json")
        .with_body(big_manifest.into_bytes())]);
    let manifest_client = S3HttpClient::new(
        manifest_srv.endpoint(),
        "AKIA_TEST".into(),
        "SK_TEST".into(),
    );
    let manifest_pending = vec![
        ObjectMetadata {
            key: "pending_committed.bin".to_string(),
            size_bytes: 512,
            last_modified_epoch_ms: 1,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
        },
        ObjectMetadata {
            key: "pending_spooled.bin".to_string(),
            size_bytes: 768,
            last_modified_epoch_ms: 2,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
        },
    ];
    let manifest_ep = manifest_srv.endpoint();
    let manifest_outcome = collect_datamap_updates_remote(
        &manifest_client,
        &manifest_ep,
        "b-manifest",
        &manifest_pending,
        &HashMap::new(),
    );
    assert_eq!(manifest_srv.request_count(), 1);
    assert_eq!(manifest_outcome.updates.len(), 1);
    assert_eq!(manifest_outcome.updates[0].key, "pending_committed.bin");
    assert_eq!(
        manifest_outcome.updates[0].data_map,
        "autonomi://committed_ok"
    );
    assert_eq!(manifest_outcome.updates[0].batch_offset, 32);
    assert_eq!(
        manifest_outcome.verified_uncommitted_keys,
        vec!["pending_spooled.bin".to_string()]
    );

    // 2. Bounded FIFO/round-robin `HEAD` fallback (`MAX_HEAD_PROBES_PER_SWEEP = 128`):
    //    Seed 300 pending objects (`k_000` .. `k_299`) where `k_000 .. k_249` remain `"spooled"`
    //    and `k_250 .. k_299` (50 tail objects) are committed (`autonomi://tail_...`).
    //    Return generic 404 on `/_s3nomi/manifest/b-head` so `collect_datamap_updates_remote`
    //    falls back to `HEAD` probes.
    let mut store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        ..MockS3Store::default()
    };
    let mut pending: Vec<ObjectMetadata> = Vec::with_capacity(300);
    for idx in 0..300usize {
        let key = format!("k_{idx:03}.bin");
        let remote_dm = if idx >= 250 {
            format!("autonomi://tail_{idx:03}_committed")
        } else {
            "spooled".to_string()
        };
        store.put_object("b-head", &key, vec![0x11u8; 64], &remote_dm);
        pending.push(ObjectMetadata {
            key,
            size_bytes: 64,
            last_modified_epoch_ms: idx as i64,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 64,
        });
    }

    let head_srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(|req, _store| {
            if req.method == "GET" && req.path.starts_with("/_s3nomi/manifest/") {
                return HookAction::Respond(
                    MockHttpResponse::status(404)
                        .with_body(b"404 manifest route unavailable".to_vec()),
                );
            }
            HookAction::Delegate
        })),
    );
    let head_ep = head_srv.endpoint();
    let head_client = S3HttpClient::new(head_ep.clone(), "AKIA_TEST".into(), "SK_TEST".into());

    let count_heads = |srv: &TestS3Server| -> usize {
        srv.recorded_requests()
            .into_iter()
            .filter(|r| r.method == "HEAD")
            .count()
    };

    // Sweep 1: probes `k_000 .. k_127` (128 HEADs max), 0 updates because 0..128 are spooled.
    let sweep1 =
        collect_datamap_updates_remote(&head_client, &head_ep, "b-head", &pending, &HashMap::new());
    assert_eq!(count_heads(&head_srv), MAX_HEAD_PROBES_PER_SWEEP);
    assert!(sweep1.updates.is_empty());
    assert_eq!(
        sweep1.verified_uncommitted_keys.len(),
        MAX_HEAD_PROBES_PER_SWEEP
    );

    // Sweep 2: even though `k_000 .. k_127` are STILL in `pending`, round-robin advances to
    // `k_128 .. k_255` (next 128 HEADs), discovering `k_250 .. k_255` (6 committed updates).
    let sweep2 =
        collect_datamap_updates_remote(&head_client, &head_ep, "b-head", &pending, &HashMap::new());
    assert_eq!(count_heads(&head_srv), MAX_HEAD_PROBES_PER_SWEEP * 2);
    assert_eq!(sweep2.updates.len(), 6);
    let resolved_sweep2: std::collections::HashSet<String> =
        sweep2.updates.iter().map(|u| u.key.clone()).collect();
    for idx in 250..256usize {
        assert!(resolved_sweep2.contains(&format!("k_{idx:03}.bin")));
    }

    // Remove the 6 committed items from `pending` (simulating `apply_datamap_updates` shrinking
    // `pending` from 300 -> 294 items) and verify Sweep 3 anchors on `"k_256.bin"` without
    // skipping any tail items (`k_256 .. k_299` = 44 committed updates)!
    pending.retain(|o| !resolved_sweep2.contains(&o.key));
    assert_eq!(pending.len(), 294);

    let sweep3 =
        collect_datamap_updates_remote(&head_client, &head_ep, "b-head", &pending, &HashMap::new());
    assert_eq!(count_heads(&head_srv), MAX_HEAD_PROBES_PER_SWEEP * 3);
    assert_eq!(
        sweep3.updates.len(),
        44,
        "key-anchored round-robin cursor must resolve all remaining 44 committed tail keys without index-shift skips"
    );

    // 3. Mid-sweep cancellation preserves contiguous completed prefix in `HeadProbeCursor`.
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_flag_hook = cancel_flag.clone();
    let seen_heads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen_heads_hook = seen_heads.clone();
    let mut cancel_store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        ..MockS3Store::default()
    };
    for o in &pending[..10] {
        cancel_store.put_object("b-cancel", &o.key, vec![1u8; 8], "spooled");
    }
    let cancel_srv = TestS3Server::start_with_store_and_hook(
        cancel_store,
        Some(Arc::new(move |req, _s| {
            if req.method == "HEAD" && seen_heads_hook.fetch_add(1, Ordering::SeqCst) + 1 >= 3 {
                cancel_flag_hook.store(true, Ordering::Release);
            }
            HookAction::Delegate
        })),
    );
    let cancel_client =
        S3HttpClient::new(cancel_srv.endpoint(), "AKIA_TEST".into(), "SK_TEST".into())
            .with_cancel_flag(cancel_flag);
    let mut custom_cursor = None;
    let _ = collect_datamap_updates_via_head_bounded(
        &cancel_client,
        "b-cancel",
        &pending[..10],
        &HashMap::new(),
        4,
        &mut custom_cursor,
    );
    assert!(
        custom_cursor.is_some(),
        "cursor must remain active when pending.len() (10) > max_probes (4)"
    );
}

#[test]
fn test_abort_stale_multipart_uploads_protects_active_recent_future_and_missing_dates() {
    use crate::s3_client::S3HttpClient;
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, MockS3Store, TestS3Server};
    use crate::transfer_engine::{
        abort_stale_multipart_uploads_at, active_uploads_for_endpoint, is_upload_active,
        PreparedUploadTarget, StreamingUploadCore,
    };
    use std::sync::Arc;
    use std::time::Duration;

    let now_ms = crate::utc_time::parse_rfc3339_to_epoch_millis("2026-11-28T12:00:00Z").unwrap();

    let mut store = MockS3Store::default();
    store.buckets.insert("cleanup-b".to_string());
    // Stale orphans (> 24h)
    store.seed_multipart_upload(
        "cleanup-b",
        "stale-1.bin",
        "uid-stale-1",
        "2026-11-26T00:00:00Z",
    );
    store.seed_multipart_upload(
        "cleanup-b",
        "stale-fail.bin",
        "uid-stale-fail",
        "2026-11-26T01:00:00Z",
    );
    store.seed_multipart_upload(
        "cleanup-b",
        "stale-2.bin",
        "uid-stale-2",
        "2026-11-26T02:00:00Z",
    );
    // Young (< 24h), future-skewed, and missing/malformed timestamps (must be preserved)
    store.seed_multipart_upload(
        "cleanup-b",
        "young.bin",
        "uid-young",
        "2026-11-28T06:00:00Z",
    );
    store.seed_multipart_upload(
        "cleanup-b",
        "future.bin",
        "uid-future",
        "2026-11-29T00:00:00Z",
    );
    store.seed_multipart_upload("cleanup-b", "nodate.bin", "uid-nodate", "");
    store.seed_multipart_upload("cleanup-b", "baddate.bin", "uid-baddate", "invalid-date");

    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(|req, _store| {
            if req.method == "DELETE" && req.query_param("uploadId") == Some("uid-stale-fail") {
                return HookAction::Respond(MockHttpResponse::s3_error(
                    500,
                    "InternalError",
                    "simulated abort failure",
                ));
            }
            HookAction::Delegate
        })),
    );
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    // Start 2 active streaming uploads (1 initial multipart, 1 promoted from <= 8 MiB)
    // and 1 MultipartAbortGuard, and backdate their timestamps in MockS3Store to > 24h ago
    // to prove active registry protects them even if older than min_age.
    let active_core_1 = StreamingUploadCore::begin(
        PreparedUploadTarget {
            http_client: client.clone(),
            target_bucket: "cleanup-b".to_string(),
            clean_key: "active-big.bin".to_string(),
        },
        [7u8; 32],
        10 * 1024 * 1024,
        false,
    )
    .expect("begin big streaming upload");

    let active_core_2 = StreamingUploadCore::begin(
        PreparedUploadTarget {
            http_client: client.clone(),
            target_bucket: "cleanup-b".to_string(),
            clean_key: "active-promoted.bin".to_string(),
        },
        [8u8; 32],
        1024,
        false,
    )
    .expect("begin small streaming upload");
    assert!(active_core_2
        .upload_chunk(vec![1u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN], false)
        .expect("promote small upload to multipart")
        .is_none());

    let guard_uid = client
        .create_multipart_upload("cleanup-b", "active-guard.bin")
        .expect("create guard upload");
    let mut abort_guard = crate::transfer_engine::MultipartAbortGuard::new(
        &client,
        "cleanup-b",
        "active-guard.bin",
        &guard_uid,
    );

    let active_for_ep = active_uploads_for_endpoint(&srv.endpoint());
    assert_eq!(active_for_ep.len(), 3);

    // Backdate the 3 active uploads in mock store to 48h ago
    srv.with_store(|st| {
        for sess in st.multipart_uploads.values_mut() {
            if sess.bucket == "cleanup-b"
                && (sess.key == "active-big.bin"
                    || sess.key == "active-promoted.bin"
                    || sess.key == "active-guard.bin")
            {
                sess.initiated = "2026-11-26T00:00:00Z".to_string();
            }
        }
    });

    let summary = abort_stale_multipart_uploads_at(
        &client,
        "cleanup-b",
        Duration::from_secs(24 * 60 * 60),
        now_ms,
    )
    .expect("stale cleanup should succeed past single abort error");

    assert_eq!(summary.listed_count, 10);
    assert_eq!(summary.aborted_count, 2);
    assert_eq!(summary.failed_count, 1);
    assert_eq!(summary.skipped_active_count, 3);
    assert_eq!(summary.skipped_recent_count, 4);

    srv.with_store(|st| {
        assert!(st.aborted_upload_ids.contains(&"uid-stale-1".to_string()));
        assert!(st.aborted_upload_ids.contains(&"uid-stale-2".to_string()));
        assert!(!st.multipart_uploads.contains_key("uid-stale-1"));
        assert!(!st.multipart_uploads.contains_key("uid-stale-2"));
        assert!(st.multipart_uploads.contains_key("uid-young"));
        assert!(st.multipart_uploads.contains_key("uid-future"));
        assert!(st.multipart_uploads.contains_key("uid-nodate"));
        assert!(st.multipart_uploads.contains_key("uid-baddate"));
    });

    // Defusing / aborting / dropping unregisters cleanly
    assert!(is_upload_active(&srv.endpoint(), "cleanup-b", &guard_uid));
    abort_guard.defuse();
    drop(abort_guard);
    assert!(!is_upload_active(&srv.endpoint(), "cleanup-b", &guard_uid));

    active_core_1.abort().expect("abort active core 1");
    drop(active_core_2);
    assert!(active_uploads_for_endpoint(&srv.endpoint()).is_empty());
}

/// `32.3` helper: a `TestS3Server` that answers every `POST ?uploadId=`
/// (`CompleteMultipartUpload`) with the scripted fault. When `materialize` is set, the first
/// such request assembles the recorded parts into the object store (as a gateway that committed
/// despite the proxy `504` would) before replying with the fault.
#[cfg(not(target_arch = "wasm32"))]
fn commit_fault_server(
    fault: fn() -> crate::test_support::mock_s3::MockHttpResponse,
    materialize: bool,
) -> crate::test_support::mock_s3::TestS3Server {
    use crate::test_support::mock_s3::{HookAction, TestS3Server};
    use std::sync::atomic::{AtomicBool, Ordering};

    let done = Arc::new(AtomicBool::new(false));
    TestS3Server::with_hook(move |req, store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if materialize && !done.swap(true, Ordering::SeqCst) {
                if let Some(sess) = req
                    .query_param("uploadId")
                    .and_then(|uid| store.multipart_uploads.remove(uid))
                {
                    store.materialize_multipart_session(sess, "spooled");
                }
            }
            return HookAction::Respond(fault());
        }
        HookAction::Delegate
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn upload_id_deletes(srv: &crate::test_support::mock_s3::TestS3Server) -> Vec<String> {
    srv.recorded_requests()
        .into_iter()
        .filter(|r| r.method == "DELETE" && r.has_query_flag("uploadId"))
        .map(|r| r.request_line())
        .collect()
}

#[cfg(not(target_arch = "wasm32"))]
fn big_sealed_envelope() -> bytes::Bytes {
    let plaintext = zeroize::Zeroizing::new(vec![
        0x42u8;
        crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN + 1024
    ]);
    seal_raw_object_bytes(plaintext, TEST_KEY).expect("seal multi-frame v3 envelope")
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_streaming_upload_504_commit_reconciles_materialized_object_without_abort() {
    use crate::test_support::mock_s3::MockHttpResponse;

    // Gateway committed the assembled object but the proxy answered `504`: the final
    // `upload_chunk` MUST reconcile via `HeadObject` into `Ok(...)` with ZERO
    // `DELETE ?uploadId=` requests (`32.3`).
    let srv = commit_fault_server(
        || MockHttpResponse::status(504).with_text("<html>504 Gateway Time-out</html>"),
        true,
    );
    let http_client = S3HttpClient::new(
        srv.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );
    let target = PreparedUploadTarget {
        http_client,
        target_bucket: "b1".to_string(),
        clean_key: "reconciled.bin".to_string(),
    };
    let upload = StreamingUploadCore::begin(
        target,
        TEST_KEY,
        (crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN as u64) * 2,
        true,
    )
    .unwrap();
    let c0 = vec![0x11u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN];
    let c1 = vec![0x22u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN];
    assert!(upload.upload_chunk(c0, false).unwrap().is_none());
    let done = upload
        .upload_chunk(c1, true)
        .expect("504 with materialized object must reconcile to Ok")
        .expect("final chunk completes");
    assert_eq!(done.put_result.data_map, "spooled");
    assert_eq!(done.put_result.key, "reconciled.bin");
    assert_eq!(done.total_wire_bytes, done.put_result.file_length);
    assert!(
        upload_id_deletes(&srv).is_empty(),
        "reconciled commit must NEVER issue DELETE ?uploadId="
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_streaming_upload_504_head_404_fails_indeterminate_without_abort() {
    use crate::test_support::mock_s3::MockHttpResponse;

    // `504` and `HEAD` still `404` (gateway may still be assembling): the error surfaces but
    // `StreamingUploadCore` MUST suppress `AbortMultipartUpload` (`32.3`).
    let srv = commit_fault_server(
        || MockHttpResponse::status(504).with_text("<html>504 Gateway Time-out</html>"),
        false,
    );
    let http_client = S3HttpClient::new(
        srv.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );
    let target = PreparedUploadTarget {
        http_client,
        target_bucket: "b1".to_string(),
        clean_key: "unknown.bin".to_string(),
    };
    let upload = StreamingUploadCore::begin(
        target,
        TEST_KEY,
        (crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN as u64) * 2,
        true,
    )
    .unwrap();
    let c0 = vec![0x11u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN];
    let c1 = vec![0x22u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN];
    assert!(upload.upload_chunk(c0, false).unwrap().is_none());
    let err = match upload.upload_chunk(c1, true) {
        Err(e) => e,
        Ok(_) => panic!("504 + HEAD 404 must surface an error"),
    };
    assert!(
        S3HttpClient::is_indeterminate_commit_error(&err),
        "expected indeterminate-commit marker: {err}"
    );
    drop(upload);
    assert!(
        upload_id_deletes(&srv).is_empty(),
        "indeterminate commit must NEVER issue DELETE ?uploadId= (24h sweep reaps orphans)"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_streaming_upload_deterministic_4xx_complete_still_aborts_immediately() {
    use crate::test_support::mock_s3::MockHttpResponse;

    // A deterministic `400 InvalidPart` rejection is DEFINITIVE: parts are worthless, so the
    // core must still `AbortMultipartUpload` immediately (`32.3` negative control).
    let srv = commit_fault_server(
        || {
            MockHttpResponse::s3_error(
                400,
                "InvalidPart",
                "One or more parts could not be verified",
            )
        },
        false,
    );
    let http_client = S3HttpClient::new(
        srv.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );
    let target = PreparedUploadTarget {
        http_client,
        target_bucket: "b1".to_string(),
        clean_key: "rejected.bin".to_string(),
    };
    let upload = StreamingUploadCore::begin(
        target,
        TEST_KEY,
        (crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN as u64) * 2,
        true,
    )
    .unwrap();
    let c0 = vec![0x11u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN];
    let c1 = vec![0x22u8; crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN];
    assert!(upload.upload_chunk(c0, false).unwrap().is_none());
    assert!(
        upload.upload_chunk(c1, true).is_err(),
        "InvalidPart must fail"
    );
    assert!(
        !upload_id_deletes(&srv).is_empty(),
        "deterministic 4xx complete rejection must still abort immediately"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_upload_encrypted_envelope_504_reconciles_and_head_404_suppresses_raii_abort() {
    use crate::test_support::mock_s3::MockHttpResponse;

    // `upload_encrypted_envelope` RAII `MultipartAbortGuard` path (`32.3`).
    // (a) Gateway materialized despite proxy `504` -> `Ok` + zero aborts.
    let srv_ok = commit_fault_server(
        || MockHttpResponse::status(504).with_text("<html>504 Gateway Time-out</html>"),
        true,
    );
    let client_ok = S3HttpClient::new(
        srv_ok.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );
    let envelope = big_sealed_envelope();
    let wire_len = envelope.len() as u64;
    let (len, res) =
        upload_encrypted_envelope(&client_ok, "b1", "env_ok.bin", envelope.clone(), true)
            .expect("materialized gateway object must reconcile to Ok");
    assert_eq!(len, wire_len);
    assert_eq!(res.file_length, wire_len);
    assert_eq!(res.data_map, "spooled");
    assert!(upload_id_deletes(&srv_ok).is_empty());

    // (b) `504` + `HEAD` 404 -> indeterminate error, `MultipartAbortGuard` suppressed on drop.
    let srv_unk = commit_fault_server(
        || MockHttpResponse::status(504).with_text("<html>504 Gateway Time-out</html>"),
        false,
    );
    let client_unk = S3HttpClient::new(
        srv_unk.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );
    let err = upload_encrypted_envelope(&client_unk, "b1", "env_unk.bin", envelope.clone(), true)
        .expect_err("504 + HEAD 404 must surface an error");
    assert!(
        S3HttpClient::is_indeterminate_commit_error(&err),
        "expected indeterminate-commit marker: {err}"
    );
    assert!(
        upload_id_deletes(&srv_unk).is_empty(),
        "RAII guard must NOT abort an indeterminate commit"
    );

    // (c) Deterministic `400 InvalidPart` -> guard still aborts on drop.
    let srv_det = commit_fault_server(
        || {
            MockHttpResponse::s3_error(
                400,
                "InvalidPart",
                "One or more parts could not be verified",
            )
        },
        false,
    );
    let client_det = S3HttpClient::new(
        srv_det.endpoint(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );
    let _ = upload_encrypted_envelope(&client_det, "b1", "env_det.bin", envelope, true)
        .expect_err("InvalidPart must fail");
    assert!(
        !upload_id_deletes(&srv_det).is_empty(),
        "deterministic 4xx must still trigger RAII AbortMultipartUpload"
    );
}

/// `32.13`: `session_create_folder` must short-circuit via the `O(1)`
/// `get_visible_object_in_bucket` point lookup (no `O(N)` vector scan) when the folder marker
/// is already in the catalog — including when the caller passes a raw key with a leading `/`
/// (normalized inside the lookup) — and issue ZERO gateway requests in that case.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_session_create_folder_uses_o1_visible_lookup_and_normalizes_key() {
    use crate::api::client::session::S3nomiSession;
    use crate::session_core::QuotaTracker;

    let srv = MiniTransferServer::start(vec![]);
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "test-tenant".to_string(),
        bucket: "b1".to_string(),
        access_key: "AKIA_TEST".to_string(),
        secret_key: "SK_TEST".to_string(),
        passphrase: "TestPassphrase!2026".to_string(),
    });
    session.set_derived_key(TEST_KEY);

    {
        let mut inner = session.write_inner();
        let mut quota = QuotaTracker::new();
        inner.catalog.upsert_objects(
            "b1",
            vec![ObjectMetadata {
                key: "docs/projects/".to_string(),
                size_bytes: 0,
                last_modified_epoch_ms: 1,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 0,
            }],
            &mut quota,
        );
    }

    let reqs_before = srv.inner.recorded_requests().len();
    // Exact clean key already present -> false, no gateway traffic.
    assert!(
        !session_create_folder(&session, "docs/projects/", None).expect("duplicate folder check"),
        "existing folder marker must short-circuit to false"
    );
    // Raw user key with leading slash + missing trailing slash normalizes to the SAME indexed
    // key inside `get_visible_object_in_bucket` (`32.13`).
    assert!(
        !session_create_folder(&session, "/docs/projects", None).expect("normalized duplicate"),
        "leading-slash key must normalize into the O(1) index hit"
    );
    assert_eq!(
        srv.inner.recorded_requests().len(),
        reqs_before,
        "duplicate folder short-circuit must issue ZERO gateway requests"
    );

    // A genuinely new folder still creates the marker via the gateway and lands in the catalog.
    assert!(
        session_create_folder(&session, "newdir/", None).expect("create new folder"),
        "new folder marker must be created"
    );
    assert!(session
        .read_inner()
        .catalog
        .get_visible_object_in_bucket("b1", "newdir/")
        .is_some());
    // Second create of the now-cached marker short-circuits to false.
    assert!(
        !session_create_folder(&session, "newdir/", None).expect("second create"),
        "second create of a cached marker must return false"
    );
}
