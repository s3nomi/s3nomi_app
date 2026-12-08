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
            is_standalone: false,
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
            is_standalone: false,
        },
        ObjectMetadata {
            key: "overwritten.bin".to_string(),
            size_bytes: 250,
            last_modified_epoch_ms: 2,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
        },
        ObjectMetadata {
            key: "still_spooled.bin".to_string(),
            size_bytes: 300,
            last_modified_epoch_ms: 3,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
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
            is_standalone: false,
        },
        ObjectMetadata {
            key: "pending_spooled.bin".to_string(),
            size_bytes: 768,
            last_modified_epoch_ms: 2,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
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
            is_standalone: false,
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
                is_standalone: false,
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_datamap_sync_resets_batch_offset_to_zero_and_resolves_point_and_prefix_coordinates() {
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::ManifestEntry;
    use crate::test_support::mock_s3::{StoredMockObject, TestS3Server};

    // 1. `reconcile_manifest_datamap_entries` resets stale `batch_offset > 0` back to `0`
    let pending = vec![ObjectMetadata {
        key: "overwritten.bin".to_string(),
        size_bytes: 2_048,
        last_modified_epoch_ms: 100,
        data_map: "spooled".to_string(),
        batch_offset: 16_384,
        file_length: 512,
        is_standalone: false,
    }];
    let outcome = reconcile_manifest_datamap_entries(
        "b-coords",
        &pending,
        &HashMap::new(),
        vec![ManifestEntry {
            key: "overwritten.bin".to_string(),
            size: 2_048,
            etag: "\"etag-new\"".to_string(),
            datamap: "raw-hex-datamap".to_string(),
            batch_offset: 0,
            file_length: 0,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            standalone: false,
        }],
    );
    assert_eq!(outcome.updates.len(), 1);
    assert_eq!(outcome.updates[0].data_map, "autonomi://raw-hex-datamap");
    assert_eq!(outcome.updates[0].batch_offset, 0);
    assert_eq!(outcome.updates[0].file_length, 2_048);

    // 2. `collect_datamap_updates_via_head_bounded`, `resolve_coordinates_for_key_remote`,
    //    and `resolve_coordinates_for_prefix_remote` against `TestS3Server`
    let srv = TestS3Server::start();
    srv.with_store(|st| {
        st.buckets.insert("b-coords".to_string());
        st.manifest_page_size = Some(2);
        st.objects.insert(
            ("b-coords".to_string(), "overwritten.bin".to_string()),
            StoredMockObject {
                key: "overwritten.bin".to_string(),
                bytes: vec![0x33; 2_048],
                etag: "\"etag-head\"".to_string(),
                datamap: "autonomi://dm-head-standalone".to_string(),
                batch_offset: 0,
                file_length: 2_048,
                standalone: true,
                last_modified: "2026-12-01T00:00:00Z".to_string(),
                version_id: None,
                is_latest: Some(true),
            },
        );
        st.objects.insert(
            ("b-coords".to_string(), "sub/spooled.bin".to_string()),
            StoredMockObject {
                key: "sub/spooled.bin".to_string(),
                bytes: vec![0x44; 64],
                etag: "\"etag-spooled\"".to_string(),
                datamap: "spooled".to_string(),
                batch_offset: 0,
                file_length: 64,
                last_modified: "2026-12-01T00:00:00Z".to_string(),
                version_id: None,
                is_latest: Some(true),
                standalone: false,
            },
        );
        for idx in 0..4u64 {
            let k = format!("sub/committed_{idx}.bin");
            st.objects.insert(
                ("b-coords".to_string(), k.clone()),
                StoredMockObject {
                    key: k,
                    bytes: vec![0x55; 128],
                    etag: format!("\"etag-{idx}\""),
                    datamap: format!("dm-sub-{idx}"),
                    batch_offset: idx * 128,
                    file_length: 128,
                    last_modified: "2026-12-01T00:00:00Z".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    standalone: false,
                },
            );
        }
    });

    let client = S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into());
    let mut head_cursor = None;
    let (head_updates, head_uncommitted) = collect_datamap_updates_via_head_bounded(
        &client,
        "b-coords",
        &pending,
        &HashMap::new(),
        16,
        &mut head_cursor,
    );
    assert!(head_uncommitted.is_empty());
    assert_eq!(head_updates.len(), 1);
    assert_eq!(head_updates[0].batch_offset, 0);
    assert_eq!(head_updates[0].file_length, 2_048);

    // Single-key `HEAD` coordinate resolution
    let resolved_one = resolve_coordinates_for_key_remote(&client, "b-coords", "/overwritten.bin")
        .expect("HEAD committed key")
        .expect("must return Some(coords) for committed object");
    assert_eq!(resolved_one.key, "overwritten.bin");
    assert_eq!(resolved_one.data_map, "autonomi://dm-head-standalone");
    assert_eq!(resolved_one.batch_offset, 0);
    assert_eq!(resolved_one.file_length, 2_048);
    assert_eq!(resolved_one.etag, "etag-head");

    let spooled_one = resolve_coordinates_for_key_remote(&client, "b-coords", "sub/spooled.bin")
        .expect("HEAD spooled key");
    assert!(
        spooled_one.is_none(),
        "genuinely spooled object must return Ok(None)"
    );

    let missing_err = resolve_coordinates_for_key_remote(&client, "b-coords", "missing.bin")
        .expect_err("missing key must return NotFound");
    assert_eq!(missing_err.code, S3nomiErrorCode::NotFound);

    // Multi-page prefix coordinate hydration excludes `"spooled"` and resolves all 4 committed keys
    let sub_coords = resolve_coordinates_for_prefix_remote(&client, "b-coords", "sub/", None)
        .expect("prefix coordinate hydration");
    assert_eq!(sub_coords.len(), 4);
    assert!(!sub_coords.contains_key("sub/spooled.bin"));
    assert_eq!(
        sub_coords["sub/committed_3.bin"].data_map,
        "autonomi://dm-sub-3"
    );
    assert_eq!(sub_coords["sub/committed_3.bin"].batch_offset, 384);

    // 3. `HEAD` responses reporting `Content-Length: 0` (matching `wasm32` 0-body XHR `HEAD` and
    //    `S3MockEngine._handleHeadObject`) must NOT clobber `size_bytes` / `file_length` to `0`.
    let zero_cl_srv = TestS3Server::from_responses([
        crate::test_support::mock_s3::MockHttpResponse::status(200)
            .with_header("Content-Length", "0")
            .with_header("ETag", "\"etag-zero-cl\"")
            .with_header("x-amz-meta-datamap", "autonomi://dm-zero-cl")
            .with_header("x-amz-meta-batch-offset", "128")
            .with_header("x-amz-meta-file-length", "2048"),
        crate::test_support::mock_s3::MockHttpResponse::status(200)
            .with_header("Content-Length", "0")
            .with_header("ETag", "\"etag-no-fl\"")
            .with_header("x-amz-meta-datamap", "autonomi://dm-no-fl")
            .with_header("x-amz-meta-batch-offset", "0"),
    ]);
    let zero_cl_client = S3HttpClient::new(zero_cl_srv.endpoint(), "AK".into(), "SK".into());
    let zero_cl_coords =
        resolve_coordinates_for_key_remote(&zero_cl_client, "b-coords", "overwritten.bin")
            .expect("HEAD with Content-Length: 0")
            .expect("committed coordinates");
    assert_eq!(
        zero_cl_coords.size_bytes, 2_048,
        "Content-Length: 0 on HEAD must fall back to x-amz-meta-file-length"
    );
    assert_eq!(zero_cl_coords.file_length, 2_048);
    assert_eq!(zero_cl_coords.batch_offset, 128);

    let mut cursor_z = None;
    let (z_updates, _) = collect_datamap_updates_via_head_bounded(
        &zero_cl_client,
        "b-coords",
        &pending,
        &HashMap::new(),
        16,
        &mut cursor_z,
    );
    assert_eq!(z_updates.len(), 1);
    assert_eq!(
        z_updates[0].file_length, 2_048,
        "Content-Length: 0 without x-amz-meta-file-length must fall back to obj.size_bytes"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_manifest_archive_sealed_v3_multiframe_ndjson_json_roundtrip_and_security_guards() {
    use crate::crypto_v3::ENVELOPE_MAGIC_V3;
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::ManifestEntry;
    use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;

    let temp_dir = crate::test_support::TempTestDir::new("manifest_archive_34_1");
    let sealed_path = temp_dir.join("vault-recovery.s3nomi-manifest.v3");
    let ndjson_path = temp_dir.join("vault-recovery.ndjson");

    // 1. Native atomic `.part` export & import roundtrip (`SealedV3` + `PlainNdjson`)
    let sample_entries = vec![
        ManifestEntry {
            key: VAULT_CANARY_OBJECT_KEY.to_string(),
            size: 64,
            etag: "canary-etag".to_string(),
            datamap: "autonomi://dm-canary".to_string(),
            batch_offset: 0,
            file_length: 64,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            standalone: false,
        },
        ManifestEntry {
            key: "spooled-pending.bin".to_string(),
            size: 100,
            etag: "e-spool".to_string(),
            datamap: "spooled".to_string(),
            batch_offset: 0,
            file_length: 100,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            standalone: false,
        },
        ManifestEntry {
            key: "docs/secret_plan.pdf".to_string(),
            size: 4_096,
            etag: "\"abcdef0123456789\"".to_string(),
            datamap: "raw-dm-secret-plan".to_string(),
            batch_offset: 1_024,
            file_length: 4_096,
            created_at: "2026-12-01 15:30:00".to_string(),
            version_id: Some("v2".to_string()),
            is_latest: Some(true),
            standalone: false,
        },
        ManifestEntry {
            key: "docs/secret_plan.pdf".to_string(),
            size: 2_048,
            etag: "\"old-etag\"".to_string(),
            datamap: "raw-dm-old-version".to_string(),
            batch_offset: 0,
            file_length: 2_048,
            created_at: "2026-11-01T00:00:00Z".to_string(),
            version_id: Some("v1".to_string()),
            is_latest: Some(false),
            standalone: false,
        },
    ];

    let (_, sealed_summary) = export_manifest_entries_to_path(
        sample_entries.clone(),
        ManifestArchiveFormat::SealedV3,
        &sealed_path.to_string_lossy(),
        false,
        None,
        || Ok(TEST_KEY),
    )
    .expect("export sealed .s3nomi-manifest.v3");
    assert_eq!(sealed_summary.exported_entries, 1);
    assert_eq!(sealed_summary.skipped_uncommitted_entries, 1);
    assert_eq!(sealed_summary.format, ManifestArchiveFormat::SealedV3);

    // Verify encrypted on-disk file starts with `S3N\x03`, hides plaintext filenames, and has `0600` perms on Unix
    let sealed_disk_bytes = std::fs::read(&sealed_path).expect("read sealed archive");
    assert_eq!(&sealed_disk_bytes[..4], &ENVELOPE_MAGIC_V3);
    assert!(
        !String::from_utf8_lossy(&sealed_disk_bytes).contains("secret_plan.pdf"),
        "SealedV3 manifest must never leak plaintext object filenames on disk"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sealed_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "AtomicPartFile export must enforce 0600 permissions"
        );
    }

    // Importing sealed archive without key fails closed with MissingVaultKey
    let no_key_err =
        import_offline_manifest_from_path(&sealed_path.to_string_lossy(), None, None, None)
            .expect_err("sealed archive without master_key must fail");
    assert_eq!(no_key_err.code, S3nomiErrorCode::MissingVaultKey);

    // Wrong key & tampered tail byte fail closed with AeadDecryptionFailed
    let wrong_key_err = import_offline_manifest_from_path(
        &sealed_path.to_string_lossy(),
        Some([0x99u8; 32]),
        None,
        None,
    )
    .expect_err("wrong master_key must fail Poly1305");
    assert_eq!(wrong_key_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    let mut tampered_bytes = sealed_disk_bytes.clone();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0x01;
    let tamper_err =
        import_offline_manifest_from_bytes(&tampered_bytes, Some(TEST_KEY), None, None)
            .expect_err("tampered Poly1305 tag must fail closed");
    assert_eq!(tamper_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    // Valid import recovers exact canonicalized catalog + coordinates
    let imported_sealed = import_offline_manifest_from_path(
        &sealed_path.to_string_lossy(),
        Some(TEST_KEY),
        None,
        None,
    )
    .expect("import valid sealed manifest");
    assert_eq!(
        imported_sealed.archive_format,
        ManifestArchiveFormat::SealedV3
    );
    assert_eq!(imported_sealed.objects.len(), 1);
    assert_eq!(imported_sealed.objects[0].key, "docs/secret_plan.pdf");
    assert_eq!(
        imported_sealed.objects[0].data_map,
        "autonomi://raw-dm-secret-plan"
    );
    assert_eq!(imported_sealed.objects[0].batch_offset, 1_024);
    assert_eq!(imported_sealed.objects[0].file_length, 4_096);
    assert!(imported_sealed.objects[0].last_modified_epoch_ms > 0);
    assert_eq!(
        imported_sealed.coordinates_by_key["docs/secret_plan.pdf"].etag,
        "abcdef0123456789"
    );

    // Plain `.ndjson` export & import roundtrip
    let (_, ndjson_summary) = export_manifest_entries_to_path(
        sample_entries,
        ManifestArchiveFormat::PlainNdjson,
        &ndjson_path.to_string_lossy(),
        false,
        None,
        || panic!("PlainNdjson export must not invoke derive_key"),
    )
    .expect("export plain .ndjson");
    assert_eq!(ndjson_summary.exported_entries, 1);
    let imported_ndjson =
        import_offline_manifest_from_path(&ndjson_path.to_string_lossy(), None, None, None)
            .expect("import plain .ndjson");
    assert_eq!(
        imported_ndjson.archive_format,
        ManifestArchiveFormat::PlainNdjson
    );
    assert_eq!(imported_ndjson.objects, imported_sealed.objects);

    // 2. Multi-frame (> 8 MiB plaintext) `SealedV3` streaming roundtrip + truncation guard
    let large_datamap = format!("autonomi://{}", "a".repeat(2_048));
    let multiframe_count = 4_200usize; // ~9+ MiB serialized NDJSON (> 8 MiB single v3 STREAM chunk)
    let (multiframe_bytes, mf_summary) = export_manifest_entries_to_bytes(
        (0..multiframe_count).map(|i| ManifestEntry {
            key: format!("bulk/obj_{i:05}.bin"),
            size: 512,
            etag: format!("etag-{i:05}"),
            datamap: large_datamap.clone(),
            batch_offset: (i as u64) * 512,
            file_length: 512,
            created_at: String::new(),
            version_id: None,
            is_latest: Some(true),
            standalone: false,
        }),
        ManifestArchiveFormat::SealedV3,
        Some(TEST_KEY),
        None,
    )
    .expect("export > 8 MiB multi-frame SealedV3 manifest");
    assert_eq!(mf_summary.exported_entries, multiframe_count);
    assert!(
        multiframe_bytes.len() > crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN,
        "archive must span multiple 8 MiB STREAM frames"
    );

    // Truncating right after chunk 0 (`32B header + 8 MiB + 16B tag`) must fail anti-truncation
    // (`is_final == 0` at EOF), EVEN when `max_objects` is smaller than chunk 0's record count!
    let chunk0_only = &multiframe_bytes[..32 + crate::crypto_v3::STREAM_CHUNK_PLAIN_LEN + 16];
    let trunc_err = import_offline_manifest_from_bytes(chunk0_only, Some(TEST_KEY), Some(10), None)
        .expect_err(
            "truncated multi-frame SealedV3 archive must fail even when max_objects capped early",
        );
    assert_eq!(trunc_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    let imported_mf =
        import_offline_manifest_from_bytes(&multiframe_bytes, Some(TEST_KEY), None, None)
            .expect("import full multi-frame SealedV3 manifest");
    assert_eq!(imported_mf.objects.len(), multiframe_count);
    assert!(!imported_mf.ingest_capped);

    // Capped import sets `ingest_capped = true` while still authenticating all frames
    let capped_mf =
        import_offline_manifest_from_bytes(&multiframe_bytes, Some(TEST_KEY), Some(50), None)
            .expect("capped multi-frame import");
    assert_eq!(capped_mf.objects.len(), 50);
    assert!(capped_mf.ingest_capped);

    // 3. JSON array import, adversarial input rejections, and Unix symlink rejection
    let json_array_raw = br#"[
        {"key":"alpha.bin","size":10,"datamap":"dm-old","is_latest":false},
        {"key":"alpha.bin","size":20,"datamap":"dm-latest","batch_offset":64,"file_length":20,"is_latest":true},
        {"key":"spooled.bin","size":15,"datamap":""}
    ]"#;
    let imported_arr =
        import_offline_manifest_from_bytes(json_array_raw, None, None, None).expect("JSON array");
    assert_eq!(
        imported_arr.archive_format,
        ManifestArchiveFormat::PlainJsonArray
    );
    assert_eq!(imported_arr.objects.len(), 1);
    assert_eq!(imported_arr.objects[0].data_map, "autonomi://dm-latest");
    assert_eq!(imported_arr.skipped_uncommitted_count, 1);

    // Incomplete `curl ?format=ndjson` dump containing `s3nomi:stream-error` must fail closed
    let aborted_dump = concat!(
        r#"{"key":"ok.bin","size":10,"datamap":"dm-1"}"#,
        "\n",
        r#"{"type":"s3nomi:stream-error","status":500,"message":"db locked"}"#,
        "\n"
    );
    let dump_err = import_offline_manifest_from_bytes(aborted_dump.as_bytes(), None, None, None)
        .expect_err("incomplete NDJSON dump with stream-error must fail");
    assert_eq!(dump_err.code, S3nomiErrorCode::StreamInterrupted);

    // Negative coordinate integer & `u64::MAX` overflow & NUL key must fail closed
    assert!(import_offline_manifest_from_bytes(
        br#"{"key":"neg.bin","size":10,"datamap":"dm","batch_offset":-1}"#,
        None,
        None,
        None,
    )
    .is_err());
    let overflow_line = format!(
        r#"{{"key":"ovf.bin","size":10,"datamap":"dm","batch_offset":{},"file_length":10}}"#,
        u64::MAX - 2
    );
    assert!(
        import_offline_manifest_from_bytes(overflow_line.as_bytes(), None, None, None).is_err()
    );
    assert_eq!(
        import_offline_manifest_from_bytes(
            b"{\"key\":\"bad\\u0000key.bin\",\"size\":10,\"datamap\":\"dm\"}\n",
            None,
            None,
            None,
        )
        .expect_err("NUL key must fail")
        .code,
        S3nomiErrorCode::InvalidObjectKey
    );

    #[cfg(unix)]
    {
        let symlink_path = temp_dir.join("evil-link.ndjson");
        std::os::unix::fs::symlink(&ndjson_path, &symlink_path).expect("create symlink");
        let sym_import_err =
            import_offline_manifest_from_path(&symlink_path.to_string_lossy(), None, None, None)
                .expect_err("O_NOFOLLOW must reject symlink manifest on import");
        assert_eq!(sym_import_err.code, S3nomiErrorCode::FilesystemSecurity);

        let sym_export_err = export_manifest_entries_to_path(
            std::iter::empty(),
            ManifestArchiveFormat::SealedV3,
            &symlink_path.to_string_lossy(),
            true,
            None,
            || panic!("derive_key must NOT run when O_NOFOLLOW target validation fails"),
        )
        .expect_err("O_NOFOLLOW must reject symlink target on export");
        assert_eq!(sym_export_err.code, S3nomiErrorCode::FilesystemSecurity);
    }

    // 4. Non-overwrite pre-existing target file fails before invoking `derive_key`
    let non_overwrite_err = export_manifest_entries_to_path(
        std::iter::empty(),
        ManifestArchiveFormat::SealedV3,
        &sealed_path.to_string_lossy(),
        false,
        None,
        || panic!("derive_key must NOT run when target file already exists with overwrite=false"),
    )
    .expect_err("existing file with overwrite=false must fail pre-flight");
    assert_eq!(non_overwrite_err.code, S3nomiErrorCode::AlreadyExists);

    // 5. Concatenated unversioned NDJSON log: newer spooled overwrite evicts stale earlier committed coordinate
    let concat_ndjson = concat!(
        r#"{"key":"mutable.bin","size":50,"datamap":"dm-stale-v1","batch_offset":32,"file_length":50}"#,
        "\n",
        r#"{"key":"keep.bin","size":80,"datamap":"dm-keep","batch_offset":0,"file_length":80}"#,
        "\n",
        r#"{"key":"mutable.bin","size":90,"datamap":"spooled","batch_offset":0,"file_length":90}"#,
        "\n"
    );
    let imported_concat =
        import_offline_manifest_from_bytes(concat_ndjson.as_bytes(), None, None, None)
            .expect("import concatenated NDJSON");
    assert_eq!(imported_concat.objects.len(), 1);
    assert_eq!(imported_concat.objects[0].key, "keep.bin");
    assert!(!imported_concat
        .coordinates_by_key
        .contains_key("mutable.bin"));
    assert_eq!(imported_concat.skipped_uncommitted_count, 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_remote_and_catalog_manifest_export_streaming_page0_fallbacks_and_canary_guards() {
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::ManifestQueryOptions;
    use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;
    use crate::test_support::mock_s3::{
        HookAction, MockHttpResponse, StoredMockObject, TestS3Server,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let temp_dir = crate::test_support::TempTestDir::new("remote_manifest_export_34_1");

    // 1. `resolve_coordinates_for_key_remote` & `resolve_coordinates_for_prefix_remote` reject/exclude canary
    let srv = TestS3Server::start();
    srv.with_store(|st| {
        st.buckets.insert("b-remote".to_string());
        st.manifest_page_size = Some(2);
        st.objects.insert(
            ("b-remote".to_string(), VAULT_CANARY_OBJECT_KEY.to_string()),
            StoredMockObject {
                key: VAULT_CANARY_OBJECT_KEY.to_string(),
                bytes: vec![0xAA; 64],
                etag: "\"canary\"".to_string(),
                datamap: "autonomi://dm-canary".to_string(),
                batch_offset: 0,
                file_length: 64,
                last_modified: "2026-12-01T00:00:00Z".to_string(),
                version_id: None,
                is_latest: Some(true),
                standalone: false,
            },
        );
        st.objects.insert(
            ("b-remote".to_string(), "00_spooled.bin".to_string()),
            StoredMockObject {
                key: "00_spooled.bin".to_string(),
                bytes: vec![0xBB; 32],
                etag: "\"spool\"".to_string(),
                datamap: "spooled".to_string(),
                batch_offset: 0,
                file_length: 32,
                last_modified: "2026-12-01T00:00:00Z".to_string(),
                version_id: None,
                is_latest: Some(true),
                standalone: false,
            },
        );
        for i in 0..5usize {
            let key = format!("file_{i:02}.bin");
            st.objects.insert(
                ("b-remote".to_string(), key.clone()),
                StoredMockObject {
                    key,
                    bytes: vec![0xCC; 128 + i],
                    etag: format!("\"etag-{i}\""),
                    datamap: format!("autonomi://dm-remote-{i}"),
                    batch_offset: (i as u64) * 256,
                    file_length: (128 + i) as u64,
                    last_modified: "2026-12-01T00:00:00Z".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    standalone: false,
                },
            );
        }
    });

    let client = S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into());
    let canary_key_err =
        resolve_coordinates_for_key_remote(&client, "b-remote", VAULT_CANARY_OBJECT_KEY)
            .expect_err("canary key must be rejected by resolve_coordinates_for_key_remote");
    assert_eq!(canary_key_err.code, S3nomiErrorCode::InvalidObjectKey);

    let root_capped = resolve_coordinates_for_prefix_remote(&client, "b-remote", "", Some(2))
        .expect("root prefix coordinate resolution");
    assert_eq!(root_capped.len(), 2);
    assert!(!root_capped.contains_key(VAULT_CANARY_OBJECT_KEY));
    assert!(!root_capped.contains_key("00_spooled.bin"));

    // 2. Multi-page NDJSON remote export (`export_remote_bucket_manifest_to_path` & `to_writer`)
    let remote_sealed_path = temp_dir.join("remote.s3nomi-manifest.v3");
    let (_, remote_summary) = export_remote_bucket_manifest_to_path(
        &client,
        "b-remote",
        &ManifestQueryOptions::default(),
        ManifestArchiveFormat::SealedV3,
        &remote_sealed_path.to_string_lossy(),
        false,
        || Ok(TEST_KEY),
    )
    .expect("multi-page remote SealedV3 export");
    assert_eq!(remote_summary.exported_entries, 5);
    assert_eq!(remote_summary.skipped_uncommitted_entries, 1);
    let reimported = import_offline_manifest_from_path(
        &remote_sealed_path.to_string_lossy(),
        Some(TEST_KEY),
        None,
        None,
    )
    .expect("re-import remote SealedV3 export");
    assert_eq!(reimported.objects.len(), 5);
    assert_eq!(reimported.objects[4].key, "file_04.bin");
    assert_eq!(reimported.objects[4].batch_offset, 1_024);

    // 3. Page-0 HTTP `400 InvalidArgument` (without `"format"` in body) & HTTP `501` fall back to
    //    paginated JSON with zero corrupted bytes in `writer`.
    for reject_status in [400u16, 501u16] {
        let fb_srv = TestS3Server::with_hook(move |req, _store| {
            if req.method == "GET"
                && req.path == "/_s3nomi/manifest/b-fb"
                && req.query_param("format") == Some("ndjson")
            {
                return HookAction::Respond(if reject_status == 400 {
                    MockHttpResponse::s3_error(
                        400,
                        "InvalidArgument",
                        "Unsupported query parameter",
                    )
                } else {
                    MockHttpResponse::status(501)
                });
            }
            HookAction::Delegate
        });
        fb_srv.with_store(|st| {
            st.buckets.insert("b-fb".to_string());
            st.manifest_page_size = Some(2);
            for i in 0..3usize {
                let k = format!("fb_{i}.bin");
                st.objects.insert(
                    ("b-fb".to_string(), k.clone()),
                    StoredMockObject {
                        key: k,
                        bytes: vec![0x11; 64],
                        etag: format!("\"e-{i}\""),
                        datamap: format!("autonomi://dm-fb-{i}"),
                        batch_offset: 0,
                        file_length: 64,
                        last_modified: "2026-12-01T00:00:00Z".to_string(),
                        version_id: None,
                        is_latest: Some(true),
                        standalone: false,
                    },
                );
            }
        });
        let fb_client = S3HttpClient::new(fb_srv.endpoint(), "AK".into(), "SK".into());
        let mut out_bytes = Vec::new();
        let summary = export_remote_bucket_manifest_to_writer(
            &fb_client,
            "b-fb",
            &ManifestQueryOptions::default(),
            ManifestArchiveFormat::PlainNdjson,
            None,
            &mut out_bytes,
        )
        .unwrap_or_else(|e| panic!("status {reject_status} on Page 0 must fall back to JSON: {e}"));
        assert_eq!(summary.exported_entries, 3);
        let imported_fb = import_offline_manifest_from_bytes(&out_bytes, None, None, None)
            .expect("fallback output must be valid uncorrupted NDJSON");
        assert_eq!(imported_fb.objects.len(), 3);
    }

    // 4. Negative controls:
    //    (a) Page-0 malformed JSON body containing the word `"format"` must NOT trigger fallback.
    let bad_parse_calls = Arc::new(AtomicUsize::new(0));
    let bad_parse_calls_hook = Arc::clone(&bad_parse_calls);
    let bad_parse_srv = TestS3Server::with_hook(move |_req, _store| {
        bad_parse_calls_hook.fetch_add(1, Ordering::SeqCst);
        HookAction::Respond(
            MockHttpResponse::status(200)
                .with_header("Content-Type", "application/x-ndjson")
                .with_body("not-json-format-corrupt\n"),
        )
    });
    let bad_parse_client = S3HttpClient::new(bad_parse_srv.endpoint(), "AK".into(), "SK".into());
    let mut dummy_out = Vec::new();
    assert!(export_remote_bucket_manifest_to_writer(
        &bad_parse_client,
        "b-bad",
        &ManifestQueryOptions::default(),
        ManifestArchiveFormat::PlainNdjson,
        None,
        &mut dummy_out,
    )
    .is_err());
    assert_eq!(
        bad_parse_calls.load(Ordering::SeqCst),
        1,
        "JSON parse failure must fail closed immediately without fallback re-fetch"
    );

    //    (b) Page-1 (`cursor=sn1:1`) HTTP 400 after Page 0 succeeded must fail closed without fallback.
    let page1_400_srv = TestS3Server::with_hook(move |req, _store| {
        if req.query_param("format") == Some("ndjson") {
            if req.query_param("cursor").is_none() {
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_header("Content-Type", "application/x-ndjson")
                        .with_header("x-s3nomi-has-more", "true")
                        .with_header("x-s3nomi-next-cursor", "sn1:1")
                        .with_body("{\"key\":\"p0.bin\",\"size\":10,\"datamap\":\"dm-0\"}\n"),
                );
            }
            return HookAction::Respond(MockHttpResponse::s3_error(
                400,
                "InvalidArgument",
                "Cursor expired",
            ));
        }
        panic!("Page >= 1 failure must NEVER fall back to format_ndjson=false");
    });
    let page1_client = S3HttpClient::new(page1_400_srv.endpoint(), "AK".into(), "SK".into());
    dummy_out.clear();
    assert!(export_remote_bucket_manifest_to_writer(
        &page1_client,
        "b-p1",
        &ManifestQueryOptions::default(),
        ManifestArchiveFormat::PlainNdjson,
        None,
        &mut dummy_out,
    )
    .is_err());

    // 5. `export_catalog_objects_to_writer` & `export_catalog_objects_to_bytes` coverage
    let catalog_objs = vec![
        ObjectMetadata {
            key: VAULT_CANARY_OBJECT_KEY.to_string(),
            size_bytes: 64,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://dm-canary".to_string(),
            batch_offset: 0,
            file_length: 64,
            is_standalone: false,
        },
        ObjectMetadata {
            key: "pending.bin".to_string(),
            size_bytes: 50,
            last_modified_epoch_ms: 100,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 50,
            is_standalone: false,
        },
        ObjectMetadata {
            key: "ready/archive.tar".to_string(),
            size_bytes: 8_192,
            last_modified_epoch_ms: 1_700_000_000_000,
            data_map: "autonomi://dm-ready-tar".to_string(),
            batch_offset: 512,
            file_length: 8_192,
            is_standalone: false,
        },
    ];
    let (cat_sealed_bytes, cat_sealed_sum) = export_catalog_objects_to_bytes(
        &catalog_objs,
        ManifestArchiveFormat::SealedV3,
        Some(TEST_KEY),
        None,
    )
    .expect("export_catalog_objects_to_bytes SealedV3");
    assert_eq!(cat_sealed_sum.exported_entries, 1);
    assert_eq!(cat_sealed_sum.skipped_uncommitted_entries, 1);

    let mut cat_ndjson_buf = Vec::new();
    let cat_plain_sum = export_catalog_objects_to_writer(
        &catalog_objs,
        ManifestArchiveFormat::PlainNdjson,
        None,
        None,
        &mut cat_ndjson_buf,
    )
    .expect("export_catalog_objects_to_writer PlainNdjson");
    assert_eq!(cat_plain_sum.exported_entries, 1);
    assert_eq!(cat_plain_sum.skipped_uncommitted_entries, 1);

    let imported_cat =
        import_offline_manifest_from_bytes(&cat_sealed_bytes, Some(TEST_KEY), None, None)
            .expect("re-import catalog SealedV3 bytes");
    assert_eq!(imported_cat.objects.len(), 1);
    assert_eq!(imported_cat.objects[0].key, "ready/archive.tar");
    assert_eq!(imported_cat.objects[0].batch_offset, 512);
    assert_eq!(
        imported_cat.objects[0].last_modified_epoch_ms,
        1_700_000_000_000
    );
}
