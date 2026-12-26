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
    let mut vault = VaultAuthState::new(cfg);
    if with_passphrase {
        vault.set_derived_key([0x5Au8; 32]);
    }
    (vault, BucketCatalogStore::new(bucket.to_string()))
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
            s3n_bind: None,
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
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "overwritten.bin".to_string(),
            size_bytes: 250,
            last_modified_epoch_ms: 2,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "still_spooled.bin".to_string(),
            size_bytes: 300,
            last_modified_epoch_ms: 3,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
            s3n_bind: None,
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
    let mut hdr = [0u8; crate::crypto_v3::ENVELOPE_HEADER_LEN];
    hdr.copy_from_slice(&sealed[..crate::crypto_v3::ENVELOPE_HEADER_LEN]);
    let bind_hex = crate::crypto_v3::derive_object_path_bind_tag_hex(
        &TEST_KEY,
        "b1",
        "nested/report.txt",
        &hdr,
    );
    srv.inner
        .put_object("b1", "nested/report.txt", sealed.to_vec(), "spooled");
    srv.inner.with_store(|st| {
        if let Some(obj) = st
            .objects
            .get_mut(&("b1".to_string(), "nested/report.txt".to_string()))
        {
            obj.s3n_bind = Some(bind_hex);
        }
    });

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
        wire_key: "streamed.bin".to_string(),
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
    let download = StreamingDownloadCore::begin_http_range_strict_v3(
        dl_target.clone(),
        &dl_target.clean_key,
        "test-tenant",
        TEST_KEY,
        None,
        None,
    )
    .unwrap();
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
    let dl_trunc = StreamingDownloadCore::begin_http_range_strict_v3(
        dl_target.clone(),
        &dl_target.clean_key,
        "test-tenant",
        TEST_KEY,
        None,
        None,
    )
    .unwrap();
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
        wire_key: "aborted.bin".to_string(),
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
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "pending_spooled.bin".to_string(),
            size_bytes: 768,
            last_modified_epoch_ms: 2,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
            s3n_bind: None,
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
            s3n_bind: None,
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
            wire_key: "active-big.bin".to_string(),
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
            wire_key: "active-promoted.bin".to_string(),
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
        wire_key: "reconciled.bin".to_string(),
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
        wire_key: "unknown.bin".to_string(),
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
        wire_key: "rejected.bin".to_string(),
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
                s3n_bind: None,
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
        s3n_bind: None,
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
            s3n_bind: None,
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
                s3n_bind: None,
                user_metadata: std::collections::BTreeMap::new(),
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
                s3n_bind: None,
                user_metadata: std::collections::BTreeMap::new(),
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
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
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
            s3n_bind: None,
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
            s3n_bind: None,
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
            s3n_bind: None,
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
            s3n_bind: None,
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
            s3n_bind: None,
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
        {"key":"alpha.bin","size":10,"etag":"e1","datamap":"dm-old","is_latest":false},
        {"key":"alpha.bin","size":20,"etag":"e2","datamap":"dm-latest","batch_offset":64,"file_length":20,"is_latest":true},
        {"key":"spooled.bin","size":15,"etag":"e3","datamap":""}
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
        r#"{"key":"ok.bin","size":10,"etag":"e1","datamap":"dm-1"}"#,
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
    for (label, bad_size_json) in [
        (
            "null",
            r#"{"key":"nullsize.bin","size":null,"etag":"e1","datamap":"dm"}"#.to_string(),
        ),
        (
            "empty",
            r#"{"key":"emptysize.bin","size":"","etag":"e1","datamap":"dm"}"#.to_string(),
        ),
        (
            "whitespace",
            r#"{"key":"wssize.bin","size":"   ","etag":"e1","datamap":"dm"}"#.to_string(),
        ),
        (
            "negative",
            r#"{"key":"negsize.bin","size":-1,"etag":"e1","datamap":"dm"}"#.to_string(),
        ),
        (
            "leading-plus",
            r#"{"key":"plussize.bin","size":"+5","etag":"e1","datamap":"dm"}"#.to_string(),
        ),
        (
            "float",
            r#"{"key":"floatsize.bin","size":1.5,"etag":"e1","datamap":"dm"}"#.to_string(),
        ),
        (
            "bool",
            r#"{"key":"boolsize.bin","size":true,"etag":"e1","datamap":"dm"}"#.to_string(),
        ),
    ] {
        assert!(
            import_offline_manifest_from_bytes(bad_size_json.as_bytes(), None, None, None).is_err(),
            "offline manifest import must reject size={label}"
        );
    }
    let max_size_line = format!(
        r#"{{"key":"maxsize.bin","size":{},"etag":"e1","datamap":"dm"}}"#,
        u64::MAX
    );
    let max_imported =
        import_offline_manifest_from_bytes(max_size_line.as_bytes(), None, None, None)
            .expect("offline manifest import must accept size=u64::MAX");
    assert_eq!(max_imported.objects[0].size_bytes, u64::MAX);
    assert_eq!(
        import_offline_manifest_from_bytes(
            b"{\"key\":\"bad\\u0000key.bin\",\"size\":10,\"etag\":\"e1\",\"datamap\":\"dm\"}\n",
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
        r#"{"key":"mutable.bin","size":50,"etag":"e1","datamap":"dm-stale-v1","batch_offset":32,"file_length":50}"#,
        "\n",
        r#"{"key":"keep.bin","size":80,"etag":"e2","datamap":"dm-keep","batch_offset":0,"file_length":80}"#,
        "\n",
        r#"{"key":"mutable.bin","size":90,"etag":"e3","datamap":"spooled","batch_offset":0,"file_length":90}"#,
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
                s3n_bind: None,
                user_metadata: std::collections::BTreeMap::new(),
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
                s3n_bind: None,
                user_metadata: std::collections::BTreeMap::new(),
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
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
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

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&remote_sealed_path, std::fs::Permissions::from_mode(0o644))
            .expect("weaken manifest permissions to 0644");
        let _ = export_remote_bucket_manifest_to_path(
            &client,
            "b-remote",
            &ManifestQueryOptions::default(),
            ManifestArchiveFormat::SealedV3,
            &remote_sealed_path.to_string_lossy(),
            true,
            || Ok(TEST_KEY),
        )
        .expect("overwrite remote SealedV3 export");
        let mode = std::fs::symlink_metadata(&remote_sealed_path)
            .expect("stat overwritten manifest")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "overwriting an existing .s3nomi-manifest.v3 must re-tighten permissions to 0600"
        );
    }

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
                        s3n_bind: None,
                        user_metadata: std::collections::BTreeMap::new(),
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
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "pending.bin".to_string(),
            size_bytes: 50,
            last_modified_epoch_ms: 100,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 50,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "ready/archive.tar".to_string(),
            size_bytes: 8_192,
            last_modified_epoch_ms: 1_700_000_000_000,
            data_map: "autonomi://dm-ready-tar".to_string(),
            batch_offset: 512,
            file_length: 8_192,
            is_standalone: false,
            s3n_bind: None,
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

#[cfg(not(target_arch = "wasm32"))]
mod s3n_bind_verify_on_commit_and_vault_epoch_tests {
    use super::*;
    use crate::api::client::config::ConnectionConfig;
    use crate::api::client::metrics::ObjectMetadata;
    use crate::api::client::session::S3nomiSession;
    use crate::crypto_v3::{
        build_vault_canary_v3, build_vault_epoch_v3, open_vault_epoch_v3, VaultEpochDocumentV1,
        STREAM_CHUNK_PLAIN_LEN,
    };
    use crate::errors::{S3nomiError, S3nomiErrorCode};
    use crate::oob_read::ChunkFetcher;
    use crate::s3_client::{ManifestEntry, S3HttpClient};
    use crate::s3_utils::{
        explicit_privacy_proxy_read_global, set_privacy_proxy_read_global, VAULT_CANARY_OBJECT_KEY,
        VAULT_EPOCH_OBJECT_KEY,
    };
    use crate::session_core::QuotaTracker;
    use crate::test_support::mock_s3::{
        HookAction, MockHttpResponse, StoredMockObject, TestS3Server,
    };
    use crate::transfer_engine::datamap_sync::session_update_pending_datamaps;
    use crate::transfer_engine::folder_ops::{
        collect_folder_keys_for_remote_delete, delete_remote_objects_batch,
    };
    use crate::transfer_engine::manifest_archive::{
        export_manifest_entries_to_path, import_offline_manifest_from_bytes,
        import_offline_manifest_from_path, ManifestArchiveFormat,
    };
    use crate::transfer_engine::oob_router::{
        resolve_read_route_for_session, ObjectReadRoutePlan, TestOobFetcherGuard,
        WebOobStreamProcessorCore,
    };
    use crate::transfer_engine::vault_epoch::{
        advance_bucket_vault_epoch_once, clear_bucket_vault_epoch_state,
        current_vault_epoch_client_instance_id, export_persisted_vault_epoch_state_json,
        latest_commit_verification_disposition, persisted_bucket_vault_epoch_clock,
        record_object_s3n_bind, set_persisted_vault_epoch_state_json,
        set_vault_epoch_client_instance_id_for_tests, verify_bucket_vault_epoch_not_regressed,
        verify_committed_datamap_spot_check, VaultCommitDisposition,
    };
    use ant_core::data::XorName;
    use bytes::Bytes;
    use std::collections::{BTreeMap, HashMap};
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use zeroize::Zeroizing;

    struct ScopedTempDir(PathBuf);

    impl ScopedTempDir {
        fn new(label: &str) -> Self {
            let mut rnd = [0u8; 8];
            getrandom::getrandom(&mut rnd).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "s3nomi_38_1_{label}_{}_{:016x}",
                std::process::id(),
                u64::from_le_bytes(rnd)
            ));
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScopedTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct ClientInstanceTestGuard;

    impl Drop for ClientInstanceTestGuard {
        fn drop(&mut self) {
            set_vault_epoch_client_instance_id_for_tests(None);
        }
    }

    struct PrivacyProxyTestGuard {
        _lock: std::sync::RwLockWriteGuard<'static, ()>,
        prev: bool,
    }

    impl PrivacyProxyTestGuard {
        fn enable() -> Self {
            let lock = crate::s3_utils::privacy_proxy_test_write_lock();
            let prev = explicit_privacy_proxy_read_global();
            set_privacy_proxy_read_global(true);
            Self { _lock: lock, prev }
        }
    }

    impl Drop for PrivacyProxyTestGuard {
        fn drop(&mut self) {
            set_privacy_proxy_read_global(self.prev);
        }
    }

    struct SpotTestChunkFetcher {
        chunks: Mutex<HashMap<XorName, Bytes>>,
        calls: AtomicUsize,
        corrupt_chunks: AtomicBool,
        forced_error: Mutex<Option<S3nomiError>>,
    }

    impl SpotTestChunkFetcher {
        fn new() -> Self {
            Self {
                chunks: Mutex::new(HashMap::new()),
                calls: AtomicUsize::new(0),
                corrupt_chunks: AtomicBool::new(false),
                forced_error: Mutex::new(None),
            }
        }

        fn store_padded_wire(&self, wire: &[u8]) -> (String, u64) {
            let prefix_pad = 128usize;
            let mut container = vec![0xA5u8; prefix_pad + wire.len() + 4096];
            container[prefix_pad..prefix_pad + wire.len()].copy_from_slice(wire);
            let (dm, enc_chunks) =
                self_encryption::encrypt(Bytes::from(container)).expect("self_encryption");
            {
                let mut map = self.chunks.lock().unwrap();
                for c in enc_chunks {
                    let addr = self_encryption::hash::content_hash(&c.content).0;
                    map.insert(addr, c.content);
                }
            }
            let uri = format!(
                "autonomi://{}",
                serde_json::to_string(&dm).expect("serialize datamap")
            );
            (uri, prefix_pad as u64)
        }
    }

    impl ChunkFetcher for SpotTestChunkFetcher {
        fn fetch_chunk<'a>(
            &'a self,
            addr: XorName,
        ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if let Some(err) = self.forced_error.lock().unwrap().clone() {
                    return Err(err);
                }
                let maybe = self.chunks.lock().unwrap().get(&addr).cloned();
                if let Some(mut raw) = maybe {
                    if self.corrupt_chunks.load(Ordering::Acquire) && !raw.is_empty() {
                        let mut v = raw.to_vec();
                        v[0] ^= 0xFF;
                        raw = Bytes::from(v);
                    }
                    return Ok(Some(raw));
                }
                Ok(None)
            })
        }
    }

    fn make_session(endpoint: &str, tenant: &str, bucket: &str, passphrase: &str) -> S3nomiSession {
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.to_string(),
            tenant: tenant.to_string(),
            bucket: bucket.to_string(),
            access_key: "AKIA_TEST".to_string(),
            secret_key: "SK_TEST".to_string(),
            passphrase: passphrase.to_string(),
        });
        session.set_derived_key(TEST_KEY);
        session.set_object_path_encryption_mode(
            crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
        );
        session
    }

    #[test]
    fn test_s3n_bind_roundtrip_single_multipart_streaming_manifest_and_swap_rejection() {
        let srv = TestS3Server::start_permissive();
        let tenant = "tenant-bind";
        let bucket = "b-bind";
        let legacy_bucket = "b-legacy";
        let _endpoint_cleanup = srv.endpoint();

        let canary_bytes =
            build_vault_canary_v3(TEST_KEY, bucket, tenant).expect("build_vault_canary_v3");
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
            st.buckets.insert(legacy_bucket.to_string());
            st.objects.insert(
                (bucket.to_string(), VAULT_CANARY_OBJECT_KEY.to_string()),
                StoredMockObject::new(
                    VAULT_CANARY_OBJECT_KEY,
                    canary_bytes.to_vec(),
                    "autonomi://canary-bind",
                ),
            );
        });

        let session = make_session(&srv.endpoint(), tenant, bucket, "BindPass!2026");
        session.write_inner().vault_auth.enable_vault_canary_guard();

        // 1. Single-part uploads send `x-amz-meta-s3n-bind`.
        let alpha_plain = b"alpha bind protected payload 2026".to_vec();
        let meta_alpha = session
            .upload_object_mode("alpha.bin".to_string(), alpha_plain.clone(), false)
            .expect("upload alpha.bin");
        assert!(
            persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket) >= 1,
            "connected coordinator upload must initialize .s3nomi-vault-epoch.v3 >= 1"
        );
        let bind_alpha = meta_alpha
            .s3n_bind
            .clone()
            .expect("alpha upload must return 64-hex s3n_bind");
        assert_eq!(bind_alpha.len(), 64);

        let beta_plain = b"beta distinct ciphertext payload 9999".to_vec();
        let meta_beta = session
            .upload_object_mode("beta.bin".to_string(), beta_plain.clone(), false)
            .expect("upload beta.bin");
        let bind_beta = meta_beta
            .s3n_bind
            .clone()
            .expect("beta upload must return 64-hex s3n_bind");
        assert_ne!(bind_alpha, bind_beta);

        assert!(srv.recorded_requests().iter().any(|r| {
            r.method == "PUT"
                && r.path == format!("/{bucket}/alpha.bin")
                && r.header("x-amz-meta-s3n-bind") == Some(bind_alpha.as_str())
        }));

        // 2. Multipart `upload_file_from_path` sends `x-amz-meta-s3n-bind` upfront on `CreateMultipartUpload`.
        let tmp = ScopedTempDir::new("s3n_bind");
        let multi_plain: Vec<u8> = (0..(STREAM_CHUNK_PLAIN_LEN + 2048))
            .map(|i| ((i.wrapping_mul(17) ^ 0x3D) & 0xFF) as u8)
            .collect();
        let multi_src = tmp.path().join("multi_src.bin");
        std::fs::write(&multi_src, &multi_plain).unwrap();
        let meta_multi = session
            .upload_file_from_path_mode(
                "multi_file.bin".to_string(),
                multi_src.to_string_lossy().into_owned(),
                false,
            )
            .expect("multipart upload_file_from_path_mode");
        let bind_multi = meta_multi
            .s3n_bind
            .clone()
            .expect("multipart upload must yield s3n_bind");
        assert_eq!(bind_multi.len(), 64);
        assert!(srv.recorded_requests().iter().any(|r| {
            r.method == "POST"
                && r.path == format!("/{bucket}/multi_file.bin")
                && r.has_query_flag("uploads")
                && r.header("x-amz-meta-s3n-bind") == Some(bind_multi.as_str())
        }));
        assert_eq!(
            session
                .download_object_to_payload("multi_file.bin".to_string())
                .expect("roundtrip multipart file")
                .into_bytes(),
            multi_plain
        );

        // 3. `StreamingUploadCore`: known-size multipart, unknown-size single-part, and lazy promotion.
        let s_part_a = vec![0x41u8; STREAM_CHUNK_PLAIN_LEN];
        let s_part_b = b"stream_mp trailing bytes".to_vec();
        let up_mp = session
            .begin_streaming_upload(
                "stream_mp.bin".to_string(),
                (s_part_a.len() + s_part_b.len()) as u64,
                false,
                None,
            )
            .expect("begin eager multipart stream");
        assert!(session
            .upload_streaming_chunk(&up_mp, s_part_a.clone(), false)
            .unwrap()
            .is_none());
        let stream_mp_meta = session
            .upload_streaming_chunk(&up_mp, s_part_b.clone(), true)
            .unwrap()
            .expect("final streaming chunk returns metadata");
        let stream_mp_bind = stream_mp_meta.s3n_bind.clone().expect("stream_mp bind");
        assert!(srv.recorded_requests().iter().any(|r| {
            r.method == "POST"
                && r.path == format!("/{bucket}/stream_mp.bin")
                && r.has_query_flag("uploads")
                && r.header("x-amz-meta-s3n-bind") == Some(stream_mp_bind.as_str())
        }));

        let up_sp = session
            .begin_streaming_upload("stream_sp.bin".to_string(), 0, false, None)
            .expect("begin lazy single-part stream");
        let stream_sp_meta = session
            .upload_streaming_chunk(&up_sp, b"tiny lazy sp".to_vec(), true)
            .unwrap()
            .expect("single-part lazy final metadata");
        let stream_sp_bind = stream_sp_meta.s3n_bind.clone().expect("stream_sp bind");
        assert!(srv.recorded_requests().iter().any(|r| {
            r.method == "PUT"
                && r.path == format!("/{bucket}/stream_sp.bin")
                && r.header("x-amz-meta-s3n-bind") == Some(stream_sp_bind.as_str())
        }));

        let up_lazy_mp = session
            .begin_streaming_upload("stream_lazy_mp.bin".to_string(), 0, false, None)
            .expect("begin lazy promoted multipart stream");
        assert!(session
            .upload_streaming_chunk(&up_lazy_mp, s_part_a.clone(), false)
            .unwrap()
            .is_none());
        let lazy_mp_meta = session
            .upload_streaming_chunk(&up_lazy_mp, s_part_b.clone(), true)
            .unwrap()
            .expect("lazy promoted multipart final metadata");
        let lazy_mp_bind = lazy_mp_meta.s3n_bind.clone().expect("lazy_mp bind");
        assert!(srv.recorded_requests().iter().any(|r| {
            r.method == "POST"
                && r.path == format!("/{bucket}/stream_lazy_mp.bin")
                && r.has_query_flag("uploads")
                && r.header("x-amz-meta-s3n-bind") == Some(lazy_mp_bind.as_str())
        }));

        // 4. `.s3nomi-manifest.v3` and `.ndjson` export/import round-trip preserves `s3n_bind`.
        let entries = vec![ManifestEntry {
            key: "alpha.bin".to_string(),
            size: alpha_plain.len() as u64,
            etag: "etag-alpha".to_string(),
            datamap: "autonomi://alpha-dm".to_string(),
            batch_offset: 0,
            file_length: meta_alpha.file_length,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            standalone: false,
            s3n_bind: Some(bind_alpha.clone()),
        }];
        let sealed_manifest = tmp.path().join("export.s3nomi-manifest.v3");
        let ndjson_manifest = tmp.path().join("export.ndjson");
        export_manifest_entries_to_path(
            entries.clone(),
            ManifestArchiveFormat::SealedV3,
            &sealed_manifest.to_string_lossy(),
            true,
            None,
            || Ok(TEST_KEY),
        )
        .expect("export sealed manifest");
        export_manifest_entries_to_path(
            entries,
            ManifestArchiveFormat::PlainNdjson,
            &ndjson_manifest.to_string_lossy(),
            true,
            None,
            || Ok(TEST_KEY),
        )
        .expect("export ndjson manifest");
        let imp_sealed = import_offline_manifest_from_path(
            &sealed_manifest.to_string_lossy(),
            Some(TEST_KEY),
            None,
            None,
        )
        .expect("import sealed manifest");
        assert_eq!(
            imp_sealed.objects[0].s3n_bind.as_deref(),
            Some(bind_alpha.as_str())
        );
        let imp_ndjson = import_offline_manifest_from_path(
            &ndjson_manifest.to_string_lossy(),
            Some(TEST_KEY),
            None,
            None,
        )
        .expect("import ndjson manifest");
        assert_eq!(
            imp_ndjson.objects[0].s3n_bind.as_deref(),
            Some(bind_alpha.as_str())
        );

        // 5. Server ciphertext swap (`beta.bin` ciphertext served under `alpha.bin`) fails closed
        //    with `ServerObjectSwapDetected` across ALL read paths before AtomicPartFile commit!
        let (alpha_orig_wire, beta_orig_wire) = srv.with_store(|st| {
            let a = st
                .objects
                .get(&(bucket.to_string(), "alpha.bin".to_string()))
                .unwrap()
                .bytes
                .clone();
            let b = st
                .objects
                .get(&(bucket.to_string(), "beta.bin".to_string()))
                .unwrap()
                .bytes
                .clone();
            st.objects
                .get_mut(&(bucket.to_string(), "alpha.bin".to_string()))
                .unwrap()
                .bytes = b.clone();
            (a, b)
        });

        let swap_out = tmp.path().join("swapped_alpha.bin");
        let path_err = session
            .download_object_to_path(
                "alpha.bin".to_string(),
                swap_out.to_string_lossy().into_owned(),
                true,
            )
            .expect_err("download_object_to_path must reject swapped ciphertext");
        assert_eq!(path_err.code, S3nomiErrorCode::ServerObjectSwapDetected);
        assert!(
            !swap_out.exists(),
            "swapped target file must NOT be committed"
        );
        assert_eq!(
            std::fs::read_dir(tmp.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().contains(".part"))
                .count(),
            0,
            "AtomicPartFile .part temp file must be cleaned up on swap rejection"
        );

        let dl_dir = tmp.path().join("downloads");
        std::fs::create_dir_all(&dl_dir).unwrap();
        session
            .set_downloads_dir_override(Some(dl_dir.to_string_lossy().into_owned()))
            .expect("set downloads dir override");

        let dl_folder_err = session
            .download_object_to_downloads_folder("alpha.bin".to_string())
            .expect_err("download_object_to_downloads_folder must reject swap");
        assert_eq!(
            dl_folder_err.code,
            S3nomiErrorCode::ServerObjectSwapDetected
        );

        let payload_err = session
            .download_object_to_payload("alpha.bin".to_string())
            .expect_err("download_object_to_payload must reject swap");
        assert_eq!(payload_err.code, S3nomiErrorCode::ServerObjectSwapDetected);

        let stream_err =
            match session.begin_streaming_download_mode("alpha.bin".to_string(), None, false) {
                Ok(dl_stream) => session
                    .read_next_streaming_download_chunk(&dl_stream)
                    .expect_err("StreamingDownloadCore must reject swap"),
                Err(e) => e,
            };
        assert_eq!(stream_err.code, S3nomiErrorCode::ServerObjectSwapDetected);

        let web_proc = WebOobStreamProcessorCore::begin_for_session(
            &session,
            "alpha.bin",
            None,
            beta_orig_wire.len() as u64,
            false,
            None,
        )
        .expect("begin web oob stream processor");
        let web_err = web_proc
            .push_wire_chunk(beta_orig_wire.clone())
            .expect_err("WebOobStreamProcessorCore must reject swap");
        assert_eq!(web_err.code, S3nomiErrorCode::ServerObjectSwapDetected);

        // 6. Stripped `x-amz-meta-s3n-bind` (`None`) on `vault_epoch >= 1` fails closed even if
        //    ciphertext bytes are valid for `alpha.bin`!
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), "alpha.bin".to_string()))
                .unwrap();
            obj.bytes = alpha_orig_wire.clone();
            obj.s3n_bind = None;
        });
        record_object_s3n_bind(&srv.endpoint(), tenant, bucket, "alpha.bin", None);
        let fresh_session = make_session(&srv.endpoint(), tenant, bucket, "BindPass!2026");
        fresh_session.write_inner().catalog.upsert_objects(
            bucket,
            vec![ObjectMetadata {
                key: "alpha.bin".to_string(),
                size_bytes: alpha_orig_wire.len() as u64,
                last_modified_epoch_ms: 0,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: alpha_orig_wire.len() as u64,
                is_standalone: false,
                s3n_bind: None,
            }],
            &mut QuotaTracker::new(),
        );
        let stripped_err = fresh_session
            .download_object_to_payload("alpha.bin".to_string())
            .expect_err("stripped s3n_bind in epoch >= 1 bucket must fail closed");
        assert_eq!(stripped_err.code, S3nomiErrorCode::ServerObjectSwapDetected);

        // 7. Greenfield strict `s3n_bind`: even when `local_clock == 0`, stripped
        //    `x-amz-meta-s3n-bind` (`None`) fails closed with `ServerObjectSwapDetected`.
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, legacy_bucket);
        assert_eq!(
            persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, legacy_bucket),
            0
        );
        let legacy_plain = b"device-b strict s3n-bind payload";
        let legacy_wire = seal_raw_object_bytes(Zeroizing::new(legacy_plain.to_vec()), TEST_KEY)
            .expect("seal legacy payload");
        srv.with_store(|st| {
            st.objects.insert(
                (legacy_bucket.to_string(), "legacy.bin".to_string()),
                StoredMockObject::new("legacy.bin", legacy_wire.to_vec(), "spooled"),
            );
        });
        session.write_inner().catalog.upsert_objects(
            legacy_bucket,
            vec![ObjectMetadata {
                key: "legacy.bin".to_string(),
                size_bytes: legacy_wire.len() as u64,
                last_modified_epoch_ms: 0,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: legacy_wire.len() as u64,
                is_standalone: false,
                s3n_bind: None,
            }],
            &mut QuotaTracker::new(),
        );
        let epoch0_stripped_err = session
            .download_object_to_payload_in_bucket(
                "legacy.bin".to_string(),
                Some(legacy_bucket.to_string()),
            )
            .expect_err("stripped s3n_bind at local_clock == 0 must fail closed");
        assert_eq!(
            epoch0_stripped_err.code,
            S3nomiErrorCode::ServerObjectSwapDetected
        );

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, legacy_bucket);
    }

    #[test]
    fn test_verify_on_commit_p2p_fake_hermetic_and_privacy_proxy_routing() {
        let srv = TestS3Server::start_permissive();
        let tenant = "tenant-voc";
        let bucket = "b-voc";
        let plain = b"verify-on-commit genuine payload 2026";
        let wire =
            seal_raw_object_bytes(Zeroizing::new(plain.to_vec()), TEST_KEY).expect("seal payload");

        let fetcher = Arc::new(SpotTestChunkFetcher::new());
        let (dm_uri, batch_offset) = fetcher.store_padded_wire(&wire);

        // 1. Spooled datamap short-circuits cleanly (`0` network I/O).
        assert_eq!(
            verify_committed_datamap_spot_check(
                &srv.endpoint(),
                &[],
                "spooled",
                0,
                wire.len() as u64,
                None,
            )
            .unwrap(),
            VaultCommitDisposition::SpooledPendingCommit
        );

        // 2. Hermetic loopback without `TestOobFetcherGuard` or `--devnet` degrades cleanly.
        assert_eq!(
            verify_committed_datamap_spot_check(
                &srv.endpoint(),
                &[],
                &dm_uri,
                batch_offset,
                wire.len() as u64,
                None,
            )
            .unwrap(),
            VaultCommitDisposition::CommittedUnverifiedNoUdp
        );

        // Seed TestS3Server & session for sync and privacy proxy route checks BEFORE flipping global proxy.
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
            let mut obj = StoredMockObject::new("synced.bin", wire.to_vec(), dm_uri.clone());
            obj.batch_offset = batch_offset;
            obj.file_length = wire.len() as u64;
            st.objects
                .insert((bucket.to_string(), "synced.bin".to_string()), obj);
        });
        let session = make_session(&srv.endpoint(), tenant, bucket, "VocPass!2026");
        session.write_inner().catalog.upsert_objects(
            bucket,
            vec![ObjectMetadata {
                key: "synced.bin".to_string(),
                size_bytes: wire.len() as u64,
                last_modified_epoch_ms: 0,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: wire.len() as u64,
                is_standalone: false,
                s3n_bind: None,
            }],
            &mut QuotaTracker::new(),
        );
        let recovery_session = S3nomiSession::new(ConnectionConfig::default_config());
        let offline_ndjson = format!(
            "{{\"key\":\"offline.bin\",\"size\":{},\"etag\":\"e-off\",\"datamap\":{},\"batch_offset\":{},\"file_length\":{}}}\n",
            wire.len(),
            serde_json::to_string(&dm_uri).unwrap(),
            batch_offset,
            wire.len()
        );
        recovery_session
            .mount_offline_manifest_recovery_from_bytes(
                offline_ndjson.into_bytes(),
                "rec-b".to_string(),
                tenant.to_string(),
                "VocPass!2026".to_string(),
                false,
            )
            .expect("mount offline recovery");

        // 3. With `TestOobFetcherGuard` active: spot-check fetches 1 chunk and detects fakes/corruption.
        {
            let _pp_read = crate::s3_utils::privacy_proxy_test_read_lock();
            let _oob_guard = TestOobFetcherGuard::install(fetcher.clone());

            fetcher.calls.store(0, Ordering::SeqCst);
            assert_eq!(
                verify_committed_datamap_spot_check(
                    &srv.endpoint(),
                    &[],
                    &dm_uri,
                    batch_offset,
                    wire.len() as u64,
                    None,
                )
                .unwrap(),
                VaultCommitDisposition::VerifiedViaOutOfBandP2p
            );
            assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);

            let fake_err = verify_committed_datamap_spot_check(
                &srv.endpoint(),
                &[],
                "autonomi://{\"fake\":true}",
                0,
                128,
                None,
            )
            .unwrap_err();
            assert_eq!(fake_err.code, S3nomiErrorCode::ServerFakeCommitDetected);

            let oob_range_err = verify_committed_datamap_spot_check(
                &srv.endpoint(),
                &[],
                &dm_uri,
                batch_offset,
                99_999_999,
                None,
            )
            .unwrap_err();
            assert_eq!(
                oob_range_err.code,
                S3nomiErrorCode::ServerFakeCommitDetected
            );

            fetcher.corrupt_chunks.store(true, Ordering::Release);
            let corrupt_err = verify_committed_datamap_spot_check(
                &srv.endpoint(),
                &[],
                &dm_uri,
                batch_offset,
                wire.len() as u64,
                None,
            )
            .unwrap_err();
            assert_eq!(corrupt_err.code, S3nomiErrorCode::ServerFakeCommitDetected);
            fetcher.corrupt_chunks.store(false, Ordering::Release);

            *fetcher.forced_error.lock().unwrap() =
                Some(S3nomiError::out_of_band_udp_blocked("udp filtered"));
            assert_eq!(
                verify_committed_datamap_spot_check(
                    &srv.endpoint(),
                    &[],
                    &dm_uri,
                    batch_offset,
                    wire.len() as u64,
                    None,
                )
                .unwrap(),
                VaultCommitDisposition::CommittedUnverifiedNoUdp
            );
            *fetcher.forced_error.lock().unwrap() = None;

            // `datamap_sync::session_update_pending_datamaps` spot-checks newly committed entries.
            assert_eq!(session_update_pending_datamaps(&session, None).unwrap(), 1);
            assert_eq!(
                latest_commit_verification_disposition(
                    &srv.endpoint(),
                    tenant,
                    bucket,
                    "synced.bin",
                ),
                Some(VaultCommitDisposition::VerifiedViaOutOfBandP2p)
            );

            // Newly synced committed object with corrupt chunk causes datamap_sync to fail closed.
            srv.with_store(|st| {
                let mut obj =
                    StoredMockObject::new("synced_fake.bin", wire.to_vec(), dm_uri.clone());
                obj.batch_offset = batch_offset;
                obj.file_length = wire.len() as u64;
                st.objects
                    .insert((bucket.to_string(), "synced_fake.bin".to_string()), obj);
            });
            session.write_inner().catalog.upsert_objects(
                bucket,
                vec![ObjectMetadata {
                    key: "synced_fake.bin".to_string(),
                    size_bytes: wire.len() as u64,
                    last_modified_epoch_ms: 0,
                    data_map: "spooled".to_string(),
                    batch_offset: 0,
                    file_length: wire.len() as u64,
                    is_standalone: false,
                    s3n_bind: None,
                }],
                &mut QuotaTracker::new(),
            );
            fetcher.corrupt_chunks.store(true, Ordering::Release);
            let sync_fake_err = session_update_pending_datamaps(&session, None).unwrap_err();
            assert_eq!(
                sync_fake_err.code,
                S3nomiErrorCode::ServerFakeCommitDetected
            );
            fetcher.corrupt_chunks.store(false, Ordering::Release);
        }

        // 4. `privacy_proxy_read_global() == true` (microseconds-short critical section):
        //    - skips P2P UDP probes (`SkippedPrivacyProxyActive`, 0 fetcher calls),
        //    - routes authenticated vault reads via Gateway HTTPS (`HttpGatewayFallback`),
        //    - fails closed with `OutOfBandUdpBlocked` on Offline Recovery (`is_recovery_only == true`).
        let route_with_proxy_on;
        let rec_route_with_proxy_on;
        let disp_with_proxy_on;
        let calls_before = fetcher.calls.load(Ordering::SeqCst);
        {
            let _proxy_guard = PrivacyProxyTestGuard::enable();
            disp_with_proxy_on = verify_committed_datamap_spot_check(
                &srv.endpoint(),
                &[],
                &dm_uri,
                batch_offset,
                wire.len() as u64,
                None,
            )
            .unwrap();
            route_with_proxy_on =
                resolve_read_route_for_session(&session, "synced.bin", None, false, true).unwrap();
            rec_route_with_proxy_on =
                resolve_read_route_for_session(&recovery_session, "offline.bin", None, false, true);
        }
        assert_eq!(
            disp_with_proxy_on,
            VaultCommitDisposition::SkippedPrivacyProxyActive
        );
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), calls_before);
        assert!(matches!(
            route_with_proxy_on,
            ObjectReadRoutePlan::BlindGatewayChunks { .. }
        ));
        assert_eq!(
            match rec_route_with_proxy_on {
                Err(e) => e.code,
                Ok(_) =>
                    panic!("expected OutOfBandUdpBlocked for offline recovery under privacy proxy"),
            },
            S3nomiErrorCode::OutOfBandUdpBlocked
        );

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn test_vault_epoch_v3_multi_device_412_retry_rollback_persistence_and_sentinels() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let _cid_guard = ClientInstanceTestGuard;
        let tenant = "tenant-epoch";
        let bucket = "b-epoch";
        let inject_412_and_concurrent_tablet_bump = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&inject_412_and_concurrent_tablet_bump);

        let srv = TestS3Server::with_hook(move |req, store| {
            if req.method == "PUT"
                && req.path == format!("/{bucket}/{VAULT_EPOCH_OBJECT_KEY}")
                && hook_flag.swap(false, Ordering::AcqRel)
            {
                let mut clocks = BTreeMap::new();
                clocks.insert("dev-laptop-a".to_string(), 1u64);
                clocks.insert("dev-tablet-c".to_string(), 1u64);
                let lru = vec!["dev-laptop-a".to_string(), "dev-tablet-c".to_string()];
                let doc = VaultEpochDocumentV1 {
                    v: 1,
                    bucket: bucket.to_string(),
                    clocks,
                    lru,
                };
                let concurrent_wire =
                    build_vault_epoch_v3(TEST_KEY, &doc).expect("tablet epoch wire");
                let mut concurrent_obj = StoredMockObject::new(
                    VAULT_EPOCH_OBJECT_KEY,
                    concurrent_wire.to_vec(),
                    "spooled",
                );
                concurrent_obj.etag = "etag-concurrent-tablet-c".to_string();
                store.objects.insert(
                    (bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()),
                    concurrent_obj,
                );
                return HookAction::Respond(MockHttpResponse::s3_error(
                    412,
                    "PreconditionFailed",
                    "If-Match ETag mismatch",
                ));
            }
            HookAction::Delegate
        });
        srv.with_store(|st| {
            st.permissive_unmaterialized_buckets = true;
            st.buckets.insert(bucket.to_string());
        });
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);

        let client = S3HttpClient::new(
            srv.endpoint(),
            "AKIA_TEST".to_string(),
            "SK_TEST".to_string(),
        );

        // 1. Device A creates `.s3nomi-vault-epoch.v3` (`If-None-Match: *`, no sync/standalone/s3n_bind).
        set_vault_epoch_client_instance_id_for_tests(Some("dev-laptop-a"));
        let clk_a1 = advance_bucket_vault_epoch_once(&client, tenant, bucket, TEST_KEY)
            .expect("initial epoch advance");
        assert_eq!(clk_a1, 1);

        let put_reqs: Vec<_> = srv
            .recorded_requests()
            .into_iter()
            .filter(|r| {
                r.method == "PUT" && r.path == format!("/{bucket}/{VAULT_EPOCH_OBJECT_KEY}")
            })
            .collect();
        assert_eq!(put_reqs.len(), 1);
        assert_eq!(put_reqs[0].header("if-none-match"), Some("*"));
        assert_eq!(put_reqs[0].header("x-s3nomi-sync"), None);
        assert_eq!(put_reqs[0].header("x-s3nomi-standalone"), None);
        assert_eq!(put_reqs[0].header("x-amz-meta-s3n-bind"), None);

        let stale_epoch_snapshot = srv.with_store(|st| {
            st.objects
                .get(&(bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()))
                .unwrap()
                .clone()
        });

        // 2. Durable persistence export/import preserves `client_instance_id` & bucket clock.
        let exported_json =
            export_persisted_vault_epoch_state_json().expect("export vault epoch JSON");
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
        set_vault_epoch_client_instance_id_for_tests(Some("dev-wiped"));
        assert_eq!(
            persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
            0
        );
        set_persisted_vault_epoch_state_json(&exported_json).expect("restore vault epoch JSON");
        assert_eq!(current_vault_epoch_client_instance_id(), "dev-laptop-a");
        assert_eq!(
            persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
            1
        );

        // 3. Device B (separate local storage state) concurrent bump hits 412 + re-fetches tablet-c + merges cleanly.
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
        set_vault_epoch_client_instance_id_for_tests(Some("dev-phone-b"));
        inject_412_and_concurrent_tablet_bump.store(true, Ordering::Release);
        let clk_b1 = advance_bucket_vault_epoch_once(&client, tenant, bucket, TEST_KEY)
            .expect("412 retry merge succeed");
        assert_eq!(clk_b1, 1);

        let merged_wire = srv.with_store(|st| {
            st.objects
                .get(&(bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()))
                .unwrap()
                .bytes
                .clone()
        });
        let merged_doc =
            open_vault_epoch_v3(&merged_wire, TEST_KEY, bucket).expect("open merged epoch");
        assert_eq!(merged_doc.clocks.get("dev-laptop-a"), Some(&1));
        assert_eq!(merged_doc.clocks.get("dev-phone-b"), Some(&1));
        assert_eq!(merged_doc.clocks.get("dev-tablet-c"), Some(&1));

        // 4. Device A restores its own local state, advances to clock 2, and verifies cleanly.
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
        set_persisted_vault_epoch_state_json(&exported_json).expect("restore device A local clock");
        assert_eq!(current_vault_epoch_client_instance_id(), "dev-laptop-a");
        let clk_a2 = advance_bucket_vault_epoch_once(&client, tenant, bucket, TEST_KEY)
            .expect("second advance dev-laptop-a");
        assert_eq!(clk_a2, 2);
        assert_eq!(
            verify_bucket_vault_epoch_not_regressed(&client, tenant, bucket, TEST_KEY).unwrap(),
            2
        );

        // 5. Server snapshot rollback (serving stale clk_a=1 while local_clock=2) fails closed!
        srv.with_store(|st| {
            st.objects.insert(
                (bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()),
                stale_epoch_snapshot.clone(),
            );
        });
        assert_eq!(
            verify_bucket_vault_epoch_not_regressed(&client, tenant, bucket, TEST_KEY)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerRollbackDetected
        );
        assert_eq!(
            advance_bucket_vault_epoch_once(&client, tenant, bucket, TEST_KEY)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerRollbackDetected
        );
        let rollback_session = make_session(&srv.endpoint(), tenant, bucket, "EpochPass!2026");
        assert_eq!(
            session_update_pending_datamaps(&rollback_session, None)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerRollbackDetected
        );

        // 6. Deleted `.s3nomi-vault-epoch.v3` (`404` while local_clock=2) fails closed!
        srv.with_store(|st| {
            st.objects
                .remove(&(bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()));
        });
        assert_eq!(
            verify_bucket_vault_epoch_not_regressed(&client, tenant, bucket, TEST_KEY)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerRollbackDetected
        );

        // 7. Cross-bucket replay (`other-bucket` epoch placed into `b-epoch`) fails closed!
        let other_doc = VaultEpochDocumentV1 {
            v: 1,
            bucket: "other-bucket".to_string(),
            clocks: BTreeMap::from([("dev-laptop-a".to_string(), 99u64)]),
            lru: vec!["dev-laptop-a".to_string()],
        };
        let other_wire = build_vault_epoch_v3(TEST_KEY, &other_doc).unwrap();
        srv.with_store(|st| {
            st.objects.insert(
                (bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()),
                StoredMockObject::new(VAULT_EPOCH_OBJECT_KEY, other_wire.to_vec(), "spooled"),
            );
        });
        assert_eq!(
            verify_bucket_vault_epoch_not_regressed(&client, tenant, bucket, TEST_KEY)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerRollbackDetected
        );

        // 8. Unified sentinel guards reject/filter `.s3nomi-vault-epoch.v3` everywhere!
        assert_eq!(
            rollback_session
                .upload_object(VAULT_EPOCH_OBJECT_KEY.to_string(), vec![1, 2, 3])
                .unwrap_err()
                .code,
            S3nomiErrorCode::InvalidObjectKey
        );
        srv.with_store(|st| {
            st.objects.insert(
                (bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()),
                stale_epoch_snapshot.clone(),
            );
            st.objects.insert(
                (bucket.to_string(), "docs/item.bin".to_string()),
                StoredMockObject::new("docs/item.bin", b"ok".to_vec(), "spooled"),
            );
        });
        delete_remote_objects_batch(
            &client,
            bucket,
            &[
                VAULT_EPOCH_OBJECT_KEY.to_string(),
                VAULT_CANARY_OBJECT_KEY.to_string(),
                "docs/item.bin".to_string(),
            ],
        )
        .expect("batch delete filters sentinels");
        srv.with_store(|st| {
            assert!(st
                .objects
                .contains_key(&(bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string())));
            assert!(!st
                .objects
                .contains_key(&(bucket.to_string(), "docs/item.bin".to_string())));
        });
        let collected =
            collect_folder_keys_for_remote_delete(&client, bucket, "", Vec::new()).unwrap();
        assert!(!collected.contains(&VAULT_EPOCH_OBJECT_KEY.to_string()));
        assert!(!collected.contains(&VAULT_CANARY_OBJECT_KEY.to_string()));

        let ndjson_with_sentinel = format!(
            "{{\"key\":\"{VAULT_EPOCH_OBJECT_KEY}\",\"size\":12,\"etag\":\"ee\",\"datamap\":\"autonomi://bad\"}}\n{{\"key\":\"docs/keep.bin\",\"size\":12,\"etag\":\"ek\",\"datamap\":\"autonomi://keep\"}}\n"
        );
        let imported =
            import_offline_manifest_from_bytes(ndjson_with_sentinel.as_bytes(), None, None, None)
                .expect("import filters epoch sentinel");
        assert_eq!(imported.objects.len(), 1);
        assert_eq!(imported.objects[0].key, "docs/keep.bin");

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn copy_object_rejects_stripped_or_forged_s3n_bind_on_epoch_vault() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start_permissive();
        let tenant = "tenant-copy-bind";
        let bucket = "b-copy-bind";
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
        });
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);

        let session = make_session(&srv.endpoint(), tenant, bucket, "CopyBindPass!2026");
        session
            .verify_and_connect()
            .expect("verify_and_connect initializes vault canary + active session");
        let meta_src = session
            .upload_object_mode(
                "src/alpha.bin".to_string(),
                b"secret-copy-payload".to_vec(),
                false,
            )
            .expect("upload src/alpha.bin");
        assert!(meta_src.s3n_bind.is_some());
        assert!(persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket) >= 1);

        let client = S3HttpClient::new(
            srv.endpoint(),
            "AKIA_TEST".to_string(),
            "SK_TEST".to_string(),
        );

        // 1. Happy-path CopyObject with valid `x-amz-meta-s3n-bind` succeeds and mints valid dst tag.
        client
            .copy_object(bucket, "src/alpha.bin", bucket, "dst/good.bin", TEST_KEY)
            .expect("valid s3n_bind source copy must succeed");
        let dst_head = client.head_object(bucket, "dst/good.bin").unwrap();
        assert!(
            dst_head.s3n_bind.as_deref().is_some_and(|s| s.len() == 64),
            "destination copied object must receive fresh 64-hex s3n_bind"
        );

        // 2. Stripping `x-amz-meta-s3n-bind` on source ciphertext must FAIL CLOSED before minting dst tag!
        srv.with_store(|st| {
            st.objects
                .get_mut(&(bucket.to_string(), "src/alpha.bin".to_string()))
                .unwrap()
                .s3n_bind = None;
        });
        let stripped_err = client
            .copy_object(
                bucket,
                "src/alpha.bin",
                bucket,
                "dst/laundered.bin",
                TEST_KEY,
            )
            .unwrap_err();
        assert_eq!(stripped_err.code, S3nomiErrorCode::ServerObjectSwapDetected);
        srv.with_store(|st| {
            assert!(
                !st.objects
                    .contains_key(&(bucket.to_string(), "dst/laundered.bin".to_string())),
                "stripped source must never be copied/laundered to destination"
            );
        });

        // 3. Forged `x-amz-meta-s3n-bind` also fails closed!
        srv.with_store(|st| {
            st.objects
                .get_mut(&(bucket.to_string(), "src/alpha.bin".to_string()))
                .unwrap()
                .s3n_bind = Some("0".repeat(64));
        });
        let forged_err = client
            .copy_object(bucket, "src/alpha.bin", bucket, "dst/forged.bin", TEST_KEY)
            .unwrap_err();
        assert_eq!(forged_err.code, S3nomiErrorCode::ServerObjectSwapDetected);

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn validate_autonomi_datamap_uri_pure_checks_structure_and_range() {
        use crate::transfer_engine::vault_epoch::validate_autonomi_datamap_uri_pure;

        let h0 = "11".repeat(32);
        let h1 = "22".repeat(32);
        let h2 = "33".repeat(32);
        let valid_json_dm = format!(
            "autonomi://{{\"chunk_identifiers\":[{{\"index\":0,\"dst_hash\":\"{h0}\",\"src_hash\":\"{h1}\",\"src_size\":512}},{{\"index\":1,\"dst_hash\":\"{h1}\",\"src_hash\":\"{h2}\",\"src_size\":512}}],\"child\":null}}"
        );
        validate_autonomi_datamap_uri_pure(&valid_json_dm, 0, 1024)
            .expect("valid JSON datamap covering [0..1024) passes");

        // Out-of-range batch_offset + file_length rejects with ServerFakeCommitDetected.
        assert_eq!(
            validate_autonomi_datamap_uri_pure(&valid_json_dm, 512, 600)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerFakeCommitDetected
        );

        // Synthetic/empty/wrong-schema URIs fail closed.
        for bad in [
            "autonomi://",
            "autonomi://datamap/fake",
            "autonomi://{}",
            "autonomi://{\"chunk_identifiers\":[]}",
            "enc:opaque-server-token",
            "not-autonomi-scheme",
        ] {
            assert_eq!(
                validate_autonomi_datamap_uri_pure(bad, 0, 128)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::ServerFakeCommitDetected,
                "expected ServerFakeCommitDetected for bad URI '{bad}'"
            );
        }

        // Valid binary v1 hex DataMap encoding passes, truncated/bad version fails closed.
        let mut bin = Vec::new();
        bin.push(1u8); // version = 1
        bin.extend_from_slice(&1u64.to_le_bytes()); // count = 1
        bin.extend_from_slice(&0u64.to_le_bytes()); // index = 0
        bin.extend_from_slice(&[0xAAu8; 32]); // dst_hash
        bin.extend_from_slice(&[0xBBu8; 32]); // src_hash
        bin.extend_from_slice(&256u64.to_le_bytes()); // src_size = 256
        bin.push(0u8); // child = None
        let bin_uri = format!("autonomi://{}", hex::encode(&bin));
        validate_autonomi_datamap_uri_pure(&bin_uri, 0, 256)
            .expect("valid binary hex DataMap passes");
        assert_eq!(
            validate_autonomi_datamap_uri_pure(&bin_uri, 0, 300)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerFakeCommitDetected
        );
    }

    #[test]
    fn oob_download_reprobes_head_on_stale_s3n_bind_and_copy_handles_zero_head_length() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let zero_head_flag = Arc::new(AtomicBool::new(false));
        let zero_head_hook = Arc::clone(&zero_head_flag);
        let hostile_zero_head_no_len_flag = Arc::new(AtomicBool::new(false));
        let hostile_zero_head_no_len_hook = Arc::clone(&hostile_zero_head_no_len_flag);
        let strip_epoch_etag_flag = Arc::new(AtomicBool::new(false));
        let strip_epoch_etag_hook = Arc::clone(&strip_epoch_etag_flag);
        let head_503_flag = Arc::new(AtomicBool::new(false));
        let head_503_hook = Arc::clone(&head_503_flag);
        let srv = TestS3Server::with_hook(move |req, store| {
            if strip_epoch_etag_hook.load(Ordering::SeqCst)
                && req.method == "GET"
                && req.path == "/b-oob-reprobe/.s3nomi-vault-epoch.v3"
            {
                if let Some(obj) = store.objects.get(&(
                    "b-oob-reprobe".to_string(),
                    ".s3nomi-vault-epoch.v3".to_string(),
                )) {
                    return HookAction::Respond(
                        MockHttpResponse::status(200)
                            .with_header("content-length", obj.bytes.len().to_string())
                            .with_body(obj.bytes.clone()),
                    );
                }
            }
            if hostile_zero_head_no_len_hook.load(Ordering::SeqCst)
                && req.method == "HEAD"
                && req.path == "/b-oob-reprobe/src/copy_zero.bin"
            {
                if let Some(obj) = store
                    .objects
                    .get(&("b-oob-reprobe".to_string(), "src/copy_zero.bin".to_string()))
                {
                    // Tampered server lies with Content-Length: 1 (inside 0..=31), omits
                    // x-amz-meta-file-length, AND strips x-amz-meta-s3n-bind while keeping
                    // S3N\x03 ciphertext on disk!
                    return HookAction::Respond(
                        MockHttpResponse::status(200)
                            .with_header("content-length", "1")
                            .with_header("etag", &obj.etag)
                            .with_header("x-amz-meta-datamap", &obj.datamap),
                    );
                }
            }
            if head_503_hook.load(Ordering::SeqCst)
                && req.method == "HEAD"
                && req.path == "/b-oob-reprobe/oob/shared.bin"
            {
                return HookAction::Respond(MockHttpResponse::status(503).with_body(
                    b"<Error><Code>SlowDown</Code><Message>Service Unavailable</Message></Error>"
                        .to_vec(),
                ));
            }
            if zero_head_hook.load(Ordering::SeqCst)
                && req.method == "HEAD"
                && req.path == "/b-oob-reprobe/src/copy_zero.bin"
            {
                if let Some(obj) = store
                    .objects
                    .get(&("b-oob-reprobe".to_string(), "src/copy_zero.bin".to_string()))
                {
                    let mut resp = MockHttpResponse::status(200)
                        .with_header("content-length", "0")
                        .with_header("etag", &obj.etag)
                        .with_header("x-amz-meta-datamap", &obj.datamap)
                        .with_header("x-amz-meta-file-length", obj.bytes.len().to_string());
                    if let Some(ref b) = obj.s3n_bind {
                        resp = resp.with_header("x-amz-meta-s3n-bind", b);
                    }
                    return HookAction::Respond(resp);
                }
            }
            HookAction::Delegate
        });
        let tenant = "tenant-oob-reprobe";
        let bucket = "b-oob-reprobe";
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
        });
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);

        let fetcher = Arc::new(SpotTestChunkFetcher::new());
        let _oob_guard = TestOobFetcherGuard::install(fetcher.clone());

        let dev1 = make_session(&srv.endpoint(), tenant, bucket, "OobReprobe!2026");
        dev1.verify_and_connect().expect("dev1 connect");
        let dev2 = make_session(&srv.endpoint(), tenant, bucket, "OobReprobe!2026");
        dev2.verify_and_connect().expect("dev2 connect");

        // 1. Device 1 uploads v1, commits to OOB fetcher, and reads via OOB (caching v1 s3n_bind).
        let meta_v1 = dev1
            .upload_object_mode(
                "oob/shared.bin".to_string(),
                b"oob-v1-plaintext".to_vec(),
                false,
            )
            .expect("upload v1");
        let v1_wire = srv.with_store(|st| {
            st.objects
                .get(&(bucket.to_string(), "oob/shared.bin".to_string()))
                .unwrap()
                .bytes
                .clone()
        });
        let (dm_v1, v1_off) = fetcher.store_padded_wire(&v1_wire);
        let v1_len = v1_wire.len() as u64;
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), "oob/shared.bin".to_string()))
                .unwrap();
            obj.datamap = dm_v1.clone();
            obj.batch_offset = v1_off;
            obj.file_length = v1_len;
        });
        dev1.add_object(ObjectMetadata {
            key: "oob/shared.bin".to_string(),
            size_bytes: v1_len,
            last_modified_epoch_ms: 1000,
            data_map: dm_v1,
            batch_offset: v1_off,
            file_length: v1_len,
            is_standalone: false,
            s3n_bind: meta_v1.s3n_bind.clone(),
        });
        assert_eq!(
            dev1.download_object_to_payload("oob/shared.bin".to_string())
                .expect("dev1 initial OOB download")
                .get_data(),
            b"oob-v1-plaintext"
        );

        // 2. Device 2 overwrites `oob/shared.bin` with v2 (new EnvelopeHeaderV3, DataMap, and s3n_bind).
        //    Device 1 receives the new DataMap (e.g. from ListObjectsV2/polling without s3n_bind refresh),
        //    leaving stale `meta_v1.s3n_bind` in Device 1's catalog & local bind cache!
        let meta_v2 = dev2
            .upload_object_mode(
                "oob/shared.bin".to_string(),
                b"oob-v2-overwrote".to_vec(),
                false,
            )
            .expect("upload v2");
        assert_ne!(meta_v1.s3n_bind, meta_v2.s3n_bind);
        let v2_wire = srv.with_store(|st| {
            st.objects
                .get(&(bucket.to_string(), "oob/shared.bin".to_string()))
                .unwrap()
                .bytes
                .clone()
        });
        let (dm_v2, v2_off) = fetcher.store_padded_wire(&v2_wire);
        let v2_len = v2_wire.len() as u64;
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), "oob/shared.bin".to_string()))
                .unwrap();
            obj.datamap = dm_v2.clone();
            obj.batch_offset = v2_off;
            obj.file_length = v2_len;
        });
        dev1.add_object(ObjectMetadata {
            key: "oob/shared.bin".to_string(),
            size_bytes: v2_len,
            last_modified_epoch_ms: 1000,
            data_map: dm_v2,
            batch_offset: v2_off,
            file_length: v2_len,
            is_standalone: false,
            s3n_bind: meta_v1.s3n_bind.clone(), // Intentionally stale v1 s3n_bind!
        });

        // Native OOB single-file AND streaming downloads must re-probe live `HeadObject` once and succeed!
        assert_eq!(
            dev1.download_object_to_payload("oob/shared.bin".to_string())
                .expect("OOB payload download must re-probe HeadObject on stale catalog bind")
                .get_data(),
            b"oob-v2-overwrote"
        );

        dev1.add_object(ObjectMetadata {
            key: "oob/shared.bin".to_string(),
            size_bytes: v2_len,
            last_modified_epoch_ms: 1000,
            data_map: srv.with_store(|st| {
                st.objects
                    .get(&(bucket.to_string(), "oob/shared.bin".to_string()))
                    .unwrap()
                    .datamap
                    .clone()
            }),
            batch_offset: v2_off,
            file_length: v2_len,
            is_standalone: false,
            s3n_bind: meta_v1.s3n_bind.clone(), // Reset stale bind to test streaming OOB path too!
        });
        let tmp_dir = ScopedTempDir::new("oob_reprobe_stream");
        let dst_path = tmp_dir.path().join("reprobed.bin");
        dev1.download_object_to_path(
            "oob/shared.bin".to_string(),
            dst_path.to_string_lossy().to_string(),
            false,
        )
        .expect("OOB file download must re-probe HeadObject on stale catalog bind");
        assert_eq!(std::fs::read(&dst_path).unwrap(), b"oob-v2-overwrote");

        // 3. Conversely, if live `HeadObject` ALSO has a mismatched/swapped bind tag, OOB download fails closed!
        srv.with_store(|st| {
            st.objects
                .get_mut(&(bucket.to_string(), "oob/shared.bin".to_string()))
                .unwrap()
                .s3n_bind = meta_v1.s3n_bind.clone();
        });
        crate::transfer_engine::vault_epoch::record_object_s3n_bind(
            &srv.endpoint(),
            tenant,
            bucket,
            "oob/shared.bin",
            meta_v1.s3n_bind.as_deref(),
        );
        let swap_err = dev1
            .download_object_to_payload("oob/shared.bin".to_string())
            .unwrap_err();
        assert_eq!(swap_err.code, S3nomiErrorCode::ServerObjectSwapDetected);
        assert!(
            !swap_err.message.contains("Failed to decrypt"),
            "ServerObjectSwapDetected must not be prefixed as an AEAD decryption failure: {swap_err:?}"
        );

        // 3b. Transient `503 Service Unavailable` during live `HeadObject` re-probe must NOT be
        //     misclassified as `ServerObjectSwapDetected`.
        head_503_flag.store(true, Ordering::SeqCst);
        let err_503 = dev1
            .download_object_to_payload("oob/shared.bin".to_string())
            .unwrap_err();
        head_503_flag.store(false, Ordering::SeqCst);
        assert_ne!(
            err_503.code,
            S3nomiErrorCode::ServerObjectSwapDetected,
            "transient 503 during HeadObject re-probe must propagate transport/server error, got {err_503:?}"
        );

        // 4. `copy_object` when proxy `HEAD` emits `Content-Length: 0` + positive `x-amz-meta-file-length`
        //    must still verify source `s3n_bind`, derive destination `s3n_bind`, and preserve non-zero size!
        let meta_copy_src = dev1
            .upload_object_mode(
                "src/copy_zero.bin".to_string(),
                b"copy-zero-cl-test".to_vec(),
                false,
            )
            .expect("upload copy_zero.bin");
        zero_head_flag.store(true, Ordering::SeqCst);
        let client = S3HttpClient::new(
            srv.endpoint(),
            "AKIA_TEST".to_string(),
            "SK_TEST".to_string(),
        );
        let copied = client
            .copy_object(
                bucket,
                "src/copy_zero.bin",
                bucket,
                "dst/copied_zero.bin",
                TEST_KEY,
            )
            .expect("copy_object with HEAD Content-Length: 0 + x-amz-meta-file-length");
        assert_eq!(copied.file_length, meta_copy_src.size_bytes);
        assert!(copied.s3n_bind.as_deref().is_some_and(|b| b.len() == 64));
        assert_ne!(copied.s3n_bind, meta_copy_src.s3n_bind);

        // 5. Tampered server returning `HEAD` `Content-Length: 0`, omitting `x-amz-meta-file-length`,
        //    AND stripping `x-amz-meta-s3n-bind` on an `S3N\x03` payload must NOT skip verification:
        //    `copy_object` probes `Range: bytes=0-31` and fails closed with `ServerObjectSwapDetected`.
        zero_head_flag.store(false, Ordering::SeqCst);
        hostile_zero_head_no_len_flag.store(true, Ordering::SeqCst);
        srv.with_store(|st| {
            st.objects
                .get_mut(&(bucket.to_string(), "src/copy_zero.bin".to_string()))
                .unwrap()
                .s3n_bind = None;
        });
        assert_eq!(
            client
                .copy_object(
                    bucket,
                    "src/copy_zero.bin",
                    bucket,
                    "dst/hostile_unbound_copy.bin",
                    TEST_KEY,
                )
                .unwrap_err()
                .code,
            S3nomiErrorCode::ServerObjectSwapDetected
        );
        hostile_zero_head_no_len_flag.store(false, Ordering::SeqCst);

        // 6. RFC 9110 `If-Match: *` wildcard when `GET .s3nomi-vault-epoch.v3` omits `ETag` must emit
        //    unquoted `*` (not `"*"`) and advance cleanly against strict RFC 9110 `TestS3Server`.
        strip_epoch_etag_flag.store(true, Ordering::SeqCst);
        dev1.advance_active_bucket_vault_epoch(Some(bucket.to_string()))
            .expect("epoch advance without GET ETag must emit unquoted If-Match: * and succeed");
        strip_epoch_etag_flag.store(false, Ordering::SeqCst);
        let saw_unquoted_wildcard = srv.recorded_requests().iter().any(|r| {
            r.method == "PUT"
                && r.path == "/b-oob-reprobe/.s3nomi-vault-epoch.v3"
                && r.header("if-match") == Some("*")
        });
        assert!(
            saw_unquoted_wildcard,
            "expected unquoted If-Match: * on epoch CAS PUT when GET lacked ETag"
        );

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn device_b_at_local_clock_zero_rejects_stripped_bind_get_and_copy_object() {
        let srv = TestS3Server::start_permissive();
        let tenant = "tenant-devb-bind";
        let bucket = "b-devb-bind";
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
        assert_eq!(
            persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
            0
        );

        let payload = b"sensitive v3 ciphertext without s3n-bind";
        let wire = seal_raw_object_bytes(Zeroizing::new(payload.to_vec()), TEST_KEY)
            .expect("seal payload");
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
            st.objects.insert(
                (bucket.to_string(), "victim.bin".to_string()),
                StoredMockObject::new("victim.bin", wire.to_vec(), "spooled"),
            );
        });

        let device_b = make_session(&srv.endpoint(), tenant, bucket, "DevBPass!2026");
        device_b.write_inner().catalog.upsert_objects(
            bucket,
            vec![ObjectMetadata {
                key: "victim.bin".to_string(),
                size_bytes: wire.len() as u64,
                last_modified_epoch_ms: 0,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: wire.len() as u64,
                is_standalone: false,
                s3n_bind: None,
            }],
            &mut QuotaTracker::new(),
        );

        // 1. GetObject fails closed on stripped s3n-bind even when local_clock == 0.
        let get_err = device_b
            .download_object_to_payload("victim.bin".to_string())
            .expect_err("Device B (local_clock == 0) must reject stripped-bind GetObject");
        assert_eq!(get_err.code, S3nomiErrorCode::ServerObjectSwapDetected);

        // 2. CopyObject fails closed on stripped s3n-bind source even when local_clock == 0.
        let client = S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into());
        let copy_err = client
            .copy_object(bucket, "victim.bin", bucket, "laundered.bin", TEST_KEY)
            .expect_err("Device B (local_clock == 0) must reject stripped-bind CopyObject");
        assert_eq!(copy_err.code, S3nomiErrorCode::ServerObjectSwapDetected);
        assert!(
            srv.with_store(|st| !st
                .objects
                .contains_key(&(bucket.to_string(), "laundered.bin".to_string()))),
            "CopyObject must never materialize a destination for a stripped-bind source"
        );

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn device_b_at_local_clock_zero_verifies_existing_vault_epoch_and_rejects_tamper_or_strip() {
        let srv = TestS3Server::start_permissive();
        let tenant = "tenant-devb-epoch";
        let bucket = "b-devb-epoch";
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
        set_vault_epoch_client_instance_id_for_tests(Some("dev-b-ephemeral"));

        let dev_a_doc = VaultEpochDocumentV1 {
            v: 1,
            bucket: bucket.to_string(),
            clocks: BTreeMap::from([("dev-a-owner".to_string(), 7u64)]),
            lru: vec!["dev-a-owner".to_string()],
        };
        let dev_a_wire = build_vault_epoch_v3(TEST_KEY, &dev_a_doc).expect("build epoch v3");
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
            st.objects.insert(
                (bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()),
                StoredMockObject::new(VAULT_EPOCH_OBJECT_KEY, dev_a_wire.to_vec(), "spooled"),
            );
        });

        let device_b = make_session(&srv.endpoint(), tenant, bucket, "DevBPass!2026");

        // 1. Valid existing .s3nomi-vault-epoch.v3 verifies and hydrates Device B's remote floor.
        assert_eq!(
            persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
            0
        );
        crate::transfer_engine::vault_epoch::maybe_verify_session_bucket_vault_epoch(
            &device_b, bucket,
        )
        .expect("Device B at local_clock == 0 must verify existing valid vault epoch");

        // 2. Subsequent rollback of Device A's clock fails closed on Device B.
        let rolled_back_doc = VaultEpochDocumentV1 {
            v: 1,
            bucket: bucket.to_string(),
            clocks: BTreeMap::from([("dev-a-owner".to_string(), 6u64)]),
            lru: vec!["dev-a-owner".to_string()],
        };
        let rolled_back_wire =
            build_vault_epoch_v3(TEST_KEY, &rolled_back_doc).expect("build rolled-back epoch");
        srv.with_store(|st| {
            st.objects.insert(
                (bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()),
                StoredMockObject::new(VAULT_EPOCH_OBJECT_KEY, rolled_back_wire.to_vec(), "spooled"),
            );
        });
        let rollback_err =
            crate::transfer_engine::vault_epoch::maybe_verify_session_bucket_vault_epoch(
                &device_b, bucket,
            )
            .expect_err("rolling back another device's observed epoch floor must fail closed");
        assert_eq!(rollback_err.code, S3nomiErrorCode::ServerRollbackDetected);

        // 2b. Subsequent rollback of Device A's clock also fails closed on advance_bucket_vault_epoch_once.
        let adv_rollback_err =
            crate::transfer_engine::vault_epoch::advance_bucket_vault_epoch_once(
                &S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into()),
                tenant,
                bucket,
                TEST_KEY,
            )
            .expect_err("advance_bucket_vault_epoch_once must reject rolled-back remote floor");
        assert_eq!(
            adv_rollback_err.code,
            S3nomiErrorCode::ServerRollbackDetected
        );

        // 3. Subsequent stripping (404) of .s3nomi-vault-epoch.v3 fails closed on Device B (both verify and advance).
        srv.with_store(|st| {
            st.objects
                .remove(&(bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()));
        });
        let strip_err =
            crate::transfer_engine::vault_epoch::maybe_verify_session_bucket_vault_epoch(
                &device_b, bucket,
            )
            .expect_err("stripping previously observed vault epoch must fail closed");
        assert_eq!(strip_err.code, S3nomiErrorCode::ServerRollbackDetected);
        let adv_strip_err = crate::transfer_engine::vault_epoch::advance_bucket_vault_epoch_once(
            &S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into()),
            tenant,
            bucket,
            TEST_KEY,
        )
        .expect_err(
            "advance_bucket_vault_epoch_once must reject stripped previously observed vault epoch",
        );
        assert_eq!(adv_strip_err.code, S3nomiErrorCode::ServerRollbackDetected);

        // 4. Fresh Device B connecting to a tampered .s3nomi-vault-epoch.v3 rejects immediately.
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
        let mut tampered_wire = dev_a_wire.to_vec();
        let last = tampered_wire.len() - 1;
        tampered_wire[last] ^= 0x5A;
        srv.with_store(|st| {
            st.objects.insert(
                (bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()),
                StoredMockObject::new(VAULT_EPOCH_OBJECT_KEY, tampered_wire, "spooled"),
            );
        });
        let tamper_err =
            crate::transfer_engine::vault_epoch::maybe_verify_session_bucket_vault_epoch(
                &device_b, bucket,
            )
            .expect_err("tampered .s3nomi-vault-epoch.v3 must fail closed at local_clock == 0");
        assert_eq!(tamper_err.code, S3nomiErrorCode::ServerRollbackDetected);

        set_vault_epoch_client_instance_id_for_tests(None);
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn streaming_upload_overwrite_revokes_etag_bound_public_share_link() {
        use crate::share_links::{
            derive_deterministic_share_slot, derive_share_capability_root_from_master_key,
            seal_share_capsule_v1, ShareCapsuleV1, SharePayloadMode,
        };
        use crate::transfer_engine::streaming_upload::{
            session_begin_streaming_upload_with_options, session_upload_streaming_chunk,
        };

        let srv = TestS3Server::start_permissive();
        srv.set_shares_eligible(true);
        let tenant = "tenant-stream-revoke";
        let bucket = "b-stream-revoke";
        let key = "shared/report.bin";
        let session = make_session(&srv.endpoint(), tenant, bucket, "StreamRevoke!2026");
        let client = S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into());

        // 1. Upload initial standalone object and read its ETag from the mock store.
        let initial_plain = b"initial standalone payload v1".to_vec();
        let initial_meta = session
            .upload_object_with_options(
                key.to_string(),
                initial_plain,
                true,
                true,
                Some(bucket.to_string()),
            )
            .expect("upload initial standalone object");
        assert!(initial_meta.is_standalone);
        let initial_etag = srv
            .with_store(|st| {
                st.objects
                    .get(&(bucket.to_string(), key.to_string()))
                    .map(|o| crate::s3_utils::normalize_etag(&o.etag))
            })
            .expect("initial object must exist on server");
        assert!(!initial_etag.is_empty());

        // 2. Mint an ETag-bound share link for the initial object version.
        let cap_root = derive_share_capability_root_from_master_key(&TEST_KEY);
        let slot =
            derive_deterministic_share_slot(&cap_root, bucket, key, &initial_etag, 0).unwrap();
        let capsule_key = [0x51u8; 32];
        let dm_root =
            crate::share_links::compute_datamap_root_blake3_for_uri("autonomi://dm-initial", 64)
                .unwrap();
        let capsule_val = ShareCapsuleV1 {
            data_map: "autonomi://dm-initial".to_string(),
            file_length: 64,
            expires_at_unix_ms: None,
            datamap_root_blake3: dm_root,
            display_filename: Some("report.bin".to_string()),
            payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x61u8; 32], 16),
        };
        let sealed = seal_share_capsule_v1(&capsule_val, &capsule_key, &slot.share_id).unwrap();
        let created = client
            .create_share_capsule(&crate::s3_client::CreateShareCapsuleRequest {
                capsule_id_token: *slot.capsule_id_token,
                revoke_verifier: slot.revoke_verifier,
                sealed_capsule: sealed,
                ttl_secs: 3600,
                max_opens: None,
            })
            .expect("create ETag-bound share capsule");
        assert!(client.fetch_public_share_capsule(&created.share_id).is_ok());

        // 3. Overwrite via streaming upload from a fresh cold session (oob_state empty).
        let fresh_session = make_session(&srv.endpoint(), tenant, bucket, "StreamRevoke!2026");
        let replacement_plain = b"replacement standalone payload v2".to_vec();
        let core = session_begin_streaming_upload_with_options(
            &fresh_session,
            key,
            replacement_plain.len() as u64,
            true,
            true,
            Some(bucket.to_string()),
        )
        .expect("begin streaming overwrite");
        let done = session_upload_streaming_chunk(&fresh_session, &core, replacement_plain, true)
            .expect("complete streaming overwrite");
        assert!(done.is_some());

        // 4. The original ETag-bound share link must now be revoked.
        let fetch_err = client
            .fetch_public_share_capsule(&created.share_id)
            .expect_err("streaming overwrite must revoke ETag-bound share link");
        assert_eq!(fetch_err.code, S3nomiErrorCode::ShareLinkExpiredOrRevoked);

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn post_restart_cold_session_delete_probes_etag_and_revokes_public_share_link() {
        use crate::share_links::{
            derive_deterministic_share_slot, derive_share_capability_root_from_master_key,
            seal_share_capsule_v1, ShareCapsuleV1, SharePayloadMode,
        };
        use crate::transfer_engine::folder_ops::session_delete_remote_objects;

        let srv = TestS3Server::start_permissive();
        srv.set_shares_eligible(true);
        let tenant = "tenant-del-revoke";
        let bucket = "b-del-revoke";
        let key = "shared/to_delete.bin";
        let session = make_session(&srv.endpoint(), tenant, bucket, "DeleteRevoke!2026");
        let client = S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into());

        // 1. Upload initial standalone object and capture its server ETag.
        let meta = session
            .upload_object_with_options(
                key.to_string(),
                b"delete-me-payload".to_vec(),
                true,
                true,
                Some(bucket.to_string()),
            )
            .expect("upload standalone object");
        assert!(meta.is_standalone);
        let object_etag = srv
            .with_store(|st| {
                st.objects
                    .get(&(bucket.to_string(), key.to_string()))
                    .map(|o| crate::s3_utils::normalize_etag(&o.etag))
            })
            .expect("uploaded object must exist on server");
        assert!(!object_etag.is_empty());

        // 2. Mint an ETag-bound share link.
        let cap_root = derive_share_capability_root_from_master_key(&TEST_KEY);
        let slot =
            derive_deterministic_share_slot(&cap_root, bucket, key, &object_etag, 0).unwrap();
        let capsule_key = [0x52u8; 32];
        let dm_root =
            crate::share_links::compute_datamap_root_blake3_for_uri("autonomi://dm-delete", 64)
                .unwrap();
        let capsule_val = ShareCapsuleV1 {
            data_map: "autonomi://dm-delete".to_string(),
            file_length: 64,
            expires_at_unix_ms: None,
            datamap_root_blake3: dm_root,
            display_filename: Some("to_delete.bin".to_string()),
            payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x62u8; 32], 16),
        };
        let sealed = seal_share_capsule_v1(&capsule_val, &capsule_key, &slot.share_id).unwrap();
        let created = client
            .create_share_capsule(&crate::s3_client::CreateShareCapsuleRequest {
                capsule_id_token: *slot.capsule_id_token,
                revoke_verifier: slot.revoke_verifier,
                sealed_capsule: sealed,
                ttl_secs: 3600,
                max_opens: None,
            })
            .expect("create ETag-bound share capsule");
        assert!(client.fetch_public_share_capsule(&created.share_id).is_ok());

        // 3. Simulate app restart: brand-new session with cold `oob_state` and catalog entry lacking hydrated ETag.
        let restarted = make_session(&srv.endpoint(), tenant, bucket, "DeleteRevoke!2026");
        restarted.write_inner().catalog.upsert_objects(
            bucket,
            vec![meta],
            &mut QuotaTracker::new(),
        );
        assert!(restarted
            .read_inner()
            .oob_state
            .lookup_hydrated_etag(bucket, key)
            .is_none());

        session_delete_remote_objects(&restarted, &[key.to_string()], Some(bucket.to_string()))
            .expect("delete remote object from cold post-restart session");

        // 4. Remote object is deleted AND its ETag-bound share link is revoked.
        assert!(srv.with_store(|st| !st
            .objects
            .contains_key(&(bucket.to_string(), key.to_string()))));
        let fetch_err = client
            .fetch_public_share_capsule(&created.share_id)
            .expect_err("cold post-restart delete must probe ETag and revoke share link");
        assert_eq!(fetch_err.code, S3nomiErrorCode::ShareLinkExpiredOrRevoked);

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn uploading_brand_new_key_into_listed_bucket_skips_pre_upload_head_probe() {
        let srv = TestS3Server::start_permissive();
        let tenant = "tenant-listed-no-head";
        let bucket = "b-listed-no-head";
        let session = make_session(&srv.endpoint(), tenant, bucket, "ListedNoHead!2026");

        // Complete an uncapped full-bucket listing on the empty bucket.
        {
            let mut inner = session.write_inner();
            let mut q = QuotaTracker::new();
            inner.catalog.begin_page_sync();
            inner.catalog.finish_page_sync(true, false, &mut q);
            assert!(inner.catalog.is_bucket_listed(bucket));
        }
        let _ = srv.take_requests();

        // Uploading a brand-new key into an already-listed bucket must perform 0 HEAD probes.
        session
            .upload_object("new_file.bin".to_string(), b"brand-new payload".to_vec())
            .expect("upload brand-new key into listed bucket");
        let head_reqs: Vec<_> = srv
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "HEAD")
            .collect();
        assert!(
            head_reqs.is_empty(),
            "expected 0 pre-upload HEAD probes on already-listed bucket, got {head_reqs:?}"
        );

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn datamap_manifest_poll_never_reinjects_stale_pre_overwrite_coordinates_or_etag() {
        use crate::transfer_engine::datamap_sync::session_fetch_pending_datamaps;

        let srv = TestS3Server::start_permissive();
        let tenant = "tenant-manifest-stale";
        let bucket = "b-manifest-stale";
        let key = "doc.bin";
        let session = make_session(&srv.endpoint(), tenant, bucket, "ManifestStale!2026");

        // Seed committed v1 object, then overwrite with same-size fast-mode "spooled" upload.
        {
            let mut inner = session.write_inner();
            let mut q = QuotaTracker::new();
            inner.catalog.upsert_objects(
                bucket,
                vec![ObjectMetadata {
                    key: key.to_string(),
                    size_bytes: 128,
                    last_modified_epoch_ms: 1_000,
                    data_map: "autonomi://dm-v1".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    is_standalone: true,
                    s3n_bind: None,
                }],
                &mut q,
            );
            inner.oob_state.record_hydrated_coordinates(
                bucket,
                crate::s3_client::ResolvedObjectCoordinates {
                    key: key.to_string(),
                    size_bytes: 128,
                    etag: "etag-v1".to_string(),
                    data_map: "autonomi://dm-v1".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    is_standalone: true,
                    s3n_bind: None,
                },
            );
            inner.upsert_objects(
                bucket,
                vec![ObjectMetadata {
                    key: key.to_string(),
                    size_bytes: 128,
                    last_modified_epoch_ms: 2_000,
                    data_map: "spooled".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    is_standalone: true,
                    s3n_bind: None,
                }],
            );
            assert!(inner
                .oob_state
                .lookup_hydrated_coordinates(bucket, key)
                .is_none());
            assert!(inner.oob_state.lookup_hydrated_etag(bucket, key).is_none());
        }

        // 1. Stale committed manifest entry matching `overwritten_datamaps` (`dm-v1`) is ignored.
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
            st.objects.insert(
                (bucket.to_string(), key.to_string()),
                StoredMockObject {
                    key: key.to_string(),
                    bytes: vec![0x11; 128],
                    etag: "\"etag-v1\"".to_string(),
                    datamap: "autonomi://dm-v1".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    standalone: true,
                    last_modified: "2026-12-01T00:00:00Z".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
                },
            );
        });
        let updates = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll stale manifest");
        assert!(updates.is_empty());
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_coordinates(bucket, key)
            .is_none());
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_etag(bucket, key)
            .is_none());

        // 2. Size-mismatched uncommitted spooled manifest entry must NOT poison `etag`.
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), key.to_string()))
                .unwrap();
            obj.bytes = vec![0x22; 64];
            obj.file_length = 64;
            obj.etag = "\"etag-stale-size\"".to_string();
            obj.datamap = "spooled".to_string();
        });
        let _ = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll size-mismatched spooled manifest");
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_etag(bucket, key)
            .is_none());

        // 3. Size-matching uncommitted spooled manifest entry hydrates `etag-v2-spool` without `data_map`.
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), key.to_string()))
                .unwrap();
            obj.bytes = vec![0x33; 128];
            obj.file_length = 128;
            obj.etag = "\"etag-v2-spool\"".to_string();
            obj.datamap = "spooled".to_string();
        });
        let _ = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll matching spooled manifest");
        assert_eq!(
            session
                .read_inner()
                .oob_state
                .lookup_hydrated_etag(bucket, key)
                .as_deref(),
            Some("etag-v2-spool")
        );
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_coordinates(bucket, key)
            .is_some_and(|c| !crate::s3_utils::is_committed_datamap(&c.data_map)));

        // 4. Newly committed `dm-v2` / `etag-v2` hydrates cleanly.
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), key.to_string()))
                .unwrap();
            obj.etag = "\"etag-v2\"".to_string();
            obj.datamap = "autonomi://dm-v2".to_string();
        });
        let updates_v2 = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll committed v2 manifest");
        assert_eq!(updates_v2.len(), 1);
        assert_eq!(updates_v2[0].data_map, "autonomi://dm-v2");
        let hydrated = session
            .read_inner()
            .oob_state
            .lookup_hydrated_coordinates(bucket, key)
            .expect("v2 coordinates hydrated");
        assert_eq!(hydrated.data_map, "autonomi://dm-v2");
        assert_eq!(hydrated.etag, "etag-v2");

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn datamap_head_fallback_never_reinjects_stale_pre_overwrite_coordinates_or_etag() {
        use crate::test_support::mock_s3::HookAction;
        use crate::transfer_engine::datamap_sync::session_fetch_pending_datamaps;

        let srv = TestS3Server::with_hook(|req, _store| {
            if req.method == "GET" && req.path.starts_with("/_s3nomi/manifest/") {
                return HookAction::Respond(MockHttpResponse::s3_error(
                    404,
                    "NoSuchKey",
                    "manifest unavailable",
                ));
            }
            HookAction::Delegate
        });
        let tenant = "tenant-head-stale";
        let bucket = "b-head-stale";
        let key = "doc.bin";
        let session = make_session(&srv.endpoint(), tenant, bucket, "HeadStale!2026");

        {
            let mut inner = session.write_inner();
            let mut q = QuotaTracker::new();
            inner.catalog.upsert_objects(
                bucket,
                vec![ObjectMetadata {
                    key: key.to_string(),
                    size_bytes: 128,
                    last_modified_epoch_ms: 1_000,
                    data_map: "autonomi://dm-v1".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    is_standalone: true,
                    s3n_bind: None,
                }],
                &mut q,
            );
            inner.oob_state.record_hydrated_coordinates(
                bucket,
                crate::s3_client::ResolvedObjectCoordinates {
                    key: key.to_string(),
                    size_bytes: 128,
                    etag: "etag-v1".to_string(),
                    data_map: "autonomi://dm-v1".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    is_standalone: true,
                    s3n_bind: None,
                },
            );
            inner.upsert_objects(
                bucket,
                vec![ObjectMetadata {
                    key: key.to_string(),
                    size_bytes: 128,
                    last_modified_epoch_ms: 2_000,
                    data_map: "spooled".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    is_standalone: true,
                    s3n_bind: None,
                }],
            );
        }

        // 1. Stale committed HEAD (`dm-v1` / `etag-v1`) is ignored and never re-injected.
        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
            st.objects.insert(
                (bucket.to_string(), key.to_string()),
                StoredMockObject {
                    key: key.to_string(),
                    bytes: vec![0x11; 128],
                    etag: "\"etag-v1\"".to_string(),
                    datamap: "autonomi://dm-v1".to_string(),
                    batch_offset: 0,
                    file_length: 128,
                    standalone: true,
                    last_modified: "2026-12-01T00:00:00Z".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
                },
            );
        });
        let updates = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll stale HEAD fallback");
        assert!(updates.is_empty());
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_coordinates(bucket, key)
            .is_none());
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_etag(bucket, key)
            .is_none());

        // 2. Size-mismatched uncommitted spooled HEAD must NOT poison `etag`.
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), key.to_string()))
                .unwrap();
            obj.bytes = vec![0x22; 64];
            obj.file_length = 64;
            obj.etag = "\"etag-stale-size\"".to_string();
            obj.datamap = "spooled".to_string();
        });
        let _ = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll size-mismatched spooled HEAD");
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_etag(bucket, key)
            .is_none());

        // 3. Size-matching uncommitted spooled HEAD hydrates `etag-v2-spool` with empty `data_map`.
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), key.to_string()))
                .unwrap();
            obj.bytes = vec![0x33; 128];
            obj.file_length = 128;
            obj.etag = "\"etag-v2-spool\"".to_string();
            obj.datamap = "spooled".to_string();
        });
        let _ = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll matching spooled HEAD");
        assert_eq!(
            session
                .read_inner()
                .oob_state
                .lookup_hydrated_etag(bucket, key)
                .as_deref(),
            Some("etag-v2-spool")
        );
        assert!(session
            .read_inner()
            .oob_state
            .lookup_hydrated_coordinates(bucket, key)
            .is_some_and(|c| !crate::s3_utils::is_committed_datamap(&c.data_map)));

        // 4. Newly committed `dm-v2` / `etag-v2` HEAD hydrates cleanly.
        srv.with_store(|st| {
            let obj = st
                .objects
                .get_mut(&(bucket.to_string(), key.to_string()))
                .unwrap();
            obj.etag = "\"etag-v2\"".to_string();
            obj.datamap = "autonomi://dm-v2".to_string();
        });
        let updates_v2 = session_fetch_pending_datamaps(&session, Some(bucket.to_string()))
            .expect("poll committed v2 HEAD");
        assert_eq!(updates_v2.len(), 1);
        assert_eq!(updates_v2[0].data_map, "autonomi://dm-v2");
        let hydrated = session
            .read_inner()
            .oob_state
            .lookup_hydrated_coordinates(bucket, key)
            .expect("v2 HEAD coordinates hydrated");
        assert_eq!(hydrated.data_map, "autonomi://dm-v2");
        assert_eq!(hydrated.etag, "etag-v2");

        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    }

    #[test]
    fn remote_devnet_endpoint_skips_mainnet_p2p_and_returns_unverified_no_udp() {
        use crate::s3_client::{
            clear_devnet_gateway_flag_for_endpoint, record_devnet_gateway_flag_for_endpoint,
        };
        use crate::transfer_engine::oob_router::check_oob_bootstrap_available;
        use crate::transfer_engine::vault_epoch::{
            verify_committed_datamap_spot_check, VaultCommitDisposition,
        };

        let remote_ep = "https://devnet-test.s3nomi.example";
        clear_devnet_gateway_flag_for_endpoint(remote_ep);
        assert!(
            check_oob_bootstrap_available(remote_ep, &[]).expect("non-devnet remote allowed"),
            "remote endpoint without devnet header remains OOB-eligible"
        );

        record_devnet_gateway_flag_for_endpoint(remote_ep, true);
        assert!(
            !check_oob_bootstrap_available(remote_ep, &[]).expect("devnet remote falls back"),
            "remote devnet gateway without custom seeds must skip Mainnet P2P"
        );
        let disp = verify_committed_datamap_spot_check(
            remote_ep,
            &[],
            "autonomi://fake-devnet-datamap-without-mainnet-peers",
            0,
            64,
            None,
        )
        .expect("remote devnet verify-on-commit degrades cleanly");
        assert_eq!(disp, VaultCommitDisposition::CommittedUnverifiedNoUdp);

        // With explicit valid custom seeds, bootstrap remains eligible.
        let custom = vec!["/ip4/1.1.1.1/udp/10000/quic".to_string()];
        assert!(
            check_oob_bootstrap_available(remote_ep, &custom)
                .expect("custom seeds stay eligible on remote devnet"),
            "custom remote devnet seeds override fallback"
        );

        clear_devnet_gateway_flag_for_endpoint(remote_ep);
    }

    #[test]
    fn promotes_external_ciphertext_to_standalone_without_double_encryption() {
        use crate::api::payload::MAX_PAYLOAD_BUFFER_BYTES;
        use crate::crypto_v3::ENVELOPE_MAGIC_V3;
        use crate::errors::S3nomiErrorCode;
        use crate::test_support::mock_s3::{HookAction, MockHttpResponse, StoredMockObject};
        use crate::transfer_engine::session_promote_raw_ciphertext_object_to_standalone;
        use std::sync::Mutex;

        let bucket = "raw-share-bkt";
        let key = "external/secret.age";
        let raw_age_bytes: Vec<u8> = (0..4096).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        assert!(!raw_age_bytes.starts_with(&ENVELOPE_MAGIC_V3));

        let captured_put_body: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let captured_put_ct: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_put_sync: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_put_standalone: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured_put_tool_meta: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let body_clone = Arc::clone(&captured_put_body);
        let ct_clone = Arc::clone(&captured_put_ct);
        let sync_clone = Arc::clone(&captured_put_sync);
        let standalone_clone = Arc::clone(&captured_put_standalone);
        let meta_clone = Arc::clone(&captured_put_tool_meta);

        let srv = TestS3Server::with_hook(move |req, _store| {
            if req.method == "HEAD" && req.path == format!("/{bucket}/{key}") {
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_header("ETag", "\"raw-age-etag-1\"")
                        .with_header("Content-Length", "4096")
                        .with_header("Content-Type", "application/x-age-encrypted")
                        .with_header("x-amz-meta-datamap", "autonomi://batched-dm")
                        .with_header("x-amz-meta-batch-offset", "128")
                        .with_header("x-amz-meta-file-length", "4096")
                        .with_header("x-amz-meta-standalone", "false")
                        .with_header("x-amz-meta-x-amz-key", "age-x25519")
                        .with_header("x-amz-meta-tool", "age-cli"),
                );
            }
            if req.method == "HEAD" && req.path == format!("/{bucket}/external/huge.age") {
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_header("ETag", "\"huge-etag\"")
                        .with_header(
                            "Content-Length",
                            (MAX_PAYLOAD_BUFFER_BYTES as u64 + 1).to_string(),
                        ),
                );
            }
            if req.method == "PUT" && req.path == format!("/{bucket}/{key}") {
                *body_clone.lock().unwrap() = Some(req.body.clone());
                *ct_clone.lock().unwrap() = req.header("content-type").map(ToString::to_string);
                *sync_clone.lock().unwrap() = req.header("x-s3nomi-sync").map(ToString::to_string);
                *standalone_clone.lock().unwrap() =
                    req.header("x-s3nomi-standalone").map(ToString::to_string);
                *meta_clone.lock().unwrap() =
                    req.header("x-amz-meta-tool").map(ToString::to_string);
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_header("ETag", "\"promoted-etag-2\"")
                        .with_header("x-amz-meta-datamap", "autonomi://standalone-dm-2")
                        .with_header("x-amz-meta-batch-offset", "0")
                        .with_header("x-amz-meta-file-length", req.body.len().to_string())
                        .with_header("x-amz-meta-standalone", "true"),
                );
            }
            HookAction::Delegate
        });

        srv.with_store(|st| {
            st.buckets.insert(bucket.to_string());
            let mut user_metadata = std::collections::BTreeMap::new();
            user_metadata.insert("x-amz-meta-x-amz-key".to_string(), "age-x25519".to_string());
            user_metadata.insert("x-amz-meta-tool".to_string(), "age-cli".to_string());
            st.objects.insert(
                (bucket.to_string(), key.to_string()),
                StoredMockObject {
                    key: key.to_string(),
                    bytes: raw_age_bytes.clone(),
                    etag: "\"raw-age-etag-1\"".to_string(),
                    datamap: "autonomi://batched-dm".to_string(),
                    batch_offset: 128,
                    file_length: raw_age_bytes.len() as u64,
                    standalone: false,
                    last_modified: "2026-12-20 12:00:00".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata,
                },
            );
        });

        let mut cfg = ConnectionConfig::default_config();
        cfg.endpoint = srv.endpoint();
        cfg.tenant = "raw-tenant".to_string();
        cfg.bucket = bucket.to_string();
        cfg.access_key = "AK_RAW".to_string();
        cfg.secret_key = "SK_RAW".to_string();
        cfg.passphrase = "Correct Horse Battery Staple 42!".to_string();
        let session = S3nomiSession::new(cfg);
        session.set_object_path_encryption_mode(
            crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
        );
        session.set_gateway_session_active(true);

        // Oversized external ciphertext is rejected via HEAD before issuing any GET.
        let too_big_err = session_promote_raw_ciphertext_object_to_standalone(
            &session,
            "external/huge.age",
            Some(bucket.to_string()),
        )
        .unwrap_err();
        assert_eq!(too_big_err.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
        assert!(
            !srv.recorded_requests()
                .iter()
                .any(|r| r.method == "GET" && r.path == format!("/{bucket}/external/huge.age")),
            "must reject >64 MiB object via HEAD before downloading"
        );

        // Valid external ciphertext is uploaded verbatim without S3N\x03 wrapping.
        let promoted = session_promote_raw_ciphertext_object_to_standalone(
            &session,
            key,
            Some(bucket.to_string()),
        )
        .expect("raw external ciphertext promoted cleanly");
        assert!(promoted.is_standalone);
        assert_eq!(promoted.data_map, "autonomi://standalone-dm-2");

        let uploaded = captured_put_body.lock().unwrap().clone().expect("PUT body");
        assert_eq!(uploaded, raw_age_bytes);
        assert!(!uploaded.starts_with(&ENVELOPE_MAGIC_V3));
        assert_eq!(
            captured_put_ct.lock().unwrap().as_deref(),
            Some("application/x-age-encrypted")
        );
        assert_eq!(captured_put_sync.lock().unwrap().as_deref(), Some("true"));
        assert_eq!(
            captured_put_standalone.lock().unwrap().as_deref(),
            Some("true")
        );
        assert_eq!(
            captured_put_tool_meta.lock().unwrap().as_deref(),
            Some("age-cli")
        );
    }

    #[test]
    fn offline_manifest_recovery_routes_downloads_and_previews_fail_closed_under_privacy_proxy() {
        use crate::transfer_engine::oob_router::resolve_web_object_read_plan_for_session;
        use crate::transfer_engine::single_transfer::{
            session_download_first_chunk_preview, session_download_object_to_payload,
        };

        let tenant = "tenant-offline-proxy";
        let bucket = "rec-proxy-b";
        let passphrase = "OfflineProxyPass!2026";
        let plaintext = b"sovereign offline recovery payload protected from UDP leaks";
        let key = crate::crypto_v3::derive_key_from_passphrase_sync(passphrase, tenant)
            .expect("derive key");
        let wire =
            seal_raw_object_bytes(Zeroizing::new(plaintext.to_vec()), key).expect("encrypt v3");

        let fetcher = Arc::new(SpotTestChunkFetcher::new());
        let (dm_uri, batch_offset) = fetcher.store_padded_wire(&wire);

        let recovery_session = S3nomiSession::new(ConnectionConfig::default_config());
        let offline_ndjson = format!(
            "{{\"key\":\"secret.txt\",\"size\":{},\"etag\":\"e-rec\",\"datamap\":{},\"batch_offset\":{},\"file_length\":{}}}\n",
            wire.len(),
            serde_json::to_string(&dm_uri).unwrap(),
            batch_offset,
            wire.len()
        );
        recovery_session
            .mount_offline_manifest_recovery_from_bytes(
                offline_ndjson.into_bytes(),
                bucket.to_string(),
                tenant.to_string(),
                passphrase.to_string(),
                false,
            )
            .expect("mount offline recovery");

        let _oob_guard = TestOobFetcherGuard::install(fetcher.clone());
        fetcher.calls.store(0, Ordering::SeqCst);

        // 1. Global explicit privacy_proxy_read blocks native route, web route, download, preview, and WebOobStreamProcessorCore.
        {
            let _proxy_guard = PrivacyProxyTestGuard::enable();
            assert_eq!(
                match resolve_read_route_for_session(
                    &recovery_session,
                    "secret.txt",
                    None,
                    false,
                    true,
                ) {
                    Err(e) => e.code,
                    Ok(_) => panic!("expected OutOfBandUdpBlocked for native route"),
                },
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                resolve_web_object_read_plan_for_session(
                    &recovery_session,
                    "secret.txt",
                    None,
                    false
                )
                .unwrap_err()
                .code,
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                session_download_object_to_payload(&recovery_session, "secret.txt", None)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                session_download_first_chunk_preview(&recovery_session, "secret.txt", None)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                WebOobStreamProcessorCore::begin_for_session(
                    &recovery_session,
                    "secret.txt",
                    None,
                    wire.len() as u64,
                    false,
                    None,
                )
                .err()
                .map(|e| e.code),
                Some(S3nomiErrorCode::OutOfBandUdpBlocked)
            );
            assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);
        }

        // 2. Per-session ui_prefs privacy_proxy_read also fails closed even when global explicit flag is false.
        {
            recovery_session.set_ui_privacy_proxy_read_only_for_tests(true);
            assert_eq!(
                match resolve_read_route_for_session(
                    &recovery_session,
                    "secret.txt",
                    None,
                    false,
                    true,
                ) {
                    Err(e) => e.code,
                    Ok(_) => panic!("expected OutOfBandUdpBlocked for per-session privacy proxy"),
                },
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                resolve_web_object_read_plan_for_session(
                    &recovery_session,
                    "secret.txt",
                    None,
                    false
                )
                .unwrap_err()
                .code,
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                session_download_object_to_payload(&recovery_session, "secret.txt", None)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                session_download_first_chunk_preview(&recovery_session, "secret.txt", None)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::OutOfBandUdpBlocked
            );
            assert_eq!(
                WebOobStreamProcessorCore::begin_for_session(
                    &recovery_session,
                    "secret.txt",
                    None,
                    wire.len() as u64,
                    false,
                    None,
                )
                .err()
                .map(|e| e.code),
                Some(S3nomiErrorCode::OutOfBandUdpBlocked)
            );
            assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);
            recovery_session.set_ui_privacy_proxy_read_only_for_tests(false);
        }

        // 3. Disabling privacy_proxy_read restores normal offline manifest recovery reads.
        let _pp_read = crate::s3_utils::privacy_proxy_test_read_lock();
        assert!(matches!(
            resolve_read_route_for_session(&recovery_session, "secret.txt", None, false, true)
                .expect("route allowed when privacy proxy disabled"),
            ObjectReadRoutePlan::CommittedOob { .. }
        ));
        let web_plan =
            resolve_web_object_read_plan_for_session(&recovery_session, "secret.txt", None, false)
                .expect("web plan allowed when privacy proxy disabled");
        assert_eq!(
            web_plan.route,
            crate::transfer_engine::oob_router::WebObjectReadRouteKind::CommittedOob
        );
        let payload = session_download_object_to_payload(&recovery_session, "secret.txt", None)
            .expect("download succeeds when privacy proxy disabled");
        assert_eq!(payload.into_bytes(), plaintext);
        assert!(fetcher.calls.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn connect_native_oob_fetcher_rejects_with_udp_blocked_under_privacy_proxy() {
        use crate::oob_read::global_oob_client_pool;
        use crate::s3_client::{
            explicit_proxy_allows_loopback_global, explicit_proxy_url_global,
            set_explicit_proxy_url_global, set_explicit_proxy_url_global_with_loopback,
        };
        use crate::transfer_engine::oob_router::connect_native_oob_fetcher;

        let fetcher = Arc::new(SpotTestChunkFetcher::new());
        let _oob_guard = TestOobFetcherGuard::install(fetcher.clone());

        let count_before = global_oob_client_pool().pooled_client_count();

        // 1. Explicit global privacy_proxy_read blocks all endpoints.
        {
            let _proxy_guard = PrivacyProxyTestGuard::enable();
            for endpoint in [
                Some("https://s3.s3nomi.net"),
                Some("http://127.0.0.1:9120"),
                Some(""),
                None,
            ] {
                let err = match connect_native_oob_fetcher(endpoint, &[]) {
                    Ok(_) => panic!("expected OutOfBandUdpBlocked for endpoint {endpoint:?}"),
                    Err(e) => e,
                };
                assert_eq!(err.code, S3nomiErrorCode::OutOfBandUdpBlocked);
            }
            assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);
            assert_eq!(global_oob_client_pool().pooled_client_count(), count_before);
        }

        // 2. Loopback endpoint paired with remote custom seeds must fail closed under an active
        //    proxy (HTTPS_PROXY or explicit proxy) even when explicit_privacy_proxy_read_global()
        //    is false.
        {
            struct ActiveProxyRestoreGuard {
                _pp_lock: std::sync::RwLockWriteGuard<'static, ()>,
                saved_explicit_pp: bool,
                saved_https_proxy: Option<std::ffi::OsString>,
                saved_explicit_proxy: Option<(String, bool)>,
            }
            impl Drop for ActiveProxyRestoreGuard {
                fn drop(&mut self) {
                    match self.saved_https_proxy.take() {
                        Some(v) => std::env::set_var("HTTPS_PROXY", v),
                        None => std::env::remove_var("HTTPS_PROXY"),
                    }
                    match self.saved_explicit_proxy.take() {
                        Some((url, allow_loopback)) => {
                            let _ = set_explicit_proxy_url_global_with_loopback(
                                Some(&url),
                                allow_loopback,
                            );
                        }
                        None => {
                            let _ = set_explicit_proxy_url_global(None);
                        }
                    }
                    set_privacy_proxy_read_global(self.saved_explicit_pp);
                }
            }

            let pp_lock = crate::s3_utils::privacy_proxy_test_write_lock();
            let _restore = ActiveProxyRestoreGuard {
                _pp_lock: pp_lock,
                saved_explicit_pp: explicit_privacy_proxy_read_global(),
                saved_https_proxy: std::env::var_os("HTTPS_PROXY"),
                saved_explicit_proxy: explicit_proxy_url_global()
                    .map(|u| (u, explicit_proxy_allows_loopback_global())),
            };
            set_privacy_proxy_read_global(false);
            let _ = set_explicit_proxy_url_global(None);
            std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");

            assert!(!explicit_privacy_proxy_read_global());
            let remote_seed = vec!["/ip4/198.51.100.10/udp/12000/quic-v1".to_string()];
            let err_env =
                match connect_native_oob_fetcher(Some("http://127.0.0.1:9120"), &remote_seed) {
                    Ok(_) => panic!(
                        "expected OutOfBandUdpBlocked for loopback endpoint + remote custom_seeds under HTTPS_PROXY"
                    ),
                    Err(e) => e,
                };
            assert_eq!(err_env.code, S3nomiErrorCode::OutOfBandUdpBlocked);

            std::env::remove_var("HTTPS_PROXY");
            set_explicit_proxy_url_global(Some("socks5h://127.0.0.1:9050"))
                .expect("set explicit proxy");
            assert!(!explicit_privacy_proxy_read_global());
            let err_explicit =
                match connect_native_oob_fetcher(Some("http://127.0.0.1:9120"), &remote_seed) {
                    Ok(_) => panic!(
                        "expected OutOfBandUdpBlocked for loopback endpoint + remote custom_seeds under explicit proxy"
                    ),
                    Err(e) => e,
                };
            assert_eq!(err_explicit.code, S3nomiErrorCode::OutOfBandUdpBlocked);
            assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);
            assert_eq!(global_oob_client_pool().pooled_client_count(), count_before);
        }
    }
}

mod tenant_sealed_datamap_and_blind_chunks_tests {
    use super::super::manifest_archive::{
        export_manifest_entries_to_bytes, import_offline_manifest_from_bytes, ManifestArchiveFormat,
    };
    use super::super::oob_router::{
        resolve_read_route_for_session, ObjectReadRoutePlan, TestOobFetcherGuard,
    };
    use super::super::single_transfer::{
        session_download_first_chunk_preview, session_download_object_to_payload,
    };
    use super::super::streaming_download::session_begin_streaming_download;
    use super::super::vault_epoch::{
        verify_committed_datamap_spot_check_with_key, VaultCommitDisposition,
    };
    use crate::api::client::config::{BucketVaultStatus, ConnectionConfig};
    use crate::api::client::session::S3nomiSession;
    use crate::crypto_v3::{
        build_vault_canary_v3, derive_object_path_bind_tag_hex, derive_tenant_datamap_keypair_v1,
        seal_single_chunk_v3_slice, seal_tenant_datamap_v1, seal_v3_in_place,
        DEFAULT_STREAM_CHUNK_SHIFT, ENVELOPE_HEADER_LEN,
    };
    use crate::errors::{S3nomiError, S3nomiErrorCode};
    use crate::local_profile::ProfilePathMode;
    use crate::oob_read::ChunkFetcher;
    use crate::s3_client::{BucketDataMapPolicyMode, ManifestEntry, S3HttpClient};
    use crate::s3_utils::{
        explicit_privacy_proxy_read_global, set_privacy_proxy_read_global, VAULT_CANARY_OBJECT_KEY,
    };
    use crate::session_core::probe_or_init_bucket_vault_remote;
    use crate::test_support::mock_s3::{MockBucketDataMapPolicy, StoredMockObject, TestS3Server};
    use ant_core::data::XorName;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct PrivacyProxyGuard(bool);
    impl PrivacyProxyGuard {
        fn enable() -> Self {
            let prev = explicit_privacy_proxy_read_global();
            set_privacy_proxy_read_global(true);
            Self(prev)
        }
    }
    impl Drop for PrivacyProxyGuard {
        fn drop(&mut self) {
            set_privacy_proxy_read_global(self.0);
        }
    }

    struct LocalChunkFetcher {
        chunks: HashMap<XorName, Bytes>,
        force_udp_blocked: AtomicBool,
    }
    impl ChunkFetcher for LocalChunkFetcher {
        fn fetch_chunk<'a>(
            &'a self,
            addr: XorName,
        ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
            let blocked = self.force_udp_blocked.load(Ordering::Acquire);
            let out = if blocked {
                Err(S3nomiError::out_of_band_udp_blocked("UDP blocked"))
            } else {
                Ok(self.chunks.get(&addr).cloned())
            };
            Box::pin(async move { out })
        }
    }

    type SealedPayloadFixture = (
        Vec<u8>,
        String,
        String,
        HashMap<XorName, Bytes>,
        Vec<Vec<u8>>,
    );

    fn seal_payload_and_chunks(
        master_key: &[u8; 32],
        bucket: &str,
        key: &str,
        plaintext: &[u8],
    ) -> SealedPayloadFixture {
        let wire = if plaintext.len() <= (1 << DEFAULT_STREAM_CHUNK_SHIFT) {
            seal_single_chunk_v3_slice(plaintext, *master_key)
                .unwrap()
                .to_vec()
        } else {
            let mut buf = plaintext.to_vec();
            seal_v3_in_place(&mut buf, *master_key).unwrap();
            buf
        };
        let header: &[u8; ENVELOPE_HEADER_LEN] = wire[..ENVELOPE_HEADER_LEN]
            .try_into()
            .expect("32-byte header");
        let bind = derive_object_path_bind_tag_hex(master_key, bucket, key, header);
        let (dm, chunks) =
            self_encryption::encrypt(Bytes::from(wire.clone())).expect("self_encryption encrypt");
        let dm_json = serde_json::to_string(&dm).unwrap();
        let kp = derive_tenant_datamap_keypair_v1(master_key).unwrap();
        let sealed_bare = seal_tenant_datamap_v1(kp.pubkey(), &dm_json).unwrap();
        let mut map = HashMap::new();
        let mut raw_chunks = Vec::new();
        for c in chunks {
            let addr = self_encryption::hash::content_hash(&c.content).0;
            map.insert(addr, c.content.clone());
            raw_chunks.push(c.content.to_vec());
        }
        (wire, bind, sealed_bare.to_string(), map, raw_chunks)
    }

    #[test]
    fn vault_unlock_registers_datamap_pubkey_respects_gateway_interop_and_rejects_mismatch() {
        let srv = TestS3Server::start();
        let tenant = "tenant-dm-reg";
        let master_a = [0xA1u8; 32];
        let master_b = [0xB2u8; 32];
        let kp_a = derive_tenant_datamap_keypair_v1(&master_a).unwrap();
        let kp_b = derive_tenant_datamap_keypair_v1(&master_b).unwrap();

        let client = S3HttpClient::new(srv.endpoint(), "AK".into(), "SK".into());

        // 1. Unconfigured empty bucket registers pk_dm(A) and sends x-s3nomi-datamap-pubkey on canary PUT.
        srv.create_bucket("auto-reg");
        let status =
            match probe_or_init_bucket_vault_remote(&client, "auto-reg", tenant, master_a, true) {
                Ok(s) => s,
                Err(f) => panic!("auto-register pk_dm on empty bucket: {:?}", f.error),
            };
        assert_eq!(status, BucketVaultStatus::VerifiedExistingVault);
        let policy = client.get_bucket_datamap_policy("auto-reg").unwrap();
        assert_eq!(policy.mode, BucketDataMapPolicyMode::TenantSealed);
        assert_eq!(
            policy.fingerprint_hex.as_deref(),
            Some(kp_a.fingerprint_hex().as_str())
        );
        let canary_put = srv
            .recorded_requests()
            .into_iter()
            .find(|r| r.method == "PUT" && r.path == format!("/auto-reg/{VAULT_CANARY_OBJECT_KEY}"))
            .expect("canary PUT recorded");
        assert_eq!(
            canary_put.header("x-s3nomi-datamap-pubkey"),
            Some(kp_a.pubkey_b64().unwrap().as_str())
        );

        // 2. Explicit gateway_interop bucket omits x-s3nomi-datamap-pubkey on canary PUT.
        srv.create_bucket("interop-reg");
        srv.with_store(|st| {
            st.bucket_datamap_policies.insert(
                "interop-reg".to_string(),
                MockBucketDataMapPolicy::GatewayInterop,
            );
        });
        match probe_or_init_bucket_vault_remote(&client, "interop-reg", tenant, master_a, true) {
            Ok(_) => {}
            Err(f) => panic!("gateway_interop unlock succeeds: {:?}", f.error),
        }
        let interop_put = srv
            .recorded_requests()
            .into_iter()
            .find(|r| {
                r.method == "PUT" && r.path == format!("/interop-reg/{VAULT_CANARY_OBJECT_KEY}")
            })
            .expect("interop canary PUT recorded");
        assert!(interop_put.header("x-s3nomi-datamap-pubkey").is_none());

        // 3. Bucket with valid canary for master_a but conflicting server pk_dm(B) fails closed.
        srv.create_bucket("mismatch-reg");
        let canary_a = build_vault_canary_v3(master_a, "mismatch-reg", tenant).unwrap();
        srv.put_object(
            "mismatch-reg",
            VAULT_CANARY_OBJECT_KEY,
            canary_a.to_vec(),
            "spooled",
        );
        srv.with_store(|st| {
            st.bucket_datamap_policies.insert(
                "mismatch-reg".to_string(),
                MockBucketDataMapPolicy::TenantSealed {
                    pubkey: kp_b.pubkey_b64().unwrap(),
                    fingerprint_hex: kp_b.fingerprint_hex(),
                },
            );
        });
        let err = match probe_or_init_bucket_vault_remote(
            &client,
            "mismatch-reg",
            tenant,
            master_a,
            true,
        ) {
            Ok(s) => panic!("mismatched server pk_dm fingerprint must fail closed, got {s:?}"),
            Err(f) => f,
        };
        assert_eq!(err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(err.error.message.contains("fingerprint mismatch"));
    }

    #[test]
    fn tenant_sealed_datamap_passes_verify_on_commit_and_child_datamap_oob_read() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start();
        let bucket = "sealed-oob";
        let tenant = "tenant-sealed-oob";
        let master_key = [0x5Au8; 32];
        let wrong_key = [0xA5u8; 32];

        // > 13 MiB payload forces self_encryption Child DataMap.
        let large_plain: Vec<u8> = (0usize..(13 * 1024 * 1024 + 1024))
            .map(|i| ((i.wrapping_mul(17).wrapping_add(5)) & 0xFF) as u8)
            .collect();
        let (wire, bind, sealed_bare, chunk_map, _) =
            seal_payload_and_chunks(&master_key, bucket, "big.bin", &large_plain);
        let sealed_uri = format!("autonomi-sealed://{sealed_bare}");

        srv.with_store(|st| {
            let mut obj = StoredMockObject::new("big.bin", wire.clone(), sealed_uri.clone());
            obj.standalone = true;
            obj.s3n_bind = Some(bind.clone());
            st.put_object_record(bucket, obj);
        });

        let fetcher = Arc::new(LocalChunkFetcher {
            chunks: chunk_map,
            force_udp_blocked: AtomicBool::new(false),
        });
        let _guard = TestOobFetcherGuard::install(fetcher);

        // Verify-on-Commit succeeds with matching master_key and rejects missing/wrong key.
        let disp = verify_committed_datamap_spot_check_with_key(
            &srv.endpoint(),
            &[],
            &sealed_uri,
            0,
            wire.len() as u64,
            None,
            Some(&master_key),
        )
        .expect("verify-on-commit unseals s3dm1: and spot-checks chunk");
        assert_eq!(disp, VaultCommitDisposition::VerifiedViaOutOfBandP2p);

        let missing_err = verify_committed_datamap_spot_check_with_key(
            &srv.endpoint(),
            &[],
            &sealed_uri,
            0,
            wire.len() as u64,
            None,
            None,
        )
        .expect_err("missing master_key fails closed");
        assert_eq!(missing_err.code, S3nomiErrorCode::MissingVaultKey);

        let wrong_err = verify_committed_datamap_spot_check_with_key(
            &srv.endpoint(),
            &[],
            &sealed_uri,
            0,
            wire.len() as u64,
            None,
            Some(&wrong_key),
        )
        .expect_err("wrong master_key fails closed");
        assert_eq!(wrong_err.code, S3nomiErrorCode::AeadDecryptionFailed);

        // Full > 13 MiB Child-DataMap download via P2P oob_read.
        let session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: tenant.into(),
                bucket: bucket.into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            master_key,
        );
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);
        let payload = session_download_object_to_payload(&session, "big.bin", None)
            .expect("P2P download of s3dm1: Child-DataMap succeeds");
        assert_eq!(payload.get_data(), large_plain.as_slice());

        let get_object_calls = srv
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/big.bin"))
            .count();
        assert_eq!(get_object_calls, 0);
    }

    #[test]
    fn tenant_sealed_datamap_privacy_proxy_and_udp_blocked_stream_via_blind_chunks_only() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start();
        let bucket = "sealed-blind";
        let tenant = "tenant-sealed-blind";
        let master_key = [0x33u8; 32];
        let plaintext = b"Top-secret sovereign payload read exclusively via blind chunks!".to_vec();
        let (wire, bind, sealed_bare, chunk_map, raw_chunks) =
            seal_payload_and_chunks(&master_key, bucket, "secret.txt", &plaintext);
        let sealed_uri = format!("autonomi-sealed://{sealed_bare}");

        srv.with_store(|st| {
            let mut obj = StoredMockObject::new("secret.txt", wire.clone(), sealed_uri.clone());
            obj.standalone = true;
            obj.s3n_bind = Some(bind);
            st.put_object_record(bucket, obj);
            for c in raw_chunks {
                st.store_blind_chunk(c);
            }
        });

        let session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: tenant.into(),
                bucket: bucket.into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            master_key,
        );
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);

        // 1. Privacy Proxy Read: zero P2P calls, zero GetObject calls, 100% blind /_s3nomi/chunks/.
        {
            let _proxy = PrivacyProxyGuard::enable();
            let route = resolve_read_route_for_session(&session, "secret.txt", None, false, true)
                .expect("route resolved");
            assert!(matches!(
                route,
                ObjectReadRoutePlan::BlindGatewayChunks {
                    legacy_get_object_fallback: None,
                    ..
                }
            ));
            let mem = session_download_object_to_payload(&session, "secret.txt", None)
                .expect("privacy proxy blind chunk download");
            assert_eq!(mem.get_data(), plaintext.as_slice());

            let preview = session_download_first_chunk_preview(&session, "secret.txt", None)
                .expect("privacy proxy blind chunk preview");
            assert_eq!(preview.get_data(), plaintext.as_slice());

            let core = session_begin_streaming_download(&session, "secret.txt", None)
                .expect("privacy proxy streaming download begin");
            let streamed = core
                .read_next_chunk()
                .expect("stream chunk")
                .expect("bytes");
            assert_eq!(streamed, plaintext);
        }

        // 2. OutOfBandUdpBlocked fallback: zero GetObject calls, reads via /_s3nomi/chunks/.
        let blocked_fetcher = Arc::new(LocalChunkFetcher {
            chunks: chunk_map,
            force_udp_blocked: AtomicBool::new(true),
        });
        let _oob_guard = TestOobFetcherGuard::install(blocked_fetcher);
        let udp_fb = session_download_object_to_payload(&session, "secret.txt", None)
            .expect("UDP blocked blind chunk fallback");
        assert_eq!(udp_fb.get_data(), plaintext.as_slice());

        let reqs = srv.recorded_requests();
        assert_eq!(
            reqs.iter()
                .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/secret.txt"))
                .count(),
            0,
            "s3dm1: objects must NEVER issue GetObject"
        );
        assert!(
            reqs.iter()
                .any(|r| r.method == "GET" && r.path.starts_with("/_s3nomi/chunks/")),
            "expected blind /_s3nomi/chunks/ fetches"
        );
    }

    #[test]
    fn offline_manifest_export_preserves_opaque_sealed_datamap_and_recovery_unseals_in_ram() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let master_key = [0x66u8; 32];
        let bucket = "offline-sealed";
        let tenant = "tenant-offline-sealed";
        let plaintext = b"Offline manifest recovery payload sealed under s3dm1".to_vec();
        let (wire, bind, sealed_bare, chunk_map, _) =
            seal_payload_and_chunks(&master_key, bucket, "rescue.txt", &plaintext);

        let entry = ManifestEntry {
            key: "rescue.txt".to_string(),
            size: wire.len() as u64,
            etag: String::new(),
            datamap: format!("autonomi-sealed://{sealed_bare}"),
            batch_offset: 0,
            file_length: wire.len() as u64,
            created_at: "2026-12-26T00:00:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            standalone: true,
            s3n_bind: Some(bind),
        };

        // 1. Plain .ndjson export preserves raw "s3dm1:" and leaks zero "autonomi://" chunk JSON.
        let (ndjson_bytes, ndjson_summary) = export_manifest_entries_to_bytes(
            vec![entry.clone()],
            ManifestArchiveFormat::PlainNdjson,
            None,
            None,
        )
        .unwrap();
        assert_eq!(ndjson_summary.exported_entries, 1);
        let ndjson_text = String::from_utf8(ndjson_bytes.clone()).unwrap();
        assert!(ndjson_text.contains("\"s3dm1:"));
        assert!(!ndjson_text.contains("autonomi://"));
        assert!(!ndjson_text.contains("chunk_identifiers"));

        // 2. Sealed .s3nomi-manifest.v3 export round-trips verbatim opaque "s3dm1:".
        let (v3_bytes, v3_summary) = export_manifest_entries_to_bytes(
            vec![entry],
            ManifestArchiveFormat::SealedV3,
            Some(master_key),
            None,
        )
        .unwrap();
        assert_eq!(v3_summary.exported_entries, 1);
        let imported =
            import_offline_manifest_from_bytes(&v3_bytes, Some(master_key), None, None).unwrap();
        assert_eq!(imported.objects.len(), 1);
        let rec = &imported.objects[0];
        assert!(crate::s3_utils::is_tenant_sealed_datamap(&rec.data_map));
        assert!(rec.data_map.starts_with("autonomi-sealed://s3dm1:"));

        // 3. Offline recovery session unseals s3dm1: strictly in RAM and decrypts via P2P.
        let fetcher = Arc::new(LocalChunkFetcher {
            chunks: chunk_map,
            force_udp_blocked: AtomicBool::new(false),
        });
        let _oob_guard = TestOobFetcherGuard::install(fetcher);

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: String::new(),
            tenant: tenant.into(),
            bucket: bucket.into(),
            access_key: String::new(),
            secret_key: String::new(),
            passphrase: String::new(),
        });
        session
            .mount_offline_manifest_recovery_with_prederived_key_from_bytes(
                ndjson_bytes,
                bucket.to_string(),
                tenant.to_string(),
                master_key,
                Some(ProfilePathMode::Cleartext),
                false,
            )
            .expect("mount offline ndjson with s3dm1:");
        let recovered = session_download_object_to_payload(&session, "rescue.txt", None)
            .expect("offline recovery unseals s3dm1: in RAM");
        assert_eq!(recovered.get_data(), plaintext.as_slice());
    }

    #[test]
    fn legacy_gateway_without_blind_chunks_falls_back_only_for_unsealed_objects() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start();
        let bucket = "legacy-fb";
        let tenant = "tenant-legacy-fb";
        let master_key = [0x44u8; 32];
        let plaintext = b"Legacy gateway compatibility check bytes".to_vec();

        let (wire, bind_u, sealed_bare, _chunk_map, _raw_chunks) =
            seal_payload_and_chunks(&master_key, bucket, "unsealed.bin", &plaintext);
        let wire_hdr: &[u8; ENVELOPE_HEADER_LEN] = wire[..ENVELOPE_HEADER_LEN]
            .try_into()
            .expect("32-byte header");
        let bind_s = derive_object_path_bind_tag_hex(&master_key, bucket, "sealed.bin", wire_hdr);
        let unsealed_json =
            crate::crypto_v3::open_tenant_sealed_datamap_v1(&master_key, &sealed_bare).unwrap();
        let unsealed_uri = format!("autonomi://{}", unsealed_json.as_str());
        let sealed_uri = format!("autonomi-sealed://{sealed_bare}");

        srv.with_store(|st| {
            st.blind_chunks_disabled = true;
            let mut u = StoredMockObject::new("unsealed.bin", wire.clone(), unsealed_uri);
            u.standalone = true;
            u.s3n_bind = Some(bind_u);
            st.put_object_record(bucket, u);

            let mut s = StoredMockObject::new("sealed.bin", wire.clone(), sealed_uri);
            s.standalone = true;
            s.s3n_bind = Some(bind_s);
            st.put_object_record(bucket, s);
        });

        let session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: tenant.into(),
                bucket: bucket.into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            master_key,
        );
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);

        let _proxy = PrivacyProxyGuard::enable();

        // Unsealed autonomi:// falls back to GetObject when gateway returns 501 on /_s3nomi/chunks/.
        let ok_unsealed = session_download_object_to_payload(&session, "unsealed.bin", None)
            .expect("unsealed falls back to GetObject on 501");
        assert_eq!(ok_unsealed.get_data(), plaintext.as_slice());

        // Sealed s3dm1: NEVER falls back to GetObject!
        let err_sealed = session_download_object_to_payload(&session, "sealed.bin", None)
            .expect_err("s3dm1: must never fall back to GetObject");
        assert!(err_sealed.message.contains("501"));
        let sealed_get_calls = srv
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/sealed.bin"))
            .count();
        assert_eq!(sealed_get_calls, 0);
    }

    #[test]
    fn raw_ciphertext_download_and_stream_of_tenant_sealed_object_unseals_datamap_when_unlocked() {
        use crate::transfer_engine::{
            session_begin_streaming_download_mode, session_download_object_to_path_mode,
            session_download_object_to_payload_mode,
        };
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start();
        let bucket = "sealed-raw-dl";
        let tenant = "tenant-sealed-raw-dl";
        let master_key = [0x77u8; 32];
        let plaintext = b"Raw ciphertext passthrough payload behind s3dm1 envelope!".to_vec();
        let (wire, bind, sealed_bare, _chunk_map, raw_chunks) =
            seal_payload_and_chunks(&master_key, bucket, "cipher.bin", &plaintext);
        let sealed_uri = format!("autonomi-sealed://{sealed_bare}");

        srv.with_store(|st| {
            let mut obj = StoredMockObject::new("cipher.bin", wire.clone(), sealed_uri);
            obj.standalone = true;
            obj.s3n_bind = Some(bind);
            st.put_object_record(bucket, obj);
            for c in raw_chunks {
                st.store_blind_chunk(c);
            }
        });

        let session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: tenant.into(),
                bucket: bucket.into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            master_key,
        );
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);

        let _proxy = PrivacyProxyGuard::enable();

        let raw_payload =
            session_download_object_to_payload_mode(&session, "cipher.bin", None, true)
                .expect("unlocked vault raw ciphertext payload download of s3dm1: succeeds");
        assert_eq!(raw_payload.get_data(), wire.as_slice());

        let core = session_begin_streaming_download_mode(&session, "cipher.bin", None, true)
            .expect("unlocked vault raw ciphertext stream begin of s3dm1: succeeds");
        let streamed_wire = core
            .read_next_chunk()
            .expect("read raw wire chunk")
            .expect("raw wire bytes");
        assert_eq!(streamed_wire, wire);
        assert!(core.read_next_chunk().expect("stream eof").is_none());

        let temp_target =
            std::env::temp_dir().join(format!("s3nomi-raw-sealed-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&temp_target);
        let dl_path = session_download_object_to_path_mode(
            &session,
            "cipher.bin",
            temp_target.to_str().unwrap(),
            true,
            None,
            true,
        )
        .expect("unlocked vault raw ciphertext path download of s3dm1: succeeds");
        let disk_wire = std::fs::read(&dl_path).expect("read downloaded raw ciphertext");
        let _ = std::fs::remove_file(&temp_target);
        assert_eq!(disk_wire, wire);

        // Locked/keyless session fails closed with MissingVaultKey on s3dm1: raw download.
        let locked_session = S3nomiSession::new(ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: tenant.into(),
            bucket: bucket.into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        });
        locked_session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);
        let locked_err =
            session_download_object_to_payload_mode(&locked_session, "cipher.bin", None, true)
                .expect_err("keyless session must fail closed on s3dm1: raw download");
        assert_eq!(locked_err.code, S3nomiErrorCode::MissingVaultKey);

        let get_object_calls = srv
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/cipher.bin"))
            .count();
        assert_eq!(get_object_calls, 0);
    }

    #[test]
    fn uncached_tenant_sealed_object_discovers_via_head_and_streams_blind_chunks_without_proxy() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start();
        let bucket = "sealed-uncached";
        let tenant = "tenant-sealed-uncached";
        let master_key = [0x88u8; 32];
        let plaintext = b"Uncached direct download discovered via HEAD metadata!".to_vec();
        let (wire, bind, sealed_bare, _chunk_map, raw_chunks) =
            seal_payload_and_chunks(&master_key, bucket, "direct.bin", &plaintext);
        let sealed_uri = format!("autonomi-sealed://{sealed_bare}");

        srv.with_store(|st| {
            let mut obj = StoredMockObject::new("direct.bin", wire.clone(), sealed_uri);
            obj.standalone = true;
            obj.s3n_bind = Some(bind);
            st.put_object_record(bucket, obj);
            for c in raw_chunks {
                st.store_blind_chunk(c);
            }
        });

        let prev_proxy = explicit_privacy_proxy_read_global();
        set_privacy_proxy_read_global(false);
        struct RestoreProxy(bool);
        impl Drop for RestoreProxy {
            fn drop(&mut self) {
                set_privacy_proxy_read_global(self.0);
            }
        }
        let _restore_proxy = RestoreProxy(prev_proxy);

        // Fresh unlocked session with empty catalog (no listing performed) and no privacy proxy.
        let session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: tenant.into(),
                bucket: bucket.into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            master_key,
        );
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);

        let payload = session_download_object_to_payload(&session, "direct.bin", None)
            .expect("uncached s3dm1: direct download discovers via HEAD and uses blind chunks");
        assert_eq!(payload.get_data(), plaintext.as_slice());

        let reqs = srv.recorded_requests();
        assert!(
            reqs.iter()
                .any(|r| r.method == "HEAD" && r.path == format!("/{bucket}/direct.bin")),
            "expected HEAD discovery probe for uncached object on v3 vault"
        );
        assert!(
            reqs.iter()
                .any(|r| r.method == "GET" && r.path.starts_with("/_s3nomi/chunks/")),
            "expected blind /_s3nomi/chunks/ fetch"
        );
        assert_eq!(
            reqs.iter()
                .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/direct.bin"))
                .count(),
            0,
            "uncached s3dm1: object must NEVER issue GetObject"
        );
    }

    #[test]
    fn sync_bucket_datamap_policy_rejects_spoofed_put_responses_and_matches_status_strictly() {
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
        };
        use crate::session_core::vault_auth::sync_bucket_datamap_policy_remote_for_test;
        use crate::test_support::mock_s3::MockHttpResponse;

        let srv = TestS3Server::start();
        let master_a = [0x91u8; 32];
        let kp_a = derive_tenant_datamap_keypair_v1(&master_a).unwrap();
        let client = S3HttpClient::new(srv.endpoint(), "AK_HRD".into(), "SK_HRD".into());

        // 0. Invalid/zero master key fails closed instead of silently returning Ok(http_client).
        let err_zero =
            match sync_bucket_datamap_policy_remote_for_test(&client, "zero-key", &[0u8; 32], true)
            {
                Ok(_) => panic!("zero master key must fail closed"),
                Err(f) => f,
            };
        assert_eq!(err_zero.error.code, S3nomiErrorCode::MissingVaultKey);

        // 1. PUT returning unexpected mode (gateway_interop instead of tenant_sealed) fails closed and is not cached.
        srv.create_bucket("bad-mode");
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "bad-mode",
                    "mode": "unconfigured",
                })
                .to_string(),
            ),
        );
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "bad-mode",
                    "mode": "gateway_interop",
                })
                .to_string(),
            ),
        );
        let err_mode = match sync_bucket_datamap_policy_remote_for_test(
            &client, "bad-mode", &master_a, true,
        ) {
            Ok(_) => panic!("unexpected PUT policy mode must fail closed"),
            Err(f) => f,
        };
        assert_eq!(err_mode.error.code, S3nomiErrorCode::AuthFailed);
        assert!(cached_bucket_datamap_policy(&srv.endpoint(), "AK_HRD", "bad-mode").is_none());

        // 2. PUT returning mismatched fingerprint_hex fails closed and is not cached.
        srv.create_bucket("bad-fp");
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "bad-fp",
                    "mode": "unconfigured",
                })
                .to_string(),
            ),
        );
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "bad-fp",
                    "mode": "tenant_sealed",
                    "pubkey": kp_a.pubkey_b64().unwrap(),
                    "fingerprint_hex": "00000000000000000000000000000000",
                })
                .to_string(),
            ),
        );
        let err_fp =
            match sync_bucket_datamap_policy_remote_for_test(&client, "bad-fp", &master_a, true) {
                Ok(_) => panic!("mismatched PUT fingerprint must fail closed"),
                Err(f) => f,
            };
        assert_eq!(err_fp.error.code, S3nomiErrorCode::AuthFailed);
        assert!(cached_bucket_datamap_policy(&srv.endpoint(), "AK_HRD", "bad-fp").is_none());

        // 3. GET returning HTTP 500 with body containing "501" / "405" substrings is NOT treated as unsupported.
        srv.create_bucket("fake-501-get");
        srv.enqueue_response(
            MockHttpResponse::status(500)
                .with_json(r#"{"code":"Internal","error":"upstream timeout 5010ms code 4059"}"#),
        );
        let err_get_500 = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "fake-501-get",
            &master_a,
            true,
        ) {
            Ok(_) => panic!("500 containing 501/405 substring must fail closed"),
            Err(f) => f,
        };
        assert_eq!(err_get_500.error.code, S3nomiErrorCode::Internal);

        // 4. PUT returning HTTP 500 with body containing "501" / "405" substrings is NOT swallowed.
        srv.create_bucket("fake-501-put");
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "fake-501-put",
                    "mode": "unconfigured",
                })
                .to_string(),
            ),
        );
        srv.enqueue_response(
            MockHttpResponse::status(500)
                .with_json(r#"{"code":"Internal","error":"upstream timeout 5010ms code 4059"}"#),
        );
        let err_put_500 = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "fake-501-put",
            &master_a,
            true,
        ) {
            Ok(_) => panic!("PUT 500 containing 501/405 substring must fail closed"),
            Err(f) => f,
        };
        assert_eq!(err_put_500.error.code, S3nomiErrorCode::Internal);

        // 5. Real HTTP 501 on GET still degrades gracefully on legacy gateways.
        srv.create_bucket("legacy-501");
        srv.enqueue_response(MockHttpResponse::status(501));
        match sync_bucket_datamap_policy_remote_for_test(&client, "legacy-501", &master_a, true) {
            Ok(updated) => assert_eq!(
                updated.datamap_pubkey(),
                Some(kp_a.pubkey_b64().unwrap().as_str())
            ),
            Err(f) => panic!("real 501 should degrade gracefully: {:?}", f.error),
        }

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_HRD");
    }

    #[test]
    fn sync_bucket_datamap_policy_rejects_downgrade_mismatched_pubkey_and_spoofed_409() {
        use crate::crypto_v3::derive_tenant_datamap_keypair_v1;
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
            record_bucket_datamap_policy, BucketDataMapPolicyMode,
        };
        use crate::session_core::vault_auth::sync_bucket_datamap_policy_remote_for_test;
        use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

        let srv = TestS3Server::start();
        let client = S3HttpClient::new(srv.endpoint(), "AK_POL".into(), "SK_POL".into());
        let master_a = [0xA1u8; 32];
        let master_b = [0xB2u8; 32];
        let kp_a = derive_tenant_datamap_keypair_v1(&master_a).unwrap();
        let kp_b = derive_tenant_datamap_keypair_v1(&master_b).unwrap();

        // 1. Silent TenantSealed -> GatewayInterop downgrade on GET is refused and clears the entry.
        srv.create_bucket("no-downgrade");
        record_bucket_datamap_policy(
            &srv.endpoint(),
            "AK_POL",
            "no-downgrade",
            BucketDataMapPolicyMode::TenantSealed,
        );
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "no-downgrade",
                    "mode": "gateway_interop",
                })
                .to_string(),
            ),
        );
        let downgrade_err = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "no-downgrade",
            &master_a,
            true,
        ) {
            Ok(_) => panic!("silent downgrade to gateway_interop must fail closed"),
            Err(f) => f,
        };
        assert_eq!(downgrade_err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(downgrade_err.invalidate_bucket_cache);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_POL", "no-downgrade"),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        // 2. GET TenantSealed with mismatched fingerprint_hex fails closed and retains TenantSealed anchor.
        srv.create_bucket("fp-clear");
        record_bucket_datamap_policy(
            &srv.endpoint(),
            "AK_POL",
            "fp-clear",
            BucketDataMapPolicyMode::TenantSealed,
        );
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "fp-clear",
                    "mode": "tenant_sealed",
                    "fingerprint_hex": kp_b.fingerprint_hex(),
                })
                .to_string(),
            ),
        );
        let fp_err = match sync_bucket_datamap_policy_remote_for_test(
            &client, "fp-clear", &master_a, true,
        ) {
            Ok(_) => panic!("mismatched GET fingerprint must fail closed"),
            Err(f) => f,
        };
        assert_eq!(fp_err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(fp_err.invalidate_bucket_cache);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_POL", "fp-clear"),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        // 3. GET TenantSealed with matching fingerprint_hex but mismatched pubkey fails closed and retains anchor.
        srv.create_bucket("pk-mismatch");
        record_bucket_datamap_policy(
            &srv.endpoint(),
            "AK_POL",
            "pk-mismatch",
            BucketDataMapPolicyMode::TenantSealed,
        );
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "pk-mismatch",
                    "mode": "tenant_sealed",
                    "fingerprint_hex": kp_a.fingerprint_hex(),
                    "pubkey": kp_b.pubkey_b64().unwrap(),
                })
                .to_string(),
            ),
        );
        let pk_err = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "pk-mismatch",
            &master_a,
            true,
        ) {
            Ok(_) => panic!("mismatched GET pubkey must fail closed"),
            Err(f) => f,
        };
        assert_eq!(pk_err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(pk_err.invalidate_bucket_cache);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_POL", "pk-mismatch"),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        // 4. HTTP 409 Conflict whose JSON error literally contains "returned status 501" / "405" still fails closed as AlreadyExists.
        srv.create_bucket("spoof-409-get");
        srv.enqueue_response(
            MockHttpResponse::status(409).with_json(
                r#"{"code":"BucketDataMapPolicyConflict","error":"returned status 501 and returned status 405"}"#,
            ),
        );
        let conflict_get = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "spoof-409-get",
            &master_a,
            true,
        ) {
            Ok(_) => panic!("409 containing 501/405 must fail closed"),
            Err(f) => f,
        };
        assert_eq!(conflict_get.error.code, S3nomiErrorCode::AlreadyExists);
        assert!(conflict_get.invalidate_bucket_cache);

        // 5. HTTP 409 Conflict on PUT with spoofed "returned status 501" / "405" still fails closed as AlreadyExists.
        srv.create_bucket("spoof-409-put");
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "spoof-409-put",
                    "mode": "unconfigured",
                })
                .to_string(),
            ),
        );
        srv.enqueue_response(
            MockHttpResponse::status(409).with_json(
                r#"{"code":"BucketDataMapPolicyConflict","error":"returned status 501 and returned status 405"}"#,
            ),
        );
        let conflict_put = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "spoof-409-put",
            &master_a,
            true,
        ) {
            Ok(_) => panic!("PUT 409 containing 501/405 must fail closed"),
            Err(f) => f,
        };
        assert_eq!(conflict_put.error.code, S3nomiErrorCode::AlreadyExists);
        assert!(conflict_put.invalidate_bucket_cache);

        // 6. Real HTTP 501/405 with JSON bodies still degrade gracefully on legacy gateways.
        for (bucket, status) in [("legacy-json-501", 501u16), ("legacy-json-405", 405u16)] {
            srv.create_bucket(bucket);
            srv.enqueue_response(
                MockHttpResponse::status(status)
                    .with_json(r#"{"code":"NotImplemented","error":"endpoint absent"}"#),
            );
            let ok = match sync_bucket_datamap_policy_remote_for_test(
                &client, bucket, &master_a, true,
            ) {
                Ok(c) => c,
                Err(f) => panic!("real 501/405 should degrade gracefully: {:?}", f.error),
            };
            assert_eq!(
                ok.datamap_pubkey(),
                Some(kp_a.pubkey_b64().unwrap().as_str())
            );
        }

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_POL");
    }

    #[test]
    fn vault_auth_rejects_all_zero_kdf_key_and_keeps_unkeyed_session_operational() {
        use crate::api::client::config::ConnectionConfig;
        use crate::session_core::vault_auth::VaultAuthState;
        use zeroize::Zeroizing;

        let cfg = ConnectionConfig {
            endpoint: "https://example.test".to_string(),
            access_key: "AK".to_string(),
            secret_key: "SK".to_string(),
            bucket: "bkt".to_string(),
            tenant: "ten".to_string(),
            passphrase: "correct horse battery staple".to_string(),
        };
        let mut auth = VaultAuthState::new(cfg.clone());
        let zero_err = auth
            .commit_derived_key_after_kdf(&cfg.passphrase, &cfg.tenant, Zeroizing::new([0u8; 32]))
            .expect_err("all-zero derived key must fail closed");
        assert_eq!(zero_err.code, S3nomiErrorCode::MissingVaultKey);
        assert!(!auth.has_cached_vault_key());

        // Unkeyed/cleartext session has no datamap_pubkey and no error.
        let unkeyed = VaultAuthState::new(ConnectionConfig {
            endpoint: cfg.endpoint.clone(),
            access_key: cfg.access_key.clone(),
            secret_key: cfg.secret_key.clone(),
            bucket: cfg.bucket.clone(),
            tenant: cfg.tenant.clone(),
            passphrase: String::new(),
        });
        let client = unkeyed.clone_http_client();
        assert!(client.datamap_pubkey().is_none());
        assert!(client.datamap_pubkey_error.is_none());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn try_derive_unseal_key_maps_missing_key_to_none_and_propagates_invalid_tenant() {
        use crate::api::client::config::ConnectionConfig;
        use crate::api::client::session::S3nomiSession;

        let missing_cfg = ConnectionConfig {
            endpoint: "https://example.test".to_string(),
            access_key: "AK".to_string(),
            secret_key: "SK".to_string(),
            bucket: "bkt".to_string(),
            tenant: "valid-tenant".to_string(),
            passphrase: String::new(),
        };
        let missing_session = S3nomiSession::new(missing_cfg);
        assert!(
            super::single_transfer::try_derive_unseal_key(&missing_session)
                .expect("MissingVaultKey should map to Ok(None)")
                .is_none()
        );

        let bad_tenant_cfg = ConnectionConfig {
            endpoint: "https://example.test".to_string(),
            access_key: "AK".to_string(),
            secret_key: "SK".to_string(),
            bucket: "bkt".to_string(),
            tenant: String::new(),
            passphrase: "correct horse battery staple".to_string(),
        };
        let bad_tenant_session = S3nomiSession::new(bad_tenant_cfg);
        let err = super::single_transfer::try_derive_unseal_key(&bad_tenant_session)
            .expect_err("InvalidTenantName must propagate verbatim");
        assert_eq!(err.code, S3nomiErrorCode::InvalidTenantName);
    }

    #[test]
    fn datamap_policy_sync_fails_closed_on_mismatched_status_for_not_found_json_codes() {
        use crate::s3_client::clear_bucket_datamap_policies_for_client;
        use crate::session_core::vault_auth::sync_bucket_datamap_policy_remote_for_test;
        use crate::test_support::mock_s3::MockHttpResponse;

        let srv = TestS3Server::start();
        let master = [0x63u8; 32];
        let client = S3HttpClient::new(srv.endpoint(), "AK_MISMATCH".into(), "SK_MISMATCH".into());

        // GET returning 500 or 403 with NotFound/NoSuchBucket JSON codes must fail closed.
        for (idx, (status, json_code, expected_err)) in [
            (500u16, "NoSuchBucket", S3nomiErrorCode::Internal),
            (500u16, "NotFound", S3nomiErrorCode::Internal),
            (403u16, "NoSuchBucket", S3nomiErrorCode::AuthFailed),
            (403u16, "NotFound", S3nomiErrorCode::AuthFailed),
        ]
        .into_iter()
        .enumerate()
        {
            let bucket = format!("get-mismatch-{idx}");
            srv.create_bucket(&bucket);
            srv.enqueue_response(
                MockHttpResponse::status(status).with_json(
                    serde_json::json!({
                        "code": json_code,
                        "error": "spoofed not-found code on non-404 status",
                    })
                    .to_string(),
                ),
            );
            let err =
                match sync_bucket_datamap_policy_remote_for_test(&client, &bucket, &master, true) {
                    Ok(_) => panic!(
                        "GET {status} with code {json_code} must fail closed instead of degrading"
                    ),
                    Err(f) => f,
                };
            assert_eq!(err.error.code, expected_err);
        }

        // PUT returning 500 or 403 with NotFound/NoSuchBucket JSON codes must fail closed.
        for (idx, (status, json_code, expected_err)) in [
            (500u16, "NoSuchBucket", S3nomiErrorCode::Internal),
            (500u16, "NotFound", S3nomiErrorCode::Internal),
            (403u16, "NoSuchBucket", S3nomiErrorCode::AuthFailed),
            (403u16, "NotFound", S3nomiErrorCode::AuthFailed),
        ]
        .into_iter()
        .enumerate()
        {
            let bucket = format!("put-mismatch-{idx}");
            srv.create_bucket(&bucket);
            srv.enqueue_response(
                MockHttpResponse::status(200).with_json(
                    serde_json::json!({
                        "bucket": bucket,
                        "mode": "unconfigured",
                    })
                    .to_string(),
                ),
            );
            srv.enqueue_response(
                MockHttpResponse::status(status).with_json(
                    serde_json::json!({
                        "code": json_code,
                        "error": "spoofed not-found code on PUT non-404 status",
                    })
                    .to_string(),
                ),
            );
            let err =
                match sync_bucket_datamap_policy_remote_for_test(&client, &bucket, &master, true) {
                    Ok(_) => panic!(
                        "PUT {status} with code {json_code} must fail closed instead of degrading"
                    ),
                    Err(f) => f,
                };
            assert_eq!(err.error.code, expected_err);
        }

        // Real JSON redaction must happen only on parsed fields so secret values do not break JSON parsing.
        let bucket = "redacted-json-409";
        srv.create_bucket(bucket);
        srv.enqueue_response(
            MockHttpResponse::status(409).with_json(
                serde_json::json!({
                    "code": "BucketDataMapPolicyConflict",
                    "error": "conflict near Authorization: Bearer sk_live_secret_token_value",
                })
                .to_string(),
            ),
        );
        let conflict =
            match sync_bucket_datamap_policy_remote_for_test(&client, bucket, &master, true) {
                Ok(_) => panic!("409 BucketDataMapPolicyConflict must fail closed"),
                Err(f) => f,
            };
        assert_eq!(conflict.error.code, S3nomiErrorCode::AlreadyExists);
        assert!(
            !conflict
                .error
                .message
                .contains("sk_live_secret_token_value"),
            "secret token must be redacted from parsed JSON error message: {}",
            conflict.error.message
        );

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_MISMATCH");
    }

    #[test]
    fn sync_bucket_datamap_policy_refuses_silent_tenant_sealed_to_unconfigured_downgrade() {
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
            record_bucket_datamap_policy, BucketDataMapPolicyMode,
        };
        use crate::session_core::vault_auth::sync_bucket_datamap_policy_remote_for_test;
        use crate::test_support::mock_s3::MockHttpResponse;

        let srv = TestS3Server::start();
        let client = S3HttpClient::new(
            srv.endpoint(),
            "AK_UNCFG_DN".to_string(),
            "SK_UNCFG_DN".to_string(),
        );
        let master = [0x42u8; 32];

        // 1. TenantSealed -> Unconfigured on GET must fail closed and clear cache.
        record_bucket_datamap_policy(
            &srv.endpoint(),
            "AK_UNCFG_DN",
            "sealed-to-uncfg",
            BucketDataMapPolicyMode::TenantSealed,
        );
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"sealed-to-uncfg","mode":"unconfigured"}"#.to_string()),
        );
        let err = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "sealed-to-uncfg",
            &master,
            true,
        ) {
            Ok(_) => panic!("silent downgrade from tenant_sealed to unconfigured must fail closed"),
            Err(f) => f,
        };
        assert_eq!(err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(err.invalidate_bucket_cache);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_UNCFG_DN", "sealed-to-uncfg"),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );
        // Retry after a rejected downgrade attempt must STILL fail closed because anchor is retained.
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"sealed-to-uncfg","mode":"unconfigured"}"#.to_string()),
        );
        let retry_err = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "sealed-to-uncfg",
            &master,
            true,
        ) {
            Ok(_) => panic!("retry after silent downgrade attempt must still fail closed"),
            Err(f) => f,
        };
        assert_eq!(retry_err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(retry_err.invalidate_bucket_cache);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_UNCFG_DN", "sealed-to-uncfg"),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        // 2. TenantSealed -> InvalidBucketName on GET must also fail closed and retain anchor.
        record_bucket_datamap_policy(
            &srv.endpoint(),
            "AK_UNCFG_DN",
            "sealed_non_dns",
            BucketDataMapPolicyMode::TenantSealed,
        );
        srv.enqueue_response(MockHttpResponse::status(400).with_json(
            r#"{"code":"InvalidBucketName","error":"invalid dns bucket name"}"#.to_string(),
        ));
        let non_dns_err = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "sealed_non_dns",
            &master,
            true,
        ) {
            Ok(_) => {
                panic!(
                    "silent downgrade from tenant_sealed after InvalidBucketName must fail closed"
                )
            }
            Err(f) => f,
        };
        assert_eq!(non_dns_err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(non_dns_err.invalidate_bucket_cache);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_UNCFG_DN", "sealed_non_dns"),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );
        srv.enqueue_response(MockHttpResponse::status(400).with_json(
            r#"{"code":"InvalidBucketName","error":"invalid dns bucket name"}"#.to_string(),
        ));
        let non_dns_retry = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "sealed_non_dns",
            &master,
            true,
        ) {
            Ok(_) => panic!("retry after InvalidBucketName downgrade attempt must fail closed"),
            Err(f) => f,
        };
        assert_eq!(non_dns_retry.error.code, S3nomiErrorCode::AuthFailed);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_UNCFG_DN", "sealed_non_dns"),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_UNCFG_DN");
    }

    #[test]
    fn sync_bucket_datamap_policy_handles_legacy_non_empty_unconfigured_conflict_and_rejects_spoofs(
    ) {
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
            BucketDataMapPolicyMode,
        };
        use crate::session_core::vault_auth::{
            sync_bucket_datamap_policy_remote_for_test,
            sync_bucket_datamap_policy_remote_with_existing_objects_for_test,
        };
        use crate::test_support::mock_s3::MockHttpResponse;

        let srv = TestS3Server::start();
        let client = S3HttpClient::new(
            srv.endpoint(),
            "AK_LEGACY".to_string(),
            "SK_LEGACY".to_string(),
        );
        let master = [0x51u8; 32];

        // 1. Known non-empty unconfigured bucket omits datamap pubkey without issuing PUT.
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"legacy-nonempty","mode":"unconfigured"}"#.to_string()),
        );
        let reqs_before = srv.recorded_requests().len();
        let known_client = match sync_bucket_datamap_policy_remote_with_existing_objects_for_test(
            &client,
            "legacy-nonempty",
            &master,
            true,
            true,
        ) {
            Ok(c) => c,
            Err(f) => panic!(
                "known non-empty unconfigured bucket must succeed: {}",
                f.error.message
            ),
        };
        assert!(known_client.datamap_pubkey().is_none());
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_LEGACY", "legacy-nonempty"),
            Some(BucketDataMapPolicyMode::Unconfigured)
        );
        assert_eq!(
            srv.recorded_requests().len() - reqs_before,
            1,
            "must not send a doomed PUT for a known non-empty unconfigured bucket"
        );

        // 2. Empty listing whose PUT returns 409 non-empty BucketDataMapPolicyConflict and
        //    follow-up GET confirms unconfigured caches Unconfigured and omits pubkey.
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"legacy-spool","mode":"unconfigured"}"#.to_string()),
        );
        srv.enqueue_response(MockHttpResponse::status(409).with_json(
            r#"{"code":"BucketDataMapPolicyConflict","error":"Cannot enable TenantSealed policy on a non-empty bucket containing unsealed objects, active spools, or multipart uploads"}"#.to_string(),
        ));
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"legacy-spool","mode":"unconfigured"}"#.to_string()),
        );
        let spool_client = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "legacy-spool",
            &master,
            true,
        ) {
            Ok(c) => c,
            Err(f) => panic!(
                "rechecked non-empty unconfigured bucket must fall back cleanly: {}",
                f.error.message
            ),
        };
        assert!(spool_client.datamap_pubkey().is_none());
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_LEGACY", "legacy-spool"),
            Some(BucketDataMapPolicyMode::Unconfigured)
        );
        let attached = client
            .clone()
            .with_cached_datamap_pubkey_for_bucket("legacy-spool", &master)
            .expect("cached unconfigured helper must succeed");
        assert!(attached.datamap_pubkey().is_none());

        // 3. Spoofed 409 without the non-empty conflict reason must fail closed.
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"spoof-409","mode":"unconfigured"}"#.to_string()),
        );
        srv.enqueue_response(MockHttpResponse::status(409).with_json(
            r#"{"code":"BucketDataMapPolicyConflict","error":"spoof-409-put"}"#.to_string(),
        ));
        let spoof_err =
            match sync_bucket_datamap_policy_remote_for_test(&client, "spoof-409", &master, true) {
                Ok(_) => panic!("spoofed 409 must fail closed"),
                Err(f) => f,
            };
        assert_eq!(spoof_err.error.code, S3nomiErrorCode::AlreadyExists);
        assert!(spoof_err.invalidate_bucket_cache);
        assert!(cached_bucket_datamap_policy(&srv.endpoint(), "AK_LEGACY", "spoof-409").is_none());

        // 4. Follow-up GET returning tenant_sealed with mismatched key must fail closed.
        let other_kp = crate::crypto_v3::derive_tenant_datamap_keypair_v1(&[0x99u8; 32]).unwrap();
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"race-mismatch","mode":"unconfigured"}"#.to_string()),
        );
        srv.enqueue_response(MockHttpResponse::status(409).with_json(
            r#"{"code":"BucketDataMapPolicyConflict","error":"Cannot enable TenantSealed policy on a non-empty bucket containing unsealed objects"}"#.to_string(),
        ));
        srv.enqueue_response(
            MockHttpResponse::status(200).with_json(
                serde_json::json!({
                    "bucket": "race-mismatch",
                    "mode": "tenant_sealed",
                    "pubkey": other_kp.pubkey_b64().unwrap(),
                    "fingerprint_hex": other_kp.fingerprint_hex(),
                })
                .to_string(),
            ),
        );
        let mismatch_err = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "race-mismatch",
            &master,
            true,
        ) {
            Ok(_) => panic!("rechecked tenant_sealed key mismatch must fail closed"),
            Err(f) => f,
        };
        assert_eq!(mismatch_err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(mismatch_err.invalidate_bucket_cache);
        assert!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_LEGACY", "race-mismatch").is_none()
        );

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_LEGACY");
    }

    #[test]
    fn sync_bucket_datamap_policy_caches_unconfigured_for_non_dns_bucket_names() {
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
            BucketDataMapPolicyMode,
        };
        use crate::session_core::vault_auth::sync_bucket_datamap_policy_remote_for_test;
        use crate::test_support::mock_s3::MockHttpResponse;

        let srv = TestS3Server::start();
        let client = S3HttpClient::new(
            srv.endpoint(),
            "AK_NONDNS".to_string(),
            "SK_NONDNS".to_string(),
        );
        let master = [0x63u8; 32];

        for bucket in ["vault_primary", "mock_bucket", "a"] {
            srv.enqueue_response(MockHttpResponse::status(400).with_json(
                r#"{"code":"InvalidBucketName","error":"invalid dns bucket name"}"#.to_string(),
            ));
            let res_client =
                match sync_bucket_datamap_policy_remote_for_test(&client, bucket, &master, true) {
                    Ok(c) => c,
                    Err(f) => panic!(
                        "non-DNS bucket name should degrade to unconfigured: {}",
                        f.error.message
                    ),
                };
            assert!(res_client.datamap_pubkey().is_none());
            assert_eq!(
                cached_bucket_datamap_policy(&srv.endpoint(), "AK_NONDNS", bucket),
                Some(BucketDataMapPolicyMode::Unconfigured)
            );
        }

        // Valid DNS bucket name returning 400 InvalidBucketName must fail closed!
        srv.enqueue_response(MockHttpResponse::status(400).with_json(
            r#"{"code":"InvalidBucketName","error":"invalid dns bucket name"}"#.to_string(),
        ));
        let dns_err = match sync_bucket_datamap_policy_remote_for_test(
            &client,
            "vault-prod",
            &master,
            true,
        ) {
            Ok(_) => {
                panic!("valid DNS bucket name returning 400 InvalidBucketName must fail closed")
            }
            Err(f) => f,
        };
        assert_eq!(dns_err.error.code, S3nomiErrorCode::InvalidBucketName);
        assert!(dns_err.invalidate_bucket_cache);
        assert!(cached_bucket_datamap_policy(&srv.endpoint(), "AK_NONDNS", "vault-prod").is_none());

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_NONDNS");
    }

    #[test]
    fn pre_canary_tenant_sealed_bucket_verifies_via_datamap_policy_and_rejects_spoofed_403() {
        use crate::api::client::config::BucketVaultStatus;
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
            BucketDataMapPolicyMode,
        };
        use crate::session_core::vault_auth::probe_or_init_bucket_vault_remote;
        use crate::test_support::mock_s3::{MockBucketDataMapPolicy, StoredMockObject};

        let srv = TestS3Server::start();
        let client = S3HttpClient::new(
            srv.endpoint(),
            "AK_PRECAN".to_string(),
            "SK_PRECAN".to_string(),
        );
        let right_master = [0x81u8; 32];
        let wrong_master = [0x82u8; 32];
        let right_kp = crate::crypto_v3::derive_tenant_datamap_keypair_v1(&right_master).unwrap();

        // 1. Pre-canary TenantSealed bucket: GET returns 403 TenantSealedDataMap, authoritative
        //    /_s3nomi/datamap-key returns TenantSealed matching right_master -> VerifiedExistingVault.
        let sealed_bucket = "pre-canary-sealed";
        srv.with_store(|st| {
            st.bucket_datamap_policies.insert(
                sealed_bucket.to_string(),
                MockBucketDataMapPolicy::TenantSealed {
                    pubkey: right_kp.pubkey_b64().unwrap(),
                    fingerprint_hex: right_kp.fingerprint_hex(),
                },
            );
            st.put_object_record(
                sealed_bucket,
                StoredMockObject::new(
                    "existing.bin",
                    vec![0u8; 64],
                    "autonomi-sealed://s3dm1:placeholder".to_string(),
                ),
            );
        });
        let status = match probe_or_init_bucket_vault_remote(
            &client,
            sealed_bucket,
            "tenant-precan",
            right_master,
            false,
        ) {
            Ok(s) => s,
            Err(f) => panic!(
                "pre-canary tenant-sealed bucket with matching key must verify: {}",
                f.error.message
            ),
        };
        assert_eq!(status, BucketVaultStatus::VerifiedExistingVault);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_PRECAN", sealed_bucket),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        // Wrong master key must fail closed with AuthFailed and keep TenantSealed anchor.
        let wrong_err = match probe_or_init_bucket_vault_remote(
            &client,
            sealed_bucket,
            "tenant-precan",
            wrong_master,
            false,
        ) {
            Ok(_) => panic!("pre-canary tenant-sealed bucket with wrong key must fail closed"),
            Err(f) => f,
        };
        assert_eq!(wrong_err.error.code, S3nomiErrorCode::AuthFailed);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_PRECAN", sealed_bucket),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        // 2. Spoofed 403 TenantSealedDataMap on an Unconfigured bucket must fail closed with the 403 error.
        let spoof_bucket = "pre-canary-spoof";
        srv.with_store(|st| {
            st.put_object_record(
                spoof_bucket,
                StoredMockObject::new(
                    "existing.bin",
                    vec![0u8; 64],
                    "autonomi-sealed://s3dm1:spoofed".to_string(),
                ),
            );
        });
        let spoof_err = match probe_or_init_bucket_vault_remote(
            &client,
            spoof_bucket,
            "tenant-precan",
            right_master,
            false,
        ) {
            Ok(_) => {
                panic!("spoofed 403 TenantSealedDataMap on unconfigured bucket must fail closed")
            }
            Err(f) => f,
        };
        assert_eq!(spoof_err.error.code, S3nomiErrorCode::AuthFailed);
        assert!(spoof_err.error.message.contains("TenantSealedDataMap"));

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_PRECAN");
    }

    #[test]
    fn pre_cached_tenant_sealed_bucket_fails_closed_on_404_or_501_with_wrong_master_key() {
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
            record_bucket_datamap_policy, BucketDataMapPolicyMode,
        };
        use crate::session_core::vault_auth::probe_or_init_bucket_vault_remote;
        use crate::test_support::mock_s3::{MockHttpResponse, StoredMockObject};

        let srv = TestS3Server::start();
        let client = S3HttpClient::new(
            srv.endpoint(),
            "AK_SEAL404".to_string(),
            "SK_SEAL404".to_string(),
        );
        let wrong_master = [0x93u8; 32];

        for (bucket, status, json_body) in [
            (
                "sealed-downgrade-404",
                404,
                r#"{"code":"NoSuchBucket","error":"not found"}"#,
            ),
            (
                "sealed-downgrade-501",
                501,
                r#"{"code":"NotImplemented","error":"unsupported"}"#,
            ),
        ] {
            record_bucket_datamap_policy(
                &srv.endpoint(),
                "AK_SEAL404",
                bucket,
                BucketDataMapPolicyMode::TenantSealed,
            );
            srv.with_store(|st| {
                st.put_object_record(
                    bucket,
                    StoredMockObject::new(
                        "existing.bin",
                        vec![0u8; 64],
                        "autonomi-sealed://s3dm1:placeholder".to_string(),
                    ),
                );
            });
            srv.enqueue_response(MockHttpResponse::status(status).with_json(json_body.to_string()));
            // Queue the policy response AFTER list + canary + range? Since TestS3Server pops
            // queued_responses FIFO on every request, enqueue directly in a clean helper via
            // sync_bucket_datamap_policy_remote_for_test first, then verify probe_or_init!
            let sync_err =
                match crate::session_core::vault_auth::sync_bucket_datamap_policy_remote_for_test(
                    &client,
                    bucket,
                    &wrong_master,
                    false,
                ) {
                    Ok(_) => panic!("cached TenantSealed must refuse {status} downgrade"),
                    Err(f) => f,
                };
            assert_eq!(sync_err.error.code, S3nomiErrorCode::AuthFailed);
            assert!(sync_err.invalidate_bucket_cache);
            assert_eq!(
                cached_bucket_datamap_policy(&srv.endpoint(), "AK_SEAL404", bucket),
                Some(BucketDataMapPolicyMode::TenantSealed)
            );
        }

        // Also confirm probe_or_init_bucket_vault_remote on a pre-cached TenantSealed bucket
        // where GET /_s3nomi/datamap-key returns 404 (because bucket is absent from policy table,
        // NOT queued on ListObjectsV2) fails closed instead of returning VerifiedExistingVault!
        let live_404_bucket = "sealed-live-404";
        record_bucket_datamap_policy(
            &srv.endpoint(),
            "AK_SEAL404",
            live_404_bucket,
            BucketDataMapPolicyMode::TenantSealed,
        );
        srv.with_store(|st| {
            st.put_object_record(
                live_404_bucket,
                StoredMockObject::new(
                    "existing.bin",
                    vec![0u8; 64],
                    "autonomi-sealed://s3dm1:placeholder".to_string(),
                ),
            );
        });
        let probe_err = match probe_or_init_bucket_vault_remote(
            &client,
            live_404_bucket,
            "tenant-seal404",
            wrong_master,
            false,
        ) {
            Ok(_) => {
                panic!("pre-cached TenantSealed bucket must fail closed when policy endpoint returns unconfigured/404")
            }
            Err(f) => f,
        };
        assert_eq!(probe_err.error.code, S3nomiErrorCode::AuthFailed);
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_SEAL404", live_404_bucket),
            Some(BucketDataMapPolicyMode::TenantSealed)
        );

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_SEAL404");
    }

    #[test]
    fn direct_data_plane_put_falls_back_once_on_non_empty_unconfigured_409() {
        use crate::s3_client::{
            cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
            BucketDataMapPolicyMode, DATAMAP_PUBKEY_HEADER,
        };
        use crate::test_support::mock_s3::MockHttpResponse;

        let srv = TestS3Server::start();
        srv.create_bucket("direct-legacy");
        let master = [0x74u8; 32];
        let kp = crate::crypto_v3::derive_tenant_datamap_keypair_v1(&master).unwrap();
        let client = S3HttpClient::new(
            srv.endpoint(),
            "AK_DIR409".to_string(),
            "SK_DIR409".to_string(),
        )
        .with_datamap_pubkey(Some(kp.pubkey_b64().unwrap()));

        srv.enqueue_response(MockHttpResponse::status(409).with_xml(
            "<Error><Code>BucketDataMapPolicyConflict</Code><Message>Cannot enable TenantSealed policy on a non-empty bucket containing unsealed objects</Message></Error>".to_string(),
        ));
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_json(r#"{"bucket":"direct-legacy","mode":"unconfigured"}"#.to_string()),
        );

        let res = client
            .put_object(
                "direct-legacy",
                "file.bin",
                b"hello-legacy".as_slice(),
                false,
            )
            .expect("direct PUT should retry once without datamap pubkey");
        assert_eq!(res.key, "file.bin");
        assert_eq!(
            cached_bucket_datamap_policy(&srv.endpoint(), "AK_DIR409", "direct-legacy"),
            Some(BucketDataMapPolicyMode::Unconfigured)
        );
        let puts: Vec<_> = srv
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "PUT" && r.path == "/direct-legacy/file.bin")
            .collect();
        assert_eq!(puts.len(), 2);
        assert!(puts[0].header(DATAMAP_PUBKEY_HEADER).is_some());
        assert!(puts[1].header(DATAMAP_PUBKEY_HEADER).is_none());

        // Pre-cloned client with baked-in datamap_pubkey must also automatically omit the header
        // on subsequent uploads once Unconfigured is cached.
        let follow_up = client
            .put_object(
                "direct-legacy",
                "file-2.bin",
                b"hello-legacy-2".as_slice(),
                false,
            )
            .expect("follow-up PUT on cached unconfigured bucket should succeed");
        assert_eq!(follow_up.key, "file-2.bin");
        let puts_2: Vec<_> = srv
            .recorded_requests()
            .into_iter()
            .filter(|r| r.method == "PUT" && r.path == "/direct-legacy/file-2.bin")
            .collect();
        assert_eq!(puts_2.len(), 1);
        assert!(puts_2[0].header(DATAMAP_PUBKEY_HEADER).is_none());

        clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_DIR409");
    }

    #[test]
    fn cold_passphrase_session_discovers_uncached_sealed_object_via_head_without_get_object() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start();
        let bucket = "sealed-cold-pass";
        let tenant = "tenant-sealed-cold-pass";
        let passphrase = "cold-passphrase-sealed-head-discovery";
        let master_key = crate::crypto_v3::derive_key_from_passphrase_sync(passphrase, tenant)
            .expect("derive master key for cold passphrase test");
        let plaintext = b"Cold-passphrase download discovered via HEAD metadata!".to_vec();
        let (wire, bind, sealed_bare, _chunk_map, raw_chunks) =
            seal_payload_and_chunks(&master_key, bucket, "cold.bin", &plaintext);
        let sealed_uri = format!("autonomi-sealed://{sealed_bare}");

        srv.with_store(|st| {
            let mut obj = StoredMockObject::new("cold.bin", wire.clone(), sealed_uri);
            obj.standalone = true;
            obj.s3n_bind = Some(bind);
            st.put_object_record(bucket, obj);
            for c in raw_chunks {
                st.store_blind_chunk(c);
            }
        });

        crate::s3_client::clear_bucket_datamap_policy(&srv.endpoint(), "ak-cold", bucket);
        let prev_proxy = explicit_privacy_proxy_read_global();
        set_privacy_proxy_read_global(false);
        struct RestoreProxy(bool);
        impl Drop for RestoreProxy {
            fn drop(&mut self) {
                set_privacy_proxy_read_global(self.0);
            }
        }
        let _restore_proxy = RestoreProxy(prev_proxy);

        // Cold passphrase session with no cached vault key, empty object catalog,
        // uncached bucket policy, and privacy_proxy_read == false.
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: tenant.into(),
            bucket: bucket.into(),
            access_key: "ak-cold".into(),
            secret_key: "sk-cold".into(),
            passphrase: passphrase.into(),
        });
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);
        assert!(
            !session.read_inner().vault_auth.has_cached_vault_key(),
            "session must start with a cold (underived) vault key"
        );
        assert!(
            session
                .read_inner()
                .vault_auth
                .clone_http_client()
                .datamap_pubkey()
                .is_none(),
            "cold session must not have datamap_pubkey attached before route resolution"
        );

        let payload = session_download_object_to_payload(&session, "cold.bin", None)
            .expect("cold-key session discovers s3dm1: via HEAD and streams blind chunks");
        assert_eq!(payload.get_data(), plaintext.as_slice());

        let reqs = srv.recorded_requests();
        assert!(
            reqs.iter()
                .any(|r| r.method == "HEAD" && r.path == format!("/{bucket}/cold.bin")),
            "expected HEAD discovery probe for cold-key session"
        );
        assert!(
            reqs.iter()
                .any(|r| r.method == "GET" && r.path.starts_with("/_s3nomi/chunks/")),
            "expected blind /_s3nomi/chunks/ fetch"
        );
        assert_eq!(
            reqs.iter()
                .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/cold.bin"))
                .count(),
            0,
            "cold-key s3dm1: download must issue zero GetObject calls"
        );
    }

    #[test]
    fn tenant_sealed_policy_propagates_head_error_without_get_object_fallback() {
        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let srv = TestS3Server::start();
        let bucket = "sealed-head-err";
        let tenant = "tenant-sealed-head-err";
        let master_key = [0x57u8; 32];
        srv.create_bucket(bucket);

        crate::s3_client::record_bucket_datamap_policy(
            &srv.endpoint(),
            "ak-sealed-err",
            bucket,
            crate::s3_client::BucketDataMapPolicyMode::TenantSealed,
        );
        let prev_proxy = explicit_privacy_proxy_read_global();
        set_privacy_proxy_read_global(false);
        struct RestoreProxy(bool);
        impl Drop for RestoreProxy {
            fn drop(&mut self) {
                set_privacy_proxy_read_global(self.0);
            }
        }
        let _restore_proxy = RestoreProxy(prev_proxy);

        let session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: tenant.into(),
                bucket: bucket.into(),
                access_key: "ak-sealed-err".into(),
                secret_key: "sk-sealed-err".into(),
                passphrase: String::new(),
            },
            master_key,
        );
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);

        let err = session_download_object_to_payload(&session, "missing.bin", None)
            .expect_err("TenantSealed HEAD 404 must propagate without GetObject fallback");
        assert_eq!(err.code, S3nomiErrorCode::NotFound);

        let reqs = srv.recorded_requests();
        assert!(
            reqs.iter()
                .any(|r| r.method == "HEAD" && r.path == format!("/{bucket}/missing.bin")),
            "expected HEAD probe for TenantSealed bucket"
        );
        assert_eq!(
            reqs.iter()
                .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/missing.bin"))
                .count(),
            0,
            "TenantSealed HEAD error must never fall through to GetObject"
        );

        crate::s3_client::clear_bucket_datamap_policy(&srv.endpoint(), "ak-sealed-err", bucket);
    }

    #[test]
    fn cold_remote_devnet_head_routes_sealed_datamap_to_blind_chunks_and_normalizes_cache() {
        use crate::s3_client::clear_devnet_gateway_flag_for_endpoint;
        use crate::s3_utils::normalize_etag;
        use crate::test_support::mock_s3::MockHttpResponse;
        use crate::transfer_engine::context::prepare_download_target_for_mode;
        use crate::transfer_engine::oob_router::{
            is_remote_devnet_without_seeds, resolve_remote_devnet_head_route,
            WebObjectReadRouteKind,
        };

        let remote_ep = "https://devnet-cold.s3nomi.example";
        clear_devnet_gateway_flag_for_endpoint(remote_ep);
        assert!(
            is_remote_devnet_without_seeds(true, remote_ep, &[]),
            "remote gateway advertising x-s3nomi-devnet with no seeds must trigger devnet branch"
        );
        assert!(
            !is_remote_devnet_without_seeds(false, remote_ep, &[]),
            "non-devnet remote gateway must stay eligible for direct OOB"
        );
        assert!(
            !is_remote_devnet_without_seeds(
                true,
                remote_ep,
                &["/ip4/1.1.1.1/udp/10000/quic".to_string()],
            ),
            "custom seeds must bypass seedless remote devnet fallback"
        );
        assert!(
            !is_remote_devnet_without_seeds(true, "http://127.0.0.1:9120", &[]),
            "loopback endpoint must not match remote devnet predicate"
        );

        let srv = TestS3Server::start();
        let bucket = "remote-devnet-cold";
        let tenant = "tenant-remote-devnet";
        let master_key = [0x61u8; 32];
        let plaintext = b"Cold remote devnet s3dm1 payload".to_vec();
        let (wire, bind, sealed_bare, _chunk_map, _raw_chunks) =
            seal_payload_and_chunks(&master_key, bucket, "sealed.bin", &plaintext);
        let expected_norm_dm = format!("autonomi-sealed://{sealed_bare}");

        let session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: tenant.into(),
                bucket: bucket.into(),
                access_key: "ak-devnet-cold".into(),
                secret_key: "sk-devnet-cold".into(),
                passphrase: String::new(),
            },
            master_key,
        );
        session
            .write_inner()
            .vault_auth
            .set_path_mode(ProfilePathMode::Cleartext);
        let seeded_meta = crate::transfer_engine::tests::ObjectMetadata {
            key: "sealed.bin".into(),
            size_bytes: wire.len() as u64,
            last_modified_epoch_ms: 1,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: wire.len() as u64,
            is_standalone: true,
            s3n_bind: None,
        };
        {
            let mut inner = session.write_inner();
            let inner = &mut *inner;
            inner
                .catalog
                .upsert_objects(bucket, vec![seeded_meta.clone()], &mut inner.quota);
        }

        // 1. Cold HEAD returns `x-s3nomi-devnet: true` and bare `s3dm1:` datamap:
        //    must route to BlindGatewayChunks (zero GetObject) and cache normalized URI.
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_header("etag", "\"etag-sealed-1\"")
                .with_header("content-length", wire.len().to_string())
                .with_header("x-s3nomi-devnet", "true")
                .with_header("x-amz-meta-datamap", &sealed_bare)
                .with_header("x-amz-meta-batch-offset", "0")
                .with_header("x-amz-meta-file-length", wire.len().to_string())
                .with_header("x-amz-meta-standalone", "1")
                .with_header("x-amz-meta-s3n-bind", &bind),
        );
        let target = {
            let inner = session.read_inner();
            prepare_download_target_for_mode(
                &inner.vault_auth,
                &inner.catalog,
                "sealed.bin",
                None,
                false,
                false,
            )
            .expect("prepare download target")
        };
        let head = target
            .http_client
            .head_object(bucket, "sealed.bin")
            .expect("cold HEAD succeeds");
        assert!(head.is_devnet_gateway);
        assert_eq!(head.data_map, sealed_bare);

        let clean_etag = normalize_etag(&head.etag);
        let resolved_etag = (!clean_etag.is_empty()).then(|| clean_etag.clone());
        let head_bind = head.s3n_bind.as_deref().map(|s| s.to_ascii_lowercase());
        let telemetry = Arc::clone(session.read_inner().oob_state.telemetry());
        let (plan, kind) = resolve_remote_devnet_head_route(
            &session,
            target,
            "sealed.bin".into(),
            tenant.into(),
            Some(&seeded_meta),
            &head,
            wire.len() as u64,
            wire.len() as u64,
            clean_etag,
            resolved_etag,
            head_bind,
            telemetry.clone(),
            true,
        );
        assert_eq!(kind, WebObjectReadRouteKind::GatewayUdpBlocked);
        match plan {
            ObjectReadRoutePlan::BlindGatewayChunks {
                coords,
                legacy_get_object_fallback,
                ..
            } => {
                assert_eq!(coords.datamap, expected_norm_dm);
                assert_eq!(coords.s3n_bind.as_deref(), Some(bind.as_str()));
                assert!(
                    legacy_get_object_fallback.is_none(),
                    "sealed s3dm1: remote devnet route must never allow legacy GetObject fallback"
                );
            }
            _ => panic!("expected BlindGatewayChunks for cold remote devnet s3dm1: object"),
        }

        let cached_coords = session
            .read_inner()
            .oob_state
            .lookup_hydrated_coordinates(bucket, "sealed.bin")
            .expect("normalized sealed coordinates must be cached in oob_state");
        assert_eq!(cached_coords.data_map, expected_norm_dm);
        assert_eq!(cached_coords.s3n_bind.as_deref(), Some(bind.as_str()));

        let cached_meta = session
            .read_inner()
            .catalog
            .objects_in_bucket(bucket)
            .and_then(|objs| objs.iter().find(|o| o.key == "sealed.bin"))
            .cloned()
            .expect("normalized sealed coordinates must be cached in catalog");
        assert_eq!(cached_meta.data_map, expected_norm_dm);

        let reqs = srv.recorded_requests();
        assert!(
            reqs.iter()
                .any(|r| r.method == "HEAD" && r.path == format!("/{bucket}/sealed.bin")),
            "expected cold HEAD request"
        );
        assert_eq!(
            reqs.iter()
                .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/sealed.bin"))
                .count(),
            0,
            "cold remote devnet s3dm1: route must issue zero GetObject calls"
        );

        // 2. Spooled object on a remote devnet gateway still falls back to HttpGatewayFallback.
        srv.enqueue_response(
            MockHttpResponse::status(200)
                .with_header("etag", "\"etag-spooled-1\"")
                .with_header("content-length", "128")
                .with_header("x-s3nomi-devnet", "true")
                .with_header("x-amz-meta-datamap", "spooled"),
        );
        let spooled_target = {
            let inner = session.read_inner();
            prepare_download_target_for_mode(
                &inner.vault_auth,
                &inner.catalog,
                "spooled.bin",
                None,
                false,
                false,
            )
            .expect("prepare spooled download target")
        };
        let spooled_head = spooled_target
            .http_client
            .head_object(bucket, "spooled.bin")
            .expect("spooled HEAD succeeds");
        assert!(spooled_head.is_devnet_gateway);
        let spooled_etag = normalize_etag(&spooled_head.etag);
        let (spooled_plan, spooled_kind) = resolve_remote_devnet_head_route(
            &session,
            spooled_target,
            "spooled.bin".into(),
            tenant.into(),
            None,
            &spooled_head,
            128,
            128,
            spooled_etag.clone(),
            Some(spooled_etag),
            None,
            telemetry,
            true,
        );
        assert_eq!(spooled_kind, WebObjectReadRouteKind::GatewayUdpBlocked);
        assert!(
            matches!(
                spooled_plan,
                ObjectReadRoutePlan::HttpGatewayFallback { .. }
            ),
            "spooled remote devnet object must fall back to HttpGatewayFallback"
        );

        clear_devnet_gateway_flag_for_endpoint(&srv.endpoint());
    }

    #[test]
    fn cold_privacy_proxy_session_propagates_head_errors_without_get_object_fallback() {
        use crate::test_support::mock_s3::MockHttpResponse;

        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let prev_proxy = explicit_privacy_proxy_read_global();
        set_privacy_proxy_read_global(true);
        struct RestoreProxy(bool);
        impl Drop for RestoreProxy {
            fn drop(&mut self) {
                set_privacy_proxy_read_global(self.0);
            }
        }
        let _restore_proxy = RestoreProxy(prev_proxy);

        for (status, expected_code, enqueue_count) in [
            (403u16, S3nomiErrorCode::AuthFailed, 1usize),
            (503u16, S3nomiErrorCode::RateLimited, 4usize),
        ] {
            let srv = TestS3Server::start();
            let bucket = "cold-pp-head-err";
            let tenant = "tenant-cold-pp-head-err";
            let master_key = [0x61u8; 32];
            srv.create_bucket(bucket);
            for _ in 0..enqueue_count {
                srv.enqueue_response(
                    MockHttpResponse::status(status).with_header("retry-after", "0"),
                );
            }

            let session = S3nomiSession::with_derived_key(
                ConnectionConfig {
                    endpoint: srv.endpoint(),
                    tenant: tenant.into(),
                    bucket: bucket.into(),
                    access_key: "ak-cold-pp-err".into(),
                    secret_key: "sk-cold-pp-err".into(),
                    passphrase: String::new(),
                },
                master_key,
            );
            session
                .write_inner()
                .vault_auth
                .set_path_mode(ProfilePathMode::Cleartext);

            let err = session_download_object_to_payload(&session, "sealed.bin", None)
                .expect_err("cold privacy_proxy_read HEAD error must fail closed");
            assert_eq!(err.code, expected_code);

            let reqs = srv.recorded_requests();
            assert!(
                reqs.iter()
                    .any(|r| r.method == "HEAD" && r.path == format!("/{bucket}/sealed.bin")),
                "expected HEAD probe for cold privacy_proxy_read session (status {status})"
            );
            assert_eq!(
                reqs.iter()
                    .filter(|r| r.method == "GET" && r.path == format!("/{bucket}/sealed.bin"))
                    .count(),
                0,
                "cold privacy_proxy_read HEAD error ({status}) must issue zero GetObject calls"
            );
        }
    }

    #[test]
    fn cold_privacy_proxy_session_allows_legacy_fallback_on_unsupported_head_status() {
        use crate::test_support::mock_s3::MockHttpResponse;

        let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
        let prev_proxy = explicit_privacy_proxy_read_global();
        set_privacy_proxy_read_global(true);
        struct RestoreProxy(bool);
        impl Drop for RestoreProxy {
            fn drop(&mut self) {
                set_privacy_proxy_read_global(self.0);
            }
        }
        let _restore_proxy = RestoreProxy(prev_proxy);

        for status in [405u16, 501u16] {
            let srv = TestS3Server::start();
            let bucket = "cold-pp-head-legacy";
            let tenant = "tenant-cold-pp-head-legacy";
            let master_key = [0x62u8; 32];
            srv.create_bucket(bucket);
            srv.enqueue_response(MockHttpResponse::status(status));

            let session = S3nomiSession::with_derived_key(
                ConnectionConfig {
                    endpoint: srv.endpoint(),
                    tenant: tenant.into(),
                    bucket: bucket.into(),
                    access_key: "ak-cold-pp-legacy".into(),
                    secret_key: "sk-cold-pp-legacy".into(),
                    passphrase: String::new(),
                },
                master_key,
            );
            session
                .write_inner()
                .vault_auth
                .set_path_mode(ProfilePathMode::Cleartext);

            let plan = resolve_read_route_for_session(&session, "legacy.bin", None, false, false)
                .expect(
                    "HTTP 405/501 HEAD on uncached bucket should fall back to HttpGatewayFallback",
                );
            assert!(
                matches!(plan, ObjectReadRoutePlan::HttpGatewayFallback { .. }),
                "expected HttpGatewayFallback for unsupported HEAD status {status}"
            );
        }
    }
}
