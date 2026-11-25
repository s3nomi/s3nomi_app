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
use std::sync::{Arc, Mutex};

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
    endpoint: String,
    stop: Arc<AtomicBool>,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    deleted_keys: Arc<Mutex<Vec<String>>>,
    aborted_uploads: Arc<Mutex<Vec<String>>>,
    truncate_range_after_first: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl MiniTransferServer {
    fn start(listed_keys: Vec<&'static str>) -> Self {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking on test listener");

        type PartStore = HashMap<(String, i32), Vec<u8>>;
        let stop = Arc::new(AtomicBool::new(false));
        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let parts: Arc<Mutex<PartStore>> = Arc::new(Mutex::new(HashMap::new()));
        let deleted_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let aborted_uploads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let truncate_range = Arc::new(AtomicBool::new(false));

        let stop_bg = Arc::clone(&stop);
        let objects_bg = Arc::clone(&objects);
        let deleted_bg = Arc::clone(&deleted_keys);
        let aborted_bg = Arc::clone(&aborted_uploads);
        let trunc_bg = Arc::clone(&truncate_range);

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts_iter = req_line.split_whitespace();
                let method = parts_iter.next().unwrap_or("").to_string();
                let target = parts_iter.next().unwrap_or("").to_string();

                let mut content_len = 0usize;
                let mut range_hdr: Option<String> = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("range") {
                            range_hdr = Some(v.trim().to_string());
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }

                let (path_only, query) = target
                    .split_once('?')
                    .map(|(p, q)| (p, Some(q)))
                    .unwrap_or((target.as_str(), None));
                let trimmed_path = path_only.trim_start_matches('/');
                let (_bucket, obj_key) = trimmed_path.split_once('/').unwrap_or((trimmed_path, ""));

                if method == "GET" && query.is_some_and(|q| q.contains("list-type=2")) {
                    let mut xml = String::from(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
                    );
                    for k in &listed_keys {
                        xml.push_str(&format!(
                            "<Contents><Key>{k}</Key><Size>10</Size><ETag>\"e1\"</ETag></Contents>"
                        ));
                    }
                    xml.push_str("</ListBucketResult>");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "POST" && matches!(query, Some("uploads" | "uploads=")) {
                    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult><UploadId>uid-test-1</UploadId></InitiateMultipartUploadResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "PUT"
                    && query.is_some_and(|q| q.contains("partNumber=") && q.contains("uploadId="))
                {
                    let q = query.unwrap();
                    let mut pn = 1i32;
                    let mut uid = String::new();
                    for kv in q.split('&') {
                        if let Some(v) = kv.strip_prefix("partNumber=") {
                            pn = v.parse().unwrap_or(1);
                        } else if let Some(v) = kv.strip_prefix("uploadId=") {
                            uid = v.to_string();
                        }
                    }
                    parts.lock().unwrap().insert((uid, pn), body);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"part-{pn}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "POST" && query.is_some_and(|q| q.starts_with("uploadId=")) {
                    let uid = query
                        .unwrap()
                        .strip_prefix("uploadId=")
                        .unwrap_or("")
                        .to_string();
                    let mut assembled = Vec::new();
                    let mut pmap = parts.lock().unwrap();
                    let mut idx = 1i32;
                    while let Some(chunk) = pmap.remove(&(uid.clone(), idx)) {
                        assembled.extend_from_slice(&chunk);
                        idx += 1;
                    }
                    objects_bg
                        .lock()
                        .unwrap()
                        .insert(obj_key.to_string(), assembled);
                    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult><ETag>\"mp-etag\"</ETag></CompleteMultipartUploadResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nx-amz-meta-datamap: autonomi://mp_dm_1234567890\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "DELETE" && query.is_some_and(|q| q.starts_with("uploadId=")) {
                    let uid = query
                        .unwrap()
                        .strip_prefix("uploadId=")
                        .unwrap_or("")
                        .to_string();
                    aborted_bg.lock().unwrap().push(uid);
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                } else if method == "DELETE" {
                    deleted_bg.lock().unwrap().push(obj_key.to_string());
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                } else if method == "PUT" {
                    objects_bg.lock().unwrap().insert(obj_key.to_string(), body);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nETag: \"put-etag\"\r\nx-amz-meta-datamap: spooled\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else if method == "GET" {
                    let store = objects_bg.lock().unwrap();
                    if let Some(data) = store.get(obj_key) {
                        if let Some(r) =
                            range_hdr.and_then(|s| s.strip_prefix("bytes=").map(str::to_string))
                        {
                            let (s_str, e_str) = r.split_once('-').unwrap_or(("0", "0"));
                            let start: usize = s_str.parse().unwrap_or(0);
                            let end_incl: usize = e_str
                                .parse::<usize>()
                                .unwrap_or(data.len().saturating_sub(1))
                                .min(data.len().saturating_sub(1));
                            let mut slice = data[start..=end_incl].to_vec();
                            if start > 0 && trunc_bg.load(Ordering::Acquire) {
                                slice.truncate(slice.len() / 2);
                            }
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nETag: \"obj-etag\"\r\nContent-Range: bytes {start}-{end_incl}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len(),
                                slice.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(&slice);
                        } else {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nETag: \"obj-etag\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(data);
                        }
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            }
        });

        Self {
            endpoint: format!("http://127.0.0.1:{port}"),
            stop,
            objects,
            deleted_keys,
            aborted_uploads,
            truncate_range_after_first: truncate_range,
            handle: Some(handle),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for MiniTransferServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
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
        srv.endpoint.clone(),
        "AKIA_TEST".to_string(),
        "SK_TEST".to_string(),
    );

    let sandbox = std::env::temp_dir().join(format!(
        "s3nomi_te_single_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&sandbox);
    std::fs::create_dir_all(&sandbox).unwrap();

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
    srv.objects
        .lock()
        .unwrap()
        .insert("nested/report.txt".to_string(), sealed.to_vec());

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

    let _ = std::fs::remove_dir_all(&sandbox);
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
        srv.endpoint.clone(),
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
    assert_eq!(
        srv.aborted_uploads.lock().unwrap().as_slice(),
        &["uid-test-1".to_string()]
    );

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
    assert_eq!(
        srv.deleted_keys.lock().unwrap().as_slice(),
        &["docs/a.txt".to_string()],
        "delete_remote_objects_batch must never delete .s3nomi-vault-canary.v3"
    );
}
