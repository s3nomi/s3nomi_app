#![allow(unused_mut, unused_imports)]
use super::*;

#[test]
fn test_session_download_object_success_and_error_branches() {
    let sandbox = TempTestDir::new("dl_branches");
    let dl_folder = sandbox.join("downloads");
    std::fs::create_dir_all(&dl_folder).unwrap();
    let dl_folder_str = dl_folder.to_string_lossy().to_string();

    let mut cfg = ConnectionConfig::default_config();
    cfg.bucket = "test-bucket".to_string();
    let mut session = S3nomiSession::new(cfg);
    session
        .set_downloads_dir_override(Some(dl_folder_str.clone()))
        .unwrap();
    let sample_obj = ObjectMetadata {
        key: "welcome_package.bin".to_string(),
        size_bytes: 65536,
        last_modified_epoch_ms: 1775800000000,
        data_map: "autonomi://{\"chunks\":[\"89f2a4b0c1e87d3a24b1\"]}".to_string(),
        batch_offset: 0,
        file_length: 65536,
        is_standalone: false,
        s3n_bind: None,
    };
    session.add_object(sample_obj.clone());

    // Test download not found
    let err = session.download_object_to_downloads_folder("non_existent.bin".to_string());
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("not found"));

    // Test unconfigured gateway error
    let unconf_res = session.download_object_to_path(
        "welcome_package.bin".to_string(),
        sandbox
            .join("dummy_unconf.bin")
            .to_string_lossy()
            .to_string(),
        false,
    );
    assert!(unconf_res.is_err());
    assert!(unconf_res
        .unwrap_err()
        .contains("Not connected to an s3nomi gateway"));

    // Test live download from mock S3 gateway with genuine envelope decryption
    let raw_payload = b"Authentic decrypted content for live download test!";
    let enc_bytes = encrypt_sample_v3_envelope(raw_payload);
    let bind_hex = sample_s3n_bind_hex("test-bucket", "welcome_package.bin", &enc_bytes);
    let srv = TestS3Server::start();
    srv.put_object("test-bucket", "welcome_package.bin", enc_bytes, "spooled");
    srv.with_store(|st| {
        if let Some(obj) = st
            .objects
            .get_mut(&("test-bucket".to_string(), "welcome_package.bin".to_string()))
        {
            obj.s3n_bind = Some(bind_hex);
        }
    });

    let mut configured_cfg = sample_valid_config();
    configured_cfg.endpoint = srv.endpoint();
    configured_cfg.bucket = "test-bucket".to_string();
    let mut configured_session = sample_keyed_session(configured_cfg);
    configured_session
        .set_downloads_dir_override(Some(dl_folder_str))
        .unwrap();
    configured_session.add_object(sample_obj);

    // Test download to custom temp path
    let target_path = sandbox.join("custom_sub").join("downloaded_sample.bin");
    let res = configured_session.download_object_to_path(
        "welcome_package.bin".to_string(),
        target_path.to_string_lossy().to_string(),
        false,
    );
    assert!(res.is_ok());
    let saved_path = res.unwrap();
    assert_eq!(saved_path, target_path.to_string_lossy().to_string());
    assert!(std::path::Path::new(&saved_path).exists());

    // Verify written genuine content matches original payload exactly
    let content = std::fs::read(&saved_path).unwrap();
    assert_eq!(content, raw_payload);

    // Test download to session downloads directory
    let dl_res =
        configured_session.download_object_to_downloads_folder("welcome_package.bin".to_string());
    assert!(dl_res.is_ok());
    let dl_file = dl_res.unwrap();
    assert!(std::path::Path::new(&dl_file).exists());
    let dl_content = std::fs::read(&dl_file).unwrap();
    assert_eq!(dl_content, raw_payload);

    // Test empty key error
    let empty_key = session.download_object_to_downloads_folder("   ".to_string());
    assert!(empty_key.is_err());
    assert!(empty_key.unwrap_err().contains("cannot be empty"));

    // Test path traversal rejection
    let traversal = session.download_object_to_path(
        "welcome_package.bin".to_string(),
        "../../etc/passwd".to_string(),
        false,
    );
    assert!(traversal.is_err());
    assert!(traversal.unwrap_err().contains("Path traversal error"));

    // Test null byte rejection
    let null_path = session.download_object_to_path(
        "welcome_package.bin".to_string(),
        "/tmp/file\0evil".to_string(),
        false,
    );
    assert!(null_path.is_err());
    assert!(null_path.unwrap_err().contains("null bytes"));

    // Test empty target rejection
    let empty_target = session.download_object_to_path(
        "welcome_package.bin".to_string(),
        "   ".to_string(),
        false,
    );
    assert!(empty_target.is_err());
    assert!(empty_target
        .unwrap_err()
        .contains("Target path cannot be empty"));
}

#[test]
fn test_folder_and_path_style_s3_keys() {
    let meta_folder = ObjectMetadata {
        key: "documents/".to_string(),
        size_bytes: 0,
        last_modified_epoch_ms: 100,
        data_map: "autonomi://folder".to_string(),
        batch_offset: 0,
        file_length: 0,
        is_standalone: false,
        s3n_bind: None,
    };
    assert!(meta_folder.is_folder());

    let meta_file = ObjectMetadata {
        key: "documents/report.pdf".to_string(),
        size_bytes: 1024,
        last_modified_epoch_ms: 200,
        data_map: "autonomi://file".to_string(),
        batch_offset: 0,
        file_length: 1024,
        is_standalone: false,
        s3n_bind: None,
    };
    assert!(!meta_file.is_folder());
    assert_eq!(
        meta_file.get_display_name("documents/".to_string()),
        "report.pdf"
    );
    assert_eq!(
        meta_file.get_display_name("".to_string()),
        "documents/report.pdf"
    );

    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.passphrase = String::new();
    let mut session = S3nomiSession::new(cfg);
    assert!(session.create_folder("docs".to_string()).unwrap());
    assert!(!session.create_folder("docs".to_string()).unwrap()); // duplicate returns Ok(false)
    assert!(session.create_folder("".to_string()).is_err()); // empty returns Err
    assert!(session.create_folder("bad\0name".to_string()).is_err()); // invalid key returns Err

    session.add_object(meta_file);
    session.add_object(ObjectMetadata {
        key: "docs/subfolder/archive.tar.gz".to_string(),
        size_bytes: 2048,
        last_modified_epoch_ms: 300,
        data_map: "autonomi://tar".to_string(),
        batch_offset: 0,
        file_length: 2048,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "root_file.bin".to_string(),
        size_bytes: 512,
        last_modified_epoch_ms: 400,
        data_map: "autonomi://root".to_string(),
        batch_offset: 0,
        file_length: 512,
        is_standalone: false,
        s3n_bind: None,
    });

    // Test uploading empty non-folder file requires passphrase; fails when empty and succeeds when set
    assert_eq!(
        session
            .upload_object("empty_zero_byte.txt".to_string(), vec![])
            .unwrap_err(),
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );
    let mut cfg_with_pass = session.get_config();
    cfg_with_pass.passphrase = "UnitVaultPassphrase!2026".to_string();
    session.update_config(cfg_with_pass);
    session.set_derived_key(*SAMPLE_TEST_VAULT_KEY);
    let empty_file_meta = session
        .upload_object("empty_zero_byte.txt".to_string(), vec![])
        .unwrap();
    assert_eq!(empty_file_meta.key, "empty_zero_byte.txt");

    // Test root listing with "/" and ""
    let root_listing = session.list_folders_and_files("/".to_string());
    assert_eq!(root_listing.current_prefix, "");
    assert!(root_listing.subfolders.contains(&"docs/".to_string()));
    assert!(root_listing.subfolders.contains(&"documents/".to_string()));
    assert_eq!(root_listing.files.len(), 2);
    assert_eq!(root_listing.files[0].key, "empty_zero_byte.txt");
    assert_eq!(root_listing.files[1].key, "root_file.bin");

    // Test subfolder listing
    let docs_listing = session.list_folders_and_files("docs/".to_string());
    assert_eq!(docs_listing.current_prefix, "docs/");
    assert_eq!(docs_listing.subfolders, vec!["docs/subfolder/".to_string()]);
    assert_eq!(docs_listing.files.len(), 0);

    // Test subfolder files listing
    let sub_listing = session.list_folders_and_files("docs/subfolder/".to_string());
    assert_eq!(sub_listing.current_prefix, "docs/subfolder/");
    assert_eq!(sub_listing.subfolders.len(), 0);
    assert_eq!(sub_listing.files.len(), 1);
    assert_eq!(sub_listing.files[0].key, "docs/subfolder/archive.tar.gz");

    // Test delete folder
    assert_eq!(session.delete_folder("".to_string()).unwrap(), 0);
    let deleted = session.delete_folder("docs".to_string()).unwrap();
    assert_eq!(deleted, 2); // docs/ marker and docs/subfolder/archive.tar.gz
    let after_delete = session.list_folders_and_files("".to_string());
    assert!(!after_delete.subfolders.contains(&"docs/".to_string()));
}

#[test]
fn test_upload_payload_mode_folder_and_replacement_branches() {
    let (_srv, mut session) = sample_connected_keyed_session();
    let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());

    assert!(session
        .upload_payload_mode("bad\0key".into(), &empty_payload, true)
        .is_err());

    let meta = session
        .upload_payload_mode("docs/".into(), &empty_payload, true)
        .unwrap();
    assert_eq!(meta.key, "docs/");
    assert_eq!(meta.size_bytes, 0);
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(meta.data_map, "spooled");

    // Replace existing folder marker key in session
    let meta_updated = session
        .upload_payload_mode("docs/".into(), &empty_payload, true)
        .unwrap();
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(meta_updated.data_map, "spooled");
}

#[test]
fn test_client_fast_mode_and_upload_mode() {
    let (_srv, mut session) = sample_connected_keyed_session();
    assert!(session.is_fast_mode());
    session.set_fast_mode(false);
    assert!(!session.is_fast_mode());

    // upload_object_mode with sync
    let meta_sync = session
        .upload_object_mode("sync_file.txt".into(), b"data".to_vec(), true)
        .unwrap();
    assert_eq!(meta_sync.key, "sync_file.txt");

    // upload_object_mode with async
    let meta_async = session
        .upload_object_mode("async_file.txt".into(), b"data".to_vec(), false)
        .unwrap();
    assert_eq!(meta_async.key, "async_file.txt");
}

#[test]
fn test_client_download_fallback_and_remove_object() {
    let raw_bytes = b"plain non-envelope content".to_vec();
    let enc_bytes = encrypt_sample_v3_envelope(&raw_bytes);
    let bind_hex = sample_s3n_bind_hex("b1", "data.raw", &enc_bytes);
    let srv = TestS3Server::from_responses([
        // GET object (plaintext, not an envelope)
        MockHttpResponse::status(200).with_body(raw_bytes.clone()),
        // GET object (valid envelope with matching x-amz-meta-s3n-bind)
        MockHttpResponse::status(200)
            .with_header("x-amz-meta-s3n-bind", &bind_hex)
            .with_body(enc_bytes),
        // DELETE object
        MockHttpResponse::status(204),
    ]);

    let tmp_dir = TempTestDir::new("nested_dl");
    let dl_dir = tmp_dir.join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "test-tenant".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        bucket: "b1".into(),
        passphrase: String::new(),
    });
    session
        .set_downloads_dir_override(Some(dl_dir.to_string_lossy().to_string()))
        .unwrap();

    session.add_object(ObjectMetadata {
        key: "data.raw".into(),
        size_bytes: raw_bytes.len() as u64,
        last_modified_epoch_ms: 1000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: raw_bytes.len() as u64,
        is_standalone: false,
        s3n_bind: None,
    });

    // Decryption failures (e.g. non-envelope data) must surface as errors, never as raw bytes.
    let target_file = tmp_dir
        .join("subfolder1")
        .join("subfolder2")
        .join("out.raw");
    let err = session
        .download_object_to_path(
            "data.raw".into(),
            target_file.to_string_lossy().to_string(),
            false,
        )
        .unwrap_err();
    assert!(err.contains("Failed to decrypt"), "unexpected error: {err}");
    assert!(!target_file.exists());

    // A correctly encrypted envelope round-trips; parent directories are created.
    let saved_path = session
        .download_object_to_path(
            "data.raw".into(),
            target_file.to_string_lossy().to_string(),
            false,
        )
        .unwrap();
    assert!(std::path::Path::new(&saved_path).exists());
    assert_eq!(std::fs::read(&saved_path).unwrap(), raw_bytes);

    // Existing file is refused without overwrite and left untouched.
    std::fs::write(&target_file, b"stale").unwrap();
    let refused = session.download_object_to_path(
        "data.raw".into(),
        target_file.to_string_lossy().to_string(),
        false,
    );
    assert!(refused.unwrap_err().contains("Refusing to overwrite"));
    assert_eq!(std::fs::read(&target_file).unwrap(), b"stale");

    // Empty key error
    assert!(session
        .download_object_to_downloads_folder("".into())
        .is_err());

    // remove_object by key calls gateway delete and removes from list
    assert!(session.remove_object("data.raw".into()).unwrap());
    assert_eq!(session.list_objects().len(), 0);

    // remove_object for absent key returns false
    assert!(!session.remove_object("data.raw".into()).unwrap());
}

#[test]
fn test_zero_copy_payload_and_file_uploads_and_downloads() {
    let (_srv, mut session) = sample_connected_keyed_session();

    // 1. Upload via S3nomiPayload handle
    let raw = b"Zero-copy FFI payload content test 2026!";
    let payload = crate::api::payload::S3nomiPayload::new(raw.to_vec());
    let meta1 = session
        .upload_payload("payload_test.txt".into(), &payload)
        .unwrap();
    assert_eq!(meta1.key, "payload_test.txt");
    assert_eq!(session.list_objects().len(), 1);

    // Upload already-encrypted payload via upload_payload_mode
    let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw.to_vec());
    enc_payload
        .encrypt_envelope_with_key(*SAMPLE_TEST_VAULT_KEY)
        .unwrap();
    let meta_enc = session
        .upload_payload_mode("enc_payload.bin".into(), &enc_payload, false)
        .unwrap();
    assert_eq!(meta_enc.key, "enc_payload.bin");
    assert_eq!(session.list_objects().len(), 2);

    // 2. Upload directly from file path on disk
    let sandbox = TempTestDir::new("zero_copy_upload");
    let test_file = sandbox.join("zero_copy_upload_source.txt");
    std::fs::write(
        &test_file,
        b"Direct disk-to-S3 upload content without FFI copying!",
    )
    .unwrap();

    let meta2 = session
        .upload_file_from_path(
            "disk_upload.txt".into(),
            test_file.to_string_lossy().to_string(),
        )
        .unwrap();
    assert_eq!(meta2.key, "disk_upload.txt");
    assert_eq!(session.list_objects().len(), 3);

    // upload_file_from_path_mode with sync=true
    let meta3 = session
        .upload_file_from_path_mode(
            "disk_upload_sync.txt".into(),
            test_file.to_string_lossy().to_string(),
            true,
        )
        .unwrap();
    assert_eq!(meta3.key, "disk_upload_sync.txt");
    assert_eq!(session.list_objects().len(), 4);

    // Error branches for upload_file_from_path
    assert!(session
        .upload_file_from_path(
            "bad.txt".into(),
            sandbox
                .join("nonexistent_file_xyz987.bin")
                .to_string_lossy()
                .to_string()
        )
        .is_err());
    assert!(session
        .upload_file_from_path("   ".into(), test_file.to_string_lossy().to_string())
        .is_err());
    assert!(session
        .upload_file_from_path_mode(
            "bad_key\0.txt".into(),
            test_file.to_string_lossy().to_string(),
            false
        )
        .is_err());
    assert!(session
        .upload_payload("bad_key\0.txt".into(), &payload)
        .is_err());

    // 3. download_object_to_payload error branches
    assert!(session.download_object_to_payload("".into()).is_err());
    assert!(session
        .download_object_to_payload("non_existent.txt".into())
        .is_err());
    session.update_config(ConnectionConfig::default_config());
    assert_eq!(
        session
            .download_object_to_payload("payload_test.txt".into())
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
}

#[test]
fn test_create_folder_returns_false_when_gateway_fails() {
    let srv = TestS3Server::from_queued_tuples(vec![
        (500, vec![], b"boom".to_vec()),
        (200, vec![], vec![]),
    ]);
    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "test-tenant".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        bucket: "test-bucket".into(),
        passphrase: String::new(),
    });

    // Gateway error: returns Err and leaves no phantom folder in the local cache.
    assert!(session.create_folder("docs".into()).is_err());
    assert!(session.list_objects().is_empty());

    // Gateway success: folder is recorded.
    assert!(session.create_folder("docs".into()).unwrap());
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.list_objects()[0].key, "docs/");
}

#[test]
fn test_upload_key_normalization_and_bucket_config_sync() {
    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.bucket = String::new();
    let mut session = sample_keyed_session(cfg);
    let payload = crate::api::payload::S3nomiPayload::new(b"normalized payload".to_vec());
    let meta = session
        .upload_payload_mode("///nested/file.txt".into(), &payload, true)
        .expect("upload_payload_mode should strip leading slashes");
    assert_eq!(meta.key, "nested/file.txt");

    assert!(session
        .upload_payload_mode("///".into(), &payload, true)
        .is_err());
    assert!(session
        .upload_payload_mode("bad\0key".into(), &payload, true)
        .is_err());
    assert!(session.upload_object("bad\0key".into(), vec![]).is_err());
    assert!(session
        .upload_object_mode("bad\0key".into(), vec![], false)
        .is_err());
    assert!(session.upload_object_sync("///".into(), vec![]).is_err());

    // Bucket mutations keep config.bucket synchronized with current_bucket
    assert!(session.add_bucket("  alpha-vault  ".into()).unwrap());
    assert_eq!(session.current_bucket(), "alpha-vault");
    assert_eq!(session.get_config().bucket, "alpha-vault");

    assert!(session.add_bucket("beta-vault".into()).unwrap());
    assert_eq!(session.current_bucket(), "beta-vault");
    assert_eq!(session.get_config().bucket, "beta-vault");

    assert!(session.select_bucket("  alpha-vault  ".into()));
    assert_eq!(session.current_bucket(), "alpha-vault");
    assert_eq!(session.get_config().bucket, "alpha-vault");

    assert!(session.delete_bucket("alpha-vault".into()).unwrap());
    assert_eq!(session.current_bucket(), "beta-vault");
    assert_eq!(session.current_bucket(), session.get_config().bucket);

    // S3nomiSession::new and update_config keep config.bucket normalized and synced
    let mut padded_cfg = ConnectionConfig::default_config();
    padded_cfg.bucket = "  padded-bucket  ".into();
    let mut s2 = S3nomiSession::new(padded_cfg);
    assert_eq!(s2.current_bucket(), "padded-bucket");
    assert_eq!(s2.get_config().bucket, "padded-bucket");

    let mut updated_cfg = ConnectionConfig::default_config();
    updated_cfg.bucket = "  updated-bucket  ".into();
    s2.update_config(updated_cfg);
    assert_eq!(s2.current_bucket(), "updated-bucket");
    assert_eq!(s2.get_config().bucket, "updated-bucket");

    // Empty bucket in update_config preserves active current_bucket in config.bucket
    let mut blank_cfg = ConnectionConfig::default_config();
    blank_cfg.bucket = "   ".into();
    s2.update_config(blank_cfg);
    assert_eq!(s2.current_bucket(), "updated-bucket");
    assert_eq!(s2.get_config().bucket, "updated-bucket");

    // upload_payload strips leading slashes while preserving valid spaces in S3 object keys
    let created = session
        .upload_payload("///dir/item.bin".into(), &payload)
        .expect("upload_payload should strip leading slashes");
    assert_eq!(created.key, "dir/item.bin");
    let created_spaced = session
        .upload_payload("///  dir/item.bin  ".into(), &payload)
        .expect("upload_payload should preserve leading and trailing spaces after leading slashes");
    assert_eq!(created_spaced.key, "  dir/item.bin  ");

    // parse_metrics_response supports Prometheus labels, float format, and trailing timestamps
    let prom_body = r#"
# HELP s3nomi_spool_used_bytes Used spool cache bytes
# TYPE s3nomi_spool_used_bytes gauge
s3nomi_spool_used_bytes{instance="localhost:9000",tenant="prod"} 4096.0 1710000000000
s3nomi_spool_max_bytes{instance="localhost:9000"} 104857600
"#;
    let parsed = parse_metrics_response(200, prom_body);
    assert!(parsed.is_connected);
    assert_eq!(parsed.spool_used_bytes, Some(4096));
    assert_eq!(parsed.spool_max_bytes, Some(104_857_600));
}

#[test]
fn test_endpoint_authority_and_download_delete_normalization() {
    // Empty authority or internal whitespace/control chars are rejected
    assert!(validate_endpoint("http://").is_err());
    assert!(validate_endpoint("https://").is_err());
    assert!(validate_endpoint("http:///path").is_err());
    assert!(validate_endpoint("https://?query=1").is_err());
    assert!(validate_endpoint("http://127.0.0.1:8080 /foo").is_err());
    assert!(validate_endpoint("http://127.0.0.1:8080\n/foo").is_err());
    assert!(!is_endpoint_secure("https://"));
    assert!(!is_endpoint_secure("https:///foo"));
    assert!(!is_endpoint_secure("http://127.0.0.1:8080 /foo"));

    // Leading/trailing whitespace is still trimmed and accepted for valid endpoints
    assert!(validate_endpoint("  http://127.0.0.1:8080/  ").is_ok());
    assert!(is_endpoint_secure("  http://127.0.0.1:8080/  "));
    assert!(is_endpoint_secure("  https://s3.example.com  "));

    // add_object, remove_local_objects, and download folder-marker guards normalize keys
    let norm_dl_dir = TempTestDir::new("norm_dl");
    let mut norm_cfg = ConnectionConfig::default_config();
    norm_cfg.bucket = "norm-bucket".into();
    let mut session = S3nomiSession::new(norm_cfg);
    session
        .set_downloads_dir_override(Some(norm_dl_dir.path_str()))
        .unwrap();
    session.add_object(ObjectMetadata {
        key: "///docs/readme.txt".into(),
        size_bytes: 12,
        last_modified_epoch_ms: 1000,
        data_map: "autonomi://{\"chunks\":[\"norm\"]}".into(),
        batch_offset: 0,
        file_length: 12,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: " /// ".into(),
        size_bytes: 0,
        last_modified_epoch_ms: 1000,
        data_map: String::new(),
        batch_offset: 0,
        file_length: 0,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.list_objects()[0].key, "docs/readme.txt");

    // Folder markers are rejected by download methods
    assert!(session
        .download_object_to_payload("docs/".into())
        .unwrap_err()
        .contains("folder marker"));
    assert!(session
        .download_object_to_path("/docs/".into(), "/tmp/out.bin".into(), true)
        .unwrap_err()
        .contains("folder marker"));
    assert!(session
        .download_object_to_downloads_folder("docs/".into())
        .unwrap_err()
        .contains("folder marker"));

    // Leading slashes in download_object_to_payload match the normalized key in self.objects
    // (and fail at the unconfigured gateway step rather than 'not found in bucket')
    let dl_err = session
        .download_object_to_payload("/docs/readme.txt".into())
        .unwrap_err();
    assert!(
        dl_err.contains("Not connected to an s3nomi gateway"),
        "Expected gateway error after matching normalized key, got: {dl_err}"
    );

    // remove_local_objects normalizes leading slashes
    assert_eq!(
        session.remove_local_objects(vec!["//docs/readme.txt".into()]),
        1
    );
    assert!(session.list_objects().is_empty());
}

#[test]
fn test_high_entropy_payload_upload_roundtrip_and_snapshot_normalization() {
    // 1. High-entropy unencrypted payload (e.g. compressed/random data) must still receive
    //    envelope encryption on upload so download decryption succeeds.
    let high_entropy_raw =
        crate::api::payload::S3nomiPayload::new((0..4096usize).map(|i| (i & 0xFF) as u8).collect());
    assert!(!high_entropy_raw.is_envelope_encrypted());
    let expected_bytes = high_entropy_raw.get_data().to_vec();

    // Idempotent encrypt_envelope_with_key check
    let mut idempotent_payload = high_entropy_raw.clone();
    idempotent_payload
        .encrypt_envelope_with_key(*SAMPLE_TEST_VAULT_KEY)
        .unwrap();
    assert!(idempotent_payload.is_envelope_encrypted());
    let len_after_first = idempotent_payload.len();
    idempotent_payload
        .encrypt_envelope_with_key(*SAMPLE_TEST_VAULT_KEY)
        .unwrap();
    assert_eq!(idempotent_payload.len(), len_after_first);
    idempotent_payload
        .decrypt_envelope_with_key(*SAMPLE_TEST_VAULT_KEY)
        .unwrap();
    assert!(!idempotent_payload.is_envelope_encrypted());
    assert_eq!(idempotent_payload.into_bytes(), expected_bytes);

    // Stateful TestS3Server captures the PUT body and echoes it back on GET
    let srv = TestS3Server::start_permissive();
    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "vault-test".to_string();
    let mut session = sample_keyed_session(cfg);

    let uploaded = session
        .upload_payload("archive.zip".into(), &high_entropy_raw)
        .expect("upload high-entropy payload");
    assert_eq!(uploaded.key, "archive.zip");
    assert_eq!(uploaded.size_bytes, (expected_bytes.len() + 48) as u64);

    let downloaded = session
        .download_object_to_payload("archive.zip".into())
        .expect("download and decrypt high-entropy payload");
    assert_eq!(downloaded.into_bytes(), expected_bytes);

    // 2. validate_object_key rejects '.' / '..' segments, '..' substrings, dot-only keys, and DEL (\x7f)
    assert!(validate_object_key("../secret.bin").is_err());
    assert!(validate_object_key("docs/../../etc/passwd").is_err());
    assert!(validate_object_key("docs\\..\\secret.bin").is_err());
    assert!(validate_object_key("./secret.bin").is_err());
    assert!(validate_object_key("docs/./secret.bin").is_err());
    assert!(validate_object_key(".").is_err());
    assert!(validate_object_key("...").is_err());
    assert!(validate_object_key("bad\x7fkey.bin").is_err());
    assert!(validate_object_key("docs/report..v2.pdf").is_err());
    assert!(validate_object_key("folder/report..v2.txt").is_err());
    assert!(validate_object_key("docs/report_v2.pdf").is_ok());

    // 3. ConnectionConfig::is_valid validates s3nomi bucket naming rules
    let mut bad_bucket_cfg = sample_valid_config();
    bad_bucket_cfg.bucket = "b_test".to_string();
    assert!(bad_bucket_cfg.is_valid());
    bad_bucket_cfg.bucket = "vault_1".to_string();
    assert!(bad_bucket_cfg.is_valid());
    bad_bucket_cfg.bucket = "__batch__".to_string();
    assert!(!bad_bucket_cfg.is_valid());
    bad_bucket_cfg.bucket = "__system__".to_string();
    assert!(!bad_bucket_cfg.is_valid());
    bad_bucket_cfg.bucket = "bad/bucket".to_string();
    assert!(!bad_bucket_cfg.is_valid());

    // 4. apply_gateway_snapshot and apply_object_page normalize keys and auto-select first bucket
    let mut empty_b_cfg = ConnectionConfig::default_config();
    empty_b_cfg.bucket = String::new();
    let mut empty_bucket_session = S3nomiSession::new(empty_b_cfg);
    assert_eq!(empty_bucket_session.current_bucket(), "");

    empty_bucket_session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec![
            "  discovered-bucket  ".into(),
            "  vault_primary  ".into(),
            "__batch__".into(),
            "__system__".into(),
            "   ".into(),
        ],
        objects: vec![
            ObjectMetadata {
                key: "///folder/file.txt".into(),
                size_bytes: 42,
                last_modified_epoch_ms: 100,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 42,
                is_standalone: false,
                s3n_bind: None,
            },
            ObjectMetadata {
                key: " /// ".into(),
                size_bytes: 0,
                last_modified_epoch_ms: 100,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 0,
                is_standalone: false,
                s3n_bind: None,
            },
        ],
        objects_listed: true,
        datamap_updates: vec![ObjectMetadata {
            key: "/folder/file.txt".into(),
            size_bytes: 42,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"confirmed\"]}".into(),
            batch_offset: 12,
            file_length: 42,
            is_standalone: false,
            s3n_bind: None,
        }],
        ..GatewaySnapshot::default()
    });
    assert_eq!(empty_bucket_session.current_bucket(), "discovered-bucket");
    assert_eq!(
        empty_bucket_session.get_config().bucket,
        "discovered-bucket"
    );
    assert_eq!(empty_bucket_session.list_objects().len(), 1);
    assert_eq!(
        empty_bucket_session.list_objects()[0].key,
        "folder/file.txt"
    );
    assert_eq!(
        empty_bucket_session.list_objects()[0].data_map,
        "autonomi://{\"chunks\":[\"confirmed\"]}"
    );

    empty_bucket_session.begin_object_sync();
    empty_bucket_session.apply_object_page(vec![
        ObjectMetadata {
            key: "/folder/file.txt".into(),
            size_bytes: 84,
            last_modified_epoch_ms: 200,
            data_map: "autonomi://{\"chunks\":[\"confirmed2\"]}".into(),
            batch_offset: 0,
            file_length: 84,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "///".into(),
            size_bytes: 0,
            last_modified_epoch_ms: 200,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
            s3n_bind: None,
        },
    ]);
    empty_bucket_session.finish_object_sync(true, false);
    assert_eq!(empty_bucket_session.list_objects().len(), 1);
    assert_eq!(empty_bucket_session.list_objects()[0].size_bytes, 84);

    // 5. update_config and apply_gateway_snapshot preserve underscored buckets and filter invalid/reserved names
    assert!(empty_bucket_session
        .list_buckets()
        .contains(&"vault_primary".to_string()));
    assert!(!empty_bucket_session
        .list_buckets()
        .contains(&"__batch__".to_string()));
    assert!(!empty_bucket_session
        .list_buckets()
        .contains(&"__system__".to_string()));
    let mut invalid_cfg = empty_bucket_session.get_config();
    invalid_cfg.bucket = "bad/bucket".into();
    empty_bucket_session.update_config(invalid_cfg);
    assert_eq!(empty_bucket_session.current_bucket(), "discovered-bucket");
    assert!(!empty_bucket_session
        .list_buckets()
        .contains(&"bad/bucket".to_string()));
}

#[test]
fn test_empty_zero_byte_file_upload_and_download_roundtrip() {
    let srv = TestS3Server::start_permissive();
    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    let mut session = sample_keyed_session(cfg);

    // 1. upload_payload_mode with 0-byte S3nomiPayload on a regular file key must encrypt a 48-byte v3 envelope
    let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());
    let sync_meta = session
        .upload_payload_mode("empty_sync.txt".into(), &empty_payload, true)
        .unwrap();
    assert_eq!(sync_meta.key, "empty_sync.txt");
    assert_eq!(sync_meta.size_bytes, 48);
    assert!(!sync_meta.data_map.starts_with("autonomi://folder-marker/"));

    let dec_sync = session
        .download_object_to_payload("empty_sync.txt".into())
        .unwrap();
    assert!(dec_sync.is_empty());
    assert_eq!(dec_sync.len(), 0);

    // 2. upload_file_from_path with a 0-byte disk file must also encrypt and decrypt back to 0 bytes
    let sandbox = TempTestDir::new("zero_byte_roundtrip");
    let empty_src = sandbox.join("zero_byte_src.txt");
    let empty_dst = sandbox.join("zero_byte_dst.txt");
    std::fs::write(&empty_src, b"").unwrap();

    let file_meta = session
        .upload_file_from_path_mode(
            "empty_disk.txt".into(),
            empty_src.to_string_lossy().to_string(),
            true,
        )
        .unwrap();
    assert_eq!(file_meta.size_bytes, 48);

    let saved_path = session
        .download_object_to_path(
            "empty_disk.txt".into(),
            empty_dst.to_string_lossy().to_string(),
            true,
        )
        .unwrap();
    assert_eq!(std::fs::read(&saved_path).unwrap(), b"");
}

#[test]
fn test_sync_upload_timeout_downgrades_to_spooled_and_resolves_via_polling() {
    let timeout_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message></Error>"#;
    let srv = TestS3Server::from_queued_tuples(vec![
        // 0. Pre-overwrite HEAD probe for sync_slow_1.bin (cold catalog -> 404 NotFound)
        (404, vec![], vec![]),
        // 1. upload_object_sync -> 400 RequestTimeout -> downgraded to "spooled"
        (400, vec![], timeout_xml.as_bytes().to_vec()),
        // 1b. Pre-overwrite HEAD probe for sync_slow_2.bin (cold catalog -> 404 NotFound)
        (404, vec![], vec![]),
        // 2. upload_payload (with fast_mode = false) -> 408 RequestTimeout -> downgraded to "spooled"
        (408, vec![], timeout_xml.as_bytes().to_vec()),
        // 2b. Vault epoch check on update_pending_datamaps (local_clock == 0 -> 404 valid)
        (404, vec![], vec![]),
        // 3. Manifest polling -> sync_slow_1.bin committed to autonomi://, sync_slow_2.bin still spooled
        (
            200,
            vec![("content-type", "application/json")],
            br#"[{"key":"sync_slow_1.bin","size":128,"etag":"\"e1\"","datamap":"{\"chunks\":[\"a\"]}","batch_offset":64,"file_length":128},{"key":"sync_slow_2.bin","size":128,"etag":"\"e2\"","datamap":"","batch_offset":0,"file_length":0}]"#
                .to_vec(),
        ),
        // 3b. Pre-overwrite HEAD probe for async_err.bin (cold catalog -> 404 NotFound)
        (404, vec![], vec![]),
        // 4. Async upload (fast_mode = true) receiving 400 RequestTimeout -> still fails
        (400, vec![], timeout_xml.as_bytes().to_vec()),
    ]);

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-sync".into(),
        bucket: "b-sync".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(0),
        ..GatewaySnapshot::default()
    });

    // 1. upload_object_sync downgrades RequestTimeout to "spooled" and increments pending_uploads
    let meta1 = session
        .upload_object_sync(
            "sync_slow_1.bin".into(),
            b"confidential sync payload 1".to_vec(),
        )
        .unwrap();
    assert_eq!(meta1.key, "sync_slow_1.bin");
    assert_eq!(meta1.data_map, "spooled");
    assert_eq!(session.get_quota_info().pending_uploads, 1);

    // 2. Switching session to Sync Mode (fast_mode = false) also downgrades 408 RequestTimeout to "spooled"
    session.set_fast_mode(false);
    let payload2 = crate::api::payload::S3nomiPayload::new(b"confidential sync payload 2".to_vec());
    let meta2 = session
        .upload_payload("sync_slow_2.bin".into(), &payload2)
        .unwrap();
    assert_eq!(meta2.key, "sync_slow_2.bin");
    assert_eq!(meta2.data_map, "spooled");
    assert_eq!(session.get_quota_info().pending_uploads, 2);
    assert_eq!(session.list_objects().len(), 2);

    // 3. Background datamap polling transitions sync_slow_1.bin to autonomi:// and decrements pending_uploads
    let updated = session.update_pending_datamaps().unwrap();
    assert_eq!(updated, 1);
    assert_eq!(session.get_quota_info().pending_uploads, 1);
    let objs = session.list_objects();
    let o1 = objs.iter().find(|o| o.key == "sync_slow_1.bin").unwrap();
    let o2 = objs.iter().find(|o| o.key == "sync_slow_2.bin").unwrap();
    assert_eq!(o1.data_map, "autonomi://{\"chunks\":[\"a\"]}");
    assert_eq!(o1.batch_offset, 64);
    assert_eq!(o1.file_length, 128);
    assert_eq!(o2.data_map, "spooled");

    // 4. In Fast Mode (is_sync = false), a 400 RequestTimeout response remains an error
    session.set_fast_mode(true);
    let async_err = session.upload_object("async_err.bin".into(), b"payload".to_vec());
    assert!(async_err.is_err());
    assert!(async_err.unwrap_err().contains("RequestTimeout"));
}

#[test]
fn test_primary_session_survives_secondary_cancel_session_while_worker_stays_cancelled() {
    let srv = TestS3Server::start();
    srv.create_bucket("alpha-vault");

    let cfg = ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "dev-tenant".to_string(),
        bucket: "alpha-vault".to_string(),
        access_key: "AKIA_TEST".to_string(),
        secret_key: "SECRET_TEST".to_string(),
        passphrase: "correct horse battery staple".to_string(),
    };

    let primary = S3nomiSession::new(cfg.clone());
    let worker = S3nomiSession::with_derived_key(cfg.clone(), [9u8; 32]);

    // Simulate StorageExplorerView.didUpdateWidget + runDirectoryUploadIsolatePool.shutdownAll:
    // 1. primary cancels active transfers
    primary.cancel_active_transfers();
    // 2. throwaway cancelSession in shutdownAll() cancels active transfers on the same endpoint
    let cancel_session = S3nomiSession::new(cfg);
    cancel_session.cancel_active_transfers();
    drop(cancel_session);

    // Worker session must remain permanently cancelled
    assert!(
        worker.is_transfer_cancelled(),
        "Worker session created via with_derived_key must stay cancelled"
    );
    let worker_err = worker.fetch_gateway_metadata().unwrap_err();
    assert!(
        worker_err.contains("Transfer cancelled"),
        "Expected worker request to fail with Transfer cancelled, got: {worker_err}"
    );

    // Primary UI session must automatically adopt the fresh endpoint cancel token and succeed
    assert!(
        !primary.is_transfer_cancelled(),
        "Primary session must not remain poisoned by secondary cancelSession"
    );
    let snap = primary
        .fetch_gateway_metadata()
        .expect("Primary session request must succeed after secondary cancelSession");
    assert_eq!(snap.buckets, vec!["alpha-vault".to_string()]);
}

#[test]
fn test_download_object_to_path_symlink_and_toctou_protection() {
    let base_dir = TempTestDir::new("symlink_toctou");
    let work_dir = base_dir.join("workspace");
    let outside_dir = base_dir.join("outside_secret");
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let victim_file = outside_dir.join("host_passwd.txt");
    let victim_initial = b"DO_NOT_OVERWRITE_HOST_FILE_2026";
    std::fs::write(&victim_file, victim_initial).unwrap();

    let raw_payload = b"Decrypted s3nomi object payload bytes";
    let enc_bytes = encrypt_sample_v3_envelope(raw_payload);

    // Spawn a mock S3 server that also simulates mid-flight TOCTOU symlink swaps on specific paths
    #[cfg(unix)]
    let raced_file_target = work_dir.join("toctou_raced_file.bin");
    #[cfg(unix)]
    let raced_dir_parent = work_dir.join("toctou_raced_dir");
    #[cfg(unix)]
    std::fs::create_dir_all(&raced_dir_parent).unwrap();
    #[cfg(unix)]
    let raced_dir_target = raced_dir_parent.join("inside.bin");

    #[cfg(unix)]
    let victim_for_server = victim_file.clone();
    #[cfg(unix)]
    let outside_for_server = outside_dir.clone();
    #[cfg(unix)]
    let raced_file_for_server = raced_file_target.clone();
    #[cfg(unix)]
    let raced_dir_for_server = raced_dir_parent.clone();
    let enc_for_server = enc_bytes;

    let srv = TestS3Server::with_hook(move |req, _store| {
        #[cfg(unix)]
        {
            if req.path.ends_with("/race_file.bin") {
                let _ = std::fs::remove_file(&raced_file_for_server);
                let _ = std::os::unix::fs::symlink(&victim_for_server, &raced_file_for_server);
            } else if req.path.ends_with("/race_dir.bin") {
                let _ = std::fs::remove_dir_all(&raced_dir_for_server);
                let _ = std::os::unix::fs::symlink(&outside_for_server, &raced_dir_for_server);
            }
        }
        let key_from_path = req.path.strip_prefix("/sec-bucket/").unwrap_or("item.bin");
        let bind_hex = sample_s3n_bind_hex("sec-bucket", key_from_path, &enc_for_server);
        HookAction::Respond(
            MockHttpResponse::status(200)
                .with_header("Content-Type", "application/octet-stream")
                .with_header("x-amz-meta-s3n-bind", &bind_hex)
                .with_body(enc_for_server.clone()),
        )
    });

    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "sec-bucket".into();
    let mut session = sample_keyed_session(cfg);

    for key in ["item.bin", "race_file.bin", "race_dir.bin"] {
        session.add_object(ObjectMetadata {
            key: key.into(),
            size_bytes: raw_payload.len() as u64,
            last_modified_epoch_ms: 1700000000000,
            data_map: "autonomi://{\"chunks\":[\"sec\"]}".into(),
            batch_offset: 0,
            file_length: raw_payload.len() as u64,
            is_standalone: false,
            s3n_bind: None,
        });
    }

    // 1. Directory target paths (trailing slash or existing directory) must be rejected
    let trailing_slash_err = session
        .download_object_to_path("item.bin".into(), format!("{}/", work_dir.display()), true)
        .unwrap_err();
    assert!(trailing_slash_err.contains("directory"));

    let existing_dir_err = session
        .download_object_to_path(
            "item.bin".into(),
            work_dir.to_string_lossy().to_string(),
            true,
        )
        .unwrap_err();
    assert!(existing_dir_err.contains("directory"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 2. Symlink at target file path pointing to existing victim file (both overwrite=false and overwrite=true)
        let file_symlink = work_dir.join("evil_file_link.bin");
        symlink(&victim_file, &file_symlink).unwrap();

        for overwrite in [false, true] {
            let err = session
                .download_object_to_path(
                    "item.bin".into(),
                    file_symlink.to_string_lossy().to_string(),
                    overwrite,
                )
                .expect_err("symlink at target file path must be rejected");
            assert!(
                err.contains("symlink"),
                "Expected symlink error for overwrite={overwrite}, got: {err}"
            );
            assert_eq!(
                std::fs::read(&victim_file).unwrap(),
                victim_initial,
                "Victim file must never be modified or truncated"
            );
        }

        // 3. Dangling symlink at target file path pointing to non-existent file
        let nonexistent_victim = outside_dir.join("dangling_created.txt");
        let dangling_file_symlink = work_dir.join("dangling_file_link.bin");
        symlink(&nonexistent_victim, &dangling_file_symlink).unwrap();

        for overwrite in [false, true] {
            let err = session
                .download_object_to_path(
                    "item.bin".into(),
                    dangling_file_symlink.to_string_lossy().to_string(),
                    overwrite,
                )
                .expect_err("dangling symlink at target file path must be rejected");
            assert!(
                err.contains("symlink"),
                "Expected symlink error, got: {err}"
            );
            assert!(
                !nonexistent_victim.exists(),
                "Dangling symlink target must never be created"
            );
        }

        // 4. Symlink in parent directory component (direct and nested non-existent child)
        let dir_symlink = work_dir.join("linked_outside_dir");
        symlink(&outside_dir, &dir_symlink).unwrap();

        for target in [
            dir_symlink.join("host_passwd.txt"),
            dir_symlink.join("nested_sub").join("escaped.bin"),
        ] {
            for overwrite in [false, true] {
                let err = session
                    .download_object_to_path(
                        "item.bin".into(),
                        target.to_string_lossy().to_string(),
                        overwrite,
                    )
                    .expect_err("symlink in parent directory component must be rejected");
                assert!(
                    err.contains("symlink"),
                    "Expected symlink error, got: {err}"
                );
                assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);
                assert!(!outside_dir.join("nested_sub").exists());
            }
        }

        // 5. Dangling symlink in parent directory component
        let dangling_dir_symlink = work_dir.join("dangling_parent_link");
        symlink(
            outside_dir.join("missing_dir_target"),
            &dangling_dir_symlink,
        )
        .unwrap();
        let err_dangling_parent = session
            .download_object_to_path(
                "item.bin".into(),
                dangling_dir_symlink
                    .join("child.bin")
                    .to_string_lossy()
                    .to_string(),
                true,
            )
            .expect_err("dangling parent directory symlink must be rejected");
        assert!(err_dangling_parent.contains("symlink"));
        assert!(!outside_dir.join("missing_dir_target").exists());

        // 6. Mid-download TOCTOU race: target file replaced with symlink during HTTP GET
        let toctou_file_err = session
            .download_object_to_path(
                "race_file.bin".into(),
                raced_file_target.to_string_lossy().to_string(),
                true,
            )
            .expect_err("TOCTOU raced file symlink must be rejected before open/write");
        assert!(
            toctou_file_err.contains("symlink"),
            "Expected symlink error on TOCTOU file race, got: {toctou_file_err}"
        );
        assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);

        // 7. Mid-download TOCTOU race: parent directory replaced with symlink during HTTP GET
        let toctou_dir_err = session
            .download_object_to_path(
                "race_dir.bin".into(),
                raced_dir_target.to_string_lossy().to_string(),
                true,
            )
            .expect_err("TOCTOU raced parent directory symlink must be rejected");
        assert!(
            toctou_dir_err.contains("symlink"),
            "Expected symlink error on TOCTOU dir race, got: {toctou_dir_err}"
        );
        assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);
        assert!(!outside_dir.join("inside.bin").exists());
    }

    // 8. Legitimate download and legitimate overwrite (truncating larger file to smaller payload) succeed
    let clean_target = work_dir.join("clean_subdir").join("legit.bin");
    std::fs::create_dir_all(clean_target.parent().unwrap()).unwrap();
    std::fs::write(&clean_target, vec![b'X'; 512]).unwrap();

    let saved = session
        .download_object_to_path(
            "item.bin".into(),
            clean_target.to_string_lossy().to_string(),
            true,
        )
        .expect("legitimate overwrite of regular file in symlink-free directory should succeed");
    assert_eq!(
        std::path::Path::new(&saved),
        std::fs::canonicalize(&clean_target).unwrap()
    );
    assert_eq!(std::fs::read(&saved).unwrap(), raw_payload);
}

#[test]
fn test_zero_copy_upload_pipeline_branches_and_envelope_roundtrip() {
    let derived_key = *SAMPLE_TEST_VAULT_KEY;
    let pt1 = b"Borrowed S3nomiPayload uploaded without intermediate S3nomiPayload::clone".to_vec();
    let pt2 = b"File read directly into pre-reserved Vec<u8> and encrypted in-place".to_vec();
    let pt3 =
        b"Raw Vec<u8> with pre-reserved 48-byte envelope capacity encrypted in-place".to_vec();

    // Stateful mock server retains each uploaded envelope + `x-amz-meta-s3n-bind` tag so
    // download-side object-swap verification validates the exact uploaded ciphertext header.
    let srv = TestS3Server::start_permissive();
    srv.with_store(|s| {
        s.sync_datamap_uri = "autonomi://{\"chunks\":[\"1\"]}".to_string();
    });

    let cfg = ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t".to_string(),
        bucket: "b1".to_string(),
        access_key: "ak".to_string(),
        secret_key: "sk".to_string(),
        passphrase: String::new(),
    };
    let mut session = S3nomiSession::with_derived_key(cfg, derived_key);

    // 1. Borrowed unencrypted S3nomiPayload uploaded via upload_payload_mode
    let payload1 = crate::api::payload::S3nomiPayload::new(pt1.clone());
    let m1 = session
        .upload_payload_mode("borrowed.bin".into(), &payload1, true)
        .expect("upload_payload_mode should succeed");
    assert_eq!(m1.size_bytes, (pt1.len() + 48) as u64);
    assert!(!payload1.is_envelope_encrypted());

    // 2 & 3. File upload (regular file key + folder marker key)
    let sandbox = TempTestDir::new("pipeline_file");
    let tmp_file = sandbox.join("pipeline_file.bin");
    std::fs::write(&tmp_file, &pt2).unwrap();
    let m2 = session
        .upload_file_from_path_mode(
            "from_disk.bin".into(),
            tmp_file.to_string_lossy().to_string(),
            false,
        )
        .expect("upload_file_from_path_mode should succeed");
    assert_eq!(m2.size_bytes, (pt2.len() + 48) as u64);

    let mf1 = session
        .upload_file_from_path_mode(
            "disk_folder/".into(),
            tmp_file.to_string_lossy().to_string(),
            false,
        )
        .expect("upload_file_from_path_mode with folder key");
    assert_eq!(mf1.size_bytes, 0);

    // 4 & 5. Raw Vec<u8> with pre-reserved +48 capacity and folder marker key
    let mut reserved_vec = Vec::with_capacity(pt3.len() + 48);
    reserved_vec.extend_from_slice(&pt3);
    let m3 = session
        .upload_object_mode("reserved.bin".into(), reserved_vec, true)
        .expect("upload_object_mode should succeed");
    assert_eq!(m3.size_bytes, (pt3.len() + 48) as u64);

    let mf2 = session
        .upload_object_mode("obj_folder/".into(), b"ignored".to_vec(), false)
        .expect("upload_object_mode with folder key");
    assert_eq!(mf2.size_bytes, 0);

    // 6. Verify round-trip decryption via download_object_to_payload
    let dl1 = session
        .download_object_to_payload("borrowed.bin".into())
        .unwrap();
    assert_eq!(dl1.into_bytes(), pt1);
    let dl2 = session
        .download_object_to_payload("from_disk.bin".into())
        .unwrap();
    assert_eq!(dl2.into_bytes(), pt2);
    let dl3 = session
        .download_object_to_payload("reserved.bin".into())
        .unwrap();
    assert_eq!(dl3.into_bytes(), pt3);
}

#[test]
fn test_remove_object_key_based_deletion_resists_concurrent_index_shifts() {
    let srv = TestS3Server::start_permissive();

    let session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "race-tenant".into(),
        bucket: "race-bucket".into(),
        access_key: "AK_RACE".into(),
        secret_key: "SK_RACE".into(),
        passphrase: String::new(),
    });

    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(0),
        ..GatewaySnapshot::default()
    });

    for (key, size) in [
        ("alpha.bin", 100u64),
        ("beta_target.bin", 200),
        ("gamma.bin", 300),
    ] {
        session.add_object(ObjectMetadata {
            key: key.into(),
            size_bytes: size,
            last_modified_epoch_ms: 1000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: size,
            is_standalone: false,
            s3n_bind: None,
        });
    }
    assert_eq!(session.get_quota_info().pending_uploads, 3);

    // Start a sync and mutate the object vector before remove_object executes:
    // remove alpha.bin (shifting beta_target.bin from index 1 to 0 and gamma.bin to 1)
    // and prepend a newly paged object.
    session.begin_object_sync();
    session.apply_object_page(vec![
        ObjectMetadata {
            key: "00_prepended.bin".into(),
            size_bytes: 50,
            last_modified_epoch_ms: 1001,
            data_map: "autonomi://{\"chunks\":[\"00\"]}".into(),
            batch_offset: 0,
            file_length: 50,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "beta_target.bin".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 1000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "gamma.bin".into(),
            size_bytes: 300,
            last_modified_epoch_ms: 1000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 300,
            is_standalone: false,
            s3n_bind: None,
        },
    ]);
    session.remove_local_objects(vec!["alpha.bin".into()]);
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Delete beta_target.bin by key (with leading slash normalization) and verify
    // gamma.bin and 00_prepended.bin are never touched.
    assert!(session.remove_object("/beta_target.bin".into()).unwrap());
    let remaining: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
    assert_eq!(remaining, vec!["gamma.bin", "00_prepended.bin"]);
    assert_eq!(session.get_quota_info().used_bytes, 350);
    assert_eq!(session.get_quota_info().pending_uploads, 1);

    // Finishing the active sync must not resurrect beta_target.bin because remove_object
    // also pruned it from sync_seen_keys.
    session.finish_object_sync(true, false);
    let after_sync: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
    assert_eq!(after_sync, vec!["gamma.bin", "00_prepended.bin"]);

    // remove_object_by_key alias works identically and returns false once already removed.
    assert!(session.remove_object_by_key("gamma.bin".into()).unwrap());
    assert!(!session.remove_object_by_key("gamma.bin".into()).unwrap());
    assert_eq!(session.get_quota_info().used_bytes, 50);
    assert_eq!(session.get_quota_info().pending_uploads, 0);

    let paths: Vec<String> = srv
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path)
        .collect();
    assert_eq!(
        paths,
        vec![
            "/race-bucket/beta_target.bin".to_string(),
            "/race-bucket/gamma.bin".to_string(),
        ]
    );
}

#[test]
fn test_delete_folder_remote_lists_and_deletes_unpaged_remote_prefix_objects() {
    let srv = TestS3Server::with_hook(|req, _store| {
        if req.method == "GET" {
            let xml = if req.query_param("continuation-token") == Some("page2-token") {
                r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>project/sub/unpaged_page2.bin</Key>
    <Size>300</Size>
  </Contents>
</ListBucketResult>"#
            } else {
                r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>page2-token</NextContinuationToken>
  <Contents>
    <Key>project/paged.bin</Key>
    <Size>100</Size>
  </Contents>
  <Contents>
    <Key>project/unpaged_page1.bin</Key>
    <Size>200</Size>
  </Contents>
  <Contents>
    <Key>other/keep.bin</Key>
    <Size>400</Size>
  </Contents>
</ListBucketResult>"#
            };
            HookAction::Respond(MockHttpResponse::status(200).with_xml(xml))
        } else if req.method == "DELETE" {
            HookAction::Respond(MockHttpResponse::status(204))
        } else {
            HookAction::Respond(MockHttpResponse::status(404))
        }
    });

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-folder".into(),
        bucket: "folder-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });

    // Only project/paged.bin and other/keep.bin are in local session.objects;
    // project/unpaged_page1.bin and project/sub/unpaged_page2.bin exist only on the remote gateway.
    session.add_object(ObjectMetadata {
        key: "project/paged.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 1_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "other/keep.bin".into(),
        size_bytes: 400,
        last_modified_epoch_ms: 1_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 400,
        is_standalone: false,
        s3n_bind: None,
    });

    let removed_local = session.delete_folder("project".into()).unwrap();
    assert_eq!(removed_local, 1);

    let remaining: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
    assert_eq!(remaining, vec!["other/keep.bin".to_string()]);

    let all_reqs = srv.recorded_requests();
    let queries: Vec<String> = all_reqs
        .iter()
        .filter(|r| r.method == "GET")
        .map(|r| r.target.clone())
        .collect();
    assert_eq!(queries.len(), 2);
    assert!(queries[0].contains("prefix=project%2F"));
    assert!(queries[1].contains("prefix=project%2F"));
    assert!(queries[1].contains("continuation-token=page2-token"));

    let mut deleted: Vec<String> = all_reqs
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path)
        .collect();
    deleted.sort();
    assert_eq!(
        deleted,
        vec![
            "/folder-bucket/project/paged.bin".to_string(),
            "/folder-bucket/project/sub/unpaged_page2.bin".to_string(),
            "/folder-bucket/project/unpaged_page1.bin".to_string(),
        ]
    );
}

#[test]
fn test_object_keys_and_folders_preserve_leading_and_trailing_spaces_without_collision() {
    let manifest_json = r#"[
        {"key":"report.txt","size":60,"etag":"\"e1\"","datamap":"{\"chunks\":[\"dm_exact\"]}","batch_offset":0,"file_length":60},
        {"key":" report.txt","size":61,"etag":"\"e2\"","datamap":"{\"chunks\":[\"dm_leading\"]}","batch_offset":0,"file_length":61},
        {"key":"report.txt ","size":62,"etag":"\"e3\"","datamap":"{\"chunks\":[\"dm_trailing\"]}","batch_offset":0,"file_length":62},
        {"key":" report.txt ","size":63,"etag":"\"e4\"","datamap":"{\"chunks\":[\"dm_both\"]}","batch_offset":0,"file_length":63}
    ]"#;
    let mut store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        manifest_behavior: ManifestBehavior::CustomJson(manifest_json.to_string()),
        ..MockS3Store::default()
    };
    store.put_object(
        "space-bucket",
        " spaced folder / item.bin ",
        vec![0u8; 12],
        "spooled",
    );
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-space".into(),
        bucket: "space-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });

    // 1. Upload 4 distinct keys that differ only by leading/trailing spaces (plus optional leading '/')
    session
        .upload_object("report.txt".into(), b"payload-exact".to_vec())
        .unwrap();
    session
        .upload_object(" report.txt".into(), b"payload-leading".to_vec())
        .unwrap();
    session
        .upload_object("report.txt ".into(), b"payload-trailing".to_vec())
        .unwrap();
    session
        .upload_object("/// report.txt ".into(), b"payload-both".to_vec())
        .unwrap();

    assert_eq!(session.list_objects().len(), 4);

    // 2. Poll manifest and verify each spaced key receives its own distinct datamap
    let updated = session.update_pending_datamaps().unwrap();
    assert_eq!(updated, 4);
    let objs = session.list_objects();
    assert_eq!(
        objs.iter()
            .find(|o| o.key == "report.txt")
            .unwrap()
            .data_map,
        "autonomi://{\"chunks\":[\"dm_exact\"]}"
    );
    assert_eq!(
        objs.iter()
            .find(|o| o.key == " report.txt")
            .unwrap()
            .data_map,
        "autonomi://{\"chunks\":[\"dm_leading\"]}"
    );
    assert_eq!(
        objs.iter()
            .find(|o| o.key == "report.txt ")
            .unwrap()
            .data_map,
        "autonomi://{\"chunks\":[\"dm_trailing\"]}"
    );
    assert_eq!(
        objs.iter()
            .find(|o| o.key == " report.txt ")
            .unwrap()
            .data_map,
        "autonomi://{\"chunks\":[\"dm_both\"]}"
    );

    // 3. Download each key and verify zero cross-key collision
    assert_eq!(
        session
            .download_object_to_payload("report.txt".into())
            .unwrap()
            .into_bytes(),
        b"payload-exact"
    );
    assert_eq!(
        session
            .download_object_to_payload(" report.txt".into())
            .unwrap()
            .into_bytes(),
        b"payload-leading"
    );
    assert_eq!(
        session
            .download_object_to_payload("report.txt ".into())
            .unwrap()
            .into_bytes(),
        b"payload-trailing"
    );
    assert_eq!(
        session
            .download_object_to_payload(" report.txt ".into())
            .unwrap()
            .into_bytes(),
        b"payload-both"
    );

    // 4. Deleting `" report.txt "` must ONLY delete `/space-bucket/%20report.txt%20`
    //    and MUST NOT delete `"report.txt"`, `" report.txt"`, or `"report.txt "`.
    assert!(session.remove_object(" report.txt ".into()).unwrap());
    let remaining_keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
    assert_eq!(remaining_keys.len(), 3);
    assert!(remaining_keys.contains(&"report.txt".to_string()));
    assert!(remaining_keys.contains(&" report.txt".to_string()));
    assert!(remaining_keys.contains(&"report.txt ".to_string()));
    assert!(!remaining_keys.contains(&" report.txt ".to_string()));

    // `"report.txt"` is still intact on the server and downloadable!
    assert_eq!(
        session
            .download_object_to_payload("report.txt".into())
            .unwrap()
            .into_bytes(),
        b"payload-exact"
    );

    // 5. Folder creation and remote/local deletion preserve leading/trailing spaces in folder names
    assert!(session.create_folder(" spaced folder /".into()).unwrap());
    assert!(session.create_folder("spaced folder/".into()).unwrap());
    let removed_local = session.delete_folder(" spaced folder ".into()).unwrap();
    assert_eq!(removed_local, 1);
    // Unspaced `"spaced folder/"` must remain untouched in local state!
    assert!(session
        .list_objects()
        .iter()
        .any(|o| o.key == "spaced folder/"));
    assert!(!session
        .list_objects()
        .iter()
        .any(|o| o.key.starts_with(" spaced folder /")));

    let logged: Vec<String> = srv
        .recorded_requests()
        .into_iter()
        .map(|r| r.request_line())
        .collect();
    assert!(logged
        .iter()
        .any(|l| l.starts_with("PUT /space-bucket/report.txt ")));
    assert!(logged
        .iter()
        .any(|l| l.starts_with("PUT /space-bucket/%20report.txt ")));
    assert!(logged
        .iter()
        .any(|l| l.starts_with("PUT /space-bucket/report.txt%20 ")));
    assert!(logged
        .iter()
        .any(|l| l.starts_with("PUT /space-bucket/%20report.txt%20 ")));
    assert!(logged
        .iter()
        .any(|l| l.starts_with("DELETE /space-bucket/%20report.txt%20 ")));
    assert!(!logged
        .iter()
        .any(|l| l.starts_with("DELETE /space-bucket/report.txt ")));
    assert!(logged
        .iter()
        .any(|l| l.starts_with("DELETE /space-bucket/%20spaced%20folder%20/%20item.bin%20 ")));
}

#[test]
fn test_add_objects_batch_upserts_in_linear_time_and_tracks_quota_pending_and_sync() {
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: "http://127.0.0.1:9".into(),
        tenant: "t-batch".into(),
        bucket: "batch-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "BatchPassphrase!2026".into(),
    });

    // Seed baseline server quota/pending telemetry
    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["batch-bucket".into(), "other-bucket".into()],
        objects: vec![],
        objects_listed: false,
        datamap_updates: vec![],
        tenant_used_bytes: Some(1_000),
        tenant_quota_bytes: Some(100_000),
        tenant_monthly_used_bytes: Some(1_000),
        tenant_monthly_quota_bytes: Some(100_000),
        pending_uploads: Some(0),
        spool_used_bytes: Some(0),
        spool_max_bytes: Some(100_000),
    });

    // 1. Empty / slash-only batch is a no-op
    session.add_objects_batch(vec![
        ObjectMetadata {
            key: "".into(),
            size_bytes: 500,
            last_modified_epoch_ms: 1,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 500,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "///".into(),
            size_bytes: 500,
            last_modified_epoch_ms: 1,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 500,
            is_standalone: false,
            s3n_bind: None,
        },
    ]);
    assert!(session.list_objects().is_empty());
    assert_eq!(session.get_quota_info().used_bytes, 1_000);
    assert_eq!(session.get_quota_info().pending_uploads, 0);

    // 2. Seed an existing committed object and start an object sync
    session.add_object(ObjectMetadata {
        key: "dir/existing.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 10,
        data_map: "autonomi://{\"chunks\":[\"old_committed\"]}".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().used_bytes, 1_100);
    assert_eq!(session.get_quota_info().pending_uploads, 0);

    session.begin_object_sync();

    // 3. Batch upsert during active sync:
    //    - Overwrites `dir/existing.bin` (committed -> spooled, size 100 -> 250)
    //    - Inserts `dir/intra_flip.bin` as committed then overwrites it with spooled in the same batch
    //    - Inserts `dir/intra_commit.bin` as spooled then overwrites it with committed in the same batch
    //    - Inserts `///dir/new_spooled.bin` (leading slashes normalized)
    session.add_objects_batch(vec![
        ObjectMetadata {
            key: "dir/existing.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 20,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 250,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "dir/intra_flip.bin".into(),
            size_bytes: 50,
            last_modified_epoch_ms: 21,
            data_map: "autonomi://{\"chunks\":[\"flip_v1\"]}".into(),
            batch_offset: 0,
            file_length: 50,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "dir/intra_flip.bin".into(),
            size_bytes: 80,
            last_modified_epoch_ms: 22,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 80,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "dir/intra_commit.bin".into(),
            size_bytes: 60,
            last_modified_epoch_ms: 23,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 60,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "dir/intra_commit.bin".into(),
            size_bytes: 70,
            last_modified_epoch_ms: 24,
            data_map: "autonomi://{\"chunks\":[\"commit_v2\"]}".into(),
            batch_offset: 0,
            file_length: 70,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "///dir/new_spooled.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 25,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
            is_standalone: false,
            s3n_bind: None,
        },
    ]);

    // Finish sync: all 4 keys added via add_objects_batch must be retained in sync_seen_keys
    assert_eq!(session.finish_object_sync(true, false), 4);
    // Total local size = 250 + 80 + 70 + 100 = 500 -> server baseline 1_000 + 500 = 1_500
    // Pending spooled = existing.bin + intra_flip.bin + new_spooled.bin = 3
    let quota = session.get_quota_info();
    assert_eq!(quota.used_bytes, 1_500);
    assert_eq!(quota.pending_uploads, 3);

    // Verify overwritten_datamaps recorded both `dir/existing.bin` and `dir/intra_flip.bin`,
    // and cleared `dir/intra_commit.bin`
    {
        let inner = session.read_inner();
        let overwritten = inner.catalog.overwritten_datamaps();
        assert_eq!(
            overwritten
                .get(&("batch-bucket".into(), "dir/existing.bin".into()))
                .map(String::as_str),
            Some("autonomi://{\"chunks\":[\"old_committed\"]}")
        );
        assert_eq!(
            overwritten
                .get(&("batch-bucket".into(), "dir/intra_flip.bin".into()))
                .map(String::as_str),
            Some("autonomi://{\"chunks\":[\"flip_v1\"]}")
        );
        assert!(!overwritten.contains_key(&("batch-bucket".into(), "dir/intra_commit.bin".into())));
    }

    // 4. Cross-bucket batch insertion into `other-bucket`
    session.add_objects_batch_in_bucket(
        vec![
            ObjectMetadata {
                key: "other/a.bin".into(),
                size_bytes: 200,
                last_modified_epoch_ms: 30,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 200,
                is_standalone: false,
                s3n_bind: None,
            },
            ObjectMetadata {
                key: "other/b.bin".into(),
                size_bytes: 300,
                last_modified_epoch_ms: 31,
                data_map: "autonomi://{\"chunks\":[\"other_b\"]}".into(),
                batch_offset: 0,
                file_length: 300,
                is_standalone: false,
                s3n_bind: None,
            },
        ],
        Some("other-bucket".into()),
    );
    // Active bucket (`batch-bucket`) still has 4 objects, while multi-bucket quota/pending includes `other-bucket`
    assert_eq!(session.list_objects().len(), 4);
    let quota_after_other = session.get_quota_info();
    assert_eq!(quota_after_other.used_bytes, 2_000);
    assert_eq!(quota_after_other.pending_uploads, 4);

    session.select_bucket("other-bucket".into());
    assert_eq!(session.list_objects().len(), 2);
}

#[test]
fn test_cross_bucket_download_isolation_and_worker_empty_object_list_download() {
    let raw_bucket_a = b"Bucket A authentic secret payload bytes";
    let raw_bucket_b = b"Bucket B DIFFERENT secret payload bytes";

    let bytes_a = encrypt_sample_v3_envelope(raw_bucket_a);
    let bytes_a_len = bytes_a.len() as u64;
    let bind_a = sample_s3n_bind_hex("bucket-a", "shared/report.bin", &bytes_a);
    let bytes_b = encrypt_sample_v3_envelope(raw_bucket_b);
    let bytes_b_len = bytes_b.len() as u64;
    let bind_b = sample_s3n_bind_hex("bucket-b", "shared/report.bin", &bytes_b);

    let srv = TestS3Server::start();
    srv.put_object("bucket-a", "shared/report.bin", bytes_a, "spooled");
    srv.put_object("bucket-b", "shared/report.bin", bytes_b, "spooled");
    srv.with_store(|st| {
        if let Some(obj) = st
            .objects
            .get_mut(&("bucket-a".to_string(), "shared/report.bin".to_string()))
        {
            obj.s3n_bind = Some(bind_a);
        }
        if let Some(obj) = st
            .objects
            .get_mut(&("bucket-b".to_string(), "shared/report.bin".to_string()))
        {
            obj.s3n_bind = Some(bind_b);
        }
    });

    let sandbox = TempTestDir::new("cross_bucket_dl");
    let dl_dir = sandbox.join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();

    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "bucket-a".to_string();
    let session = sample_primary_keyed_session(cfg.clone());
    session
        .set_downloads_dir_override(Some(dl_dir.to_string_lossy().to_string()))
        .unwrap();

    // Populate same-named object in both bucket-a and bucket-b, then switch active bucket to bucket-b.
    session.add_object_in_bucket(
        ObjectMetadata {
            key: "shared/report.bin".into(),
            size_bytes: bytes_a_len,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"a\"]}".into(),
            batch_offset: 0,
            file_length: bytes_a_len,
            is_standalone: false,
            s3n_bind: None,
        },
        Some("bucket-a".into()),
    );
    session.add_object_in_bucket(
        ObjectMetadata {
            key: "shared/report.bin".into(),
            size_bytes: bytes_b_len,
            last_modified_epoch_ms: 200,
            data_map: "autonomi://{\"chunks\":[\"b\"]}".into(),
            batch_offset: 0,
            file_length: bytes_b_len,
            is_standalone: false,
            s3n_bind: None,
        },
        Some("bucket-b".into()),
    );
    session.select_bucket("bucket-b".into());
    assert_eq!(session.current_bucket(), "bucket-b");

    // 1. Explicit bucket-a download while active bucket is bucket-b must fetch & decrypt bucket-a's object.
    let payload_a = session
        .download_object_to_payload_in_bucket("shared/report.bin".into(), Some("bucket-a".into()))
        .unwrap();
    assert_eq!(payload_a.get_data(), raw_bucket_a);

    // 2. download_object_to_path_in_bucket with explicit bucket-a while active bucket is bucket-b.
    let target_a = sandbox.join("from_bucket_a.bin");
    let saved_a = session
        .download_object_to_path_in_bucket(
            "shared/report.bin".into(),
            target_a.to_string_lossy().to_string(),
            false,
            Some("bucket-a".into()),
        )
        .unwrap();
    assert_eq!(std::fs::read(&saved_a).unwrap(), raw_bucket_a);

    // 3. download_object_to_downloads_folder_in_bucket with explicit bucket-a while active bucket is bucket-b.
    let dl_saved = session
        .download_object_to_downloads_folder_in_bucket(
            "shared/report.bin".into(),
            Some("bucket-a".into()),
        )
        .unwrap();
    assert_eq!(std::fs::read(&dl_saved).unwrap(), raw_bucket_a);

    // 4. Worker session constructed via with_derived_key has an empty local `inner.objects` list,
    //    yet must still be able to download remote objects from the gateway.
    let derived_key = session.derive_vault_key().unwrap();
    let worker_session = S3nomiSession::with_derived_key(cfg, derived_key);
    worker_session.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);
    assert!(worker_session.list_objects().is_empty());

    let worker_payload = worker_session
        .download_object_to_payload("shared/report.bin".into())
        .unwrap();
    assert_eq!(worker_payload.get_data(), raw_bucket_a);

    let target_worker = sandbox.join("from_worker_session.bin");
    let saved_worker = worker_session
        .download_object_to_path_in_bucket(
            "shared/report.bin".into(),
            target_worker.to_string_lossy().to_string(),
            false,
            Some("bucket-b".into()),
        )
        .unwrap();
    assert_eq!(std::fs::read(&saved_worker).unwrap(), raw_bucket_b);
}

#[test]
fn test_concurrent_download_to_downloads_folder_and_cancel_active_transfers() {
    use std::sync::{Arc, Barrier};

    let raw_data = b"concurrent-single-file-download-payload".to_vec();
    let enc_bytes = encrypt_sample_v3_envelope(&raw_data);

    let srv = TestS3Server::start();
    let port = srv.port();
    let unique_key = format!("nested/race_report_{port}.bin");
    let bind_hex = sample_s3n_bind_hex("dl-race-bucket", &unique_key, &enc_bytes);
    srv.put_object("dl-race-bucket", &unique_key, enc_bytes, "spooled");
    srv.with_store(|st| {
        if let Some(obj) = st
            .objects
            .get_mut(&("dl-race-bucket".to_string(), unique_key.clone()))
        {
            obj.s3n_bind = Some(bind_hex);
        }
    });

    let sandbox = TempTestDir::new("concurrent_dl_race");
    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "dl-race-bucket".to_string();
    let session_inner = sample_primary_keyed_session(cfg.clone());
    session_inner
        .set_downloads_dir_override(Some(sandbox.path_str()))
        .unwrap();
    let session = Arc::new(session_inner);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = session.clone();
        let b = barrier.clone();
        let k = unique_key.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            s.download_object_to_downloads_folder(k)
        }));
    }

    let mut saved_paths = Vec::new();
    for h in handles {
        let path = h
            .join()
            .unwrap()
            .expect("concurrent download_object_to_downloads_folder must retry candidate name on AlreadyExists");
        assert_eq!(std::fs::read(&path).unwrap(), raw_data);
        saved_paths.push(path);
    }

    // All 4 threads must have written distinct files and issued exactly 4 HTTP GET requests (no re-downloads on collision).
    let unique_paths: std::collections::HashSet<String> = saved_paths.iter().cloned().collect();
    assert_eq!(unique_paths.len(), 4);
    let get_count = srv
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "GET")
        .count();
    assert_eq!(get_count, 4);

    // Verify cancel_active_transfers cancels worker sessions sharing the endpoint and resets the main session.
    let derived_key = session.derive_vault_key().unwrap();
    let worker_session = S3nomiSession::with_derived_key(cfg, derived_key);
    assert!(!session.is_transfer_cancelled());
    assert!(!worker_session.is_transfer_cancelled());

    session.cancel_active_transfers();
    assert!(
        worker_session.is_transfer_cancelled(),
        "Worker session on the same endpoint must observe cancellation when main session cancels active transfers"
    );
    assert!(
        !session.is_transfer_cancelled(),
        "Main session must immediately reset its own cancel flag for subsequent operations"
    );
}

#[test]
fn test_datamaps_and_list_objects_in_bucket_survive_active_bucket_switch() {
    let mut store = MockS3Store {
        manifest_behavior: ManifestBehavior::NotImplemented501,
        ..MockS3Store::default()
    };
    let mut mock_obj = StoredMockObject::new(
        "pending.rs",
        vec![0u8; 128],
        "autonomi://confirmed-alpha-datamap",
    );
    mock_obj.batch_offset = 64;
    mock_obj.file_length = 128;
    store.put_object_record("bucket-alpha", mock_obj);
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "bucket-alpha".to_string();
    let session = sample_keyed_session(cfg);

    session.add_object_in_bucket(
        ObjectMetadata {
            key: "pending.rs".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1700000000000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
            s3n_bind: None,
        },
        Some("bucket-alpha".to_string()),
    );
    session.add_object_in_bucket(
        ObjectMetadata {
            key: "pending.rs".to_string(),
            size_bytes: 256,
            last_modified_epoch_ms: 1700000000000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
            s3n_bind: None,
        },
        Some("bucket-beta".to_string()),
    );

    // Switch active bucket to bucket-beta before fetching/applying datamaps for bucket-alpha
    session.select_bucket("bucket-beta".to_string());
    assert_eq!(session.current_bucket(), "bucket-beta");

    let alpha_objs = session.list_objects_in_bucket(Some("bucket-alpha".to_string()));
    assert_eq!(alpha_objs.len(), 1);
    assert_eq!(alpha_objs[0].size_bytes, 128);

    let updates = session
        .fetch_pending_datamaps_in_bucket(Some("bucket-alpha".to_string()))
        .unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].data_map, "autonomi://confirmed-alpha-datamap");
    assert_eq!(updates[0].batch_offset, 64);
    assert_eq!(updates[0].file_length, 128);
    assert!(srv
        .recorded_requests()
        .iter()
        .any(|r| r.method == "HEAD" && r.path == "/bucket-alpha/pending.rs"));

    let updated_count =
        session.apply_datamap_updates_in_bucket(updates.clone(), Some("bucket-alpha".to_string()));
    assert_eq!(updated_count, 1);

    // Verify bucket-alpha was updated while bucket-beta remained untouched
    let alpha_after = session.list_objects_in_bucket(Some("bucket-alpha".to_string()));
    assert_eq!(
        alpha_after[0].data_map,
        "autonomi://confirmed-alpha-datamap"
    );
    let beta_after = session.list_objects_in_bucket(Some("bucket-beta".to_string()));
    assert_eq!(beta_after[0].data_map, "spooled");

    // Verify applying updates to a deleted/non-existent bucket does not resurrect it
    let ghost_updated =
        session.apply_datamap_updates_in_bucket(updates, Some("deleted-bucket".to_string()));
    assert_eq!(ghost_updated, 0);
    assert!(!session
        .list_buckets()
        .contains(&"deleted-bucket".to_string()));
}

#[test]
fn test_for_each_gateway_object_page_with_prefix_and_cross_tenant_onboard_collision_recovery() {
    // 1. Verify for_each_gateway_object_page_with_prefix sends normalized prefix in ListObjectsV2 query
    let srv = TestS3Server::start();
    srv.put_object(
        "prefix-bucket",
        "reports/2026/q1.pdf",
        vec![0u8; 42],
        "spooled",
    );

    let src = GatewayListSource::new(
        srv.endpoint(),
        "ak".into(),
        "sk".into(),
        "prefix-bucket".into(),
    );
    let mut collected = Vec::new();
    for_each_gateway_object_page_with_prefix(&src, Some("/reports/2026/"), |page| {
        collected.extend(page);
        Ok(())
    })
    .expect("for_each_gateway_object_page_with_prefix should succeed");
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].key, "reports/2026/q1.pdf");
    let reqs = srv.recorded_requests();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs[0].target.contains("prefix=reports%2F2026%2F"),
        "Expected ListObjectsV2 query with prefix=reports%2F2026%2F, got: {}",
        reqs[0].target
    );

    // 2. Verify start_local_s3nomi_gateway_with_env wipes stale s3nomi.db and retries when onboard fails
    //    on an existing DB (e.g. BucketOwnedByAnotherTenant), and unescapes shell-quoted exports.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let sandbox = TempTestDir::new("onboard_collision");
        let port = allocate_ephemeral_port();

        let srv_dir = sandbox.join(format!("s3nomi_srv_{port}"));
        ensure_secure_server_dir(&srv_dir).unwrap();
        let db_dir = srv_dir.join("s3nomi.db");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::write(db_dir.join("version"), "2\n").unwrap();
        std::fs::write(db_dir.join("owned_by_old_tenant"), "dev-tenant\n").unwrap();

        let mock_onboard = sandbox.join("mock_onboard_collision.sh");
        let mock_s3nomi = sandbox.join("mock_s3nomi_collision.sh");
        write_exec_script(
            &mock_onboard,
            "#!/bin/sh\n\
             DB_DIR=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--db\" ]; then\n\
                 DB_DIR=\"$2\"\n\
                 shift 2\n\
               else\n\
                 shift\n\
               fi\n\
             done\n\
             if [ -f \"$DB_DIR/owned_by_old_tenant\" ]; then\n\
               echo \"Error: Bucket 'dev-bucket' already exists and is owned by tenant 'dev-tenant'\" >&2\n\
               exit 1\n\
             fi\n\
             mkdir -p \"$DB_DIR\"\n\
             echo 2 > \"$DB_DIR/version\"\n\
             printf '%s\n' 'Note: Secret Key: Decoy Header: Ignored'\n\
             printf '%s\n' 'export AWS_ACCESS_KEY_ID=\"AK_RETRY_\\\\OK\"'\n\
             printf '%s\n' 'export AWS_SECRET_ACCESS_KEY=\"SK_RETRY_\\\"QUOTED\\\"\"'\n\
             exit 0\n",
        );
        write_exec_script(
            &mock_s3nomi,
            "#!/bin/sh\n\
             PORT=8080\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--bind\" ]; then\n\
                 PORT=$(echo \"$2\" | cut -d: -f2)\n\
                 shift 2\n\
               else\n\
                 shift\n\
               fi\n\
             done\n\
             exec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
        );

        let env = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf())
            .with_bin_override("onboard", &mock_onboard)
            .with_bin_override("s3nomi", &mock_s3nomi);
        let mut proc_guard = TestProcessCleanupGuard::new();
        proc_guard.track_daemon_port(port, &env);

        let info: LocalServerInfo = start_local_s3nomi_gateway_with_env(
            port,
            "new-tenant".into(),
            "dev-bucket".into(),
            &env,
        )
        .expect("must wipe colliding s3nomi.db and succeed on retry")
        .into();
        proc_guard.track_pid(info.pid);

        assert_eq!(info.tenant, "new-tenant");
        assert_eq!(info.bucket, "dev-bucket");
        assert_eq!(info.access_key, "AK_RETRY_\\OK");
        assert_eq!(info.secret_key, "SK_RETRY_\"QUOTED\"");
        assert!(!db_dir.join("owned_by_old_tenant").exists());

        let _ = shutdown_and_cleanup_local_server_with_env(port, info.pid, &env);
    }
}

#[test]
fn test_v3_multipart_streaming_file_upload_range_download_and_abort_guard() {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::Arc;

    let fail_part_two = Arc::new(AtomicBool::new(false));
    let fail_part_two_srv = Arc::clone(&fail_part_two);

    let srv = TestS3Server::with_hook(move |req, _store| {
        if req.method == "PUT"
            && req.query_param("uploadId").is_some()
            && req.query_param("partNumber") == Some("2")
            && fail_part_two_srv.load(AtomicOrdering::SeqCst)
        {
            HookAction::Respond(MockHttpResponse::s3_error(
                500,
                "InternalError",
                "Simulated part 2 failure",
            ))
        } else {
            HookAction::Delegate
        }
    });

    let derived_key = *SAMPLE_TEST_VAULT_KEY;
    let cfg = ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "tenant-mpu".into(),
        bucket: "mpu-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    };
    let session = S3nomiSession::with_derived_key(cfg, derived_key);

    let temp_dir = TempTestDir::new("mpu_test");

    // 1. 17 MiB file (> 8 MiB) streams via 3-part S3 Multipart Upload and streams back via .part + hard_link
    let plain_17mib: Vec<u8> = (0usize..(17 * 1024 * 1024 + 321))
        .map(|i| ((i.wrapping_mul(73).wrapping_add(19)) & 0xFF) as u8)
        .collect();
    let src_path = temp_dir.join("source_17mib.bin");
    std::fs::write(&src_path, &plain_17mib).unwrap();

    let uploaded = session
        .upload_file_from_path_mode(
            "videos/clip_17mib.bin".into(),
            src_path.to_string_lossy().to_string(),
            true,
        )
        .expect("17 MiB multipart upload should succeed");
    let expected_wire_size = (32 + plain_17mib.len() + 3 * 16) as u64;
    assert_eq!(uploaded.size_bytes, expected_wire_size);
    assert!(srv.aborted_upload_ids().is_empty());

    let dst_path = temp_dir.join("downloaded_17mib.bin");
    let saved = session
        .download_object_to_path(
            "videos/clip_17mib.bin".into(),
            dst_path.to_string_lossy().to_string(),
            false,
        )
        .expect("streaming download_object_to_path should succeed");
    assert_eq!(std::fs::read(&saved).unwrap(), plain_17mib);

    // Refuses to clobber existing file when overwrite == false
    assert!(session
        .download_object_to_path(
            "videos/clip_17mib.bin".into(),
            dst_path.to_string_lossy().to_string(),
            false,
        )
        .unwrap_err()
        .contains("Refusing to overwrite"));

    // 2. StreamingDownloadSession (Range + If-Match) round-trips all 3 chunks and detects mid-download overwrite (412)
    let dl_session = session
        .begin_streaming_download("videos/clip_17mib.bin".into(), None)
        .expect("begin_streaming_download");
    assert_eq!(dl_session.total_plaintext_bytes(), plain_17mib.len() as u64);
    assert_eq!(dl_session.total_chunks(), 3);
    let mut reassembled = Vec::new();
    while let Some(chunk) = session
        .read_next_streaming_download_chunk(&dl_session)
        .expect("read streaming chunk")
    {
        reassembled.extend_from_slice(&chunk);
    }
    assert_eq!(reassembled, plain_17mib);
    assert_eq!(
        dl_session.blake3_hex(),
        blake3::hash(&plain_17mib).to_hex().to_string()
    );

    // Simulate mid-download object overwrite changing ETag after chunk 0 -> chunk 1 fails with 412!
    let dl_race = session
        .begin_streaming_download("videos/clip_17mib.bin".into(), None)
        .expect("begin_streaming_download before overwrite");
    let _chunk0 = session
        .read_next_streaming_download_chunk(&dl_race)
        .unwrap()
        .unwrap();
    let wire_clip_key = session
        .encode_wire_object_key("videos/clip_17mib.bin".into(), Some("mpu-bucket".into()))
        .expect("encode SIV wire key for 17 MiB multipart object");
    srv.with_store(|s| {
        s.get_object_mut("mpu-bucket", &wire_clip_key).unwrap().etag =
            "overwritten-etag-v2".to_string();
    });
    let race_err = session
        .read_next_streaming_download_chunk(&dl_race)
        .expect_err("ETag change mid-download must trigger 412 Precondition Failed");
    assert!(
        race_err.contains("412") || race_err.contains("modified"),
        "got: {race_err}"
    );

    // 3. MultipartAbortGuard fires AbortMultipartUpload automatically when part 2 fails
    fail_part_two.store(true, AtomicOrdering::SeqCst);
    let fail_err = session
        .upload_file_from_path_mode(
            "videos/fail_mpu.bin".into(),
            src_path.to_string_lossy().to_string(),
            false,
        )
        .expect_err("part 2 500 failure must fail upload");
    assert!(fail_err.contains("500"), "got: {fail_err}");
    assert_eq!(
        srv.aborted_upload_ids().len(),
        1,
        "MultipartAbortGuard must issue AbortMultipartUpload on error"
    );
    fail_part_two.store(false, AtomicOrdering::SeqCst);

    // 4. StreamingUploadSession (> 8 MiB = 2 chunks) round-trip
    let chunk_a = vec![b'A'; 8 * 1024 * 1024];
    let chunk_b = b"fn preview_second_chunk() {}\n".to_vec();
    let total_stream_len = (chunk_a.len() + chunk_b.len()) as u64;
    let up_sess = session
        .begin_streaming_upload("streamed/two_part.rs".into(), total_stream_len, true, None)
        .expect("begin_streaming_upload");
    assert!(session
        .upload_streaming_chunk(&up_sess, chunk_a.clone(), false)
        .expect("upload chunk 0")
        .is_none());
    let final_meta = session
        .upload_streaming_chunk(&up_sess, chunk_b, true)
        .expect("upload final chunk 1")
        .expect("final chunk returns ObjectMetadata");
    assert_eq!(final_meta.key, "streamed/two_part.rs");

    // Verify download_object_first_chunk_preview_in_bucket decrypts Chunk 0 via a single 8 MiB Range request
    let preview_payload = session
        .download_object_first_chunk_preview_in_bucket("streamed/two_part.rs".into(), None)
        .expect("first chunk preview");
    assert_eq!(preview_payload.len(), chunk_a.len());
    assert_eq!(preview_payload.get_data(), chunk_a.as_slice());
}

#[test]
fn test_commit_part_file_without_hard_link_for_fuse_and_vfat_mounts() {
    let sandbox = TempTestDir::new("no_hardlink_test");

    assert!(crate::fs_security::is_hard_link_unsupported_error(
        &std::io::Error::from(std::io::ErrorKind::Unsupported)
    ));
    assert!(crate::fs_security::is_hard_link_unsupported_error(
        &std::io::Error::from(std::io::ErrorKind::PermissionDenied)
    ));
    #[cfg(unix)]
    {
        assert!(crate::fs_security::is_hard_link_unsupported_error(
            &std::io::Error::from_raw_os_error(libc::EPERM)
        ));
        assert!(crate::fs_security::is_hard_link_unsupported_error(
            &std::io::Error::from_raw_os_error(libc::EOPNOTSUPP)
        ));
        assert!(crate::fs_security::is_hard_link_unsupported_error(
            &std::io::Error::from_raw_os_error(libc::ENOSYS)
        ));
        assert!(!crate::fs_security::is_hard_link_unsupported_error(
            &std::io::Error::from_raw_os_error(libc::ENOSPC)
        ));
    }

    let part1 = sandbox.join(".dl1.s3nomi.part");
    let dest1 = sandbox.join("report.pdf");
    let payload1 = b"decrypted-zero-knowledge-content-1";
    std::fs::write(&part1, payload1).unwrap();

    crate::fs_security::commit_part_file_without_hard_link(&part1, &dest1, &dest1, false)
        .expect("commit_part_file_without_hard_link must succeed when target does not exist");
    assert!(!part1.exists(), "part file must be removed/moved on commit");
    assert_eq!(std::fs::read(&dest1).unwrap(), payload1);

    let part1_dup = sandbox.join(".dl1_dup.s3nomi.part");
    std::fs::write(&part1_dup, b"new-payload-must-not-clobber").unwrap();
    let err_keep =
        crate::fs_security::commit_part_file_without_hard_link(&part1_dup, &dest1, &dest1, false)
            .expect_err("must refuse to clobber existing target");
    assert!(err_keep.starts_with("Refusing to overwrite existing file:"));
    assert!(
            part1_dup.exists(),
            "part file must stay intact for Downloads (n+1) retry when remove_part_on_already_exists == false"
        );
    assert_eq!(std::fs::read(&dest1).unwrap(), payload1);

    let err_rm =
        crate::fs_security::commit_part_file_without_hard_link(&part1_dup, &dest1, &dest1, true)
            .expect_err("must refuse to clobber existing target");
    assert!(err_rm.starts_with("Refusing to overwrite existing file:"));
    assert!(!part1_dup.exists());

    let part2 = sandbox.join(".dl2.s3nomi.part");
    let dest2 = sandbox.join("archive.bin");
    let payload2: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&part2, &payload2).unwrap();

    crate::fs_security::commit_part_file_exclusive_copy(&part2, &dest2, &dest2, false)
        .expect("exclusive copy fallback must succeed on multi-block payload");
    assert!(!part2.exists());
    assert_eq!(std::fs::read(&dest2).unwrap(), payload2);

    let part2_dup = sandbox.join(".dl2_dup.s3nomi.part");
    std::fs::write(&part2_dup, b"should-not-overwrite").unwrap();
    let err_copy_keep =
        crate::fs_security::commit_part_file_exclusive_copy(&part2_dup, &dest2, &dest2, false)
            .expect_err("exclusive copy must refuse to overwrite existing target");
    assert!(err_copy_keep.starts_with("Refusing to overwrite existing file:"));
    assert!(part2_dup.exists());
    assert_eq!(std::fs::read(&dest2).unwrap(), payload2);

    let _ = crate::fs_security::commit_part_file_exclusive_copy(&part2_dup, &dest2, &dest2, true);
    assert!(!part2_dup.exists());
}

#[test]
fn test_session_cleanup_stale_multipart_uploads_and_prepare_abort_requests() {
    let srv = TestS3Server::start();
    srv.with_store(|st| {
        st.buckets.insert("test-bucket".to_string());
        st.seed_multipart_upload(
            "test-bucket",
            "orphan-old.bin",
            "uid-orphan-old",
            "2020-01-01T00:00:00Z",
        );
        st.seed_multipart_upload(
            "test-bucket",
            "orphan-recent.bin",
            "uid-orphan-recent",
            crate::utc_time::UtcDateTime::now().format_rfc3339_millis(),
        );
    });

    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "test-bucket".to_string();
    let session = sample_keyed_session(cfg.clone());

    let other_srv = TestS3Server::start();
    let mut other_cfg = sample_valid_config();
    other_cfg.endpoint = other_srv.endpoint();
    other_cfg.bucket = "test-bucket".to_string();
    let other_session = sample_keyed_session(other_cfg);

    let upload_sess = session
        .begin_streaming_upload(
            "active-stream.bin".to_string(),
            10 * 1024 * 1024,
            false,
            None,
        )
        .expect("begin streaming upload");
    let _other_upload = other_session
        .begin_streaming_upload(
            "other-stream.bin".to_string(),
            10 * 1024 * 1024,
            false,
            None,
        )
        .expect("begin other endpoint streaming upload");

    // prepare_active_multipart_abort_requests must only return requests for this session's endpoint,
    // must omit Fetch-forbidden headers (host, content-length), and must never leak secret_key.
    let prepared = session.prepare_active_multipart_abort_requests();
    assert_eq!(prepared.len(), 1);
    assert!(prepared[0].url.starts_with(&srv.endpoint()));
    assert!(prepared[0]
        .url
        .contains("/test-bucket/active-stream.bin?uploadId="));
    assert!(!prepared[0].url.contains(&cfg.secret_key));
    for (k, v) in &prepared[0].headers {
        assert!(!k.eq_ignore_ascii_case("host"));
        assert!(!k.eq_ignore_ascii_case("content-length"));
        assert!(!v.contains(&cfg.secret_key));
    }
    assert!(prepared[0]
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization")));

    let cleanup = session
        .cleanup_stale_multipart_uploads(None, None)
        .expect("cleanup_stale_multipart_uploads should succeed");
    assert_eq!(cleanup.listed_count, 3);
    assert_eq!(cleanup.aborted_count, 1);
    assert_eq!(cleanup.skipped_active_count, 1);
    assert_eq!(cleanup.skipped_recent_count, 1);
    assert_eq!(cleanup.failed_count, 0);

    // After aborting the active upload, prepare_active_multipart_abort_requests returns empty.
    session
        .abort_streaming_upload(&upload_sess)
        .expect("abort streaming upload");
    assert!(session.prepare_active_multipart_abort_requests().is_empty());
}

#[test]
fn test_scoped_worker_session_cancel_isolates_concurrent_bucket_and_group_transfers() {
    let srv = TestS3Server::start();
    srv.create_bucket("bucket-a");
    srv.create_bucket("bucket-b");

    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "bucket-a".to_string();

    let primary = sample_keyed_session(cfg.clone());
    let derived_key = primary.derive_vault_key().expect("derive vault key");

    let gid_a1 = format!("grp_a1_{}", srv.port());
    let gid_a2 = format!("grp_a2_{}", srv.port());
    let gid_b1 = format!("grp_b1_{}", srv.port());

    let scoped_a1 = primary
        .derive_scoped_worker_session(gid_a1.clone(), Some("bucket-a".to_string()))
        .expect("derive scoped_a1");
    let scoped_a2 =
        S3nomiSession::with_derived_key_scoped(cfg.clone(), derived_key, gid_a2.clone());
    let scoped_b1 = primary
        .derive_scoped_worker_session(gid_b1.clone(), Some("bucket-b".to_string()))
        .expect("derive scoped_b1");

    // Unconfigured primary returns Err cleanly from derive_scoped_worker_session
    let unconfigured = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(unconfigured
        .derive_scoped_worker_session("grp_unconf".to_string(), None)
        .is_err());

    // 1. Cancel ONLY gid_a1 -> scoped_a1 fails with Transfer cancelled; scoped_a2, scoped_b1, primary succeed
    S3nomiSession::cancel_transfer_group(gid_a1.clone());
    assert!(scoped_a1.is_transfer_cancelled());
    let a1_err = scoped_a1
        .upload_object("a1.bin".to_string(), b"hello a1".to_vec())
        .expect_err("cancelled scoped_a1 must fail");
    assert!(
        a1_err.message.contains("Transfer cancelled"),
        "Expected Transfer cancelled, got: {a1_err}"
    );
    assert!(!scoped_a2.is_transfer_cancelled());
    assert!(!scoped_b1.is_transfer_cancelled());
    assert!(!primary.is_transfer_cancelled());

    scoped_a2
        .upload_object("a2.bin".to_string(), b"hello a2".to_vec())
        .expect("sibling scoped_a2 in same bucket must succeed");
    scoped_b1
        .upload_object("b1.bin".to_string(), b"hello b1".to_vec())
        .expect("scoped_b1 in bucket-b must succeed");
    primary
        .fetch_gateway_metadata()
        .expect("primary must succeed");

    // 2. Cancel bucket-a -> scoped_a2 cancels while scoped_b1 and primary succeed
    primary.cancel_bucket_transfers(Some("bucket-a".to_string()));
    assert!(scoped_a2.is_transfer_cancelled());
    let a2_err = scoped_a2
        .upload_object("a2_after.bin".to_string(), b"blocked".to_vec())
        .expect_err("bucket-a cancelled worker must fail");
    assert!(a2_err.message.contains("Transfer cancelled"));
    assert!(!scoped_b1.is_transfer_cancelled());
    scoped_b1
        .upload_object("b1_after.bin".to_string(), b"still ok".to_vec())
        .expect("scoped_b1 in bucket-b must survive bucket-a cancel");
    primary
        .fetch_gateway_metadata()
        .expect("primary must survive bucket-a cancel");

    // 3. Session-wide cancel_active_transfers cascades to scoped_b1 while primary auto-resets
    primary.cancel_active_transfers();
    assert!(scoped_b1.is_transfer_cancelled());
    assert!(!primary.is_transfer_cancelled());
    primary
        .fetch_gateway_metadata()
        .expect("primary auto-resets after cancel_active_transfers");

    // 4. Also verify lock_vault / forget_credentials cancel a fresh scoped worker on the endpoint
    let gid_b2 = format!("grp_b2_{}", srv.port());
    let scoped_b2 = primary
        .derive_scoped_worker_session(gid_b2.clone(), Some("bucket-b".to_string()))
        .expect("derive scoped_b2");
    assert!(!scoped_b2.is_transfer_cancelled());
    primary.lock_vault();
    assert!(scoped_b2.is_transfer_cancelled());

    let gid_b3 = format!("grp_b3_{}", srv.port());
    let scoped_b3 = S3nomiSession::with_derived_key_scoped(cfg, derived_key, gid_b3.clone());
    assert!(!scoped_b3.is_transfer_cancelled());
    primary.forget_credentials();
    assert!(scoped_b3.is_transfer_cancelled());

    S3nomiSession::release_transfer_group(gid_a1);
    S3nomiSession::release_transfer_group(gid_a2);
    S3nomiSession::release_transfer_group(gid_b1);
    S3nomiSession::release_transfer_group(gid_b2);
    S3nomiSession::release_transfer_group(gid_b3);
}
