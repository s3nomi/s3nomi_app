#![allow(unused_mut, unused_imports)]
use super::*;

#[test]
fn test_session_state_and_bucket_management() {
    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.bucket = "custom-init".to_string();
    let mut session = sample_keyed_session(cfg.clone());

    assert_eq!(session.current_bucket(), "custom-init");
    assert_eq!(session.get_config().bucket, "custom-init");

    // Add valid bucket
    assert!(session.add_bucket("vault-2".to_string()).unwrap());
    assert_eq!(session.current_bucket(), "vault-2");

    // Duplicate bucket
    assert!(!session.add_bucket("vault-2".to_string()).unwrap());

    // Empty bucket
    assert!(session.add_bucket("   ".to_string()).is_err());

    // Select bucket branches
    assert!(session.select_bucket("custom-init".to_string()));
    assert_eq!(session.current_bucket(), "custom-init");
    assert!(!session.select_bucket("non-existent".to_string()));

    // Update config with new bucket
    let mut new_cfg = cfg.clone();
    new_cfg.bucket = "updated-bucket".to_string();
    session.update_config(new_cfg);
    assert_eq!(session.current_bucket(), "updated-bucket");

    // Update config with existing bucket
    let mut existing_cfg = cfg.clone();
    existing_cfg.bucket = "updated-bucket".to_string();
    session.update_config(existing_cfg);
    assert_eq!(session.current_bucket(), "updated-bucket");

    // Update config with blank bucket
    let mut blank_cfg = cfg.clone();
    blank_cfg.bucket = "  ".to_string();
    session.update_config(blank_cfg);
    assert_eq!(session.current_bucket(), "updated-bucket");

    // List buckets
    let list = session.list_buckets();
    assert!(list.contains(&"updated-bucket".to_string()));

    // Object management
    let initial_count = session.list_objects().len();
    let new_item = ObjectMetadata {
        key: "test.bin".to_string(),
        size_bytes: 1024,
        last_modified_epoch_ms: 100,
        data_map: "autonomi://{\"chunks\":[\"test\"]}".to_string(),
        batch_offset: 0,
        file_length: 1024,
        is_standalone: false,
        s3n_bind: None,
    };
    session.add_object(new_item);
    assert_eq!(session.list_objects().len(), initial_count + 1);

    // Quota info with object
    let quota = session.get_quota_info();
    assert!(quota.ratio > 0.0);
    assert_eq!(quota.used_bytes, 1024);

    // Remove object branches
    assert!(session.remove_object("test.bin".into()).unwrap());
    assert!(!session.remove_object("nonexistent.bin".into()).unwrap());
    assert!(!session.remove_object("   ".into()).unwrap());

    // Quota info with empty objects
    let empty_quota = session.get_quota_info();
    assert_eq!(empty_quota.ratio, 0.0);
    assert_eq!(empty_quota.used_bytes, 0);
}

#[test]
fn test_session_with_empty_bucket_in_config() {
    let mut cfg = ConnectionConfig::default_config();
    cfg.bucket = "  ".to_string();
    let session = S3nomiSession::new(cfg);
    assert_eq!(session.current_bucket(), "");
    assert_eq!(session.list_buckets().len(), 0);
}

#[test]
fn test_session_bucket_deletion_branches() {
    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.bucket = "test-bucket".to_string();
    let mut session = sample_keyed_session(cfg);
    // Initially 1 bucket: cannot delete sole bucket
    assert!(!session.delete_bucket("test-bucket".to_string()).unwrap());
    assert_eq!(session.list_buckets().len(), 1);

    // Add 2 more buckets
    assert!(session.add_bucket("backup-bucket".to_string()).unwrap());
    assert!(session.add_bucket("archive-bucket".to_string()).unwrap());
    assert_eq!(session.current_bucket(), "archive-bucket");

    // Try deleting non-existent bucket
    assert!(!session.delete_bucket("unknown-bucket".to_string()).unwrap());

    // Delete active bucket -> falls back to buckets[0]
    assert!(session.delete_bucket("archive-bucket".to_string()).unwrap());
    assert_eq!(session.current_bucket(), "test-bucket");
    assert_eq!(session.list_buckets().len(), 2);

    // Delete non-active bucket
    assert!(session.delete_bucket("backup-bucket".to_string()).unwrap());
    assert_eq!(session.list_buckets().len(), 1);
    assert_eq!(session.current_bucket(), "test-bucket");

    // Now cannot delete again
    assert!(!session.delete_bucket("test-bucket".to_string()).unwrap());
}

#[test]
fn test_session_s3_network_operations() {
    let mut store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        sync_datamap_uri: "autonomi://sync-meta".to_string(),
        ..MockS3Store::default()
    };
    store.buckets.insert("remote-b".to_string());
    store.put_object("test-bucket", "remote1.pdf", vec![b'x'; 512], "spooled");
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "test-bucket".to_string();
    let mut session = sample_keyed_session(cfg);

    // upload_object_sync
    let sync_meta = session
        .upload_object_sync("sync_doc.pdf".to_string(), b"live sync data".to_vec())
        .unwrap();
    assert_eq!(sync_meta.key, "sync_doc.pdf");
    assert_eq!(sync_meta.data_map, "autonomi://sync-meta");

    // sync_from_gateway
    let count = session.sync_from_gateway().unwrap();
    assert!(count >= 2);
    assert!(session.list_buckets().contains(&"remote-b".to_string()));

    // remove_object with live delete
    assert!(session.remove_object("sync_doc.pdf".into()).unwrap());

    // add_bucket and delete_bucket with live S3
    assert!(session.add_bucket("network-b".to_string()).unwrap());
    assert!(session.delete_bucket("network-b".to_string()).unwrap());

    // delete_folder with live S3
    let folder_item = ObjectMetadata {
        key: "net_folder/item.txt".to_string(),
        size_bytes: 100,
        last_modified_epoch_ms: 100,
        data_map: "autonomi://f".to_string(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    };
    session.add_object(folder_item);
    let del_cnt = session.delete_folder("net_folder".to_string()).unwrap();
    assert_eq!(del_cnt, 1);
}

#[test]
fn test_cross_bucket_object_state_isolation() {
    let obj = |k: &str, size: u64| ObjectMetadata {
        key: k.into(),
        size_bytes: size,
        last_modified_epoch_ms: 1000,
        data_map: format!("autonomi://{{\"key\":\"{k}\"}}"),
        batch_offset: 0,
        file_length: size,
        is_standalone: false,
        s3n_bind: None,
    };

    let (_srv, mut alpha_cfg) = sample_connected_server_and_config();
    alpha_cfg.bucket = "bucket-alpha".into();
    let mut session = sample_keyed_session(alpha_cfg);
    session.add_object(obj("alpha_doc.txt", 100));
    session.create_folder("alpha_dir".into()).unwrap();
    assert_eq!(session.list_objects().len(), 2);
    assert_eq!(session.get_quota_info().used_bytes, 100);
    assert_eq!(
        session.list_folders_and_files("".into()).subfolders,
        vec!["alpha_dir/"]
    );

    // 1. Adding a new bucket switches to it with an empty object list while preserving multi-bucket tenant quota.
    assert!(session.add_bucket("bucket-beta".into()).unwrap());
    assert_eq!(session.current_bucket(), "bucket-beta");
    assert!(session.list_objects().is_empty());
    assert_eq!(session.get_quota_info().used_bytes, 100);
    assert!(session
        .list_folders_and_files("".into())
        .subfolders
        .is_empty());
    assert!(session.list_folders_and_files("".into()).files.is_empty());

    session.add_object(obj("beta_report.pdf", 250));
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.get_quota_info().used_bytes, 350);

    // 2. Switching back to bucket-alpha restores alpha's objects and keeps total multi-bucket quota.
    assert!(session.select_bucket("bucket-alpha".into()));
    assert_eq!(session.current_bucket(), "bucket-alpha");
    assert_eq!(session.list_objects().len(), 2);
    assert_eq!(session.get_quota_info().used_bytes, 350);
    assert_eq!(
        session.list_folders_and_files("".into()).files[0].key,
        "alpha_doc.txt"
    );

    // 3. update_config switching to a third bucket isolates its object list while aggregating tenant quota.
    let mut gamma_cfg = session.get_config();
    gamma_cfg.bucket = "bucket-gamma".into();
    session.update_config(gamma_cfg);
    assert_eq!(session.current_bucket(), "bucket-gamma");
    assert!(session.list_objects().is_empty());
    session.add_object(obj("gamma_notes.md", 50));
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.get_quota_info().used_bytes, 400);

    // 4. Deleting an inactive bucket (bucket-beta) purges its cached objects and subtracts its bytes from tenant quota.
    assert!(session.delete_bucket("bucket-beta".into()).unwrap());
    assert_eq!(session.current_bucket(), "bucket-gamma");
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.get_quota_info().used_bytes, 150);
    // Re-adding bucket-beta starts fresh with 0 objects.
    assert!(session.add_bucket("bucket-beta".into()).unwrap());
    assert!(session.list_objects().is_empty());

    // 5. Deleting the active bucket (bucket-beta) purges its objects and restores the first remaining bucket (bucket-alpha).
    session.add_object(obj("beta_temp.bin", 999));
    assert_eq!(session.get_quota_info().used_bytes, 1149);
    assert!(session.delete_bucket("bucket-beta".into()).unwrap());
    assert_eq!(session.current_bucket(), "bucket-alpha");
    assert_eq!(session.list_objects().len(), 2);
    assert_eq!(session.get_quota_info().used_bytes, 150);
}

#[test]
fn test_lazy_bucket_provisioning_no_such_bucket_listing_and_delete_bucket_purges_objects() {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::Arc;

    let fail_delete = Arc::new(AtomicBool::new(false));
    let fail_clone = Arc::clone(&fail_delete);

    let mut store = MockS3Store::default();
    store.buckets.insert("primary-bucket".to_string());
    store.put_object("lazy-bucket", "remote_only.bin", vec![0u8; 32], "spooled");
    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(move |req, _s| {
            if req.method == "DELETE"
                && req.path.starts_with("/lazy-bucket/")
                && fail_clone.load(AtomicOrdering::SeqCst)
            {
                HookAction::Respond(MockHttpResponse::status(500).with_text("Delete failed"))
            } else {
                HookAction::Delegate
            }
        })),
    );

    let mut session = S3nomiSession::new(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: String::new(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        bucket: "primary-bucket".into(),
        passphrase: String::new(),
    });

    // 1. add_bucket must be purely lazy and make 0 HTTP calls (never PUT /{bucket}).
    assert!(session.add_bucket("unmaterialized-bucket".into()).unwrap());
    assert_eq!(session.current_bucket(), "unmaterialized-bucket");
    assert!(srv.recorded_requests().is_empty());

    // 2. Syncing an unmaterialized lazy bucket (404 NoSuchBucket) succeeds with 0 objects
    //    and prunes stale local state cleanly via streamed sync.
    session.add_object(ObjectMetadata {
        key: "stale_ghost.bin".into(),
        size_bytes: 10,
        last_modified_epoch_ms: 1,
        data_map: "autonomi://{\"chunks\":[\"ghost\"]}".into(),
        batch_offset: 0,
        file_length: 10,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.sync_from_gateway().unwrap(), 0);
    assert!(session.list_objects().is_empty());

    // 3. Deleting an unmaterialized bucket succeeds after checking ListObjectsV2 (404 -> 0 objects).
    assert!(session
        .delete_bucket("unmaterialized-bucket".into())
        .unwrap());
    assert!(!session
        .list_buckets()
        .contains(&"unmaterialized-bucket".to_string()));

    // 4. Switch to lazy-bucket and add a local object; simulate gateway failure during delete_bucket.
    assert!(session.select_bucket("lazy-bucket".into()));
    session.add_object(ObjectMetadata {
        key: "local_cached.bin".into(),
        size_bytes: 64,
        last_modified_epoch_ms: 100,
        data_map: "autonomi://{\"chunks\":[\"local\"]}".into(),
        batch_offset: 0,
        file_length: 64,
        is_standalone: false,
        s3n_bind: None,
    });
    fail_delete.store(true, AtomicOrdering::SeqCst);
    assert!(session.delete_bucket("lazy-bucket".into()).is_err());
    assert_eq!(session.current_bucket(), "lazy-bucket");
    assert_eq!(session.list_objects().len(), 1);

    // 5. Now allow delete_object to succeed: delete_bucket purges both remote_only.bin and local_cached.bin.
    fail_delete.store(false, AtomicOrdering::SeqCst);
    assert!(session.delete_bucket("lazy-bucket".into()).unwrap());
    assert_eq!(session.current_bucket(), "primary-bucket");
    assert!(!session.list_buckets().contains(&"lazy-bucket".to_string()));

    // 6. apply_gateway_snapshot must NOT resurrect lazy-bucket from ListBuckets after deletion,
    //    until explicitly re-added via add_bucket.
    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["primary-bucket".into(), "lazy-bucket".into()],
        ..GatewaySnapshot::default()
    });
    assert!(!session.list_buckets().contains(&"lazy-bucket".to_string()));

    assert!(session.add_bucket("lazy-bucket".into()).unwrap());
    assert!(session.list_buckets().contains(&"lazy-bucket".to_string()));

    let logged: Vec<String> = srv
        .recorded_requests()
        .into_iter()
        .map(|r| r.request_line())
        .collect();
    assert!(logged
        .iter()
        .any(|r| r.starts_with("DELETE /lazy-bucket/remote_only.bin")));
    assert!(logged
        .iter()
        .any(|r| r.starts_with("DELETE /lazy-bucket/local_cached.bin")));
    assert!(!logged.iter().any(|r| r.starts_with("PUT /lazy-bucket ")));
    assert!(!logged.iter().any(|r| r.starts_with("DELETE /lazy-bucket ")));
}

#[test]
fn test_verify_and_connect_auth_lazy_bucket_and_restricted_metrics() {
    // 1. Validation & empty credential errors before network
    let mut bad_ep_cfg = ConnectionConfig::default_config();
    bad_ep_cfg.endpoint = "ftp://bad".into();
    let mut bad_ep = S3nomiSession::new(bad_ep_cfg);
    assert!(bad_ep.verify_and_connect().is_err());

    let mut bad_bucket = S3nomiSession::new(ConnectionConfig {
        endpoint: "http://127.0.0.1:8080".into(),
        tenant: String::new(),
        bucket: "__batch__".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    assert!(bad_bucket.verify_and_connect().is_err());

    let mut empty_creds = S3nomiSession::new(ConnectionConfig::default_config());
    let cred_err = empty_creds.verify_and_connect().unwrap_err();
    assert!(cred_err.contains("Access Key"));

    let empty_pass = S3nomiSession::new(ConnectionConfig {
        endpoint: "http://127.0.0.1:8080".into(),
        tenant: "tenant-alpha".into(),
        bucket: "alpha-vault".into(),
        access_key: "VALID_AK".into(),
        secret_key: "sk".into(),
        passphrase: "   ".into(),
    });
    let pass_err = empty_pass.verify_and_connect().unwrap_err();
    assert_eq!(
        pass_err,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );

    // 2. Mock s3nomi server testing SigV4 auth, bucket ownership, lazy 404, and /metrics restrictions
    let srv = TestS3Server::with_hook(|req, _store| {
        let auth_lower = req
            .header("authorization")
            .unwrap_or("")
            .to_ascii_lowercase();
        if req.method == "GET" && req.path == "/metrics" {
            let resp = if auth_lower == "bearer valid-metrics-token" {
                MockHttpResponse::status(200).with_text(
                    "s3nomi_spool_used_bytes 2048\ns3nomi_spool_max_bytes 10485760\ns3nomi_tenant_quota_bytes{tenant_id=\"other-tenant\"} 5000000\ns3nomi_tenant_quota_bytes{tenant_id=\"tenant-alpha\"} 53687091200\n",
                )
            } else if auth_lower == "bearer non-spool-token" {
                MockHttpResponse::status(200).with_text("up 1\n")
            } else if auth_lower == "bearer forbidden-token" {
                MockHttpResponse::status(403).with_text("# Access Denied: local only\n")
            } else {
                MockHttpResponse::status(401).with_text("# Unauthorized: metrics token required\n")
            };
            HookAction::Respond(resp)
        } else if auth_lower.contains("credential=valid_ak_bad_sig/") {
            HookAction::Respond(MockHttpResponse::s3_error(
                403,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the signature you provided.",
            ))
        } else if !auth_lower.contains("credential=valid_ak/") {
            HookAction::Respond(MockHttpResponse::s3_error(
                403,
                "InvalidAccessKeyId",
                "The AWS Access Key Id you provided does not exist in our records.",
            ))
        } else if req.method == "GET" && req.path == "/" {
            HookAction::Respond(MockHttpResponse::status(200).with_xml(
                "<ListAllMyBucketsResult><Buckets><Bucket><Name>alpha-vault</Name></Bucket><Bucket><Name>b_test</Name></Bucket><Bucket><Name>__batch__</Name></Bucket></Buckets></ListAllMyBucketsResult>",
            ))
        } else if req.method == "GET" && req.path == "/forbidden-vault" {
            HookAction::Respond(MockHttpResponse::s3_error(
                403,
                "AccessDenied",
                "Access Denied: Bucket belongs to another tenant",
            ))
        } else if req.method == "GET" && req.path == "/lazy-unmaterialized" {
            HookAction::Respond(MockHttpResponse::s3_error(
                404,
                "NoSuchBucket",
                "The specified bucket does not exist",
            ))
        } else if req.path.starts_with("/_s3nomi/datamap-key/") {
            HookAction::Respond(MockHttpResponse::status(404).with_json(
                r#"{"code":"NoSuchBucket","error":"The specified bucket does not exist"}"#,
            ))
        } else if req.method == "GET" && req.path.ends_with("/.s3nomi-vault-epoch.v3") {
            HookAction::Respond(MockHttpResponse::s3_error(
                404,
                "NoSuchKey",
                "The specified key does not exist",
            ))
        } else {
            HookAction::Respond(MockHttpResponse::status(200).with_xml(
                "<ListBucketResult><Name>alpha-vault</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>",
            ))
        }
    });

    let endpoint = srv.endpoint();

    // 2a. Wrong access_key -> rejected with 403 InvalidAccessKeyId even if /metrics were open
    let mut wrong_ak = sample_primary_keyed_session(ConnectionConfig {
        endpoint: endpoint.clone(),
        tenant: "tenant-alpha".into(),
        bucket: "alpha-vault".into(),
        access_key: "WRONG_AK".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    let ak_err = wrong_ak.verify_and_connect().unwrap_err();
    assert!(ak_err.contains("403 Forbidden") && ak_err.contains("InvalidAccessKeyId"));

    // 2a-bis. Wrong secret_key -> rejected with 403 SignatureDoesNotMatch
    let mut wrong_sk = sample_primary_keyed_session(ConnectionConfig {
        endpoint: endpoint.clone(),
        tenant: "tenant-alpha".into(),
        bucket: "alpha-vault".into(),
        access_key: "VALID_AK_BAD_SIG".into(),
        secret_key: "wrong_sk".into(),
        passphrase: String::new(),
    });
    let sk_err = wrong_sk.verify_and_connect().unwrap_err();
    assert!(sk_err.contains("403 Forbidden") && sk_err.contains("SignatureDoesNotMatch"));

    // 2b. Cross-tenant bucket -> rejected with 403 AccessDenied on ListObjectsV2
    let mut cross_tenant = sample_primary_keyed_session(ConnectionConfig {
        endpoint: endpoint.clone(),
        tenant: "tenant-alpha".into(),
        bucket: "forbidden-vault".into(),
        access_key: "VALID_AK".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    let ct_err = cross_tenant.verify_and_connect().unwrap_err();
    assert!(ct_err.contains("403 Forbidden") && ct_err.contains("AccessDenied"));

    // 2c. Valid S3 credentials + unmaterialized lazy bucket (404 NoSuchBucket) + 401 /metrics -> succeeds!
    let mut lazy_session = sample_primary_keyed_session(ConnectionConfig {
        endpoint: endpoint.clone(),
        tenant: "tenant-alpha".into(),
        bucket: "lazy-unmaterialized".into(),
        access_key: "VALID_AK".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    let status_restricted = lazy_session.verify_and_connect().unwrap();
    assert!(status_restricted.is_connected);
    assert!(status_restricted
        .message
        .contains("metrics telemetry restricted"));
    assert_eq!(lazy_session.current_bucket(), "lazy-unmaterialized");
    assert!(lazy_session
        .list_buckets()
        .contains(&"alpha-vault".to_string()));
    assert!(lazy_session.list_buckets().contains(&"b_test".to_string()));
    assert!(!lazy_session
        .list_buckets()
        .contains(&"__batch__".to_string()));
    assert!(lazy_session
        .list_buckets()
        .contains(&"lazy-unmaterialized".to_string()));

    // 2d. Valid S3 credentials + valid metrics_token -> populates spool & tenant quota telemetry!
    lazy_session.set_metrics_token(Some("  valid-metrics-token  ".into()));
    assert_eq!(
        lazy_session.get_metrics_token(),
        Some("valid-metrics-token".to_string())
    );
    let status_full = lazy_session.verify_and_connect().unwrap();
    assert!(status_full.is_connected);
    assert_eq!(status_full.spool_used_bytes, Some(2048));
    assert_eq!(status_full.spool_max_bytes, Some(10_485_760));
    assert_eq!(lazy_session.get_quota_info().total_bytes, 53_687_091_200);

    // 2e. Empty config.bucket auto-selects first bucket from ListBuckets; 403 /metrics token still succeeds
    lazy_session.set_metrics_token(Some("   ".into()));
    assert_eq!(lazy_session.get_metrics_token(), None);
    let mut auto_bucket_session = sample_primary_keyed_session(ConnectionConfig {
        endpoint: endpoint.clone(),
        tenant: "tenant-alpha".into(),
        bucket: String::new(),
        access_key: "VALID_AK".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    auto_bucket_session.set_metrics_token(Some("forbidden-token".into()));
    let status_403_metrics = auto_bucket_session.verify_and_connect().unwrap();
    assert!(status_403_metrics.is_connected);
    assert_eq!(auto_bucket_session.current_bucket(), "alpha-vault");

    // 2f. 200 OK /metrics without s3nomi_spool still succeeds after S3 auth
    auto_bucket_session.set_metrics_token(Some("non-spool-token".into()));
    let status_non_spool = auto_bucket_session.verify_and_connect().unwrap();
    assert!(status_non_spool.is_connected);
    assert!(status_non_spool.message.contains("S3 credentials verified"));

    // 3. extract_tenant_quota_bytes fallback and cross-tenant isolation branches
    assert_eq!(
        extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant_id=\"only\"} 999\n", ""),
        Some(999)
    );
    assert_eq!(
        extract_tenant_quota_bytes(
            "s3nomi_tenant_quota_bytes{tenant_id=\"only\"} 999\n",
            "unmatched"
        ),
        None
    );
    assert_eq!(
        extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant=\"only\"} 999\n", "only"),
        None
    );
    assert_eq!(
        extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes 999\n", "unmatched"),
        Some(999)
    );
    assert_eq!(
        extract_tenant_quota_bytes(
            "s3nomi_tenant_quota_bytes{instance=\"127.0.0.1:8080\"} 999\n",
            "unmatched"
        ),
        Some(999)
    );
    assert_eq!(
        extract_tenant_quota_bytes(
            "s3nomi_tenant_quota_bytes{parent_tenant_id=\"alpha\", tenant_id=\"beta\"} 999\n",
            "alpha"
        ),
        None
    );
    assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{instance=\"127.0.0.1:8080\", tenant_id=\"team}alpha\\\"\\\\\\n\\t\"} 4096\n",
                "team}alpha\"\\\n\\t"
            ),
            Some(4096)
        );
    assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{tenant_id=\"a\"} 1\ns3nomi_tenant_quota_bytes{tenant_id=\"b\"} 2\n",
                "unmatched"
            ),
            None
        );
    assert_eq!(
        extract_tenant_quota_bytes(
            "s3nomi_tenant_quota_bytes 1\ns3nomi_tenant_quota_bytes 2\n",
            "unmatched"
        ),
        None
    );
    assert_eq!(
        extract_tenant_quota_bytes(
            "s3nomi_tenant_quota_bytes{tenant_id=unquoted} 999\n",
            "unquoted"
        ),
        None
    );
    assert_eq!(
        extract_tenant_quota_bytes(
            "s3nomi_tenant_quota_bytes{=\"empty_key\"} 999\n",
            "empty_key"
        ),
        None
    );
    assert_eq!(
        extract_tenant_quota_bytes(
            "s3nomi_tenant_quota_bytes{tenant_id=\"unterminated} 999\n",
            "unterminated"
        ),
        None
    );

    // 4. Tenant metrics parsing, monthly quota, pending uploads, and local delta adjustments
    let full_prom = concat!(
        "# HELP s3nomi_spool_used_bytes Current bytes in spool\n",
        "s3nomi_spool_used_bytes 4096\n",
        "s3nomi_spool_max_bytes 21474836480\n",
        "s3nomi_pending_uploads 3\n",
        "s3nomi_tenant_used_bytes{tenant_id=\"other\"} 999999\n",
        "s3nomi_tenant_used_bytes{tenant_id=\"tenant-alpha\"} 5242880\n",
        "s3nomi_tenant_quota_bytes{tenant_id=\"tenant-alpha\"} 21474836480\n",
        "s3nomi_tenant_monthly_used_bytes{tenant_id=\"tenant-alpha\"} 2097152\n",
        "s3nomi_tenant_monthly_quota_bytes{tenant_id=\"tenant-alpha\"} 9019431321\n",
    );
    let parsed_tenant = parse_metrics_response_for_tenant(200, full_prom, "tenant-alpha");
    assert!(parsed_tenant.is_connected);
    assert_eq!(parsed_tenant.spool_used_bytes, Some(4096));
    assert_eq!(parsed_tenant.spool_max_bytes, Some(21_474_836_480));
    assert_eq!(parsed_tenant.pending_uploads, Some(3));
    assert_eq!(parsed_tenant.tenant_used_bytes, Some(5_242_880));
    assert_eq!(parsed_tenant.tenant_quota_bytes, Some(21_474_836_480));
    assert_eq!(parsed_tenant.tenant_monthly_used_bytes, Some(2_097_152));
    assert_eq!(
        parsed_tenant.tenant_monthly_quota_bytes,
        Some(9_019_431_321)
    );

    // Default session starts at 100 GiB (s3nomi-onboard default); spawned local server adjusts to 20 GiB if unsynced
    let mut quota_cfg = ConnectionConfig::default_config();
    quota_cfg.tenant = "tenant-alpha".into();
    quota_cfg.bucket = "b1".into();
    let mut quota_session = S3nomiSession::new(quota_cfg);
    assert_eq!(
        quota_session.get_quota_info().total_bytes,
        100 * 1024 * 1024 * 1024
    );
    quota_session.set_spawned_server(Some(LocalServerInfo {
        port: 9099,
        endpoint: "http://127.0.0.1:9099".into(),
        pid: 0,
        access_key: "ak".into(),
        secret_key: "sk".into(),
        tenant: "tenant-alpha".into(),
        bucket: "b1".into(),
        is_running: true,
        message: String::new(),
    }));
    assert_eq!(
        quota_session.get_quota_info().total_bytes,
        20 * 1024 * 1024 * 1024
    );

    // Applying gateway snapshot with tenant metrics updates total/monthly quota and pending uploads
    quota_session.apply_gateway_snapshot(GatewaySnapshot {
        tenant_used_bytes: parsed_tenant.tenant_used_bytes,
        tenant_quota_bytes: parsed_tenant.tenant_quota_bytes,
        tenant_monthly_used_bytes: parsed_tenant.tenant_monthly_used_bytes,
        tenant_monthly_quota_bytes: parsed_tenant.tenant_monthly_quota_bytes,
        pending_uploads: parsed_tenant.pending_uploads,
        spool_used_bytes: parsed_tenant.spool_used_bytes,
        spool_max_bytes: parsed_tenant.spool_max_bytes,
        ..GatewaySnapshot::default()
    });
    let q = quota_session.get_quota_info();
    assert_eq!(q.used_bytes, 5_242_880);
    assert_eq!(q.total_bytes, 21_474_836_480);
    assert_eq!(q.monthly_used_bytes, 2_097_152);
    assert_eq!(q.monthly_total_bytes, 9_019_431_321);
    assert_eq!(q.pending_uploads, 3);
    assert_eq!(q.used_display, "5.00 MB");
    assert_eq!(q.monthly_used_display, "2.00 MB");

    // Adding local objects increments both server-reported tenant_used_bytes and monthly_used_bytes;
    // removing local objects decrements tenant_used_bytes only (cumulative monthly_used_bytes stays unchanged).
    quota_session.add_object(ObjectMetadata {
        key: "extra.bin".into(),
        size_bytes: 1_048_576,
        last_modified_epoch_ms: 100,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 1_048_576,
        is_standalone: false,
        s3n_bind: None,
    });
    let q_after_add = quota_session.get_quota_info();
    assert_eq!(q_after_add.used_bytes, 6_291_456);
    assert_eq!(q_after_add.monthly_used_bytes, 3_145_728);

    assert_eq!(
        quota_session.remove_local_objects(vec!["extra.bin".into()]),
        1
    );
    let q_after_rem = quota_session.get_quota_info();
    assert_eq!(q_after_rem.used_bytes, 5_242_880);
    assert_eq!(q_after_rem.monthly_used_bytes, 3_145_728);
}

#[test]
fn test_gateway_error_propagation_and_state_consistency() {
    let access_denied_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied by s3nomi gateway</Message></Error>"#;
    let internal_err_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>InternalError</Code><Message>Spool database failure</Message></Error>"#;

    let srv = TestS3Server::from_queued_tuples(vec![
        // 1. remove_object -> 403 AccessDenied -> must return Err and keep object in session
        (403, vec![], access_denied_xml.as_bytes().to_vec()),
        // 2. remove_object -> 204 No Content -> succeeds and decrements pending_uploads
        (204, vec![], Vec::new()),
        // 3. delete_folder -> 500 InternalError -> must return Err and keep folder objects in session
        (500, vec![], internal_err_xml.as_bytes().to_vec()),
        // 4. delete_objects_batch -> 403 AccessDenied -> must return Err and keep objects in session
        (403, vec![], access_denied_xml.as_bytes().to_vec()),
        // 5. delete_folder -> ListObjectsV2 (200 OK) + DELETE (204 No Content) -> succeeds and removes local folder
        (
            200,
            vec![],
            b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>".to_vec(),
        ),
        (204, vec![], Vec::new()),
        // 6. fetch_gateway_metadata -> 403 AccessDenied on ListBuckets -> must return Err
        (403, vec![], access_denied_xml.as_bytes().to_vec()),
        // 7. sync_from_gateway -> 500 InternalError on ListBuckets -> must return Err
        (500, vec![], internal_err_xml.as_bytes().to_vec()),
    ]);

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-err".into(),
        bucket: "b-err".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    session.add_object(ObjectMetadata {
        key: "spooled_keep.bin".into(),
        size_bytes: 256,
        last_modified_epoch_ms: 100,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 256,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "folder1/nested.bin".into(),
        size_bytes: 512,
        last_modified_epoch_ms: 200,
        data_map: "autonomi://{\"chunks\":[\"nested\"]}".into(),
        batch_offset: 0,
        file_length: 512,
        is_standalone: false,
        s3n_bind: None,
    });
    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(2),
        ..GatewaySnapshot::default()
    });

    // 1. remove_object propagates gateway error and preserves local object & quota
    let rm_err = session
        .remove_object("spooled_keep.bin".into())
        .unwrap_err();
    assert!(
        rm_err.contains("AccessDenied"),
        "unexpected error: {rm_err}"
    );
    assert_eq!(session.list_objects().len(), 2);
    assert_eq!(session.get_quota_info().used_bytes, 768);
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // 2. remove_object on 204 No Content removes object and decrements pending_uploads for spooled object
    assert!(session.remove_object("spooled_keep.bin".into()).unwrap());
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.get_quota_info().used_bytes, 512);
    assert_eq!(session.get_quota_info().pending_uploads, 1);

    // 3. delete_folder propagates gateway error and preserves local folder objects
    let folder_err = session.delete_folder("folder1".into()).unwrap_err();
    assert!(
        folder_err.contains("InternalError"),
        "unexpected error: {folder_err}"
    );
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.list_objects()[0].key, "folder1/nested.bin");

    // 4. delete_objects_batch propagates gateway error and preserves local objects
    let batch_err = session
        .delete_objects_batch(vec!["folder1/nested.bin".into()])
        .unwrap_err();
    assert!(
        batch_err.contains("AccessDenied"),
        "unexpected error: {batch_err}"
    );
    assert_eq!(session.list_objects().len(), 1);

    // 5. delete_folder on 204 No Content succeeds and removes local folder objects
    assert_eq!(session.delete_folder("folder1".into()).unwrap(), 1);
    assert!(session.list_objects().is_empty());

    // 6. fetch_gateway_metadata propagates ListBuckets error instead of swallowing with unwrap_or_default()
    let meta_err = session.fetch_gateway_metadata().unwrap_err();
    assert!(
        meta_err.contains("AccessDenied"),
        "unexpected error: {meta_err}"
    );

    // 7. sync_from_gateway propagates ListBuckets error
    let sync_err = session.sync_from_gateway().unwrap_err();
    assert!(
        sync_err.contains("InternalError"),
        "unexpected error: {sync_err}"
    );
}

#[test]
fn test_empty_passphrase_and_onboard_credentials_enforcement() {
    let mut session = S3nomiSession::new(ConnectionConfig {
        endpoint: String::new(),
        tenant: "t".into(),
        bucket: "b".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "   ".into(),
    });

    let err1 = session
        .upload_object("secret.bin".into(), vec![1, 2, 3])
        .unwrap_err();
    assert_eq!(
        err1,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );

    let err2 = session
        .upload_object_mode("secret.bin".into(), vec![1, 2, 3], true)
        .unwrap_err();
    assert_eq!(
        err2,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );

    let err3 = session
        .upload_object_sync("secret.bin".into(), vec![1, 2, 3])
        .unwrap_err();
    assert_eq!(
        err3,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );

    let payload = crate::api::payload::S3nomiPayload::new(b"hello".to_vec());
    let err4 = session
        .upload_payload("secret.bin".into(), &payload)
        .unwrap_err();
    assert_eq!(
        err4,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );

    let sandbox = TempTestDir::new("empty_pass_enf");
    let tmp_file = sandbox.join("empty_pass.bin");
    std::fs::write(&tmp_file, b"file-data").unwrap();
    let err5 = session
        .upload_file_from_path("secret.bin".into(), tmp_file.to_string_lossy().to_string())
        .unwrap_err();
    assert_eq!(
        err5,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );

    // Folder markers do not encrypt payload bytes and remain allowed without a passphrase when connected.
    let (_srv, mut folder_cfg) = sample_connected_server_and_config();
    folder_cfg.passphrase = "   ".into();
    let mut folder_session = S3nomiSession::new(folder_cfg);
    assert!(folder_session.create_folder("docs".into()).is_ok());

    // Download with empty/whitespace passphrase must also fail with explicit error before network I/O.
    let dl_sandbox = sandbox.join("downloads");
    std::fs::create_dir_all(&dl_sandbox).unwrap();
    session
        .set_downloads_dir_override(Some(dl_sandbox.to_string_lossy().to_string()))
        .unwrap();
    session.add_object(ObjectMetadata {
        key: "secret.bin".into(),
        size_bytes: 16,
        last_modified_epoch_ms: 100,
        data_map: "autonomi://{\"chunks\":[\"1\"]}".into(),
        batch_offset: 0,
        file_length: 16,
        is_standalone: false,
        s3n_bind: None,
    });
    session.update_config(ConnectionConfig {
        endpoint: "http://127.0.0.1:9".into(),
        tenant: "t".into(),
        bucket: "b".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "   ".into(),
    });
    let err_dl1 = session
        .download_object_to_payload("secret.bin".into())
        .unwrap_err();
    assert_eq!(
        err_dl1,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );
    let err_dl2 = session
        .download_object_to_path(
            "secret.bin".into(),
            sandbox.join("dl_never.bin").to_string_lossy().to_string(),
            true,
        )
        .unwrap_err();
    assert_eq!(
        err_dl2,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );
    let err_dl3 = session
        .download_object_to_downloads_folder("secret.bin".into())
        .unwrap_err();
    assert_eq!(
        err_dl3,
        "Vault passphrase is required for zero-knowledge encryption/decryption"
    );

    #[cfg(unix)]
    {
        let port = allocate_ephemeral_port();
        let mock_onboard = sandbox.join("mock_onboard_empty.sh");
        let mock_s3nomi = sandbox.join("mock_s3nomi_export.sh");
        write_exec_script(
            &mock_onboard,
            "#!/bin/sh\necho 'Done without credentials'\nexit 0\n",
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

        let gw_err =
            start_local_s3nomi_gateway_with_env(port, "t1".into(), "b1".into(), &env).unwrap_err();
        assert!(
            gw_err.contains("Failed to parse onboard credentials"),
            "unexpected error: {gw_err}"
        );

        // Verify real onboard export format (`export AWS_ACCESS_KEY_ID="..."`) is parsed properly
        write_exec_script(
            &mock_onboard,
            "#!/bin/sh\necho 'export AWS_ACCESS_KEY_ID=\"AKIA_REAL_ONBOARD\"'\necho 'export AWS_SECRET_ACCESS_KEY=\"SECRET_REAL_ONBOARD\"'\nexit 0\n",
        );

        let info: LocalServerInfo =
            start_local_s3nomi_gateway_with_env(port, "t1".into(), "b1".into(), &env)
                .expect("export AWS_ACCESS_KEY_ID format must be parsed")
                .into();
        proc_guard.track_pid(info.pid);
        assert_eq!(info.access_key, "AKIA_REAL_ONBOARD");
        assert_eq!(info.secret_key, "SECRET_REAL_ONBOARD");

        let _ = shutdown_and_cleanup_local_server_with_env(port, info.pid, &env);
    }
}

#[test]
fn test_unconfigured_session_rejects_all_remote_s3_operations() {
    let mut session = S3nomiSession::new(ConnectionConfig {
        endpoint: String::new(),
        tenant: "t".into(),
        bucket: "vault-1".into(),
        access_key: String::new(),
        secret_key: String::new(),
        passphrase: "UnitVaultPassphrase!2026".into(),
    });
    assert!(session.add_bucket("vault-2".into()).unwrap());
    session.add_object(ObjectMetadata {
        key: "docs/file.txt".into(),
        size_bytes: 128,
        last_modified_epoch_ms: 1000,
        data_map: "autonomi://{\"chunks\":[\"existing\"]}".into(),
        batch_offset: 0,
        file_length: 128,
        is_standalone: false,
        s3n_bind: None,
    });

    let payload = crate::api::payload::S3nomiPayload::new(b"test-bytes".to_vec());
    let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());

    assert_eq!(
        session
            .upload_object("new.bin".into(), vec![1, 2, 3])
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .upload_object_mode("new.bin".into(), vec![1, 2, 3], false)
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .upload_object_sync("new.bin".into(), vec![1, 2, 3])
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .upload_payload("new.bin".into(), &payload)
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .upload_payload_mode("folder/".into(), &empty_payload, true)
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );

    let unconf_sandbox = TempTestDir::new("unconf_upload");
    let tmp_file = unconf_sandbox
        .join("upload.bin")
        .to_string_lossy()
        .to_string();
    std::fs::write(&tmp_file, b"disk-bytes").unwrap();
    assert_eq!(
        session
            .upload_file_from_path("disk.bin".into(), tmp_file.clone())
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .upload_file_from_path_mode("disk.bin".into(), tmp_file, true)
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );

    assert_eq!(
        session.create_folder("new_folder".into()).unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session.remove_object("docs/file.txt".into()).unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session.delete_bucket("vault-2".into()).unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .delete_remote_objects(vec!["docs/file.txt".into()])
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .delete_objects_batch(vec!["docs/file.txt".into()])
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session.delete_folder_remote("docs".into()).unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session.delete_folder("docs".into()).unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .download_object_to_payload("docs/file.txt".into())
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session
            .download_object_to_path("docs/file.txt".into(), "/tmp/s3nomi_never.bin".into(), true)
            .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session.fetch_gateway_metadata().unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert_eq!(
        session.sync_from_gateway().unwrap_err(),
        "Not connected to an s3nomi gateway"
    );

    // Local state must be completely untouched by rejected remote calls.
    assert_eq!(session.list_buckets(), vec!["vault-1", "vault-2"]);
    assert_eq!(session.list_objects().len(), 1);
    assert_eq!(session.list_objects()[0].key, "docs/file.txt");

    // Insecure non-loopback HTTP endpoint must also be rejected consistently.
    session.update_config(ConnectionConfig {
        endpoint: "http://remote.insecure.example.com:8080".into(),
        tenant: "t".into(),
        bucket: "vault-2".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "UnitVaultPassphrase!2026".into(),
    });
    assert!(session
        .upload_object("new.bin".into(), vec![1, 2, 3])
        .unwrap_err()
        .contains("not secure"));
    assert!(session
        .create_folder("new_folder".into())
        .unwrap_err()
        .contains("not secure"));
    assert!(session
        .remove_object("docs/file.txt".into())
        .unwrap_err()
        .contains("not secure"));
    assert!(session
        .delete_bucket("vault-2".into())
        .unwrap_err()
        .contains("not secure"));

    // Unbracketed ::1 endpoint must also be rejected as insecure per RFC 3986
    session.update_config(ConnectionConfig {
        endpoint: "http://::1:8080".into(),
        tenant: "t".into(),
        bucket: "vault-2".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "UnitVaultPassphrase!2026".into(),
    });
    assert!(session
        .upload_object("new.bin".into(), vec![1, 2, 3])
        .unwrap_err()
        .contains("not secure"));
    assert!(session.fetch_pending_datamaps().unwrap().is_empty());
}

#[test]
fn test_zeroize_on_drop_debug_redaction_and_prederived_key_session() {
    use zeroize::{Zeroize, ZeroizeOnDrop};

    fn assert_zeroize_on_drop<T: Zeroize + ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ConnectionConfig>();
    assert_zeroize_on_drop::<GatewayListSource>();
    assert_zeroize_on_drop::<LocalServerInfo>();
    assert_zeroize_on_drop::<crate::s3_client::S3HttpClient>();
    assert_zeroize_on_drop::<S3nomiSession>();

    // 1. Debug redaction on ConnectionConfig, GatewayListSource, LocalServerInfo, and S3HttpClient
    let mut cfg = ConnectionConfig {
        endpoint: "http://127.0.0.1:8080".into(),
        tenant: "tenant-1".into(),
        bucket: "vault-1".into(),
        access_key: "AKIA_PUBLIC_ID".into(),
        secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
        passphrase: "SUPER_SECRET_VAULT_PASSPHRASE".into(),
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
    assert!(!cfg_dbg.contains("SUPER_SECRET_VAULT_PASSPHRASE"));
    assert!(cfg_dbg.contains("***REDACTED***"));

    let mut src = GatewayListSource::new(
        "http://127.0.0.1:8080".into(),
        "AKIA_PUBLIC_ID".into(),
        "SUPER_SECRET_AWS_KEY_VALUE".into(),
        "vault-1".into(),
    );
    let src_dbg = format!("{src:?}");
    assert!(!src_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
    assert!(src_dbg.contains("***REDACTED***"));

    let mut srv = LocalServerInfo {
        port: 8080,
        endpoint: "http://127.0.0.1:8080".into(),
        pid: 1234,
        access_key: "AKIA_PUBLIC_ID".into(),
        secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
        tenant: "tenant-1".into(),
        bucket: "vault-1".into(),
        is_running: true,
        message: "ok".into(),
    };
    let srv_dbg = format!("{srv:?}");
    assert!(!srv_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
    assert!(srv_dbg.contains("***REDACTED***"));

    let http = crate::s3_client::S3HttpClient::new(
        "http://127.0.0.1:8080".into(),
        "AKIA_PUBLIC_ID".into(),
        "SUPER_SECRET_AWS_KEY_VALUE".into(),
    );
    let http_dbg = format!("{http:?}");
    assert!(!http_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
    assert!(http_dbg.contains("***REDACTED***"));

    // Explicit zeroize clears secret fields
    let retargeted = src.with_bucket("vault-2".into());
    assert!(src.is_configured());
    assert!(retargeted.is_configured());
    assert_eq!(retargeted.bucket(), "vault-2");
    let retargeted_dbg = format!("{retargeted:?}");
    assert!(!retargeted_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
    assert!(retargeted_dbg.contains("***REDACTED***"));
    assert!(
        !GatewayListSource::new("   ".into(), "ak".into(), "sk".into(), "b".into()).is_configured()
    );
    assert!(!GatewayListSource::new(
        "http://127.0.0.1:8080".into(),
        "  ".into(),
        "sk".into(),
        "b".into()
    )
    .is_configured());
    assert!(!GatewayListSource::new(
        "http://127.0.0.1:8080".into(),
        "ak".into(),
        "\t".into(),
        "b".into()
    )
    .is_configured());

    #[cfg(feature = "frb-ffi")]
    {
        // Verify LazyLock FLUTTER_RUST_BRIDGE_HANDLER initializes cleanly and frb_generated.rs
        // uses native handler discovery + std::mem::take (zero secret String clones) + opaque GatewayListSource.
        let _handler_ref: &flutter_rust_bridge::DefaultHandler<_> =
            &crate::api::FLUTTER_RUST_BRIDGE_HANDLER;
        let frb_gen = include_str!("../../../frb_generated.rs");
        assert!(frb_gen.contains("pub use crate::api::FLUTTER_RUST_BRIDGE_HANDLER;"));
        assert!(!frb_gen.contains("frb_generated_default_handler!()"));
        assert!(frb_gen.contains("std::mem::take(&mut self.secret_key)"));
        assert!(frb_gen.contains("std::mem::take(&mut self.passphrase)"));
        assert!(!frb_gen.contains("self.secret_key.clone()"));
        assert!(!frb_gen.contains("self.passphrase.clone()"));
        assert!(frb_gen.contains("RustAutoOpaqueInner<GatewayListSource>"));
        assert!(!frb_gen.contains(
            "impl flutter_rust_bridge::IntoDart for crate::api::client::transfers::GatewayListSource"
        ));
    }

    cfg.zeroize();
    src.zeroize();
    srv.zeroize();
    assert!(cfg.secret_key.is_empty() && cfg.passphrase.is_empty());
    assert!(src.secret_key.is_empty() && !src.is_configured());
    assert!(srv.secret_key.is_empty());

    // 2. S3nomiSession::with_derived_key & encrypt_payload_envelope work without cleartext passphrase
    let (_srv, mut parent_cfg) = sample_connected_server_and_config();
    let mut worker_cfg = parent_cfg.clone();
    parent_cfg.passphrase = "MainSessionMasterPassphrase!2026".into();
    let parent_session = S3nomiSession::new(parent_cfg);
    assert!(parent_session.has_vault_key());
    let derived_key = parent_session
        .derive_vault_key()
        .expect("derive_vault_key should return cached 32-byte key");

    // Encrypt a payload via session without reading passphrase out of session
    let plaintext = b"Confidential payload encrypted via session derived key".to_vec();
    let mut payload = crate::api::payload::S3nomiPayload::new(plaintext.clone());
    parent_session
        .encrypt_payload_envelope(&mut payload)
        .expect("encrypt_payload_envelope should succeed");
    assert!(payload.is_envelope_encrypted());

    // Worker session constructed with empty passphrase and pre-derived 32-byte key
    worker_cfg.passphrase = String::new();
    let mut worker_session = S3nomiSession::with_derived_key(worker_cfg, derived_key);
    assert!(worker_session.has_vault_key());
    assert!(worker_session.get_config().passphrase.is_empty());

    // Upload & download roundtrip on worker session with empty passphrase
    let raw_upload = b"Worker isolate file upload without cleartext passphrase".to_vec();
    let upload_meta = worker_session
        .upload_object_sync("worker_file.bin".into(), raw_upload.clone())
        .expect("worker_session should encrypt and upload using pre-derived key");
    assert_eq!(upload_meta.key, "worker_file.bin");

    // Zeroize worker session clears derived_key and credentials
    worker_session.zeroize();
    assert!(!worker_session.has_vault_key());
    assert!(worker_session.derive_vault_key().is_err());
}

#[test]
fn test_s3nomi_server_alignment_full_lifecycle_and_validation_suite() {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    // 1. Bucket & object key validation alignment with s3nomi gateway
    for valid_bucket in ["b_test", "vault_1", "primary-vault", "my.vault.2026"] {
        assert!(
            validate_bucket_name(valid_bucket).is_ok(),
            "Expected bucket '{valid_bucket}' to be valid"
        );
    }
    for invalid_bucket in [
        "__batch__",
        "__system__",
        ".",
        "..",
        "a..b",
        "bad/bucket",
        "bad\\bucket",
        "",
    ] {
        assert!(
            validate_bucket_name(invalid_bucket).is_err(),
            "Expected bucket '{invalid_bucket}' to be rejected"
        );
    }

    for invalid_key in [
        "folder/report..v2.txt",
        "./dot_segment.txt",
        "folder/./dot_segment.txt",
        "...",
        ".",
        "..",
        "bad\x7fdel.txt",
        "bad\0null.txt",
    ] {
        assert!(
            validate_object_key(invalid_key).is_err(),
            "Expected object key '{invalid_key:?}' to be rejected"
        );
    }
    assert!(validate_object_key("folder/report_v2.txt").is_ok());

    // 2. Argon2id encrypted v3 envelopes on 1..=35 byte plaintexts have exact 48-byte overhead
    let align_key = *SAMPLE_TEST_VAULT_KEY;
    for pt_len in [1usize, 8, 17, 29, 35] {
        let pt: Vec<u8> = (0..pt_len).map(|i| b'a' + (i % 26) as u8).collect();
        let mut p = crate::api::payload::S3nomiPayload::new(pt.clone());
        assert!(!p.is_envelope_encrypted());
        p.encrypt_envelope_with_key(align_key).unwrap();
        assert_eq!(p.len(), pt_len + 48);
        assert!((49..=83).contains(&p.len()));
        assert!(p.is_envelope_encrypted());
        p.decrypt_envelope_with_key(align_key).unwrap();
        assert_eq!(p.into_bytes(), pt);
    }

    // 3. Stateful s3nomi-aligned mock gateway exercising lazy bucket materialization,
    //    PutObject -> GET /_s3nomi/manifest/{bucket} batch datamap updates, delete_bucket cleanup,
    //    verify_and_connect auth + --metrics-token, and per-tenant quota parsing.
    let mut store = MockS3Store::default();
    store.buckets.insert("b_test".to_string());
    store.buckets.insert("__batch__".to_string());
    store.metrics_behavior = MetricsBehavior::RequireBearer {
        token: "secret-metrics-token".to_string(),
        body: concat!(
            "s3nomi_spool_used_bytes 1024\n",
            "s3nomi_spool_max_bytes 21474836480\n",
            "s3nomi_pending_uploads 0\n",
            "s3nomi_tenant_used_bytes{tenant_id=\"align-tenant\"} 65536\n",
            "s3nomi_tenant_quota_bytes{tenant_id=\"align-tenant\"} 10737418240\n",
            "s3nomi_tenant_monthly_used_bytes{tenant_id=\"align-tenant\"} 32768\n",
            "s3nomi_tenant_monthly_quota_bytes{tenant_id=\"align-tenant\"} 5368709120\n",
        )
        .to_string(),
        unauthorized_status: 401,
    };

    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(std::sync::Arc::new(|req, s| {
            if req.path == "/metrics" {
                return HookAction::Delegate;
            }
            let auth_lower = req
                .header("authorization")
                .unwrap_or("")
                .to_ascii_lowercase();
            if !auth_lower.contains("credential=ak_align/") {
                return HookAction::Respond(MockHttpResponse::s3_error(
                    403,
                    "InvalidAccessKeyId",
                    "Invalid access key",
                ));
            }
            if req.method == "GET" && req.path.starts_with("/_s3nomi/manifest/") {
                let b = req.path.trim_start_matches("/_s3nomi/manifest/");
                for (idx, ((bucket_name, _), obj)) in s
                    .objects
                    .iter_mut()
                    .filter(|((bn, _), _)| bn == b)
                    .enumerate()
                {
                    let _ = bucket_name;
                    obj.datamap = format!("{{\"chunks\":[\"chunk_{idx}\"]}}");
                    obj.batch_offset = (idx as u64 + 1) * 32;
                }
            }
            HookAction::Delegate
        })),
    );

    let mut session = sample_primary_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "align-tenant".into(),
        bucket: "b_test".into(),
        access_key: "AK_ALIGN".into(),
        secret_key: "SK_ALIGN".into(),
        passphrase: String::new(),
    });

    // verify_and_connect succeeds when /metrics returns 401 (protected by --metrics-token)
    let st_unauth = session.verify_and_connect().unwrap();
    assert!(st_unauth.is_connected);
    assert!(st_unauth.message.contains("metrics telemetry restricted"));

    // Setting the metrics token retrieves full spool & per-tenant quota metrics
    session.set_metrics_token(Some("secret-metrics-token".into()));
    let st_auth = session.verify_and_connect().unwrap();
    assert!(st_auth.is_connected);
    assert_eq!(st_auth.spool_max_bytes, Some(21_474_836_480));
    assert_eq!(session.get_quota_info().total_bytes, 10_737_418_240);

    // Lazy bucket lifecycle: add_bucket("vault_1") -> 404 NoSuchBucket handled as empty -> PutObject materializes -> manifest resolves -> delete_bucket purges all objects
    assert!(session.add_bucket("vault_1".into()).unwrap());
    assert_eq!(session.current_bucket(), "vault_1");
    assert_eq!(session.sync_from_gateway().unwrap(), 0);
    assert!(session.list_objects().is_empty());

    let up1 = session
        .upload_object("doc_a.bin".into(), b"hello lazy bucket 1".to_vec())
        .unwrap();
    let up2 = session
        .upload_object("doc_b.bin".into(), b"hello lazy bucket 2222".to_vec())
        .unwrap();
    assert_eq!(up1.data_map, "spooled");
    assert_eq!(up2.data_map, "spooled");

    // Manifest poll updates both objects with autonomi://{DataMap JSON}, batch_offset, and file_length
    assert_eq!(session.update_pending_datamaps().unwrap(), 2);
    let objs = session.list_objects();
    assert_eq!(objs.len(), 2);
    for o in &objs {
        assert!(o.data_map.starts_with("autonomi://{\"chunks\":"));
        assert!(o.batch_offset > 0);
        assert!(o.file_length >= 48);
    }

    // delete_bucket deletes all objects in vault_1 on the server and switches back to b_test
    assert!(session.delete_bucket("vault_1".into()).unwrap());
    assert_eq!(session.current_bucket(), "b_test");
    assert!(srv.with_store(|s| {
        !s.objects
            .keys()
            .any(|(b, k)| b == "vault_1" && !crate::s3_utils::is_vault_canary_key(k))
    }));
}

#[test]
fn test_cross_bucket_in_flight_operations_do_not_pollute_switched_bucket() {
    let srv = TestS3Server::start_permissive();

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-cross".into(),
        bucket: "bucket-a".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });

    // Seed bucket-a with initial objects
    session.add_object(ObjectMetadata {
        key: "shared_name.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 1_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "alpha_batch.bin".into(),
        size_bytes: 200,
        last_modified_epoch_ms: 1_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 200,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "alpha_old_dir/nested.bin".into(),
        size_bytes: 300,
        last_modified_epoch_ms: 1_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 300,
        is_standalone: false,
        s3n_bind: None,
    });

    // Create and switch to bucket-b, and seed bucket-b with objects of the same keys
    assert!(session.add_bucket("bucket-b".into()).unwrap());
    assert_eq!(session.current_bucket(), "bucket-b");
    session.add_object(ObjectMetadata {
        key: "shared_name.bin".into(),
        size_bytes: 555,
        last_modified_epoch_ms: 2_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 555,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "alpha_old_dir/nested.bin".into(),
        size_bytes: 777,
        last_modified_epoch_ms: 2_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 777,
        is_standalone: false,
        s3n_bind: None,
    });

    // While bucket-b is active, run in-flight uploads, folder creation, and deletions
    // that were initiated on bucket-a.
    let up_meta = session
        .upload_object_in_bucket(
            "alpha_uploaded.bin".into(),
            vec![10, 20, 30, 40],
            Some("bucket-a".into()),
        )
        .unwrap();
    assert_eq!(up_meta.key, "alpha_uploaded.bin");

    let mut payload = crate::api::payload::S3nomiPayload::new(vec![99; 64]);
    session.encrypt_payload_envelope(&mut payload).unwrap();
    let payload_meta = session
        .upload_payload_in_bucket(
            "alpha_payload.bin".into(),
            &payload,
            Some("bucket-a".into()),
        )
        .unwrap();
    assert_eq!(payload_meta.key, "alpha_payload.bin");

    assert!(session
        .create_folder_in_bucket("alpha_new_folder/".into(), Some("bucket-a".into()))
        .unwrap());

    session.add_object_in_bucket(
        ObjectMetadata {
            key: "alpha_worker_added.bin".into(),
            size_bytes: 128,
            last_modified_epoch_ms: 3_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 128,
            is_standalone: false,
            s3n_bind: None,
        },
        Some("bucket-a".into()),
    );

    assert!(session
        .remove_object_in_bucket("shared_name.bin".into(), Some("bucket-a".into()))
        .unwrap());

    session
        .delete_remote_objects_in_bucket(vec!["alpha_batch.bin".into()], Some("bucket-a".into()))
        .unwrap();
    assert_eq!(
        session.remove_local_objects_in_bucket(
            vec!["alpha_batch.bin".into()],
            Some("bucket-a".into())
        ),
        1
    );

    assert_eq!(
        session
            .delete_folder_in_bucket("alpha_old_dir/".into(), Some("bucket-a".into()))
            .unwrap(),
        1
    );

    // Verify bucket-b was neither polluted by bucket-a uploads nor had its own matching keys deleted
    assert_eq!(session.current_bucket(), "bucket-b");
    let mut bucket_b_keys: Vec<(String, u64)> = session
        .list_objects()
        .into_iter()
        .map(|o| (o.key, o.size_bytes))
        .collect();
    bucket_b_keys.sort();
    assert_eq!(
        bucket_b_keys,
        vec![
            ("alpha_old_dir/nested.bin".to_string(), 777),
            ("shared_name.bin".to_string(), 555),
        ]
    );

    // Verify every remote S3 request targeted /bucket-a/ and never /bucket-b/
    let reqs: Vec<String> = srv
        .recorded_requests()
        .into_iter()
        .map(|r| r.request_line())
        .collect();
    assert!(!reqs.is_empty());
    for r in &reqs {
        assert!(
            r.contains("/bucket-a/") || r.contains("/bucket-a?"),
            "Expected request to target /bucket-a, got: {r}"
        );
        assert!(
            !r.contains("/bucket-b"),
            "Unexpected cross-bucket request to /bucket-b: {r}"
        );
    }

    // Switch back to bucket-a and verify all bucket-a mutations were accurately recorded
    assert!(session.select_bucket("bucket-a".into()));
    let mut bucket_a_keys: Vec<String> =
        session.list_objects().into_iter().map(|o| o.key).collect();
    bucket_a_keys.sort();
    assert_eq!(
        bucket_a_keys,
        vec![
            "alpha_new_folder/".to_string(),
            "alpha_payload.bin".to_string(),
            "alpha_uploaded.bin".to_string(),
            "alpha_worker_added.bin".to_string(),
        ]
    );
}

#[test]
fn test_update_config_purges_cross_tenant_state_and_preserves_pre_derived_vault_key() {
    let (_srv, mut cfg_a) = sample_connected_server_and_config();
    cfg_a.tenant = "tenant-alpha".into();
    cfg_a.bucket = "alpha-bucket-1".into();
    cfg_a.access_key = "AKIA_ALPHA".into();
    cfg_a.secret_key = "SECRET_ALPHA".into();
    cfg_a.passphrase = "AlphaPassphrase!2026".into();

    let session = S3nomiSession::new(cfg_a.clone());

    // Populate tenant-alpha with multiple buckets, cached objects, deleted_buckets,
    // pending_uploads, spool telemetry, server quota, and an in-flight sync.
    session.add_object(ObjectMetadata {
        key: "alpha_file_1.bin".into(),
        size_bytes: 4_096,
        last_modified_epoch_ms: 1_000,
        data_map: "autonomi://{\"chunks\":[\"a1\"]}".into(),
        batch_offset: 0,
        file_length: 4_096,
        is_standalone: false,
        s3n_bind: None,
    });
    assert!(session.add_bucket("alpha-bucket-2".into()).unwrap());
    session.add_object(ObjectMetadata {
        key: "alpha_file_2.bin".into(),
        size_bytes: 8_192,
        last_modified_epoch_ms: 2_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 8_192,
        is_standalone: false,
        s3n_bind: None,
    });
    assert!(session.add_bucket("shared-deleted-bucket".into()).unwrap());
    assert!(session
        .delete_bucket("shared-deleted-bucket".into())
        .unwrap());

    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["alpha-bucket-1".into(), "alpha-bucket-2".into()],
        objects: Vec::new(),
        objects_listed: false,
        datamap_updates: Vec::new(),
        tenant_used_bytes: Some(50_000),
        tenant_quota_bytes: Some(500_000),
        tenant_monthly_used_bytes: Some(25_000),
        tenant_monthly_quota_bytes: Some(250_000),
        pending_uploads: Some(4),
        spool_used_bytes: Some(16_384),
        spool_max_bytes: Some(1_048_576),
    });
    session.begin_object_sync();
    session.apply_object_page(vec![ObjectMetadata {
        key: "alpha_streamed.bin".into(),
        size_bytes: 512,
        last_modified_epoch_ms: 3_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 512,
        is_standalone: false,
        s3n_bind: None,
    }]);

    let quota_alpha = session.get_quota_info();
    assert_eq!(quota_alpha.used_bytes, 50_000);
    assert_eq!(quota_alpha.total_bytes, 500_000);
    assert_eq!(quota_alpha.pending_uploads, 4);

    // 1. Switch to tenant-beta via update_config: all tenant-alpha buckets, objects,
    //    deleted_buckets, spool metrics, quota, and in-flight sync state must be cleared.
    let cfg_b = ConnectionConfig {
        endpoint: cfg_a.endpoint.clone(),
        tenant: "tenant-beta".into(),
        bucket: "beta-bucket".into(),
        access_key: "AKIA_BETA".into(),
        secret_key: "SECRET_BETA".into(),
        passphrase: "BetaPassphrase!2026".into(),
    };
    session.update_config(cfg_b);

    assert_eq!(session.current_bucket(), "beta-bucket");
    assert_eq!(session.list_buckets(), vec!["beta-bucket".to_string()]);
    assert!(session.list_objects().is_empty());

    let quota_beta = session.get_quota_info();
    assert_eq!(quota_beta.used_bytes, 0);
    assert_eq!(quota_beta.total_bytes, 100 * 1024 * 1024 * 1024);
    assert_eq!(quota_beta.monthly_used_bytes, 0);
    assert_eq!(quota_beta.monthly_total_bytes, 0);
    assert_eq!(quota_beta.pending_uploads, 0);

    // A bucket previously deleted under tenant-alpha ("shared-deleted-bucket") must NOT
    // be suppressed when tenant-beta's gateway snapshot includes it.
    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["beta-bucket".into(), "shared-deleted-bucket".into()],
        ..GatewaySnapshot::default()
    });
    assert!(session
        .list_buckets()
        .contains(&"shared-deleted-bucket".to_string()));

    // Finishing the stale sync from tenant-alpha must be a no-op on tenant-beta.
    session.add_object(ObjectMetadata {
        key: "beta_keep.bin".into(),
        size_bytes: 256,
        last_modified_epoch_ms: 4_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 256,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.finish_object_sync(true, false), 1);
    assert_eq!(session.list_objects().len(), 1);

    // 2. Switching endpoint or access_key with an empty bucket clears current_bucket and buckets.
    session.update_config(ConnectionConfig {
        endpoint: "http://127.0.0.1:19999".into(),
        tenant: "tenant-beta".into(),
        bucket: "   ".into(),
        access_key: "AKIA_BETA".into(),
        secret_key: "SECRET_BETA".into(),
        passphrase: "BetaPassphrase!2026".into(),
    });
    assert_eq!(session.current_bucket(), "");
    assert!(session.list_buckets().is_empty());
    assert!(session.list_objects().is_empty());
    assert_eq!(session.get_config().bucket, "");

    // 3. Session initialized via with_derived_key (or set_derived_key) zeroes config.passphrase;
    //    subsequent update_config calls that keep tenant/endpoint/credentials intact must
    //    preserve the pre-derived 256-bit vault key instead of wiping it to None.
    let custom_key = [0x5Au8; 32];
    let keyed_session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "keyed-tenant".into(),
            bucket: "vault-1".into(),
            access_key: "AKIA_KEYED".into(),
            secret_key: "SECRET_KEYED".into(),
            passphrase: "WillBeZeroizedImmediately".into(),
        },
        custom_key,
    );
    assert!(keyed_session.has_vault_key());
    assert_eq!(keyed_session.get_config().passphrase, "");
    assert_eq!(keyed_session.derive_vault_key().unwrap(), custom_key);

    // Updating bucket via get_config() (where passphrase is "") must preserve custom_key.
    let mut updated_bucket_cfg = keyed_session.get_config();
    updated_bucket_cfg.bucket = "vault-2".into();
    keyed_session.update_config(updated_bucket_cfg);
    assert_eq!(keyed_session.current_bucket(), "vault-2");
    assert!(keyed_session.has_vault_key());
    assert_eq!(keyed_session.derive_vault_key().unwrap(), custom_key);

    // set_derived_key on a session that previously had a passphrase also zeroes config.passphrase
    // and preserves the new pre-derived key across same-tenant update_config calls.
    let second_key = [0xA5u8; 32];
    session.set_derived_key(second_key);
    assert_eq!(session.get_config().passphrase, "");
    let mut same_tenant_cfg = session.get_config();
    same_tenant_cfg.bucket = "rekeyed-bucket".into();
    session.update_config(same_tenant_cfg);
    assert!(session.has_vault_key());
    assert_eq!(session.derive_vault_key().unwrap(), second_key);

    // Passing an all-zero 32-byte key ([0u8; 32]) to set_derived_key or with_derived_key
    // must be rejected (clearing derived_key and passphrase so zero-key encryption cannot occur).
    session.set_derived_key([0u8; 32]);
    assert!(!session.has_vault_key());
    assert!(!session.is_derived_key_cached());
    assert!(session.derive_vault_key().is_err());

    let zero_key_session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "zero-key-tenant".into(),
            bucket: "vault-zero".into(),
            access_key: "AKIA_ZERO".into(),
            secret_key: "SECRET_ZERO".into(),
            passphrase: "ShouldAlsoBeZeroized".into(),
        },
        [0u8; 32],
    );
    assert_eq!(zero_key_session.get_config().passphrase, "");
    assert!(!zero_key_session.has_vault_key());
    assert!(!zero_key_session.is_derived_key_cached());
    assert!(zero_key_session.derive_vault_key().is_err());

    // Changing tenant/endpoint/credentials with an empty passphrase must clear derived_key.
    let mut diff_tenant_cfg = keyed_session.get_config();
    diff_tenant_cfg.tenant = "other-tenant".into();
    keyed_session.update_config(diff_tenant_cfg);
    assert!(!keyed_session.has_vault_key());
    assert!(keyed_session.derive_vault_key().is_err());
}

#[test]
fn test_lazy_argon2id_session_key_derivation_and_caching() {
    // 1. S3nomiSession::new defers Argon2id derivation (no UI-thread blocking on construction)
    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.passphrase = "DeferredVaultPassphrase!2026".to_string();
    let session = S3nomiSession::new(cfg.clone());
    assert!(
        session.has_vault_key(),
        "has_vault_key() must report true when passphrase is configured"
    );
    assert!(
        !session.is_derived_key_cached(),
        "S3nomiSession::new must defer Argon2id derivation until first vault key use"
    );

    // 2. derive_vault_key() derives once and caches the 32-byte key in the session
    let k1 = session
        .derive_vault_key()
        .expect("derive_vault_key should derive and cache key");
    assert!(session.is_derived_key_cached());
    assert!(session.has_cached_vault_key());
    assert_eq!(
        k1,
        crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
            "DeferredVaultPassphrase!2026",
            &cfg.tenant
        )
        .unwrap()
    );

    // 3. update_config with the SAME passphrase AND SAME tenant preserves the cached key without re-deriving
    let mut same_pass_cfg = cfg.clone();
    same_pass_cfg.bucket = "updated-bucket".to_string();
    session.update_config(same_pass_cfg);
    assert!(
        session.is_derived_key_cached(),
        "update_config with unchanged passphrase and tenant must preserve cached derived_key"
    );
    assert_eq!(session.derive_vault_key().unwrap(), k1);

    // 3b. update_config with the SAME passphrase but a DIFFERENT tenant MUST invalidate derived_key!
    let mut new_tenant_cfg = cfg.clone();
    new_tenant_cfg.tenant = "isolated-second-tenant".to_string();
    session.update_config(new_tenant_cfg);
    assert!(
        !session.is_derived_key_cached() && !session.has_cached_vault_key(),
        "update_config with changed tenant must invalidate cached derived_key"
    );
    let k_other_tenant = session
        .warm_vault_key()
        .expect("warm_vault_key on new tenant");
    assert!(session.has_cached_vault_key());
    assert_ne!(
        k1, k_other_tenant,
        "Same passphrase under different tenant must derive a distinct Argon2id key"
    );

    // 4. update_config with a DIFFERENT passphrase invalidates the cache lazily (without running Argon2id synchronously)
    let mut new_pass_cfg = cfg.clone();
    new_pass_cfg.passphrase = "RotatedVaultPassphrase#2027".to_string();
    session.update_config(new_pass_cfg);
    assert!(session.has_vault_key());
    assert!(
            !session.is_derived_key_cached(),
            "update_config with new passphrase must defer Argon2id until verify_and_connect or derive_vault_key"
        );

    // 5. verify_and_connect pre-warms and caches the derived key on the worker thread
    let status = session
        .verify_and_connect()
        .expect("verify_and_connect should succeed and pre-warm derived_key");
    assert!(status.is_connected);
    assert!(
        session.is_derived_key_cached(),
        "verify_and_connect must pre-warm and cache derived_key"
    );
    let k2 = session.derive_vault_key().unwrap();
    assert_ne!(k1, k2);
    assert_eq!(
        k2,
        crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
            "RotatedVaultPassphrase#2027",
            &cfg.tenant
        )
        .unwrap()
    );

    // 5b. Blank tenant is strictly rejected during key derivation
    let mut blank_tenant_cfg = cfg.clone();
    blank_tenant_cfg.tenant = "   ".to_string();
    session.update_config(blank_tenant_cfg);
    assert!(!session.has_cached_vault_key());
    let blank_err = session.derive_vault_key().unwrap_err();
    assert!(
        blank_err.contains("Tenant ID is required"),
        "got: {blank_err}"
    );

    // 6. Clearing passphrase invalidates vault key
    let mut empty_pass_cfg = cfg;
    empty_pass_cfg.passphrase.clear();
    session.update_config(empty_pass_cfg);
    assert!(!session.has_vault_key());
    assert!(!session.is_derived_key_cached());
    assert!(session.derive_vault_key().is_err());
}

#[test]
fn test_delete_bucket_poisons_active_sync_and_apply_snapshot_switches_bucket() {
    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.bucket = "b-del".into();
    let session = sample_keyed_session(cfg);
    session.add_bucket("b-keep".into()).unwrap();
    session.select_bucket("b-del".into());

    // Start an object sync on "b-del", then delete "b-del" and re-add + re-select "b-del"
    session.begin_object_sync();
    assert!(session.delete_bucket("b-del".into()).unwrap());
    assert_eq!(session.current_bucket(), "b-keep");
    session.add_bucket("b-del".into()).unwrap();
    session.select_bucket("b-del".into());

    // Stale page from before deletion must be ignored because delete_bucket poisoned sync_bucket
    session.apply_object_page(vec![ObjectMetadata {
        key: "stale_before_delete.txt".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 1,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    }]);
    assert!(
        session.list_objects().is_empty(),
        "Stale page from before bucket deletion must be ignored"
    );
    session.finish_object_sync(false, false);
}

#[test]
fn test_apply_gateway_snapshot_switches_empty_bucket_before_seeding_and_rejects_deleted_bucket_mutations(
) {
    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.bucket = String::new();
    let session = sample_keyed_session(cfg);
    assert_eq!(session.current_bucket(), "");

    session.apply_gateway_snapshot(GatewaySnapshot {
        spool_used_bytes: Some(500),
        spool_max_bytes: Some(10_000),
        tenant_used_bytes: Some(500),
        tenant_quota_bytes: Some(10_000),
        tenant_monthly_used_bytes: Some(500),
        tenant_monthly_quota_bytes: Some(20_000),
        pending_uploads: Some(1),
        buckets: vec!["auto-bucket".into(), "second-bucket".into()],
        objects: vec![ObjectMetadata {
            key: "spooled_init.bin".into(),
            size_bytes: 500,
            last_modified_epoch_ms: 100,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 500,
            is_standalone: false,
            s3n_bind: None,
        }],
        objects_listed: true,
        datamap_updates: Vec::new(),
    });

    assert_eq!(session.current_bucket(), "auto-bucket");
    assert_eq!(session.list_objects().len(), 1);
    assert!(
        !session.read_inner().catalog.has_inactive_bucket_entry(""),
        "switch_active_bucket must never create an orphan empty-keyed entry in bucket_objects"
    );
    assert!(session
        .read_inner()
        .catalog
        .is_unverified_listed_pending("auto-bucket", "spooled_init.bin"));

    // Deleting "auto-bucket" must promote its unverified pending key and decrement tenant_used_bytes and pending_uploads (leaving cumulative monthly_used_bytes untouched)
    assert!(session.delete_bucket("auto-bucket".into()).unwrap());
    assert_eq!(session.current_bucket(), "second-bucket");
    let qi = session.get_quota_info();
    assert_eq!(qi.used_bytes, 0);
    assert_eq!(qi.monthly_used_bytes, 500);
    assert_eq!(qi.pending_uploads, 0);

    // Attempting to add objects into deleted "auto-bucket" or invalid "__batch__" must be ignored
    session.add_objects_batch_in_bucket(
        vec![ObjectMetadata {
            key: "ghost.bin".into(),
            size_bytes: 999,
            last_modified_epoch_ms: 200,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 999,
            is_standalone: false,
            s3n_bind: None,
        }],
        Some("auto-bucket".into()),
    );
    session.add_objects_batch_in_bucket(
        vec![ObjectMetadata {
            key: "reserved.bin".into(),
            size_bytes: 999,
            last_modified_epoch_ms: 200,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 999,
            is_standalone: false,
            s3n_bind: None,
        }],
        Some("__batch__".into()),
    );
    assert!(!session
        .read_inner()
        .catalog
        .has_inactive_bucket_entry("auto-bucket"));
    assert!(!session
        .read_inner()
        .catalog
        .has_inactive_bucket_entry("__batch__"));
    assert_eq!(session.get_quota_info().used_bytes, 0);
    assert_eq!(session.get_quota_info().pending_uploads, 0);
}

#[test]
fn test_vault_lock_forget_credentials_hex_key_import_export_and_active_flag() {
    let cfg = ConnectionConfig {
        endpoint: "http://127.0.0.1:19876".to_string(),
        tenant: "acme-sec".to_string(),
        bucket: "vault-main".to_string(),
        access_key: "AKIA_PERSIST".to_string(),
        secret_key: "SECRET_PERSIST_KEY".to_string(),
        passphrase: "Strong-Vault-Passphrase!2026".to_string(),
    };
    let session = S3nomiSession::new(cfg);
    assert!(session.is_gateway_session_active());
    assert_eq!(session.export_cached_vault_key_hex(), None);

    let derived = session.derive_vault_key().expect("derive vault key");
    let exported_hex = session
        .export_cached_vault_key_hex()
        .expect("cached key hex must export");
    assert_eq!(exported_hex.len(), 64);
    assert_eq!(exported_hex, hex::encode(derived));

    session.add_object(ObjectMetadata {
        key: "secret.txt".to_string(),
        size_bytes: 128,
        last_modified_epoch_ms: 1_700_000_000_000,
        data_map: SPOOLED_DATAMAP.to_string(),
        batch_offset: 0,
        file_length: 128,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.list_objects().len(), 1);

    // 1. lock_vault() zeroizes passphrase & derived_key, clears cached objects, and marks session inactive,
    //    while preserving non-secret endpoint/tenant/bucket and S3 transport keys.
    session.lock_vault();
    assert!(!session.has_vault_key());
    assert!(!session.has_cached_vault_key());
    assert!(!session.is_gateway_session_active());
    assert_eq!(session.export_cached_vault_key_hex(), None);
    assert!(session.list_objects().is_empty());
    let after_lock = session.get_config();
    assert_eq!(after_lock.endpoint, "http://127.0.0.1:19876");
    assert_eq!(after_lock.tenant, "acme-sec");
    assert_eq!(after_lock.bucket, "vault-main");
    assert_eq!(after_lock.access_key, "AKIA_PERSIST");
    assert_eq!(after_lock.secret_key, "SECRET_PERSIST_KEY");
    assert!(after_lock.passphrase.is_empty());

    // 2. import_vault_key_hex rejects malformed or all-zero hex and accepts valid 32-byte key
    assert!(session.import_vault_key_hex("abcd".to_string()).is_err());
    assert!(session.import_vault_key_hex("z".repeat(64)).is_err());
    assert!(session.import_vault_key_hex("0".repeat(64)).is_err());
    session
        .import_vault_key_hex(exported_hex.clone())
        .expect("valid 64-char hex key must import");
    assert!(session.has_vault_key());
    assert!(session.has_cached_vault_key());
    assert_eq!(session.derive_vault_key().unwrap(), derived);
    // Restored key remains inactive until explicitly marked active or verify_and_connect succeeds
    assert!(!session.is_gateway_session_active());
    session.set_gateway_session_active(true);
    assert!(session.is_gateway_session_active());
    session.set_gateway_session_active(false);
    assert!(!session.is_gateway_session_active());

    // 3. Failed verify_and_connect clears gateway_session_active
    session.set_gateway_session_active(true);
    let dead_session = S3nomiSession::new(ConnectionConfig {
        endpoint: "http://127.0.0.1:1".to_string(),
        tenant: "acme-sec".to_string(),
        bucket: "vault-main".to_string(),
        access_key: "AKIA_PERSIST".to_string(),
        secret_key: "SECRET_PERSIST_KEY".to_string(),
        passphrase: "Strong-Vault-Passphrase!2026".to_string(),
    });
    assert!(dead_session.verify_and_connect().is_err());
    assert!(!dead_session.is_gateway_session_active());

    // 4. forget_credentials() wipes access_key, secret_key, passphrase, derived_key, and buckets
    session.forget_credentials();
    assert!(!session.has_vault_key());
    assert!(!session.is_gateway_session_active());
    assert!(session.list_buckets().is_empty());
    let after_forget = session.get_config();
    assert_eq!(after_forget.endpoint, "http://127.0.0.1:19876");
    assert_eq!(after_forget.tenant, "acme-sec");
    assert!(after_forget.access_key.is_empty());
    assert!(after_forget.secret_key.is_empty());
    assert!(after_forget.passphrase.is_empty());
}

#[test]
fn test_vault_canary_v3_codec_cross_bucket_binding_and_header_sanity() {
    use crate::crypto_v3::{
        build_vault_canary_v3, verify_vault_canary_v3, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3,
        ENVELOPE_OVERHEAD_LEN, ENVELOPE_TAG_LEN, VAULT_CANARY_TRAILER_LEN,
    };

    let key_a = [0x42u8; 32];
    let key_b = [0x99u8; 32];

    // 1. Canary wire bytes carry valid v3 magic, overhead, trailer, and non-zero tag
    let canary = build_vault_canary_v3(key_a, "vault-alpha", "tenant-1").unwrap();
    assert_eq!(&canary[..4], &ENVELOPE_MAGIC_V3);
    assert!(canary.len() > ENVELOPE_OVERHEAD_LEN + VAULT_CANARY_TRAILER_LEN);
    let body_end = canary.len() - VAULT_CANARY_TRAILER_LEN;
    let tag = &canary[body_end - ENVELOPE_TAG_LEN..body_end];
    assert!(!tag.iter().all(|&b| b == 0));
    let ct_and_tag = &canary[ENVELOPE_HEADER_LEN..body_end];
    assert!(!ct_and_tag.iter().all(|&b| b == ct_and_tag[0]));

    // 2. Valid key + matching bucket + matching tenant succeeds
    verify_vault_canary_v3(&canary, key_a, "vault-alpha", "tenant-1")
        .expect("matching key, bucket, and tenant must verify");

    // 3. Wrong master key fails with explicit passphrase mismatch diagnostic
    let wrong_key_err =
        verify_vault_canary_v3(&canary, key_b, "vault-alpha", "tenant-1").unwrap_err();
    assert!(wrong_key_err.contains("Vault passphrase mismatch"));

    // 4. Cross-bucket canary transplant is rejected even under the same master key
    let wrong_bucket_err =
        verify_vault_canary_v3(&canary, key_a, "vault-beta", "tenant-1").unwrap_err();
    assert!(wrong_bucket_err.contains("canary belongs to bucket 'vault-alpha'"));

    // 5. Mismatched tenant tag is rejected
    let wrong_tenant_err =
        verify_vault_canary_v3(&canary, key_a, "vault-alpha", "tenant-2").unwrap_err();
    assert!(wrong_tenant_err.contains("tenant mismatch"));

    // 6. Corrupt / non-v3 header is rejected
    let corrupt_err =
        verify_vault_canary_v3(b"not-a-v3-envelope", key_a, "vault-alpha", "tenant-1").unwrap_err();
    assert!(corrupt_err.contains("Corrupt or unsupported vault canary"));
}

#[test]
fn test_per_bucket_vault_canary_verification_pre_canary_upgrade_bucket_switch_and_sentinel_isolation(
) {
    use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;

    let legacy_key = [0x77u8; 32];
    let legacy_cipher = crate::api::payload::S3nomiPayload::new(
        b"Existing pre-canary confidential v3 object".to_vec(),
    )
    .into_envelope_bytes_with_key(legacy_key)
    .unwrap();

    let srv = TestS3Server::start();
    srv.create_bucket("vault-a");
    srv.create_bucket("vault-b");
    srv.put_object(
        "legacy-vault",
        "existing_record.bin",
        legacy_cipher.to_vec(),
        "spooled",
    );

    let endpoint = srv.endpoint();
    let key_alpha = [0x11u8; 32];
    let key_beta = [0x22u8; 32];

    // 1. Brand-new empty bucket `vault-a`: probe_bucket_vault_status reports UninitializedEmptyVault without writing canary
    let s_alpha = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "canary-tenant".into(),
            bucket: "vault-a".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_alpha,
    );
    s_alpha.write_inner().vault_auth.set_worker_session(false);
    assert_eq!(
        s_alpha.probe_bucket_vault_status().unwrap(),
        BucketVaultStatus::UninitializedEmptyVault
    );
    assert!(
        srv.with_store(|s| s.get_object("vault-a", VAULT_CANARY_OBJECT_KEY).is_none()),
        "probe_bucket_vault_status must not materialize canary before user confirms passphrase"
    );

    // 2. verify_and_connect on materialized empty `vault-a` writes `.s3nomi-vault-canary.v3` and succeeds
    let st = s_alpha.verify_and_connect().unwrap();
    assert!(st.is_connected);
    assert!(srv.with_store(|s| s.get_object("vault-a", VAULT_CANARY_OBJECT_KEY).is_some()));

    // 3. Sentinel isolation (29.35): sync_from_gateway & list_objects must NEVER expose `.s3nomi-vault-canary.v3`
    assert_eq!(s_alpha.sync_from_gateway().unwrap(), 0);
    assert!(s_alpha.list_objects().is_empty());
    assert!(
        s_alpha
            .upload_object(VAULT_CANARY_OBJECT_KEY.into(), vec![1, 2, 3])
            .is_err(),
        "direct upload targeting reserved canary key must be rejected"
    );
    assert!(
        s_alpha
            .remove_object(VAULT_CANARY_OBJECT_KEY.into())
            .is_err(),
        "direct remove_object targeting reserved canary key must be rejected"
    );

    // 4. Day-2 wrong key on `vault-a` is rejected by verify_and_connect AND probe_bucket_vault_status!
    let s_wrong = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "canary-tenant".into(),
            bucket: "vault-a".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_beta,
    );
    s_wrong.write_inner().vault_auth.set_worker_session(false);
    let probe_err = s_wrong.probe_bucket_vault_status().unwrap_err();
    assert!(probe_err.contains("Vault passphrase mismatch"));
    let conn_err = s_wrong.verify_and_connect().unwrap_err();
    assert!(conn_err.contains("Vault passphrase mismatch"));
    assert!(!s_wrong.is_gateway_session_active());

    // 5. Initialize `vault-b` under `key_beta`, then verify `s_alpha` (`key_alpha`) switching to `vault-b`
    //    via `select_bucket` is blocked from uploading into `vault-b` (29.34 split-key prevention)!
    let s_beta = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "canary-tenant".into(),
            bucket: "vault-b".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_beta,
    );
    s_beta.write_inner().vault_auth.set_worker_session(false);
    assert!(s_beta.verify_and_connect().unwrap().is_connected);
    assert_eq!(
        s_beta.probe_bucket_vault_status().unwrap(),
        BucketVaultStatus::VerifiedExistingVault
    );

    assert!(s_alpha.select_bucket("vault-b".into()));
    let split_err = s_alpha
        .upload_object("split_attempt.bin".into(), b"must fail".to_vec())
        .unwrap_err();
    assert!(split_err.contains("Vault passphrase mismatch for bucket 'vault-b'"));
    assert!(srv.with_store(|s| s.get_object("vault-b", "split_attempt.bin").is_none()));

    // 6. Pre-canary bucket `legacy-vault` (has `existing_record.bin` encrypted with `legacy_key`, no canary):
    //    - Wrong key (`key_alpha`) fails Chunk 0 authentication
    //    - Right key (`legacy_key`) succeeds and upgrades `legacy-vault` by writing `.s3nomi-vault-canary.v3`!
    let s_legacy_wrong = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "canary-tenant".into(),
            bucket: "legacy-vault".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_alpha,
    );
    s_legacy_wrong
        .write_inner()
        .vault_auth
        .set_worker_session(false);
    let leg_err = s_legacy_wrong.verify_and_connect().unwrap_err();
    assert!(leg_err.contains("failed to decrypt existing encrypted object 'existing_record.bin'"));
    assert!(srv.with_store(|s| s
        .get_object("legacy-vault", VAULT_CANARY_OBJECT_KEY)
        .is_none()));

    let s_legacy_ok = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint,
            tenant: "canary-tenant".into(),
            bucket: "legacy-vault".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        legacy_key,
    );
    s_legacy_ok
        .write_inner()
        .vault_auth
        .set_worker_session(false);
    assert!(s_legacy_ok.verify_and_connect().unwrap().is_connected);
    assert!(
        srv.with_store(|s| s
            .get_object("legacy-vault", VAULT_CANARY_OBJECT_KEY)
            .is_some()),
        "verified pre-canary bucket must be upgraded with a v3 vault canary"
    );
}

#[test]
fn test_gateway_tenant_verification_canary_salted_tags_and_download_diagnostics() {
    use crate::api::payload::S3nomiPayload;
    use crate::crypto_v3::{
        build_vault_canary_v3, verify_vault_canary_v3, ENVELOPE_MAGIC_V3, VAULT_CANARY_TRAILER_LEN,
    };
    use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    // 1. Default local-server constants and tenant validation alignment (29.6, 29.40)
    assert_eq!(default_local_server_tenant(), "dev-tenant");
    assert_eq!(default_local_server_bucket(), "dev-bucket");
    assert!(validate_tenant_name("mytenant").is_ok());
    assert!(validate_tenant_name("cus_R9AbCdEf123").is_ok());
    assert!(validate_tenant_name("__batch__").is_err());
    assert!(validate_tenant_name("-bad").is_err());
    assert!(validate_tenant_name("bad space").is_err());

    let mut cfg_check = ConnectionConfig {
        endpoint: "http://127.0.0.1:8080".into(),
        tenant: "__batch__".into(),
        bucket: "dev-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "StrongVaultPassphrase!2026".into(),
    };
    assert!(
        !cfg_check.is_valid(),
        "ConnectionConfig::is_valid must reject reserved/invalid tenant names"
    );
    cfg_check.tenant = "dev-tenant".into();
    assert!(cfg_check.is_valid());

    // 2. Salted outer tenant_tag & key_tag in v3 vault canary distinguish wrong-tenant (including
    //    case mismatch `MyTenant` vs `mytenant` under real Argon2id key derivation!) from wrong-passphrase,
    //    produce uncorrelated tags across buckets, preserve valid S3N\x03 canary wire format on 1..=63B bucket names,
    //    and detect trailer tampering (29.6, 29.37).
    let key_lower =
        S3nomiPayload::derive_key_from_passphrase("SharedVaultPass!2026", "mytenant").unwrap();
    let key_upper =
        S3nomiPayload::derive_key_from_passphrase("SharedVaultPass!2026", "MyTenant").unwrap();
    let key_wrong_pass =
        S3nomiPayload::derive_key_from_passphrase("WrongVaultPass!2026", "mytenant").unwrap();
    assert_ne!(key_lower, key_upper);

    let canary_b1 = build_vault_canary_v3(key_lower, "a", "mytenant").unwrap();
    let canary_b2 = build_vault_canary_v3(key_lower, &"b".repeat(63), "mytenant").unwrap();
    assert_eq!(&canary_b1[..4], &ENVELOPE_MAGIC_V3);
    assert_eq!(&canary_b2[..4], &ENVELOPE_MAGIC_V3);
    assert_ne!(
        &canary_b1[canary_b1.len() - VAULT_CANARY_TRAILER_LEN..],
        &canary_b2[canary_b2.len() - VAULT_CANARY_TRAILER_LEN..],
        "per-canary CSPRNG salt must keep outer tenant_tag and key_tag uncorrelated across buckets"
    );

    // Same passphrase + differently cased `MyTenant` -> must report `Vault tenant mismatch` (NOT passphrase mismatch!)
    let case_canary_err =
        verify_vault_canary_v3(&canary_b1, key_upper, "a", "MyTenant").unwrap_err();
    assert!(
        case_canary_err.contains("Vault tenant mismatch"),
        "expected Vault tenant mismatch, got: {case_canary_err}"
    );
    assert!(!case_canary_err.contains("Vault passphrase mismatch"));

    // Empty tenant against tenant-bound canary with wrong key -> reports `Vault tenant mismatch`
    let blank_canary_err = verify_vault_canary_v3(&canary_b1, key_upper, "a", "   ").unwrap_err();
    assert!(blank_canary_err.contains("Vault tenant mismatch"));

    // Matching `mytenant` + wrong passphrase -> must report `Vault passphrase mismatch`!
    let wrong_pass_canary_err =
        verify_vault_canary_v3(&canary_b1, key_wrong_pass, "a", "mytenant").unwrap_err();
    assert!(
        wrong_pass_canary_err.contains("Vault passphrase mismatch"),
        "expected Vault passphrase mismatch, got: {wrong_pass_canary_err}"
    );

    // Tampering with outer tenant_tag or outer key_tag in the 32B trailer must fail integrity check even with valid master_key!
    let mut tampered_tenant_trailer = canary_b1.to_vec();
    let trailer_start = tampered_tenant_trailer.len() - VAULT_CANARY_TRAILER_LEN;
    tampered_tenant_trailer[trailer_start] ^= 0x80;
    let tamper_err1 =
        verify_vault_canary_v3(&tampered_tenant_trailer, key_lower, "a", "mytenant").unwrap_err();
    assert!(tamper_err1.contains("Corrupt or tampered vault canary"));

    let mut tampered_key_trailer = canary_b1.to_vec();
    let last_idx = tampered_key_trailer.len() - 1;
    tampered_key_trailer[last_idx] ^= 0x01;
    let tamper_err2 =
        verify_vault_canary_v3(&tampered_key_trailer, key_lower, "a", "mytenant").unwrap_err();
    assert!(tamper_err2.contains("Corrupt or tampered vault canary"));

    // 3. End-to-end session verification against gateway `x-s3nomi-tenant-id`, `<Owner><ID>` XML fallback,
    //    and headerless proxy canary / download diagnostics!
    struct TenantEmitCfg {
        emit_header_tenant: Option<String>,
        emit_owner_tenant: Option<String>,
    }

    let emit_cfg = Arc::new(Mutex::new(TenantEmitCfg {
        emit_header_tenant: Some("mytenant".to_string()),
        emit_owner_tenant: Some("mytenant".to_string()),
    }));
    let emit_srv = Arc::clone(&emit_cfg);

    let mut store = MockS3Store::default();
    store.buckets.insert("vault-main".to_string());
    store.metrics_behavior = MetricsBehavior::Healthy(
        "s3nomi_spool_used_bytes 0\ns3nomi_spool_max_bytes 10485760\ns3nomi_tenant_quota_bytes{tenant_id=\"mytenant\"} 53687091200\n".to_string(),
    );
    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(move |req, s| {
            if req.method == "GET" && req.path == "/" {
                let st = emit_srv.lock().unwrap();
                let mut xml = String::from("<ListAllMyBucketsResult>");
                if let Some(ref oid) = st.emit_owner_tenant {
                    xml.push_str(&format!(
                        "<Owner><ID>{oid}</ID><DisplayName>{oid}</DisplayName></Owner>"
                    ));
                }
                xml.push_str("<Buckets>");
                for b in &s.buckets {
                    xml.push_str(&format!("<Bucket><Name>{b}</Name></Bucket>"));
                }
                xml.push_str("</Buckets></ListAllMyBucketsResult>");
                let mut resp = MockHttpResponse::status(200).with_xml(xml);
                if let Some(ref tid) = st.emit_header_tenant {
                    resp = resp.with_header("x-s3nomi-tenant-id", tid.clone());
                }
                HookAction::Respond(resp)
            } else {
                HookAction::Delegate
            }
        })),
    );

    let endpoint = srv.endpoint();

    // 3a. Day-1 wrong capitalization `MyTenant` is rejected BEFORE deriving key or writing canary!
    let s_case_wrong = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "MyTenant".into(),
            bucket: "vault-main".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_upper,
    );
    s_case_wrong
        .write_inner()
        .vault_auth
        .set_worker_session(false);
    let probe_case_err = s_case_wrong.probe_bucket_vault_status().unwrap_err();
    assert!(probe_case_err.contains("Tenant ID capitalization mismatch"));
    assert!(probe_case_err.contains("'MyTenant'"));
    assert!(probe_case_err.contains("'mytenant'"));
    assert!(!s_case_wrong.is_gateway_session_active());
    let conn_case_err = s_case_wrong.verify_and_connect().unwrap_err();
    assert!(conn_case_err.contains("Tenant ID capitalization mismatch"));
    assert!(srv.with_store(|s| s
        .get_object("vault-main", VAULT_CANARY_OBJECT_KEY)
        .is_none()));

    // 3b. Completely wrong tenant `other-tenant` is rejected across probe, connect, and fetch_gateway_metadata!
    let s_other = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "other-tenant".into(),
            bucket: "vault-main".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_upper,
    );
    assert!(s_other
        .fetch_gateway_metadata()
        .unwrap_err()
        .contains("Tenant ID mismatch"));

    // 3c. Strip `x-s3nomi-tenant-id` header while keeping `<Owner><ID>mytenant</ID></Owner>` XML:
    //     blank `config.tenant` still auto-discovers `mytenant` and `MyTenant` still fails!
    emit_cfg.lock().unwrap().emit_header_tenant = None;
    let s_xml_case = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "MyTenant".into(),
            bucket: "vault-main".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_upper,
    );
    assert!(s_xml_case
        .verify_and_connect()
        .unwrap_err()
        .contains("Tenant ID capitalization mismatch"));

    let s_blank_ok = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: String::new(),
            bucket: "vault-main".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_lower,
    );
    s_blank_ok
        .write_inner()
        .vault_auth
        .set_worker_session(false);
    let ok_status = s_blank_ok.verify_and_connect().unwrap();
    assert!(ok_status.is_connected);
    assert_eq!(s_blank_ok.get_config().tenant, "mytenant");
    assert_eq!(ok_status.tenant_quota_bytes, Some(53_687_091_200));

    // Upload a confidential object under `mytenant`
    s_blank_ok
        .upload_object(
            "secret_report.txt".into(),
            b"Zero-knowledge report".to_vec(),
        )
        .expect("upload under canonical mytenant");

    // 3d. Simulate a header-stripping proxy that removes BOTH `x-s3nomi-tenant-id` and `<Owner><ID>`:
    //     connecting or downloading directly with `MyTenant` (`key_upper`) diagnoses `.s3nomi-vault-canary.v3`
    //     and reports `Vault tenant mismatch` instead of an opaque `aead::Error`!
    emit_cfg.lock().unwrap().emit_owner_tenant = None;
    let s_proxy_wrong_case = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "MyTenant".into(),
            bucket: "vault-main".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        key_upper,
    );
    s_proxy_wrong_case
        .write_inner()
        .vault_auth
        .set_worker_session(false);
    let proxy_conn_err = s_proxy_wrong_case.verify_and_connect().unwrap_err();
    assert!(
        proxy_conn_err.contains("Vault tenant mismatch"),
        "got: {proxy_conn_err}"
    );

    let dl_payload_err = s_proxy_wrong_case
        .download_object_to_payload("secret_report.txt".into())
        .unwrap_err();
    assert!(
            dl_payload_err.contains("Vault tenant mismatch"),
            "direct download_object_to_payload must diagnose Vault tenant mismatch, got: {dl_payload_err}"
        );

    let dl_stream_err =
        match s_proxy_wrong_case.begin_streaming_download("secret_report.txt".into(), None) {
            Ok(_) => panic!("begin_streaming_download with wrong tenant key must fail"),
            Err(e) => e,
        };
    assert!(
        dl_stream_err.contains("Vault tenant mismatch"),
        "begin_streaming_download must diagnose Vault tenant mismatch, got: {dl_stream_err}"
    );
}

#[test]
fn test_insecure_endpoint_blocked_across_connect_probe_session_and_uploads() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Arc;

    // 1. ConnectionConfig::is_valid rejects cleartext non-loopback HTTP while accepting HTTPS & loopback (29.49)
    let mut cfg = ConnectionConfig {
        endpoint: "http://192.168.1.50:9120".into(),
        tenant: "dev-tenant".into(),
        bucket: "dev-bucket".into(),
        access_key: "AKIA_TEST".into(),
        secret_key: "SECRET_TEST_KEY".into(),
        passphrase: "UnitVaultPassphrase!2026".into(),
    };
    assert!(validate_endpoint(&cfg.endpoint).is_ok());
    assert!(!is_endpoint_secure(&cfg.endpoint));
    assert!(
        !cfg.is_valid(),
        "ConnectionConfig::is_valid must reject cleartext non-loopback HTTP endpoints"
    );

    cfg.endpoint = "http://s3nomi.internal:8080".into();
    assert!(!cfg.is_valid());

    for secure_ep in [
        "https://s3nomi.internal:8443",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "http://localhost:9120",
    ] {
        cfg.endpoint = secure_ep.into();
        assert!(
            cfg.is_valid(),
            "ConnectionConfig::is_valid must accept secure/loopback endpoint {secure_ep}"
        );
    }

    // 2. Active-session guards (`new`, `with_derived_key`, `set_gateway_session_active`, `update_config`)
    //    never report `is_gateway_session_active() == true` for insecure or SSRF endpoints (29.49)
    for bad_ep in [
        "http://192.168.1.50:9120",
        "http://s3nomi.internal:8080",
        "http://169.254.169.254",
    ] {
        let s_new = S3nomiSession::new(ConnectionConfig {
            endpoint: bad_ep.into(),
            tenant: "dev-tenant".into(),
            bucket: "dev-bucket".into(),
            access_key: "AKIA_TEST".into(),
            secret_key: "SECRET_TEST_KEY".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(
            !s_new.is_gateway_session_active(),
            "S3nomiSession::new must not mark {bad_ep} active"
        );
        s_new.set_gateway_session_active(true);
        assert!(
            !s_new.is_gateway_session_active(),
            "set_gateway_session_active(true) must remain false on {bad_ep}"
        );

        let s_worker = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: bad_ep.into(),
                tenant: "dev-tenant".into(),
                bucket: "dev-bucket".into(),
                access_key: "AKIA_TEST".into(),
                secret_key: "SECRET_TEST_KEY".into(),
                passphrase: String::new(),
            },
            [0x42u8; 32],
        );
        assert!(
            !s_worker.is_gateway_session_active(),
            "S3nomiSession::with_derived_key must not mark {bad_ep} active"
        );
    }

    // 3. Live non-loopback TCP listener proof (when host has a non-loopback interface IP) + LAN URL:
    //    ZERO TCP packets / SigV4 headers / metrics tokens are ever transmitted over cleartext HTTP!
    let lan_probe = TestS3Server::try_start_lan_probe();
    let mut test_endpoints = vec![
        "http://192.0.2.50:9120".to_string(),
        "http://s3nomi.internal:8080".to_string(),
    ];
    if let Some(ref lan_srv) = lan_probe {
        test_endpoints.insert(0, lan_srv.endpoint());
    }

    let sandbox = TempTestDir::new("insecure_ep_guard");
    let tmp_upload_path = sandbox.join("secret.bin");
    std::fs::write(&tmp_upload_path, b"confidential-zero-knowledge-bytes").unwrap();

    for insecure_ep in &test_endpoints {
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: insecure_ep.clone(),
            tenant: "dev-tenant".into(),
            bucket: "dev-bucket".into(),
            access_key: "AKIA_SENSITIVE_KEY".into(),
            secret_key: "SECRET_SENSITIVE_KEY_NEVER_SEND_CLEARTEXT".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        session.set_metrics_token(Some("super-secret-metrics-bearer-token".into()));

        let probe_err = session
            .probe_bucket_vault_status()
            .expect_err("probe_bucket_vault_status must reject cleartext remote HTTP");
        assert_eq!(
            probe_err,
            "Gateway endpoint is not secure (HTTPS or loopback required)"
        );
        assert!(!session.is_gateway_session_active());

        let conn_err = session
            .verify_and_connect()
            .expect_err("verify_and_connect must reject cleartext remote HTTP");
        assert_eq!(
            conn_err,
            "Gateway endpoint is not secure (HTTPS or loopback required)"
        );
        assert!(!session.is_gateway_session_active());

        // 29.51: Upload entry points must fail fast via `require_http_client()` BEFORE
        // running 64 MiB Argon2id (`!session.is_derived_key_cached()`)!
        assert!(!session.is_derived_key_cached());
        assert_eq!(
            session
                .upload_object_mode("doc.bin".into(), vec![1, 2, 3, 4], false)
                .unwrap_err(),
            "Gateway endpoint is not secure (HTTPS or loopback required)"
        );
        assert!(!session.is_derived_key_cached());

        let unenc_payload = crate::api::payload::S3nomiPayload::new(vec![5, 6, 7, 8]);
        assert_eq!(
            session
                .upload_payload_mode("doc2.bin".into(), &unenc_payload, false)
                .unwrap_err(),
            "Gateway endpoint is not secure (HTTPS or loopback required)"
        );
        assert!(!session.is_derived_key_cached());

        assert_eq!(
            session
                .upload_file_from_path_mode(
                    "doc3.bin".into(),
                    tmp_upload_path.to_string_lossy().to_string(),
                    false,
                )
                .unwrap_err(),
            "Gateway endpoint is not secure (HTTPS or loopback required)"
        );
        assert!(!session.is_derived_key_cached());

        let stream_up_err =
            match session.begin_streaming_upload("doc4.bin".into(), 1024, false, None) {
                Ok(_) => panic!("begin_streaming_upload must reject insecure HTTP"),
                Err(e) => e,
            };
        assert_eq!(
            stream_up_err,
            "Gateway endpoint is not secure (HTTPS or loopback required)"
        );
        assert!(
            !session.is_derived_key_cached(),
            "Upload guards must reject insecure endpoints before 64 MiB Argon2id key derivation"
        );
    }

    if let Some(ref lan_srv) = lan_probe {
        assert_eq!(
            lan_srv.raw_accepted_connections(),
            0,
            "Zero TCP connections may be opened to cleartext non-loopback endpoint {}",
            lan_srv.endpoint()
        );
    }

    // 4. 29.47: probe_bucket_vault_status clears stale `gateway_session_active` on pre-flight error
    let active_loopback = S3nomiSession::new(ConnectionConfig {
        endpoint: "http://127.0.0.1:8080".into(),
        tenant: "dev-tenant".into(),
        bucket: "dev-bucket".into(),
        access_key: "AKIA_TEST".into(),
        secret_key: "SECRET_TEST".into(),
        passphrase: "UnitVaultPassphrase!2026".into(),
    });
    assert!(active_loopback.is_gateway_session_active());
    active_loopback
        .write_inner()
        .vault_auth
        .set_config_bucket("../invalid".into());
    assert!(active_loopback.probe_bucket_vault_status().is_err());
    assert!(
        !active_loopback.is_gateway_session_active(),
        "Failed probe_bucket_vault_status must clear gateway_session_active"
    );
}

#[test]
fn test_forget_credentials_scrubs_spawned_server_secrets_and_remote_quota_fallback() {
    let mut cfg = ConnectionConfig::default_config();
    cfg.endpoint = "http://127.0.0.1:9199".into();
    cfg.tenant = "dev-tenant".into();
    cfg.bucket = "dev-bucket".into();
    cfg.access_key = "AK_LOCAL".into();
    cfg.secret_key = "SK_LOCAL_SUPER_SECRET".into();
    cfg.passphrase = "CorrectHorseBatteryStaple!99".into();

    let session = S3nomiSession::new(cfg);
    session.set_spawned_server(Some(LocalServerInfo {
        pid: 0,
        port: 9199,
        endpoint: "http://127.0.0.1:9199".into(),
        tenant: "dev-tenant".into(),
        bucket: "dev-bucket".into(),
        access_key: "AK_LOCAL".into(),
        secret_key: "SK_LOCAL_SUPER_SECRET".into(),
        is_running: true,
        message: "running".into(),
    }));
    assert_eq!(
        session.get_quota_info().total_bytes,
        20 * 1024 * 1024 * 1024,
        "local spawned server endpoint should default unsynced quota to 20 GiB"
    );

    // Loopback alias (`localhost:9199`) still matches spawned local server port
    let mut localhost_cfg = session.get_config();
    localhost_cfg.endpoint = "http://localhost:9199".into();
    localhost_cfg.tenant = "other-local-tenant".into();
    session.update_config(localhost_cfg);
    assert_eq!(
        session.get_quota_info().total_bytes,
        20 * 1024 * 1024 * 1024
    );

    // Switching to a remote HTTPS gateway resets unsynced fallback quota to 100 GiB (29.69)
    let mut remote_cfg = session.get_config();
    remote_cfg.endpoint = "https://s3.remote-vault.example.com".into();
    session.update_config(remote_cfg);
    assert_eq!(
        session.get_quota_info().total_bytes,
        100 * 1024 * 1024 * 1024,
        "switching to a remote gateway must not retain the 20 GiB local-sandbox quota fallback"
    );

    // forget_credentials must scrub access_key and secret_key inside spawned_server while keeping pid/port (29.69)
    session.forget_credentials();
    let tracked = session
        .get_spawned_server()
        .expect("spawned_server pid/port tracking must remain for exit shutdown");
    assert_eq!(tracked.port, 9199);
    assert!(
        tracked.access_key.is_empty(),
        "forget_credentials must clear spawned_server.access_key"
    );
    assert!(
        tracked.secret_key.is_empty(),
        "forget_credentials must zeroize and clear spawned_server.secret_key"
    );
}

#[test]
fn test_s3nomi_error_codes_and_probe_vault_non_404_regression() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // 1. Direct structured S3nomiErrorCode assertions across validation, tenant, and filesystem guards
    assert_eq!(
        ensure_endpoint_secure_transport("http://203.0.113.9:8080")
            .unwrap_err()
            .code,
        S3nomiErrorCode::InsecureEndpoint
    );
    assert_eq!(
        validate_endpoint("not-a-url").unwrap_err().code,
        S3nomiErrorCode::InvalidEndpoint
    );
    assert_eq!(
        validate_bucket_name("bad/bucket").unwrap_err().code,
        S3nomiErrorCode::InvalidBucketName
    );
    assert_eq!(
        validate_tenant_name("bad/tenant").unwrap_err().code,
        S3nomiErrorCode::InvalidTenantName
    );
    assert_eq!(
        crate::session_core::VaultAuthState::resolve_and_verify_gateway_tenant(
            "Acme",
            Some("acme")
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::TenantIdCaseMismatch
    );
    assert_eq!(
        crate::session_core::VaultAuthState::resolve_and_verify_gateway_tenant(
            "alpha",
            Some("beta")
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::TenantIdMismatch
    );

    let unkeyed = S3nomiSession::new(ConnectionConfig {
        endpoint: "http://127.0.0.1:8080".into(),
        tenant: "t1".into(),
        bucket: "vault-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });
    assert_eq!(
        unkeyed.derive_vault_key().unwrap_err().code,
        S3nomiErrorCode::MissingVaultKey
    );
    assert_eq!(
        unkeyed
            .remove_object(".s3nomi-vault-canary.v3".into())
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidObjectKey
    );
    assert_eq!(
        unkeyed
            .download_object_to_path("doc.bin".into(), "../escape.bin".into(), false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );

    // 2. Regression for `verify_or_init_bucket_vault_internal` (`30.6`):
    //    When pre-canary sample Range GET fails with HTTP 500 whose error text contains "404"
    //    (e.g. "received 404 of 1024 bytes"), it MUST fail closed with `S3nomiErrorCode::Internal`
    //    and NEVER be swallowed as `NotFound` -> `UninitializedEmptyVault`!
    let srv = TestS3Server::with_hook(|req, _store| {
        if req.method == "GET" && req.path == "/" {
            HookAction::Respond(
                MockHttpResponse::status(200)
                    .with_header("x-s3nomi-tenant-id", "t1")
                    .with_xml("<ListAllMyBucketsResult><Buckets><Bucket><Name>vault-b1</Name></Bucket></Buckets></ListAllMyBucketsResult>"),
            )
        } else if req.query_param("list-type") == Some("2") {
            HookAction::Respond(MockHttpResponse::status(200).with_xml(
                "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>sample.bin</Key><Size>4096</Size></Contents></ListBucketResult>",
            ))
        } else if req.path.contains(".s3nomi-vault-canary.v3") {
            HookAction::Respond(MockHttpResponse::s3_error(
                404,
                "NoSuchKey",
                "Canary absent",
            ))
        } else {
            HookAction::Respond(MockHttpResponse::s3_error(
                500,
                "InternalError",
                "Upstream proxy truncated: received 404 of 1024 bytes",
            ))
        }
    });

    let endpoint = srv.endpoint();
    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "t1".into(),
            bucket: "vault-b1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x42u8; 32],
    );
    // Bound retry window via `data_transfer_timeout` so 500 failure completes in <100ms
    let mut no_retry_client =
        crate::s3_client::S3HttpClient::new(endpoint, "ak".into(), "sk".into());
    no_retry_client.data_transfer_timeout = std::time::Duration::from_millis(80);
    let _ = no_retry_client.list_buckets_with_quota().unwrap();
    let probe_err = session
        .verify_or_init_bucket_vault_internal(
            &no_retry_client,
            "vault-b1",
            "t1",
            [0x42u8; 32],
            false,
        )
        .expect_err("HTTP 500 containing '404' must NEVER be swallowed as NotFound");
    assert!(probe_err.contains("404"));
    assert_eq!(probe_err.code, S3nomiErrorCode::Internal);
}

#[test]
fn test_bucket_versioning_get_and_set_roundtrip() {
    use std::sync::{Arc, Mutex};
    let ver_state = Arc::new(Mutex::new((
        "Suspended".to_string(),
        "economic".to_string(),
    )));
    let ver_hook = Arc::clone(&ver_state);
    let mut store = MockS3Store::default();
    store.buckets.insert("ver-bucket".to_string());

    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(move |req, _s| {
            let is_ver = req.path == "/ver-bucket" && req.query.contains("versioning");
            if !is_ver {
                return HookAction::Delegate;
            }
            if req.method == "GET" {
                let (st, mode) = ver_hook.lock().unwrap().clone();
                let xml = format!(
                    "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{st}</Status></VersioningConfiguration>"
                );
                let mut resp = MockHttpResponse::status(200).with_xml(xml);
                if st == "Enabled" {
                    resp = resp.with_header("x-s3nomi-versioning-mode", mode);
                }
                return HookAction::Respond(resp);
            }
            if req.method == "PUT" {
                let body = String::from_utf8_lossy(&req.body);
                let new_status = if body.contains("<Status>Enabled</Status>") {
                    "Enabled".to_string()
                } else if body.contains("<Status>Suspended</Status>") {
                    "Suspended".to_string()
                } else {
                    return HookAction::Respond(MockHttpResponse::s3_error(
                        400,
                        "MalformedXML",
                        "Missing <Status>",
                    ));
                };
                let hdr_mode = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("x-s3nomi-versioning-mode"))
                    .map(|(_, v)| v.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "economic".to_string());
                let stored_mode = if hdr_mode.contains("strict") {
                    "strict".to_string()
                } else {
                    "economic".to_string()
                };
                *ver_hook.lock().unwrap() = (new_status, stored_mode);
                return HookAction::Respond(MockHttpResponse::status(200));
            }
            HookAction::Delegate
        })),
    );

    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "t1".into(),
            bucket: "ver-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x55u8; 32],
    );

    assert_eq!(
        session.get_active_bucket_versioning().unwrap(),
        BucketVersioningMode::Unversioned
    );
    assert_eq!(
        session
            .set_active_bucket_versioning(BucketVersioningMode::EconomicCoalesced)
            .unwrap(),
        BucketVersioningMode::EconomicCoalesced
    );
    assert_eq!(
        session.get_active_bucket_versioning().unwrap(),
        BucketVersioningMode::EconomicCoalesced
    );
    assert_eq!(
        session
            .set_active_bucket_versioning(BucketVersioningMode::StrictS3)
            .unwrap(),
        BucketVersioningMode::StrictS3
    );
    assert_eq!(
        session.get_active_bucket_versioning().unwrap(),
        BucketVersioningMode::StrictS3
    );
    assert_eq!(
        session
            .set_active_bucket_versioning(BucketVersioningMode::Unversioned)
            .unwrap(),
        BucketVersioningMode::Unversioned
    );
    assert_eq!(
        session.get_active_bucket_versioning().unwrap(),
        BucketVersioningMode::Unversioned
    );
}

#[test]
fn test_advisory_headers_notice_inbox_ack_sanitization_and_traversal_guard() {
    use std::sync::{Arc, Mutex};
    let acked = Arc::new(Mutex::new(false));
    let acked_hook = Arc::clone(&acked);

    let mut store = MockS3Store::default();
    store.buckets.insert("notice-bkt".to_string());

    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(move |req, _s| {
            let is_acked = *acked_hook.lock().unwrap();
            let pending_str = if is_acked { "1" } else { "2" };
            if req.method == "GET" && req.path == "/_s3nomi/notices" {
                let body = format!(
                    r#"{{
                        "pending_notices": {pending_str},
                        "notices": [
                            {{
                                "notice_id": "ntc-1",
                                "created_at_ms": 1776000000000,
                                "kind": "dmca_takedown\r\n\u001b[31mINJECT",
                                "share_id": "sh_1",
                                "bucket": "notice-bkt",
                                "reason_code": "dmca_512c",
                                "restore_eligible_after_ms": 1776864000000,
                                "acknowledged": false
                            }},
                            {{
                                "notice_id": "ntc-2",
                                "created_at_ms": 1776000005000,
                                "kind": "quota_warning",
                                "acknowledged": false
                            }}
                        ]
                    }}"#
                );
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_json(body)
                        .with_header("x-s3nomi-pending-notices", pending_str),
                );
            }
            if req.method == "POST" && req.path == "/_s3nomi/notices/ntc-1/ack" {
                *acked_hook.lock().unwrap() = true;
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_json(r#"{"status":"acknowledged","notice_id":"ntc-1"}"#)
                        .with_header("x-s3nomi-pending-notices", "1"),
                );
            }
            if req.method == "GET" && req.path == "/notice-bkt" && req.query.contains("list-type=2")
            {
                let xml = "<ListBucketResult><Name>notice-bkt</Name><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>";
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_xml(xml)
                        .with_header("x-s3nomi-pending-notices", pending_str),
                );
            }
            HookAction::Delegate
        })),
    );

    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "t1".into(),
            bucket: "notice-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x66u8; 32],
    );

    session.write_inner().vault_auth.set_worker_session(false);

    session.sync_from_gateway().unwrap();
    assert_eq!(session.pending_account_notices_count(), 2);

    let notices = session.fetch_account_notices().unwrap();
    assert_eq!(notices.len(), 2);
    assert_eq!(notices[0].notice_id, "ntc-1");
    assert!(
        !notices[0].kind.contains('\r')
            && !notices[0].kind.contains('\n')
            && !notices[0].kind.contains('\x1b'),
        "notice text must be sanitized against ANSI/CRLF injection: {:?}",
        notices[0].kind
    );

    // Path traversal / invalid notice ID must fail locally before network I/O.
    let traversal_err = session
        .acknowledge_account_notice("../admin".to_string())
        .expect_err("path traversal notice_id must be rejected locally");
    assert_eq!(traversal_err.code, S3nomiErrorCode::InvalidObjectKey);

    session
        .acknowledge_account_notice("ntc-1".to_string())
        .unwrap();
    assert_eq!(session.pending_account_notices_count(), 1);

    // Locking or forgetting credentials must scrub cached advisory notice state.
    session.lock_vault();
    assert_eq!(session.pending_account_notices_count(), 0);
}

#[test]
fn test_lapsed_natural_expiry_403_and_sovereign_manifest_rescue_mounts_oob_recovery() {
    use std::sync::Arc;
    let mut store = MockS3Store::default();
    store.buckets.insert("lapsed-bkt".to_string());

    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(|req, _s| {
            if req.method == "GET" && req.path == "/_s3nomi/manifest/lapsed-bkt" {
                let body = r#"{"key":"rescue/doc.bin","size":256,"etag":"\"e-rescue-1\"","datamap":"{\"chunks\":[\"8f9d2a7b4c1e6f03a5d8e2b9c4f1a0e7d6c5b4a39281706f5e4d3c2b1a09f8e7\"]}","batch_offset":0,"file_length":256,"standalone":true,"s3n_bind":"bind-rescue-v3"}"#;
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_header("content-type", "application/x-ndjson")
                        .with_body(format!("{body}\n"))
                        .with_header("x-s3nomi-deactivation-reason", "lapsed_natural_expiry"),
                );
            }
            if req.method == "GET" && req.path == "/lapsed-bkt" && req.query.contains("list-type=2")
            {
                return HookAction::Respond(
                    MockHttpResponse::s3_error(403, "AccessDenied", "Subscription lapsed cleanly")
                        .with_header("x-s3nomi-deactivation-reason", "lapsed_natural_expiry"),
                );
            }
            HookAction::Delegate
        })),
    );

    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "t1".into(),
            bucket: "lapsed-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x77u8; 32],
    );

    let err = session
        .sync_from_gateway()
        .expect_err("lapsed natural expiry 403 must surface distinct rescue error");
    assert_eq!(err.code, S3nomiErrorCode::SubscriptionLapsedNaturalExpiry);
    assert!(session.is_subscription_lapsed_natural_expiry());
    assert_eq!(
        session.gateway_deactivation_reason().as_deref(),
        Some("lapsed_natural_expiry")
    );

    let sealed_manifest = session
        .export_lapsed_manifest_and_mount_oob_recovery()
        .expect("lapsed rescue must export sealed manifest and mount P2P recovery");
    assert!(!sealed_manifest.is_empty());
    assert!(session.is_oob_recovery_only());
    assert!(!session.is_subscription_lapsed_natural_expiry());

    let objs = session.list_objects();
    assert_eq!(objs.len(), 1);
    assert_eq!(objs[0].key, "rescue/doc.bin");
    assert_eq!(objs[0].s3n_bind.as_deref(), Some("bind-rescue-v3"));
}

#[test]
fn worker_scoped_coalesced_epoch_verify_and_disposition_session_apis() {
    use crate::api::client::config::CommitVerificationDisposition;
    use crate::s3_utils::VAULT_EPOCH_OBJECT_KEY;
    use crate::transfer_engine::vault_epoch::{
        clear_bucket_vault_epoch_state, persisted_bucket_vault_epoch_clock,
    };

    let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
    let srv = TestS3Server::start_permissive();
    let tenant = "tenant-ws-38-1";
    let bucket = "ws-epoch-bkt";
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
    });
    clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);

    let cfg = ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_TEST".to_string(),
        secret_key: "SK_TEST".to_string(),
        passphrase: String::new(),
    };
    let derived_key = [0x44u8; 32];

    // 1. Coordinator session initializes epoch >= 1 on initial verify + upload.
    let coordinator = S3nomiSession::with_derived_key(cfg.clone(), derived_key);
    coordinator.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);
    coordinator
        .verify_and_connect()
        .expect("coordinator verify_and_connect");
    assert_eq!(coordinator.latest_commit_verification_disposition(), None);
    let uploaded_coord = coordinator
        .upload_object("coord/init.bin".to_string(), b"coord-hello".to_vec())
        .expect("coordinator upload");
    assert!(uploaded_coord.s3n_bind.is_some());
    assert_eq!(
        coordinator.latest_commit_verification_disposition(),
        Some(CommitVerificationDisposition::SpooledPendingCommit)
    );
    let clock_after_coord = persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket);
    assert_eq!(clock_after_coord, 1);

    // 2. Worker-scoped sessions (`with_derived_key_scoped` AND `derive_scoped_worker_session`)
    //    must NOT advance `.s3nomi-vault-epoch.v3` per file/chunk upload.
    let scoped_a =
        S3nomiSession::with_derived_key_scoped(cfg.clone(), derived_key, "tg-a".to_string());
    scoped_a.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);
    let scoped_b = coordinator
        .derive_scoped_worker_session("tg-b".to_string(), None)
        .expect("derive_scoped_worker_session");

    scoped_a
        .upload_object("worker/a1.bin".to_string(), b"worker-a1".to_vec())
        .expect("worker a1 upload");
    scoped_b
        .upload_object("worker/b1.bin".to_string(), b"worker-b1".to_vec())
        .expect("worker b1 upload");

    let tmp_dir = crate::test_support::TempTestDir::new("stream_spooled_disp");
    let stream_file = tmp_dir.join("stream.bin");
    std::fs::write(&stream_file, vec![0x5Au8; 64 * 1024]).unwrap();
    let streamed_meta = scoped_a
        .upload_file_from_path(
            "worker/streamed.bin".to_string(),
            stream_file.to_string_lossy().to_string(),
        )
        .expect("streaming worker upload");
    assert!(streamed_meta.s3n_bind.is_some());
    assert_eq!(
        scoped_a.latest_commit_verification_disposition(),
        Some(CommitVerificationDisposition::SpooledPendingCommit)
    );

    // Epoch clock did NOT increment per worker upload!
    assert_eq!(
        persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
        clock_after_coord
    );

    // 3. Explicit coordinator coalesced bump increments epoch exactly once!
    coordinator
        .advance_active_bucket_vault_epoch(None)
        .expect("coalesced coordinator epoch bump");
    assert_eq!(
        persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
        clock_after_coord + 1
    );

    // 4. `get_object_metadata_in_bucket` propagates `s3n_bind` cleanly.
    let meta_fetched = coordinator
        .get_object_metadata_in_bucket("coord/init.bin".to_string(), None)
        .expect("get_object_metadata_in_bucket");
    assert!(
        meta_fetched
            .s3n_bind
            .as_deref()
            .is_some_and(|b| b.len() == 64),
        "get_object_metadata_in_bucket must propagate s3n_bind"
    );

    // 5. `export_persisted_vault_epoch_state_json` / `restore_persisted_vault_epoch_state_json` round-trip.
    let exported = S3nomiSession::export_persisted_vault_epoch_state_json();
    clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
    assert_eq!(
        persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
        0
    );
    S3nomiSession::restore_persisted_vault_epoch_state_json(exported)
        .expect("restore_persisted_vault_epoch_state_json");
    assert_eq!(
        persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket),
        clock_after_coord + 1
    );

    // 6. Fast Mode `fetch_pending_datamaps` spot-checks committed datamap & records disposition.
    let h0 = "11".repeat(32);
    let h1 = "22".repeat(32);
    let valid_dm = format!(
        "autonomi://{{\"chunk_identifiers\":[{{\"index\":0,\"dst_hash\":\"{h0}\",\"src_hash\":\"{h1}\",\"src_size\":64}}],\"child\":null}}"
    );
    srv.with_store(|st| {
        if let Some(obj) = st
            .objects
            .get_mut(&(bucket.to_string(), "coord/init.bin".to_string()))
        {
            obj.datamap = valid_dm.clone();
        }
    });
    let updated_objs = coordinator.fetch_pending_datamaps().unwrap();
    assert_eq!(updated_objs.len(), 1);
    assert_eq!(updated_objs[0].data_map, valid_dm);
    assert_eq!(
        coordinator.latest_commit_verification_disposition(),
        Some(CommitVerificationDisposition::CommittedUnverifiedNoUdp)
    );

    // Web commit disposition bridge updates & `lock_vault` scrubs disposition.
    coordinator.record_web_commit_verification_disposition(
        CommitVerificationDisposition::CommittedVerifiedP2p,
    );
    assert_eq!(
        coordinator.latest_commit_verification_disposition(),
        Some(CommitVerificationDisposition::CommittedVerifiedP2p)
    );

    // 7. `verify_active_bucket_vault_epoch`, `verify_bucket_vault`, and `fetch_pending_datamaps`
    //    all detect `.s3nomi-vault-epoch.v3` rollback/deletion (`ServerRollbackDetected`).
    srv.with_store(|st| {
        st.objects
            .remove(&(bucket.to_string(), VAULT_EPOCH_OBJECT_KEY.to_string()));
    });
    assert_eq!(
        coordinator
            .verify_active_bucket_vault_epoch(None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ServerRollbackDetected
    );
    assert_eq!(
        coordinator
            .verify_bucket_vault(None, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ServerRollbackDetected
    );
    srv.with_store(|st| {
        if let Some(obj) = st
            .objects
            .get_mut(&(bucket.to_string(), "worker/a1.bin".to_string()))
        {
            obj.datamap = valid_dm.clone();
        }
    });
    let rollback_poll_err = coordinator.fetch_pending_datamaps().unwrap_err();
    assert_eq!(
        rollback_poll_err.code,
        S3nomiErrorCode::ServerRollbackDetected,
        "rolled-back epoch must propagate ServerRollbackDetected out of Fast Mode polling"
    );

    // Deleting via non-worker session (or restoring epoch) then deleting bumps epoch.
    coordinator.lock_vault();
    assert_eq!(coordinator.latest_commit_verification_disposition(), None);

    clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket);
}

#[test]
fn export_lapsed_manifest_to_path_security_and_blank_tenant_guard() {
    use std::sync::Arc;

    let mut store = MockS3Store::default();
    store.buckets.insert("rescue-path-bkt".to_string());
    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(|req, _s| {
            if req.method == "GET" && req.path == "/_s3nomi/manifest/rescue-path-bkt" {
                let body = r#"{"key":"vault/secret.txt","size":128,"etag":"\"e-path-1\"","datamap":"{\"chunk_identifiers\":[{\"index\":0,\"dst_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"src_hash\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"src_size\":128}],\"child\":null}","batch_offset":0,"file_length":128,"standalone":true,"s3n_bind":"bind-path-v3"}"#;
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_header("content-type", "application/x-ndjson")
                        .with_body(format!("{body}\n"))
                        .with_header("x-s3nomi-deactivation-reason", "lapsed_natural_expiry"),
                );
            }
            HookAction::Delegate
        })),
    );

    let tmp_dir = crate::test_support::TempTestDir::new("lapsed_export_path");
    let target_file = tmp_dir.join("backup.s3nomi-manifest.v3");
    let target_str = target_file.to_string_lossy().to_string();

    // 1. Blank tenant with no gateway-resolved tenant must fail closed instead of sealing under "".
    let blank_session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "   ".into(),
            bucket: "rescue-path-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x88u8; 32],
    );
    let blank_err = blank_session
        .export_lapsed_manifest_to_path_and_mount_oob_recovery(target_str.clone(), false)
        .unwrap_err();
    assert_eq!(blank_err.code, S3nomiErrorCode::InvalidTenantName);
    assert!(!target_file.exists());

    // 2. Valid tenant exports sealed manifest to path (0600 on Unix) & mounts OOB recovery.
    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "t-rescue".into(),
            bucket: "rescue-path-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x88u8; 32],
    );
    let res = session
        .export_lapsed_manifest_to_path_and_mount_oob_recovery(target_str.clone(), false)
        .expect("export_lapsed_manifest_to_path_and_mount_oob_recovery");
    assert_eq!(res.saved_path, target_str);
    assert_eq!(res.exported_entries, 1);
    assert!(res.archive_bytes_written > 0);
    assert!(res.sealed_v3);
    assert!(session.is_oob_recovery_only());
    assert!(!session.is_subscription_lapsed_natural_expiry());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&target_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 3. Re-exporting when target exists fails closed when overwrite=false, succeeds when overwrite=true.
    let fresh_session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "t-rescue".into(),
            bucket: "rescue-path-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x88u8; 32],
    );
    assert!(fresh_session
        .export_lapsed_manifest_to_path_and_mount_oob_recovery(target_str.clone(), false)
        .is_err());
    assert!(fresh_session
        .export_lapsed_manifest_to_path_and_mount_oob_recovery(target_str.clone(), true)
        .is_ok());

    // 4. Symlink target must be rejected (`O_NOFOLLOW`) even when overwrite=true!
    #[cfg(unix)]
    {
        let real_victim = tmp_dir.join("victim.txt");
        std::fs::write(&real_victim, b"untouched").unwrap();
        let sym_path = tmp_dir.join("symlink.s3nomi-manifest.v3");
        std::os::unix::fs::symlink(&real_victim, &sym_path).unwrap();
        let sym_session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: srv.endpoint(),
                tenant: "t-rescue".into(),
                bucket: "rescue-path-bkt".into(),
                access_key: "ak".into(),
                secret_key: "sk".into(),
                passphrase: String::new(),
            },
            [0x88u8; 32],
        );
        assert!(sym_session
            .export_lapsed_manifest_to_path_and_mount_oob_recovery(
                sym_path.to_string_lossy().to_string(),
                true,
            )
            .is_err());
        assert_eq!(std::fs::read(&real_victim).unwrap(), b"untouched");
    }
}

#[test]
fn cross_device_same_size_overwrite_and_delete_bucket_clears_epoch() {
    use crate::transfer_engine::vault_epoch::{
        clear_bucket_vault_epoch_state, persisted_bucket_vault_epoch_clock,
    };

    let _epoch_lock = crate::test_support::acquire_vault_epoch_global_test_lock();
    let srv = TestS3Server::start_permissive();
    let tenant = "tenant-overwrite-del";
    let bucket_a = "bkt-overwrite-a";
    let bucket_b = "bkt-fallback-b";
    srv.with_store(|st| {
        st.buckets.insert(bucket_a.to_string());
        st.buckets.insert(bucket_b.to_string());
    });
    clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket_a);
    clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, bucket_b);

    let derived_key = [0x66u8; 32];
    let make_cfg = |bkt: &str| ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bkt.to_string(),
        access_key: "AKIA_TEST".to_string(),
        secret_key: "SK_TEST".to_string(),
        passphrase: String::new(),
    };

    // Device 1 connects, uploads v1 (`16` bytes), and reads it (caching v1's `s3n_bind` in catalog + registry).
    let dev1 = S3nomiSession::with_derived_key(make_cfg(bucket_a), derived_key);
    dev1.verify_and_connect().expect("dev1 verify_and_connect");
    dev1.add_bucket(bucket_b.to_string()).expect("add_bucket");
    let meta_v1 = dev1
        .upload_object("shared/doc.bin".to_string(), b"version-1-bytes!".to_vec())
        .expect("dev1 upload v1");
    assert!(meta_v1.s3n_bind.is_some());
    assert_eq!(
        dev1.download_object_to_payload("shared/doc.bin".to_string())
            .expect("dev1 read v1")
            .get_data(),
        b"version-1-bytes!"
    );

    // Device 2 overwrites `shared/doc.bin` with SAME-SIZE v2 (`16` bytes) + fresh `EnvelopeHeaderV3` & `s3n_bind`.
    let dev2 = S3nomiSession::with_derived_key(make_cfg(bucket_a), derived_key);
    dev2.verify_and_connect().expect("dev2 verify_and_connect");
    let meta_v2 = dev2
        .upload_object("shared/doc.bin".to_string(), b"version-2-bytes!".to_vec())
        .expect("dev2 upload same-size v2");
    assert_ne!(meta_v1.s3n_bind, meta_v2.s3n_bind);

    // Device 1 still holds stale `meta_v1.s3n_bind` in its local catalog, yet live download
    // authenticates `meta_v2.s3n_bind` under `derived_key` without false `ServerObjectSwapDetected`!
    assert_eq!(
        dev1.download_object_to_payload("shared/doc.bin".to_string())
            .expect("dev1 must accept legitimate cross-device overwrite")
            .get_data(),
        b"version-2-bytes!"
    );

    // Deleting `bucket_a` clears local persisted vault epoch clock so recreating `bucket_a`
    // does not trigger false `ServerRollbackDetected`.
    assert!(persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket_a) >= 1);
    assert!(dev1
        .delete_bucket(bucket_a.to_string())
        .expect("delete_bucket"));
    assert_eq!(
        persisted_bucket_vault_epoch_clock(&srv.endpoint(), tenant, bucket_a),
        0
    );

    // Recreate `bucket_a` fresh on server and verify zero `ServerRollbackDetected`.
    srv.with_store(|st| {
        st.buckets.insert(bucket_a.to_string());
    });
    let dev_recreated = S3nomiSession::with_derived_key(make_cfg(bucket_a), derived_key);
    dev_recreated
        .verify_and_connect()
        .expect("recreated bucket verify_and_connect must not trigger ServerRollbackDetected");
    dev_recreated
        .verify_active_bucket_vault_epoch(None)
        .expect("recreated bucket epoch verify ok");

    // Plain-text HTTP 501 / 405 on `.s3nomi-vault-epoch.v3` PUT when `local_clock == 0`
    // Anti-rollback epoch CAS fails closed on HTTP 501/405 plain-text errors instead of
    // silently skipping `.s3nomi-vault-epoch.v3` via substring matching (`45.5`).
    for status_code in [501u16, 405u16] {
        let legacy_bucket = format!("legacy-bkt-{status_code}");
        let legacy_srv = TestS3Server::with_hook(move |req, _st| {
            if req.method == "PUT" && req.path.ends_with("/.s3nomi-vault-epoch.v3") {
                return HookAction::Respond(
                    MockHttpResponse::status(status_code).with_text("plain-text not implemented"),
                );
            }
            HookAction::Delegate
        });
        legacy_srv.with_store(|st| {
            st.buckets.insert(legacy_bucket.clone());
        });
        clear_bucket_vault_epoch_state(&legacy_srv.endpoint(), tenant, &legacy_bucket);
        let legacy_sess = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: legacy_srv.endpoint(),
                tenant: tenant.to_string(),
                bucket: legacy_bucket.clone(),
                access_key: "AKIA_TEST".to_string(),
                secret_key: "SK_TEST".to_string(),
                passphrase: String::new(),
            },
            derived_key,
        );
        legacy_sess
            .verify_and_connect()
            .expect("legacy verify_and_connect");
        let err = legacy_sess
            .upload_object("legacy/ok.bin".to_string(), b"legacy-payload".to_vec())
            .expect_err("501/405 epoch CAS error must fail closed (45.5)");
        assert_eq!(err.code, crate::errors::S3nomiErrorCode::Internal);
        assert_eq!(
            persisted_bucket_vault_epoch_clock(&legacy_srv.endpoint(), tenant, &legacy_bucket),
            0
        );
    }

    // Native Fast-Mode `fetch_pending_datamaps_in_bucket` propagates `ServerFakeCommitDetected`
    // out to callers when P2P peers (`TestOobFetcherGuard`) are active and a fake datamap arrives.
    {
        struct EmptyTestFetcher;
        impl crate::oob_read::ChunkFetcher for EmptyTestFetcher {
            fn fetch_chunk<'a>(
                &'a self,
                _addr: ant_core::data::XorName,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<Option<bytes::Bytes>, crate::errors::S3nomiError>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async { Ok(None) })
            }
        }
        let _oob_guard = crate::transfer_engine::oob_router::TestOobFetcherGuard::install(
            std::sync::Arc::new(EmptyTestFetcher),
        );
        let fake_bkt = "fake-commit-poll-bkt";
        srv.with_store(|st| {
            st.buckets.insert(fake_bkt.to_string());
        });
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, fake_bkt);
        let poll_sess = S3nomiSession::with_derived_key(make_cfg(fake_bkt), derived_key);
        poll_sess.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);
        poll_sess.verify_and_connect().expect("poll_sess connect");
        poll_sess
            .upload_object("poll/victim.bin".to_string(), b"fast-mode-bytes".to_vec())
            .expect("spooled upload");
        srv.with_store(|st| {
            if let Some(obj) = st
                .objects
                .get_mut(&(fake_bkt.to_string(), "poll/victim.bin".to_string()))
            {
                obj.datamap = "autonomi://{\"bogus\":\"not_a_datamap\"}".to_string();
            }
        });
        let fake_err = poll_sess
            .fetch_pending_datamaps_in_bucket(Some(fake_bkt.to_string()))
            .unwrap_err();
        assert_eq!(fake_err.code, S3nomiErrorCode::ServerFakeCommitDetected);
        clear_bucket_vault_epoch_state(&srv.endpoint(), tenant, fake_bkt);
    }
}

#[test]
fn fetch_account_notices_rejects_bare_json_array_wire_shape() {
    let store = MockS3Store::default();
    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(std::sync::Arc::new(|req, _s| {
            if req.method == "GET" && req.path == "/_s3nomi/notices" {
                let bare_array = r#"[{
                    "notice_id": "ntc-legacy",
                    "created_at_ms": 1776000000000,
                    "kind": "quota_warning",
                    "acknowledged": false
                }]"#;
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_json(bare_array)
                        .with_header("x-s3nomi-pending-notices", "1"),
                );
            }
            HookAction::Delegate
        })),
    );
    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "t1".into(),
            bucket: "notice-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x67u8; 32],
    );
    let err = session
        .fetch_account_notices()
        .expect_err("bare JSON array response must fail closed");
    assert!(
        err.message
            .contains("Failed to parse GET /_s3nomi/notices JSON"),
        "unexpected error: {:?}",
        err
    );
}

#[test]
fn fetch_account_notices_rejects_wrapped_object_missing_pending_notices_count() {
    let store = MockS3Store::default();
    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(std::sync::Arc::new(|req, _s| {
            if req.method == "GET" && req.path == "/_s3nomi/notices" {
                let incomplete_obj = r#"{"notices": [{
                    "notice_id": "ntc-incomplete",
                    "created_at_ms": 1776000000000,
                    "kind": "quota_warning",
                    "acknowledged": false
                }]}"#;
                return HookAction::Respond(
                    MockHttpResponse::status(200).with_json(incomplete_obj),
                );
            }
            HookAction::Delegate
        })),
    );
    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: srv.endpoint(),
            tenant: "t1".into(),
            bucket: "notice-bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x68u8; 32],
    );
    let err = session
        .fetch_account_notices()
        .expect_err("wrapped JSON missing pending_notices must fail closed");
    assert!(
        err.message.contains("pending_notices")
            || err
                .message
                .contains("Failed to parse GET /_s3nomi/notices JSON"),
        "unexpected error: {:?}",
        err
    );
}

#[test]
fn commit_uploaded_object_metadata_evicts_stale_hydrated_etag_on_overwrite() {
    let session = S3nomiSession::with_derived_key(
        ConnectionConfig {
            endpoint: "http://127.0.0.1:19999".into(),
            tenant: "t1".into(),
            bucket: "bkt".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        },
        [0x69u8; 32],
    );
    let dm = "autonomi://{\"chunk_identifiers\":[],\"child\":null}".to_string();

    // Seed hydrated_coordinates as if HEAD / share mint previously cached ETag E1.
    session.read_inner().oob_state.record_hydrated_coordinates(
        "bkt",
        crate::s3_client::ResolvedObjectCoordinates {
            key: "doc.bin".to_string(),
            size_bytes: 100,
            etag: "e1e1e1".to_string(),
            data_map: dm.clone(),
            batch_offset: 0,
            file_length: 100,
            is_standalone: true,
            s3n_bind: None,
        },
    );
    assert_eq!(
        session
            .read_inner()
            .oob_state
            .lookup_hydrated_etag("bkt", "doc.bin")
            .as_deref(),
        Some("e1e1e1")
    );

    // Committed overwrite evicts stale E1 so the next HEAD/GET resolves fresh ETag E2.
    crate::transfer_engine::context::commit_uploaded_object_metadata(
        &session,
        "bkt",
        "doc.bin".to_string(),
        "doc.bin",
        120,
        crate::s3_client::PutObjectResult {
            key: "doc.bin".to_string(),
            etag: "\"e2e2e2\"".to_string(),
            data_map: dm,
            batch_offset: 0,
            file_length: 120,
            is_standalone: true,
            s3n_bind: None,
            is_devnet_gateway: false,
        },
    );
    assert_eq!(
        session
            .read_inner()
            .oob_state
            .lookup_hydrated_etag("bkt", "doc.bin"),
        None
    );

    // Re-seed E2 and verify spooled overwrite also evicts stale hydrated ETag.
    session.read_inner().oob_state.record_hydrated_coordinates(
        "bkt",
        crate::s3_client::ResolvedObjectCoordinates {
            key: "doc.bin".to_string(),
            size_bytes: 120,
            etag: "e2e2e2".to_string(),
            data_map: "autonomi://{\"chunk_identifiers\":[],\"child\":null}".to_string(),
            batch_offset: 0,
            file_length: 120,
            is_standalone: true,
            s3n_bind: None,
        },
    );
    crate::transfer_engine::context::commit_uploaded_object_metadata(
        &session,
        "bkt",
        "doc.bin".to_string(),
        "doc.bin",
        140,
        crate::s3_client::PutObjectResult {
            key: "doc.bin".to_string(),
            etag: "\"e3e3e3\"".to_string(),
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 140,
            is_standalone: false,
            s3n_bind: None,
            is_devnet_gateway: false,
        },
    );
    assert_eq!(
        session
            .read_inner()
            .oob_state
            .lookup_hydrated_etag("bkt", "doc.bin"),
        None
    );
}

#[test]
fn probe_maintenance_window_makes_zero_http_requests_in_oob_recovery_only_mode() {
    let (srv, cfg) = sample_connected_server_and_config();
    let session = sample_keyed_session(cfg);
    session.write_inner().oob_state.enter_recovery_mode(
        false,
        "ndjson".to_string(),
        "offline-recovery",
        std::collections::HashMap::new(),
        None,
    );
    assert!(session.is_oob_recovery_only());

    let before = srv.recorded_requests().len();
    let probed = session.probe_maintenance_window(Some(srv.endpoint()));
    assert!(probed.is_none());
    assert_eq!(
        srv.recorded_requests().len(),
        before,
        "maintenance probe must issue zero HTTP requests during offline OOB recovery"
    );
}
