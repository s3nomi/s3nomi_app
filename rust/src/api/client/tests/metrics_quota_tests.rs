#![allow(unused_mut, unused_imports)]
use super::*;

#[test]
fn test_parse_metrics_response_branches() {
    // Non-200 branch
    let non_200 = parse_metrics_response(500, "");
    assert!(!non_200.is_connected);
    assert!(non_200.message.contains("500"));

    // 200 without s3nomi_spool branch
    let no_spool = parse_metrics_response(200, "generic_metric 123\n");
    assert!(!no_spool.is_connected);
    assert!(no_spool.message.contains("metrics not confirmed"));

    // 200 with spool metrics
    let valid = parse_metrics_response(
        200,
        "s3nomi_spool_used_bytes 4096\ns3nomi_spool_max_bytes 1048576\ns3nomi_spool other 0",
    );
    assert!(valid.is_connected);
    assert_eq!(valid.spool_used_bytes, Some(4096));
    assert_eq!(valid.spool_max_bytes, Some(1048576));

    // Malformed lines with prefix
    let malformed = parse_metrics_response(
        200,
        "s3nomi_spool\ns3nomi_spool_used_bytes invalid\ns3nomi_spool_max_bytes bad",
    );
    assert!(malformed.is_connected);
    assert_eq!(malformed.spool_used_bytes, None);
    assert_eq!(malformed.spool_max_bytes, None);
}

#[test]
fn test_format_bytes_branches() {
    assert_eq!(format_bytes(500), "500 B");
    assert_eq!(format_bytes(2048), "2.0 KB");
    assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
    assert_eq!(format_bytes(10 * 1024 * 1024 * 1024), "10.0 GB");
}

#[test]
fn test_quota_calculation_branches() {
    // Zero total quota
    let zero_total = calculate_quota(100, 0);
    assert_eq!(zero_total.ratio, 0.0);

    // Normal ratio
    let normal = calculate_quota(500, 1000);
    assert_eq!(normal.ratio, 0.5);

    // Clamped ratio
    let clamped = calculate_quota(2000, 1000);
    assert_eq!(clamped.ratio, 1.0);
}

#[test]
fn test_apply_gateway_snapshot_prunes_only_when_listed() {
    let obj = |k: &str| ObjectMetadata {
        key: k.into(),
        size_bytes: 1,
        last_modified_epoch_ms: 0,
        data_map: "autonomi://x".into(),
        batch_offset: 0,
        file_length: 1,
        is_standalone: false,
        s3n_bind: None,
    };
    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    session.add_object(obj("keep"));
    session.add_object(obj("ghost"));

    // Unlisted snapshot must not prune.
    session.apply_gateway_snapshot(GatewaySnapshot::default());
    assert_eq!(session.list_objects().len(), 2);

    session.apply_gateway_snapshot(GatewaySnapshot {
        objects: vec![obj("keep")],
        objects_listed: true,
        ..GatewaySnapshot::default()
    });
    let keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
    assert_eq!(keys, vec!["keep".to_string()]);
}

#[test]
fn test_client_update_pending_datamaps_and_sync() {
    // Unconfigured endpoint returns Ok(0)
    let mut unconfigured_cfg = ConnectionConfig::default_config();
    unconfigured_cfg.endpoint = "invalid-url".into();
    let mut unconfigured = S3nomiSession::new(unconfigured_cfg);
    assert_eq!(unconfigured.update_pending_datamaps().unwrap(), 0);

    // No pending keys
    let mut empty_session = S3nomiSession::new(ConnectionConfig::default_config());
    assert_eq!(empty_session.update_pending_datamaps().unwrap(), 0);

    // Mock server with HEAD returning confirmed datamap, and list_objects returning updated metadata
    let list_xml = r#"<ListBucketResult><Contents><Key>spooled.dat</Key><Size>200</Size><ETag>"e1"</ETag></Contents><Contents><Key>new_item.dat</Key><Size>300</Size><ETag>"e2"</ETag></Contents></ListBucketResult>"#;
    let list_buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name></Bucket><Bucket><Name>discovered-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;

    let srv = TestS3Server::from_queued_tuples(vec![
        // Vault epoch check on update_pending_datamaps (local_clock == 0 -> 404 valid)
        (404, vec![], vec![]),
        // Manifest request (404 -> falls back to HEAD)
        (404, vec![], vec![]),
        // HEAD for spooled.dat
        (
            200,
            vec![
                ("etag", "\"etag123\""),
                ("x-amz-meta-datamap", "autonomi://confirmed-datamap-hash"),
                ("x-amz-meta-batch-offset", "512"),
                ("x-amz-meta-file-length", "1024"),
            ],
            vec![],
        ),
        // list_buckets for sync_from_gateway
        (200, vec![], list_buckets_xml.as_bytes().to_vec()),
        // list_objects for sync_from_gateway
        (
            200,
            vec![("x-amz-meta-datamap", "autonomi://datamap-item")],
            list_xml.as_bytes().to_vec(),
        ),
    ]);

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "test-tenant".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        bucket: "test-bucket".into(),
        passphrase: String::new(),
    });

    session.add_object(ObjectMetadata {
        key: "spooled.dat".into(),
        size_bytes: 200,
        last_modified_epoch_ms: 1000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 200,
        is_standalone: false,
        s3n_bind: None,
    });

    let updated = session.update_pending_datamaps().unwrap();
    assert_eq!(updated, 1);
    assert_eq!(
        session.list_objects()[0].data_map,
        "autonomi://confirmed-datamap-hash"
    );
    assert_eq!(session.list_objects()[0].batch_offset, 512);
    assert_eq!(session.list_objects()[0].file_length, 1024);

    // sync_from_gateway updates existing and discovers new objects/buckets
    let count = session.sync_from_gateway().unwrap();
    assert_eq!(count, 2);
    assert!(session
        .list_buckets()
        .contains(&"discovered-bucket".to_string()));
}

#[test]
fn test_streamed_object_sync_merges_pages_and_prunes_only_when_complete() {
    let obj = |k: &str, ts: i64| ObjectMetadata {
        key: k.into(),
        size_bytes: 1,
        last_modified_epoch_ms: ts,
        data_map: "autonomi://x".into(),
        batch_offset: 0,
        file_length: 1,
        is_standalone: false,
        s3n_bind: None,
    };
    let mut session = S3nomiSession::new(ConnectionConfig::default_config());
    session.add_object(obj("keep", 1));
    session.add_object(obj("ghost", 1));

    // Incomplete stream (e.g. network error mid-listing) must not prune.
    session.begin_object_sync();
    session.apply_object_page(vec![obj("keep", 2)]);
    assert_eq!(session.finish_object_sync(false, false), 2);

    // Complete stream across two pages: new objects added, timestamps updated, ghost pruned.
    session.begin_object_sync();
    session.apply_object_page(vec![obj("keep", 3)]);
    session.apply_object_page(vec![obj("new", 4)]);
    assert_eq!(session.finish_object_sync(true, false), 2);

    let mut objs = session.list_objects();
    objs.sort_by(|a, b| a.key.cmp(&b.key));
    assert_eq!(
        objs.iter().map(|o| o.key.as_str()).collect::<Vec<_>>(),
        vec!["keep", "new"]
    );
    assert_eq!(objs[0].last_modified_epoch_ms, 3);

    // Finishing with no sync in flight is a harmless no-op.
    assert_eq!(session.finish_object_sync(true, false), 2);

    // Switching buckets mid-sync must isolate per-bucket state, ignore incoming pages from the old bucket, and skip pruning.
    session.add_bucket("first-bucket".into()).unwrap();
    assert!(session.list_objects().is_empty());
    session.add_bucket("second-bucket".into()).unwrap();
    session.add_object(obj("b2-keep-1", 10));
    session.add_object(obj("b2-keep-2", 20));
    assert_eq!(session.list_objects().len(), 2);

    session.select_bucket("first-bucket".into());
    assert!(session.list_objects().is_empty());
    session.begin_object_sync();
    session.select_bucket("second-bucket".into());
    assert_eq!(
        session.apply_object_page(vec![obj("stale-from-old-bucket", 99)]),
        2
    );
    assert_eq!(session.finish_object_sync(true, false), 2);
    assert!(session
        .list_objects()
        .iter()
        .all(|o| o.key != "stale-from-old-bucket"));
    assert_eq!(session.list_objects().len(), 2);
}

#[test]
fn test_fetch_gateway_metadata_and_stream_source() {
    let list_b_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>remote-b</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
    let srv = TestS3Server::from_queued_tuples(vec![(200, vec![], list_b_xml.as_bytes().to_vec())]);
    let ep = srv.endpoint();
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: ep.clone(),
        tenant: String::new(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        bucket: "test-bucket".into(),
        passphrase: String::new(),
    });

    let meta = session.fetch_gateway_metadata().unwrap();
    assert_eq!(meta.buckets, vec!["remote-b".to_string()]);
    assert!(meta.objects.is_empty());
    assert!(!meta.objects_listed); // metadata alone must never trigger pruning

    let src = session.object_stream_source();
    assert_eq!(src.endpoint, ep);
    assert_eq!(src.bucket, "test-bucket");

    // Unconfigured session returns Err("Not connected to an s3nomi gateway").
    let unconfigured = S3nomiSession::new(ConnectionConfig::default_config());
    assert_eq!(
        unconfigured.fetch_gateway_metadata().unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
}

#[test]
fn test_list_objects_and_sync_preserve_spooled_state_for_head_polling() {
    let list_buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
    let list_xml = r#"<ListBucketResult><Contents><Key>still_spooled.dat</Key><Size>128</Size><ETag>"e-spool"</ETag></Contents><Contents><Key>already_committed.dat</Key><Size>256</Size><ETag>"e-comm"</ETag></Contents><Contents><Key>remote_discovered.dat</Key><Size>512</Size><ETag>"e-rem"</ETag></Contents></ListBucketResult>"#;

    let srv = TestS3Server::from_queued_tuples(vec![
        // 0. Pre-overwrite HEAD probe for still_spooled.dat (cold catalog -> 404 NotFound)
        (404, vec![], vec![]),
        // 1. PUT sync without x-amz-meta-datamap header -> must record "spooled", not fake URI
        (200, vec![("etag", "\"etag-no-dm\"")], vec![]),
        // 2. sync_from_gateway: list_buckets
        (200, vec![], list_buckets_xml.as_bytes().to_vec()),
        // 3. sync_from_gateway: list_objects_paged
        (200, vec![], list_xml.as_bytes().to_vec()),
        // 3b. Vault epoch check on update_pending_datamaps (local_clock == 0 -> 404 valid)
        (404, vec![], vec![]),
        // 3c. Manifest request (404 -> falls back to HEAD)
        (404, vec![], vec![]),
        // 4. Subsequent update_pending_datamaps: HEAD for still_spooled.dat -> committed with autonomi://
        (
            200,
            vec![
                ("etag", "\"e-spool\""),
                (
                    "x-amz-meta-datamap",
                    "autonomi://{\"chunks\":[\"9f8e7d6c5b4a\"]}",
                ),
                ("x-amz-meta-batch-offset", "64"),
                ("x-amz-meta-file-length", "128"),
            ],
            vec![],
        ),
        // 5. Subsequent update_pending_datamaps: HEAD for remote_discovered.dat -> committed with autonomi://
        (
            200,
            vec![
                ("etag", "\"e-rem\""),
                (
                    "x-amz-meta-datamap",
                    "autonomi://{\"chunks\":[\"1a2b3c4d5e6f\"]}",
                ),
                ("x-amz-meta-batch-offset", "128"),
                ("x-amz-meta-file-length", "512"),
            ],
            vec![],
        ),
    ]);

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "test-tenant".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        bucket: "test-bucket".into(),
        passphrase: String::new(),
    });

    // 1. Sync upload when gateway omits x-amz-meta-datamap must stay "spooled"
    let uploaded = session
        .upload_object_sync("still_spooled.dat".into(), b"payload".to_vec())
        .unwrap();
    assert_eq!(uploaded.data_map, "spooled");

    // Pre-populate an object committed with a genuine "autonomi://" coordinate
    session.add_object(ObjectMetadata {
        key: "already_committed.dat".into(),
        size_bytes: 256,
        last_modified_epoch_ms: 1000,
        data_map: "autonomi://{\"chunks\":[\"already_committed_hex\"]}".into(),
        batch_offset: 32,
        file_length: 256,
        is_standalone: false,
        s3n_bind: None,
    });

    // 2. sync_from_gateway runs ListObjectsV2; must NOT overwrite "spooled" or committed "autonomi://..." with fake URIs
    let total = session.sync_from_gateway().unwrap();
    assert_eq!(total, 3);

    let objs = session.list_objects();
    let spooled_obj = objs.iter().find(|o| o.key == "still_spooled.dat").unwrap();
    let comm_obj = objs
        .iter()
        .find(|o| o.key == "already_committed.dat")
        .unwrap();
    let rem_obj = objs
        .iter()
        .find(|o| o.key == "remote_discovered.dat")
        .unwrap();
    assert_eq!(spooled_obj.data_map, "spooled");
    assert_eq!(
        comm_obj.data_map,
        "autonomi://{\"chunks\":[\"already_committed_hex\"]}"
    );
    assert_eq!(rem_obj.data_map, "spooled");

    // 3. Streamed page sync (apply_object_page) with empty/spooled data_map also preserves state
    session.begin_object_sync();
    session.apply_object_page(vec![
        ObjectMetadata {
            key: "still_spooled.dat".into(),
            size_bytes: 128,
            last_modified_epoch_ms: 2000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 128,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "already_committed.dat".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 2000,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 256,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "remote_discovered.dat".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 2000,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 512,
            is_standalone: false,
            s3n_bind: None,
        },
    ]);
    session.finish_object_sync(true, false);

    // 4. Subsequent HEAD polling resolves both pending objects (and skips already_committed.dat)
    let updated_count = session.update_pending_datamaps().unwrap();
    assert_eq!(updated_count, 2);

    let objs_after = session.list_objects();
    let spooled_after = objs_after
        .iter()
        .find(|o| o.key == "still_spooled.dat")
        .unwrap();
    let comm_after = objs_after
        .iter()
        .find(|o| o.key == "already_committed.dat")
        .unwrap();
    let rem_after = objs_after
        .iter()
        .find(|o| o.key == "remote_discovered.dat")
        .unwrap();
    assert_eq!(
        comm_after.data_map,
        "autonomi://{\"chunks\":[\"already_committed_hex\"]}"
    );
    let mut resolved = vec![
        (spooled_after.data_map.as_str(), spooled_after.batch_offset),
        (rem_after.data_map.as_str(), rem_after.batch_offset),
    ];
    resolved.sort_unstable();
    assert_eq!(
        resolved,
        vec![
            ("autonomi://{\"chunks\":[\"1a2b3c4d5e6f\"]}", 128),
            ("autonomi://{\"chunks\":[\"9f8e7d6c5b4a\"]}", 64),
        ]
    );
}

#[test]
fn test_bucket_manifest_polling_and_folder_markers_and_head_fallback() {
    assert_eq!(S3nomiSession::normalize_manifest_datamap(""), "spooled");
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("spooled"),
        "spooled"
    );
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("autonomi://"),
        "spooled"
    );
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("{\"chunks\":[\"c1\"]}"),
        "autonomi://{\"chunks\":[\"c1\"]}"
    );
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("autonomi://{\"chunks\":[\"c1\"]}"),
        "autonomi://{\"chunks\":[\"c1\"]}"
    );
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("enc:deadbeef"),
        "spooled"
    );
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("raw:cafebabe"),
        "spooled"
    );
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("autonomi://datamap/legacy"),
        "spooled"
    );
    assert_eq!(
        S3nomiSession::normalize_manifest_datamap("autonomi://folder-marker/legacy"),
        "spooled"
    );
    assert!(S3nomiSession::is_committed_datamap(
        "autonomi://{\"chunks\":[\"c1\"]}"
    ));
    assert!(!S3nomiSession::is_committed_datamap(""));
    assert!(!S3nomiSession::is_committed_datamap("spooled"));
    assert!(!S3nomiSession::is_committed_datamap("autonomi://"));
    assert!(!S3nomiSession::is_committed_datamap("enc:deadbeef"));
    assert!(!S3nomiSession::is_committed_datamap("raw:cafebabe"));
    assert!(!S3nomiSession::is_committed_datamap(
        "autonomi://datamap/legacy"
    ));
    assert!(!S3nomiSession::is_committed_datamap(
        "autonomi://folder-marker/legacy"
    ));

    let manifest_json = r#"[
        {
            "key": "folder-a/",
            "size": 0,
            "etag": "\"e-folder\"",
            "datamap": "{\"chunks\":[]}",
            "datamap_json": {"chunks":[]},
            "batch_offset": 0,
            "file_length": 0,
            "created_at": "2026-10-12 00:00:00"
        },
        {
            "key": "folder-a/doc1.bin",
            "size": 512,
            "etag": "\"e-doc1\"",
            "datamap": "{\"chunks\":[{\"hash\":\"h1\"}]}",
            "datamap_json": {"chunks":[{"hash":"h1"}]},
            "batch_offset": 64,
            "file_length": 512,
            "created_at": "2026-10-12 00:00:00"
        },
        {
            "key": "folder-a/doc2.bin",
            "size": 1024,
            "etag": "\"e-doc2\"",
            "datamap": "",
            "datamap_json": null,
            "batch_offset": 0,
            "file_length": 1024,
            "created_at": "2026-10-12 00:00:00"
        }
    ]"#;

    let store = MockS3Store {
        manifest_behavior: ManifestBehavior::CustomJson(manifest_json.to_string()),
        ..MockS3Store::default()
    };
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-manifest".into(),
        bucket: "manifest-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });

    // 1. create_folder and upload_object record "spooled" (never synthetic autonomi://folder-marker/...)
    assert!(session.create_folder("folder-a".into()).unwrap());
    let folder_obj = session
        .list_objects()
        .into_iter()
        .find(|o| o.key == "folder-a/")
        .unwrap();
    assert_eq!(folder_obj.data_map, "spooled");

    let doc1 = session
        .upload_object("folder-a/doc1.bin".into(), b"payload 1".to_vec())
        .unwrap();
    assert_eq!(doc1.data_map, "spooled");
    let doc2 = session
        .upload_object("folder-a/doc2.bin".into(), b"payload 2".to_vec())
        .unwrap();
    assert_eq!(doc2.data_map, "spooled");

    let _ = srv.take_requests();

    // 2. update_pending_datamaps checks vault epoch + issues a single GET /_s3nomi/manifest/{bucket} request and 0 HEAD calls
    let updated = session.update_pending_datamaps().unwrap();
    assert_eq!(updated, 2);

    let logged = srv.recorded_requests();
    assert_eq!(logged.len(), 2);
    assert!(logged[0]
        .request_line()
        .starts_with("GET /manifest-bucket/.s3nomi-vault-epoch.v3 HTTP"));
    assert!(logged[1]
        .request_line()
        .starts_with("GET /_s3nomi/manifest/manifest-bucket?versions=true HTTP"));
    assert!(!logged.iter().any(|r| r.method == "HEAD"));

    let objs = session.list_objects();
    let folder_after = objs.iter().find(|o| o.key == "folder-a/").unwrap();
    let doc1_after = objs.iter().find(|o| o.key == "folder-a/doc1.bin").unwrap();
    let doc2_after = objs.iter().find(|o| o.key == "folder-a/doc2.bin").unwrap();
    assert_eq!(folder_after.data_map, "autonomi://{\"chunks\":[]}");
    assert_eq!(
        doc1_after.data_map,
        "autonomi://{\"chunks\":[{\"hash\":\"h1\"}]}"
    );
    assert_eq!(doc1_after.batch_offset, 64);
    assert_eq!(doc1_after.file_length, 512);
    assert_eq!(doc2_after.data_map, "spooled");
}

#[test]
fn test_legacy_datamap_prefixes_are_rejected_and_polled_until_real_autonomi_uri() {
    let manifest_legacy = br#"[
            {"key":"item_enc.bin","size":64,"etag":"\"e1\"","datamap":"enc:deadbeef","batch_offset":0,"file_length":64},
            {"key":"item_raw.bin","size":64,"etag":"\"e2\"","datamap":"raw:cafebabe","batch_offset":0,"file_length":64},
            {"key":"item_dm.bin","size":64,"etag":"\"e3\"","datamap":"autonomi://datamap/legacy","batch_offset":0,"file_length":64},
            {"key":"item_fm.bin","size":64,"etag":"\"e4\"","datamap":"autonomi://folder-marker/legacy","batch_offset":0,"file_length":64}
        ]"#;
    let manifest_committed = br#"[
            {"key":"item_enc.bin","size":64,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c1\"]}","batch_offset":16,"file_length":64},
            {"key":"item_raw.bin","size":64,"etag":"\"e2\"","datamap":"autonomi://{\"chunks\":[\"c2\"]}","batch_offset":32,"file_length":64},
            {"key":"item_dm.bin","size":64,"etag":"\"e3\"","datamap":"{\"chunks\":[\"c3\"]}","batch_offset":48,"file_length":64},
            {"key":"item_fm.bin","size":64,"etag":"\"e4\"","datamap":"{\"chunks\":[]}","batch_offset":0,"file_length":0}
        ]"#;

    let srv = TestS3Server::from_queued_tuples(vec![
        // 0. Pre-overwrite HEAD probe for item_enc.bin
        (404, vec![], vec![]),
        // 1. PUT returning legacy enc: header -> downgraded to "spooled"
        (
            200,
            vec![("etag", "\"e1\""), ("x-amz-meta-datamap", "enc:deadbeef")],
            vec![],
        ),
        // 1b. Pre-overwrite HEAD probe for item_raw.bin
        (404, vec![], vec![]),
        // 2. PUT returning legacy raw: header -> downgraded to "spooled"
        (
            200,
            vec![("etag", "\"e2\""), ("x-amz-meta-datamap", "raw:cafebabe")],
            vec![],
        ),
        // 2b. Pre-overwrite HEAD probe for item_dm.bin
        (404, vec![], vec![]),
        // 3. PUT returning legacy autonomi://datamap/ header -> downgraded to "spooled"
        (
            200,
            vec![
                ("etag", "\"e3\""),
                ("x-amz-meta-datamap", "autonomi://datamap/legacy"),
            ],
            vec![],
        ),
        // 3b. Pre-overwrite HEAD probe for item_fm.bin
        (404, vec![], vec![]),
        // 4. PUT returning legacy autonomi://folder-marker/ header -> downgraded to "spooled"
        (
            200,
            vec![
                ("etag", "\"e4\""),
                ("x-amz-meta-datamap", "autonomi://folder-marker/legacy"),
            ],
            vec![],
        ),
        // 4b. Vault epoch check on first manifest poll (local_clock == 0 -> 404 valid)
        (404, vec![], vec![]),
        // 5. First manifest poll returns legacy prefixes -> 0 updates applied
        (
            200,
            vec![("content-type", "application/json")],
            manifest_legacy.to_vec(),
        ),
        // 5b. Vault epoch check on second manifest poll (local_clock == 0 -> 404 valid)
        (404, vec![], vec![]),
        // 6. Second manifest poll returns real DataMap JSON -> all 4 objects transition to autonomi://
        (
            200,
            vec![("content-type", "application/json")],
            manifest_committed.to_vec(),
        ),
    ]);

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "legacy-tenant".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        bucket: "legacy-test-bucket".into(),
        passphrase: String::new(),
    });

    for key in ["item_enc.bin", "item_raw.bin", "item_dm.bin", "item_fm.bin"] {
        let meta = session
            .upload_object_sync(key.into(), b"payload".to_vec())
            .unwrap();
        assert_eq!(
            meta.data_map, "spooled",
            "Legacy datamap header for {key} must be normalized to spooled"
        );
    }

    // First poll: manifest contains legacy prefixes -> none considered committed
    assert_eq!(session.update_pending_datamaps().unwrap(), 0);
    for obj in session.list_objects() {
        assert_eq!(obj.data_map, "spooled");
    }

    // Second poll: manifest contains real DataMap JSON -> all 4 transition to autonomi://
    assert_eq!(session.update_pending_datamaps().unwrap(), 4);
    for obj in session.list_objects() {
        assert!(obj.data_map.starts_with("autonomi://{\"chunks\":"));
    }
}

#[test]
fn test_fetch_gateway_metadata_avoids_full_bucket_listing_and_streams_pages_once() {
    let srv = TestS3Server::with_hook(|req, _store| {
        if req.method == "GET" && req.path == "/" {
            HookAction::Respond(MockHttpResponse::status(200).with_xml(
                "<ListAllMyBucketsResult><Buckets><Bucket><Name>paged-bucket</Name></Bucket><Bucket><Name>second-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>",
            ))
        } else if req.method == "GET" && req.path == "/metrics" {
            let metrics = "\
s3nomi_spool_used_bytes 2048\n\
s3nomi_spool_max_bytes 1048576\n\
s3nomi_pending_uploads 2\n\
s3nomi_tenant_used_bytes{tenant_id=\"t-paged\"} 4096\n\
s3nomi_tenant_quota_bytes{tenant_id=\"t-paged\"} 10737418240\n\
s3nomi_tenant_monthly_used_bytes{tenant_id=\"t-paged\"} 2048\n\
s3nomi_tenant_monthly_quota_bytes{tenant_id=\"t-paged\"} 5368709120\n";
            HookAction::Respond(MockHttpResponse::status(200).with_text(metrics))
        } else if req.method == "GET"
            && req.target == "/paged-bucket?continuation-token=tok-page-2&list-type=2"
        {
            HookAction::Respond(MockHttpResponse::status(200).with_xml(
                "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>page2_obj.bin</Key><Size>2048</Size><ETag>\"e2\"</ETag></Contents></ListBucketResult>",
            ))
        } else if req.method == "GET" && req.target == "/paged-bucket?list-type=2" {
            HookAction::Respond(MockHttpResponse::status(200).with_xml(
                "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-page-2</NextContinuationToken><Contents><Key>pending_obj.bin</Key><Size>1024</Size><ETag>\"e1\"</ETag></Contents><Contents><Key>page1_obj.bin</Key><Size>1024</Size><ETag>\"e1b\"</ETag></Contents></ListBucketResult>",
            ))
        } else if req.method == "GET" && req.path == "/_s3nomi/manifest/paged-bucket" {
            let manifest = r#"[
                {"key":"pending_obj.bin","size":1024,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c-pend\"]}","batch_offset":16,"file_length":1024},
                {"key":"page1_obj.bin","size":1024,"etag":"\"e1b\"","datamap":"{\"chunks\":[\"c-p1\"]}","batch_offset":32,"file_length":1024},
                {"key":"page2_obj.bin","size":2048,"etag":"\"e2\"","datamap":"{\"chunks\":[\"c-p2\"]}","batch_offset":64,"file_length":2048}
            ]"#;
            HookAction::Respond(MockHttpResponse::status(200).with_json(manifest))
        } else {
            HookAction::Respond(MockHttpResponse::status(404))
        }
    });

    let endpoint = srv.endpoint();
    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: endpoint.clone(),
        tenant: "t-paged".into(),
        bucket: "paged-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });

    session.add_object(ObjectMetadata {
        key: "pending_obj.bin".into(),
        size_bytes: 1024,
        last_modified_epoch_ms: 10,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 1024,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "stale_removed.bin".into(),
        size_bytes: 512,
        last_modified_epoch_ms: 5,
        data_map: "autonomi://{\"chunks\":[\"old\"]}".into(),
        batch_offset: 0,
        file_length: 512,
        is_standalone: false,
        s3n_bind: None,
    });

    // 1. fetch_gateway_metadata must ONLY request ListBuckets (GET /) and GET /metrics
    let meta = session.fetch_gateway_metadata().unwrap();
    assert_eq!(
        meta.buckets,
        vec!["paged-bucket".to_string(), "second-bucket".to_string()]
    );
    assert!(meta.objects.is_empty());
    assert!(!meta.objects_listed);
    assert!(meta.datamap_updates.is_empty());
    assert_eq!(meta.tenant_used_bytes, Some(4096));
    assert_eq!(meta.tenant_quota_bytes, Some(10_737_418_240));
    assert_eq!(meta.pending_uploads, Some(2));

    let meta_reqs: Vec<String> = srv
        .take_requests()
        .into_iter()
        .map(|r| r.request_line())
        .collect();
    assert_eq!(
        meta_reqs.len(),
        2,
        "expected only GET / and GET /metrics, got: {meta_reqs:?}"
    );
    assert!(meta_reqs.iter().any(|r| r.starts_with("GET / HTTP")));
    assert!(meta_reqs.iter().any(|r| r.starts_with("GET /metrics ")));
    assert!(!meta_reqs.iter().any(|r| r.contains("list-type=2")));
    assert!(!meta_reqs.iter().any(|r| r.contains("/_s3nomi/manifest/")));
    assert!(!meta_reqs.iter().any(|r| r.starts_with("HEAD ")));

    // 2. Apply metadata snapshot and stream pages via for_each_gateway_object_page
    session.apply_gateway_snapshot(meta);
    session.begin_object_sync();
    let mut streamed_pages = 0usize;
    for_each_gateway_object_page(&session.object_stream_source(), |page| {
        streamed_pages += 1;
        session.apply_object_page(page);
        Ok(())
    })
    .unwrap();
    assert_eq!(session.finish_object_sync(true, false), 3);
    assert_eq!(streamed_pages, 2);

    let stream_reqs: Vec<String> = srv
        .take_requests()
        .into_iter()
        .map(|r| r.request_line())
        .collect();
    assert_eq!(
        stream_reqs.len(),
        2,
        "bucket must be paginated once across 2 pages, got: {stream_reqs:?}"
    );
    assert!(stream_reqs[0].starts_with("GET /paged-bucket?list-type=2 "));
    assert!(
        stream_reqs[1].starts_with("GET /paged-bucket?continuation-token=tok-page-2&list-type=2 ")
    );

    // 3. Resolve pending datamaps once after streaming completes
    let updates = session.fetch_pending_datamaps().unwrap();
    assert_eq!(updates.len(), 3);
    assert_eq!(session.apply_datamap_updates(updates), 3);

    let manifest_reqs: Vec<String> = srv
        .take_requests()
        .into_iter()
        .map(|r| r.request_line())
        .collect();
    assert_eq!(manifest_reqs.len(), 2);
    assert!(manifest_reqs[0].starts_with("GET /paged-bucket/.s3nomi-vault-epoch.v3 "));
    assert!(manifest_reqs[1].starts_with("GET /_s3nomi/manifest/paged-bucket?versions=true "));

    let final_objs = session.list_objects();
    assert_eq!(final_objs.len(), 3);
    assert!(final_objs
        .iter()
        .all(|o| o.data_map.starts_with("autonomi://")));
    assert!(!final_objs.iter().any(|o| o.key == "stale_removed.bin"));
    let final_quota = session.get_quota_info();
    assert_eq!(
        final_quota.used_bytes, 4096,
        "pruning pre-metrics stale_removed.bin must not double-subtract from server tenant_used_bytes"
    );
    assert_eq!(
        final_quota.monthly_used_bytes, 2048,
        "pruning pre-metrics stale_removed.bin must not double-subtract from server monthly_used_bytes"
    );
    assert_eq!(
        final_quota.pending_uploads, 1,
        "resolving ListObjectsV2-discovered committed objects must not underflow pending_uploads to 0"
    );

    // 4. Verify for_each_gateway_object_page validation & empty-bucket branches
    assert_eq!(
        for_each_gateway_object_page(
            &GatewayListSource::new(String::new(), String::new(), String::new(), "b".into()),
            |_| Ok(())
        )
        .unwrap_err(),
        "Not connected to an s3nomi gateway"
    );
    assert!(for_each_gateway_object_page(
        &GatewayListSource::new(
            "http://remote.insecure.example.com:8080".into(),
            "ak".into(),
            "sk".into(),
            "b".into()
        ),
        |_| Ok(())
    )
    .unwrap_err()
    .contains("not secure"));
    assert!(for_each_gateway_object_page(
        &GatewayListSource::new(endpoint, "ak".into(), "sk".into(), "   ".into()),
        |_| panic!("empty bucket must not emit pages")
    )
    .is_ok());
    assert!(srv.recorded_requests().is_empty());
}

#[test]
fn test_finish_object_sync_preserves_concurrent_uploads_and_adjusts_quota_on_prune() {
    let srv = TestS3Server::start_permissive();

    let session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "sync-tenant".into(),
        bucket: "sync-bucket".into(),
        access_key: "AK_SYNC".into(),
        secret_key: "SK_SYNC".into(),
        passphrase: String::new(),
    });

    // 1. Verify apply_gateway_snapshot with objects_listed: true adjusts quota when pruning stale objects
    session.apply_gateway_snapshot(GatewaySnapshot {
        tenant_used_bytes: Some(1_000),
        tenant_monthly_used_bytes: Some(1_000),
        tenant_quota_bytes: Some(10_000),
        tenant_monthly_quota_bytes: Some(10_000),
        ..GatewaySnapshot::default()
    });
    session.add_object(ObjectMetadata {
        key: "kept_snap.bin".into(),
        size_bytes: 400,
        last_modified_epoch_ms: 1000,
        data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
        batch_offset: 0,
        file_length: 400,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "pruned_snap.bin".into(),
        size_bytes: 250,
        last_modified_epoch_ms: 1000,
        data_map: "autonomi://{\"chunks\":[\"p1\"]}".into(),
        batch_offset: 0,
        file_length: 250,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().used_bytes, 1_650);
    assert_eq!(session.get_quota_info().monthly_used_bytes, 1_650);

    session.apply_gateway_snapshot(GatewaySnapshot {
        objects: vec![ObjectMetadata {
            key: "kept_snap.bin".into(),
            size_bytes: 400,
            last_modified_epoch_ms: 1001,
            data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
            batch_offset: 0,
            file_length: 400,
            is_standalone: false,
            s3n_bind: None,
        }],
        objects_listed: true,
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().used_bytes, 1_400);
    assert_eq!(session.get_quota_info().monthly_used_bytes, 1_650);

    // 2. Add a stale local object before starting a streamed sync, then complete
    //    upload_object, add_object, and create_folder while the sync is in flight.
    session.add_object(ObjectMetadata {
        key: "stale_before_sync.bin".into(),
        size_bytes: 300,
        last_modified_epoch_ms: 1002,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 300,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().used_bytes, 1_700);
    assert_eq!(session.get_quota_info().monthly_used_bytes, 1_950);

    session.begin_object_sync();
    session.apply_object_page(vec![ObjectMetadata {
        key: "kept_snap.bin".into(),
        size_bytes: 400,
        last_modified_epoch_ms: 1003,
        data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
        batch_offset: 0,
        file_length: 400,
        is_standalone: false,
        s3n_bind: None,
    }]);

    // Concurrent single-file upload during active stream
    let uploaded = session
        .upload_object(
            "/concurrent_single.bin".into(),
            b"concurrent payload".to_vec(),
        )
        .unwrap();
    assert_eq!(uploaded.key, "concurrent_single.bin");

    // Concurrent folder-worker object insertion during active stream
    session.add_object(ObjectMetadata {
        key: "/concurrent_folder/worker_part.bin".into(),
        size_bytes: 500,
        last_modified_epoch_ms: 1004,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 500,
        is_standalone: false,
        s3n_bind: None,
    });

    // Concurrent folder creation during active stream
    assert!(session
        .create_folder("concurrent_created_dir".into())
        .unwrap());

    // Apply a second remote page and complete the streamed sync
    session.apply_object_page(vec![ObjectMetadata {
        key: "page2_remote.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 1005,
        data_map: "autonomi://{\"chunks\":[\"p2\"]}".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    }]);

    let final_len = session.finish_object_sync(true, false);
    assert_eq!(final_len, 5);

    let mut keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "concurrent_created_dir/".to_string(),
            "concurrent_folder/worker_part.bin".to_string(),
            "concurrent_single.bin".to_string(),
            "kept_snap.bin".to_string(),
            "page2_remote.bin".to_string(),
        ]
    );
    assert!(!keys.contains(&"stale_before_sync.bin".to_string()));

    // Quota `used_bytes` reflects the 300-byte reduction from pruning stale_before_sync.bin,
    // while cumulative `monthly_used_bytes` retains all prior ingress without subtracting pruned bytes.
    let expected_used = 1_400 + uploaded.size_bytes + 500;
    assert_eq!(session.get_quota_info().used_bytes, expected_used);
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        1_950 + uploaded.size_bytes + 500
    );
}

#[test]
fn test_overwriting_committed_object_with_spooled_upload_ignores_stale_manifest_datamap() {
    use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};
    use std::sync::Arc;

    let manifest_phase = Arc::new(AtomicU8::new(1));
    let phase_clone = Arc::clone(&manifest_phase);

    let srv = TestS3Server::with_hook(move |req, _store| {
        if req.method == "PUT" && req.path.starts_with("/overwrite-bucket/") {
            HookAction::Respond(
                MockHttpResponse::status(200).with_header("etag", "\"e-v2-spooled\""),
            )
        } else if req.method == "GET"
            && req.target == "/_s3nomi/manifest/overwrite-bucket?versions=true"
        {
            let phase = phase_clone.load(AtomicOrdering::SeqCst);
            let manifest = match phase {
                1 => {
                    r#"[
                        {
                            "key": "report.bin",
                            "version_id": "v1",
                            "is_latest": false,
                            "size": 60,
                            "etag": "\"e-v1\"",
                            "datamap": "{\"chunks\":[\"v1-old-chunk\"]}",
                            "batch_offset": 16,
                            "file_length": 60,
                            "created_at": "2026-11-11 00:00:00"
                        },
                        {
                            "key": "folder_item.bin",
                            "size": 100,
                            "etag": "\"e-folder-v1\"",
                            "datamap": "{\"chunks\":[\"folder-v1-old\"]}",
                            "batch_offset": 32,
                            "file_length": 100,
                            "created_at": "2026-11-11 00:00:00"
                        }
                    ]"#
                }
                _ => {
                    r#"[
                        {
                            "key": "report.bin",
                            "version_id": "v2",
                            "is_latest": true,
                            "size": 78,
                            "etag": "\"e-v2\"",
                            "datamap": "{\"chunks\":[\"v2-new-chunk\"]}",
                            "batch_offset": 128,
                            "file_length": 78,
                            "created_at": "2026-11-11 00:01:00"
                        },
                        {
                            "key": "report.bin",
                            "version_id": "v1",
                            "is_latest": false,
                            "size": 60,
                            "etag": "\"e-v1\"",
                            "datamap": "{\"chunks\":[\"v1-old-chunk\"]}",
                            "batch_offset": 16,
                            "file_length": 60,
                            "created_at": "2026-11-11 00:00:00"
                        },
                        {
                            "key": "folder_item.bin",
                            "version_id": "fv2",
                            "is_latest": true,
                            "size": 240,
                            "etag": "\"e-folder-v2\"",
                            "datamap": "{\"chunks\":[\"folder-v2-new\"]}",
                            "batch_offset": 256,
                            "file_length": 240,
                            "created_at": "2026-11-11 00:01:00"
                        }
                    ]"#
                }
            };
            HookAction::Respond(MockHttpResponse::status(200).with_json(manifest))
        } else {
            HookAction::Respond(MockHttpResponse::status(404))
        }
    });

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-overwrite".into(),
        bucket: "overwrite-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });

    // Seed initial committed objects (v1)
    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(0),
        ..GatewaySnapshot::default()
    });
    session.add_object(ObjectMetadata {
        key: "report.bin".into(),
        size_bytes: 60,
        last_modified_epoch_ms: 1_000,
        data_map: "autonomi://{\"chunks\":[\"v1-old-chunk\"]}".into(),
        batch_offset: 16,
        file_length: 60,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "folder_item.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 1_000,
        data_map: "autonomi://{\"chunks\":[\"folder-v1-old\"]}".into(),
        batch_offset: 32,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 0);

    // Overwrite report.bin via upload_object (30-byte plaintext -> 78-byte v3 encrypted envelope)
    let v2_plain = b"012345678901234567890123456789".to_vec();
    let v2_obj = session
        .upload_object("report.bin".into(), v2_plain)
        .unwrap();
    assert_eq!(v2_obj.size_bytes, 78);
    assert_eq!(v2_obj.data_map, "spooled");
    assert_eq!(v2_obj.batch_offset, 0);
    assert_eq!(v2_obj.file_length, 78);

    // Overwrite folder_item.bin via add_object (as folder worker isolate does)
    session.add_object(ObjectMetadata {
        key: "folder_item.bin".into(),
        size_bytes: 240,
        last_modified_epoch_ms: 2_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 240,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Phase 1 poll: manifest still returns old v1 committed records; neither spooled object
    // may be overwritten with the stale v1 datamap/offset/length.
    assert_eq!(session.update_pending_datamaps().unwrap(), 0);
    let objs_phase1 = session.list_objects();
    let rep_p1 = objs_phase1.iter().find(|o| o.key == "report.bin").unwrap();
    let fld_p1 = objs_phase1
        .iter()
        .find(|o| o.key == "folder_item.bin")
        .unwrap();
    assert_eq!(rep_p1.data_map, "spooled");
    assert_eq!(rep_p1.size_bytes, 78);
    assert_eq!(rep_p1.batch_offset, 0);
    assert_eq!(fld_p1.data_map, "spooled");
    assert_eq!(fld_p1.size_bytes, 240);
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Also verify apply_datamap_updates rejects an in-flight stale update captured before overwrite
    let stale_applied = session.apply_datamap_updates(vec![ObjectMetadata {
        key: "report.bin".into(),
        size_bytes: 60,
        last_modified_epoch_ms: 1_000,
        data_map: "autonomi://{\"chunks\":[\"v1-old-chunk\"]}".into(),
        batch_offset: 16,
        file_length: 60,
        is_standalone: false,
        s3n_bind: None,
    }]);
    assert_eq!(stale_applied, 0);

    // Phase 2 poll: s3nomi commits v2 to Autonomi (with v1 still in version history as is_latest: false).
    manifest_phase.store(2, AtomicOrdering::SeqCst);
    assert_eq!(session.update_pending_datamaps().unwrap(), 2);

    let objs_phase2 = session.list_objects();
    let rep_p2 = objs_phase2.iter().find(|o| o.key == "report.bin").unwrap();
    let fld_p2 = objs_phase2
        .iter()
        .find(|o| o.key == "folder_item.bin")
        .unwrap();
    assert_eq!(
        rep_p2.data_map,
        "autonomi://{\"chunks\":[\"v2-new-chunk\"]}"
    );
    assert_eq!(rep_p2.batch_offset, 128);
    assert_eq!(rep_p2.file_length, 78);
    assert_eq!(
        fld_p2.data_map,
        "autonomi://{\"chunks\":[\"folder-v2-new\"]}"
    );
    assert_eq!(fld_p2.batch_offset, 256);
    assert_eq!(fld_p2.file_length, 240);
    assert_eq!(session.get_quota_info().pending_uploads, 0);
}

#[test]
fn test_pending_uploads_accounting_across_overwrites_folders_batch_deletes_and_restricted_metrics()
{
    let store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        sync_datamap_uri: "autonomi://{\"chunks\":[\"sync_commit_7_3\"]}".to_string(),
        ..MockS3Store::default()
    };
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-pending-7-3".into(),
        bucket: "bucket-main".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: String::new(),
    });

    // Phase 1: Restricted /metrics mode (`pending_uploads == None`) derives pending count
    // dynamically across all local state transitions and buckets.
    assert_eq!(session.get_quota_info().pending_uploads, 0);

    assert!(session.create_folder("docs/".into()).unwrap());
    assert_eq!(session.get_quota_info().pending_uploads, 1);

    session.add_object(ObjectMetadata {
        key: "docs/a.bin".into(),
        size_bytes: 120,
        last_modified_epoch_ms: 1_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 120,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Phase 2: /metrics becomes available and reports authoritative baseline (2 pending).
    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["bucket-main".into()],
        pending_uploads: Some(2),
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Fast-mode upload of `fast.bin` increments pending_uploads to 3.
    let fast_meta = session
        .upload_object("fast.bin".into(), vec![1, 2, 3, 4])
        .unwrap();
    assert_eq!(fast_meta.data_map, "spooled");
    assert_eq!(session.get_quota_info().pending_uploads, 3);

    // Overwriting existing spooled `fast.bin` via Sync Mode (`upload_object_sync`)
    // commits immediately (`autonomi://...`) and MUST decrement pending_uploads back to 2.
    let sync_meta = session
        .upload_object_sync("fast.bin".into(), vec![5, 6, 7, 8, 9])
        .unwrap();
    assert!(sync_meta.data_map.starts_with("autonomi://"));
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Overwriting committed `fast.bin` with a spooled `add_object` increments pending_uploads to 3;
    // overwriting spooled with spooled leaves it at 3; overwriting spooled with committed decrements to 2.
    session.add_object(ObjectMetadata {
        key: "fast.bin".into(),
        size_bytes: 200,
        last_modified_epoch_ms: 2_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 200,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 3);

    session.add_object(ObjectMetadata {
        key: "fast.bin".into(),
        size_bytes: 250,
        last_modified_epoch_ms: 2_500,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 250,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 3);

    session.add_object(ObjectMetadata {
        key: "fast.bin".into(),
        size_bytes: 250,
        last_modified_epoch_ms: 3_000,
        data_map: "autonomi://{\"chunks\":[\"manual_commit\"]}".into(),
        batch_offset: 0,
        file_length: 250,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Add batch spooled objects and verify `remove_local_objects` decrements pending_uploads.
    session.add_object(ObjectMetadata {
        key: "batch_1.bin".into(),
        size_bytes: 64,
        last_modified_epoch_ms: 3_100,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 64,
        is_standalone: false,
        s3n_bind: None,
    });
    session.add_object(ObjectMetadata {
        key: "batch_2.bin".into(),
        size_bytes: 64,
        last_modified_epoch_ms: 3_200,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 64,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 4);

    assert_eq!(
        session.remove_local_objects(vec![
            "batch_1.bin".into(),
            "batch_2.bin".into(),
            "fast.bin".into(), // committed object: removing it must not decrement pending_uploads
        ]),
        3
    );
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // `remove_local_folder` removes `docs/` and `docs/a.bin` (both spooled), decrementing 2 -> 0.
    assert_eq!(session.remove_local_folder("docs/".into()), 2);
    assert_eq!(session.get_quota_info().pending_uploads, 0);

    // `finish_object_sync(true, false)` pruning stale spooled objects must decrement pending_uploads.
    session.add_object(ObjectMetadata {
        key: "stale_spooled.bin".into(),
        size_bytes: 512,
        last_modified_epoch_ms: 4_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 512,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 1);
    session.begin_object_sync();
    // Remote listing returns 0 objects, so `stale_spooled.bin` is pruned on finish.
    assert_eq!(session.finish_object_sync(true, false), 0);
    assert_eq!(session.get_quota_info().pending_uploads, 0);

    // `delete_bucket` on a bucket containing uncommitted objects must decrement pending_uploads
    assert!(session.add_bucket("bucket-temp".into()).unwrap());
    assert_eq!(session.current_bucket(), "bucket-temp");
    session.add_object(ObjectMetadata {
        key: "temp_1.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 5_000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    });
    assert!(session.create_folder("temp_dir/".into()).unwrap());
    assert_eq!(session.get_quota_info().pending_uploads, 2);

    // Clear remote objects in `srv` so `delete_bucket("bucket-temp")` sees empty remote listing + local spooled items
    srv.with_store(|s| s.objects.clear());

    assert!(session.select_bucket("bucket-main".into()));
    assert!(session.delete_bucket("bucket-temp".into()).unwrap());
    assert_eq!(session.get_quota_info().pending_uploads, 0);
}

#[test]
fn test_is_active_bucket_ingest_capped_ffi_surfaces_stream_capped_sync() {
    // `32.14`: the FRB `isActiveBucketIngestCapped` getter must report the
    // HTTP-pagination-halt diagnostic end-to-end through `S3nomiSession`,
    // and `finishObjectSync(complete: true, streamCapped: true)` must never
    // prune local objects past the cap.
    let obj = |k: &str| ObjectMetadata {
        key: k.into(),
        size_bytes: 10,
        last_modified_epoch_ms: 1,
        data_map: "autonomi://{\"c\":1}".into(),
        batch_offset: 0,
        file_length: 10,
        is_standalone: false,
        s3n_bind: None,
    };
    let mut cfg = sample_valid_config();
    cfg.bucket = "cap-ffi-bucket".to_string();
    let session = S3nomiSession::new(cfg);

    session.add_object(obj("past-cap-a.bin"));
    session.add_object(obj("past-cap-b.bin"));
    assert!(!session.is_active_bucket_ingest_capped());

    session.begin_object_sync();
    session.apply_object_page(vec![obj("seen-1.bin")]);
    // Stream halted at MAX_ACTIVE_BUCKET_OBJECTS after page 1.
    assert_eq!(session.finish_object_sync(true, true), 3);
    assert!(
        session.is_active_bucket_ingest_capped(),
        "streamCapped=true must surface through the isActiveBucketIngestCapped FFI getter"
    );
    let keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
    assert!(keys.contains(&"past-cap-a.bin".to_string()));
    assert!(keys.contains(&"past-cap-b.bin".to_string()));

    // Control: on a FRESH session (never capped) the identical complete +
    // uncapped stream prunes unseen keys and the getter stays false —
    // proving the capped session above skipped pruning purely because of
    // the partial-catalog latch, not a stuck getter.
    let mut control_cfg = sample_valid_config();
    control_cfg.bucket = "cap-ffi-bucket".to_string();
    let control = S3nomiSession::new(control_cfg);
    control.add_object(obj("past-cap-a.bin"));
    control.add_object(obj("past-cap-b.bin"));
    control.begin_object_sync();
    control.apply_object_page(vec![obj("seen-1.bin")]);
    assert_eq!(control.finish_object_sync(true, false), 1);
    assert!(!control.is_active_bucket_ingest_capped());
    assert_eq!(control.list_objects().len(), 1);
}

#[test]
fn test_metrics_token_health_check_and_roundtrip_bucket_switch_sync_isolation() {
    // 1. is_local_s3nomi_running recognizes a token-protected s3nomi /metrics endpoint
    let token_protected_srv = TestS3Server::from_responses([MockHttpResponse::status(401)
        .with_text("# Unauthorized: Invalid or missing metrics token\n")]);
    let port = token_protected_srv.port();
    assert!(
        is_local_s3nomi_running(port),
        "is_local_s3nomi_running must detect live s3nomi gateway even when /metrics requires a bearer token"
    );

    // 2. Round-trip bucket switch (A -> B -> A) mid-sync must poison the sync and never prune A
    let obj = |k: &str, ts: i64| ObjectMetadata {
        key: k.into(),
        size_bytes: 10,
        last_modified_epoch_ms: ts,
        data_map: "autonomi://{\"c\":1}".into(),
        batch_offset: 0,
        file_length: 10,
        is_standalone: false,
        s3n_bind: None,
    };
    let mut cfg = sample_valid_config();
    cfg.bucket = "bucket-a".to_string();
    let session = S3nomiSession::new(cfg);
    session.add_bucket("bucket-b".to_string()).unwrap();
    session.select_bucket("bucket-a".to_string());
    session.add_object(obj("keep-a1", 1));
    session.add_object(obj("keep-a2", 2));
    assert_eq!(session.list_objects().len(), 2);

    session.begin_object_sync();
    session.select_bucket("bucket-b".to_string());
    assert_eq!(session.apply_object_page(vec![obj("keep-a1", 1)]), 0);
    session.select_bucket("bucket-a".to_string());
    assert_eq!(session.apply_object_page(vec![obj("keep-a1", 1)]), 2);
    assert_eq!(session.finish_object_sync(true, false), 2);
    assert_eq!(session.list_objects().len(), 2);

    // 3. apply_gateway_snapshot mid-sync records snapshot keys into sync_seen_keys
    session.begin_object_sync();
    session.apply_object_page(vec![obj("keep-a1", 1), obj("keep-a2", 2)]);
    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["bucket-a".to_string(), "bucket-b".to_string()],
        objects: vec![
            obj("keep-a1", 1),
            obj("keep-a2", 2),
            obj("from-snapshot", 3),
        ],
        objects_listed: true,
        datamap_updates: Vec::new(),
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.finish_object_sync(true, false), 3);
    assert!(session
        .list_objects()
        .iter()
        .any(|o| o.key == "from-snapshot"));

    // 4. start_local_s3nomi_gateway rejects invalid tenant names with shell metacharacters
    let bad_tenant_err =
        start_local_s3nomi_gateway(port, "bad\"$(id)\"".to_string(), "valid-bucket".to_string())
            .unwrap_err();
    assert!(
        bad_tenant_err.contains("Tenant name"),
        "Expected tenant validation error, got: {bad_tenant_err}"
    );
}

#[test]
fn test_missing_last_modified_preserves_existing_timestamp_and_manifest_prefers_is_latest_true() {
    let mut cfg = sample_valid_config();
    cfg.bucket = "bucket-ts".to_string();
    let session = S3nomiSession::new(cfg);
    session.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);

    session.add_object(ObjectMetadata {
        key: "doc.bin".to_string(),
        size_bytes: 128,
        last_modified_epoch_ms: 1_700_000_005_000,
        data_map: "spooled".to_string(),
        batch_offset: 0,
        file_length: 128,
        is_standalone: false,
        s3n_bind: None,
    });

    session.apply_object_page(vec![ObjectMetadata {
        key: "doc.bin".to_string(),
        size_bytes: 128,
        last_modified_epoch_ms: 0,
        data_map: "spooled".to_string(),
        batch_offset: 0,
        file_length: 128,
        is_standalone: false,
        s3n_bind: None,
    }]);
    assert_eq!(
        session.list_objects()[0].last_modified_epoch_ms,
        1_700_000_005_000
    );

    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["bucket-ts".to_string()],
        objects: vec![ObjectMetadata {
            key: "doc.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 0,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 128,
            is_standalone: false,
            s3n_bind: None,
        }],
        objects_listed: true,
        ..GatewaySnapshot::default()
    });
    assert_eq!(
        session.list_objects()[0].last_modified_epoch_ms,
        1_700_000_005_000
    );

    let manifest_json = r#"[
            {"key":"doc.bin","size":128,"etag":"\"e-old\"","datamap":"{\"chunks\":[\"old\"]}","batch_offset":1,"file_length":128,"is_latest":null},
            {"key":"doc.bin","size":128,"etag":"\"e-new\"","datamap":"{\"chunks\":[\"latest\"]}","batch_offset":64,"file_length":128,"is_latest":true}
        ]"#;
    let srv = TestS3Server::from_queued_tuples(vec![
        (404, vec![], vec![]),
        (
            200,
            vec![("content-type", "application/json")],
            manifest_json.as_bytes().to_vec(),
        ),
    ]);
    let mut live_cfg = sample_valid_config();
    live_cfg.endpoint = srv.endpoint();
    live_cfg.bucket = "bucket-ts".to_string();
    session.update_config(live_cfg);
    session.add_object(ObjectMetadata {
        key: "doc.bin".to_string(),
        size_bytes: 128,
        last_modified_epoch_ms: 1_700_000_005_000,
        data_map: "spooled".to_string(),
        batch_offset: 0,
        file_length: 128,
        is_standalone: false,
        s3n_bind: None,
    });

    let updates = session.fetch_pending_datamaps().unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].data_map, "autonomi://{\"chunks\":[\"latest\"]}");
    assert_eq!(updates[0].batch_offset, 64);

    // Cancelled session skips manifest/HEAD network calls immediately
    session.cancel_active_transfers();
    assert!(session.fetch_pending_datamaps().unwrap().is_empty());
}

#[test]
fn test_sync_from_gateway_preserves_objects_on_truncated_xml_or_cyclic_continuation_token() {
    let list_buckets_xml = b"<ListAllMyBucketsResult><Buckets><Bucket><Name>sync-guard-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_vec();
    let valid_page1 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-2</NextContinuationToken><Contents><Key>page1.bin</Key><Size>64</Size></Contents></ListBucketResult>".to_vec();
    let truncated_page2 =
        b"<ListBucketResult><Contents><Key>existing_page2.bin</Key><Size>128".to_vec();

    let cyclic_page1 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-cycle</NextContinuationToken><Contents><Key>page1.bin</Key><Size>64</Size></Contents></ListBucketResult>".to_vec();
    let cyclic_page2 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-cycle</NextContinuationToken><Contents><Key>page2.bin</Key><Size>128</Size></Contents></ListBucketResult>".to_vec();

    let srv = TestS3Server::from_queued_tuples(vec![
        (200, vec![], list_buckets_xml.clone()),
        (200, vec![], valid_page1),
        (200, vec![], truncated_page2),
        (200, vec![], list_buckets_xml),
        (200, vec![], cyclic_page1),
        (200, vec![], cyclic_page2),
    ]);

    let mut cfg = sample_valid_config();
    cfg.endpoint = srv.endpoint();
    cfg.bucket = "sync-guard-bucket".to_string();
    let session = S3nomiSession::new(cfg);
    session.add_object(ObjectMetadata {
        key: "existing_page2.bin".to_string(),
        size_bytes: 128,
        last_modified_epoch_ms: 1000,
        data_map: "autonomi://{\"chunks\":[\"keep\"]}".to_string(),
        batch_offset: 0,
        file_length: 128,
        is_standalone: false,
        s3n_bind: None,
    });

    let err1 = session.sync_from_gateway().unwrap_err();
    assert!(
        err1.contains("Invalid ListObjectsV2 XML"),
        "Expected XML validation error on truncated page 2, got: {err1}"
    );
    assert!(
        session
            .list_objects()
            .iter()
            .any(|o| o.key == "existing_page2.bin"),
        "existing_page2.bin must not be pruned when page 2 XML is truncated"
    );

    let err2 = session.sync_from_gateway().unwrap_err();
    assert!(
        err2.contains("duplicate continuation token 'tok-cycle'"),
        "Expected duplicate continuation token error, got: {err2}"
    );
    assert!(
        session
            .list_objects()
            .iter()
            .any(|o| o.key == "existing_page2.bin"),
        "existing_page2.bin must not be pruned when continuation token loops"
    );
}

#[test]
fn test_two_stage_gateway_sync_preserves_pending_uploads_and_avoids_pre_metrics_quota_double_subtraction(
) {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Arc;

    let manifest_poll_count = Arc::new(AtomicUsize::new(0));
    let poll_clone = Arc::clone(&manifest_poll_count);

    let srv = TestS3Server::with_hook(move |req, _store| {
        if req.method == "GET" && req.path == "/_s3nomi/manifest/sync-bucket" {
            let poll = poll_clone.fetch_add(1, AtomicOrdering::SeqCst);
            let manifest = if poll == 0 {
                r#"[
                    {"key":"committed_1.bin","size":1000,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c1\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                    {"key":"committed_2.bin","size":1000,"etag":"\"e2\"","datamap":"{\"chunks\":[\"c2\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                    {"key":"committed_3.bin","size":1000,"etag":"\"e3\"","datamap":"{\"chunks\":[\"c3\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                    {"key":"real_spooled.bin","size":500,"etag":"\"es\"","datamap":"","batch_offset":0,"file_length":500,"is_latest":true}
                ]"#
            } else {
                r#"[
                    {"key":"committed_1.bin","size":1000,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c1\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                    {"key":"committed_2.bin","size":1000,"etag":"\"e2\"","datamap":"{\"chunks\":[\"c2\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                    {"key":"committed_3.bin","size":1000,"etag":"\"e3\"","datamap":"{\"chunks\":[\"c3\"]}","batch_offset":0,"file_length":1000,"is_latest":true},
                    {"key":"real_spooled.bin","size":500,"etag":"\"es\"","datamap":"{\"chunks\":[\"cs\"]}","batch_offset":12,"file_length":500,"is_latest":true}
                ]"#
            };
            HookAction::Respond(MockHttpResponse::status(200).with_json(manifest))
        } else {
            HookAction::Respond(MockHttpResponse::status(404))
        }
    });

    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-sync".into(),
        bucket: "sync-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "VaultPassphrase!2026".into(),
    });
    session.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);

    session.add_object(ObjectMetadata {
        key: "deleted_remotely_before_metrics.bin".into(),
        size_bytes: 2000,
        last_modified_epoch_ms: 100,
        data_map: "autonomi://{\"chunks\":[\"old\"]}".into(),
        batch_offset: 0,
        file_length: 2000,
        is_standalone: false,
        s3n_bind: None,
    });

    session.apply_gateway_snapshot(GatewaySnapshot {
        buckets: vec!["sync-bucket".into()],
        objects: Vec::new(),
        objects_listed: false,
        datamap_updates: Vec::new(),
        spool_used_bytes: Some(500),
        spool_max_bytes: Some(1_048_576),
        pending_uploads: Some(1),
        tenant_used_bytes: Some(3500),
        tenant_quota_bytes: Some(10_000_000),
        tenant_monthly_used_bytes: Some(1500),
        tenant_monthly_quota_bytes: Some(5_000_000),
    });

    session.begin_object_sync();
    session.apply_object_page(vec![
        ObjectMetadata {
            key: "committed_1.bin".into(),
            size_bytes: 1000,
            last_modified_epoch_ms: 200,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 1000,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "committed_2.bin".into(),
            size_bytes: 1000,
            last_modified_epoch_ms: 200,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 1000,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "committed_3.bin".into(),
            size_bytes: 1000,
            last_modified_epoch_ms: 200,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 1000,
            is_standalone: false,
            s3n_bind: None,
        },
        ObjectMetadata {
            key: "real_spooled.bin".into(),
            size_bytes: 500,
            last_modified_epoch_ms: 200,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 500,
            is_standalone: false,
            s3n_bind: None,
        },
    ]);
    assert_eq!(session.finish_object_sync(true, false), 4);

    let quota_after_list = session.get_quota_info();
    assert_eq!(quota_after_list.used_bytes, 3500);
    assert_eq!(quota_after_list.monthly_used_bytes, 1500);
    assert_eq!(quota_after_list.pending_uploads, 1);

    let updates_1 = session.fetch_pending_datamaps().unwrap();
    assert_eq!(updates_1.len(), 3);
    assert_eq!(session.apply_datamap_updates(updates_1), 3);
    assert_eq!(
        session.get_quota_info().pending_uploads,
        1,
        "pending_uploads must remain 1 while real_spooled.bin is still spooled"
    );

    let updates_2 = session.fetch_pending_datamaps().unwrap();
    assert_eq!(updates_2.len(), 1);
    assert_eq!(updates_2[0].key, "real_spooled.bin");
    assert_eq!(session.apply_datamap_updates(updates_2), 1);
    assert_eq!(
        session.get_quota_info().pending_uploads,
        0,
        "pending_uploads must decrement to 0 once real_spooled.bin commits"
    );
}

#[test]
fn test_same_size_overwrite_ignores_stale_previous_datamap_across_manifest_head_and_apply() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Arc;

    let old_dm_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let new_dm_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let old_committed = format!("autonomi://{old_dm_hex}");
    let new_committed = format!("autonomi://{new_dm_hex}");

    let step = Arc::new(AtomicUsize::new(0));
    let step_clone = Arc::clone(&step);

    let srv = TestS3Server::with_hook(move |req, _store| {
        let cur = step_clone.load(AtomicOrdering::SeqCst);
        if req.method == "GET" && req.path == "/_s3nomi/manifest/same-size-bucket" {
            if cur == 0 {
                let manifest = format!(
                    r#"[{{"key":"config.json","size":256,"etag":"\"e-v1\"","datamap":"{old_dm_hex}","batch_offset":0,"file_length":256,"is_latest":true}}]"#
                );
                HookAction::Respond(MockHttpResponse::status(200).with_json(manifest))
            } else if cur == 1 {
                HookAction::Respond(MockHttpResponse::status(404))
            } else {
                let manifest = format!(
                    r#"[{{"key":"config.json","size":256,"etag":"\"e-v2\"","datamap":"{new_dm_hex}","batch_offset":0,"file_length":256,"is_latest":true}}]"#
                );
                HookAction::Respond(MockHttpResponse::status(200).with_json(manifest))
            }
        } else if req.method == "HEAD" && req.path == "/same-size-bucket/config.json" {
            HookAction::Respond(
                MockHttpResponse::status(200)
                    .with_header("x-amz-meta-datamap", old_dm_hex)
                    .with_header("x-amz-meta-file-length", "256"),
            )
        } else {
            HookAction::Respond(MockHttpResponse::status(404))
        }
    });

    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "t-overwrite".into(),
        bucket: "same-size-bucket".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
        passphrase: "VaultPassphrase!2026".into(),
    });
    session.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);

    // 1. Seed v1 committed object (256 bytes)
    session.add_object(ObjectMetadata {
        key: "config.json".into(),
        size_bytes: 256,
        last_modified_epoch_ms: 1000,
        data_map: old_committed.clone(),
        batch_offset: 0,
        file_length: 256,
        is_standalone: false,
        s3n_bind: None,
    });

    // 2. Overwrite with v2 spooled upload of the EXACT SAME byte length (256 bytes)
    session.add_object(ObjectMetadata {
        key: "config.json".into(),
        size_bytes: 256,
        last_modified_epoch_ms: 2000,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 256,
        is_standalone: false,
        s3n_bind: None,
    });

    // Step 0: Manifest returns stale v1 datamap with size 256 -> must be rejected!
    assert!(
        session.fetch_pending_datamaps().unwrap().is_empty(),
        "Manifest returning previous v1 datamap on same-size overwrite must be ignored"
    );

    assert_eq!(
        session.apply_datamap_updates(vec![ObjectMetadata {
            key: "config.json".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 2000,
            data_map: old_committed,
            batch_offset: 0,
            file_length: 256,
            is_standalone: false,
            s3n_bind: None,
        }]),
        0
    );
    assert_eq!(session.list_objects()[0].data_map, "spooled");

    // Step 1: HEAD fallback returns stale v1 datamap with file_length 256 -> must be rejected!
    step.store(1, AtomicOrdering::SeqCst);
    assert!(
        session.fetch_pending_datamaps().unwrap().is_empty(),
        "HEAD fallback returning previous v1 datamap on same-size overwrite must be ignored"
    );
    assert_eq!(session.list_objects()[0].data_map, "spooled");

    // Step 2: Manifest returns new v2 datamap with size 256 -> must be accepted and applied!
    step.store(2, AtomicOrdering::SeqCst);
    let updates = session.fetch_pending_datamaps().unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].data_map, new_committed);
    assert_eq!(session.apply_datamap_updates(updates), 1);
    assert_eq!(session.list_objects()[0].data_map, new_committed);
}

#[test]
fn test_pre_metrics_scoping_to_active_bucket_and_remote_size_update_quota_adjustment() {
    let (_srv, mut cfg) = sample_connected_server_and_config();
    cfg.bucket = "bucket-a".into();
    let session = sample_keyed_session(cfg);
    session.add_bucket("bucket-b".into()).unwrap();

    // Seed 200 bytes in bucket-b and 300 bytes in bucket-a
    session.select_bucket("bucket-b".into());
    session.add_object(ObjectMetadata {
        key: "b_file.bin".into(),
        size_bytes: 200,
        last_modified_epoch_ms: 10,
        data_map: "autonomi://dm-b".into(),
        batch_offset: 0,
        file_length: 200,
        is_standalone: false,
        s3n_bind: None,
    });
    session.select_bucket("bucket-a".into());
    session.add_object(ObjectMetadata {
        key: "a_file.bin".into(),
        size_bytes: 300,
        last_modified_epoch_ms: 10,
        data_map: "autonomi://dm-a".into(),
        batch_offset: 0,
        file_length: 300,
        is_standalone: false,
        s3n_bind: None,
    });

    session.apply_gateway_snapshot(GatewaySnapshot {
        tenant_used_bytes: Some(500),
        tenant_quota_bytes: Some(10_000),
        tenant_monthly_used_bytes: Some(500),
        tenant_monthly_quota_bytes: Some(20_000),
        buckets: vec!["bucket-a".into(), "bucket-b".into()],
        objects: Vec::new(),
        objects_listed: false,
        ..GatewaySnapshot::default()
    });

    session.select_bucket("bucket-b".into());
    session.begin_object_sync();
    session.finish_object_sync(true, false);
    assert!(session.list_objects().is_empty());
    let qi_after_prune = session.get_quota_info();
    assert_eq!(qi_after_prune.used_bytes, 300);
    assert_eq!(qi_after_prune.monthly_used_bytes, 500);

    session.select_bucket("bucket-a".into());
    session.begin_object_sync();
    session.apply_object_page(vec![ObjectMetadata {
        key: "a_file.bin".into(),
        size_bytes: 450,
        last_modified_epoch_ms: 20,
        data_map: "autonomi://dm-a-v2".into(),
        batch_offset: 0,
        file_length: 450,
        is_standalone: false,
        s3n_bind: None,
    }]);
    session.finish_object_sync(true, false);
    let qi_after_resize = session.get_quota_info();
    assert_eq!(qi_after_resize.used_bytes, 450);
    assert_eq!(qi_after_resize.monthly_used_bytes, 650);
}

#[test]
fn test_unverified_listed_pending_reconciles_on_commit_delete_and_overwrite() {
    let (_srv, session) = sample_connected_keyed_session();

    // Case 1: Listed spooled object resolves to committed on first manifest/datamap poll -> pending_uploads drops 1 -> 0
    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(1),
        buckets: vec!["default-bucket".into()],
        objects: vec![ObjectMetadata {
            key: "listed_spooled.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 10,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
            is_standalone: false,
            s3n_bind: None,
        }],
        objects_listed: true,
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().pending_uploads, 1);

    let updated = session.apply_datamap_updates(vec![ObjectMetadata {
        key: "listed_spooled.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 10,
        data_map: "autonomi://dm-committed".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    }]);
    assert_eq!(updated, 1);
    assert_eq!(
        session.get_quota_info().pending_uploads,
        0,
        "pending_uploads must decrement to 0 when unverified_listed_pending object commits"
    );

    // Case 2: Deleting an unverified_listed_pending object via remove_local_objects decrements pending_uploads 1 -> 0
    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(1),
        buckets: vec!["default-bucket".into()],
        objects: vec![ObjectMetadata {
            key: "del_spooled.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 20,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
            is_standalone: false,
            s3n_bind: None,
        }],
        objects_listed: true,
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().pending_uploads, 1);
    assert_eq!(
        session.remove_local_objects(vec!["del_spooled.bin".into()]),
        1
    );
    assert_eq!(
        session.get_quota_info().pending_uploads,
        0,
        "remove_local_objects on unverified_listed_pending object must decrement pending_uploads to 0"
    );

    // Case 3: Overwriting an unverified_listed_pending object with a new spooled upload keeps pending_uploads == 1
    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(1),
        buckets: vec!["default-bucket".into()],
        objects: vec![ObjectMetadata {
            key: "overwrite_spooled.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 30,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
            is_standalone: false,
            s3n_bind: None,
        }],
        objects_listed: true,
        ..GatewaySnapshot::default()
    });
    session.add_object(ObjectMetadata {
        key: "overwrite_spooled.bin".into(),
        size_bytes: 200,
        last_modified_epoch_ms: 40,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 200,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(
        session.get_quota_info().pending_uploads,
        1,
        "Overwriting an unverified_listed_pending object with spooled must not double-count pending_uploads"
    );
}

#[test]
fn test_restricted_metrics_clears_stale_telemetry_and_fqdn_localhost_and_probe_markers() {
    // 1. FQDN localhost with trailing dot is recognized as loopback-secure over HTTP
    assert!(is_endpoint_secure("http://localhost.:8080"));
    assert!(is_endpoint_secure("http://LOCALHOST."));

    // 2. Ambiguous empty tenant_id when multiple tenant lines exist returns None; single unlabeled returns Some
    let multi_tenant_metrics = "\
s3nomi_tenant_used_bytes{tenant_id=\"alpha\"} 100\n\
s3nomi_tenant_used_bytes{tenant_id=\"beta\"} 200\n";
    assert_eq!(
        extract_tenant_metric_bytes(multi_tenant_metrics, "s3nomi_tenant_used_bytes", ""),
        None
    );
    let single_unlabeled = "s3nomi_tenant_used_bytes 350\n";
    assert_eq!(
        extract_tenant_metric_bytes(single_unlabeled, "s3nomi_tenant_used_bytes", ""),
        Some(350)
    );

    // 3. apply_metrics_status clears stale telemetry when /metrics becomes restricted (403)
    let (_srv, session) = sample_connected_keyed_session();
    session.apply_gateway_snapshot(GatewaySnapshot {
        spool_used_bytes: Some(1024),
        spool_max_bytes: Some(8192),
        tenant_used_bytes: Some(2048),
        tenant_quota_bytes: Some(16384),
        tenant_monthly_used_bytes: Some(4096),
        tenant_monthly_quota_bytes: Some(32768),
        pending_uploads: Some(3),
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().used_bytes, 2048);
    assert_eq!(session.get_quota_info().pending_uploads, 3);

    {
        let mut inner = session.write_inner();
        let restricted = ConnectionStatus {
            is_connected: true,
            message: "Connected".into(),
            spool_used_bytes: None,
            spool_max_bytes: None,
            pending_uploads: None,
            tenant_used_bytes: None,
            tenant_quota_bytes: None,
            tenant_monthly_used_bytes: None,
            tenant_monthly_quota_bytes: None,
        };
        inner.apply_metrics_status(&restricted);
    }
    let cleared_qi = session.get_quota_info();
    assert_eq!(cleared_qi.used_bytes, 0);
    assert_eq!(cleared_qi.monthly_used_bytes, 0);
    assert_eq!(cleared_qi.pending_uploads, 0);

    // 4. is_local_s3nomi_running rejects generic 200 OK servers and accepts restricted s3nomi /metrics banner
    let generic_srv =
        TestS3Server::from_responses([MockHttpResponse::status(200).with_text("hello world")]);
    assert!(
        !is_local_s3nomi_running(generic_srv.port()),
        "Generic non-s3nomi HTTP 200 server must not be misidentified as s3nomi"
    );

    let restricted_srv = TestS3Server::from_responses([MockHttpResponse::status(403)
        .with_text("# Access Denied: /metrics endpoint is restricted to loopback connections\n")]);
    assert!(
        is_local_s3nomi_running(restricted_srv.port()),
        "s3nomi restricted /metrics 403 banner must be recognized as running s3nomi gateway"
    );
}

#[test]
fn test_promote_unverified_pending_keys_and_apply_page_and_pre_metrics_deferred_sync() {
    let (_srv, session) = sample_connected_keyed_session();

    session.apply_gateway_snapshot(GatewaySnapshot {
        pending_uploads: Some(1),
        buckets: vec!["default-bucket".into()],
        objects: vec![
            ObjectMetadata {
                key: "obj1.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 10,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
                is_standalone: false,
                s3n_bind: None,
            },
            ObjectMetadata {
                key: "obj2.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 10,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
                is_standalone: false,
                s3n_bind: None,
            },
            ObjectMetadata {
                key: "obj3.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 10,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
                is_standalone: false,
                s3n_bind: None,
            },
        ],
        objects_listed: true,
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().pending_uploads, 1);

    assert_eq!(session.remove_local_objects(vec!["obj1.bin".into()]), 1);
    assert_eq!(
        session.get_quota_info().pending_uploads,
        1,
        "Deleting 1 of 3 unverified objects when pending_uploads == 1 must keep pending_uploads == 1"
    );
    assert_eq!(session.remove_local_objects(vec!["obj2.bin".into()]), 1);
    assert_eq!(
        session.get_quota_info().pending_uploads,
        1,
        "Deleting 2nd of 3 unverified objects when pending_uploads == 1 must keep pending_uploads == 1"
    );
    assert_eq!(session.remove_local_objects(vec!["obj3.bin".into()]), 1);
    assert_eq!(
        session.get_quota_info().pending_uploads,
        0,
        "Deleting the final unverified object must decrement pending_uploads 1 -> 0"
    );

    // 2. apply_object_page reconciles pending_uploads when a counted or unverified object commits
    session.add_object(ObjectMetadata {
        key: "local_spooled.bin".into(),
        size_bytes: 250,
        last_modified_epoch_ms: 20,
        data_map: "spooled".into(),
        batch_offset: 0,
        file_length: 250,
        is_standalone: false,
        s3n_bind: None,
    });
    assert_eq!(session.get_quota_info().pending_uploads, 1);
    session.apply_object_page(vec![ObjectMetadata {
        key: "local_spooled.bin".into(),
        size_bytes: 250,
        last_modified_epoch_ms: 25,
        data_map: "autonomi://dm-committed-page".into(),
        batch_offset: 0,
        file_length: 250,
        is_standalone: false,
        s3n_bind: None,
    }]);
    assert_eq!(
        session.get_quota_info().pending_uploads,
        0,
        "apply_object_page with committed datamap must decrement pending_uploads"
    );

    // 3. apply_gateway_snapshot with objects_listed: false must NOT leave unverified_pre_metrics_bytes populated
    session.apply_gateway_snapshot(GatewaySnapshot {
        tenant_used_bytes: Some(250),
        tenant_monthly_used_bytes: Some(250),
        buckets: vec!["default-bucket".into()],
        objects: Vec::new(),
        objects_listed: false,
        ..GatewaySnapshot::default()
    });
    assert_eq!(
        session.read_inner().catalog.unverified_pre_metrics_len(),
        0,
        "objects_listed: false must not populate unverified_pre_metrics_bytes before begin_object_sync"
    );
    assert_eq!(session.read_inner().catalog.pending_pre_metrics_len(), 1);

    session.begin_object_sync();
    assert_eq!(session.read_inner().catalog.pending_pre_metrics_len(), 0);
    assert_eq!(session.read_inner().catalog.unverified_pre_metrics_len(), 1);
    session.finish_object_sync(false, false);
    assert_eq!(
        session.read_inner().catalog.unverified_pre_metrics_len(),
        1,
        "finish_object_sync(false, false) must preserve unverified_pre_metrics_bytes for unvisited objects"
    );
    session.begin_object_sync();
    session.finish_object_sync(true, false);
    assert_eq!(
        session.read_inner().catalog.unverified_pre_metrics_len(),
        0,
        "finish_object_sync(true, false) must clear unverified_pre_metrics_bytes"
    );

    // 4. start_local_s3nomi_gateway_with_env ignores legacy s3nomi_test_{port}/credentials.env
    //    and only discovers canonical s3nomi_srv_{port}/credentials.env (45.2).
    let sandbox = TempTestDir::new("mismatched_srv_fallback");
    let running_srv = TestS3Server::from_responses([
        MockHttpResponse::http10(200).with_text("s3nomi_spool_max_bytes 50\n")
    ]);
    let port = running_srv.port();
    let srv_dir = sandbox.join(format!("s3nomi_srv_{port}"));
    let legacy_test_dir = sandbox.join(format!("s3nomi_test_{port}"));
    std::fs::create_dir_all(&srv_dir).unwrap();
    std::fs::create_dir_all(&legacy_test_dir).unwrap();
    crate::local_daemon::write_secure_server_file(
        &srv_dir.join("credentials.env"),
        b"export AWS_ACCESS_KEY_ID=\"AK_WRONG\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_WRONG\"\nexport S3NOMI_TEST_TENANT=\"wrong-tenant\"\nexport S3NOMI_TEST_BUCKET=\"wrong-bucket\"\n",
    )
    .unwrap();
    crate::local_daemon::write_secure_server_file(
        &legacy_test_dir.join("credentials.env"),
        b"export AWS_ACCESS_KEY_ID=\"AK_LEGACY\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_LEGACY\"\nexport S3NOMI_TEST_TENANT=\"match-tenant\"\nexport S3NOMI_TEST_BUCKET=\"match-bucket\"\n",
    )
    .unwrap();
    crate::local_daemon::write_secure_server_file(&legacy_test_dir.join("server.pid"), b"54321\n")
        .unwrap();

    let env = DaemonEnvConfig::hermetic(sandbox.path().to_path_buf());
    let err = start_local_s3nomi_gateway_with_env(
        port,
        "match-tenant".into(),
        "match-bucket".into(),
        &env,
    )
    .expect_err("legacy s3nomi_test_{port} credentials.env must not be reused");
    assert!(
        !err.message.contains("AK_LEGACY"),
        "unexpected error: {}",
        err.message
    );
    assert!(
        err.message.contains("already in use")
            || err.message.contains("Cannot find 'onboard' binary"),
        "unexpected error: {}",
        err.message
    );
}

#[test]
fn test_live_vm_and_list_buckets_quota_headers_end_to_end() {
    // 1. Unit test: when /metrics returns 403 Forbidden (Caddy production edge),
    //    ListBuckets (GET /) x-s3nomi-tenant-* headers populate annual & monthly quotas.
    let mut store = MockS3Store::default();
    store.buckets.insert("topup-vault".to_string());
    store.metrics_behavior = MetricsBehavior::FixedResponse(
        MockHttpResponse::status(403).with_text("Access Denied: /metrics requires Bearer token"),
    );
    store.quota_headers = TenantQuotaHeadersConfig {
        tenant_id: Some("cus_topup_1".to_string()),
        used_bytes: Some(1_048_576),
        quota_bytes: Some(118_111_600_640),
        monthly_used_bytes: Some(524_288),
        monthly_quota_bytes: Some(19_756_849_561),
    };
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let mock_session = sample_primary_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: String::new(),
        bucket: "topup-vault".into(),
        access_key: "AKIA1234567890ABCDEF".into(),
        secret_key: "0123456789abcdef0123456789abcdef01234567".into(),
        passphrase: String::new(),
    });
    let status = mock_session.verify_and_connect().unwrap();
    assert!(status.is_connected);
    assert_eq!(status.tenant_quota_bytes, Some(118_111_600_640));
    assert_eq!(status.tenant_monthly_quota_bytes, Some(19_756_849_561));
    let quota_info = mock_session.get_quota_info();
    assert_eq!(quota_info.total_bytes, 118_111_600_640);
    assert_eq!(quota_info.monthly_total_bytes, 19_756_849_561);

    // 2. If the live Void Linux VM is running on 127.0.0.1:18090 and /tmp/vm_test_tenant.json exists,
    //    exercise S3nomiSession + S3nomiPayload end-to-end against the live VM!
    if let Ok(creds_str) = std::fs::read_to_string("/tmp/vm_test_tenant.json") {
        if std::net::TcpStream::connect_timeout(
            &"127.0.0.1:18090".parse().unwrap(),
            std::time::Duration::from_secs(2),
        )
        .is_ok()
        {
            let v: serde_json::Value = serde_json::from_str(&creds_str).unwrap();
            let ak = v["access_key"].as_str().unwrap().to_string();
            let sk = v["secret_key"].as_str().unwrap().to_string();
            let bucket = v["bucket"].as_str().unwrap().to_string();

            let vm_session = S3nomiSession::new(ConnectionConfig {
                endpoint: "http://127.0.0.1:18090".into(),
                tenant: String::new(),
                bucket,
                access_key: ak,
                secret_key: sk,
                passphrase: "Live-VM-Zero-Knowledge-Passphrase!".into(),
            });

            let vm_status = vm_session
                .verify_and_connect()
                .expect("verify_and_connect to live VM Caddy :18090 must succeed");
            assert!(vm_status.is_connected);
            assert_eq!(
                vm_status.tenant_quota_bytes,
                Some(118_111_600_640),
                "Live VM ListBuckets must return 110 GiB topped-up annual quota even with /metrics blocked (403)"
            );
            assert_eq!(
                vm_status.tenant_monthly_quota_bytes,
                Some(19_756_849_561),
                "Live VM ListBuckets must return 18.4 GiB topped-up monthly quota"
            );

            let created = vm_session
                .create_folder("s3nomi_app_live/docs".into())
                .expect("create_folder on live VM");
            assert!(created);

            let plain_fast = b"pub fn hello_void_vm() -> u64 { 42 }\n".repeat(128);
            let fast_meta = vm_session
                .upload_object(
                    "s3nomi_app_live/docs/fast_note.rs".into(),
                    plain_fast.clone(),
                )
                .expect("fast-mode upload_object on live VM");
            assert_eq!(fast_meta.key, "s3nomi_app_live/docs/fast_note.rs");

            let plain_sync =
                b"Zero-knowledge S3nomiPayload sync-mode Autonomi commit test!".repeat(64);
            let sync_meta = vm_session
                .upload_object_sync(
                    "s3nomi_app_live/docs/sync_note.bin".into(),
                    plain_sync.clone(),
                )
                .expect("sync-mode upload_object_sync on live VM");
            assert!(
                sync_meta.data_map.starts_with("autonomi://"),
                "sync-mode upload must return autonomi:// DataMap, got: {}",
                sync_meta.data_map
            );

            let dl_fast = vm_session
                .download_object_to_payload("s3nomi_app_live/docs/fast_note.rs".into())
                .expect("download fast_note.rs");
            assert_eq!(dl_fast.get_data(), plain_fast.as_slice());

            let dl_sync = vm_session
                .download_object_to_payload("s3nomi_app_live/docs/sync_note.bin".into())
                .expect("download sync_note.bin");
            assert_eq!(dl_sync.get_data(), plain_sync.as_slice());

            let synced_count = vm_session.sync_from_gateway().expect("sync_from_gateway");
            assert!(synced_count >= 3);
            let listing = vm_session.list_folders_and_files("s3nomi_app_live/".into());
            assert!(listing
                .subfolders
                .contains(&"s3nomi_app_live/docs/".to_string()));

            let _ = vm_session
                .update_pending_datamaps()
                .expect("update_pending_datamaps");

            let deleted_cnt = vm_session
                .delete_folder("s3nomi_app_live/".into())
                .expect("delete_folder on live VM");
            assert!(deleted_cnt >= 3);
        }
    }
}

#[test]
fn test_session_monthly_used_bytes_cumulative_across_deletes_shrink_prune_and_month_rollover() {
    let srv = TestS3Server::start_permissive();
    let session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "monthly-tenant".into(),
        bucket: "primary-bucket".into(),
        access_key: "AK_MONTH".into(),
        secret_key: "SK_MONTH".into(),
        passphrase: String::new(),
    });
    session.add_bucket("secondary-bucket".into()).unwrap();
    session.select_bucket("primary-bucket".into());

    // Seed gateway baseline: 1_000 used, 2_000 monthly used.
    session.apply_gateway_snapshot(GatewaySnapshot {
        tenant_used_bytes: Some(1_000),
        tenant_monthly_used_bytes: Some(2_000),
        tenant_quota_bytes: Some(100_000),
        tenant_monthly_quota_bytes: Some(50_000),
        buckets: vec!["primary-bucket".into(), "secondary-bucket".into()],
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().used_bytes, 1_000);
    assert_eq!(session.get_quota_info().monthly_used_bytes, 2_000);

    // 1. Upload increments both used_bytes and monthly_used_bytes.
    let uploaded_obj = session
        .upload_object("obj.bin".into(), vec![0xAB; 256])
        .unwrap();
    let folder_obj = session
        .upload_object("docs/note.bin".into(), vec![0xCD; 128])
        .unwrap();
    let shrink_obj = session
        .upload_object("shrink.bin".into(), vec![0xEF; 512])
        .unwrap();
    session.add_object(ObjectMetadata {
        key: "prune_me.bin".into(),
        size_bytes: 300,
        last_modified_epoch_ms: 10,
        data_map: "autonomi://dm-prune".into(),
        batch_offset: 0,
        file_length: 300,
        is_standalone: false,
        s3n_bind: None,
    });

    session.select_bucket("secondary-bucket".into());
    let bucket_obj = session
        .upload_object("sec.bin".into(), vec![0x11; 200])
        .unwrap();
    session.select_bucket("primary-bucket".into());

    let added_total = uploaded_obj.size_bytes
        + folder_obj.size_bytes
        + shrink_obj.size_bytes
        + 300
        + bucket_obj.size_bytes;
    let expected_monthly = 2_000 + added_total;
    assert_eq!(session.get_quota_info().used_bytes, 1_000 + added_total);
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        expected_monthly
    );

    // 2. Shrinking overwrite decrements used_bytes while monthly_used_bytes stays unchanged.
    session.add_object(ObjectMetadata {
        key: "shrink.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 20,
        data_map: "autonomi://dm-shrink-v2".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    });
    let after_shrink_used = 1_000 + added_total - (shrink_obj.size_bytes - 100);
    assert_eq!(session.get_quota_info().used_bytes, after_shrink_used);
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        expected_monthly
    );

    // 3. Single object delete decrements used_bytes while monthly_used_bytes stays unchanged.
    assert!(session.remove_object("obj.bin".into()).unwrap());
    let after_obj_del_used = after_shrink_used - uploaded_obj.size_bytes;
    assert_eq!(session.get_quota_info().used_bytes, after_obj_del_used);
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        expected_monthly
    );

    // 4. Folder delete decrements used_bytes while monthly_used_bytes stays unchanged.
    assert!(session.delete_folder("docs/".into()).unwrap() >= 1);
    let after_folder_del_used = after_obj_del_used - folder_obj.size_bytes;
    assert_eq!(session.get_quota_info().used_bytes, after_folder_del_used);
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        expected_monthly
    );

    // 5. Bucket delete decrements used_bytes while monthly_used_bytes stays unchanged.
    assert!(session.delete_bucket("secondary-bucket".into()).unwrap());
    let after_bucket_del_used = after_folder_del_used - bucket_obj.size_bytes;
    assert_eq!(session.get_quota_info().used_bytes, after_bucket_del_used);
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        expected_monthly
    );

    // 6. Remote-delete prune decrements used_bytes while monthly_used_bytes stays unchanged.
    session.begin_object_sync();
    session.apply_object_page(vec![ObjectMetadata {
        key: "shrink.bin".into(),
        size_bytes: 100,
        last_modified_epoch_ms: 20,
        data_map: "autonomi://dm-shrink-v2".into(),
        batch_offset: 0,
        file_length: 100,
        is_standalone: false,
        s3n_bind: None,
    }]);
    session.finish_object_sync(true, false);
    assert_eq!(
        session.get_quota_info().used_bytes,
        after_bucket_del_used - 300
    );
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        expected_monthly
    );

    // 7. Authoritative snapshot refresh across UTC month rollover resets monthly_used_bytes to 0.
    session.apply_gateway_snapshot(GatewaySnapshot {
        tenant_monthly_used_bytes: Some(0),
        ..GatewaySnapshot::default()
    });
    assert_eq!(session.get_quota_info().monthly_used_bytes, 0);
}

// ---------------------------------------------------------------------------
// 32.9: End-to-end UTC calendar-month rollover reconciliation through
// `fetch_gateway_metadata` -> `apply_gateway_snapshot` -> `get_quota_info`.
// ---------------------------------------------------------------------------

// Thread-local deterministic epoch-millis clock so parallel tests never share it.
thread_local! {
    static MONTH_ROLLOVER_CLOCK_MS: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

fn month_rollover_clock_now() -> i64 {
    MONTH_ROLLOVER_CLOCK_MS.with(|c| c.get())
}

fn set_month_rollover_clock(year: i32, month: u8, day: u8, hour: u8) {
    let dt = crate::utc_time::UtcDateTime::from_ymd_hms(year, month, day, hour, 0, 0)
        .expect("valid test month-boundary timestamp");
    MONTH_ROLLOVER_CLOCK_MS.with(|c| c.set(dt.timestamp_millis()));
}

#[test]
fn test_session_monthly_quota_reconciles_across_utc_month_rollover_end_to_end() {
    let srv = TestS3Server::start_permissive();
    srv.with_store(|store| {
        store.quota_headers = TenantQuotaHeadersConfig {
            tenant_id: Some("rollover-tenant".into()),
            used_bytes: Some(1_000),
            quota_bytes: Some(100_000),
            monthly_used_bytes: Some(2_000),
            monthly_quota_bytes: Some(50_000),
        };
    });

    let mut session = sample_keyed_session(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: "rollover-tenant".into(),
        bucket: "rollover-bucket".into(),
        access_key: "AK_ROLL".into(),
        secret_key: "SK_ROLL".into(),
        passphrase: String::new(),
    });
    session
        .write_inner()
        .quota
        .set_clock(month_rollover_clock_now);

    // Month 1: `/metrics` baseline applied at 2026-01-31T23:59:00Z.
    set_month_rollover_clock(2026, 1, 31, 23);
    let meta = session
        .fetch_gateway_metadata()
        .expect("fetch_gateway_metadata");
    session.apply_gateway_snapshot(meta);
    assert_eq!(session.get_quota_info().monthly_used_bytes, 2_000);

    // Same-month upload accumulates onto the baseline.
    let jan = session
        .upload_object("jan.bin".into(), vec![0xAA; 300])
        .expect("jan upload");
    assert_eq!(
        session.get_quota_info().monthly_used_bytes,
        2_000 + jan.size_bytes
    );

    // UTC rollover: gateway resets `s3nomi_tenant_monthly_used_bytes` to `0`.
    set_month_rollover_clock(2026, 2, 1, 0);
    srv.with_store(|store| {
        store.quota_headers.monthly_used_bytes = Some(0);
    });

    // Read path before re-fetch: stale Month 1 baseline never displayed
    // (no inflated / >100% monthly usage in SettingsView).
    let rolled = session.get_quota_info();
    assert_eq!(rolled.monthly_used_bytes, 0);
    assert!(rolled.monthly_ratio <= 1.0);

    // Month 2 upload accumulates ONLY the current-month delta.
    let feb = session
        .upload_object("feb.bin".into(), vec![0xBB; 450])
        .expect("feb upload");
    assert_eq!(session.get_quota_info().monthly_used_bytes, feb.size_bytes);

    // Background poll re-fetch replaces the optimistic value with the
    // authoritative reset gateway counter.
    let meta2 = session
        .fetch_gateway_metadata()
        .expect("fetch_gateway_metadata after rollover");
    session.apply_gateway_snapshot(meta2);
    assert_eq!(session.get_quota_info().monthly_used_bytes, 0);

    // Subsequent Month 2 uploads keep accumulating from the fresh baseline.
    let feb2 = session
        .upload_object("feb2.bin".into(), vec![0xCC; 100])
        .expect("feb2 upload");
    assert_eq!(session.get_quota_info().monthly_used_bytes, feb2.size_bytes);
}
