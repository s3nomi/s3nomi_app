use super::*;
use crate::api::client::config::{
    AppColorPreset, AppDesignSystem, AppScreenLayoutPreference, AppScreenMode, AppThemeMode,
    ConnectionConfig, PassphraseRating,
};
use crate::api::client::metrics::{ConnectionStatus, ObjectMetadata};
use crate::api::client::session::S3nomiSession;
use crate::errors::S3nomiErrorCode;
use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;
use std::collections::HashSet;
use std::sync::{Arc, Barrier};

fn make_obj(key: &str, size_bytes: u64, data_map: &str, epoch_ms: i64) -> ObjectMetadata {
    ObjectMetadata {
        key: key.to_string(),
        size_bytes,
        last_modified_epoch_ms: epoch_ms,
        data_map: data_map.to_string(),
        batch_offset: 0,
        file_length: size_bytes,
        is_standalone: false,
        s3n_bind: None,
    }
}

#[test]
fn test_ui_preferences_lock_does_not_contend_with_inner_write_lock() {
    let session = Arc::new(S3nomiSession::new(ConnectionConfig::default_config()));
    let hold_ready = Arc::new(Barrier::new(2));
    let ui_done = Arc::new(Barrier::new(2));

    let session_writer = Arc::clone(&session);
    let hold_ready_writer = Arc::clone(&hold_ready);
    let ui_done_writer = Arc::clone(&ui_done);
    let writer_handle = std::thread::spawn(move || {
        // Hold exclusive write lock on `S3nomiSessionInner` while UI thread reads/mutates preferences.
        let mut inner = session_writer.write_inner();
        inner.fast_mode = false;
        hold_ready_writer.wait();
        ui_done_writer.wait();
        assert!(!inner.fast_mode);
    });

    hold_ready.wait();

    // All UI preference reads and writes complete immediately while `inner` write lock is held!
    assert_eq!(session.get_theme_mode(), AppThemeMode::System);
    session.set_theme_mode(AppThemeMode::Dark);
    assert_eq!(session.get_theme_mode(), AppThemeMode::Dark);

    session.set_color_preset(AppColorPreset::ForestEmerald);
    assert_eq!(session.get_color_preset(), AppColorPreset::ForestEmerald);

    session.set_design_system(AppDesignSystem::Auto);
    assert_eq!(
        session.active_design_system("Windows 11".into()),
        AppDesignSystem::Fluent
    );
    assert_eq!(
        session.active_design_system("macOS".into()),
        AppDesignSystem::Cupertino
    );
    assert_eq!(
        session.active_design_system("Linux".into()),
        AppDesignSystem::Material
    );

    session.set_screen_layout_preference(AppScreenLayoutPreference::CompactMobile);
    assert_eq!(
        session.resolve_screen_layout(1440.0),
        AppScreenMode::CompactMobile
    );
    session.set_screen_layout_preference(AppScreenLayoutPreference::Auto);
    assert_eq!(
        session.resolve_screen_layout(1440.0),
        AppScreenMode::DesktopTablet
    );
    assert_eq!(
        session.resolve_screen_layout(600.0),
        AppScreenMode::CompactMobile
    );

    ui_done.wait();
    writer_handle.join().unwrap();
}

#[test]
fn test_bucket_catalog_snapshot_and_page_sync_produce_identical_state() {
    let build_initial = || {
        let mut catalog = BucketCatalogStore::new("vault-a".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(50_000),
            Some(1_300),
            Some(1_300),
            Some(10_000),
            Some(2),
            None,
            None,
        );
        catalog.upsert_objects(
            "vault-a",
            vec![
                make_obj("keep_commit.bin", 400, "autonomi://dm-keep", 10),
                make_obj("overwrite_me.bin", 500, "autonomi://dm-old", 10),
                make_obj("stale_local.bin", 400, "spooled", 10),
            ],
            &mut quota,
        );
        // Simulate server metrics arriving right before remote listing sync.
        quota.apply_snapshot_telemetry(None, Some(1_100), Some(1_100), None, Some(2), None, None);
        (catalog, quota)
    };

    let remote_listing = vec![
        make_obj(VAULT_CANARY_OBJECT_KEY, 96, "autonomi://canary", 15),
        make_obj("keep_commit.bin", 400, "autonomi://dm-keep", 20),
        make_obj("overwrite_me.bin", 700, "spooled", 25),
        make_obj("brand_new.bin", 250, "", 30),
    ];

    // Path A: Full snapshot merge (`objects_listed = true`, `snapshot_supplied_pending = false`)
    let (mut snap_catalog, mut snap_quota) = build_initial();
    snap_catalog.prepare_pre_metrics_for_snapshot(true, true);
    snap_catalog.merge_snapshot_listing(remote_listing.clone(), true, false, &mut snap_quota);

    // Path B: Deferred pre-metrics (`objects_listed = false`) followed by paged sync
    let (mut page_catalog, mut page_quota) = build_initial();
    page_catalog.prepare_pre_metrics_for_snapshot(true, false);
    assert_eq!(page_catalog.pending_pre_metrics_len(), 3);
    page_catalog.begin_page_sync();
    assert_eq!(page_catalog.pending_pre_metrics_len(), 0);
    assert_eq!(page_catalog.unverified_pre_metrics_len(), 3);
    page_catalog.merge_gateway_page(remote_listing[..2].to_vec(), &mut page_quota);
    page_catalog.merge_gateway_page(remote_listing[2..].to_vec(), &mut page_quota);
    page_catalog.finish_page_sync(true, false, &mut page_quota);

    assert_eq!(
        snap_catalog.list_visible_objects_in_bucket("vault-a"),
        page_catalog.list_visible_objects_in_bucket("vault-a"),
        "snapshot listing and paged sync must converge to identical visible object catalogs"
    );
    assert_eq!(
        snap_catalog.overwritten_datamaps(),
        page_catalog.overwritten_datamaps(),
        "overwritten_datamaps must match across snapshot and paged sync"
    );
    assert_eq!(
        snap_catalog
            .overwritten_datamaps()
            .get(&("vault-a".into(), "overwrite_me.bin".into()))
            .map(String::as_str),
        Some("autonomi://dm-old")
    );
    assert!(snap_catalog.is_unverified_listed_pending("vault-a", "overwrite_me.bin"));
    assert!(page_catalog.is_unverified_listed_pending("vault-a", "overwrite_me.bin"));
    assert!(snap_catalog.is_unverified_listed_pending("vault-a", "brand_new.bin"));
    assert!(page_catalog.is_unverified_listed_pending("vault-a", "brand_new.bin"));
    assert_eq!(snap_catalog.unverified_pre_metrics_len(), 0);
    assert_eq!(page_catalog.unverified_pre_metrics_len(), 0);

    let snap_info = snap_quota.compute_quota_info(
        snap_catalog.local_multi_bucket_used_bytes(),
        snap_catalog.local_multi_bucket_pending_uploads(),
        snap_catalog.local_counted_pending_uploads(),
    );
    let page_info = page_quota.compute_quota_info(
        page_catalog.local_multi_bucket_used_bytes(),
        page_catalog.local_multi_bucket_pending_uploads(),
        page_catalog.local_counted_pending_uploads(),
    );
    assert_eq!(snap_info, page_info);
}

#[test]
fn test_bucket_catalog_mid_sync_switch_poisons_stale_pages_and_cleans_deleted_buckets() {
    let mut catalog = BucketCatalogStore::new("bucket-1".into());
    let mut quota = QuotaTracker::new();
    assert!(catalog.add_bucket_local("bucket-2").unwrap());
    assert!(catalog.select_bucket_local("bucket-1"));
    catalog.upsert_objects(
        "bucket-1",
        vec![make_obj("important.bin", 512, "autonomi://dm1", 100)],
        &mut quota,
    );

    catalog.begin_page_sync();
    // Switch to bucket-2 and back to bucket-1 before `finish_page_sync(true)` runs:
    assert!(catalog.select_bucket_local("bucket-2"));
    assert_eq!(catalog.sync_bucket(), "\0");
    assert!(catalog.select_bucket_local("bucket-1"));

    // Late page from an older stream and `finish_page_sync(true)` must NOT clobber or prune `important.bin`!
    catalog.merge_gateway_page(
        vec![make_obj("stale_page.bin", 64, "spooled", 101)],
        &mut quota,
    );
    catalog.finish_page_sync(true, false, &mut quota);
    let objs = catalog.list_visible_objects_in_bucket("bucket-1");
    assert_eq!(objs.len(), 1);
    assert_eq!(objs[0].key, "important.bin");

    // Deleting bucket-1 removes its entries across all maps and rejects subsequent upserts to it
    let next = catalog
        .delete_bucket_local("bucket-1", &mut quota)
        .expect("bucket-1 should be deletable while bucket-2 exists");
    assert_eq!(next, "bucket-2");
    assert!(catalog.is_bucket_deleted("bucket-1"));
    assert!(!catalog.has_inactive_bucket_entry("bucket-1"));
    assert_eq!(
        catalog.upsert_objects(
            "bucket-1",
            vec![make_obj("resurrect.bin", 128, "spooled", 200)],
            &mut quota,
        ),
        0
    );
    // Sole remaining bucket cannot be deleted
    assert!(catalog.keys_for_deletable_bucket("bucket-2").is_none());
    assert!(catalog
        .delete_bucket_local("bucket-2", &mut quota)
        .is_none());
}

#[test]
fn test_vault_auth_state_key_rejection_context_invalidation_and_zeroization() {
    let cfg = ConnectionConfig {
        endpoint: "http://127.0.0.1:8080/".into(),
        tenant: "tenant-alpha".into(),
        bucket: "vault-1".into(),
        access_key: "AKIA_ALPHA".into(),
        secret_key: "SECRET_ALPHA".into(),
        passphrase: "StrongPassphrase!2026".into(),
    };
    let mut auth = VaultAuthState::new(cfg);
    assert!(auth.is_gateway_session_active());
    assert!(auth.has_vault_key_configured());
    assert!(!auth.has_cached_vault_key());

    // Positive key installation scrubs cleartext passphrase and binds verified bucket cache
    let key_a = [0x11u8; 32];
    let hash_a = VaultAuthState::compute_key_commitment(&key_a);
    auth.set_derived_key(key_a);
    assert!(auth.config().passphrase.is_empty());
    assert!(auth.has_cached_vault_key());
    auth.enable_vault_canary_guard();
    auth.record_bucket_vault_verified("vault-1", "tenant-alpha", hash_a);
    assert!(auth.is_bucket_vault_verified("vault-1", &hash_a));
    assert!(!auth.should_verify_bucket_vault_for_write("vault-1"));
    assert!(auth.should_verify_bucket_vault_for_write("vault-2"));

    // Rotating to a different key invalidates prior bucket verification cache
    let key_b = [0x22u8; 32];
    let hash_b = VaultAuthState::compute_key_commitment(&key_b);
    auth.set_derived_key(key_b);
    assert!(!auth.is_bucket_vault_verified("vault-1", &hash_a));
    assert!(!auth.is_bucket_vault_verified("vault-1", &hash_b));

    // Negative: all-zero 32-byte key is rejected and deactivates gateway session
    auth.set_derived_key([0u8; 32]);
    assert!(!auth.has_cached_vault_key());
    assert!(!auth.is_gateway_session_active());

    // Positive & negative gateway tenant verification
    assert_eq!(
        VaultAuthState::resolve_and_verify_gateway_tenant("  ", Some("srv-tenant")).unwrap(),
        "srv-tenant"
    );
    assert_eq!(
        VaultAuthState::resolve_and_verify_gateway_tenant("srv-tenant", Some("srv-tenant"))
            .unwrap(),
        "srv-tenant"
    );
    assert_eq!(
        VaultAuthState::resolve_and_verify_gateway_tenant("Srv-Tenant", Some("srv-tenant"))
            .unwrap_err()
            .code,
        S3nomiErrorCode::TenantIdCaseMismatch
    );
    assert_eq!(
        VaultAuthState::resolve_and_verify_gateway_tenant("other-tenant", Some("srv-tenant"))
            .unwrap_err()
            .code,
        S3nomiErrorCode::TenantIdMismatch
    );
    assert_eq!(
        VaultAuthState::resolve_and_verify_gateway_tenant("bad/tenant", None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidTenantName
    );

    // Passphrase strength tiers
    assert_eq!(
        evaluate_passphrase_strength_info("   ").rating,
        PassphraseRating::Weak
    );
    assert_eq!(
        evaluate_passphrase_strength_info("StrongVault#2026!").rating,
        PassphraseRating::Strong
    );

    // `forget_credentials` wipes S3 keys, metrics token, and vault guard while preserving endpoint/tenant/bucket
    auth.set_derived_key(key_a);
    auth.set_metrics_token(Some("secret-bearer-token".into()));
    auth.forget_credentials();
    assert!(auth.config().access_key.is_empty());
    assert!(auth.config().secret_key.is_empty());
    assert!(auth.config().passphrase.is_empty());
    assert_eq!(auth.config().tenant, "tenant-alpha");
    assert_eq!(auth.config().bucket, "vault-1");
    assert!(auth.metrics_token().is_none());
    assert!(!auth.has_cached_vault_key());
    assert!(!auth.is_gateway_session_active());
    assert!(!auth.is_vault_canary_guard_enabled());
}

#[test]
fn test_quota_tracker_fallbacks_and_saturating_deltas() {
    let mut quota = QuotaTracker::new();
    assert_eq!(quota.total_quota_bytes(), DEFAULT_REMOTE_QUOTA_BYTES);
    assert!(!quota.is_server_quota_synced());

    quota.on_spawned_server_attached();
    assert_eq!(quota.total_quota_bytes(), DEFAULT_LOCAL_SERVER_QUOTA_BYTES);

    // Once authoritative server quota is synced, attaching a spawned server must not clobber it.
    quota.apply_metrics_status(
        &ConnectionStatus {
            is_connected: true,
            message: "ok".into(),
            spool_used_bytes: Some(128),
            spool_max_bytes: Some(1024),
            pending_uploads: Some(2),
            tenant_used_bytes: Some(500),
            tenant_quota_bytes: Some(50 * 1024 * 1024 * 1024),
            tenant_monthly_used_bytes: Some(500),
            tenant_monthly_quota_bytes: Some(10 * 1024 * 1024 * 1024),
        },
        true,
    );
    assert!(quota.is_server_quota_synced());
    quota.on_spawned_server_attached();
    assert_eq!(quota.total_quota_bytes(), 50 * 1024 * 1024 * 1024);

    // Saturating subtraction never underflows below 0, and local deletion/shrink does NOT subtract cumulative monthly_used_bytes
    quota.adjust_local_quota_delta(10_000, 0);
    quota.adjust_local_pending_delta(10, 0);
    assert_eq!(quota.tenant_used_bytes(), Some(0));
    assert_eq!(quota.monthly_used_bytes(), Some(500));
    assert_eq!(quota.pending_uploads(), Some(0));
}

#[test]
fn test_bucket_catalog_persistent_index_stays_consistent_across_mutations_and_large_paged_sync() {
    let mut catalog = BucketCatalogStore::new("scale-vault".into());
    let mut quota = QuotaTracker::new();
    assert!(catalog.active_object_index_matches_objects());

    // Stream 10,000 objects across 20 pages (500 objects per page) plus overlapping updates
    catalog.begin_page_sync();
    for page_idx in 0..20usize {
        let mut page = Vec::with_capacity(500);
        for item_idx in 0..500usize {
            let id = page_idx * 500 + item_idx;
            let key = if id % 250 == 0 {
                format!("folder_{:02}/item_{id:05}.bin", id / 1000)
            } else {
                format!("folder_{:02}/obj_{id:05}.bin", id / 1000)
            };
            page.push(make_obj(&key, 100, "spooled", 1_000 + id as i64));
        }
        catalog.merge_gateway_page(page, &mut quota);
        assert!(
            catalog.active_object_index_matches_objects(),
            "persistent index must stay 1:1 with objects after page {page_idx}"
        );
    }
    // Merge an update page touching existing keys & adding a new key
    catalog.merge_gateway_page(
        vec![
            make_obj("folder_00/item_00000.bin", 100, "autonomi://dm-0", 2_000),
            make_obj("extra_root.bin", 64, "spooled", 2_001),
        ],
        &mut quota,
    );
    assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 10_001);
    assert!(catalog.active_object_index_matches_objects());

    // Apply datamap updates via O(1) active_object_index lookup
    let updated = catalog.apply_datamap_updates(
        "scale-vault",
        vec![make_obj(
            "folder_00/obj_00001.bin",
            100,
            "autonomi://dm-1",
            1_001,
        )],
        &mut quota,
    );
    assert_eq!(updated, 1);
    assert!(catalog.active_object_index_matches_objects());

    // Upsert new & existing keys
    catalog.upsert_objects(
        "scale-vault",
        vec![
            make_obj("extra_root.bin", 128, "autonomi://dm-extra", 2_005),
            make_obj("new_upsert.bin", 256, "spooled", 2_006),
        ],
        &mut quota,
    );
    assert_eq!(catalog.active_objects_len(), 10_002);
    assert!(catalog.active_object_index_matches_objects());

    // Verify list_folders_and_files produces deduplicated sorted subfolders + root files
    let root_listing = catalog.list_folders_and_files("");
    assert_eq!(root_listing.subfolders.len(), 10);
    assert_eq!(root_listing.subfolders[0], "folder_00/");
    assert_eq!(root_listing.subfolders[9], "folder_09/");
    assert_eq!(
        root_listing
            .files
            .iter()
            .map(|f| f.key.as_str())
            .collect::<Vec<_>>(),
        vec!["extra_root.bin", "new_upsert.bin"]
    );

    // Remove specific keys and an entire prefix, confirming index stays consistent
    let mut rm = HashSet::new();
    rm.insert("extra_root.bin".to_string());
    assert_eq!(catalog.remove_keys("scale-vault", &rm, &mut quota), 1);
    assert!(catalog.active_object_index_matches_objects());

    assert_eq!(
        catalog.remove_prefix("scale-vault", "folder_00/", &mut quota),
        1_000
    );
    assert_eq!(catalog.active_objects_len(), 9_001);
    assert!(catalog.active_object_index_matches_objects());

    // Stream pruning drops keys absent from the remote listing while keeping index synchronized
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![make_obj("new_upsert.bin", 256, "spooled", 2_006)],
        &mut quota,
    );
    assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
    assert!(catalog.active_object_index_matches_objects());

    catalog.clear_cached_objects();
    assert_eq!(catalog.active_objects_len(), 0);
    assert!(catalog.active_object_index_matches_objects());
}

#[test]
fn test_bucket_catalog_inactive_lru_eviction_preserves_quota_and_re_streams() {
    let mut catalog = BucketCatalogStore::new("b0".into());
    let mut quota = QuotaTracker::new();
    quota.apply_snapshot_telemetry(
        Some(1_000_000),
        Some(0),
        Some(0),
        Some(500_000),
        Some(0),
        None,
        None,
    );

    // Populate 6 buckets (b0..b5), each with 1 counted pending upload of 1,000 bytes
    for idx in 0..6usize {
        let b = format!("b{idx}");
        if idx > 0 {
            assert!(catalog.add_bucket_local(&b).unwrap());
        }
        catalog.upsert_objects(
            &b,
            vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
            &mut quota,
        );
    }

    // Active is b5; inactive cache is bounded to MAX_CACHED_INACTIVE_BUCKETS (4):
    // b1, b2, b3, b4 stay cached while oldest b0 was evicted.
    assert_eq!(catalog.current_bucket(), "b5");
    assert_eq!(catalog.inactive_bucket_count(), MAX_CACHED_INACTIVE_BUCKETS);
    assert!(!catalog.has_inactive_bucket_entry("b0"));
    assert!(catalog.has_inactive_bucket_entry("b1"));
    assert!(catalog.has_inactive_bucket_entry("b4"));
    assert!(!catalog.all_buckets_tracked());

    // Local quota and pending counters + QuotaTracker MUST preserve all 6 buckets (6,000 bytes, 6 pending)!
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
    assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
    assert_eq!(catalog.local_counted_pending_uploads(), 6);
    assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    assert_eq!(quota.monthly_used_bytes(), Some(6_000));
    assert_eq!(quota.pending_uploads(), Some(6));

    // Touching b1 via select_bucket_local moves b1 out of inactive & pushes b5 into MRU,
    // keeping b2 as oldest inactive; then switching back to b5 keeps b1 fresher than b2.
    assert!(catalog.select_bucket_local("b1"));
    assert_eq!(catalog.list_visible_objects_in_bucket("b1").len(), 1);
    assert!(catalog.select_bucket_local("b5"));
    assert!(catalog.add_bucket_local("b6").unwrap());
    catalog.upsert_objects(
        "b6",
        vec![make_obj("file_6.bin", 1_000, "spooled", 100)],
        &mut quota,
    );
    assert_eq!(catalog.inactive_bucket_count(), MAX_CACHED_INACTIVE_BUCKETS);
    assert!(!catalog.has_inactive_bucket_entry("b2"));
    assert!(catalog.has_inactive_bucket_entry("b1"));
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 7_000);
    assert_eq!(catalog.local_counted_pending_uploads(), 7);
    assert_eq!(quota.tenant_used_bytes(), Some(7_000));
    assert_eq!(quota.monthly_used_bytes(), Some(7_000));
    assert_eq!(quota.pending_uploads(), Some(7));

    // Revisiting evicted b0 starts empty and cleanly re-streams from gateway, updating counters
    assert!(catalog.select_bucket_local("b0"));
    assert!(catalog.list_visible_objects_in_bucket("b0").is_empty());
    assert!(!catalog.all_buckets_tracked());
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 7_000);
    assert_eq!(quota.tenant_used_bytes(), Some(7_000));
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 200)],
        &mut quota,
    );
    assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
    assert!(catalog.active_object_index_matches_objects());
    // b0 committed on gateway -> pending drops from 7 to 6 while bytes remain 7,000 in BOTH catalog & QuotaTracker
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 7_000);
    assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
    assert_eq!(catalog.local_counted_pending_uploads(), 6);
    assert_eq!(quota.tenant_used_bytes(), Some(7_000));
    assert_eq!(quota.monthly_used_bytes(), Some(7_000));
    assert_eq!(quota.pending_uploads(), Some(6));

    // Deleting an evicted bucket (b2) cleanly removes its preserved summary counters (monthly_used_bytes stays cumulative)
    assert!(!catalog.has_inactive_bucket_entry("b2"));
    assert!(catalog.delete_bucket_local("b2", &mut quota).is_some());
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
    assert_eq!(catalog.local_counted_pending_uploads(), 5);
    assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    assert_eq!(quota.monthly_used_bytes(), Some(7_000));
    assert_eq!(quota.pending_uploads(), Some(5));

    // Object-count cap: exceeding MAX_CACHED_INACTIVE_OBJECTS (50,000) evicts oldest heavy bucket
    assert!(catalog.add_bucket_local("heavy-1").unwrap());
    let heavy_1: Vec<ObjectMetadata> = (0..30_000usize)
        .map(|i| make_obj(&format!("h1_{i:05}.bin"), 10, "autonomi://dm", 10))
        .collect();
    catalog.upsert_objects("heavy-1", heavy_1, &mut quota);

    assert!(catalog.add_bucket_local("heavy-2").unwrap());
    let heavy_2: Vec<ObjectMetadata> = (0..25_000usize)
        .map(|i| make_obj(&format!("h2_{i:05}.bin"), 10, "autonomi://dm", 10))
        .collect();
    catalog.upsert_objects("heavy-2", heavy_2, &mut quota);

    assert!(catalog.add_bucket_local("light-active").unwrap());
    // heavy-1 (30k) + heavy-2 (25k) = 55k > 50k -> heavy-1 evicted, heavy-2 retained!
    assert!(
        catalog.inactive_cached_object_count() <= MAX_CACHED_INACTIVE_OBJECTS,
        "inactive cached object count {} must stay <= {}",
        catalog.inactive_cached_object_count(),
        MAX_CACHED_INACTIVE_OBJECTS
    );
    assert!(!catalog.has_inactive_bucket_entry("heavy-1"));
    assert!(catalog.has_inactive_bucket_entry("heavy-2"));
    assert_eq!(
        catalog.local_multi_bucket_used_bytes(),
        6_000 + 300_000 + 250_000
    );
    assert_eq!(quota.tenant_used_bytes(), Some(6_000 + 300_000 + 250_000));
    assert_eq!(quota.monthly_used_bytes(), Some(7_000 + 300_000 + 250_000));

    // `clear_cached_objects` clears all cached objects and evicted summaries
    catalog.clear_cached_objects();
    assert_eq!(catalog.inactive_bucket_count(), 0);
    assert_eq!(catalog.inactive_cached_object_count(), 0);
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 0);
    assert_eq!(catalog.local_counted_pending_uploads(), 0);
}

#[test]
fn test_bucket_catalog_evicted_aborted_restream_snapshot_merge_and_direct_mutations() {
    let seed_six_buckets = || {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(0),
            Some(0),
            Some(500_000),
            Some(0),
            None,
            None,
        );
        for idx in 0..6usize {
            let b = format!("b{idx}");
            if idx > 0 {
                assert!(catalog.add_bucket_local(&b).unwrap());
            }
            catalog.upsert_objects(
                &b,
                vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
                &mut quota,
            );
        }
        // b0 is evicted (1,000B, 1 pending); b1..b5 hold 5,000B, 5 pending.
        assert!(!catalog.has_inactive_bucket_entry("b0"));
        assert!(!catalog.all_buckets_tracked());
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.monthly_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(6));
        (catalog, quota)
    };

    // 1. Pre-sync switch away from un-streamed evicted b0 does not insert ghost cache entry or break all_buckets_tracked
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        assert!(!catalog.all_buckets_tracked());
        assert!(catalog.select_bucket_local("b5"));
        assert!(!catalog.has_inactive_bucket_entry("b0"));
        assert!(!catalog.all_buckets_tracked());
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.monthly_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(6));

        // Direct upsert on evicted inactive b0 tracks post-eviction local upload cleanly,
        // deduplicates a repeat upsert when active, and self-reconciles on full re-sync.
        catalog.upsert_objects(
            "b0",
            vec![make_obj("file_0.bin", 1_000, "spooled", 100)],
            &mut quota,
        );
        assert!(!catalog.all_buckets_tracked());
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 7_000);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 7);
        assert_eq!(catalog.local_counted_pending_uploads(), 7);
        assert_eq!(quota.tenant_used_bytes(), Some(7_000));
        assert_eq!(quota.monthly_used_bytes(), Some(7_000));
        assert_eq!(quota.pending_uploads(), Some(7));

        // Repeat upsert on evicted active b0 overwrites in place without triple-counting
        assert!(catalog.select_bucket_local("b0"));
        assert!(!catalog.all_buckets_tracked());
        catalog.upsert_objects(
            "b0",
            vec![make_obj("file_0.bin", 1_000, "spooled", 100)],
            &mut quota,
        );
        assert!(!catalog.all_buckets_tracked());
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 7_000);
        assert_eq!(quota.tenant_used_bytes(), Some(7_000));
        assert_eq!(quota.pending_uploads(), Some(7));

        // Full re-sync reconciles evicted summary back to authoritative 6,000B / 6 pending
        catalog.merge_snapshot_listing(
            vec![make_obj("file_0.bin", 1_000, "spooled", 100)],
            true,
            false,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.monthly_used_bytes(), Some(7_000));
        assert_eq!(quota.pending_uploads(), Some(6));
    }

    // 2. Aborted partial re-stream (`finish_page_sync(false)`) + re-eviction never double-counts
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("partial_a.bin", 400, "autonomi://dm-a", 150)],
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);
        assert!(!catalog.all_buckets_tracked());
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.monthly_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(6));

        // Switch away and push LRU to re-evict b0 -> summary must stay 1,000B / 1 pending (not 1,400B)
        assert!(catalog.select_bucket_local("b5"));
        for idx in 6..10usize {
            let b = format!("b{idx}");
            assert!(catalog.add_bucket_local(&b).unwrap());
            catalog.upsert_objects(
                &b,
                vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
                &mut quota,
            );
        }
        assert!(!catalog.has_inactive_bucket_entry("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 10_000);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 10);
        assert_eq!(catalog.local_counted_pending_uploads(), 10);
        assert_eq!(quota.tenant_used_bytes(), Some(10_000));
        assert_eq!(quota.monthly_used_bytes(), Some(10_000));
        assert_eq!(quota.pending_uploads(), Some(10));

        // Complete re-stream of b0 later reconciles cleanly without double-decrementing pending_uploads
        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_0.bin", 1_000, "spooled", 200)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
        // file_0.bin is still spooled -> promoted so pending_uploads stays 10 and commits cleanly once later
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 10_000);
        assert_eq!(catalog.local_counted_pending_uploads(), 10);
        assert_eq!(quota.pending_uploads(), Some(10));
        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 200)],
                &mut quota,
            ),
            1
        );
        assert_eq!(quota.pending_uploads(), Some(9));
    }

    // 3. `merge_snapshot_listing(objects_listed: true)` on evicted active bucket: normal, shrunken, and empty
    {
        // 3a. Normal snapshot (same bytes, committed)
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        assert!(catalog.has_evicted_summary("b0"));
        catalog.merge_snapshot_listing(
            vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 200)],
            true,
            false,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.monthly_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(5));
        // Switching to b0 evicted b1 (since 6 buckets > MAX_CACHED_INACTIVE_BUCKETS + 1);
        // deleting b1 leaves 5 tracked buckets so all_buckets_tracked() becomes true.
        assert!(!catalog.all_buckets_tracked());
        assert!(catalog.delete_bucket_local("b1", &mut quota).is_some());
        assert!(catalog.all_buckets_tracked());

        // 3b. Shrunken snapshot without prior /metrics refresh drops QuotaTracker by delta
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.merge_snapshot_listing(
            vec![make_obj("file_0.bin", 400, "autonomi://dm-0", 200)],
            true,
            false,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_400);
        assert_eq!(quota.tenant_used_bytes(), Some(5_400));
        assert_eq!(quota.monthly_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(5));

        // 3c. Shrunken snapshot WITH /metrics pre-applied does NOT double-subtract
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.prepare_pre_metrics_for_snapshot(true, true);
        quota.apply_snapshot_telemetry(None, Some(5_400), Some(5_400), None, Some(5), None, None);
        catalog.merge_snapshot_listing(
            vec![make_obj("file_0.bin", 400, "autonomi://dm-0", 200)],
            true,
            true,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_400);
        assert_eq!(quota.tenant_used_bytes(), Some(5_400));
        assert_eq!(quota.monthly_used_bytes(), Some(5_400));
        assert_eq!(quota.pending_uploads(), Some(5));

        // 3d. Empty snapshot clears evicted summary and reconciles QuotaTracker
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.merge_snapshot_listing(Vec::new(), true, false, &mut quota);
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_000);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.tenant_used_bytes(), Some(5_000));
        assert_eq!(quota.monthly_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(5));
    }
}

#[test]
fn test_bucket_catalog_evicted_aborted_partial_sync_with_metrics_snapshot_does_not_inflate() {
    let seed_evicted_b0 = || {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(0),
            Some(0),
            Some(500_000),
            Some(0),
            None,
            None,
        );
        for idx in 0..6usize {
            let b = format!("b{idx}");
            if idx > 0 {
                assert!(catalog.add_bucket_local(&b).unwrap());
            }
            catalog.upsert_objects(
                &b,
                vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
                &mut quota,
            );
        }
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("partial_a.bin", 400, "autonomi://dm-a", 150)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        (catalog, quota)
    };

    // Proof 1 exact case: empty remote snapshot after aborted partial sync + `/metrics` (5,000B)
    {
        let (mut catalog, mut quota) = seed_evicted_b0();
        catalog.prepare_pre_metrics_for_snapshot(true, true);
        quota.apply_snapshot_telemetry(None, Some(5_000), Some(5_000), None, Some(5), None, None);
        catalog.merge_snapshot_listing(Vec::new(), true, true, &mut quota);
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_000);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.tenant_used_bytes(), Some(5_000));
        assert_eq!(quota.monthly_used_bytes(), Some(5_000));
        assert_eq!(quota.pending_uploads(), Some(5));
    }

    // Proof 1 variant: non-empty partial remote snapshot (`keep.bin` 300B) after aborted partial sync + `/metrics` (5,300B)
    {
        let (mut catalog, mut quota) = seed_evicted_b0();
        catalog.prepare_pre_metrics_for_snapshot(true, true);
        quota.apply_snapshot_telemetry(None, Some(5_300), Some(5_300), None, Some(5), None, None);
        catalog.merge_snapshot_listing(
            vec![make_obj("keep.bin", 300, "autonomi://dm-keep", 200)],
            true,
            true,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_300);
        assert_eq!(quota.tenant_used_bytes(), Some(5_300));
        assert_eq!(quota.monthly_used_bytes(), Some(5_300));
        assert_eq!(quota.pending_uploads(), Some(5));
    }

    // Proof 1 variant: overlapping key (`partial_a.bin` 400B) + growth (`1,500B` > evicted `1,000B`) + `/metrics` (6,500B)
    {
        let (mut catalog, mut quota) = seed_evicted_b0();
        catalog.prepare_pre_metrics_for_snapshot(true, true);
        quota.apply_snapshot_telemetry(None, Some(6_500), Some(6_500), None, Some(5), None, None);
        catalog.merge_snapshot_listing(
            vec![
                make_obj("partial_a.bin", 400, "autonomi://dm-a", 200),
                make_obj("extra.bin", 1_100, "autonomi://dm-extra", 200),
            ],
            true,
            true,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.monthly_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(5));
    }

    // Proof 1 variant via deferred paged sync (`objects_listed = false` then `finish_page_sync(true)`)
    {
        let (mut catalog, mut quota) = seed_evicted_b0();
        catalog.prepare_pre_metrics_for_snapshot(true, false);
        quota.apply_snapshot_telemetry(None, Some(5_000), Some(5_000), None, Some(5), None, None);
        catalog.begin_page_sync();
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 0);
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_000);
        assert_eq!(quota.tenant_used_bytes(), Some(5_000));
        assert_eq!(quota.monthly_used_bytes(), Some(5_000));
    }

    // Evicted bucket with post-eviction local upload BEFORE `/metrics`, then both evicted & local replaced by `keep.bin` (300B)
    {
        let (mut catalog, mut quota) = seed_evicted_b0();
        catalog.upsert_objects(
            "b0",
            vec![make_obj("local_up.bin", 250, "spooled", 160)],
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_250);
        assert_eq!(quota.tenant_used_bytes(), Some(6_250));
        assert_eq!(quota.pending_uploads(), Some(7));

        catalog.prepare_pre_metrics_for_snapshot(true, true);
        quota.apply_snapshot_telemetry(None, Some(5_300), Some(5_300), None, Some(5), None, None);
        catalog.merge_snapshot_listing(
            vec![make_obj("keep.bin", 300, "autonomi://dm-keep", 200)],
            true,
            true,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_300);
        assert_eq!(quota.tenant_used_bytes(), Some(5_300));
        assert_eq!(quota.monthly_used_bytes(), Some(5_300));
        assert_eq!(quota.pending_uploads(), Some(5));
    }
}

#[test]
fn test_bucket_catalog_upsert_on_evicted_bucket_tracks_quota_and_pending_without_masking_or_drift()
{
    let seed_six_buckets = || {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(0),
            Some(0),
            Some(500_000),
            Some(0),
            None,
            None,
        );
        for idx in 0..6usize {
            let b = format!("b{idx}");
            if idx > 0 {
                assert!(catalog.add_bucket_local(&b).unwrap());
            }
            catalog.upsert_objects(
                &b,
                vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
                &mut quota,
            );
        }
        assert!(catalog.has_evicted_summary("b0"));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(6));
        (catalog, quota)
    };

    // Proof 2 Case A: Upload new key `new_up.bin` (500B, spooled) on active evicted `b0`, then re-sync keeping BOTH
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.upsert_objects(
            "b0",
            vec![make_obj("new_up.bin", 500, "spooled", 200)],
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 7);
        assert_eq!(catalog.local_counted_pending_uploads(), 7);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.monthly_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(7));

        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![
                make_obj("file_0.bin", 1_000, "spooled", 100),
                make_obj("new_up.bin", 500, "spooled", 200),
            ],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 2);
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 7);
        assert_eq!(catalog.local_counted_pending_uploads(), 7);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.monthly_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(7));

        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![
                    make_obj("file_0.bin", 1_000, "autonomi://dm-0", 100),
                    make_obj("new_up.bin", 500, "autonomi://dm-new", 200),
                ],
                &mut quota,
            ),
            2
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
    }

    // Proof 2 Case B: Upload new key `new_up.bin` (500B, spooled), then remote deleted `new_up.bin` (`[file_0.bin]` only)
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.upsert_objects(
            "b0",
            vec![make_obj("new_up.bin", 500, "spooled", 200)],
            &mut quota,
        );
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(7));

        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 100)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.monthly_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(5));
    }

    // Case C: Upload new key + `/metrics` + re-sync (both kept and remotely deleted)
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.upsert_objects(
            "b0",
            vec![make_obj("new_up.bin", 500, "spooled", 200)],
            &mut quota,
        );
        catalog.prepare_pre_metrics_for_snapshot(true, true);
        quota.apply_snapshot_telemetry(None, Some(6_500), Some(6_500), None, Some(7), None, None);
        catalog.merge_snapshot_listing(
            vec![
                make_obj("file_0.bin", 1_000, "spooled", 100),
                make_obj("new_up.bin", 500, "spooled", 200),
            ],
            true,
            true,
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.monthly_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(7));

        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.upsert_objects(
            "b0",
            vec![make_obj("new_up.bin", 500, "spooled", 200)],
            &mut quota,
        );
        catalog.prepare_pre_metrics_for_snapshot(true, true);
        quota.apply_snapshot_telemetry(None, Some(6_000), Some(6_000), None, Some(6), None, None);
        catalog.merge_snapshot_listing(
            vec![make_obj("file_0.bin", 1_000, "spooled", 100)],
            true,
            true,
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.monthly_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(6));
    }

    // Case D: Overwrite existing key from aborted stream (`partial_a.bin`) + overwrite post-eviction local key
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("partial_a.bin", 400, "autonomi://dm-a", 150)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));

        // Overwrite `partial_a.bin` locally (400B committed -> 700B spooled): +300B, +1 pending
        catalog.upsert_objects(
            "b0",
            vec![make_obj("partial_a.bin", 700, "spooled", 200)],
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_300);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 7);
        assert_eq!(catalog.local_counted_pending_uploads(), 7);
        assert_eq!(quota.tenant_used_bytes(), Some(6_300));
        assert_eq!(quota.pending_uploads(), Some(7));

        // Overwrite `partial_a.bin` again (700B -> 900B committed): +200B, -1 pending
        catalog.upsert_objects(
            "b0",
            vec![make_obj("partial_a.bin", 900, "autonomi://dm-a2", 250)],
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(6));

        // Re-sync with `[partial_a.bin (900B), file_0.bin (600B)]` stays 6,500B / 6 pending
        catalog.merge_snapshot_listing(
            vec![
                make_obj("partial_a.bin", 900, "autonomi://dm-a2", 250),
                make_obj("file_0.bin", 600, "spooled", 200),
            ],
            true,
            false,
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(6));
    }

    // Case E: Inactive evicted bucket upload + switch to `b0` + switch away + re-evict
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert_eq!(catalog.current_bucket(), "b5");
        assert!(catalog.has_evicted_summary("b0"));
        assert!(!catalog.has_inactive_bucket_entry("b0"));

        // Upload into inactive evicted `b0`
        catalog.upsert_objects(
            "b0",
            vec![make_obj("new_up.bin", 500, "spooled", 200)],
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 7);
        assert_eq!(catalog.local_counted_pending_uploads(), 7);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.monthly_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(7));

        // Switch to `b0`: `new_up.bin` is visible and counters stay 6,500 / 7
        assert!(catalog.select_bucket_local("b0"));
        assert_eq!(catalog.list_visible_objects_in_bucket("b0").len(), 1);
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_500);
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
        assert_eq!(quota.pending_uploads(), Some(7));

        // Switch back to `b5` and push LRU (`b6..b10`) to re-evict `b0` -> summary folds 1,000 + 500 = 1,500B, 2 pending
        assert!(catalog.select_bucket_local("b5"));
        for idx in 6..11usize {
            let b = format!("b{idx}");
            assert!(catalog.add_bucket_local(&b).unwrap());
            catalog.upsert_objects(
                &b,
                vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
                &mut quota,
            );
        }
        assert!(!catalog.has_inactive_bucket_entry("b0"));
        assert!(catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 11_500);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 12);
        assert_eq!(catalog.local_counted_pending_uploads(), 12);
        assert_eq!(quota.tenant_used_bytes(), Some(11_500));
        assert_eq!(quota.monthly_used_bytes(), Some(11_500));
        assert_eq!(quota.pending_uploads(), Some(12));

        // Full re-sync of `b0` later reconciles cleanly
        assert!(catalog.select_bucket_local("b0"));
        catalog.merge_snapshot_listing(
            vec![
                make_obj("file_0.bin", 1_000, "spooled", 100),
                make_obj("new_up.bin", 500, "autonomi://dm-new", 200),
            ],
            true,
            false,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 11_500);
        assert_eq!(catalog.local_counted_pending_uploads(), 11);
        assert_eq!(quota.tenant_used_bytes(), Some(11_500));
        assert_eq!(quota.pending_uploads(), Some(11));
    }

    // Case F: `remove_keys` on post-eviction local upload and aborted remote key + shrunken remote without `/metrics`
    {
        let (mut catalog, mut quota) = seed_six_buckets();
        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("keep.bin", 800, "autonomi://dm-keep", 150)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);

        catalog.upsert_objects(
            "b0",
            vec![make_obj("local_tmp.bin", 300, "spooled", 200)],
            &mut quota,
        );
        assert_eq!(quota.tenant_used_bytes(), Some(6_300));
        assert_eq!(quota.pending_uploads(), Some(7));

        let mut rm = HashSet::new();
        rm.insert("local_tmp.bin".to_string());
        assert_eq!(catalog.remove_keys("b0", &rm, &mut quota), 1);
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
        assert_eq!(quota.pending_uploads(), Some(6));

        // Re-sync without `/metrics` where `keep.bin` shrank from 800B -> 200B: must land at 5,200 (not 4,600!)
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("keep.bin", 200, "autonomi://dm-keep", 250)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
        assert_eq!(catalog.local_multi_bucket_used_bytes(), 5_200);
        assert_eq!(quota.tenant_used_bytes(), Some(5_200));
        assert_eq!(quota.monthly_used_bytes(), Some(6_300));
        assert_eq!(quota.pending_uploads(), Some(5));
    }
}

#[test]
fn test_bucket_catalog_evicted_aborted_spooled_restream_overwrite_and_delete_preserves_pending_invariant(
) {
    let seed_aborted_evicted_b0 = || {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(0),
            Some(0),
            Some(500_000),
            Some(0),
            None,
            None,
        );
        for idx in 0..6usize {
            let b = format!("b{idx}");
            if idx > 0 {
                assert!(catalog.add_bucket_local(&b).unwrap());
            }
            catalog.upsert_objects(
                &b,
                vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
                &mut quota,
            );
        }
        assert!(catalog.has_evicted_summary("b0"));
        assert_eq!(quota.pending_uploads(), Some(6));
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );

        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_0.bin", 1_000, "spooled", 150)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.is_unverified_listed_pending("b0", "file_0.bin"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(quota.pending_uploads(), Some(6));
        (catalog, quota)
    };

    // Case A: Re-uploading `file_0.bin` locally in Fast Mode (`"spooled"`) via `upsert_objects`
    // must keep `quota.pending_uploads() == Some(6)` (active and inactive targets).
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        catalog.upsert_objects(
            "b0",
            vec![make_obj("file_0.bin", 1_000, "spooled", 200)],
            &mut quota,
        );
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert_eq!(quota.pending_uploads(), Some(6));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    }
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        assert!(catalog.select_bucket_local("b5"));
        catalog.upsert_objects(
            "b0",
            vec![make_obj("file_0.bin", 1_000, "spooled", 200)],
            &mut quota,
        );
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert_eq!(quota.pending_uploads(), Some(6));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    }

    // Case B: Overwriting `file_0.bin` with a committed upload (`"autonomi://dm"`) via `upsert_objects`
    // must drop `quota.pending_uploads()` to `Some(5)` (active and inactive targets).
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        catalog.upsert_objects(
            "b0",
            vec![make_obj("file_0.bin", 1_000, "autonomi://dm", 200)],
            &mut quota,
        );
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    }
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        assert!(catalog.select_bucket_local("b5"));
        catalog.upsert_objects(
            "b0",
            vec![make_obj("file_0.bin", 1_000, "autonomi://dm", 200)],
            &mut quota,
        );
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    }

    // Case C: Deleting `file_0.bin` via `remove_keys` and via `remove_prefix`
    // must drop `quota.pending_uploads()` to `Some(5)` (active and inactive targets).
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        let mut rm = HashSet::new();
        rm.insert("file_0.bin".to_string());
        assert_eq!(catalog.remove_keys("b0", &rm, &mut quota), 1);
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(5_000));
    }
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        assert!(catalog.select_bucket_local("b5"));
        let mut rm = HashSet::new();
        rm.insert("file_0.bin".to_string());
        assert_eq!(catalog.remove_keys("b0", &rm, &mut quota), 1);
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(5_000));
    }
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        assert_eq!(catalog.remove_prefix("b0", "file_", &mut quota), 1);
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(5_000));
    }
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        assert!(catalog.select_bucket_local("b5"));
        assert_eq!(catalog.remove_prefix("b0", "file_", &mut quota), 1);
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(5_000));
    }
}

#[test]
fn test_bucket_catalog_evicted_aborted_spooled_restream_apply_datamap_updates_preserves_pending_invariant(
) {
    let seed_aborted_evicted_b0 = || {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(0),
            Some(0),
            Some(500_000),
            Some(0),
            None,
            None,
        );
        for idx in 0..6usize {
            let b = format!("b{idx}");
            if idx > 0 {
                assert!(catalog.add_bucket_local(&b).unwrap());
            }
            catalog.upsert_objects(
                &b,
                vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
                &mut quota,
            );
        }
        assert!(catalog.has_evicted_summary("b0"));
        assert_eq!(quota.pending_uploads(), Some(6));
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );

        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_0.bin", 1_000, "spooled", 150)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.is_unverified_listed_pending("b0", "file_0.bin"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(quota.pending_uploads(), Some(6));
        (catalog, quota)
    };

    // Case A: Active `b0` with evicted summary commits `file_0.bin` via `apply_datamap_updates`,
    // then is re-evicted. Pending uploads and quota must drop cleanly from 6 to 5 and stay 5.
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 200)],
                &mut quota,
            ),
            1
        );
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));

        // Subsequent re-eviction of `b0` must keep `pending_uploads == 5`.
        for idx in 6..=10usize {
            assert!(catalog.add_bucket_local(&format!("b{idx}")).unwrap());
        }
        assert!(!catalog.has_inactive_bucket_entry("b0"));
        assert!(catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));

        // Calling `apply_datamap_updates` on a completely evicted bucket (absent from `objects`
        // and `bucket_objects`) must be a safe no-op.
        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0-dup", 300)],
                &mut quota,
            ),
            0
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
    }

    // Case B: Inactive `b0` (after switching back to `b5`) with evicted summary commits `file_0.bin`
    // via `apply_datamap_updates`, then is re-evicted.
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        assert!(catalog.select_bucket_local("b5"));
        assert!(catalog.has_inactive_bucket_entry("b0"));
        assert!(catalog.has_evicted_summary("b0"));

        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 200)],
                &mut quota,
            ),
            1
        );
        assert!(
            catalog.local_counted_pending_uploads() <= catalog.local_multi_bucket_pending_uploads()
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));

        // Re-evict `b0` from `bucket_objects` and verify no stale pending count returns.
        for idx in 6..=10usize {
            assert!(catalog.add_bucket_local(&format!("b{idx}")).unwrap());
        }
        assert!(!catalog.has_inactive_bucket_entry("b0"));
        assert!(catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    }

    // Case C: Post-eviction local upload in `b0` commits via `apply_datamap_updates` without
    // double-deducting `evicted_bucket_summaries["b0"]`, then remote `file_0.bin` commits.
    {
        let (mut catalog, mut quota) = seed_aborted_evicted_b0();
        catalog.upsert_objects(
            "b0",
            vec![make_obj("local_new.bin", 500, "spooled", 180)],
            &mut quota,
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 7);
        assert_eq!(catalog.local_counted_pending_uploads(), 7);
        assert_eq!(quota.pending_uploads(), Some(7));

        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("local_new.bin", 500, "autonomi://dm-local", 200)],
                &mut quota,
            ),
            1
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 6);
        assert_eq!(catalog.local_counted_pending_uploads(), 6);
        assert_eq!(quota.pending_uploads(), Some(6));

        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 210)],
                &mut quota,
            ),
            1
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 5);
        assert_eq!(catalog.local_counted_pending_uploads(), 5);
        assert_eq!(quota.pending_uploads(), Some(5));
        assert_eq!(quota.tenant_used_bytes(), Some(6_500));
    }
}

#[test]
fn test_bucket_catalog_evicted_unverified_pending_preserved_across_other_bucket_mutations_and_resync(
) {
    // Seed b0 with an unverified listed pending object (`total_pending = 1, counted_pending = 0`),
    // b1 with a stale unverified listed pending object (`file_1.bin`), and b2..b5 with committed
    // objects so b0 is evicted from `bucket_objects` into `evicted_bucket_summaries` while
    // `quota.pending_uploads()` equals `Some(1)`.
    let seed_evicted_unverified_b0_and_b1 = || {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(1_000),
            Some(1_000),
            Some(500_000),
            Some(1),
            None,
            None,
        );
        catalog.merge_snapshot_listing(
            vec![make_obj("file_0.bin", 1_000, "spooled", 100)],
            true,
            true,
            &mut quota,
        );
        assert!(catalog.is_unverified_listed_pending("b0", "file_0.bin"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 1);
        assert_eq!(catalog.local_counted_pending_uploads(), 0);
        assert_eq!(quota.pending_uploads(), Some(1));

        assert!(catalog.add_bucket_local("b1").unwrap());
        catalog.merge_snapshot_listing(
            vec![make_obj("file_1.bin", 1_000, "spooled", 100)],
            true,
            true,
            &mut quota,
        );
        assert!(catalog.is_unverified_listed_pending("b1", "file_1.bin"));

        for idx in 2..6usize {
            let b = format!("b{idx}");
            assert!(catalog.add_bucket_local(&b).unwrap());
            catalog.merge_snapshot_listing(
                vec![make_obj(
                    &format!("file_{idx}.bin"),
                    1_000,
                    &format!("autonomi://dm-{idx}"),
                    100,
                )],
                true,
                true,
                &mut quota,
            );
        }

        // b0 was evicted with `total_pending == 1, counted_pending == 0`; b1 remains cached.
        assert!(!catalog.has_inactive_bucket_entry("b0"));
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.has_inactive_bucket_entry("b1"));
        assert!(!catalog.is_unverified_listed_pending("b0", "file_0.bin"));
        assert!(catalog.is_unverified_listed_pending("b1", "file_1.bin"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 2);
        assert_eq!(catalog.local_counted_pending_uploads(), 0);
        assert_eq!(quota.pending_uploads(), Some(1));
        (catalog, quota)
    };

    // 1. b1 commits `file_1.bin` via `apply_datamap_updates` -> `quota.pending_uploads()` stays `Some(1)`,
    //    then b0 re-syncs via `merge_snapshot_listing` with committed `file_0.bin` -> drops to `Some(0)`.
    {
        let (mut catalog, mut quota) = seed_evicted_unverified_b0_and_b1();
        assert!(catalog.select_bucket_local("b1"));
        assert_eq!(
            catalog.apply_datamap_updates(
                "b1",
                vec![make_obj("file_1.bin", 1_000, "autonomi://dm-1", 200)],
                &mut quota,
            ),
            1
        );
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 1);
        assert_eq!(catalog.local_counted_pending_uploads(), 0);
        assert_eq!(
            quota.pending_uploads(),
            Some(1),
            "committing b1's unverified object must preserve evicted b0's pending upload"
        );

        assert!(catalog.select_bucket_local("b0"));
        catalog.merge_snapshot_listing(
            vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 250)],
            true,
            false,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 0);
        assert_eq!(catalog.local_counted_pending_uploads(), 0);
        assert_eq!(quota.pending_uploads(), Some(0));
    }

    // 2. b1 deletes `file_1.bin` via `remove_keys` -> `quota.pending_uploads()` stays `Some(1)`,
    //    then b0 re-syncs still-spooled `file_0.bin` via `finish_page_sync(true)` -> stays `Some(1)`,
    //    and finally commits `file_0.bin` -> drops to `Some(0)`.
    {
        let (mut catalog, mut quota) = seed_evicted_unverified_b0_and_b1();
        assert!(catalog.select_bucket_local("b1"));
        let rm = HashSet::from(["file_1.bin".to_string()]);
        assert_eq!(catalog.remove_keys("b1", &rm, &mut quota), 1);
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 1);
        assert_eq!(catalog.local_counted_pending_uploads(), 0);
        assert_eq!(
            quota.pending_uploads(),
            Some(1),
            "deleting b1's unverified object must preserve evicted b0's pending upload"
        );

        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_0.bin", 1_000, "spooled", 200)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
        assert!(!catalog.has_evicted_summary("b0"));
        assert!(catalog.is_unverified_listed_pending("b0", "file_0.bin"));
        assert_eq!(quota.pending_uploads(), Some(1));

        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 250)],
                &mut quota,
            ),
            1
        );
        assert_eq!(quota.pending_uploads(), Some(0));
    }

    // 3. b1 refreshes `file_1.bin` to committed via `merge_gateway_page` (`merge_normalized_remote_records`)
    //    -> `quota.pending_uploads()` stays `Some(1)`, then b0 re-syncs via `finish_page_sync(true)` with
    //    committed `file_0.bin` -> drops cleanly to `Some(0)`.
    {
        let (mut catalog, mut quota) = seed_evicted_unverified_b0_and_b1();
        assert!(catalog.select_bucket_local("b1"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_1.bin", 1_000, "autonomi://dm-1", 200)],
            &mut quota,
        );
        assert_eq!(
            quota.pending_uploads(),
            Some(1),
            "refreshing b1's unverified object via merge_gateway_page must preserve evicted b0's pending upload"
        );
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
        assert_eq!(quota.pending_uploads(), Some(1));

        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_0.bin", 1_000, "autonomi://dm-0", 250)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 1);
        assert!(!catalog.has_evicted_summary("b0"));
        assert_eq!(quota.pending_uploads(), Some(0));
    }

    // 4. Deleting evicted b0 via `delete_bucket_local` preserves b1's unverified upload if present,
    //    and drops `quota.pending_uploads()` to `Some(0)` once no unverified uploads remain.
    {
        let (mut catalog, mut quota) = seed_evicted_unverified_b0_and_b1();
        assert!(catalog.delete_bucket_local("b0", &mut quota).is_some());
        assert_eq!(
            quota.pending_uploads(),
            Some(1),
            "deleting evicted b0 while b1 still has an unverified key must keep pending_uploads == 1"
        );
        assert_eq!(
            catalog.apply_datamap_updates(
                "b1",
                vec![make_obj("file_1.bin", 1_000, "autonomi://dm-1", 200)],
                &mut quota,
            ),
            1
        );
        assert_eq!(quota.pending_uploads(), Some(0));

        // Deleting evicted b0 when it holds the sole remaining unverified pending upload drops 1 -> 0.
        let (mut catalog2, mut quota2) = seed_evicted_unverified_b0_and_b1();
        let rm = HashSet::from(["file_1.bin".to_string()]);
        assert_eq!(catalog2.remove_keys("b1", &rm, &mut quota2), 1);
        assert_eq!(quota2.pending_uploads(), Some(1));
        assert!(catalog2.delete_bucket_local("b0", &mut quota2).is_some());
        assert_eq!(quota2.pending_uploads(), Some(0));
    }

    // 5. Evicted b0 with BOTH counted and unverified pending uploads (`total_pending = 2, counted_pending = 1`)
    //    while another bucket remains evicted reconciles `2 -> 0` cleanly on re-sync.
    {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(1_000),
            Some(1_000),
            Some(500_000),
            Some(1),
            None,
            None,
        );
        catalog.merge_snapshot_listing(
            vec![make_obj("unv_0.bin", 1_000, "spooled", 100)],
            true,
            true,
            &mut quota,
        );
        catalog.upsert_objects(
            "b0",
            vec![make_obj("counted_0.bin", 500, "spooled", 110)],
            &mut quota,
        );
        assert_eq!(quota.pending_uploads(), Some(2));

        for idx in 1..6usize {
            let b = format!("b{idx}");
            assert!(catalog.add_bucket_local(&b).unwrap());
            catalog.merge_snapshot_listing(
                vec![make_obj(
                    &format!("file_{idx}.bin"),
                    1_000,
                    &format!("autonomi://dm-{idx}"),
                    100,
                )],
                true,
                true,
                &mut quota,
            );
        }
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.select_bucket_local("b0"));
        // Switching to b0 evicted b1, so `all_buckets_tracked()` remains false after b0 re-syncs.
        catalog.merge_snapshot_listing(
            vec![
                make_obj("unv_0.bin", 1_000, "autonomi://dm-u0", 200),
                make_obj("counted_0.bin", 500, "autonomi://dm-c0", 200),
            ],
            true,
            false,
            &mut quota,
        );
        assert!(!catalog.has_evicted_summary("b0"));
        assert!(!catalog.all_buckets_tracked());
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 0);
        assert_eq!(catalog.local_counted_pending_uploads(), 0);
        assert_eq!(quota.pending_uploads(), Some(0));
    }

    // 6. Aborted partial re-stream on evicted b0 (`total_pending = 2, counted_pending = 0`, partial page
    //    lists `file_0a.bin`) plus unverified `file_1.bin` in b1: `promote_unverified_pending_keys` does
    //    not double-subtract evicted count when b0 commits `file_0a.bin` (`quota = 2 -> 2` or `3 -> 2`).
    {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(2_000),
            Some(2_000),
            Some(500_000),
            Some(2),
            None,
            None,
        );
        catalog.merge_snapshot_listing(
            vec![
                make_obj("file_0a.bin", 1_000, "spooled", 100),
                make_obj("file_0b.bin", 1_000, "spooled", 100),
            ],
            true,
            true,
            &mut quota,
        );
        for idx in 2..6usize {
            let b = format!("b{idx}");
            assert!(catalog.add_bucket_local(&b).unwrap());
        }
        assert!(catalog.add_bucket_local("b1").unwrap());
        catalog.merge_snapshot_listing(
            vec![make_obj("file_1.bin", 1_000, "spooled", 100)],
            true,
            true,
            &mut quota,
        );
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.select_bucket_local("b0"));
        assert!(catalog.has_inactive_bucket_entry("b1"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("file_0a.bin", 1_000, "spooled", 150)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);

        // b0 has `total_pending = 2, counted_pending = 0`; b1 has `file_1.bin` unverified (total = 3).
        // With `quota.pending_uploads() == Some(2)`, committing `file_0a.bin` must keep `Some(2)`
        // (for `file_0b.bin` and `file_1.bin`) rather than dropping to `Some(1)`.
        assert_eq!(
            catalog.apply_datamap_updates(
                "b0",
                vec![make_obj("file_0a.bin", 1_000, "autonomi://dm-0a", 200)],
                &mut quota,
            ),
            1
        );
        assert_eq!(quota.pending_uploads(), Some(2));

        // Now b0 has 1 evicted unverified (`file_0b.bin`) and b1 has 1 (`file_1.bin`).
        // Committing `file_1.bin` must keep `Some(1)` for `file_0b.bin`.
        assert_eq!(
            catalog.apply_datamap_updates(
                "b1",
                vec![make_obj("file_1.bin", 1_000, "autonomi://dm-1", 200)],
                &mut quota,
            ),
            1
        );
        assert_eq!(quota.pending_uploads(), Some(1));

        // Re-syncing b0 with committed `file_0b.bin` drops `Some(1)` -> `Some(0)`.
        catalog.merge_snapshot_listing(
            vec![
                make_obj("file_0a.bin", 1_000, "autonomi://dm-0a", 200),
                make_obj("file_0b.bin", 1_000, "autonomi://dm-0b", 200),
            ],
            true,
            false,
            &mut quota,
        );
        assert_eq!(quota.pending_uploads(), Some(0));
    }
}

#[test]
fn test_bucket_catalog_evicted_mixed_pending_partial_restream_remove_and_upsert_reconciles_quota() {
    let seed_mixed_evicted_b0 = |unvisited_server_pending: Option<u64>| {
        let mut catalog = BucketCatalogStore::new("b0".into());
        let mut quota = QuotaTracker::new();
        let initial_remote_pending = 1 + unvisited_server_pending.unwrap_or(0);
        quota.apply_snapshot_telemetry(
            Some(1_000_000),
            Some(1_000),
            Some(1_000),
            Some(500_000),
            Some(initial_remote_pending),
            None,
            None,
        );
        // 1 unverified remote pending + 1 counted local pending -> evicted { total_pending: 2, counted_pending: 1 }
        catalog.merge_snapshot_listing(
            vec![make_obj("sub/file_0a.bin", 1_000, "spooled", 100)],
            true,
            true,
            &mut quota,
        );
        catalog.upsert_objects(
            "b0",
            vec![make_obj("file_0b.bin", 500, "spooled", 110)],
            &mut quota,
        );
        assert_eq!(quota.pending_uploads(), Some(initial_remote_pending + 1));

        for idx in 1..6usize {
            let b = format!("b{idx}");
            assert!(catalog.add_bucket_local(&b).unwrap());
            catalog.merge_snapshot_listing(
                vec![make_obj(
                    &format!("file_{idx}.bin"),
                    1_000,
                    &format!("autonomi://dm-{idx}"),
                    100,
                )],
                true,
                true,
                &mut quota,
            );
        }
        if unvisited_server_pending.is_some() {
            catalog.add_remote_buckets(["b_unvisited"]);
        }
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.select_bucket_local("b0"));
        catalog.begin_page_sync();
        catalog.merge_gateway_page(
            vec![make_obj("sub/file_0a.bin", 1_000, "spooled", 150)],
            &mut quota,
        );
        assert_eq!(catalog.finish_page_sync(false, false, &mut quota), 1);
        assert!(catalog.has_evicted_summary("b0"));
        assert!(catalog.is_unverified_listed_pending("b0", "sub/file_0a.bin"));
        assert_eq!(catalog.local_multi_bucket_pending_uploads(), 2);
        assert_eq!(catalog.local_counted_pending_uploads(), 1);
        assert_eq!(quota.pending_uploads(), Some(initial_remote_pending + 1));
        (catalog, quota)
    };

    for unvisited_pending in [None, Some(0), Some(1)] {
        let extra = unvisited_pending.unwrap_or(0);
        // When an unvisited bucket contributes `extra == 1` to `quota.pending_uploads()`,
        // `promote_unverified_pending_keys` promotes `sub/file_0a.bin` using `evicted.counted_pending`
        // before deletion/overwrite, leaving `evicted.counted_pending == 0` until full re-sync.
        let expected_counted_after_resolve = if extra > 0 { 0 } else { 1 };

        // 1. remove_keys on unverified partial-stream key: 2+extra -> 1+extra immediately, 0+extra on full re-sync
        {
            let (mut catalog, mut quota) = seed_mixed_evicted_b0(unvisited_pending);
            let rm = HashSet::from(["sub/file_0a.bin".to_string()]);
            assert_eq!(catalog.remove_keys("b0", &rm, &mut quota), 1);
            assert!(!catalog.is_unverified_listed_pending("b0", "sub/file_0a.bin"));
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 1);
            assert_eq!(
                catalog.local_counted_pending_uploads(),
                expected_counted_after_resolve
            );
            assert_eq!(quota.pending_uploads(), Some(1 + extra));

            catalog.merge_snapshot_listing(
                vec![make_obj("file_0b.bin", 500, "autonomi://dm-0b", 200)],
                true,
                false,
                &mut quota,
            );
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 0);
            assert_eq!(catalog.local_counted_pending_uploads(), 0);
            assert_eq!(quota.pending_uploads(), Some(extra));
        }

        // 2. remove_prefix on unverified partial-stream key: 2+extra -> 1+extra immediately, 0+extra on full re-sync
        {
            let (mut catalog, mut quota) = seed_mixed_evicted_b0(unvisited_pending);
            assert_eq!(catalog.remove_prefix("b0", "sub/", &mut quota), 1);
            assert!(!catalog.is_unverified_listed_pending("b0", "sub/file_0a.bin"));
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 1);
            assert_eq!(
                catalog.local_counted_pending_uploads(),
                expected_counted_after_resolve
            );
            assert_eq!(quota.pending_uploads(), Some(1 + extra));

            catalog.merge_snapshot_listing(
                vec![make_obj("file_0b.bin", 500, "autonomi://dm-0b", 200)],
                true,
                false,
                &mut quota,
            );
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 0);
            assert_eq!(catalog.local_counted_pending_uploads(), 0);
            assert_eq!(quota.pending_uploads(), Some(extra));
        }

        // 3. committed upsert_objects on unverified partial-stream key: 2+extra -> 1+extra immediately, 0+extra on full re-sync
        {
            let (mut catalog, mut quota) = seed_mixed_evicted_b0(unvisited_pending);
            assert_eq!(
                catalog.upsert_objects(
                    "b0",
                    vec![make_obj("sub/file_0a.bin", 1_000, "autonomi://dm-0a", 200)],
                    &mut quota,
                ),
                1
            );
            assert!(!catalog.is_unverified_listed_pending("b0", "sub/file_0a.bin"));
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 1);
            assert_eq!(
                catalog.local_counted_pending_uploads(),
                expected_counted_after_resolve
            );
            assert_eq!(quota.pending_uploads(), Some(1 + extra));

            catalog.merge_snapshot_listing(
                vec![
                    make_obj("sub/file_0a.bin", 1_000, "autonomi://dm-0a", 200),
                    make_obj("file_0b.bin", 500, "autonomi://dm-0b", 200),
                ],
                true,
                false,
                &mut quota,
            );
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 0);
            assert_eq!(catalog.local_counted_pending_uploads(), 0);
            assert_eq!(quota.pending_uploads(), Some(extra));
        }

        // 4. spooled upsert_objects overwriting unverified partial-stream key: keeps 2+extra immediately,
        //    drops to 1+extra when file_0b.bin commits on full re-sync, and 0+extra when sub/file_0a.bin commits.
        {
            let (mut catalog, mut quota) = seed_mixed_evicted_b0(unvisited_pending);
            assert_eq!(
                catalog.upsert_objects(
                    "b0",
                    vec![make_obj("sub/file_0a.bin", 1_200, "spooled", 200)],
                    &mut quota,
                ),
                1
            );
            assert!(!catalog.is_unverified_listed_pending("b0", "sub/file_0a.bin"));
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 2);
            assert_eq!(
                catalog.local_counted_pending_uploads(),
                expected_counted_after_resolve + 1
            );
            assert_eq!(quota.pending_uploads(), Some(2 + extra));

            // Full re-sync where `file_0b.bin` is committed and `sub/file_0a.bin` is still spooled
            catalog.merge_snapshot_listing(
                vec![
                    make_obj("sub/file_0a.bin", 1_200, "spooled", 200),
                    make_obj("file_0b.bin", 500, "autonomi://dm-0b", 200),
                ],
                true,
                false,
                &mut quota,
            );
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 1);
            assert_eq!(catalog.local_counted_pending_uploads(), 1);
            assert_eq!(quota.pending_uploads(), Some(1 + extra));

            // Full re-sync once `sub/file_0a.bin` also commits
            catalog.merge_snapshot_listing(
                vec![
                    make_obj("sub/file_0a.bin", 1_200, "autonomi://dm-0a-new", 250),
                    make_obj("file_0b.bin", 500, "autonomi://dm-0b", 200),
                ],
                true,
                false,
                &mut quota,
            );
            assert_eq!(catalog.local_multi_bucket_pending_uploads(), 0);
            assert_eq!(catalog.local_counted_pending_uploads(), 0);
            assert_eq!(quota.pending_uploads(), Some(extra));
        }
    }
}

#[test]
fn test_quota_tracker_cumulative_monthly_ignores_deletes_and_resets_on_authoritative_refresh() {
    let mut catalog = BucketCatalogStore::new("b-main".into());
    assert!(catalog.add_bucket_local("b-extra").unwrap());
    let mut quota = QuotaTracker::new();

    // Seed baseline from authoritative gateway telemetry.
    quota.apply_snapshot_telemetry(
        Some(100_000),
        Some(1_000),
        Some(2_000),
        Some(50_000),
        Some(0),
        None,
        None,
    );
    assert_eq!(quota.tenant_used_bytes(), Some(1_000));
    assert_eq!(quota.monthly_used_bytes(), Some(2_000));

    // 1. Direct delta: growth increments both; shrink decrements tenant_used_bytes ONLY.
    quota.adjust_local_quota_delta(100, 350);
    assert_eq!(quota.tenant_used_bytes(), Some(1_250));
    assert_eq!(quota.monthly_used_bytes(), Some(2_250));
    quota.adjust_local_quota_delta(350, 50);
    assert_eq!(quota.tenant_used_bytes(), Some(950));
    assert_eq!(quota.monthly_used_bytes(), Some(2_250));

    // Re-seed clean catalog-aligned baseline for BucketCatalogStore mutation checks.
    quota.apply_snapshot_telemetry(
        Some(100_000),
        Some(0),
        Some(500),
        Some(50_000),
        Some(0),
        None,
        None,
    );

    // 2. Upload (`after_local > before_local`) increments both tenant_used_bytes and monthly_used_bytes.
    catalog.upsert_objects(
        "b-main",
        vec![
            make_obj("solo.bin", 400, "autonomi://dm1", 10),
            make_obj("dir/a.bin", 300, "autonomi://dm2", 11),
            make_obj("dir/b.bin", 200, "autonomi://dm3", 12),
            make_obj("shrink.bin", 500, "autonomi://dm4", 13),
        ],
        &mut quota,
    );
    catalog.upsert_objects(
        "b-extra",
        vec![make_obj("bucket_item.bin", 600, "autonomi://dm5", 14)],
        &mut quota,
    );
    assert_eq!(quota.tenant_used_bytes(), Some(2_000));
    assert_eq!(quota.monthly_used_bytes(), Some(2_500));

    // 3. Shrinking overwrite (`before_local > after_local`): tenant_used_bytes drops 350B, monthly stays 2_500.
    catalog.upsert_objects(
        "b-main",
        vec![make_obj("shrink.bin", 150, "autonomi://dm4-v2", 15)],
        &mut quota,
    );
    assert_eq!(quota.tenant_used_bytes(), Some(1_650));
    assert_eq!(quota.monthly_used_bytes(), Some(2_500));

    // 4. Object delete (`remove_keys`): tenant_used_bytes drops 400B, monthly stays 2_500.
    let mut rm = HashSet::new();
    rm.insert("solo.bin".to_string());
    assert_eq!(catalog.remove_keys("b-main", &rm, &mut quota), 1);
    assert_eq!(quota.tenant_used_bytes(), Some(1_250));
    assert_eq!(quota.monthly_used_bytes(), Some(2_500));

    // 5. Folder delete (`remove_prefix`): tenant_used_bytes drops 500B, monthly stays 2_500.
    assert_eq!(catalog.remove_prefix("b-main", "dir/", &mut quota), 2);
    assert_eq!(quota.tenant_used_bytes(), Some(750));
    assert_eq!(quota.monthly_used_bytes(), Some(2_500));

    // 6. Bucket delete (`delete_bucket_local`): tenant_used_bytes drops 600B, monthly stays 2_500.
    assert!(catalog.delete_bucket_local("b-extra", &mut quota).is_some());
    assert_eq!(quota.tenant_used_bytes(), Some(150));
    assert_eq!(quota.monthly_used_bytes(), Some(2_500));

    // 7. Remote-delete prune (`finish_page_sync(true)`): tenant_used_bytes drops 150B to 0, monthly stays 2_500.
    catalog.begin_page_sync();
    assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 0);
    assert_eq!(quota.tenant_used_bytes(), Some(0));
    assert_eq!(quota.monthly_used_bytes(), Some(2_500));

    // 8. Authoritative snapshot/metrics refresh across UTC month rollover resets monthly_used_bytes cleanly.
    quota.apply_snapshot_telemetry(None, None, Some(0), None, None, None, None);
    assert_eq!(quota.monthly_used_bytes(), Some(0));

    quota.adjust_local_quota_delta(0, 128);
    assert_eq!(quota.monthly_used_bytes(), Some(128));
    quota.apply_metrics_status(
        &ConnectionStatus {
            is_connected: true,
            message: "ok".into(),
            spool_used_bytes: Some(0),
            spool_max_bytes: Some(1024),
            pending_uploads: Some(0),
            tenant_used_bytes: Some(0),
            tenant_quota_bytes: Some(100_000),
            tenant_monthly_used_bytes: Some(0),
            tenant_monthly_quota_bytes: Some(50_000),
        },
        false,
    );
    assert_eq!(quota.monthly_used_bytes(), Some(0));
}

// ---------------------------------------------------------------------------
// 32.5: Sorted key prefix index (`active_sorted_keys`), active-bucket ingest
// cap, and `O(S log N + F)` jump-seek `list_folders_and_files`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 32.9: UTC calendar-month rollover reconciliation in continuously open
// sessions (`monthly_used_bytes` must not accumulate Month 2 uploads onto a
// stale Month 1 `/metrics` baseline).
// ---------------------------------------------------------------------------

// Deterministic epoch-millis clock for `32.9` month-boundary tests
// (thread-local so parallel tests never observe each other's clock).
thread_local! {
    static TEST_MONTH_CLOCK_MS: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

fn test_month_clock_now() -> i64 {
    TEST_MONTH_CLOCK_MS.with(|c| c.get())
}

fn set_test_month_clock(year: i32, month: u8, day: u8, hour: u8) {
    let dt = crate::utc_time::UtcDateTime::from_ymd_hms(year, month, day, hour, 0, 0)
        .expect("valid test month-boundary timestamp");
    TEST_MONTH_CLOCK_MS.with(|c| c.set(dt.timestamp_millis()));
}

#[test]
fn test_quota_tracker_rolls_monthly_baseline_to_zero_on_utc_month_boundary() {
    // Baseline applied on 2026-01-31T23:59:00Z: 1_000 used, 2_000 monthly used.
    set_test_month_clock(2026, 1, 31, 23);
    let mut quota = QuotaTracker::new().with_clock(test_month_clock_now);
    quota.apply_snapshot_telemetry(
        Some(100_000),
        Some(1_000),
        Some(2_000),
        Some(50_000),
        Some(0),
        None,
        None,
    );
    assert_eq!(quota.monthly_used_bytes(), Some(2_000));

    // Same UTC month: optimistic deltas keep accumulating onto the baseline.
    quota.adjust_local_quota_delta(1_000, 1_500);
    assert_eq!(quota.tenant_used_bytes(), Some(1_500));
    assert_eq!(quota.monthly_used_bytes(), Some(2_500));

    // Clock crosses `2026-02-01T00:00:00Z` (gateway resets its monthly
    // counter): the next upload must roll the stale baseline to `0` and
    // accumulate ONLY the current-month delta.
    set_test_month_clock(2026, 2, 1, 0);
    quota.adjust_local_quota_delta(1_500, 2_000);
    assert_eq!(quota.tenant_used_bytes(), Some(2_000));
    assert_eq!(quota.monthly_used_bytes(), Some(500));

    // Quota reads before `/metrics` re-sync also report the rolled-over
    // counter (never the inflated previous-month value).
    let info = quota.compute_quota_info(2_000, 0, 0);
    assert_eq!(info.monthly_used_bytes, 500);

    // Authoritative `/metrics` re-fetch replaces the optimistic value.
    quota.apply_metrics_status(
        &ConnectionStatus {
            is_connected: true,
            message: "ok".into(),
            spool_used_bytes: Some(0),
            spool_max_bytes: Some(1024),
            pending_uploads: Some(0),
            tenant_used_bytes: Some(2_000),
            tenant_quota_bytes: Some(100_000),
            tenant_monthly_used_bytes: Some(7_700),
            tenant_monthly_quota_bytes: Some(50_000),
        },
        false,
    );
    assert_eq!(quota.monthly_used_bytes(), Some(7_700));
    assert_eq!(
        quota.compute_quota_info(2_000, 0, 0).monthly_used_bytes,
        7_700
    );
}

#[test]
fn test_quota_tracker_month_rollover_read_path_and_edge_cases() {
    set_test_month_clock(2026, 12, 31, 23);
    let mut quota = QuotaTracker::new().with_clock(test_month_clock_now);
    quota.apply_metrics_status(
        &ConnectionStatus {
            is_connected: true,
            message: "ok".into(),
            spool_used_bytes: Some(0),
            spool_max_bytes: Some(1024),
            pending_uploads: Some(0),
            tenant_used_bytes: Some(9_000),
            tenant_quota_bytes: Some(100_000),
            tenant_monthly_used_bytes: Some(9_000),
            tenant_monthly_quota_bytes: Some(50_000),
        },
        false,
    );
    assert_eq!(
        quota.compute_quota_info(9_000, 0, 0).monthly_used_bytes,
        9_000
    );

    // Year rollover `(2026, 12) -> (2027, 1)`: reads report `0` even with no
    // local uploads yet, and deletes never resurrect the stale baseline.
    set_test_month_clock(2027, 1, 1, 0);
    assert_eq!(quota.compute_quota_info(9_000, 0, 0).monthly_used_bytes, 0);
    quota.adjust_local_quota_delta(9_000, 8_000);
    assert_eq!(quota.tenant_used_bytes(), Some(8_000));
    // `32.14`: the getter itself reports `0` while the baseline is stale (the
    // raw previous-month field is still preserved internally — the next
    // upload below rolls it to `0 + 250`, not `9_250`).
    assert_eq!(quota.monthly_used_bytes(), Some(0));
    assert_eq!(quota.compute_quota_info(8_000, 0, 0).monthly_used_bytes, 0);

    // First current-month upload persists the roll to `0` + delta.
    quota.adjust_local_quota_delta(8_000, 8_250);
    assert_eq!(quota.monthly_used_bytes(), Some(250));

    // Backwards clock skew within the same month must NOT reset the baseline.
    set_test_month_clock(2026, 12, 31, 23);
    quota.adjust_local_quota_delta(8_250, 8_500);
    assert_eq!(quota.monthly_used_bytes(), Some(500));

    // `reset()` clears the month stamp so a fresh session re-stamps cleanly.
    quota.reset(false);
    assert_eq!(quota.monthly_used_bytes(), None);
    set_test_month_clock(2027, 2, 1, 0);
    quota.apply_snapshot_telemetry(None, Some(10), Some(10), None, None, None, None);
    assert_eq!(quota.monthly_used_bytes(), Some(10));
    assert_eq!(quota.compute_quota_info(10, 0, 0).monthly_used_bytes, 10);
}

#[test]
fn test_list_folders_and_files_jump_seek_matches_linear_semantics_at_100k_scale() {
    let mut catalog = BucketCatalogStore::new("vault-scale".into());
    let mut quota = QuotaTracker::new();

    // 500 subfolders x 198 deep nested keys = 99,000 subtree objects, plus 1,000
    // direct child files at the root prefix and 500 sibling keys that share the
    // subfolder name stem WITHOUT a trailing slash (must NOT be skipped by the
    // `'0'` (0x30) jump target immediately after `'/'` (0x2F)).
    let mut batch: Vec<ObjectMetadata> = Vec::new();
    for f in 0..500 {
        for d in 0..198 {
            batch.push(make_obj(
                &format!("folder{f:03}/deep/deeper/file{d:03}.bin"),
                10,
                "autonomi://dm",
                5,
            ));
        }
        batch.push(make_obj(
            &format!("folder{f:03}x.bin"),
            11,
            "autonomi://dm",
            5,
        ));
        if batch.len() >= 5_000 {
            catalog.upsert_objects("vault-scale", std::mem::take(&mut batch), &mut quota);
        }
    }
    for r in 0..1_000 {
        batch.push(make_obj(
            &format!("root_file{r:04}.bin"),
            12,
            "autonomi://dm",
            5,
        ));
    }
    catalog.upsert_objects("vault-scale", batch, &mut quota);

    assert_eq!(catalog.active_objects_len(), 100_500);
    assert!(catalog.active_sorted_keys_matches_objects());

    let listing = catalog.list_folders_and_files("");
    assert_eq!(listing.subfolders.len(), 500);
    assert_eq!(listing.subfolders[0], "folder000/");
    assert_eq!(listing.subfolders[499], "folder499/");
    // Direct child files: 1,000 root files + 500 `folderNNNx.bin` siblings.
    assert_eq!(listing.files.len(), 1_500);
    assert!(
        listing.files.windows(2).all(|w| w[0].key < w[1].key),
        "files must be yielded in sorted key order without a final sort_by"
    );
    assert!(listing.files.iter().any(|o| o.key == "folder000x.bin"));
    assert!(listing.files.iter().any(|o| o.key == "folder499x.bin"));
    assert!(listing.files.iter().any(|o| o.key == "root_file0999.bin"));
    assert!(
        listing.files.iter().all(|o| !o.key.contains("/deep/")),
        "nested subtree keys must never leak into the root listing"
    );

    // Nested prefix listing still resolves correctly through the range walk.
    let nested = catalog.list_folders_and_files("folder042/");
    assert_eq!(nested.subfolders, vec!["folder042/deep/".to_string()]);
    assert!(nested.files.is_empty());
    let deep = catalog.list_folders_and_files("folder042/deep/deeper/");
    assert_eq!(deep.files.len(), 198);
    assert!(deep.subfolders.is_empty());
}

#[test]
fn test_list_folders_and_files_sorted_output_with_out_of_order_insertions() {
    let mut catalog = BucketCatalogStore::new("vault-order".into());
    let mut quota = QuotaTracker::new();
    catalog.upsert_objects(
        "vault-order",
        vec![
            make_obj("zeta.txt", 1, "autonomi://dm", 1),
            make_obj("beta/inner/deep.bin", 2, "autonomi://dm", 1),
            make_obj("alpha.txt", 3, "autonomi://dm", 1),
            make_obj("beta.txt", 4, "autonomi://dm", 1),
            make_obj("beta/gamma.txt", 5, "autonomi://dm", 1),
            make_obj("alpha/one.txt", 6, "autonomi://dm", 1),
        ],
        &mut quota,
    );
    let listing = catalog.list_folders_and_files("");
    assert_eq!(
        listing.subfolders,
        vec!["alpha/".to_string(), "beta/".to_string()]
    );
    assert_eq!(
        listing
            .files
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        vec!["alpha.txt", "beta.txt", "zeta.txt"]
    );
}

#[test]
fn test_active_sorted_keys_index_stays_in_lockstep_across_mutations() {
    let mut catalog = BucketCatalogStore::new("vault-lock".into());
    let mut quota = QuotaTracker::new();
    assert!(catalog.active_sorted_keys_matches_objects());

    catalog.upsert_objects(
        "vault-lock",
        vec![
            make_obj("a/1.bin", 10, "autonomi://dm-a", 1),
            make_obj("a/2.bin", 20, "spooled", 1),
            make_obj("b/1.bin", 30, "autonomi://dm-b", 1),
            make_obj("top.bin", 40, "autonomi://dm-t", 1),
        ],
        &mut quota,
    );
    assert!(catalog.active_sorted_keys_matches_objects());

    // Overwrite existing key (no new index entry) + insert new key.
    catalog.upsert_objects(
        "vault-lock",
        vec![
            make_obj("a/1.bin", 15, "autonomi://dm-a2", 2),
            make_obj("c/1.bin", 50, "autonomi://dm-c", 2),
        ],
        &mut quota,
    );
    assert!(catalog.active_sorted_keys_matches_objects());

    // remove_keys + remove_prefix rebuild both indexes together.
    let mut doomed = HashSet::new();
    doomed.insert("top.bin".to_string());
    assert_eq!(catalog.remove_keys("vault-lock", &doomed, &mut quota), 1);
    assert!(catalog.active_sorted_keys_matches_objects());
    assert_eq!(catalog.remove_prefix("vault-lock", "b/", &mut quota), 1);
    assert!(catalog.active_sorted_keys_matches_objects());

    // Streamed page sync merge + complete prune.
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![
            make_obj("a/1.bin", 15, "autonomi://dm-a2", 3),
            make_obj("d/new.bin", 60, "", 3),
        ],
        &mut quota,
    );
    assert!(catalog.active_sorted_keys_matches_objects());
    catalog.finish_page_sync(true, false, &mut quota);
    assert!(catalog.active_sorted_keys_matches_objects());
    assert_eq!(catalog.active_objects_len(), 2);

    // Bucket switch preserves lockstep for both the parked and activated buckets.
    catalog.register_and_activate_bucket("vault-other");
    assert!(catalog.active_sorted_keys_matches_objects());
    catalog.upsert_objects(
        "vault-other",
        vec![make_obj("x/y.bin", 7, "autonomi://dm-x", 1)],
        &mut quota,
    );
    assert!(catalog.active_sorted_keys_matches_objects());
    catalog.select_bucket_local("vault-lock");
    assert!(catalog.active_sorted_keys_matches_objects());
    assert_eq!(catalog.active_objects_len(), 2);

    catalog.clear_cached_objects();
    assert!(catalog.active_sorted_keys_matches_objects());
    assert!(catalog.list_folders_and_files("").files.is_empty());
}

#[test]
fn test_active_bucket_ingest_cap_halts_cleanly_without_oom() {
    let mut catalog = BucketCatalogStore::new("vault-cap".into());
    let mut quota = QuotaTracker::new();
    catalog.set_test_active_bucket_ingest_cap(10);

    let page: Vec<ObjectMetadata> = (0..15)
        .map(|i| make_obj(&format!("obj{i:03}.bin"), 100, "autonomi://dm", 1))
        .collect();
    catalog.begin_page_sync();
    catalog.merge_gateway_page(page, &mut quota);

    // Ingestion halts exactly at the cap; the outcome is a clean diagnostic, not a trap.
    assert_eq!(catalog.active_objects_len(), 10);
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(catalog.active_sorted_keys_matches_objects());

    // Existing keys still merge/update in place even while capped.
    catalog.merge_gateway_page(
        vec![make_obj("obj000.bin", 250, "autonomi://dm-updated", 2)],
        &mut quota,
    );
    assert_eq!(catalog.active_objects_len(), 10);
    let updated = catalog
        .list_visible_objects_in_bucket("vault-cap")
        .into_iter()
        .find(|o| o.key == "obj000.bin")
        .expect("existing key must remain while capped");
    assert_eq!(updated.size_bytes, 250);

    // Removing objects below the cap clears the diagnostic and re-opens ingestion.
    let mut doomed = HashSet::new();
    doomed.insert("obj009.bin".to_string());
    assert_eq!(catalog.remove_keys("vault-cap", &doomed, &mut quota), 1);
    assert!(!catalog.is_active_bucket_ingest_capped());
    catalog.merge_gateway_page(
        vec![make_obj("obj100.bin", 100, "autonomi://dm", 3)],
        &mut quota,
    );
    assert_eq!(catalog.active_objects_len(), 10);
    assert!(catalog.active_sorted_keys_matches_objects());
}

#[test]
fn test_get_visible_object_in_bucket_point_lookup_active_and_inactive_buckets() {
    let mut catalog = BucketCatalogStore::new("b0".into());
    let mut quota = QuotaTracker::new();
    catalog.add_bucket_local("b1").unwrap();

    // Active bucket `b0`: point lookups resolve through `active_object_index`.
    catalog.upsert_objects(
        "b0",
        vec![
            make_obj("empty-dir/", 0, "autonomi://dm-dir", 10),
            make_obj("file.bin", 42, "spooled", 11),
        ],
        &mut quota,
    );
    let marker = catalog
        .get_visible_object_in_bucket("b0", "empty-dir/")
        .expect("active-bucket point lookup must hit");
    assert_eq!(marker.key, "empty-dir/");
    assert_eq!(marker.size_bytes, 0);
    assert_eq!(marker.data_map, "autonomi://dm-dir");
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b0", "file.bin")
            .map(|o| o.size_bytes),
        Some(42)
    );
    assert!(catalog
        .get_visible_object_in_bucket("b0", "missing/")
        .is_none());
    assert!(catalog
        .get_visible_object_in_bucket("no-such-bucket", "file.bin")
        .is_none());

    // Inactive bucket `b1`: cached-vector lookup, no full-catalog clone.
    catalog.upsert_objects(
        "b1",
        vec![make_obj("other/empty/", 0, "autonomi://dm-b1", 20)],
        &mut quota,
    );
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b1", "other/empty/")
            .map(|o| o.data_map),
        Some("autonomi://dm-b1".to_string())
    );
    assert!(catalog
        .get_visible_object_in_bucket("b1", "empty-dir/")
        .is_none());

    // Switching buckets keeps the O(1) active index correct for the new active bucket.
    assert!(catalog.select_bucket_local("b1"));
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b1", "other/empty/")
            .map(|o| o.key),
        Some("other/empty/".to_string())
    );
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b0", "file.bin")
            .map(|o| o.size_bytes),
        Some(42)
    );
}

#[test]
fn test_get_visible_object_in_bucket_hides_vault_canary_key() {
    let mut catalog = BucketCatalogStore::new("b0".into());
    let mut quota = QuotaTracker::new();
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![
            make_obj(VAULT_CANARY_OBJECT_KEY, 96, "autonomi://canary", 15),
            make_obj("docs/", 0, "autonomi://dm", 16),
        ],
        &mut quota,
    );
    catalog.finish_page_sync(true, false, &mut quota);

    assert!(catalog
        .get_visible_object_in_bucket("b0", VAULT_CANARY_OBJECT_KEY)
        .is_none());
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b0", "docs/")
            .map(|o| o.key),
        Some("docs/".to_string())
    );
}

#[test]
fn test_active_bucket_ingest_cap_never_exceeded_by_snapshot_merge() {
    let mut catalog = BucketCatalogStore::new("vault-cap-snap".into());
    let mut quota = QuotaTracker::new();
    catalog.set_test_active_bucket_ingest_cap(5);
    let objects: Vec<ObjectMetadata> = (0..50)
        .map(|i| make_obj(&format!("k{i:02}.bin"), 10, "autonomi://dm", 1))
        .collect();
    let len = catalog.merge_snapshot_listing(objects, true, false, &mut quota);
    assert_eq!(len, 5);
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(catalog.active_sorted_keys_matches_objects());
}

// ---------------------------------------------------------------------------
// 32.14: End-to-end active-bucket ingest cap wiring — capped page-halt
// non-pruning, `capped_buckets` persistence across bucket switches,
// `upsert_objects` cap enforcement, evicted-summary preservation under a
// capped re-sync, and the stale `monthly_used_bytes` getter.
// ---------------------------------------------------------------------------

#[test]
fn test_stream_capped_page_halt_never_prunes_local_objects_past_cap() {
    let mut catalog = BucketCatalogStore::new("capped-sync".into());
    let mut quota = QuotaTracker::new();
    catalog.upsert_objects(
        "capped-sync",
        vec![
            make_obj("a.bin", 100, "autonomi://dm-a", 10),
            make_obj("b.bin", 200, "autonomi://dm-b", 10),
            make_obj("c.bin", 300, "autonomi://dm-c", 10),
        ],
        &mut quota,
    );

    // HTTP pagination halted at `MAX_ACTIVE_BUCKET_OBJECTS` after only `a.bin`:
    // `complete = true` but `stream_capped = true` -> unseen `b.bin`/`c.bin`
    // past the cap must survive, and the halt must surface through the FRB
    // `is_active_bucket_ingest_capped()` diagnostic.
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![make_obj("a.bin", 100, "autonomi://dm-a", 20)],
        &mut quota,
    );
    assert_eq!(catalog.finish_page_sync(true, true, &mut quota), 3);
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());
    let keys: Vec<String> = catalog
        .list_visible_objects_in_bucket("capped-sync")
        .into_iter()
        .map(|o| o.key)
        .collect();
    assert_eq!(keys, vec!["a.bin", "b.bin", "c.bin"]);

    // Control: the identical complete+uncapped stream on a fresh catalog DOES
    // prune unseen keys (proves `stream_capped` is what suppressed pruning).
    let mut control = BucketCatalogStore::new("capped-sync".into());
    let mut control_quota = QuotaTracker::new();
    control.upsert_objects(
        "capped-sync",
        vec![
            make_obj("a.bin", 100, "autonomi://dm-a", 10),
            make_obj("b.bin", 200, "autonomi://dm-b", 10),
            make_obj("c.bin", 300, "autonomi://dm-c", 10),
        ],
        &mut control_quota,
    );
    control.begin_page_sync();
    control.merge_gateway_page(
        vec![make_obj("a.bin", 100, "autonomi://dm-a", 20)],
        &mut control_quota,
    );
    assert_eq!(control.finish_page_sync(true, false, &mut control_quota), 1);
    assert!(!control.is_active_bucket_ingest_capped());
    let control_keys: Vec<String> = control
        .list_visible_objects_in_bucket("capped-sync")
        .into_iter()
        .map(|o| o.key)
        .collect();
    assert_eq!(control_keys, vec!["a.bin"]);
}

#[test]
fn test_capped_bucket_state_persists_across_bucket_switches() {
    let mut catalog = BucketCatalogStore::new("b0".into());
    let mut quota = QuotaTracker::new();
    catalog.set_test_active_bucket_ingest_cap(2);
    catalog.add_bucket_local("b1").unwrap(); // activates b1
    assert!(catalog.select_bucket_local("b0")); // back to b0 (active)

    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        (0..4)
            .map(|i| make_obj(&format!("k{i}.bin"), 10, "autonomi://dm", 1))
            .collect(),
        &mut quota,
    );
    assert_eq!(catalog.active_objects_len(), 2);
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());

    // Switch away: the capped state is recorded in `capped_buckets`, NOT
    // silently dropped, so the catalog keeps reporting `false` completeness.
    assert!(catalog.select_bucket_local("b1"));
    assert!(!catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());

    // Switch back while still at the cap: the diagnostic re-surfaces for the
    // `S3nomiSession::is_active_bucket_ingest_capped` FRB getter.
    assert!(catalog.select_bucket_local("b0"));
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());

    // A capped HTTP stream (`stream_capped = true` from `finish_object_sync`)
    // marks the (re-)active bucket partial via the production path.
    assert!(catalog.select_bucket_local("b1"));
    catalog.begin_page_sync();
    assert_eq!(catalog.finish_page_sync(true, true, &mut quota), 0);
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());

    // Removing the active un-evicted bucket's objects below the cap clears ITS
    // flag and per-bucket entry, while the other capped bucket (b0) keeps the
    // catalog partially-known (`all_buckets_tracked() == false`).
    catalog.upsert_objects(
        "b1",
        vec![make_obj("k0.bin", 10, "autonomi://dm", 2)],
        &mut quota,
    );
    let mut doomed = HashSet::new();
    doomed.insert("k0.bin".to_string());
    assert_eq!(catalog.remove_keys("b1", &doomed, &mut quota), 1);
    assert!(!catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());
}

#[test]
fn test_upsert_objects_enforces_active_bucket_ingest_cap() {
    let mut catalog = BucketCatalogStore::new("up-cap".into());
    let mut quota = QuotaTracker::new();
    catalog.set_test_active_bucket_ingest_cap(3);
    catalog.upsert_objects(
        "up-cap",
        (0..5)
            .map(|i| make_obj(&format!("u{i}.bin"), 10, "autonomi://dm", 1))
            .collect(),
        &mut quota,
    );
    assert_eq!(catalog.active_objects_len(), 3);
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());
    assert!(catalog.active_sorted_keys_matches_objects());

    // Existing keys still update in place while capped.
    catalog.upsert_objects(
        "up-cap",
        vec![make_obj("u0.bin", 99, "autonomi://dm2", 2)],
        &mut quota,
    );
    assert_eq!(catalog.active_objects_len(), 3);
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("up-cap", "u0.bin")
            .map(|o| o.size_bytes),
        Some(99)
    );
    assert!(catalog.active_sorted_keys_matches_objects());
}

#[test]
fn test_capped_re_sync_preserves_evicted_bucket_summary_floor() {
    // Seed the 31.2 six-bucket harness: b0 evicted with a 1,000B / 1-pending
    // summary while b1..b5 stay cached (5,000B / 5 pending).
    let mut catalog = BucketCatalogStore::new("b0".into());
    let mut quota = QuotaTracker::new();
    quota.apply_snapshot_telemetry(
        Some(1_000_000),
        Some(0),
        Some(0),
        Some(500_000),
        Some(0),
        None,
        None,
    );
    for idx in 0..6usize {
        let b = format!("b{idx}");
        if idx > 0 {
            assert!(catalog.add_bucket_local(&b).unwrap());
        }
        catalog.upsert_objects(
            &b,
            vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
            &mut quota,
        );
    }
    assert!(!catalog.has_inactive_bucket_entry("b0"));
    assert!(catalog.has_evicted_summary("b0"));
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
    assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    assert_eq!(quota.pending_uploads(), Some(6));

    // b0 re-activates and re-syncs under a CAPPED stream to fewer bytes: the
    // evicted byte/pending floor must survive (an uncapped shrunken snapshot
    // would drop the summary and under-report `tenant_used_bytes`).
    assert!(catalog.select_bucket_local("b0"));
    catalog.begin_page_sync();
    // b0's vector was evicted, so the active catalog is empty at finish time;
    // `stream_capped = true` marks it partial without pruning.
    assert_eq!(catalog.finish_page_sync(true, true, &mut quota), 0);
    catalog.merge_snapshot_listing(
        vec![make_obj("file_0.bin", 400, "autonomi://dm-0", 200)],
        true,
        false,
        &mut quota,
    );
    assert!(catalog.has_evicted_summary("b0"));
    // `max(remote 400, evicted floor 1_000) + b1..b5 5_000 = 6_000` (floor kept).
    assert_eq!(catalog.local_multi_bucket_used_bytes(), 6_000);
    assert_eq!(catalog.local_counted_pending_uploads(), 6);
    assert_eq!(quota.tenant_used_bytes(), Some(6_000));
    assert_eq!(quota.pending_uploads(), Some(6));
    assert!(!catalog.all_buckets_tracked());

    // Control: the same shrunken snapshot WITHOUT the capped note reconciles
    // the summary away and under-reports 5_400B (pre-fix behaviour).
    let mut control = BucketCatalogStore::new("b0".into());
    let mut control_quota = QuotaTracker::new();
    control_quota.apply_snapshot_telemetry(
        Some(1_000_000),
        Some(0),
        Some(0),
        Some(500_000),
        Some(0),
        None,
        None,
    );
    for idx in 0..6usize {
        let b = format!("b{idx}");
        if idx > 0 {
            assert!(control.add_bucket_local(&b).unwrap());
        }
        control.upsert_objects(
            &b,
            vec![make_obj(&format!("file_{idx}.bin"), 1_000, "spooled", 100)],
            &mut control_quota,
        );
    }
    assert!(control.select_bucket_local("b0"));
    control.merge_snapshot_listing(
        vec![make_obj("file_0.bin", 400, "autonomi://dm-0", 200)],
        true,
        false,
        &mut control_quota,
    );
    assert!(!control.has_evicted_summary("b0"));
    assert_eq!(control.local_multi_bucket_used_bytes(), 5_400);
    assert_eq!(control_quota.tenant_used_bytes(), Some(5_400));
}

#[test]
fn test_quota_tracker_monthly_used_bytes_getter_reports_zero_while_baseline_stale() {
    set_test_month_clock(2026, 3, 15, 12);
    let mut quota = QuotaTracker::new().with_clock(test_month_clock_now);
    quota.apply_metrics_status(
        &ConnectionStatus {
            is_connected: true,
            message: "ok".into(),
            spool_used_bytes: Some(0),
            spool_max_bytes: Some(1024),
            pending_uploads: Some(0),
            tenant_used_bytes: Some(4_321),
            tenant_quota_bytes: Some(100_000),
            tenant_monthly_used_bytes: Some(4_321),
            tenant_monthly_quota_bytes: Some(50_000),
        },
        false,
    );
    assert_eq!(quota.monthly_used_bytes(), Some(4_321));

    // Clock crosses into April: the getter itself (not just `compute_quota_info`)
    // must report `0`, never the inflated previous-month value.
    set_test_month_clock(2026, 4, 1, 0);
    assert_eq!(quota.monthly_used_bytes(), Some(0));
    assert_eq!(quota.compute_quota_info(0, 0, 0).monthly_used_bytes, 0);

    // Authoritative re-sync in the new month restores the real value.
    quota.apply_metrics_status(
        &ConnectionStatus {
            is_connected: true,
            message: "ok".into(),
            spool_used_bytes: Some(0),
            spool_max_bytes: Some(1024),
            pending_uploads: Some(0),
            tenant_used_bytes: Some(100),
            tenant_quota_bytes: Some(100_000),
            tenant_monthly_used_bytes: Some(100),
            tenant_monthly_quota_bytes: Some(50_000),
        },
        false,
    );
    assert_eq!(quota.monthly_used_bytes(), Some(100));
}

#[test]
fn test_capped_bucket_uncaps_on_shrunken_resync_and_survives_lru_eviction_and_mid_sync_switch() {
    let mut catalog = BucketCatalogStore::new("b0".into());
    let mut quota = QuotaTracker::new();
    catalog.set_test_active_bucket_ingest_cap(3);

    // 1. `b0` hits the ingest cap (3 kept out of 5 remote items).
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        (0..5)
            .map(|i| make_obj(&format!("old_{i}.bin"), 10, "autonomi://dm", 1))
            .collect(),
        &mut quota,
    );
    assert_eq!(catalog.finish_page_sync(true, true, &mut quota), 3);
    assert!(catalog.is_active_bucket_ingest_capped());
    assert!(!catalog.all_buckets_tracked());

    // 2. Evict `b0` out of the 4-bucket inactive LRU cache by activating b1..b5:
    //    switching back to `b0` starts at `self.objects.len() == 0`, yet MUST
    //    preserve `capped_buckets["b0"]` (`E-2`).
    for idx in 1..=5usize {
        let name = format!("b{idx}");
        assert!(catalog.add_bucket_local(&name).unwrap());
        catalog.upsert_objects(
            &name,
            vec![make_obj(&format!("keep_{idx}.bin"), 10, "autonomi://dm", 1)],
            &mut quota,
        );
    }
    assert!(!catalog.has_inactive_bucket_entry("b0"));
    assert!(catalog.select_bucket_local("b0"));
    assert_eq!(catalog.active_objects_len(), 0);
    assert!(
        catalog.is_active_bucket_ingest_capped(),
        "capped_buckets must survive inactive LRU eviction until an uncapped sync completes"
    );
    // Drop evicted `b1` so only `b0` + cached `b2..b5` (`4` inactive buckets) remain.
    assert!(catalog.delete_bucket_local("b1", &mut quota).is_some());
    assert!(catalog.select_bucket_local("b0"));

    // 3. Re-populate `b0` at cap (`3` items), then simulate remote deletions so the
    //    next complete uncapped sync returns only `old_0.bin` + a brand-new `fresh.bin`:
    //    even though `b0` started at `self.objects.len() == 3 == cap`, the uncapped
    //    sync MUST un-cap `b0`, prune `old_1.bin` & `old_2.bin`, and merge `fresh.bin` (`E-1`).
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        (0..4)
            .map(|i| make_obj(&format!("old_{i}.bin"), 10, "autonomi://dm", 2))
            .collect(),
        &mut quota,
    );
    assert_eq!(catalog.finish_page_sync(true, true, &mut quota), 3);
    assert!(catalog.is_active_bucket_ingest_capped());

    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![
            make_obj("old_0.bin", 10, "autonomi://dm", 3),
            make_obj("fresh.bin", 25, "spooled", 3),
        ],
        &mut quota,
    );
    assert_eq!(catalog.finish_page_sync(true, false, &mut quota), 2);
    assert!(
        !catalog.is_active_bucket_ingest_capped(),
        "complete uncapped re-sync must clear sticky cap latch"
    );
    assert!(catalog.all_buckets_tracked());
    let mut keys: Vec<String> = catalog
        .list_visible_objects_in_bucket("b0")
        .into_iter()
        .map(|o| o.key)
        .collect();
    keys.sort();
    assert_eq!(keys, vec!["fresh.bin", "old_0.bin"]);

    // 4. Mid-sync bucket switch (`b0` -> `b2`) before `finish_page_sync(false, true, ...)`
    //    must NEVER poison `b2` in `capped_buckets` (`E-4`).
    catalog.begin_page_sync();
    assert!(catalog.select_bucket_local("b2"));
    let _ = catalog.finish_page_sync(false, true, &mut quota);
    assert!(!catalog.is_active_bucket_ingest_capped());
    assert!(catalog.all_buckets_tracked());
}

#[test]
fn test_committed_overwrite_resets_nonzero_batch_offset_to_zero_across_active_and_inactive_buckets()
{
    let mut catalog = BucketCatalogStore::new("b-active".into());
    let mut quota = QuotaTracker::new();

    // Seed both active (`b-active`) and inactive (`b-inactive`) buckets with a previously
    // co-batched small object (`batch_offset = 4096`, `file_length = 320`).
    let batched_initial = ObjectMetadata {
        key: "report.bin".to_string(),
        size_bytes: 320,
        last_modified_epoch_ms: 1_000,
        data_map: "autonomi://dm-batch-old".to_string(),
        batch_offset: 4_096,
        file_length: 320,
        is_standalone: false,
        s3n_bind: None,
    };
    catalog.upsert_objects("b-active", vec![batched_initial.clone()], &mut quota);
    catalog.upsert_objects("b-inactive", vec![batched_initial], &mut quota);

    // 1. Same-size `ListObjectsV2` refresh (`data_map = "spooled"`, `batch_offset = 0`) on an
    //    UNCHANGED committed object must preserve `batch_offset == 4096` and `autonomi://dm-batch-old`.
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![ObjectMetadata {
            key: "report.bin".to_string(),
            size_bytes: 320,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: false,
            s3n_bind: None,
        }],
        &mut quota,
    );
    catalog.finish_page_sync(true, false, &mut quota);
    let preserved = catalog
        .get_visible_object_in_bucket("b-active", "report.bin")
        .expect("preserved active object");
    assert_eq!(preserved.data_map, "autonomi://dm-batch-old");
    assert_eq!(preserved.batch_offset, 4_096);
    assert_eq!(preserved.file_length, 320);

    // 2. Authoritative committed overwrite (`batch_offset = 0`) via `merge_gateway_page` resets
    //    `batch_offset` back to `0` and updates `file_length` to the new standalone size (`900`).
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![ObjectMetadata {
            key: "report.bin".to_string(),
            size_bytes: 900,
            last_modified_epoch_ms: 2_000,
            data_map: "autonomi://dm-standalone-new".to_string(),
            batch_offset: 0,
            file_length: 0,
            is_standalone: true,
            s3n_bind: None,
        }],
        &mut quota,
    );
    catalog.finish_page_sync(true, false, &mut quota);
    let overwritten_active = catalog
        .get_visible_object_in_bucket("b-active", "report.bin")
        .expect("overwritten active object");
    assert_eq!(overwritten_active.data_map, "autonomi://dm-standalone-new");
    assert_eq!(
        overwritten_active.batch_offset, 0,
        "standalone committed overwrite must reset stale nonzero batch_offset to 0"
    );
    assert_eq!(overwritten_active.file_length, 900);
    assert!(overwritten_active.is_standalone);

    // 3. Re-seed nonzero `batch_offset` on both active and inactive buckets and verify
    //    `apply_datamap_updates` with `batch_offset = 0` resets both to `0`.
    catalog.upsert_objects(
        "b-active",
        vec![ObjectMetadata {
            key: "report.bin".to_string(),
            size_bytes: 512,
            last_modified_epoch_ms: 3_000,
            data_map: "spooled".to_string(),
            batch_offset: 8_192,
            file_length: 256,
            is_standalone: false,
            s3n_bind: None,
        }],
        &mut quota,
    );
    catalog.upsert_objects(
        "b-inactive",
        vec![ObjectMetadata {
            key: "report.bin".to_string(),
            size_bytes: 512,
            last_modified_epoch_ms: 3_000,
            data_map: "spooled".to_string(),
            batch_offset: 8_192,
            file_length: 256,
            is_standalone: false,
            s3n_bind: None,
        }],
        &mut quota,
    );

    let standalone_update = ObjectMetadata {
        key: "report.bin".to_string(),
        size_bytes: 512,
        last_modified_epoch_ms: 3_000,
        data_map: "autonomi://dm-standalone-v3".to_string(),
        batch_offset: 0,
        file_length: 0,
        is_standalone: true,
        s3n_bind: None,
    };
    assert_eq!(
        catalog.apply_datamap_updates("b-active", vec![standalone_update.clone()], &mut quota),
        1
    );
    assert_eq!(
        catalog.apply_datamap_updates("b-inactive", vec![standalone_update], &mut quota),
        1
    );

    let act_after = catalog
        .get_visible_object_in_bucket("b-active", "report.bin")
        .unwrap();
    assert_eq!(act_after.data_map, "autonomi://dm-standalone-v3");
    assert_eq!(act_after.batch_offset, 0);
    assert_eq!(act_after.file_length, 512);

    let inact_after = catalog
        .get_visible_object_in_bucket("b-inactive", "report.bin")
        .unwrap();
    assert_eq!(inact_after.data_map, "autonomi://dm-standalone-v3");
    assert_eq!(inact_after.batch_offset, 0);
    assert_eq!(inact_after.file_length, 512);
}

#[test]
fn test_session_allow_enterprise_os_roots_defaults_false_and_syncs_global_flag() {
    let _guard = crate::s3_client::AllowEnterpriseRootsTestGuard::acquire(false);
    let session = Arc::new(S3nomiSession::new(ConnectionConfig::default_config()));
    assert!(!session.allow_enterprise_os_roots());
    assert!(!crate::s3_client::allow_enterprise_os_roots_global());

    // Mutating allow_enterprise_os_roots must not contend on `inner` write lock.
    let inner_guard = session.write_inner();
    session.set_allow_enterprise_os_roots(true);
    assert!(session.allow_enterprise_os_roots());
    assert!(crate::s3_client::allow_enterprise_os_roots_global());
    session.set_allow_enterprise_os_roots(false);
    assert!(!session.allow_enterprise_os_roots());
    assert!(!crate::s3_client::allow_enterprise_os_roots_global());
    drop(inner_guard);
}

#[test]
fn test_unified_reserved_vault_sentinel_hides_canary_and_epoch_objects() {
    let mut catalog = BucketCatalogStore::default();
    let mut quota = QuotaTracker::default();
    catalog.register_and_activate_bucket("sentinel-bkt");

    catalog.upsert_objects(
        "sentinel-bkt",
        vec![
            ObjectMetadata {
                key: crate::s3_utils::VAULT_CANARY_OBJECT_KEY.to_string(),
                size_bytes: 128,
                last_modified_epoch_ms: 1_000,
                data_map: "autonomi://canary".to_string(),
                batch_offset: 0,
                file_length: 128,
                is_standalone: true,
                s3n_bind: None,
            },
            ObjectMetadata {
                key: crate::s3_utils::VAULT_EPOCH_OBJECT_KEY.to_string(),
                size_bytes: 96,
                last_modified_epoch_ms: 1_500,
                data_map: "autonomi://epoch".to_string(),
                batch_offset: 0,
                file_length: 96,
                is_standalone: true,
                s3n_bind: None,
            },
            ObjectMetadata {
                key: "docs/user_file.txt".to_string(),
                size_bytes: 2_048,
                last_modified_epoch_ms: 2_000,
                data_map: "autonomi://user-dm".to_string(),
                batch_offset: 0,
                file_length: 2_048,
                is_standalone: true,
                s3n_bind: None,
            },
        ],
        &mut quota,
    );

    assert!(catalog
        .get_visible_object_in_bucket("sentinel-bkt", crate::s3_utils::VAULT_CANARY_OBJECT_KEY)
        .is_none());
    assert!(catalog
        .get_visible_object_in_bucket("sentinel-bkt", crate::s3_utils::VAULT_EPOCH_OBJECT_KEY)
        .is_none());
    let visible = catalog
        .get_visible_object_in_bucket("sentinel-bkt", "docs/user_file.txt")
        .expect("regular object should stay visible");
    assert_eq!(visible.size_bytes, 2_048);

    let listing = catalog.list_folders_and_files("");
    assert_eq!(listing.subfolders, vec!["docs/".to_string()]);
    assert!(listing.files.is_empty());
    let bucket_objs = catalog
        .objects_in_bucket("sentinel-bkt")
        .expect("active bucket objects present");
    assert_eq!(bucket_objs.len(), 1);
    assert_eq!(bucket_objs[0].size_bytes, 2_048);

    assert!(crate::s3_utils::reject_reserved_vault_sentinel_key(
        crate::s3_utils::VAULT_EPOCH_OBJECT_KEY
    )
    .is_err());
    assert!(crate::s3_utils::reject_reserved_vault_sentinel_key(
        crate::s3_utils::VAULT_CANARY_OBJECT_KEY
    )
    .is_err());
}

#[test]
fn test_bucket_catalog_preserves_and_updates_s3n_bind_across_active_and_inactive_buckets() {
    let mut catalog = BucketCatalogStore::default();
    let mut quota = QuotaTracker::default();
    catalog.register_and_activate_bucket("b-active");
    catalog.register_and_activate_bucket("b-inactive");
    // Switch back to make `b-inactive` inactive while preserving its objects.
    catalog.register_and_activate_bucket("b-active");

    catalog.upsert_objects(
        "b-active",
        vec![ObjectMetadata {
            key: "alpha.bin".to_string(),
            size_bytes: 400,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".to_string(),
            batch_offset: 64,
            file_length: 400,
            is_standalone: false,
            s3n_bind: Some("bind-local-v1".to_string()),
        }],
        &mut quota,
    );
    catalog.upsert_objects(
        "b-inactive",
        vec![ObjectMetadata {
            key: "beta.bin".to_string(),
            size_bytes: 500,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".to_string(),
            batch_offset: 128,
            file_length: 500,
            is_standalone: false,
            s3n_bind: Some("bind-inactive-v1".to_string()),
        }],
        &mut quota,
    );

    // Commit both via `apply_datamap_updates` carrying updated `s3n_bind` tags.
    assert_eq!(
        catalog.apply_datamap_updates(
            "b-active",
            vec![ObjectMetadata {
                key: "alpha.bin".to_string(),
                size_bytes: 400,
                last_modified_epoch_ms: 2_000,
                data_map: "autonomi://dm-alpha".to_string(),
                batch_offset: 0,
                file_length: 400,
                is_standalone: true,
                s3n_bind: Some("bind-committed-v2".to_string()),
            }],
            &mut quota,
        ),
        1
    );
    assert_eq!(
        catalog.apply_datamap_updates(
            "b-inactive",
            vec![ObjectMetadata {
                key: "beta.bin".to_string(),
                size_bytes: 500,
                last_modified_epoch_ms: 2_000,
                data_map: "autonomi://dm-beta".to_string(),
                batch_offset: 0,
                file_length: 500,
                is_standalone: true,
                s3n_bind: Some("bind-inactive-v2".to_string()),
            }],
            &mut quota,
        ),
        1
    );

    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b-active", "alpha.bin")
            .unwrap()
            .s3n_bind
            .as_deref(),
        Some("bind-committed-v2")
    );
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b-inactive", "beta.bin")
            .unwrap()
            .s3n_bind
            .as_deref(),
        Some("bind-inactive-v2")
    );

    // A later partial update with `s3n_bind: None` must preserve existing `s3n_bind`.
    assert_eq!(
        catalog.apply_datamap_updates(
            "b-active",
            vec![ObjectMetadata {
                key: "alpha.bin".to_string(),
                size_bytes: 400,
                last_modified_epoch_ms: 2_500,
                data_map: "autonomi://dm-alpha-2".to_string(),
                batch_offset: 0,
                file_length: 400,
                is_standalone: true,
                s3n_bind: None,
            }],
            &mut quota,
        ),
        1
    );
    assert_eq!(
        catalog
            .get_visible_object_in_bucket("b-active", "alpha.bin")
            .unwrap()
            .s3n_bind
            .as_deref(),
        Some("bind-committed-v2")
    );
}

#[test]
fn test_session_privacy_proxy_read_defaults_false_and_does_not_contend_on_inner_lock() {
    struct PrivacyProxyGuard(bool);
    impl Drop for PrivacyProxyGuard {
        fn drop(&mut self) {
            crate::s3_utils::set_privacy_proxy_read_global(self.0);
        }
    }

    let _pp_write = crate::s3_utils::privacy_proxy_test_write_lock();
    let _restore = PrivacyProxyGuard(crate::s3_utils::explicit_privacy_proxy_read_global());
    crate::s3_utils::set_privacy_proxy_read_global(false);

    let session = Arc::new(S3nomiSession::new(ConnectionConfig::default_config()));
    assert!(!session.privacy_proxy_read());
    assert!(!crate::s3_utils::privacy_proxy_read_global());

    // Holding `write_inner()` must not deadlock sync `privacy_proxy_read` mutators.
    let inner_guard = session.write_inner();
    session.set_privacy_proxy_read(true);
    assert!(session.privacy_proxy_read());
    assert!(crate::s3_utils::privacy_proxy_read_global());
    session.set_privacy_proxy_read(false);
    assert!(!session.privacy_proxy_read());
    assert!(!crate::s3_utils::privacy_proxy_read_global());
    drop(inner_guard);
}

#[test]
fn evicted_bucket_resynced_empty_clears_stale_summary_and_tracks_listed_state_across_switches() {
    let mut catalog = BucketCatalogStore::new("b-0".to_string());
    let mut quota = QuotaTracker::new();

    // Seed and authoritatively list `b-0`.
    catalog.upsert_objects(
        "b-0",
        vec![ObjectMetadata {
            key: "old.bin".to_string(),
            size_bytes: 512,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://dm-old".to_string(),
            batch_offset: 0,
            file_length: 512,
            is_standalone: false,
            s3n_bind: None,
        }],
        &mut quota,
    );
    catalog.begin_page_sync();
    catalog.merge_gateway_page(
        vec![ObjectMetadata {
            key: "old.bin".to_string(),
            size_bytes: 512,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://dm-old".to_string(),
            batch_offset: 0,
            file_length: 512,
            is_standalone: false,
            s3n_bind: None,
        }],
        &mut quota,
    );
    catalog.finish_page_sync(true, false, &mut quota);
    assert!(catalog.is_bucket_listed("b-0"));

    // Evict `b-0` from `bucket_objects` into `evicted_bucket_summaries`.
    for i in 1..=(MAX_CACHED_INACTIVE_BUCKETS + 2) {
        let name = format!("b-{i}");
        catalog.register_and_activate_bucket(&name);
        catalog.upsert_objects(
            &name,
            vec![ObjectMetadata {
                key: format!("f-{i}.bin"),
                size_bytes: 64,
                last_modified_epoch_ms: 1_000,
                data_map: format!("autonomi://dm-{i}"),
                batch_offset: 0,
                file_length: 64,
                is_standalone: false,
                s3n_bind: None,
            }],
            &mut quota,
        );
    }
    assert!(catalog.has_evicted_summary("b-0"));
    assert!(!catalog.is_bucket_listed("b-0"));

    // Switching to evicted `b-0` and switching away without re-syncing keeps it unlisted.
    catalog.register_and_activate_bucket("b-0");
    assert_eq!(catalog.active_objects_len(), 0);
    catalog.register_and_activate_bucket("b-other");
    assert!(!catalog.is_bucket_listed("b-0"));

    // Authoritative empty uncapped re-sync clears stale evicted summary and keeps `is_bucket_listed`
    // true across bucket switches.
    catalog.register_and_activate_bucket("b-0");
    catalog.begin_page_sync();
    catalog.finish_page_sync(true, false, &mut quota);
    assert!(!catalog.has_evicted_summary("b-0"));
    assert!(catalog.is_bucket_listed("b-0"));
    assert_eq!(catalog.active_objects_len(), 0);

    catalog.register_and_activate_bucket("b-other");
    assert!(catalog.is_bucket_listed("b-0"));
}

#[test]
fn canary_init_uses_if_none_match_and_converges_on_matching_concurrent_canary() {
    use crate::api::client::BucketVaultStatus;
    use crate::crypto_v3::build_vault_canary_v3;
    use crate::s3_client::S3HttpClient;
    use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let srv = TestS3Server::start_permissive();
    let bucket = "cas-canary-match";
    let tenant = "tenant-cas";
    let key = [0x42u8; 32];
    srv.create_bucket(bucket);

    // Put the racing device's valid canary in the store, while returning an empty listing
    // first and 412 PreconditionFailed on the conditional PUT to simulate a concurrent create.
    let racing_canary = build_vault_canary_v3(key, bucket, tenant).expect("build racing canary");
    srv.put_object(
        bucket,
        VAULT_CANARY_OBJECT_KEY,
        racing_canary.to_vec(),
        "spooled",
    );
    let empty_list_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>{bucket}</Name><Prefix></Prefix><KeyCount>0</KeyCount><MaxKeys>16</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#
    );
    srv.enqueue_response(MockHttpResponse::status(200).with_xml(empty_list_xml));
    srv.enqueue_response(MockHttpResponse::s3_error(
        412,
        "PreconditionFailed",
        "At least one of the pre-conditions you specified did not hold",
    ));

    let client = S3HttpClient::new(srv.endpoint(), "AK".to_string(), "SK".to_string());
    let status = match probe_or_init_bucket_vault_remote(&client, bucket, tenant, key, true) {
        Ok(s) => s,
        Err(fail) => panic!("matching concurrent canary must converge: {:?}", fail.error),
    };
    assert_eq!(status, BucketVaultStatus::VerifiedExistingVault);

    let reqs = srv.recorded_requests();
    let put_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.path == format!("/{bucket}/{VAULT_CANARY_OBJECT_KEY}"))
        .expect("conditional canary PUT must be sent");
    assert_eq!(put_req.header("if-none-match"), Some("*"));
}

#[test]
fn canary_init_fails_closed_on_mismatched_concurrent_canary_after_precondition_failed() {
    use crate::crypto_v3::build_vault_canary_v3;
    use crate::s3_client::S3HttpClient;
    use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let srv = TestS3Server::start_permissive();
    let bucket = "cas-canary-mismatch";
    let tenant = "tenant-cas";
    let local_key = [0x11u8; 32];
    let other_key = [0x99u8; 32];
    srv.create_bucket(bucket);

    let other_canary =
        build_vault_canary_v3(other_key, bucket, tenant).expect("build other canary");
    srv.put_object(
        bucket,
        VAULT_CANARY_OBJECT_KEY,
        other_canary.to_vec(),
        "spooled",
    );
    let empty_list_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>{bucket}</Name><Prefix></Prefix><KeyCount>0</KeyCount><MaxKeys>16</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#
    );
    srv.enqueue_response(MockHttpResponse::status(200).with_xml(empty_list_xml));
    srv.enqueue_response(MockHttpResponse::s3_error(
        412,
        "PreconditionFailed",
        "At least one of the pre-conditions you specified did not hold",
    ));

    let client = S3HttpClient::new(srv.endpoint(), "AK".to_string(), "SK".to_string());
    let fail = match probe_or_init_bucket_vault_remote(&client, bucket, tenant, local_key, true) {
        Ok(status) => panic!(
            "mismatched concurrent canary must fail closed, got {:?}",
            status
        ),
        Err(f) => f,
    };
    assert_eq!(fail.error.code, S3nomiErrorCode::VaultPassphraseMismatch);
    assert!(fail.invalidate_bucket_cache);

    let reqs = srv.recorded_requests();
    let put_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.path == format!("/{bucket}/{VAULT_CANARY_OBJECT_KEY}"))
        .expect("conditional canary PUT must be sent");
    assert_eq!(put_req.header("if-none-match"), Some("*"));
}

#[test]
fn apply_updated_config_cancels_outgoing_tokens_and_clears_cache_on_access_key_switch() {
    let base = ConnectionConfig {
        endpoint: "https://vault-ak-switch.example.invalid".to_string(),
        tenant: "tenant-shared".to_string(),
        bucket: "shared-bucket".to_string(),
        access_key: "AK_ACCOUNT_A".to_string(),
        secret_key: "SK_ACCOUNT_A".to_string(),
        passphrase: "VaultPassphrase!2026".to_string(),
    };
    let mut auth = VaultAuthState::new(base.clone());
    let key = [0x42u8; 32];
    let key_hash = VaultAuthState::compute_key_commitment(&key);
    auth.set_derived_key(key);
    auth.record_bucket_vault_verified("shared-bucket", "tenant-shared", key_hash);
    assert!(auth.is_bucket_vault_verified("shared-bucket", &key_hash));

    let outgoing_client = auth.clone_http_client();
    let outgoing_bucket_client = auth.clone_http_client_for_bucket("shared-bucket");
    assert!(!outgoing_client.is_cancelled());
    assert!(!outgoing_bucket_client.is_cancelled());

    let mut next = base.clone();
    next.access_key = "AK_ACCOUNT_B".to_string();
    next.secret_key = "SK_ACCOUNT_B".to_string();
    let diff = auth.classify_config_change(&next);
    assert!(diff.credentials_changed);
    auth.apply_updated_config(next, diff);

    assert!(
        outgoing_client.is_cancelled(),
        "outgoing client CancelToken must be tripped immediately on credential switch"
    );
    assert!(
        outgoing_bucket_client.is_cancelled(),
        "outgoing bucket CancelToken must be tripped immediately on credential switch"
    );
    assert!(
        !auth.clone_http_client().is_cancelled(),
        "replacement client must receive a fresh uncancelled token"
    );
    assert!(
        !auth.is_bucket_vault_verified("shared-bucket", &key_hash),
        "verified vault cache tied to outgoing credentials must be cleared"
    );
}

#[test]
fn apply_updated_config_cancels_outgoing_tokens_on_secret_key_rotation() {
    let base = ConnectionConfig {
        endpoint: "https://vault-sk-rotate.example.invalid".to_string(),
        tenant: "tenant-rot".to_string(),
        bucket: "shared-bucket".to_string(),
        access_key: "AK_SAME".to_string(),
        secret_key: "SK_OLD".to_string(),
        passphrase: "VaultPassphrase!2026".to_string(),
    };
    let mut auth = VaultAuthState::new(base.clone());
    let key = [0x33u8; 32];
    let key_hash = VaultAuthState::compute_key_commitment(&key);
    auth.set_derived_key(key);
    auth.record_bucket_vault_verified("shared-bucket", "tenant-rot", key_hash);

    let outgoing_token = auth.clone_http_client().cancel_flag.clone();
    let mut next = base.clone();
    next.secret_key = "SK_NEW".to_string();
    let diff = auth.classify_config_change(&next);
    assert!(diff.secret_key_changed);
    auth.apply_updated_config(next, diff);

    assert!(
        outgoing_token.load(std::sync::atomic::Ordering::Acquire),
        "outgoing token must abort when only secret_key changes"
    );
    assert!(!auth.clone_http_client().is_cancelled());
    assert!(!auth.is_bucket_vault_verified("shared-bucket", &key_hash));
}

#[test]
fn apply_updated_config_cancels_outgoing_tokens_on_endpoint_or_tenant_switch() {
    let ep_base = ConnectionConfig {
        endpoint: "https://vault-ep-a.example.invalid".to_string(),
        tenant: "tenant-a".to_string(),
        bucket: "shared-bucket".to_string(),
        access_key: "AK_SAME".to_string(),
        secret_key: "SK_SAME".to_string(),
        passphrase: "VaultPassphrase!2026".to_string(),
    };
    let mut ep_auth = VaultAuthState::new(ep_base.clone());
    let outgoing_ep_token = ep_auth.clone_http_client().cancel_flag.clone();
    let mut ep_next = ep_base.clone();
    ep_next.endpoint = "https://vault-ep-b.example.invalid".to_string();
    let ep_diff = ep_auth.classify_config_change(&ep_next);
    assert!(ep_diff.context_changed);
    ep_auth.apply_updated_config(ep_next, ep_diff);
    assert!(
        outgoing_ep_token.load(std::sync::atomic::Ordering::Acquire),
        "outgoing token must abort when endpoint changes"
    );
    assert!(!ep_auth.clone_http_client().is_cancelled());

    let tenant_base = ConnectionConfig {
        endpoint: "https://vault-tenant-switch.example.invalid".to_string(),
        tenant: "tenant-one".to_string(),
        bucket: "shared-bucket".to_string(),
        access_key: "AK_SAME".to_string(),
        secret_key: "SK_SAME".to_string(),
        passphrase: "VaultPassphrase!2026".to_string(),
    };
    let mut tenant_auth = VaultAuthState::new(tenant_base.clone());
    let outgoing_tenant_token = tenant_auth.clone_http_client().cancel_flag.clone();
    let mut tenant_next = tenant_base.clone();
    tenant_next.tenant = "tenant-two".to_string();
    let tenant_diff = tenant_auth.classify_config_change(&tenant_next);
    assert!(tenant_diff.context_changed);
    tenant_auth.apply_updated_config(tenant_next, tenant_diff);
    assert!(
        outgoing_tenant_token.load(std::sync::atomic::Ordering::Acquire),
        "outgoing token must abort when tenant changes"
    );
    assert!(!tenant_auth.clone_http_client().is_cancelled());
}

#[test]
fn apply_updated_config_preserves_outgoing_tokens_and_cache_when_config_unchanged() {
    let base = ConnectionConfig {
        endpoint: "https://vault-unchanged.example.invalid".to_string(),
        tenant: "tenant-same".to_string(),
        bucket: "bucket-a".to_string(),
        access_key: "AK_SAME".to_string(),
        secret_key: "SK_SAME".to_string(),
        passphrase: "VaultPassphrase!2026".to_string(),
    };
    let mut auth = VaultAuthState::new(base.clone());
    let key = [0x55u8; 32];
    let key_hash = VaultAuthState::compute_key_commitment(&key);
    auth.set_derived_key(key);
    auth.record_bucket_vault_verified("bucket-a", "tenant-same", key_hash);

    let outgoing_client = auth.clone_http_client();
    let outgoing_bucket_client = auth.clone_http_client_for_bucket("bucket-a");

    let mut next = auth.config().clone();
    next.bucket = "bucket-b".to_string();
    let diff = auth.classify_config_change(&next);
    assert!(!diff.context_changed);
    assert!(!diff.credentials_changed);
    assert!(!diff.secret_key_changed);
    assert!(diff.next_derived_key.is_some());
    auth.apply_updated_config(next, diff);

    assert!(
        !outgoing_client.is_cancelled(),
        "unchanged credentials/context must not cancel active client tokens"
    );
    assert!(
        !outgoing_bucket_client.is_cancelled(),
        "unchanged credentials/context must not cancel active bucket tokens"
    );
    assert!(
        auth.is_bucket_vault_verified("bucket-a", &key_hash),
        "verified vault cache must stay warm when credentials/context are unchanged"
    );
}

#[test]
fn enabling_privacy_proxy_read_evicts_pooled_quic_clients_and_scrubs_caches() {
    use crate::oob_read::client_pool::{
        block_on_oob, global_oob_client_pool, oob_cache_scrub_invocation_count,
    };
    use crate::oob_read::OobBootstrapSource;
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

    let session = S3nomiSession::new(ConnectionConfig::default_config());
    let pool = global_oob_client_pool();

    let client = block_on_oob(async {
        let net = ant_core::data::Network::new(&[], true, false)
            .await
            .expect("bind loopback client node");
        Arc::new(ant_core::data::Client::from_network(
            net,
            ant_core::data::ClientConfig::default(),
        ))
    });

    // 1. Toggling `session.set_privacy_proxy_read(true)` scrubs caches and evicts pooled clients.
    pool.insert_test_client(
        OobBootstrapSource::LocalDevnet {
            port_hint: Some(19123),
        },
        false,
        Arc::clone(&client),
    );
    assert!(pool.pooled_client_count() >= 1);
    let scrubs_before = oob_cache_scrub_invocation_count();

    session.set_privacy_proxy_read(true);
    assert_eq!(pool.pooled_client_count(), 0);
    assert!(oob_cache_scrub_invocation_count() > scrubs_before);

    // 2. Calling `set_privacy_proxy_read_global(true)` directly also scrubs and evicts.
    set_privacy_proxy_read_global(false);
    pool.insert_test_client(
        OobBootstrapSource::LocalDevnet {
            port_hint: Some(19124),
        },
        false,
        client,
    );
    assert!(pool.pooled_client_count() >= 1);
    let scrubs_before_global = oob_cache_scrub_invocation_count();

    set_privacy_proxy_read_global(true);
    assert_eq!(pool.pooled_client_count(), 0);
    assert!(oob_cache_scrub_invocation_count() > scrubs_before_global);
}
