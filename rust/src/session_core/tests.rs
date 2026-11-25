use super::*;
use crate::api::client::config::{
    AppColorPreset, AppDesignSystem, AppScreenLayoutPreference, AppScreenMode, AppThemeMode,
    ConnectionConfig, PassphraseRating,
};
use crate::api::client::metrics::{ConnectionStatus, ObjectMetadata};
use crate::api::client::session::S3nomiSession;
use crate::errors::S3nomiErrorCode;
use crate::s3_utils::VAULT_CANARY_OBJECT_KEY;
use std::sync::{Arc, Barrier};

fn make_obj(key: &str, size_bytes: u64, data_map: &str, epoch_ms: i64) -> ObjectMetadata {
    ObjectMetadata {
        key: key.to_string(),
        size_bytes,
        last_modified_epoch_ms: epoch_ms,
        data_map: data_map.to_string(),
        batch_offset: 0,
        file_length: size_bytes,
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
    page_catalog.finish_page_sync(true, &mut page_quota);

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
    catalog.finish_page_sync(true, &mut quota);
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

    // Saturating subtraction never underflows below 0
    quota.adjust_local_quota_delta(10_000, 0);
    quota.adjust_local_pending_delta(10, 0);
    assert_eq!(quota.tenant_used_bytes(), Some(0));
    assert_eq!(quota.monthly_used_bytes(), Some(0));
    assert_eq!(quota.pending_uploads(), Some(0));
}
