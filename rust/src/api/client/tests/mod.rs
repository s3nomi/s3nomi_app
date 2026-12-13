#![allow(unused_mut, unused_imports)]

pub(super) use super::*;
#[cfg(not(target_arch = "wasm32"))]
pub(super) use crate::local_daemon::{
    are_local_s3nomi_dev_binaries_available_with_env, find_s3nomi_binary_with_env,
    is_local_s3nomi_running_with_env, shutdown_and_cleanup_local_server_with_env,
    start_local_s3nomi_gateway_with_env, stop_local_server_preserving_data_with_env,
    DaemonEnvConfig,
};
pub(super) use crate::s3_client::S3HttpClient;
pub(super) use crate::s3_utils::{
    committed_or_spooled_datamap, is_committed_datamap as s3_is_committed_datamap,
    is_empty_or_slash_only_key, normalize_folder_prefix as s3_normalize_folder_prefix,
    normalize_listing_prefix, normalize_manifest_datamap as s3_normalize_manifest_datamap,
    normalize_object_key, sanitize_download_filename, validate_and_normalize_folder_key,
    validate_and_normalize_object_key, SPOOLED_DATAMAP,
};
#[cfg(not(target_arch = "wasm32"))]
pub(super) use crate::s3_utils::{
    escape_shell_double_quoted, unescape_shell_double_quoted,
    validate_tenant_name as s3_validate_tenant_name,
};
pub(super) use crate::session_core::{extract_tenant_metric_bytes, extract_tenant_quota_bytes};
pub(super) use crate::test_support::mock_s3::{
    allocate_ephemeral_port, dead_loopback_endpoint_preferring, HookAction, ManifestBehavior,
    MetricsBehavior, MockHttpResponse, MockS3Store, RecordedRequest, StoredMockObject,
    TenantQuotaHeadersConfig, TestS3Server,
};
#[cfg(not(target_arch = "wasm32"))]
pub(super) use crate::test_support::TestProcessCleanupGuard;
#[cfg(unix)]
pub(super) use crate::test_support::{spawn_script_null_stdio, write_exec_script};
pub(super) use crate::test_support::{TempPathCleanupGuard, TempTestDir};
pub(super) use std::cmp::Ordering;
pub(super) use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod support;
pub(super) use support::*;

mod config_tests;
mod local_profile_tests;
mod local_server_tests;
mod metrics_quota_tests;
mod session_vault_tests;
mod transfer_tests;
