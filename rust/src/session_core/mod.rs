//! Modular session state sub-stores for `S3nomiSession` (`30.11`).
//!
//! Decomposes the former 33-field `S3nomiSessionInner` god-struct into four cohesive,
//! single-responsibility domain stores:
//! - [`BucketCatalogStore`] (`bucket_catalog`): invariant-enforcing multi-bucket catalog,
//!   streamed/snapshot sync merge & unseen-key pruning, datamap updates, and unverified/pre-metrics
//!   pending-upload accounting.
//! - [`VaultAuthState`] (`vault_auth`): connection configuration, per-tenant Argon2id master key
//!   cache, cancellation-aware `S3HttpClient` lifecycle, shared gateway tenant pre-flight,
//!   `.s3nomi-vault-canary.v3` verification, and deterministic `Zeroize` scrubbing.
//! - [`QuotaTracker`] (`quota_tracker`): server `/metrics` & `ListBuckets` header telemetry,
//!   optimistic local quota/pending adjustments, and `StorageQuotaInfo` formatting.
//! - [`UiPreferences`] (`ui_preferences`): adaptive design-system, theme-mode, color-preset, and
//!   screen-layout preferences isolated behind a dedicated lightweight `RwLock` so synchronous UI
//!   reads never contend with catalog or transfer mutations.

pub mod bucket_catalog;
pub mod oob_state;
pub mod quota_tracker;
pub mod ui_preferences;
pub mod vault_auth;

pub use bucket_catalog::*;
pub use oob_state::*;
pub use quota_tracker::*;
pub use ui_preferences::*;
pub use vault_auth::*;

#[cfg(test)]
mod tests;
