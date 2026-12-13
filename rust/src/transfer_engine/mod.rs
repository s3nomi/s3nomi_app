//! Modular S3nomi zero-knowledge transfer engine (`30.12`).
//!
//! Decomposes the former monolithic `api::client::transfers` module into focused domain units:
//! - [`context`]: shared upload & download pre-flight validators, `MultipartAbortGuard`, canary
//!   decryption diagnostics, and paginated `ListObjectsV2` streaming.
//! - [`streaming_upload`]: chunked v3 STREAM AEAD + S3 Multipart upload state machine (`~8 MiB` RAM).
//! - [`streaming_download`]: chunked HTTP `Range` + `If-Match` v3 STREAM AEAD download state machine.
//! - [`single_transfer`]: single-call payload/file/raw-byte uploads and atomic `.part` file downloads.
//! - [`datamap_sync`]: `/_s3nomi/manifest/{bucket}` and concurrent `HEAD` Autonomi datamap polling.
//! - [`folder_ops`]: folder marker creation, batch `DELETE`, and recursive prefix key discovery.
//! - [`wasm_dom_download`]: WebAssembly DOM `<a download>` + `Blob` browser download trigger.

pub mod active_uploads;
pub mod context;
pub mod datamap_sync;
pub mod folder_ops;
pub mod manifest_archive;
pub mod oob_router;
pub mod single_transfer;
pub mod streaming_download;
pub mod streaming_upload;
pub mod vault_epoch;
pub mod wasm_dom_download;

pub use active_uploads::*;
pub use context::*;
pub use datamap_sync::*;
pub use folder_ops::*;
pub use manifest_archive::*;
pub use oob_router::*;
pub use single_transfer::*;
pub use streaming_download::*;
pub use streaming_upload::*;
pub use vault_epoch::*;
#[cfg(target_arch = "wasm32")]
pub use wasm_dom_download::*;

#[cfg(test)]
mod tests;
