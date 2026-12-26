//! Streaming zero-knowledge `.s3nomi-manifest.v3` (`S3N\x03` 8 MiB STREAM AEAD) and interoperable
//! `.ndjson` / `.json` coordinate manifest archive exporter & importer (`34.1`).
//!
//! Enables operators and end users to archive a bucket's committed Autonomi `{ key, size, etag,
//! datamap, batch_offset, file_length }` coordinates locally and mount a Read-Only Out-of-Band
//! Recovery catalog even when the s3nomi HTTP gateway is completely unreachable.

use crate::api::client::metrics::ObjectMetadata;
use crate::crypto_v3::{
    decode_wire_key_siv_or_cleartext, try_grow_zeroizing_exact, StreamDecryptorV3,
    StreamEncryptorV3, DEFAULT_STREAM_CHUNK_SHIFT, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3,
};
use crate::errors::S3nomiError;
use crate::s3_client::{
    ManifestEntry, ManifestQueryOptions, RemoteManifestStreamOutcome, ResolvedObjectCoordinates,
    S3HttpClient,
};
use crate::s3_utils::{
    is_committed_datamap, is_empty_or_slash_only_key, is_reserved_vault_sentinel_key,
    normalize_bucket_name, normalize_etag, normalize_manifest_datamap, normalize_object_key,
    validate_bucket_name, validate_object_key,
};
use crate::session_core::MAX_ACTIVE_BUCKET_OBJECTS;
use crate::utc_time::UtcDateTime;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

/// Bounded `64 KiB` streaming read window for NDJSON / JSON manifest ingestion (`34.1`).
pub const MANIFEST_ARCHIVE_IO_BUF_BYTES: usize = 64 * 1024;

/// Initial fallible `Zeroizing` staging capacity for `SealedV3` export (`64 KiB`), growing up to
/// `STREAM_CHUNK_PLAIN_LEN` (`8 MiB`) only when an archive exceeds `64 KiB`.
const INITIAL_SEAL_STAGE_CAP_BYTES: usize = 64 * 1024;

/// Initial fallible `Zeroizing` per-record JSON serialization scratch buffer (`4 KiB`).
const INITIAL_LINE_SCRATCH_CAP_BYTES: usize = 4 * 1024;

/// Hard upper bound on a single serialized NDJSON manifest line (`8 MiB`) to bound memory against
/// adversarial newline-free inputs.
const MAX_SINGLE_MANIFEST_RECORD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum offline manifest archive size accepted on `wasm32` (`64 MiB` post-expiry rescue
/// allowance within the shared `256 MiB` WebAssembly linear memory).
#[cfg(target_arch = "wasm32")]
pub const MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum offline manifest archive size accepted on native targets (`512 MiB`).
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum serialized in-memory export buffer size (`64 MiB` on `wasm32`, `128 MiB` on native).
#[cfg(target_arch = "wasm32")]
const MAX_EXPORT_MEMORY_BYTES: usize = 64 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_EXPORT_MEMORY_BYTES: usize = 128 * 1024 * 1024;

/// On-disk / wire representation of an exported or imported coordinate manifest archive (`34.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestArchiveFormat {
    /// Zero-knowledge `S3N\x03` (`8 MiB` STREAM ChaCha20-Poly1305) encrypted NDJSON archive
    /// protecting object keys/filenames, sizes, ETags, and coordinates at rest under `master_key`.
    SealedV3,
    /// Unencrypted UTF-8 NDJSON (`1` `ManifestEntry` JSON object per line) interoperable with
    /// `GET /_s3nomi/manifest/{bucket}?format=ndjson` and external CLI/SDK recovery scripts.
    PlainNdjson,
    /// Unencrypted UTF-8 JSON array (`[...]`, accepted on import for compatibility with
    /// `GET /_s3nomi/manifest/{bucket}` snapshots).
    PlainJsonArray,
}

/// Summary statistics returned after exporting a bucket coordinate manifest (`34.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestExportSummary {
    pub exported_entries: usize,
    pub skipped_uncommitted_entries: usize,
    pub archive_bytes_written: u64,
    pub format: ManifestArchiveFormat,
}

/// Validated, deduplicated catalog and coordinate index imported from an offline manifest (`34.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedOfflineManifest {
    pub objects: Vec<ObjectMetadata>,
    pub coordinates_by_key: HashMap<String, ResolvedObjectCoordinates>,
    pub archive_format: ManifestArchiveFormat,
    pub skipped_uncommitted_count: usize,
    pub ingest_capped: bool,
    pub detected_siv_keys: bool,
    pub raw_wire_key_overrides: HashMap<String, String>,
}

fn fallible_zeroized_vec(cap: usize, label: &str) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let mut v = Vec::new();
    if cap > 0 && v.try_reserve_exact(cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {cap} bytes for {label}"
        )));
    }
    Ok(Zeroizing::new(v))
}

fn parse_created_at_epoch_ms(raw: &str) -> i64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Some(dt) = UtcDateTime::parse_rfc3339(trimmed) {
        return dt.timestamp_millis();
    }
    // `s3nomi` SQLite `CURRENT_TIMESTAMP` formats as `YYYY-MM-DD HH:MM:SS` (19 ASCII bytes).
    if trimmed.len() == 19 && trimmed.as_bytes()[10] == b' ' {
        let iso = format!("{}T{}Z", &trimmed[..10], &trimmed[11..]);
        if let Some(dt) = UtcDateTime::parse_rfc3339(&iso) {
            return dt.timestamp_millis();
        }
    }
    0
}

/// Converts a catalog [`ObjectMetadata`] into a canonical committed [`ManifestEntry`], returning
/// `None` for `.s3nomi-vault-canary.v3`, empty/slash-only keys, invalid keys, or uncommitted
/// (`""` / `"spooled"`) entries.
pub fn manifest_entry_from_object_metadata(obj: &ObjectMetadata) -> Option<ManifestEntry> {
    if validate_object_key(&obj.key).is_err() {
        return None;
    }
    let clean_key = normalize_object_key(&obj.key);
    if is_empty_or_slash_only_key(clean_key) || is_reserved_vault_sentinel_key(clean_key) {
        return None;
    }
    let normalized_dm = normalize_manifest_datamap(&obj.data_map);
    if !is_committed_datamap(&normalized_dm) {
        return None;
    }
    let archive_dm = crate::s3_utils::strip_tenant_sealed_datamap_for_archive(&normalized_dm)
        .map(ToString::to_string)
        .unwrap_or(normalized_dm);
    let file_length = if obj.file_length > 0 {
        obj.file_length
    } else {
        obj.size_bytes
    };
    let size = if obj.size_bytes > 0 {
        obj.size_bytes
    } else {
        file_length
    };
    let created_at = if obj.last_modified_epoch_ms > 0 {
        UtcDateTime::from_unix_millis(obj.last_modified_epoch_ms).format_rfc3339_millis()
    } else {
        String::new()
    };
    Some(ManifestEntry {
        key: clean_key.to_string(),
        size,
        etag: String::new(),
        datamap: archive_dm,
        batch_offset: obj.batch_offset,
        file_length,
        created_at,
        version_id: None,
        is_latest: Some(true),
        standalone: obj.is_standalone && obj.batch_offset == 0 && !clean_key.ends_with('/'),
        s3n_bind: obj
            .s3n_bind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase()),
    })
}

/// Canonicalizes a [`ManifestEntry`] reference for export without cloning rejected records (`34.1`):
/// - Skips `.s3nomi-vault-canary.v3`, empty/slash-only keys, and historical (`is_latest == Some(false)`) records.
/// - Returns `Ok(None)` when the entry is uncommitted (`""` / `"spooled"`), incrementing
///   `skipped_uncommitted`.
/// - Returns `Err(...)` if the object key fails [`validate_object_key`] or `batch_offset + file_length` overflows `u64`.
fn canonicalize_entry_ref_for_export(
    entry: &ManifestEntry,
    skipped_uncommitted: &mut usize,
) -> Result<Option<ManifestEntry>, S3nomiError> {
    if entry.is_latest == Some(false) {
        return Ok(None);
    }
    validate_object_key(&entry.key)?;
    let clean_key = normalize_object_key(&entry.key);
    if is_empty_or_slash_only_key(clean_key) || is_reserved_vault_sentinel_key(clean_key) {
        return Ok(None);
    }
    let normalized_dm = normalize_manifest_datamap(&entry.datamap);
    if !is_committed_datamap(&normalized_dm) {
        *skipped_uncommitted = skipped_uncommitted.saturating_add(1);
        return Ok(None);
    }
    let archive_dm = crate::s3_utils::strip_tenant_sealed_datamap_for_archive(&normalized_dm)
        .map(ToString::to_string)
        .unwrap_or(normalized_dm);
    let file_length = if entry.file_length > 0 {
        entry.file_length
    } else {
        entry.size
    };
    let size = if entry.size > 0 {
        entry.size
    } else {
        file_length
    };
    if entry.batch_offset.checked_add(file_length).is_none() {
        return Err(S3nomiError::internal(format!(
            "Manifest coordinate overflow on '{}': batch_offset ({}) + file_length ({file_length}) exceeds u64",
            clean_key, entry.batch_offset
        )));
    }
    Ok(Some(ManifestEntry {
        key: clean_key.to_string(),
        size,
        etag: normalize_etag(&entry.etag),
        datamap: archive_dm,
        batch_offset: entry.batch_offset,
        file_length,
        created_at: entry.created_at.clone(),
        version_id: entry.version_id.clone(),
        is_latest: Some(true),
        standalone: entry.standalone && entry.batch_offset == 0 && !clean_key.ends_with('/'),
        s3n_bind: entry
            .s3n_bind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase()),
    }))
}

struct CountingPlainWriter<'a, W: Write> {
    inner: &'a mut W,
    written: u64,
}

impl<W: Write> CountingPlainWriter<'_, W> {
    fn write_record_bytes(&mut self, bytes: &[u8]) -> Result<(), S3nomiError> {
        self.inner
            .write_all(bytes)
            .map_err(|e| S3nomiError::internal(format!("Failed writing manifest archive: {e}")))?;
        self.written = self.written.saturating_add(bytes.len() as u64);
        Ok(())
    }
}

struct SealedV3StreamSink<'a, W: Write> {
    writer: &'a mut W,
    encryptor: StreamEncryptorV3,
    stage_buf: Zeroizing<Vec<u8>>,
    written: u64,
}

impl<'a, W: Write> SealedV3StreamSink<'a, W> {
    fn new(writer: &'a mut W, master_key: &[u8; 32]) -> Result<Self, S3nomiError> {
        let encryptor = StreamEncryptorV3::new(*master_key, DEFAULT_STREAM_CHUNK_SHIFT)?;
        let stage_buf =
            fallible_zeroized_vec(INITIAL_SEAL_STAGE_CAP_BYTES, "v3 manifest stage buffer")?;
        Ok(Self {
            writer,
            encryptor,
            stage_buf,
            written: 0,
        })
    }

    /// Appends plaintext bytes, flushing full `8 MiB` non-final frames ONLY when at least `1`
    /// subsequent plaintext byte follows so multi-chunk streams never end with an invalid 0-byte
    /// trailing final frame.
    fn push_plaintext(&mut self, mut data: &[u8]) -> Result<(), S3nomiError> {
        let chunk_cap = self.encryptor.chunk_plain_len();
        while !data.is_empty() {
            if self.stage_buf.len() == chunk_cap {
                let mut frame = Zeroizing::new(
                    self.encryptor
                        .encrypt_chunk(&self.stage_buf, /* is_final */ false)?,
                );
                self.writer.write_all(&frame).map_err(|e| {
                    S3nomiError::internal(format!("Failed writing sealed manifest frame: {e}"))
                })?;
                self.written = self.written.saturating_add(frame.len() as u64);
                frame.zeroize();
                self.stage_buf.zeroize();
                self.stage_buf.clear();
            }

            let avail = chunk_cap - self.stage_buf.len();
            let take = data.len().min(avail);
            let needed = self.stage_buf.len() + take;
            if self.stage_buf.capacity() < needed {
                let next_cap = self
                    .stage_buf
                    .capacity()
                    .max(INITIAL_SEAL_STAGE_CAP_BYTES)
                    .saturating_mul(2)
                    .max(needed)
                    .min(chunk_cap);
                try_grow_zeroizing_exact(
                    &mut self.stage_buf,
                    next_cap,
                    "v3 manifest stage buffer",
                )?;
            }
            self.stage_buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(())
    }

    fn finish(mut self) -> Result<u64, S3nomiError> {
        let mut final_frame = Zeroizing::new(
            self.encryptor
                .encrypt_chunk(&self.stage_buf, /* is_final */ true)?,
        );
        self.stage_buf.zeroize();
        self.stage_buf.clear();
        self.writer.write_all(&final_frame).map_err(|e| {
            S3nomiError::internal(format!("Failed writing final sealed manifest frame: {e}"))
        })?;
        self.written = self.written.saturating_add(final_frame.len() as u64);
        final_frame.zeroize();
        Ok(self.written)
    }
}

enum ExportSink<'a, W: Write> {
    Sealed(Box<SealedV3StreamSink<'a, W>>),
    Plain(CountingPlainWriter<'a, W>),
}

impl<'a, W: Write> ExportSink<'a, W> {
    fn new(
        writer: &'a mut W,
        format: ManifestArchiveFormat,
        master_key: Option<&[u8; 32]>,
    ) -> Result<Self, S3nomiError> {
        match format {
            ManifestArchiveFormat::SealedV3 => {
                let Some(key_ref) = master_key else {
                    return Err(S3nomiError::missing_vault_key(
                        "Vault master key is required to export a sealed .s3nomi-manifest.v3 archive",
                    ));
                };
                Ok(Self::Sealed(Box::new(SealedV3StreamSink::new(
                    writer, key_ref,
                )?)))
            }
            ManifestArchiveFormat::PlainNdjson | ManifestArchiveFormat::PlainJsonArray => {
                Ok(Self::Plain(CountingPlainWriter {
                    inner: writer,
                    written: 0,
                }))
            }
        }
    }

    fn write_line(&mut self, line_bytes: &[u8]) -> Result<(), S3nomiError> {
        match self {
            Self::Sealed(s) => s.push_plaintext(line_bytes),
            Self::Plain(p) => p.write_record_bytes(line_bytes),
        }
    }

    fn finish(self) -> Result<(u64, ManifestArchiveFormat), S3nomiError> {
        match self {
            Self::Sealed(s) => Ok((s.finish()?, ManifestArchiveFormat::SealedV3)),
            Self::Plain(p) => Ok((p.written, ManifestArchiveFormat::PlainNdjson)),
        }
    }
}

fn serialize_entry_ndjson_line(
    entry: &ManifestEntry,
    scratch: &mut Zeroizing<Vec<u8>>,
) -> Result<(), S3nomiError> {
    scratch.zeroize();
    scratch.clear();
    // Serialize into a temporary Vec and copy via `try_grow_zeroizing_exact` so `Zeroizing` never
    // leaves un-scrubbed plaintext in freed heap blocks during `serde_json` buffer growth.
    let mut tmp =
        Zeroizing::new(serde_json::to_vec(entry).map_err(|e| {
            S3nomiError::internal(format!("Failed to serialize manifest record: {e}"))
        })?);
    let total_len = tmp.len().saturating_add(1);
    if total_len > MAX_SINGLE_MANIFEST_RECORD_BYTES {
        tmp.zeroize();
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Serialized manifest record ({total_len} bytes) exceeds {MAX_SINGLE_MANIFEST_RECORD_BYTES}-byte limit"
        )));
    }
    if scratch.capacity() < total_len {
        let target_cap = scratch
            .capacity()
            .max(INITIAL_LINE_SCRATCH_CAP_BYTES)
            .saturating_mul(2)
            .max(total_len);
        try_grow_zeroizing_exact(scratch, target_cap, "manifest NDJSON line buffer")?;
    }
    scratch.extend_from_slice(&tmp);
    scratch.push(b'\n');
    tmp.zeroize();
    Ok(())
}

fn wrap_and_zeroize_optional_key(master_key: &mut Option<[u8; 32]>) -> Option<Zeroizing<[u8; 32]>> {
    let guard = master_key.as_ref().copied().map(Zeroizing::new);
    if let Some(k) = master_key.as_mut() {
        k.zeroize();
    }
    *master_key = None;
    guard
}

fn export_manifest_entries_to_writer_with_key_ref<W, I>(
    entries: I,
    format: ManifestArchiveFormat,
    master_key: Option<&[u8; 32]>,
    cancel_flag: Option<&AtomicBool>,
    writer: &mut W,
) -> Result<ManifestExportSummary, S3nomiError>
where
    W: Write,
    I: IntoIterator<Item = ManifestEntry>,
{
    let mut sink = ExportSink::new(writer, format, master_key)?;
    let mut line_scratch = fallible_zeroized_vec(
        INITIAL_LINE_SCRATCH_CAP_BYTES,
        "manifest NDJSON line buffer",
    )?;
    let mut exported_entries = 0usize;
    let mut skipped_uncommitted_entries = 0usize;

    for mut raw_entry in entries {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            crate::s3_client::zeroize_manifest_entry(&mut raw_entry);
            line_scratch.zeroize();
            return Err(S3nomiError::cancelled());
        }
        let canon_res =
            canonicalize_entry_ref_for_export(&raw_entry, &mut skipped_uncommitted_entries);
        crate::s3_client::zeroize_manifest_entry(&mut raw_entry);
        let Some(mut clean_entry) = canon_res? else {
            continue;
        };
        let ser_res = serialize_entry_ndjson_line(&clean_entry, &mut line_scratch);
        crate::s3_client::zeroize_manifest_entry(&mut clean_entry);
        ser_res?;
        sink.write_line(&line_scratch)?;
        exported_entries += 1;
    }

    line_scratch.zeroize();
    let (archive_bytes_written, actual_format) = sink.finish()?;
    writer
        .flush()
        .map_err(|e| S3nomiError::internal(format!("Failed flushing manifest archive: {e}")))?;

    Ok(ManifestExportSummary {
        exported_entries,
        skipped_uncommitted_entries,
        archive_bytes_written,
        format: actual_format,
    })
}

/// Streams committed [`ManifestEntry`] items into `writer` as either a zero-knowledge
/// `.s3nomi-manifest.v3` (`S3N\x03` 8 MiB STREAM AEAD) archive or standard UTF-8 `.ndjson` (`34.1`).
pub fn export_manifest_entries_to_writer<W, I>(
    entries: I,
    format: ManifestArchiveFormat,
    mut master_key: Option<[u8; 32]>,
    cancel_flag: Option<&AtomicBool>,
    writer: &mut W,
) -> Result<ManifestExportSummary, S3nomiError>
where
    W: Write,
    I: IntoIterator<Item = ManifestEntry>,
{
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    export_manifest_entries_to_writer_with_key_ref(
        entries,
        format,
        key_guard.as_deref(),
        cancel_flag,
        writer,
    )
}

/// Exports committed entries from an in-memory catalog slice (`&[ObjectMetadata]`) to `writer`.
pub fn export_catalog_objects_to_writer<W: Write>(
    objects: &[ObjectMetadata],
    format: ManifestArchiveFormat,
    mut master_key: Option<[u8; 32]>,
    cancel_flag: Option<&AtomicBool>,
    writer: &mut W,
) -> Result<ManifestExportSummary, S3nomiError> {
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    let mut skipped_uncommitted = 0usize;
    let iter = objects.iter().filter_map(|obj| {
        let clean_key = normalize_object_key(&obj.key);
        if is_reserved_vault_sentinel_key(clean_key) || is_empty_or_slash_only_key(clean_key) {
            return None;
        }
        match manifest_entry_from_object_metadata(obj) {
            Some(entry) => Some(entry),
            None => {
                if validate_object_key(&obj.key).is_ok() {
                    skipped_uncommitted = skipped_uncommitted.saturating_add(1);
                }
                None
            }
        }
    });
    let mut summary = export_manifest_entries_to_writer_with_key_ref(
        iter,
        format,
        key_guard.as_deref(),
        cancel_flag,
        writer,
    )?;
    summary.skipped_uncommitted_entries = summary
        .skipped_uncommitted_entries
        .saturating_add(skipped_uncommitted);
    Ok(summary)
}

fn export_remote_bucket_manifest_to_writer_with_key_ref<W: Write>(
    http_client: &S3HttpClient,
    clean_bucket: &str,
    options: &ManifestQueryOptions,
    format: ManifestArchiveFormat,
    master_key: Option<&[u8; 32]>,
    decode_siv_keys_in_sealed_v3: bool,
    writer: &mut W,
) -> Result<ManifestExportSummary, S3nomiError> {
    if matches!(format, ManifestArchiveFormat::SealedV3) && master_key.is_none() {
        return Err(S3nomiError::missing_vault_key(
            "Vault master key is required to export a sealed .s3nomi-manifest.v3 archive",
        ));
    }

    // `ExportSink::new` performs zero writes to `writer` until `write_line` or `finish` is called,
    // so a Page-0 HTTP `400`/`501` NDJSON rejection leaves `writer` untouched (`0` bytes written)
    // before falling back to paginated JSON (`format_ndjson = false`).
    let mut sink = ExportSink::new(writer, format, master_key)?;
    let mut line_scratch = fallible_zeroized_vec(
        INITIAL_LINE_SCRATCH_CAP_BYTES,
        "manifest NDJSON line buffer",
    )?;
    let mut exported_entries = 0usize;
    let mut skipped_uncommitted_entries = 0usize;
    let should_decode_siv = decode_siv_keys_in_sealed_v3
        && matches!(format, ManifestArchiveFormat::SealedV3)
        && master_key.is_some();

    let mut flush_page =
        |page: &mut crate::s3_client::ZeroizingManifestPage| -> Result<(), S3nomiError> {
            page.for_each_ref_and_zeroize(|raw_entry| {
                if http_client.is_cancelled() {
                    return Err(S3nomiError::cancelled());
                }
                let Some(mut clean_entry) =
                    canonicalize_entry_ref_for_export(raw_entry, &mut skipped_uncommitted_entries)?
                else {
                    return Ok(());
                };
                if should_decode_siv {
                    if let Some(mk) = master_key {
                        let (logical_key, was_siv) =
                            decode_wire_key_siv_or_cleartext(mk, clean_bucket, &clean_entry.key);
                        if was_siv {
                            if is_reserved_vault_sentinel_key(&logical_key) {
                                crate::s3_client::zeroize_manifest_entry(&mut clean_entry);
                                return Ok(());
                            }
                            clean_entry.key = logical_key;
                        }
                    }
                }
                let ser_res = serialize_entry_ndjson_line(&clean_entry, &mut line_scratch);
                crate::s3_client::zeroize_manifest_entry(&mut clean_entry);
                ser_res?;
                sink.write_line(&line_scratch)?;
                exported_entries += 1;
                Ok(())
            })
        };

    let first_outcome = http_client.stream_bucket_manifest_pages_for_export(
        clean_bucket,
        options,
        /* format_ndjson */ true,
        &mut flush_page,
    )?;
    if matches!(
        first_outcome,
        RemoteManifestStreamOutcome::UnsupportedNdjsonOnFirstPage(_)
            | RemoteManifestStreamOutcome::NdjsonTooLargeOnFirstPage
    ) {
        let _ = http_client.stream_bucket_manifest_pages_for_export(
            clean_bucket,
            options,
            /* format_ndjson */ false,
            &mut flush_page,
        )?;
    }

    line_scratch.zeroize();
    let (archive_bytes_written, actual_format) = sink.finish()?;
    writer
        .flush()
        .map_err(|e| S3nomiError::internal(format!("Failed flushing manifest archive: {e}")))?;

    Ok(ManifestExportSummary {
        exported_entries,
        skipped_uncommitted_entries,
        archive_bytes_written,
        format: actual_format,
    })
}

/// Streams a remote bucket's committed coordinate manifest (`GET /_s3nomi/manifest/{bucket}?format=ndjson`)
/// page-by-page (`O(1 page)` bounded zeroized staging) into `writer` (`34.1`). Falls back to
/// paginated JSON (`format_ndjson = false`) strictly when Page 0 rejects `?format=ndjson` with
/// HTTP `400`/`501` (`UnsupportedNdjsonOnFirstPage`) or exceeds the bounded buffer
/// (`NdjsonTooLargeOnFirstPage` / `ObjectTooLargeForBuffer`) before any bytes are written.
pub fn export_remote_bucket_manifest_to_writer<W: Write>(
    http_client: &S3HttpClient,
    bucket: &str,
    options: &ManifestQueryOptions,
    format: ManifestArchiveFormat,
    master_key: Option<[u8; 32]>,
    writer: &mut W,
) -> Result<ManifestExportSummary, S3nomiError> {
    export_remote_bucket_manifest_to_writer_with_siv_decode(
        http_client,
        bucket,
        options,
        format,
        master_key,
        true,
        writer,
    )
}

pub fn export_remote_bucket_manifest_to_writer_with_siv_decode<W: Write>(
    http_client: &S3HttpClient,
    bucket: &str,
    options: &ManifestQueryOptions,
    format: ManifestArchiveFormat,
    mut master_key: Option<[u8; 32]>,
    decode_siv_keys_in_sealed_v3: bool,
    writer: &mut W,
) -> Result<ManifestExportSummary, S3nomiError> {
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    let clean_bucket = normalize_bucket_name(bucket);
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }
    validate_bucket_name(clean_bucket)?;
    export_remote_bucket_manifest_to_writer_with_key_ref(
        http_client,
        clean_bucket,
        options,
        format,
        key_guard.as_deref(),
        decode_siv_keys_in_sealed_v3,
        writer,
    )
}

struct BoundedMemoryExportWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl BoundedMemoryExportWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
        }
    }
}

impl Write for BoundedMemoryExportWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let next_len =
            self.buf.len().checked_add(data.len()).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::OutOfMemory, "size overflow")
            })?;
        if next_len > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                format!(
                    "manifest archive exceeds {}-byte in-memory export cap",
                    self.max_bytes
                ),
            ));
        }
        if self.buf.capacity() < next_len {
            let target = self
                .buf
                .capacity()
                .max(4096)
                .saturating_mul(2)
                .max(next_len)
                .min(self.max_bytes);
            let add = target - self.buf.len();
            self.buf.try_reserve_exact(add).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "failed to reserve manifest export buffer",
                )
            })?;
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Streams a remote bucket's committed coordinate manifest into a fallibly-reserved, byte-capped
/// memory vector (`<= 32 MiB` on `wasm32`, `<= 128 MiB` on native) (`34.1`, `34.4`).
pub fn export_remote_bucket_manifest_to_bytes(
    http_client: &S3HttpClient,
    bucket: &str,
    options: &ManifestQueryOptions,
    format: ManifestArchiveFormat,
    master_key: Option<[u8; 32]>,
) -> Result<(Vec<u8>, ManifestExportSummary), S3nomiError> {
    export_remote_bucket_manifest_to_bytes_with_siv_decode(
        http_client,
        bucket,
        options,
        format,
        master_key,
        true,
    )
}

pub fn export_remote_bucket_manifest_to_bytes_with_siv_decode(
    http_client: &S3HttpClient,
    bucket: &str,
    options: &ManifestQueryOptions,
    format: ManifestArchiveFormat,
    mut master_key: Option<[u8; 32]>,
    decode_siv_keys_in_sealed_v3: bool,
) -> Result<(Vec<u8>, ManifestExportSummary), S3nomiError> {
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    let clean_bucket = normalize_bucket_name(bucket);
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }
    validate_bucket_name(clean_bucket)?;
    let mut mem = BoundedMemoryExportWriter::new(MAX_EXPORT_MEMORY_BYTES);
    let summary = export_remote_bucket_manifest_to_writer_with_key_ref(
        http_client,
        clean_bucket,
        options,
        format,
        key_guard.as_deref(),
        decode_siv_keys_in_sealed_v3,
        &mut mem,
    )?;
    Ok((mem.buf, summary))
}

/// Exports committed [`ManifestEntry`] items into a bounded memory byte vector (used for browser
/// `Blob` downloads on `wasm32` and deterministic unit tests).
pub fn export_manifest_entries_to_bytes<I>(
    entries: I,
    format: ManifestArchiveFormat,
    mut master_key: Option<[u8; 32]>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<(Vec<u8>, ManifestExportSummary), S3nomiError>
where
    I: IntoIterator<Item = ManifestEntry>,
{
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    let mut mem = BoundedMemoryExportWriter::new(MAX_EXPORT_MEMORY_BYTES);
    let summary = export_manifest_entries_to_writer_with_key_ref(
        entries,
        format,
        key_guard.as_deref(),
        cancel_flag,
        &mut mem,
    )?;
    Ok((mem.buf, summary))
}

/// Exports committed catalog [`ObjectMetadata`] items into a bounded memory byte vector.
pub fn export_catalog_objects_to_bytes(
    objects: &[ObjectMetadata],
    format: ManifestArchiveFormat,
    mut master_key: Option<[u8; 32]>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<(Vec<u8>, ManifestExportSummary), S3nomiError> {
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    let mut mem = BoundedMemoryExportWriter::new(MAX_EXPORT_MEMORY_BYTES);
    let mut skipped_uncommitted = 0usize;
    let iter = objects.iter().filter_map(|obj| {
        let clean_key = normalize_object_key(&obj.key);
        if is_reserved_vault_sentinel_key(clean_key) || is_empty_or_slash_only_key(clean_key) {
            return None;
        }
        match manifest_entry_from_object_metadata(obj) {
            Some(entry) => Some(entry),
            None => {
                if validate_object_key(&obj.key).is_ok() {
                    skipped_uncommitted = skipped_uncommitted.saturating_add(1);
                }
                None
            }
        }
    });
    let mut summary = export_manifest_entries_to_writer_with_key_ref(
        iter,
        format,
        key_guard.as_deref(),
        cancel_flag,
        &mut mem,
    )?;
    summary.skipped_uncommitted_entries = summary
        .skipped_uncommitted_entries
        .saturating_add(skipped_uncommitted);
    Ok((mem.buf, summary))
}

/// Atomically writes an exported coordinate manifest to `target_path` via [`AtomicPartFile`]
/// (`O_NOFOLLOW`, `0600` permissions on Unix, `sync_all()`, atomic rename commit) (`34.1`).
///
/// Pre-validates `target_path` AND creates the sibling `.part` file **before** invoking
/// `derive_key` so symlink, overwrite, or permission errors never trigger an unnecessary `64 MiB`
/// Argon2id derivation, and keeps the derived key inside `Zeroizing<[u8; 32]>` without stack copies.
#[cfg(not(target_arch = "wasm32"))]
pub fn export_manifest_entries_to_path<I, K>(
    entries: I,
    format: ManifestArchiveFormat,
    target_path: &str,
    overwrite: bool,
    cancel_flag: Option<&AtomicBool>,
    derive_key: K,
) -> Result<(String, ManifestExportSummary), S3nomiError>
where
    I: IntoIterator<Item = ManifestEntry>,
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    let trimmed_target = super::context::validate_download_target_path_syntax(target_path)?;
    let file_path = std::path::Path::new(trimmed_target);
    let resolved_target =
        crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?;
    let parent_dir = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut part_file = crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;
    let master_key_guard: Option<Zeroizing<[u8; 32]>> = match format {
        ManifestArchiveFormat::SealedV3 => Some(Zeroizing::new(derive_key()?)),
        ManifestArchiveFormat::PlainNdjson | ManifestArchiveFormat::PlainJsonArray => None,
    };

    let summary = {
        let mut buf_writer =
            std::io::BufWriter::with_capacity(MANIFEST_ARCHIVE_IO_BUF_BYTES, part_file.file_mut()?);
        let summary = export_manifest_entries_to_writer_with_key_ref(
            entries,
            format,
            master_key_guard.as_deref(),
            cancel_flag,
            &mut buf_writer,
        )?;
        buf_writer.flush().map_err(|e| {
            S3nomiError::internal(format!("Failed to flush {}: {e}", file_path.display()))
        })?;
        summary
    };
    drop(master_key_guard);
    part_file.sync_and_close()?;
    part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
    let _ = crate::fs_security::enforce_private_file_security_after_commit(&resolved_target)?;
    Ok((resolved_target.to_string_lossy().to_string(), summary))
}

/// Atomically writes a remote bucket's coordinate manifest to `target_path` via [`AtomicPartFile`]
/// (`O_NOFOLLOW`, `0600`, `sync_all()`) (`34.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn export_remote_bucket_manifest_to_path<K>(
    http_client: &S3HttpClient,
    bucket: &str,
    options: &ManifestQueryOptions,
    format: ManifestArchiveFormat,
    target_path: &str,
    overwrite: bool,
    derive_key: K,
) -> Result<(String, ManifestExportSummary), S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    export_remote_bucket_manifest_to_path_with_siv_decode(
        http_client,
        bucket,
        options,
        format,
        target_path,
        overwrite,
        true,
        derive_key,
    )
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn export_remote_bucket_manifest_to_path_with_siv_decode<K>(
    http_client: &S3HttpClient,
    bucket: &str,
    options: &ManifestQueryOptions,
    format: ManifestArchiveFormat,
    target_path: &str,
    overwrite: bool,
    decode_siv_keys_in_sealed_v3: bool,
    derive_key: K,
) -> Result<(String, ManifestExportSummary), S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    let clean_bucket = normalize_bucket_name(bucket);
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }
    validate_bucket_name(clean_bucket)?;
    let trimmed_target = super::context::validate_download_target_path_syntax(target_path)?;
    let file_path = std::path::Path::new(trimmed_target);
    let resolved_target =
        crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?;
    let parent_dir = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut part_file = crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;
    let master_key_guard: Option<Zeroizing<[u8; 32]>> = match format {
        ManifestArchiveFormat::SealedV3 => Some(Zeroizing::new(derive_key()?)),
        ManifestArchiveFormat::PlainNdjson | ManifestArchiveFormat::PlainJsonArray => None,
    };

    let summary = {
        let mut buf_writer =
            std::io::BufWriter::with_capacity(MANIFEST_ARCHIVE_IO_BUF_BYTES, part_file.file_mut()?);
        let summary = export_remote_bucket_manifest_to_writer_with_key_ref(
            http_client,
            clean_bucket,
            options,
            format,
            master_key_guard.as_deref(),
            decode_siv_keys_in_sealed_v3,
            &mut buf_writer,
        )?;
        buf_writer.flush().map_err(|e| {
            S3nomiError::internal(format!("Failed to flush {}: {e}", file_path.display()))
        })?;
        summary
    };
    drop(master_key_guard);
    part_file.sync_and_close()?;
    part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
    let _ = crate::fs_security::enforce_private_file_security_after_commit(&resolved_target)?;
    Ok((resolved_target.to_string_lossy().to_string(), summary))
}

// ============================================================================
// Streaming Import & Strict Validation (`34.1`)
// ============================================================================

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, S3nomiError> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(S3nomiError::stream_interrupted(format!(
                    "Failed reading offline manifest archive: {e}"
                )))
            }
        }
    }
    Ok(total)
}

/// Byte-capped reader preventing unbounded input streams from exhausting memory or CPU.
struct ByteBoundedReader<R> {
    inner: R,
    read_so_far: u64,
    max_bytes: u64,
    exceeded: bool,
}

impl<R: Read> ByteBoundedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            read_so_far: 0,
            max_bytes,
            exceeded: false,
        }
    }
}

impl<R: Read> Read for ByteBoundedReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let n = self.inner.read(out)?;
        self.read_so_far = self.read_so_far.saturating_add(n as u64);
        if self.read_so_far > self.max_bytes {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "offline manifest archive exceeds maximum allowed size ({} bytes)",
                    self.max_bytes
                ),
            ));
        }
        Ok(n)
    }
}

/// `Zeroizing` `64 KiB` buffered reader (`BufRead` + `Read`) ensuring decrypted or imported object
/// keys/filenames never persist in freed heap buffers after manifest import (`34.1`).
struct ZeroizingBufReader<R> {
    inner: R,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    filled: usize,
}

impl<R: Read> ZeroizingBufReader<R> {
    fn new(inner: R) -> Result<Self, S3nomiError> {
        let mut buf = fallible_zeroized_vec(
            MANIFEST_ARCHIVE_IO_BUF_BYTES,
            "manifest import 64 KiB read buffer",
        )?;
        buf.resize(MANIFEST_ARCHIVE_IO_BUF_BYTES, 0);
        Ok(Self {
            inner,
            buf,
            pos: 0,
            filled: 0,
        })
    }
}

impl<R> Drop for ZeroizingBufReader<R> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl<R: Read> Read for ZeroizingBufReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.filled {
            if out.len() >= self.buf.len() {
                return self.inner.read(out);
            }
            let available = self.fill_buf()?;
            if available.is_empty() {
                return Ok(0);
            }
        }
        let avail = &self.buf[self.pos..self.filled];
        let take = avail.len().min(out.len());
        out[..take].copy_from_slice(&avail[..take]);
        self.consume(take);
        Ok(take)
    }
}

impl<R: Read> BufRead for ZeroizingBufReader<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.pos >= self.filled {
            if self.filled > 0 {
                self.buf[..self.filled].zeroize();
            }
            self.pos = 0;
            self.filled = 0;
            loop {
                match self.inner.read(&mut self.buf[..]) {
                    Ok(n) => {
                        self.filled = n;
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(&self.buf[self.pos..self.filled])
    }

    fn consume(&mut self, amt: usize) {
        let next = (self.pos + amt).min(self.filled);
        self.buf[self.pos..next].zeroize();
        self.pos = next;
    }
}

/// Streaming `std::io::Read` adapter over a `S3N\x03` (`StreamDecryptorV3`) ciphertext stream.
///
/// Decrypts one frame (`<= 8 MiB`) at a time in-place inside a `Zeroizing` frame buffer, uses a
/// 1-byte EOF lookahead to enforce `is_final == 1` anti-truncation, zeroizes consumed plaintext
/// slices immediately, and preserves structured [`S3nomiError`] diagnostics across `serde_json`.
struct V3DecryptingReader<'a, R> {
    reader: R,
    decryptor: Option<StreamDecryptorV3>,
    frame_wire_cap: usize,
    frame_buf: Zeroizing<Vec<u8>>,
    frame_pos: usize,
    carry_byte: Option<u8>,
    eof_authenticated: bool,
    cancel_flag: Option<&'a AtomicBool>,
    sticky_error: Option<S3nomiError>,
}

impl<'a, R: Read> V3DecryptingReader<'a, R> {
    fn open(
        mut reader: R,
        first_four: [u8; 4],
        master_key: &[u8; 32],
        cancel_flag: Option<&'a AtomicBool>,
    ) -> Result<Self, S3nomiError> {
        let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
        header_bytes[..4].copy_from_slice(&first_four);
        let rem_read = read_exact_or_eof(&mut reader, &mut header_bytes[4..])?;
        if 4 + rem_read < ENVELOPE_HEADER_LEN {
            return Err(S3nomiError::aead_decryption_failed(
                "Truncated .s3nomi-manifest.v3 header (shorter than 32-byte S3N\\x03 envelope header)",
            ));
        }
        let decryptor = StreamDecryptorV3::from_header_bytes(*master_key, &header_bytes)?;
        let frame_wire_cap = decryptor.chunk_wire_len();
        let frame_buf = fallible_zeroized_vec(frame_wire_cap, "v3 manifest STREAM decrypt frame")?;
        Ok(Self {
            reader,
            decryptor: Some(decryptor),
            frame_wire_cap,
            frame_buf,
            frame_pos: 0,
            carry_byte: None,
            eof_authenticated: false,
            cancel_flag,
            sticky_error: None,
        })
    }

    fn pull_next_authenticated_frame(&mut self) -> Result<bool, S3nomiError> {
        if self.eof_authenticated {
            return Ok(false);
        }
        if self.cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(S3nomiError::cancelled());
        }

        self.frame_buf.zeroize();
        self.frame_buf.resize(self.frame_wire_cap, 0);
        self.frame_pos = 0;

        let mut filled = 0usize;
        if let Some(b) = self.carry_byte.take() {
            self.frame_buf[0] = b;
            filled = 1;
        }
        let got = read_exact_or_eof(&mut self.reader, &mut self.frame_buf[filled..])?;
        filled += got;
        self.frame_buf.truncate(filled);

        let mut lookahead = [0u8; 1];
        let peek_n = read_exact_or_eof(&mut self.reader, &mut lookahead)?;
        let is_final = if peek_n == 0 {
            true
        } else {
            self.carry_byte = Some(lookahead[0]);
            false
        };

        let Some(decryptor) = self.decryptor.as_mut() else {
            return Err(S3nomiError::aead_decryption_failed(
                "Manifest v3 stream decryptor already finalized",
            ));
        };
        if let Err(err) = decryptor.decrypt_chunk_in_place(&mut self.frame_buf, is_final) {
            self.frame_buf.zeroize();
            self.frame_buf.clear();
            return Err(err);
        }
        if is_final {
            if let Some(done_dec) = self.decryptor.take() {
                done_dec.finish()?;
            }
            self.eof_authenticated = true;
        }
        Ok(true)
    }

    fn take_error(&mut self) -> Option<S3nomiError> {
        self.sticky_error.take()
    }

    /// Drains any unread trailing frames through `is_final == 1` so truncated or tampered tail
    /// frames ALWAYS fail closed before `import_offline_manifest_*` returns `Ok(...)`.
    fn verify_to_eof(&mut self) -> Result<(), S3nomiError> {
        if let Some(err) = self.sticky_error.take() {
            return Err(err);
        }
        while !self.eof_authenticated {
            self.pull_next_authenticated_frame()?;
        }
        self.frame_buf.zeroize();
        self.frame_buf.clear();
        if let Some(dec) = self.decryptor.take() {
            dec.finish()?;
        }
        Ok(())
    }
}

impl<R: Read> Read for V3DecryptingReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.frame_pos < self.frame_buf.len() {
                let avail = &self.frame_buf[self.frame_pos..];
                let take = avail.len().min(out.len());
                out[..take].copy_from_slice(&avail[..take]);
                self.frame_buf[self.frame_pos..self.frame_pos + take].zeroize();
                self.frame_pos += take;
                if self.frame_pos >= self.frame_buf.len() {
                    self.frame_buf.clear();
                    self.frame_pos = 0;
                }
                return Ok(take);
            }
            if self.eof_authenticated {
                return Ok(0);
            }
            match self.pull_next_authenticated_frame() {
                Ok(true) => continue,
                Ok(false) => return Ok(0),
                Err(err) => {
                    let msg = err.message.clone();
                    self.sticky_error = Some(err);
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, msg));
                }
            }
        }
    }
}

fn deserialize_strict_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StrictU64Visitor;

    impl<'de> serde::de::Visitor<'de> for StrictU64Visitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a non-negative 64-bit integer")
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(value)
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
            if value < 0 {
                Err(E::custom(format!(
                    "negative coordinate integer {value} is forbidden"
                )))
            } else {
                Ok(value as u64)
            }
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| E::custom(format!("invalid or negative coordinate integer '{value}'")))
        }
    }

    deserializer.deserialize_any(StrictU64Visitor)
}

#[derive(Debug, Default, serde::Deserialize)]
struct StrictManifestImportWireRecord {
    #[serde(rename = "type", default)]
    record_type: Option<String>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    message: Option<String>,
    key: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_strict_u64")]
    size: Option<u64>,
    etag: Option<String>,
    datamap: Option<String>,
    #[serde(default, deserialize_with = "deserialize_strict_u64")]
    batch_offset: u64,
    #[serde(default, deserialize_with = "deserialize_strict_u64")]
    file_length: u64,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    is_latest: Option<bool>,
    #[serde(default)]
    standalone: bool,
    #[serde(default)]
    s3n_bind: Option<String>,
}

fn deserialize_optional_strict_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptionalStrictU64Visitor;

    impl<'de> serde::de::Visitor<'de> for OptionalStrictU64Visitor {
        type Value = Option<u64>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("null or a non-negative 64-bit integer")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
            if value < 0 {
                Err(E::custom(format!(
                    "negative coordinate integer {value} is forbidden"
                )))
            } else {
                Ok(Some(value as u64))
            }
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(E::custom(format!(
                    "invalid or negative coordinate integer '{value}'"
                )));
            }
            trimmed
                .parse::<u64>()
                .map(Some)
                .map_err(|_| E::custom(format!("invalid or negative coordinate integer '{value}'")))
        }
    }

    deserializer.deserialize_any(OptionalStrictU64Visitor)
}

struct StagedImportEntry {
    meta: ObjectMetadata,
    coords: ResolvedObjectCoordinates,
    explicit_is_latest: bool,
}

struct ManifestImportAccumulator<'a> {
    by_key: BTreeMap<String, StagedImportEntry>,
    max_objects: usize,
    skipped_uncommitted_count: usize,
    ingest_capped: bool,
    decode_siv_bucket: Option<&'a str>,
    master_key: Option<&'a [u8; 32]>,
    detected_siv_keys: bool,
    raw_wire_key_overrides: HashMap<String, String>,
}

impl<'a> ManifestImportAccumulator<'a> {
    fn new(
        max_objects: usize,
        decode_siv_bucket: Option<&'a str>,
        master_key: Option<&'a [u8; 32]>,
    ) -> Self {
        Self {
            by_key: BTreeMap::new(),
            max_objects,
            skipped_uncommitted_count: 0,
            ingest_capped: false,
            decode_siv_bucket: decode_siv_bucket
                .map(normalize_bucket_name)
                .filter(|b| !b.is_empty()),
            master_key,
            detected_siv_keys: false,
            raw_wire_key_overrides: HashMap::new(),
        }
    }

    fn accept_wire_record(
        &mut self,
        rec: StrictManifestImportWireRecord,
    ) -> Result<(), S3nomiError> {
        if let Some(kind) = rec.record_type.as_deref() {
            let msg = rec
                .message
                .as_deref()
                .filter(|m| !m.trim().is_empty())
                .unwrap_or("Gateway aborted NDJSON manifest stream");
            return Err(S3nomiError::stream_interrupted(format!(
                "Offline manifest contains gateway error marker ({kind}, status={}): {msg}",
                rec.status.unwrap_or(500)
            )));
        }

        let rec_key = rec.key.ok_or_else(|| {
            S3nomiError::invalid_object_key("Offline manifest entry missing required field 'key'")
        })?;
        let rec_size = rec.size.ok_or_else(|| {
            S3nomiError::internal("Offline manifest entry missing required field 'size'")
        })?;
        let rec_etag = rec.etag.ok_or_else(|| {
            S3nomiError::internal("Offline manifest entry missing required field 'etag'")
        })?;
        let rec_datamap = rec.datamap.ok_or_else(|| {
            S3nomiError::internal("Offline manifest entry missing required field 'datamap'")
        })?;

        if rec_key.is_empty() {
            return Err(S3nomiError::invalid_object_key(
                "Offline manifest entry missing object key",
            ));
        }
        validate_object_key(&rec_key)?;
        let clean_raw_key = normalize_object_key(&rec_key);
        if is_empty_or_slash_only_key(clean_raw_key)
            || is_reserved_vault_sentinel_key(clean_raw_key)
        {
            return Ok(());
        }
        if rec.is_latest == Some(false) {
            return Ok(());
        }

        let (clean_key_owned, was_siv) = match (self.decode_siv_bucket, self.master_key) {
            (Some(bucket), Some(mk)) => {
                let (decoded, was_siv) =
                    decode_wire_key_siv_or_cleartext(mk, bucket, clean_raw_key);
                if is_reserved_vault_sentinel_key(&decoded) {
                    return Ok(());
                }
                (decoded, was_siv)
            }
            _ => (clean_raw_key.to_string(), false),
        };
        if was_siv {
            self.detected_siv_keys = true;
            self.raw_wire_key_overrides.remove(&clean_key_owned);
        } else if self.decode_siv_bucket.is_some() && self.master_key.is_some() {
            self.raw_wire_key_overrides
                .insert(clean_key_owned.clone(), clean_raw_key.to_string());
        }
        let clean_key = clean_key_owned.as_str();
        let normalized_dm = normalize_manifest_datamap(&rec_datamap);
        if !is_committed_datamap(&normalized_dm) {
            self.skipped_uncommitted_count = self.skipped_uncommitted_count.saturating_add(1);
            if self
                .by_key
                .get(&clean_key_owned)
                .is_some_and(|existing| !existing.explicit_is_latest || rec.is_latest == Some(true))
            {
                self.by_key.remove(&clean_key_owned);
            }
            return Ok(());
        }

        let file_length = if rec.file_length > 0 {
            rec.file_length
        } else {
            rec_size
        };
        let size_bytes = if rec_size > 0 { rec_size } else { file_length };
        if rec.batch_offset.checked_add(file_length).is_none() {
            return Err(S3nomiError::internal(format!(
                "Offline manifest coordinate overflow on '{clean_key}': batch_offset ({}) + file_length ({file_length}) exceeds u64",
                rec.batch_offset
            )));
        }

        let explicit_is_latest = rec.is_latest == Some(true);
        if let Some(existing) = self.by_key.get(&clean_key_owned) {
            if existing.explicit_is_latest && !explicit_is_latest {
                return Ok(());
            }
        } else if self.by_key.len() >= self.max_objects {
            self.ingest_capped = true;
            return Ok(());
        }

        let is_standalone =
            rec.standalone && rec.batch_offset == 0 && !clean_key_owned.ends_with('/');
        let last_modified_epoch_ms = parse_created_at_epoch_ms(&rec.created_at);
        let meta = ObjectMetadata {
            key: clean_key_owned.clone(),
            size_bytes,
            last_modified_epoch_ms,
            data_map: normalized_dm.clone(),
            batch_offset: rec.batch_offset,
            file_length,
            is_standalone,
            s3n_bind: rec
                .s3n_bind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase()),
        };
        let coords = ResolvedObjectCoordinates {
            key: clean_key_owned.clone(),
            size_bytes,
            etag: normalize_etag(&rec_etag),
            data_map: normalized_dm,
            batch_offset: rec.batch_offset,
            file_length,
            is_standalone,
            s3n_bind: meta.s3n_bind.clone(),
        };
        self.by_key.insert(
            clean_key_owned,
            StagedImportEntry {
                meta,
                coords,
                explicit_is_latest,
            },
        );
        Ok(())
    }

    fn into_imported(self, archive_format: ManifestArchiveFormat) -> ImportedOfflineManifest {
        let mut objects = Vec::with_capacity(self.by_key.len());
        let mut coordinates_by_key = HashMap::with_capacity(self.by_key.len());
        for (key, staged) in self.by_key {
            objects.push(staged.meta);
            coordinates_by_key.insert(key, staged.coords);
        }
        ImportedOfflineManifest {
            objects,
            coordinates_by_key,
            archive_format,
            skipped_uncommitted_count: self.skipped_uncommitted_count,
            ingest_capped: self.ingest_capped,
            detected_siv_keys: self.detected_siv_keys,
            raw_wire_key_overrides: self.raw_wire_key_overrides,
        }
    }
}

fn parse_manifest_records_from_buf_read<B: BufRead>(
    buf_reader: &mut B,
    acc: &mut ManifestImportAccumulator<'_>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ManifestArchiveFormat, S3nomiError> {
    let first_non_ws = loop {
        let buf = buf_reader.fill_buf().map_err(|e| {
            S3nomiError::stream_interrupted(format!("Failed reading offline manifest stream: {e}"))
        })?;
        if buf.is_empty() {
            break None;
        }
        let ws_len = buf.iter().take_while(|b| b.is_ascii_whitespace()).count();
        if ws_len < buf.len() {
            let b = buf[ws_len];
            buf_reader.consume(ws_len);
            break Some(b);
        }
        let len = buf.len();
        buf_reader.consume(len);
    };

    let Some(first_byte) = first_non_ws else {
        return Ok(ManifestArchiveFormat::PlainNdjson);
    };

    if first_byte == b'[' {
        struct ImportArrayVisitor<'a, 'b> {
            acc: &'a mut ManifestImportAccumulator<'b>,
            cancel_flag: Option<&'a AtomicBool>,
            domain_err: &'a mut Option<S3nomiError>,
        }

        impl<'de> serde::de::Visitor<'de> for ImportArrayVisitor<'_, '_> {
            type Value = ();

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON array of offline manifest entries")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while let Some(rec) = seq.next_element::<StrictManifestImportWireRecord>()? {
                    if self.cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                        *self.domain_err = Some(S3nomiError::cancelled());
                        return Err(serde::de::Error::custom("cancelled"));
                    }
                    if let Err(err) = self.acc.accept_wire_record(rec) {
                        let msg = err.message.clone();
                        *self.domain_err = Some(err);
                        return Err(serde::de::Error::custom(msg));
                    }
                }
                Ok(())
            }
        }

        let mut domain_err: Option<S3nomiError> = None;
        let mut de = serde_json::Deserializer::from_reader(buf_reader);
        let parse_res = serde::Deserializer::deserialize_seq(
            &mut de,
            ImportArrayVisitor {
                acc,
                cancel_flag,
                domain_err: &mut domain_err,
            },
        );
        if let Some(err) = domain_err {
            return Err(err);
        }
        parse_res.map_err(|e| {
            S3nomiError::internal(format!("Failed to parse offline manifest JSON array: {e}"))
        })?;
        de.end().map_err(|e| {
            S3nomiError::internal(format!(
                "Trailing characters after offline manifest JSON array: {e}"
            ))
        })?;
        return Ok(ManifestArchiveFormat::PlainJsonArray);
    }

    let stream = serde_json::Deserializer::from_reader(buf_reader)
        .into_iter::<StrictManifestImportWireRecord>();
    for item_res in stream {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(S3nomiError::cancelled());
        }
        let rec = item_res.map_err(|e| {
            S3nomiError::internal(format!(
                "Failed to parse offline manifest NDJSON record: {e}"
            ))
        })?;
        acc.accept_wire_record(rec)?;
    }
    Ok(ManifestArchiveFormat::PlainNdjson)
}

fn import_offline_manifest_from_reader_with_key_ref<R: Read>(
    reader: R,
    master_key: Option<&[u8; 32]>,
    decode_siv_bucket: Option<&str>,
    max_objects: Option<usize>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ImportedOfflineManifest, S3nomiError> {
    let effective_cap = max_objects.unwrap_or(MAX_ACTIVE_BUCKET_OBJECTS);
    if effective_cap == 0 {
        return Err(S3nomiError::internal(
            "max_objects for offline manifest import must be >= 1",
        ));
    }

    let mut bounded = ByteBoundedReader::new(reader, MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES);
    let mut prefix = Zeroizing::new([0u8; 4]);
    let prefix_len = read_exact_or_eof(&mut bounded, &mut prefix[..])?;

    if prefix_len == 0 {
        return Ok(ImportedOfflineManifest {
            objects: Vec::new(),
            coordinates_by_key: HashMap::new(),
            archive_format: ManifestArchiveFormat::PlainNdjson,
            skipped_uncommitted_count: 0,
            ingest_capped: false,
            detected_siv_keys: false,
            raw_wire_key_overrides: HashMap::new(),
        });
    }

    if prefix_len < 4 && prefix[..prefix_len] == ENVELOPE_MAGIC_V3[..prefix_len] {
        return Err(S3nomiError::aead_decryption_failed(
            "Truncated .s3nomi-manifest.v3 header (shorter than 32-byte S3N\\x03 envelope header)",
        ));
    }

    let mut acc = ManifestImportAccumulator::new(effective_cap, decode_siv_bucket, master_key);

    if prefix_len == 4 && *prefix == ENVELOPE_MAGIC_V3 {
        let Some(k_ref) = master_key else {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required to open sealed .s3nomi-manifest.v3 archive",
            ));
        };
        let (parse_res, aead_err, verify_res) = {
            let mut v3_reader =
                V3DecryptingReader::open(&mut bounded, *prefix, k_ref, cancel_flag)?;
            let parse_res = {
                let mut zbuf = ZeroizingBufReader::new(&mut v3_reader)?;
                parse_manifest_records_from_buf_read(&mut zbuf, &mut acc, cancel_flag)
            };
            let aead_err = v3_reader.take_error();
            let verify_res = if parse_res.is_ok() && aead_err.is_none() {
                Some(v3_reader.verify_to_eof())
            } else {
                None
            };
            (parse_res, aead_err, verify_res)
        };
        if bounded.exceeded {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Offline manifest archive exceeds {MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES}-byte limit"
            )));
        }
        if let Some(err) = aead_err {
            return Err(err);
        }
        parse_res?;
        if let Some(v_res) = verify_res {
            v_res?;
        }
        return Ok(acc.into_imported(ManifestArchiveFormat::SealedV3));
    }

    let prefix_vec = {
        let mut v = fallible_zeroized_vec(prefix_len, "manifest prefix bytes")?;
        v.extend_from_slice(&prefix[..prefix_len]);
        v
    };
    let chained = std::io::Cursor::new(prefix_vec).chain(&mut bounded);
    let mut zbuf = ZeroizingBufReader::new(chained)?;
    let parse_res = parse_manifest_records_from_buf_read(&mut zbuf, &mut acc, cancel_flag);
    drop(zbuf);
    if bounded.exceeded {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Offline manifest archive exceeds {MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES}-byte limit"
        )));
    }
    let detected_format = parse_res?;
    Ok(acc.into_imported(detected_format))
}

/// Streams and strictly validates an offline coordinate manifest (`.s3nomi-manifest.v3`,
/// `.ndjson`, or `.json` array) in bounded `Zeroizing` `64 KiB` buffers (`34.1`).
///
/// - Auto-detects `S3N\x03` sealed archives (`master_key` required; fails closed with
///   [`crate::errors::S3nomiErrorCode::AeadDecryptionFailed`] on wrong key, bit flip, or truncated tail frame).
/// - Validates every key via [`validate_object_key`], rejects negative coordinate integers or
///   `batch_offset + file_length` `u64` overflows, normalizes `"autonomi://"` URIs, selects
///   `is_latest` versions, and caps distinct catalog objects at `max_objects` (defaulting to
///   [`MAX_ACTIVE_BUCKET_OBJECTS`]).
pub fn import_offline_manifest_from_reader<R: Read>(
    reader: R,
    mut master_key: Option<[u8; 32]>,
    max_objects: Option<usize>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ImportedOfflineManifest, S3nomiError> {
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    import_offline_manifest_from_reader_with_key_ref(
        reader,
        key_guard.as_deref(),
        None,
        max_objects,
        cancel_flag,
    )
}

/// Imports and validates an offline coordinate manifest from an in-memory byte slice (`34.1`).
pub fn import_offline_manifest_from_bytes(
    bytes: &[u8],
    master_key: Option<[u8; 32]>,
    max_objects: Option<usize>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ImportedOfflineManifest, S3nomiError> {
    import_offline_manifest_from_bytes_in_bucket(bytes, master_key, None, max_objects, cancel_flag)
}

/// Bucket-aware variant of [`import_offline_manifest_from_bytes`] that decodes SIV wire keys to
/// logical keys when `decode_siv_bucket` and `master_key` are provided (`33.2.3`).
pub fn import_offline_manifest_from_bytes_in_bucket(
    bytes: &[u8],
    mut master_key: Option<[u8; 32]>,
    decode_siv_bucket: Option<&str>,
    max_objects: Option<usize>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ImportedOfflineManifest, S3nomiError> {
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    if (bytes.len() as u64) > MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Offline manifest archive ({} bytes) exceeds {MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES}-byte limit",
            bytes.len()
        )));
    }
    import_offline_manifest_from_reader_with_key_ref(
        std::io::Cursor::new(bytes),
        key_guard.as_deref(),
        decode_siv_bucket,
        max_objects,
        cancel_flag,
    )
}

/// Opens a regular local manifest file with `O_NOFOLLOW` + `(dev, ino)` verification and imports
/// its validated coordinate catalog (`34.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn import_offline_manifest_from_path(
    file_path: &str,
    master_key: Option<[u8; 32]>,
    max_objects: Option<usize>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ImportedOfflineManifest, S3nomiError> {
    import_offline_manifest_from_path_in_bucket(
        file_path,
        master_key,
        None,
        max_objects,
        cancel_flag,
    )
}

/// Bucket-aware variant of [`import_offline_manifest_from_path`] that decodes SIV wire keys to
/// logical keys when `decode_siv_bucket` and `master_key` are provided (`33.2.3`).
#[cfg(not(target_arch = "wasm32"))]
pub fn import_offline_manifest_from_path_in_bucket(
    file_path: &str,
    mut master_key: Option<[u8; 32]>,
    decode_siv_bucket: Option<&str>,
    max_objects: Option<usize>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<ImportedOfflineManifest, S3nomiError> {
    let key_guard = wrap_and_zeroize_optional_key(&mut master_key);
    let (file, _len) = crate::fs_security::open_verified_regular_file_read(
        file_path,
        MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES,
    )?;
    import_offline_manifest_from_reader_with_key_ref(
        file,
        key_guard.as_deref(),
        decode_siv_bucket,
        max_objects,
        cancel_flag,
    )
}
