//! Fresh-nonce `K_rec`-sealed `.s3nomi-manifest.v3` sidecar bundle and `.s3nomi-guardian-kit`
//! codec for Worst Case E (permanent disappearance of `s3nomi LLC`) (`40.1`).
//!
//! Uses `StreamEncryptorV3` (`DEFAULT_STREAM_CHUNK_SHIFT`) keyed with
//! `blake3::derive_key("s3nomi-v3-guardian-manifest-v1", k_rec)`, ALWAYS sampling a fresh
//! 16-byte CSPRNG `salt` + 8-byte CSPRNG `base_nonce` inside `EnvelopeHeaderV3` on every seal
//! (never reusing `[0u8; 12]` across periodic manifest refreshes for an existing Guardian Set).

use super::codec::{
    decode_guardian_share_input, GuardianClaimPayloadV1, GuardianPathMode, GuardianShareCardV1,
};
use crate::api::client::{ConnectionConfig, ObjectPathEncryptionMode, S3nomiSession};
use crate::crypto_v3::{
    decrypt_v3_reader_to_writer, try_grow_zeroizing_exact, StreamEncryptorV3,
    DEFAULT_STREAM_CHUNK_SHIFT, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_OVERHEAD_LEN,
    STREAM_CHUNK_PLAIN_LEN,
};
use crate::errors::S3nomiError;
use crate::local_profile::ProfilePathMode;
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use crate::transfer_engine::{
    import_offline_manifest_from_bytes_in_bucket, ImportedOfflineManifest, ManifestArchiveFormat,
    MANIFEST_ARCHIVE_IO_BUF_BYTES, MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Cursor, Read, Write};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain-separated BLAKE3 context deriving the 256-bit manifest wrapper key from `K_rec`.
pub const GUARDIAN_MANIFEST_KEY_KDF_CONTEXT: &str = "s3nomi-v3-guardian-manifest-v1";

/// Schema identifier for `.s3nomi-guardian-kit` digital helper bundles.
pub const GUARDIAN_KIT_SCHEMA_V1: &str = "s3nomi-guardian-kit-v1";

/// Bounded ceiling on in-memory `K_rec`-sealed manifest bytes (`64 MiB` on `wasm32`, `128 MiB` on native).
#[cfg(target_arch = "wasm32")]
pub const MAX_GUARDIAN_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_GUARDIAN_MANIFEST_BYTES: usize = 128 * 1024 * 1024;

/// Maximum serialized `.s3nomi-guardian-kit` JSON file size.
#[cfg(target_arch = "wasm32")]
pub const MAX_GUARDIAN_KIT_JSON_BYTES: usize = 96 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_GUARDIAN_KIT_JSON_BYTES: usize = 192 * 1024 * 1024;

/// Derives the 256-bit `K_rec` manifest wrapper key (`blake3::derive_key("s3nomi-v3-guardian-manifest-v1", k_rec)`).
pub fn derive_guardian_manifest_key(k_rec: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(GUARDIAN_MANIFEST_KEY_KDF_CONTEXT, k_rec))
}

struct BoundedZeroizingVecWriter {
    buf: Zeroizing<Vec<u8>>,
    max_bytes: usize,
}

impl BoundedZeroizingVecWriter {
    fn new(initial_cap: usize, max_bytes: usize) -> Result<Self, S3nomiError> {
        let mut raw = Vec::new();
        let cap = initial_cap.min(max_bytes);
        if cap > 0 && raw.try_reserve_exact(cap).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {cap} bytes for guardian manifest buffer"
            )));
        }
        Ok(Self {
            buf: Zeroizing::new(raw),
            max_bytes,
        })
    }

    fn into_zeroizing_vec(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

impl Write for BoundedZeroizingVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let next_len =
            self.buf.len().checked_add(data.len()).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::OutOfMemory, "size overflow")
            })?;
        if next_len > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                format!(
                    "Unsealed guardian manifest exceeds {}-byte limit",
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
            try_grow_zeroizing_exact(&mut self.buf, target, "guardian manifest unseal buffer")
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::OutOfMemory, e.message))?;
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn read_chunk_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, S3nomiError> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(S3nomiError::stream_interrupted(format!(
                    "Failed reading guardian manifest stream: {e}"
                )));
            }
        }
    }
    Ok(total)
}

/// Streams `reader` into `writer` encrypted with `StreamEncryptorV3` (`DEFAULT_STREAM_CHUNK_SHIFT`)
/// under `derive_guardian_manifest_key(k_rec)`, sampling a fresh 16-byte CSPRNG `salt` and
/// 8-byte CSPRNG `base_nonce` on every invocation.
pub fn seal_manifest_reader_for_guardian_set<R: Read, W: Write>(
    k_rec: &[u8; 32],
    mut reader: R,
    mut writer: W,
) -> Result<u64, S3nomiError> {
    let manifest_key = derive_guardian_manifest_key(k_rec);
    let mut enc = StreamEncryptorV3::new(*manifest_key, DEFAULT_STREAM_CHUNK_SHIFT)?;
    let chunk_cap = enc.chunk_plain_len();

    let io_cap = chunk_cap.min(MANIFEST_ARCHIVE_IO_BUF_BYTES);
    let mut read_raw = Vec::new();
    if read_raw.try_reserve_exact(io_cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve guardian manifest read scratch buffer",
        ));
    }
    read_raw.resize(io_cap, 0);
    let mut read_buf = Zeroizing::new(read_raw);

    let mut stage_raw = Vec::new();
    if stage_raw.try_reserve_exact(io_cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Unable to reserve guardian manifest stream buffer",
        ));
    }
    let mut stage = Zeroizing::new(stage_raw);
    let mut total_written: u64 = 0;

    // 1-byte lookahead guarantees non-final chunks are full 8 MiB and never emit an invalid
    // trailing 0-byte final chunk on multi-chunk streams, while growing `stage` strictly via
    // fallible `try_grow_zeroizing_exact` (never an infallible 8 MiB `Vec::resize` on `wasm32`).
    let mut carry: Option<u8> = None;
    loop {
        stage.zeroize();
        stage.clear();
        if let Some(b) = carry.take() {
            if stage.capacity() == 0 {
                try_grow_zeroizing_exact(&mut stage, io_cap, "guardian manifest stream buffer")?;
            }
            stage.push(b);
        }
        while stage.len() < chunk_cap {
            let want = (chunk_cap - stage.len()).min(read_buf.len());
            let got = match reader.read(&mut read_buf[..want]) {
                Ok(0) => 0,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    read_buf.zeroize();
                    return Err(S3nomiError::stream_interrupted(format!(
                        "Failed reading guardian manifest stream: {e}"
                    )));
                }
            };
            if got == 0 {
                break;
            }
            let needed = stage
                .len()
                .checked_add(got)
                .ok_or_else(|| S3nomiError::internal("Guardian manifest chunk length overflow"))?;
            if needed > stage.capacity() {
                let next_cap = stage
                    .capacity()
                    .max(io_cap)
                    .saturating_mul(2)
                    .max(needed)
                    .min(chunk_cap);
                try_grow_zeroizing_exact(&mut stage, next_cap, "guardian manifest stream buffer")?;
            }
            stage.extend_from_slice(&read_buf[..got]);
        }
        read_buf.zeroize();

        let is_final = if stage.len() < chunk_cap {
            true
        } else {
            let mut lookahead = Zeroizing::new([0u8; 1]);
            let peek_n = read_chunk_or_eof(&mut reader, &mut lookahead[..])?;
            if peek_n == 0 {
                true
            } else {
                carry = Some(lookahead[0]);
                false
            }
        };

        let mut frame = Zeroizing::new(enc.encrypt_chunk(&stage, is_final)?);
        writer.write_all(&frame).map_err(|e| {
            S3nomiError::internal(format!("Failed writing K_rec-sealed manifest frame: {e}"))
        })?;
        total_written = total_written.saturating_add(frame.len() as u64);
        frame.zeroize();

        if is_final {
            break;
        }
    }

    writer.flush().map_err(|e| {
        S3nomiError::internal(format!("Failed flushing K_rec-sealed manifest stream: {e}"))
    })?;
    Ok(total_written)
}

/// Seals `manifest_bytes` (e.g., an exported `.s3nomi-manifest.v3` or `.ndjson` snapshot) under
/// `derive_guardian_manifest_key(k_rec)` using `StreamEncryptorV3` with a fresh CSPRNG `salt` +
/// `base_nonce`.
pub fn seal_manifest_for_guardian_set(
    k_rec: &[u8; 32],
    manifest_bytes: &[u8],
) -> Result<Vec<u8>, S3nomiError> {
    if manifest_bytes.len() > MAX_GUARDIAN_MANIFEST_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Manifest payload ({} bytes) exceeds {MAX_GUARDIAN_MANIFEST_BYTES}-byte guardian bundle cap",
            manifest_bytes.len()
        )));
    }
    let manifest_key = derive_guardian_manifest_key(k_rec);
    let mut enc = StreamEncryptorV3::new(*manifest_key, DEFAULT_STREAM_CHUNK_SHIFT)?;
    let num_chunks = if manifest_bytes.is_empty() {
        1usize
    } else {
        manifest_bytes.len().div_ceil(STREAM_CHUNK_PLAIN_LEN)
    };
    let wire_len = ENVELOPE_HEADER_LEN
        .checked_add(manifest_bytes.len())
        .and_then(|n| num_chunks.checked_mul(16).and_then(|t| n.checked_add(t)))
        .ok_or_else(|| S3nomiError::internal("Sealed guardian manifest length overflow"))?;

    let mut out = Vec::new();
    if out.try_reserve_exact(wire_len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {wire_len} bytes for sealed guardian manifest"
        )));
    }

    if manifest_bytes.is_empty() {
        let frame = enc.encrypt_chunk(&[], true)?;
        out.extend_from_slice(&frame);
        return Ok(out);
    }

    for (idx, chunk) in manifest_bytes.chunks(STREAM_CHUNK_PLAIN_LEN).enumerate() {
        let is_final = idx + 1 == num_chunks;
        let frame = enc.encrypt_chunk(chunk, is_final)?;
        out.extend_from_slice(&frame);
    }
    Ok(out)
}

/// Streaming decryptor verifying `K_rec`-sealed `.s3nomi-manifest.v3` payloads via `StreamDecryptorV3`.
pub fn unseal_manifest_reader_from_guardian_set<R: Read, W: Write>(
    k_rec: &[u8; 32],
    reader: R,
    mut writer: W,
    expected_wire_len: Option<u64>,
) -> Result<u64, S3nomiError> {
    let manifest_key = derive_guardian_manifest_key(k_rec);
    decrypt_v3_reader_to_writer(reader, &mut writer, *manifest_key, expected_wire_len, None)
}

/// Verifies and unseals a `K_rec`-sealed manifest slice into a bounded `Zeroizing<Vec<u8>>`.
pub fn unseal_manifest_from_guardian_set(
    k_rec: &[u8; 32],
    sealed_manifest: &[u8],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    if sealed_manifest.len() < ENVELOPE_OVERHEAD_LEN {
        return Err(S3nomiError::aead_decryption_failed(
            "Sealed guardian manifest shorter than 48-byte S3N\\x03 envelope",
        ));
    }
    if (sealed_manifest.len() as u64) > MAX_OFFLINE_MANIFEST_ARCHIVE_BYTES
        || sealed_manifest.len() > MAX_GUARDIAN_MANIFEST_BYTES + ENVELOPE_HEADER_LEN + 256
    {
        return Err(S3nomiError::object_too_large_for_buffer(
            "Sealed guardian manifest exceeds bounded memory limit",
        ));
    }
    if sealed_manifest[0..4] != ENVELOPE_MAGIC_V3 {
        return Err(S3nomiError::aead_decryption_failed(
            "Sealed guardian manifest lacks S3N\\x03 header",
        ));
    }

    let plain_est = sealed_manifest.len().saturating_sub(ENVELOPE_OVERHEAD_LEN);
    let mut writer = BoundedZeroizingVecWriter::new(plain_est, MAX_GUARDIAN_MANIFEST_BYTES)?;
    unseal_manifest_reader_from_guardian_set(
        k_rec,
        Cursor::new(sealed_manifest),
        &mut writer,
        Some(sealed_manifest.len() as u64),
    )?;
    Ok(writer.into_zeroizing_vec())
}

/// Digital `.s3nomi-guardian-kit` bundle (`40.1`) combining a single opaque `S3G\x01` Guardian
/// share URI with an optional `K_rec`-sealed `.s3nomi-manifest.v3` coordinate snapshot.
///
/// A helper holding 1 kit learns zero filenames, byte sizes, or Autonomi `DataMap` coordinates.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GuardianKitFileV1 {
    pub schema: String,
    pub set_badge: String,
    pub share_index: u8,
    pub threshold: u8,
    pub total: u8,
    pub share_qr_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_manifest_b64: Option<String>,
}

impl fmt::Debug for GuardianKitFileV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardianKitFileV1")
            .field("schema", &self.schema)
            .field("set_badge", &self.set_badge)
            .field("share_index", &self.share_index)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("share_qr_uri", &"***REDACTED***")
            .field(
                "sealed_manifest_b64_len",
                &self.sealed_manifest_b64.as_ref().map(String::len),
            )
            .finish()
    }
}

impl GuardianKitFileV1 {
    /// Constructs a `.s3nomi-guardian-kit` JSON model from a verified share card and optional
    /// `K_rec`-sealed `.s3nomi-manifest.v3` bytes.
    pub fn from_card_and_optional_manifest(
        card: &GuardianShareCardV1,
        sealed_manifest: Option<&[u8]>,
    ) -> Result<Self, S3nomiError> {
        let sealed_manifest_b64 = match sealed_manifest {
            Some(bytes) => {
                if bytes.len() < ENVELOPE_OVERHEAD_LEN || bytes[0..4] != ENVELOPE_MAGIC_V3 {
                    return Err(S3nomiError::guardian_share_corrupt(
                        "Guardian kit sealed manifest must be a valid S3N\\x03 envelope",
                    ));
                }
                if bytes.len() > MAX_GUARDIAN_MANIFEST_BYTES + ENVELOPE_HEADER_LEN + 256 {
                    return Err(S3nomiError::object_too_large_for_buffer(
                        "Sealed manifest too large for guardian kit JSON",
                    ));
                }
                Some(encode_base64url_nopad(bytes)?.to_string())
            }
            None => None,
        };

        Ok(Self {
            schema: GUARDIAN_KIT_SCHEMA_V1.to_string(),
            set_badge: card.set_badge.clone(),
            share_index: card.share_index,
            threshold: card.threshold,
            total: card.total,
            share_qr_uri: card.qr_uri.clone(),
            sealed_manifest_b64,
        })
    }

    /// Serializes this `.s3nomi-guardian-kit` to pretty JSON inside `Zeroizing<Vec<u8>>`.
    pub fn to_json_bytes(&self) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| {
            S3nomiError::internal(format!("Failed serializing guardian kit JSON: {e}"))
        })?;
        Ok(Zeroizing::new(bytes))
    }

    /// Parses a `.s3nomi-guardian-kit` JSON payload (`#[serde(deny_unknown_fields)]`).
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, S3nomiError> {
        if raw.len() > MAX_GUARDIAN_KIT_JSON_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Guardian kit JSON ({} bytes) exceeds {MAX_GUARDIAN_KIT_JSON_BYTES}-byte limit",
                raw.len()
            )));
        }
        let kit: Self = serde_json::from_slice(raw).map_err(|_| {
            S3nomiError::guardian_share_corrupt(
                "Malformed .s3nomi-guardian-kit JSON or unknown fields",
            )
        })?;
        if kit.schema != GUARDIAN_KIT_SCHEMA_V1 {
            return Err(S3nomiError::guardian_share_corrupt(format!(
                "Unsupported guardian kit schema '{}' (expected '{GUARDIAN_KIT_SCHEMA_V1}')",
                kit.schema
            )));
        }
        Ok(kit)
    }

    /// Verifies kit metadata consistency against the embedded `S3G\x01` share (`share_mac` checked)
    /// and decodes any attached `sealed_manifest_b64`.
    pub fn decode_and_verify(&self) -> Result<(GuardianShareCardV1, Option<Vec<u8>>), S3nomiError> {
        if self.schema != GUARDIAN_KIT_SCHEMA_V1 {
            return Err(S3nomiError::guardian_share_corrupt(format!(
                "Unsupported guardian kit schema '{}'",
                self.schema
            )));
        }
        let card = decode_guardian_share_input(self.share_qr_uri.as_bytes())?;
        if card.share_index != self.share_index
            || card.threshold != self.threshold
            || card.total != self.total
            || !card.set_badge.eq_ignore_ascii_case(self.set_badge.trim())
        {
            return Err(S3nomiError::guardian_share_corrupt(
                "Guardian kit metadata does not match embedded S3G\\x01 share header",
            ));
        }

        let sealed_manifest = match self.sealed_manifest_b64.as_deref() {
            Some(raw_b64) => {
                let decoded = decode_base64url_nopad_bounded(
                    raw_b64.trim(),
                    MAX_GUARDIAN_MANIFEST_BYTES + ENVELOPE_HEADER_LEN + 256,
                )
                .map_err(|_| {
                    S3nomiError::guardian_share_corrupt(
                        "Malformed base64url sealed_manifest_b64 in guardian kit",
                    )
                })?;
                if decoded.len() < ENVELOPE_OVERHEAD_LEN || decoded[0..4] != ENVELOPE_MAGIC_V3 {
                    return Err(S3nomiError::guardian_share_corrupt(
                        "Guardian kit sealed_manifest_b64 lacks valid S3N\\x03 envelope",
                    ));
                }
                Some(decoded.to_vec())
            }
            None => None,
        };

        Ok((card, sealed_manifest))
    }
}

/// Unseals a `K_rec`-sealed manifest snapshot, validates/imports its coordinates using
/// `claim.vault_key` (handling both inner `S3N\x03` `.s3nomi-manifest.v3` and inner plain NDJSON),
/// and mounts an offline Read-Only Out-of-Band Recovery [`S3nomiSession`].
pub fn mount_guardian_offline_manifest_session(
    claim: &GuardianClaimPayloadV1,
    k_rec: &[u8; 32],
    sealed_manifest: &[u8],
) -> Result<(S3nomiSession, ImportedOfflineManifest), S3nomiError> {
    claim.validate()?;
    let inner_manifest = unseal_manifest_from_guardian_set(k_rec, sealed_manifest)?;
    let profile_path_mode = match claim.path_mode {
        GuardianPathMode::Siv => ProfilePathMode::Siv,
        GuardianPathMode::Cleartext => ProfilePathMode::Cleartext,
    };
    let imported = import_offline_manifest_from_bytes_in_bucket(
        &inner_manifest,
        Some(claim.vault_key),
        if claim.path_mode == GuardianPathMode::Siv {
            Some(claim.bucket.as_str())
        } else {
            None
        },
        None,
        None,
    )?;

    let format_label = match imported.archive_format {
        ManifestArchiveFormat::SealedV3 => "sealed_v3",
        ManifestArchiveFormat::PlainNdjson => "plain_ndjson",
        ManifestArchiveFormat::PlainJsonArray => "plain_json_array",
    }
    .to_string();

    let cfg = ConnectionConfig {
        endpoint: String::new(),
        tenant: claim.tenant.clone(),
        bucket: claim.bucket.clone(),
        access_key: String::new(),
        secret_key: String::new(),
        passphrase: String::new(),
    };
    let session = S3nomiSession::with_derived_key(cfg, claim.vault_key);
    {
        let mut inner = session.write_inner();
        inner.vault_auth.set_path_mode(profile_path_mode);
        inner.catalog.register_and_activate_bucket(&claim.bucket);
        inner.upsert_objects(&claim.bucket, imported.objects.clone());
        if profile_path_mode == ProfilePathMode::Siv
            && imported.archive_format != ManifestArchiveFormat::SealedV3
            && imported.detected_siv_keys
        {
            for (logical_k, wire_k) in &imported.raw_wire_key_overrides {
                inner.catalog.record_raw_wire_key_override(
                    &claim.bucket,
                    logical_k,
                    wire_k.clone(),
                );
            }
        }
        inner
            .catalog
            .mark_active_bucket_ingest_capped(imported.ingest_capped);
        inner.oob_state.enter_recovery_mode(
            false,
            format_label,
            &claim.bucket,
            imported.coordinates_by_key.clone(),
            None,
        );
        if !claim.endpoint.trim().is_empty()
            && !claim.access_key.trim().is_empty()
            && !claim.secret_key.is_empty()
        {
            let seal_vk = claim.keyless_vault_key.filter(|vk| {
                crate::crypto_v3::derive_master_key_from_vault_key(vk, &claim.tenant)
                    .is_ok_and(|d| crate::crypto_v3::ct_eq_bytes(&d, &claim.vault_key))
            });
            inner.oob_state.set_recovery_sealable_credentials(Some(
                crate::session_core::RecoverySealableCredentials {
                    endpoint: claim.endpoint.trim().to_string(),
                    access_key: claim.access_key.trim().to_string(),
                    secret_key: claim.secret_key.clone(),
                    vault_key: seal_vk,
                },
            ));
        }
    }

    Ok((session, imported))
}

/// Initializes an online [`S3nomiSession`] directly from a recovered [`GuardianClaimPayloadV1`]
/// without requiring the user's original passphrase (`40.1`).
pub fn build_recovered_live_session_from_claim(
    claim: &GuardianClaimPayloadV1,
) -> Result<S3nomiSession, S3nomiError> {
    claim.validate()?;
    let cfg = ConnectionConfig {
        endpoint: claim.endpoint.clone(),
        tenant: claim.tenant.clone(),
        bucket: claim.bucket.clone(),
        access_key: claim.access_key.clone(),
        secret_key: claim.secret_key.clone(),
        passphrase: String::new(),
    };
    let session = S3nomiSession::with_derived_key(cfg, claim.vault_key);
    session.set_object_path_encryption_mode(match claim.path_mode {
        GuardianPathMode::Siv => ObjectPathEncryptionMode::EncryptedSiv,
        GuardianPathMode::Cleartext => ObjectPathEncryptionMode::Cleartext,
    });
    Ok(session)
}
