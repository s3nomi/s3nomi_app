//! Payload security inspection, magic-byte format detection, and Shannon entropy evaluation.

mod containers;
mod entropy;
mod signatures;
mod zlib;

#[cfg(test)]
#[path = "inspection_test.rs"]
mod tests;

pub(crate) use containers::envelopes::is_permitted_key_scoped_repo_marker;
pub use containers::extract_encrypted_container_payload;
pub use entropy::{calculate_content_entropy, calculate_entropy_slice};
pub use signatures::detect_unencrypted_format;
#[allow(unused_imports)]
pub(crate) use signatures::static_mime_str;

/// Inspection buffer used for payload magic byte detection and Shannon entropy calculations.
#[derive(Clone, Default, Debug)]
pub struct InspectionBuffer {
    data: Vec<u8>,
}

impl InspectionBuffer {
    /// Creates an empty `InspectionBuffer`.
    pub fn new() -> Self {
        Self { data: Vec::new() }
    }

    /// Returns the number of bytes buffered for inspection.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the inspection buffer contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the buffered bytes as a `&[u8]` slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Appends a byte chunk to the inspection buffer.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        self.data.extend_from_slice(chunk);
    }

    /// Extends the inspection buffer with bytes from `chunk`.
    pub fn extend_from_slice(&mut self, chunk: &[u8]) {
        self.data.extend_from_slice(chunk);
    }

    /// Returns `true` if the buffered data begins with `prefix`.
    pub fn starts_with(&self, prefix: &[u8]) -> bool {
        self.data.starts_with(prefix)
    }
}

/// Number of leading bytes captured into `InspectionBuffer` for header/container inspection.
pub const HEAD_INSPECTION_BYTES: usize = 262_144;

/// Size of every post-header Track A / Track B ciphertext sliding verification block (`64 KiB`).
pub(in crate::gateway::inspection) const CIPHERTEXT_WINDOW_BYTES: usize =
    65_536;

/// Number of trailing bytes retained in `TailEntropyScanner`'s rolling ring buffer (`64 KiB`)
/// to inspect EOF container structures (`trailer` / `/XRef` `/Encrypt` on `> 256 KiB` PDFs and ASCII-armor footers)
/// and evaluate full trailing `64 KiB` ciphertext windows at EOF.
pub const TAIL_RING_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::gateway::inspection) enum BlockViolation {
    UnencryptedPlaintext(&'static str),
    LowEntropy,
}

/// Evaluates a contiguous `<= 64 KiB` (`65_536 B`) ciphertext window for unaligned magics,
/// offset-0 format detection, deterministic BLAKE3-keyed jittered interior sampling,
/// sub-band prose/zero checks, and exact Q32.32 `7.9` bits/byte Shannon entropy.
pub(in crate::gateway::inspection) fn evaluate_64k_ciphertext_window(
    window: &[u8],
    counts: &[u32; 256],
    block_idx: u64,
    jitter_key: &[u8; 32],
    seam_prev: &[u8],
) -> Result<(), BlockViolation> {
    if let Some(fmt) =
        signatures::scan_interior_unaligned_magics(window, seam_prev)
    {
        return Err(BlockViolation::UnencryptedPlaintext(fmt));
    }
    if let Some(fmt) = signatures::detect_interior_unencrypted_format_slice(
        &window[..window.len().min(1_024)],
    ) {
        return Err(BlockViolation::UnencryptedPlaintext(fmt));
    }

    let digest = blake3::keyed_hash(jitter_key, &block_idx.to_le_bytes());
    let d = digest.as_bytes();
    if window.len() >= 16_384 {
        let num_bands = window.len() / 16_384;
        for band in 0..num_bands.min(4) {
            let band_start = band * 16_384;
            let u = u32::from_le_bytes([
                d[band * 4],
                d[band * 4 + 1],
                d[band * 4 + 2],
                d[band * 4 + 3],
            ]) as usize;
            let jitter_span = 16_384usize.saturating_sub(1_024).max(1);
            let jitter_off = band_start + (u % jitter_span);
            let sub =
                &window[jitter_off..(jitter_off + 1_024).min(window.len())];
            if let Some(fmt) =
                signatures::detect_interior_unencrypted_format_slice(sub)
            {
                return Err(BlockViolation::UnencryptedPlaintext(fmt));
            }
        }
    }
    if window.len() >= 64
        && (entropy::has_long_ascii_prose_run(window, 64)
            || entropy::has_utf8_prose_span(window, 64)
            || entropy::has_utf16_ascii_prose_run(window, 24)
            || has_zero_byte_run(window, 32)
            || has_identical_byte_run(window, 48))
    {
        return Err(BlockViolation::LowEntropy);
    }

    if !entropy::spec_entropy_passes_q32(counts, window.len()) {
        return Err(BlockViolation::LowEntropy);
    }
    Ok(())
}

/// Shared O(1)-memory streaming `64 KiB` (`65_536 B`) block cipher verifier and `64 KiB`
/// rolling EOF ring buffer used uniformly by Track A raw/envelope/armor streams and Track B
/// container encrypted payloads (`PDF`, `ZIP`, `7z`, `RAR`, `OLE2`).
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct BlockCipherVerifier {
    block_buf: Vec<u8>,
    block_counts: [u32; 256],
    seam_prev: Vec<u8>,
    tail_ring: Vec<u8>,
    tail_pos: usize,
    total_bytes: u64,
    block_index: u64,
    jitter_key: [u8; 32],
    jitter_key_initialized: bool,
    rem_ascii_only: bool,
    violation: Option<BlockViolation>,
}

impl Default for BlockCipherVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockCipherVerifier {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            block_buf: Vec::new(),
            block_counts: [0u32; 256],
            seam_prev: Vec::new(),
            tail_ring: Vec::new(),
            tail_pos: 0,
            total_bytes: 0,
            block_index: 0,
            jitter_key: [0u8; 32],
            jitter_key_initialized: false,
            rem_ascii_only: true,
            violation: None,
        }
    }

    fn push_tail_ring(&mut self, chunk: &[u8]) {
        if chunk.len() >= TAIL_RING_BYTES {
            let tail_slice = &chunk[chunk.len() - TAIL_RING_BYTES..];
            if self.tail_ring.len() == TAIL_RING_BYTES {
                self.tail_ring.copy_from_slice(tail_slice);
            } else {
                self.tail_ring.clear();
                self.tail_ring.extend_from_slice(tail_slice);
            }
            self.tail_pos = 0;
            return;
        }
        if self.tail_ring.len() < TAIL_RING_BYTES {
            let avail = TAIL_RING_BYTES - self.tail_ring.len();
            if chunk.len() <= avail {
                self.tail_ring.extend_from_slice(chunk);
                return;
            }
            self.tail_ring.extend_from_slice(&chunk[..avail]);
            let rem = &chunk[avail..];
            self.tail_ring[..rem.len()].copy_from_slice(rem);
            self.tail_pos = rem.len() % TAIL_RING_BYTES;
            return;
        }
        let first = (TAIL_RING_BYTES - self.tail_pos).min(chunk.len());
        self.tail_ring[self.tail_pos..self.tail_pos + first]
            .copy_from_slice(&chunk[..first]);
        let second = chunk.len() - first;
        if second > 0 {
            self.tail_ring[..second].copy_from_slice(&chunk[first..]);
        }
        self.tail_pos = (self.tail_pos + chunk.len()) % TAIL_RING_BYTES;
    }

    pub(in crate::gateway::inspection) fn push_byte(&mut self, b: u8) {
        self.push_bytes(&[b]);
    }

    pub(in crate::gateway::inspection) fn push_bytes(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.push_tail_ring(chunk);
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        if self.violation.is_some() {
            return;
        }
        let mut rest = chunk;
        while !rest.is_empty() {
            let space = CIPHERTEXT_WINDOW_BYTES - self.block_buf.len();
            let take = rest.len().min(space);
            let sub = &rest[..take];
            self.block_buf.extend_from_slice(sub);
            for &b in sub {
                self.block_counts[b as usize] += 1;
                if self.rem_ascii_only
                    && !(b.is_ascii_graphic() || b.is_ascii_whitespace())
                {
                    self.rem_ascii_only = false;
                }
            }
            rest = &rest[take..];

            if !self.jitter_key_initialized && self.block_buf.len() >= 32 {
                self.jitter_key = blake3::derive_key(
                    "s3nomi-inspection-jitter-v1",
                    &self.block_buf[..self.block_buf.len().min(64)],
                );
                self.jitter_key_initialized = true;
            }

            if self.block_buf.len() == CIPHERTEXT_WINDOW_BYTES {
                if let Err(v) = evaluate_64k_ciphertext_window(
                    &self.block_buf,
                    &self.block_counts,
                    self.block_index,
                    &self.jitter_key,
                    &self.seam_prev,
                ) {
                    self.violation = Some(v);
                    self.block_buf.clear();
                    return;
                }
                self.seam_prev.clear();
                let seam_start = self.block_buf.len().saturating_sub(320);
                self.seam_prev
                    .extend_from_slice(&self.block_buf[seam_start..]);
                self.block_buf.clear();
                self.block_counts = [0u32; 256];
                self.rem_ascii_only = true;
                self.block_index = self.block_index.saturating_add(1);
            }
        }
    }

    #[inline]
    pub(in crate::gateway::inspection) fn violation(
        &self,
    ) -> Option<BlockViolation> {
        self.violation
    }

    #[inline]
    pub(in crate::gateway::inspection) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub(in crate::gateway::inspection) fn tail_bytes(
        &self,
    ) -> std::borrow::Cow<'_, [u8]> {
        if self.tail_pos == 0 {
            std::borrow::Cow::Borrowed(&self.tail_ring)
        } else {
            let mut out = Vec::with_capacity(self.tail_ring.len());
            out.extend_from_slice(&self.tail_ring[self.tail_pos..]);
            out.extend_from_slice(&self.tail_ring[..self.tail_pos]);
            std::borrow::Cow::Owned(out)
        }
    }

    pub(in crate::gateway::inspection) fn evaluate_eof(
        &self,
        check_small_magic: bool,
        min_bytes: u64,
    ) -> Result<(), BlockViolation> {
        if let Some(v) = self.violation {
            return Err(v);
        }
        if self.total_bytes < min_bytes || self.total_bytes == 0 {
            return Err(BlockViolation::LowEntropy);
        }
        if self.total_bytes >= CIPHERTEXT_WINDOW_BYTES as u64 {
            let tail = self.tail_bytes();
            if !self
                .total_bytes
                .is_multiple_of(CIPHERTEXT_WINDOW_BYTES as u64)
            {
                let counts = entropy::counts_from_slice(&tail);
                let key = if self.jitter_key_initialized {
                    self.jitter_key
                } else {
                    blake3::derive_key(
                        "s3nomi-inspection-jitter-v1",
                        &tail[..tail.len().min(64)],
                    )
                };
                evaluate_64k_ciphertext_window(
                    &tail,
                    &counts,
                    self.total_bytes ^ 0x454F_4636,
                    &key,
                    &[],
                )?;
            }
            let rem_ent = (!self.block_buf.is_empty()).then(|| {
                entropy::entropy_from_u32_counts(
                    &self.block_counts,
                    self.block_buf.len(),
                )
            });
            if !is_valid_strict_stream_tail_sample(
                &tail,
                self.block_buf.len(),
                self.rem_ascii_only,
                rem_ent,
            ) {
                return Err(BlockViolation::LowEntropy);
            }
            return Ok(());
        }

        if self.block_buf.len() >= 16
            && let Some(fmt) =
                signatures::scan_interior_unaligned_magics(&self.block_buf, &[])
        {
            return Err(BlockViolation::UnencryptedPlaintext(fmt));
        }
        if check_small_magic && self.block_buf.len() >= 10 {
            let ent = entropy::entropy_from_u32_counts(
                &self.block_counts,
                self.block_buf.len(),
            );
            let thr = effective_entropy_threshold(self.block_buf.len(), 7.9);
            if let Some(fmt) = signatures::detect_unencrypted_format_slice(
                &self.block_buf,
                ent,
                thr,
            ) {
                return Err(BlockViolation::UnencryptedPlaintext(fmt));
            }
        }
        if self.block_buf.len() < 256 && self.rem_ascii_only {
            return Err(BlockViolation::LowEntropy);
        }
        if self.block_buf.len() >= 96
            && (entropy::has_long_ascii_prose_run(&self.block_buf, 96)
                || entropy::has_utf8_prose_span(&self.block_buf, 96)
                || entropy::has_utf16_ascii_prose_run(&self.block_buf, 24)
                || has_zero_byte_run(&self.block_buf, 32)
                || has_identical_byte_run(&self.block_buf, 48))
        {
            return Err(BlockViolation::LowEntropy);
        }
        if !entropy::spec_entropy_passes_q32(
            &self.block_counts,
            self.block_buf.len(),
        ) {
            return Err(BlockViolation::LowEntropy);
        }
        Ok(())
    }
}

fn luks2_json_value_is_clean(v: &serde_json::Value, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match v {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_) => true,
        serde_json::Value::String(s) => {
            if s.len() > 512
                || s.bytes().any(|b| b < 0x20 || b == 0x7F)
                || (s.contains(' ') && s.len() > 32)
            {
                return false;
            }
            if s.len() > 64 {
                if !s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                }) {
                    return false;
                }
                if let Some(decoded) =
                    containers::envelopes::decode_std_base64_bounded(
                        s.as_bytes(),
                        512,
                    )
                    && (entropy::has_long_ascii_prose_run(&decoded, 24)
                        || entropy::has_utf8_prose_span(&decoded, 28)
                        || has_zero_byte_run(&decoded, 16))
                {
                    return false;
                }
            }
            true
        }
        serde_json::Value::Array(arr) => {
            arr.len() <= 64
                && arr
                    .iter()
                    .all(|item| luks2_json_value_is_clean(item, depth + 1))
        }
        serde_json::Value::Object(map) => {
            map.len() <= 64
                && map.iter().all(|(k, val)| {
                    !k.is_empty()
                        && k.len() <= 64
                        && k.bytes().all(|b| b.is_ascii_graphic())
                        && luks2_json_value_is_clean(val, depth + 1)
                })
        }
    }
}

fn validate_luks2_json_metadata(
    json_bytes: &[u8],
    hdr_size: u64,
) -> Option<u64> {
    if json_bytes.is_empty()
        || json_bytes.len() > 65_536
        || json_bytes[0] != b'{'
        || signatures::scan_interior_unaligned_magics(json_bytes, &[]).is_some()
    {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(json_bytes).ok()?;
    let obj = val.as_object()?;
    if !obj.keys().all(|k| {
        matches!(
            k.as_str(),
            "keyslots" | "segments" | "digests" | "config" | "tokens"
        )
    }) {
        return None;
    }
    if !obj
        .get("keyslots")
        .is_some_and(serde_json::Value::is_object)
        || !obj
            .get("segments")
            .is_some_and(serde_json::Value::is_object)
        || !obj.get("digests").is_some_and(serde_json::Value::is_object)
    {
        return None;
    }
    let cfg = obj.get("config")?.as_object()?;
    let json_size: u64 = cfg.get("json_size")?.as_str()?.parse().ok()?;
    let keyslots_size: u64 =
        cfg.get("keyslots_size")?.as_str()?.parse().ok()?;
    if json_size != hdr_size.checked_sub(4_096)?
        || !(4_096..=16_777_216).contains(&keyslots_size)
        || !keyslots_size.is_multiple_of(4_096)
        || !luks2_json_value_is_clean(&val, 0)
    {
        return None;
    }
    Some(keyslots_size)
}

fn has_valid_luks2_secondary_header(
    slice: &[u8],
    expected_hdr_size: u64,
) -> bool {
    if slice.len() < 512 || !slice.starts_with(b"SKUL\xBA\xBE\x00\x02") {
        return false;
    }
    let hdr_size = u64::from_be_bytes([
        slice[8], slice[9], slice[10], slice[11], slice[12], slice[13],
        slice[14], slice[15],
    ]);
    let seqid = u64::from_be_bytes([
        slice[16], slice[17], slice[18], slice[19], slice[20], slice[21],
        slice[22], slice[23],
    ]);
    let hdr_offset = u64::from_be_bytes([
        slice[256], slice[257], slice[258], slice[259], slice[260], slice[261],
        slice[262], slice[263],
    ]);
    let csums: &[&[u8]] =
        &[b"sha256", b"sha512", b"blake2b-512", b"blake2s-256"];
    hdr_size == expected_hdr_size
        && seqid > 0
        && is_nul_padded_short_ascii_graphic(&slice[24..72], 0, 24)
        && is_nul_padded_ascii_token(&slice[72..104], csums)
        && entropy::is_plausible_encrypted_substream(&slice[104..168])
        && calculate_entropy_slice(&slice[104..168]) >= 5.2
        && !has_zero_byte_run(&slice[104..168], 16)
        && !entropy::has_long_ascii_prose_run(&slice[104..168], 24)
        && is_canonical_luks_uuid_field(&slice[168..208])
        && is_nul_padded_short_ascii_graphic(&slice[208..256], 0, 24)
        && hdr_offset == expected_hdr_size
        && slice[264..448].iter().all(|&b| b == 0)
        && slice[448..480].iter().any(|&b| b != 0)
        && is_high_entropy_32b_field(&slice[448..480])
        && slice[480..512].iter().all(|&b| b == 0)
}

fn is_valid_luks_keyslot_sector(sector: &[u8]) -> Result<bool, BlockViolation> {
    if sector.iter().all(|&b| b == 0) {
        return Ok(false);
    }
    if let Some(fmt) = signatures::scan_interior_unaligned_magics(sector, &[]) {
        return Err(BlockViolation::UnencryptedPlaintext(fmt));
    }
    if has_zero_byte_run(sector, 32)
        || has_identical_byte_run(sector, 32)
        || entropy::has_long_ascii_prose_run(sector, 24)
        || entropy::has_utf8_prose_span(sector, 28)
        || calculate_entropy_slice(sector) < 6.8
    {
        return Err(BlockViolation::LowEntropy);
    }
    Ok(true)
}

#[derive(Clone, Debug)]
enum LuksStreamPhase {
    Luks1Keyslots {
        data_offset: u64,
    },
    Luks2PrimaryPad {
        hdr_size: u64,
    },
    Luks2PrimaryJson {
        hdr_size: u64,
        json_buf: Vec<u8>,
        in_nul_pad: bool,
        keyslots_size: u64,
    },
    Luks2SecondaryHdr {
        hdr_size: u64,
        primary_json: Vec<u8>,
        keyslots_size: u64,
        hdr_buf: Vec<u8>,
    },
    Luks2SecondaryPad {
        hdr_size: u64,
        primary_json: Vec<u8>,
        keyslots_size: u64,
    },
    Luks2SecondaryJson {
        hdr_size: u64,
        primary_json: Vec<u8>,
        keyslots_size: u64,
        sec_pos: usize,
        in_nul_pad: bool,
    },
    Luks2Keyslots {
        data_offset: u64,
    },
    EncryptedPayload,
}

#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct LuksStreamInspector {
    phase: LuksStreamPhase,
    seen_bytes: u64,
    sector_buf: Vec<u8>,
    saw_active_keyslot_material: bool,
    verifier: BlockCipherVerifier,
    violation: Option<BlockViolation>,
}

impl LuksStreamInspector {
    fn new_luks1(
        payload_offset_sectors: u32,
        initial_after_1024: &[u8],
    ) -> Self {
        let data_offset = u64::from(payload_offset_sectors).saturating_mul(512);
        let phase = if data_offset <= 1_024 {
            LuksStreamPhase::EncryptedPayload
        } else {
            LuksStreamPhase::Luks1Keyslots { data_offset }
        };
        let mut s = Self {
            phase,
            seen_bytes: 1_024,
            sector_buf: Vec::with_capacity(512),
            saw_active_keyslot_material: data_offset <= 1_024,
            verifier: BlockCipherVerifier::new(),
            violation: None,
        };
        if !initial_after_1024.is_empty() {
            s.push_bytes(initial_after_1024);
        }
        s
    }

    fn new_luks2(hdr_size: u64, initial_after_1024: &[u8]) -> Self {
        let mut s = Self {
            phase: LuksStreamPhase::Luks2PrimaryPad { hdr_size },
            seen_bytes: 1_024,
            sector_buf: Vec::with_capacity(512),
            saw_active_keyslot_material: false,
            verifier: BlockCipherVerifier::new(),
            violation: None,
        };
        if !initial_after_1024.is_empty() {
            s.push_bytes(initial_after_1024);
        }
        s
    }

    fn push_keyslot_bytes(&mut self, mut chunk: &[u8], data_offset: u64) {
        while !chunk.is_empty() && self.violation.is_none() {
            let rem_to_data =
                data_offset.saturating_sub(self.seen_bytes) as usize;
            if rem_to_data == 0 {
                if !self.sector_buf.is_empty()
                    || !self.saw_active_keyslot_material
                {
                    self.violation = Some(BlockViolation::LowEntropy);
                    return;
                }
                self.phase = LuksStreamPhase::EncryptedPayload;
                self.seen_bytes =
                    self.seen_bytes.saturating_add(chunk.len() as u64);
                self.verifier.push_bytes(chunk);
                return;
            }
            let need_sector = (512 - self.sector_buf.len()).min(rem_to_data);
            let take = chunk.len().min(need_sector);
            self.sector_buf.extend_from_slice(&chunk[..take]);
            self.seen_bytes = self.seen_bytes.saturating_add(take as u64);
            chunk = &chunk[take..];
            if self.sector_buf.len() == 512 {
                match is_valid_luks_keyslot_sector(&self.sector_buf) {
                    Ok(active) => {
                        if active {
                            self.saw_active_keyslot_material = true;
                        }
                        self.sector_buf.clear();
                    }
                    Err(v) => {
                        self.violation = Some(v);
                        return;
                    }
                }
            }
            if self.seen_bytes == data_offset {
                if !self.sector_buf.is_empty()
                    || !self.saw_active_keyslot_material
                {
                    self.violation = Some(BlockViolation::LowEntropy);
                    return;
                }
                self.phase = LuksStreamPhase::EncryptedPayload;
                if !chunk.is_empty() {
                    self.seen_bytes =
                        self.seen_bytes.saturating_add(chunk.len() as u64);
                    self.verifier.push_bytes(chunk);
                }
                return;
            }
        }
    }

    fn push_bytes(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() && self.violation.is_none() {
            match &mut self.phase {
                LuksStreamPhase::EncryptedPayload => {
                    self.seen_bytes =
                        self.seen_bytes.saturating_add(chunk.len() as u64);
                    self.verifier.push_bytes(chunk);
                    return;
                }
                LuksStreamPhase::Luks1Keyslots { data_offset }
                | LuksStreamPhase::Luks2Keyslots { data_offset } => {
                    let off = *data_offset;
                    self.push_keyslot_bytes(chunk, off);
                    return;
                }
                LuksStreamPhase::Luks2PrimaryPad { hdr_size } => {
                    let hs = *hdr_size;
                    let rem =
                        (4_096u64.saturating_sub(self.seen_bytes)) as usize;
                    let take = chunk.len().min(rem);
                    if !chunk[..take].iter().all(|&b| b == 0) {
                        self.violation = Some(BlockViolation::LowEntropy);
                        return;
                    }
                    self.seen_bytes += take as u64;
                    chunk = &chunk[take..];
                    if self.seen_bytes == 4_096 {
                        self.phase = LuksStreamPhase::Luks2PrimaryJson {
                            hdr_size: hs,
                            json_buf: Vec::new(),
                            in_nul_pad: false,
                            keyslots_size: 0,
                        };
                    }
                }
                LuksStreamPhase::Luks2PrimaryJson {
                    hdr_size,
                    json_buf,
                    in_nul_pad,
                    keyslots_size,
                } => {
                    let hs = *hdr_size;
                    let rem = (hs.saturating_sub(self.seen_bytes)) as usize;
                    let take = chunk.len().min(rem);
                    for &b in &chunk[..take] {
                        if *in_nul_pad {
                            if b != 0 {
                                self.violation =
                                    Some(BlockViolation::LowEntropy);
                                return;
                            }
                        } else if b == 0 {
                            let Some(ks) =
                                validate_luks2_json_metadata(json_buf, hs)
                            else {
                                self.violation =
                                    Some(BlockViolation::LowEntropy);
                                return;
                            };
                            *keyslots_size = ks;
                            *in_nul_pad = true;
                        } else {
                            if json_buf.len() >= 65_536 {
                                self.violation =
                                    Some(BlockViolation::LowEntropy);
                                return;
                            }
                            json_buf.push(b);
                        }
                    }
                    self.seen_bytes += take as u64;
                    chunk = &chunk[take..];
                    if self.seen_bytes == hs {
                        if !*in_nul_pad {
                            let Some(ks) =
                                validate_luks2_json_metadata(json_buf, hs)
                            else {
                                self.violation =
                                    Some(BlockViolation::LowEntropy);
                                return;
                            };
                            *keyslots_size = ks;
                        }
                        let pj = std::mem::take(json_buf);
                        let ks = *keyslots_size;
                        self.phase = LuksStreamPhase::Luks2SecondaryHdr {
                            hdr_size: hs,
                            primary_json: pj,
                            keyslots_size: ks,
                            hdr_buf: Vec::with_capacity(512),
                        };
                    }
                }
                LuksStreamPhase::Luks2SecondaryHdr {
                    hdr_size,
                    primary_json,
                    keyslots_size,
                    hdr_buf,
                } => {
                    let hs = *hdr_size;
                    let target = hs + 512;
                    let rem = (target.saturating_sub(self.seen_bytes)) as usize;
                    let take = chunk.len().min(rem);
                    hdr_buf.extend_from_slice(&chunk[..take]);
                    self.seen_bytes += take as u64;
                    chunk = &chunk[take..];
                    if self.seen_bytes == target {
                        if !has_valid_luks2_secondary_header(hdr_buf, hs) {
                            self.violation = Some(BlockViolation::LowEntropy);
                            return;
                        }
                        let pj = std::mem::take(primary_json);
                        let ks = *keyslots_size;
                        self.phase = LuksStreamPhase::Luks2SecondaryPad {
                            hdr_size: hs,
                            primary_json: pj,
                            keyslots_size: ks,
                        };
                    }
                }
                LuksStreamPhase::Luks2SecondaryPad {
                    hdr_size,
                    primary_json,
                    keyslots_size,
                } => {
                    let hs = *hdr_size;
                    let target = hs + 4_096;
                    let rem = (target.saturating_sub(self.seen_bytes)) as usize;
                    let take = chunk.len().min(rem);
                    if !chunk[..take].iter().all(|&b| b == 0) {
                        self.violation = Some(BlockViolation::LowEntropy);
                        return;
                    }
                    self.seen_bytes += take as u64;
                    chunk = &chunk[take..];
                    if self.seen_bytes == target {
                        let pj = std::mem::take(primary_json);
                        let ks = *keyslots_size;
                        self.phase = LuksStreamPhase::Luks2SecondaryJson {
                            hdr_size: hs,
                            primary_json: pj,
                            keyslots_size: ks,
                            sec_pos: 0,
                            in_nul_pad: false,
                        };
                    }
                }
                LuksStreamPhase::Luks2SecondaryJson {
                    hdr_size,
                    primary_json,
                    keyslots_size,
                    sec_pos,
                    in_nul_pad,
                } => {
                    let hs = *hdr_size;
                    let target = hs.saturating_mul(2);
                    let rem = (target.saturating_sub(self.seen_bytes)) as usize;
                    let take = chunk.len().min(rem);
                    for &b in &chunk[..take] {
                        if *in_nul_pad {
                            if b != 0 {
                                self.violation =
                                    Some(BlockViolation::LowEntropy);
                                return;
                            }
                        } else if *sec_pos < primary_json.len() {
                            if b != primary_json[*sec_pos] {
                                self.violation =
                                    Some(BlockViolation::LowEntropy);
                                return;
                            }
                            *sec_pos += 1;
                        } else if b == 0 {
                            *in_nul_pad = true;
                        } else {
                            self.violation = Some(BlockViolation::LowEntropy);
                            return;
                        }
                    }
                    self.seen_bytes += take as u64;
                    chunk = &chunk[take..];
                    if self.seen_bytes == target {
                        if *sec_pos != primary_json.len() {
                            self.violation = Some(BlockViolation::LowEntropy);
                            return;
                        }
                        let data_offset = target.saturating_add(*keyslots_size);
                        self.phase =
                            LuksStreamPhase::Luks2Keyslots { data_offset };
                    }
                }
            }
        }
    }

    fn streaming_violation(&self) -> Option<BlockViolation> {
        self.violation.or_else(|| self.verifier.violation())
    }

    fn is_valid_eof(&self) -> bool {
        if self.streaming_violation().is_some()
            || !self.sector_buf.is_empty()
            || !self.saw_active_keyslot_material
        {
            return false;
        }
        match self.phase {
            LuksStreamPhase::Luks1Keyslots { .. }
            | LuksStreamPhase::Luks2Keyslots { .. } => true,
            LuksStreamPhase::EncryptedPayload => {
                self.verifier.total_bytes() >= 16
                    && self.verifier.evaluate_eof(false, 16).is_ok()
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
enum StreamTrackState {
    Probing {
        buf: Vec<u8>,
    },
    RawOrEnvelope {
        verifier: BlockCipherVerifier,
    },
    Luks(Box<LuksStreamInspector>),
    OutOfOrderContinuation {
        verifier: BlockCipherVerifier,
        pdf_cont: Box<containers::pdf::PdfStreamInspector>,
        archive_cont: Box<containers::archives::ArchiveContinuationInspector>,
    },
    AsciiArmor,
    Pdf(Box<containers::pdf::PdfStreamInspector>),
    Archive(containers::archives::ArchiveStreamInspector),
    ArchiveContinuation(
        Box<containers::archives::ArchiveContinuationInspector>,
    ),
    Ole2(Box<containers::office_cms::Ole2StreamInspector>),
    Ole2Continuation(Box<containers::office_cms::Ole2ContinuationInspector>),
    Violated(BlockViolation),
}

/// Streaming O(1)-memory Track A & Track B entropy/signature scanner and `64 KiB` rolling tail ring buffer.
/// Inspects every `64 KiB` (`65_536 B`) post-header ciphertext window continuously mid-stream via
/// [`BlockCipherVerifier`], supporting Track A raw/envelope/ASCII-armor streams and Track B encrypted
/// containers (`PDF`, `ZIP`, `7z`, `RAR4/5`, `OLE2`).
#[derive(Clone, Debug)]
pub struct TailEntropyScanner {
    total_bytes: u64,
    total_counts: [u64; 256],
    window_counts: [u32; 256],
    window_len: usize,
    min_full_window_entropy: f64,
    rem_ascii_only: bool,
    tail_ring: Vec<u8>,
    tail_ring_pos: usize,
    armor_tracker: containers::envelopes::ArmorStreamTracker,
    stream_track: StreamTrackState,
}

impl Default for TailEntropyScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl TailEntropyScanner {
    /// Creates an empty `TailEntropyScanner`.
    pub fn new() -> Self {
        Self {
            total_bytes: 0,
            total_counts: [0u64; 256],
            window_counts: [0u32; 256],
            window_len: 0,
            min_full_window_entropy: 8.0,
            rem_ascii_only: true,
            tail_ring: Vec::new(),
            tail_ring_pos: 0,
            armor_tracker: containers::envelopes::ArmorStreamTracker::new(),
            stream_track: StreamTrackState::Probing { buf: Vec::new() },
        }
    }

    /// Creates a `TailEntropyScanner` configured for streaming `UploadPart` continuation parts (`part_number >= 2`).
    pub(crate) fn new_multipart_continuation(
        known_part1: Option<Option<Part1ContainerKind>>,
    ) -> Self {
        let mut s = Self::new();
        s.stream_track = match known_part1 {
            Some(Some(Part1ContainerKind::AsciiArmor)) => {
                StreamTrackState::AsciiArmor
            }
            Some(Some(Part1ContainerKind::Pdf(_))) => {
                StreamTrackState::Pdf(Box::new(
                    containers::pdf::PdfStreamInspector::new_continuation(),
                ))
            }
            Some(Some(Part1ContainerKind::EncryptedArchive)) => {
                StreamTrackState::ArchiveContinuation(Box::new(
                    containers::archives::ArchiveContinuationInspector::new(),
                ))
            }
            Some(Some(Part1ContainerKind::Ole2)) => {
                StreamTrackState::Ole2Continuation(Box::new(
                    containers::office_cms::Ole2ContinuationInspector::new(),
                ))
            }
            Some(None) => StreamTrackState::RawOrEnvelope {
                verifier: BlockCipherVerifier::new(),
            },
            None => StreamTrackState::OutOfOrderContinuation {
                verifier: BlockCipherVerifier::new(),
                pdf_cont: Box::new(
                    containers::pdf::PdfStreamInspector::new_continuation(),
                ),
                archive_cont: Box::new(
                    containers::archives::ArchiveContinuationInspector::new(),
                ),
            },
        };
        s
    }

    /// Appends `chunk` into the bounded `TAIL_RING_BYTES` (`64 KiB`) circular tail buffer.
    fn push_tail_ring(&mut self, chunk: &[u8]) {
        if chunk.len() >= TAIL_RING_BYTES {
            let tail_slice = &chunk[chunk.len() - TAIL_RING_BYTES..];
            if self.tail_ring.len() == TAIL_RING_BYTES {
                self.tail_ring.copy_from_slice(tail_slice);
            } else {
                self.tail_ring.clear();
                self.tail_ring.extend_from_slice(tail_slice);
            }
            self.tail_ring_pos = 0;
            return;
        }

        if self.tail_ring.len() < TAIL_RING_BYTES {
            let avail = TAIL_RING_BYTES - self.tail_ring.len();
            if chunk.len() <= avail {
                self.tail_ring.extend_from_slice(chunk);
                return;
            }
            self.tail_ring.extend_from_slice(&chunk[..avail]);
            let rem = &chunk[avail..];
            self.tail_ring[..rem.len()].copy_from_slice(rem);
            self.tail_ring_pos = rem.len() % TAIL_RING_BYTES;
            return;
        }

        let first = (TAIL_RING_BYTES - self.tail_ring_pos).min(chunk.len());
        self.tail_ring[self.tail_ring_pos..self.tail_ring_pos + first]
            .copy_from_slice(&chunk[..first]);
        let second = chunk.len() - first;
        if second > 0 {
            self.tail_ring[..second].copy_from_slice(&chunk[first..]);
        }
        self.tail_ring_pos =
            (self.tail_ring_pos + chunk.len()) % TAIL_RING_BYTES;
    }

    /// Returns the total number of bytes fed into the scanner.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Returns up to the final `TAIL_RING_BYTES` (`64 KiB`) of streamed bytes in contiguous order.
    pub fn tail_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        if self.tail_ring_pos == 0 {
            std::borrow::Cow::Borrowed(&self.tail_ring)
        } else {
            let mut out = Vec::with_capacity(self.tail_ring.len());
            out.extend_from_slice(&self.tail_ring[self.tail_ring_pos..]);
            out.extend_from_slice(&self.tail_ring[..self.tail_ring_pos]);
            std::borrow::Cow::Owned(out)
        }
    }

    /// Resolves `Probing` state once leading header/magic bytes establish Track A vs Track B.
    fn try_advance_probing(&mut self) {
        let StreamTrackState::Probing { ref buf } = self.stream_track else {
            return;
        };
        if buf.is_empty() {
            return;
        }
        if containers::envelopes::starts_with_ascii_armor_banner(buf) {
            self.stream_track = StreamTrackState::AsciiArmor;
            return;
        }
        // Hold briefly if it could still match an ASCII armor opening banner (`<= 48 B`).
        let first_b = buf[0];
        if buf.len() < 48 && matches!(first_b, b'-' | b'\r' | b'\n') {
            return;
        }

        if containers::pdf::starts_with_pdf_magic(buf) {
            let mut pdf = containers::pdf::PdfStreamInspector::new();
            pdf.push_bytes(buf);
            self.stream_track = StreamTrackState::Pdf(Box::new(pdf));
            return;
        }
        if buf.len() < 16 && matches!(first_b, 0xEF | b'%' | b'\r' | b'\n') {
            return;
        }

        if buf.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
            let mut insp = containers::archives::ArchiveStreamInspector::SevenZ(
                Box::new(containers::archives::SevenZStreamInspector::new()),
            );
            insp.push_bytes(buf);
            self.stream_track = StreamTrackState::Archive(insp);
            return;
        }
        if buf.starts_with(b"Rar!\x1A\x07\x00")
            || buf.starts_with(b"Rar!\x1A\x07\x01\x00")
        {
            let mut insp = containers::archives::ArchiveStreamInspector::Rar(
                Box::new(containers::archives::RarStreamInspector::new()),
            );
            insp.push_bytes(buf);
            self.stream_track = StreamTrackState::Archive(insp);
            return;
        }
        if buf.starts_with(&[0x50, 0x4B, 0x03, 0x04])
            || buf
                .starts_with(&[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04])
        {
            let mut insp = containers::archives::ArchiveStreamInspector::Zip(
                Box::new(containers::archives::ZipStreamInspector::new()),
            );
            insp.push_bytes(buf);
            self.stream_track = StreamTrackState::Archive(insp);
            return;
        }
        if buf.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
            let mut ole2 = containers::office_cms::Ole2StreamInspector::new();
            ole2.push_bytes(buf);
            self.stream_track = StreamTrackState::Ole2(Box::new(ole2));
            return;
        }

        if buf.len() >= 8
            && (buf.starts_with(b"Salted__")
                || buf.starts_with(b"RCLONE\x00\x00"))
        {
            let mut verifier = BlockCipherVerifier::new();
            verifier.push_bytes(&buf[8..]);
            self.stream_track = StreamTrackState::RawOrEnvelope { verifier };
            return;
        }

        if buf.starts_with(b"age-encryption.org/v1\n")
            || buf.starts_with(b"age-encryption.org/v1\r\n")
        {
            if let Some(body_start) =
                containers::envelopes::find_age_ciphertext_start(buf)
            {
                let mut verifier = BlockCipherVerifier::new();
                verifier.push_bytes(&buf[body_start..]);
                self.stream_track =
                    StreamTrackState::RawOrEnvelope { verifier };
            } else if buf.len() > 16_384 {
                self.stream_track = StreamTrackState::Violated(
                    BlockViolation::UnencryptedPlaintext(
                        "Invalid Age Envelope",
                    ),
                );
            }
            return;
        }
        if buf.len() < 24 && buf[0] == b'a' {
            return;
        }

        if buf.starts_with(b"LUKS\xBA\xBE") {
            if buf.len() < 592 {
                return;
            }
            if !has_valid_luks_encrypted_header(buf) {
                self.stream_track =
                    StreamTrackState::Violated(BlockViolation::LowEntropy);
                return;
            }
            if buf.len() < 1_024 {
                return;
            }
            let version = u16::from_be_bytes([buf[6], buf[7]]);
            if version == 2 {
                if !buf[512..1_024].iter().all(|&b| b == 0) {
                    let mut verifier = BlockCipherVerifier::new();
                    verifier.push_bytes(&buf[512..]);
                    self.stream_track =
                        StreamTrackState::RawOrEnvelope { verifier };
                } else {
                    let hdr_size = u64::from_be_bytes([
                        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13],
                        buf[14], buf[15],
                    ]);
                    let luks =
                        LuksStreamInspector::new_luks2(hdr_size, &buf[1_024..]);
                    self.stream_track = StreamTrackState::Luks(Box::new(luks));
                }
            } else if !buf[592..1_024].iter().all(|&b| b == 0) {
                let mut verifier = BlockCipherVerifier::new();
                verifier.push_bytes(&buf[592..]);
                self.stream_track =
                    StreamTrackState::RawOrEnvelope { verifier };
            } else {
                let payload_offset = u32::from_be_bytes([
                    buf[104], buf[105], buf[106], buf[107],
                ]);
                let luks = LuksStreamInspector::new_luks1(
                    payload_offset,
                    &buf[1_024..],
                );
                self.stream_track = StreamTrackState::Luks(Box::new(luks));
            }
            return;
        }

        let maybe_kdbx =
            buf.starts_with(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5]);
        let maybe_saltpack = (buf.first() == Some(&0xC4)
            && buf.get(2..12) == Some(b"\x96\xA8saltpack"))
            || (buf.first() == Some(&0xC5)
                && buf.get(3..13) == Some(b"\x96\xA8saltpack"));
        let maybe_cms = buf[0] == 0x30
            && buf.len() >= 16
            && containers::office_cms::parse_cms_encrypted_content_info_start(
                buf,
            )
            .is_some();
        if maybe_kdbx || maybe_saltpack || maybe_cms {
            let direct_cipher_start = if maybe_kdbx {
                find_kdbx_ciphertext_start(buf)
            } else if maybe_saltpack {
                find_saltpack_ciphertext_start(buf)
            } else {
                containers::office_cms::find_cms_streaming_ciphertext_start(buf)
            };
            if let Some(off) = direct_cipher_start {
                let mut verifier = BlockCipherVerifier::new();
                verifier.push_bytes(&buf[off..]);
                self.stream_track =
                    StreamTrackState::RawOrEnvelope { verifier };
                return;
            }
            if let containers::ContainerVerdict::EncryptedPayload(payload) =
                containers::inspect_container(buf)
            {
                let off = buf.len().saturating_sub(payload.len());
                let mut verifier = BlockCipherVerifier::new();
                verifier.push_bytes(&buf[off..]);
                self.stream_track =
                    StreamTrackState::RawOrEnvelope { verifier };
                return;
            }
            if buf.len() < 2_048 {
                return;
            }
        }

        let maybe_pgp = (buf[0] & 0x80) != 0
            && ((buf[0] & 0x40) != 0
                || matches!((buf[0] >> 2) & 0x0F, 1 | 3 | 10));
        if maybe_pgp {
            if let Some(cipher_start) =
                containers::envelopes::find_openpgp_ciphertext_start(buf)
            {
                let mut verifier = BlockCipherVerifier::new();
                verifier.push_bytes(&buf[cipher_start..]);
                self.stream_track =
                    StreamTrackState::RawOrEnvelope { verifier };
                return;
            }
            // Wait up to 4,160 B while the packet sequence prefix consists of valid OpenPGP session-key packets.
            if buf.len() < 4_160
                && containers::envelopes::is_incomplete_openpgp_header_prefix(
                    buf,
                )
            {
                return;
            }
        }

        if buf.len() < 512 {
            return;
        }
        let mut verifier = BlockCipherVerifier::new();
        verifier.push_bytes(buf);
        self.stream_track = StreamTrackState::RawOrEnvelope { verifier };
    }

    /// Returns `Some(PayloadSecurityStatus)` immediately mid-stream if a verified Track A/B
    /// `64 KiB` window or container framing rule has already been violated, enabling immediate
    /// mid-stream abort (`HTTP 403`) + zero-truncate/unlink before reading the remaining body.
    pub fn streaming_violation(&self) -> Option<PayloadSecurityStatus> {
        let to_status = |v: BlockViolation| match v {
            BlockViolation::UnencryptedPlaintext(fmt) => {
                PayloadSecurityStatus::UnencryptedPlaintext(fmt)
            }
            BlockViolation::LowEntropy => {
                PayloadSecurityStatus::LowEntropyUnencrypted
            }
        };
        match &self.stream_track {
            StreamTrackState::Violated(v) => Some(to_status(*v)),
            StreamTrackState::AsciiArmor => self
                .armor_tracker
                .streaming_violation()
                .map(PayloadSecurityStatus::UnencryptedPlaintext),
            StreamTrackState::RawOrEnvelope { verifier, .. } => {
                verifier.violation().map(to_status)
            }
            StreamTrackState::Luks(luks) => {
                luks.streaming_violation().map(to_status)
            }
            StreamTrackState::Pdf(pdf) => {
                pdf.streaming_violation().map(to_status)
            }
            StreamTrackState::Archive(arch) => {
                arch.streaming_violation().map(to_status)
            }
            StreamTrackState::ArchiveContinuation(ac) => {
                ac.streaming_violation().map(to_status)
            }
            StreamTrackState::Ole2(ole2) => {
                ole2.streaming_violation().map(to_status)
            }
            StreamTrackState::Ole2Continuation(oc) => {
                oc.streaming_violation().map(to_status)
            }
            StreamTrackState::OutOfOrderContinuation {
                verifier,
                pdf_cont,
                archive_cont,
            } => {
                let armor_err = self.armor_tracker.streaming_violation();
                let armor_viable =
                    self.armor_tracker.summarize_armor_part().is_some()
                        && armor_err.is_none();
                let raw_err = verifier.violation();
                let pdf_err = pdf_cont.streaming_violation();
                let arch_err = archive_cont.streaming_violation();
                if raw_err.is_some()
                    && !armor_viable
                    && pdf_err.is_some()
                    && arch_err.is_some()
                {
                    if let Some(fmt) = armor_err {
                        return Some(
                            PayloadSecurityStatus::UnencryptedPlaintext(fmt),
                        );
                    }
                    return raw_err.map(to_status);
                }
                None
            }
            StreamTrackState::Probing { .. } => None,
        }
    }

    /// Feeds the next sequential byte chunk of the payload stream into the scanner.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.push_tail_ring(chunk);
        self.armor_tracker.push_chunk(chunk);
        let prev_total = self.total_bytes;
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        let mut cur_min_window = self.min_full_window_entropy;
        for &b in chunk {
            self.total_counts[b as usize] += 1;
            self.window_counts[b as usize] += 1;
            if self.rem_ascii_only
                && !(b.is_ascii_graphic() || b.is_ascii_whitespace())
            {
                self.rem_ascii_only = false;
            }
            self.window_len += 1;
            if self.window_len == CIPHERTEXT_WINDOW_BYTES {
                let ent = entropy::entropy_from_u32_counts(
                    &self.window_counts,
                    self.window_len,
                );
                if ent < cur_min_window {
                    cur_min_window = ent;
                }
                self.window_counts = [0u32; 256];
                self.window_len = 0;
                self.rem_ascii_only = true;
            }
        }
        self.min_full_window_entropy = cur_min_window;

        match &mut self.stream_track {
            StreamTrackState::Probing { buf } => {
                buf.extend_from_slice(chunk);
                self.try_advance_probing();
            }
            StreamTrackState::RawOrEnvelope { verifier, .. } => {
                verifier.push_bytes(chunk);
            }
            StreamTrackState::OutOfOrderContinuation {
                verifier,
                pdf_cont,
                archive_cont,
            } => {
                verifier.push_bytes(chunk);
                pdf_cont.push_bytes(chunk);
                archive_cont.push_bytes(chunk);
            }
            StreamTrackState::Luks(luks) => {
                luks.push_bytes(chunk);
            }
            StreamTrackState::AsciiArmor => {}
            StreamTrackState::Pdf(pdf) => {
                pdf.push_bytes(chunk);
            }
            StreamTrackState::Archive(arch) => {
                arch.push_bytes(chunk);
            }
            StreamTrackState::ArchiveContinuation(ac) => {
                ac.push_bytes(chunk);
            }
            StreamTrackState::Ole2(ole2) => {
                ole2.push_bytes(chunk);
            }
            StreamTrackState::Ole2Continuation(oc) => {
                oc.push_bytes(chunk);
            }
            StreamTrackState::Violated(_) => {}
        }
        let _ = prev_total;
    }

    /// Returns the active Base64 quartet phase (`0..=3`) at the current stream boundary if tracking ASCII armor.
    pub(crate) fn current_armor_quad_len(&self) -> Option<u8> {
        self.armor_tracker.current_active_quad_len()
    }

    /// Returns `true` if Track B / binary container stream tails satisfy Q32.32 and Track B invariants.
    pub(in crate::gateway::inspection) fn meets_binary_container_tail_entropy(
        &self,
    ) -> bool {
        match &self.stream_track {
            StreamTrackState::Pdf(pdf) => pdf.is_stream_tail_encrypted(),
            StreamTrackState::OutOfOrderContinuation { pdf_cont, .. } => {
                pdf_cont.is_stream_tail_encrypted()
            }
            StreamTrackState::Archive(arch) => arch.is_valid_eof(),
            StreamTrackState::ArchiveContinuation(ac) => {
                ac.is_valid_continuation_eof()
            }
            StreamTrackState::Ole2(ole2) => ole2.is_valid_eof(),
            StreamTrackState::Ole2Continuation(oc) => {
                oc.is_valid_continuation_eof()
            }
            _ => false,
        }
    }

    pub(in crate::gateway::inspection) fn is_valid_archive_part1_prefix(
        &self,
    ) -> bool {
        match &self.stream_track {
            StreamTrackState::Archive(arch) => {
                arch.is_valid_multipart_part1_prefix()
            }
            _ => false,
        }
    }

    pub(in crate::gateway::inspection) fn is_valid_archive_continuation_part(
        &self,
    ) -> bool {
        match &self.stream_track {
            StreamTrackState::ArchiveContinuation(ac)
            | StreamTrackState::OutOfOrderContinuation {
                archive_cont: ac,
                ..
            } => ac.is_valid_continuation_eof(),
            _ => false,
        }
    }

    pub(in crate::gateway::inspection) fn is_valid_ole2_part1_prefix(
        &self,
    ) -> bool {
        match &self.stream_track {
            StreamTrackState::Ole2(ole2) => {
                ole2.is_valid_multipart_part1_prefix()
            }
            _ => false,
        }
    }

    pub(in crate::gateway::inspection) fn is_valid_ole2_continuation_part(
        &self,
    ) -> bool {
        match &self.stream_track {
            StreamTrackState::Ole2Continuation(oc) => {
                oc.is_valid_continuation_eof()
            }
            _ => false,
        }
    }

    /// Evaluates strict raw / Track A stream tail entropy & magic invariance.
    fn meets_strict_stream_tail_entropy(&self, _whole_entropy: f64) -> bool {
        match &self.stream_track {
            StreamTrackState::Violated(_) => false,
            StreamTrackState::RawOrEnvelope { verifier, .. } => {
                verifier.total_bytes() > 0
                    && verifier.evaluate_eof(false, 16).is_ok()
            }
            StreamTrackState::Luks(luks) => luks.is_valid_eof(),
            StreamTrackState::OutOfOrderContinuation { verifier, .. } => {
                verifier.total_bytes() > 0
                    && verifier.evaluate_eof(false, 16).is_ok()
            }
            _ => {
                let rem_ent = (self.window_len > 0).then(|| {
                    entropy::entropy_from_u32_counts(
                        &self.window_counts,
                        self.window_len,
                    )
                });
                let tail = self.tail_bytes();
                let tail_counts = entropy::counts_from_slice(&tail);
                if self.total_bytes >= CIPHERTEXT_WINDOW_BYTES as u64
                    && !self
                        .total_bytes
                        .is_multiple_of(CIPHERTEXT_WINDOW_BYTES as u64)
                {
                    let key = blake3::derive_key(
                        "s3nomi-inspection-jitter-v1",
                        &tail[..tail.len().min(64)],
                    );
                    if evaluate_64k_ciphertext_window(
                        &tail,
                        &tail_counts,
                        self.total_bytes ^ 0x454F_4636,
                        &key,
                        &[],
                    )
                    .is_err()
                    {
                        return false;
                    }
                }
                entropy::u64_counts_entropy_passes_q32(
                    &self.total_counts,
                    self.total_bytes,
                    entropy::TAU_7_9_Q32,
                ) && is_valid_strict_stream_tail_sample(
                    &tail,
                    self.window_len,
                    self.rem_ascii_only,
                    rem_ent,
                )
            }
        }
    }

    /// Returns `true` if the bytes beyond `HEAD_INSPECTION_BYTES` remain consistent with an encrypted payload.
    pub fn is_tail_encrypted(&self, head: &InspectionBuffer) -> bool {
        if self.streaming_violation().is_some() {
            return false;
        }
        if self.total_bytes <= HEAD_INSPECTION_BYTES as u64 {
            return match &self.stream_track {
                StreamTrackState::Pdf(pdf) => pdf.is_stream_tail_encrypted(),
                StreamTrackState::Archive(arch) => arch.is_valid_eof(),
                StreamTrackState::ArchiveContinuation(ac) => {
                    ac.is_valid_continuation_eof()
                }
                StreamTrackState::Ole2(ole2) => ole2.is_valid_eof(),
                StreamTrackState::Ole2Continuation(oc) => {
                    oc.is_valid_continuation_eof()
                }
                StreamTrackState::Luks(luks) => luks.is_valid_eof(),
                StreamTrackState::AsciiArmor => {
                    self.armor_tracker.is_valid_encrypted_eof()
                }
                StreamTrackState::RawOrEnvelope { verifier }
                    if verifier.total_bytes() >= 16
                        && extract_encrypted_container_payload(
                            head.as_slice(),
                        )
                        .is_none() =>
                {
                    verifier.evaluate_eof(false, 16).is_ok()
                }
                StreamTrackState::RawOrEnvelope { verifier }
                    if verifier.total_bytes()
                        >= CIPHERTEXT_WINDOW_BYTES as u64 =>
                {
                    verifier.evaluate_eof(false, 16).is_ok()
                }
                _ => true,
            };
        }
        let head_slice = head.as_slice();
        let whole_entropy = entropy::entropy_from_u64_counts(
            &self.total_counts,
            self.total_bytes,
        );
        let is_container =
            extract_encrypted_container_payload(head_slice).is_some();
        if is_container {
            if containers::envelopes::starts_with_ascii_armor_banner(head_slice)
            {
                return self.armor_tracker.is_valid_encrypted_eof();
            }
            if containers::pdf::starts_with_pdf_magic(head_slice) {
                let tail = self.tail_bytes();
                if !containers::pdf::verify_large_encrypted_pdf_head_and_tail(
                    head_slice,
                    &tail,
                    self.total_bytes,
                    7.5,
                ) {
                    return false;
                }
                return self.meets_binary_container_tail_entropy();
            }
            if containers::envelopes::is_binary_age_or_openpgp_container(
                head_slice,
            ) {
                return self.meets_strict_stream_tail_entropy(whole_entropy);
            }
            match &self.stream_track {
                StreamTrackState::Archive(arch) => arch.is_valid_eof(),
                StreamTrackState::ArchiveContinuation(ac) => {
                    ac.is_valid_continuation_eof()
                }
                StreamTrackState::Ole2(ole2) => ole2.is_valid_eof(),
                StreamTrackState::Ole2Continuation(oc) => {
                    oc.is_valid_continuation_eof()
                }
                _ => self.meets_strict_stream_tail_entropy(whole_entropy),
            }
        } else {
            self.meets_strict_stream_tail_entropy(whole_entropy)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadSecurityStatus {
    UnencryptedPlaintext(&'static str),
    EncryptedBlob,
    LowEntropyUnencrypted,
}

/// Scales the effective Shannon entropy threshold for small ciphertext slices whose finite sample size caps achievable entropy.
pub(in crate::gateway::inspection) fn effective_entropy_threshold(
    eval_len: usize,
    entropy_threshold: f64,
) -> f64 {
    if eval_len < 256 {
        entropy_threshold.min((eval_len as f64).log2() * 0.82)
    } else if eval_len < 512 {
        entropy_threshold.min(6.6)
    } else if eval_len < 1024 {
        entropy_threshold.min(7.1)
    } else if eval_len < 2048 {
        entropy_threshold.min(7.5)
    } else if eval_len < 4096 {
        entropy_threshold.min(7.75)
    } else if eval_len < 8192 {
        entropy_threshold.min(7.85)
    } else {
        entropy_threshold
    }
}

fn has_identical_byte_run(data: &[u8], min_run: usize) -> bool {
    if min_run <= 1 {
        return data.len() >= min_run;
    }
    let Some((&first, rest)) = data.split_first() else {
        return false;
    };
    let mut prev = first;
    let mut run = 1usize;
    for &b in rest {
        if b == prev {
            run += 1;
            if run >= min_run {
                return true;
            }
        } else {
            prev = b;
            run = 1;
        }
    }
    false
}

fn has_zero_byte_run(data: &[u8], min_run: usize) -> bool {
    let mut run = 0usize;
    for &b in data {
        if b == 0 {
            run += 1;
            if run >= min_run {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Validates trailing sample bytes (`<= 4 KiB` + `512 B` suffix) unconditionally—even when `window_len == 0`
/// on exact `256 KiB` / `5 MiB` multiples—and rejects `< 256`-byte ASCII/zero/low-entropy remainders.
fn is_valid_strict_stream_tail_sample(
    trailing_bytes: &[u8],
    window_len: usize,
    rem_ascii_only: bool,
    rem_window_entropy: Option<f64>,
) -> bool {
    let sample4k =
        &trailing_bytes[trailing_bytes.len().saturating_sub(4_096)..];
    if sample4k.len() >= 512 {
        if !entropy::is_plausible_encrypted_substream(sample4k)
            || entropy::has_long_ascii_prose_run(sample4k, 64)
            || entropy::has_utf8_prose_span(sample4k, 64)
            || entropy::has_utf16_ascii_prose_run(sample4k, 24)
            || has_identical_byte_run(sample4k, 32)
            || calculate_entropy_slice(sample4k)
                < effective_entropy_threshold(sample4k.len(), 7.0)
        {
            return false;
        }
        let sample512 = &sample4k[sample4k.len() - 512..];
        if !entropy::is_plausible_encrypted_substream(sample512)
            || entropy::has_long_ascii_prose_run(sample512, 48)
            || entropy::has_utf8_prose_span(sample512, 56)
            || entropy::has_utf16_ascii_prose_run(sample512, 24)
        {
            return false;
        }
    } else if sample4k.len() >= 32 {
        if sample4k
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            || has_identical_byte_run(sample4k, 32)
        {
            return false;
        }
        if (sample4k.len() >= 48
            && entropy::has_long_ascii_prose_run(sample4k, 48))
            || (sample4k.len() >= 56
                && entropy::has_utf8_prose_span(sample4k, 56))
        {
            return false;
        }
        if sample4k.len() >= 64
            && calculate_entropy_slice(sample4k)
                < effective_entropy_threshold(sample4k.len(), 7.0)
        {
            return false;
        }
    }

    if window_len >= 32 {
        if rem_ascii_only {
            return false;
        }
        let check_len = window_len.min(trailing_bytes.len());
        let rem_tail = &trailing_bytes[trailing_bytes.len() - check_len..];
        if rem_tail.len() >= 32
            && (rem_tail
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
                || has_identical_byte_run(rem_tail, 32))
        {
            return false;
        }
        let ascii_limit = if window_len < 256 { 48 } else { 64 };
        let utf8_limit = if window_len < 256 { 56 } else { 64 };
        if (rem_tail.len() >= ascii_limit
            && entropy::has_long_ascii_prose_run(rem_tail, ascii_limit))
            || (rem_tail.len() >= utf8_limit
                && entropy::has_utf8_prose_span(rem_tail, utf8_limit))
        {
            return false;
        }
        if window_len >= 64 {
            let Some(rem_ent) = rem_window_entropy else {
                return false;
            };
            if rem_ent < effective_entropy_threshold(window_len, 7.0) {
                return false;
            }
        }
    }

    true
}

fn is_nul_padded_ascii_token(field: &[u8], allowed: &[&[u8]]) -> bool {
    let nul_pos = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let token = &field[..nul_pos];
    !token.is_empty()
        && allowed.contains(&token)
        && field[nul_pos..].iter().all(|&b| b == 0)
}

fn is_nul_padded_short_ascii_graphic(
    field: &[u8],
    min_len: usize,
    max_len: usize,
) -> bool {
    let nul_pos = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let token = &field[..nul_pos];
    (min_len..=max_len).contains(&token.len())
        && token.iter().all(|&b| b.is_ascii_graphic())
        && field[nul_pos..].iter().all(|&b| b == 0)
}

fn is_canonical_luks_uuid_field(field: &[u8]) -> bool {
    if field.len() != 40 || field[36..40] != [0, 0, 0, 0] {
        return false;
    }
    for (idx, &b) in field[..36].iter().enumerate() {
        let ok = if matches!(idx, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        };
        if !ok {
            return false;
        }
    }
    true
}

fn is_high_entropy_32b_field(bytes: &[u8]) -> bool {
    bytes.len() == 32
        && entropy::is_plausible_encrypted_substream(bytes)
        && !has_zero_byte_run(bytes, 16)
        && !entropy::has_long_ascii_prose_run(bytes, 24)
}

fn has_valid_luks_encrypted_header(slice: &[u8]) -> bool {
    if slice.len() < 512 || !slice.starts_with(b"LUKS\xBA\xBE") {
        return false;
    }
    let version = u16::from_be_bytes([slice[6], slice[7]]);
    match version {
        1 => {
            let ciphers: &[&[u8]] = &[
                b"aes",
                b"serpent",
                b"twofish",
                b"cast5",
                b"cast6",
                b"chacha20",
            ];
            let hashes: &[&[u8]] = &[
                b"sha1",
                b"sha256",
                b"sha512",
                b"ripemd160",
                b"whirlpool",
                b"blake2b-512",
                b"blake2s-256",
            ];
            let payload_offset = u32::from_be_bytes([
                slice[104], slice[105], slice[106], slice[107],
            ]);
            let key_bytes = u32::from_be_bytes([
                slice[108], slice[109], slice[110], slice[111],
            ]);
            let mk_digest_iter = u32::from_be_bytes([
                slice[164], slice[165], slice[166], slice[167],
            ]);
            if !(is_nul_padded_ascii_token(&slice[8..40], ciphers)
                && is_nul_padded_short_ascii_graphic(&slice[40..72], 1, 24)
                && is_nul_padded_ascii_token(&slice[72..104], hashes)
                && (1..=65_536).contains(&payload_offset)
                && matches!(key_bytes, 16 | 32 | 64)
                && entropy::is_plausible_encrypted_substream(&slice[112..164])
                && !has_zero_byte_run(&slice[112..164], 16)
                && !entropy::has_long_ascii_prose_run(&slice[112..164], 24)
                && mk_digest_iter > 0
                && is_canonical_luks_uuid_field(&slice[168..208]))
            {
                return false;
            }
            let keyslots_end = slice.len().min(592);
            for slot_idx in 0..8usize {
                let slot_start = 208 + slot_idx * 48;
                if slot_start >= keyslots_end {
                    break;
                }
                let slot =
                    &slice[slot_start..(slot_start + 48).min(keyslots_end)];
                if slot.len() < 16 {
                    return false;
                }
                let active =
                    u32::from_be_bytes([slot[0], slot[1], slot[2], slot[3]]);
                match active {
                    0x00AC_71F3 => {
                        let iters = u32::from_be_bytes([
                            slot[4], slot[5], slot[6], slot[7],
                        ]);
                        if iters == 0 {
                            return false;
                        }
                        if slot.len() >= 40 {
                            if !is_high_entropy_32b_field(&slot[8..40]) {
                                return false;
                            }
                            if slot.len() == 48
                                && u32::from_be_bytes([
                                    slot[44], slot[45], slot[46], slot[47],
                                ]) == 0
                            {
                                return false;
                            }
                        } else if slot[8..16] == [0u8; 8]
                            || entropy::has_long_ascii_prose_run(
                                &slot[8..16],
                                8,
                            )
                        {
                            return false;
                        }
                    }
                    0x0000_DEAD => {
                        let rest = &slot[4..];
                        if !rest.iter().all(|&b| b == 0) {
                            if entropy::has_long_ascii_prose_run(rest, 16)
                                || entropy::has_utf8_prose_span(rest, 16)
                            {
                                return false;
                            }
                            if slot.len() >= 40
                                && !slot[8..40].iter().all(|&b| b == 0)
                                && !is_high_entropy_32b_field(&slot[8..40])
                            {
                                return false;
                            }
                        }
                    }
                    _ => return false,
                }
            }
            true
        }
        2 => {
            let hdr_size = u64::from_be_bytes([
                slice[8], slice[9], slice[10], slice[11], slice[12], slice[13],
                slice[14], slice[15],
            ]);
            let seqid = u64::from_be_bytes([
                slice[16], slice[17], slice[18], slice[19], slice[20],
                slice[21], slice[22], slice[23],
            ]);
            let hdr_offset = u64::from_be_bytes([
                slice[256], slice[257], slice[258], slice[259], slice[260],
                slice[261], slice[262], slice[263],
            ]);
            let csums: &[&[u8]] =
                &[b"sha256", b"sha512", b"blake2b-512", b"blake2s-256"];
            hdr_size.is_power_of_two()
                && (16_384..=4_194_304).contains(&hdr_size)
                && seqid > 0
                && is_nul_padded_short_ascii_graphic(&slice[24..72], 0, 24)
                && is_nul_padded_ascii_token(&slice[72..104], csums)
                && entropy::is_plausible_encrypted_substream(&slice[104..168])
                && calculate_entropy_slice(&slice[104..168]) >= 5.2
                && !has_zero_byte_run(&slice[104..168], 16)
                && !entropy::has_long_ascii_prose_run(&slice[104..168], 24)
                && is_canonical_luks_uuid_field(&slice[168..208])
                && is_nul_padded_short_ascii_graphic(&slice[208..256], 0, 24)
                && (hdr_offset == 0 || hdr_offset == hdr_size)
                && slice[264..448].iter().all(|&b| b == 0)
                && slice[448..480].iter().any(|&b| b != 0)
                && is_high_entropy_32b_field(&slice[448..480])
                && slice[480..512].iter().all(|&b| b == 0)
        }
        _ => false,
    }
}

fn is_valid_kdbx_kdf_variant_dict(fdata: &[u8]) -> bool {
    if !(48..=256).contains(&fdata.len())
        || u16::from_le_bytes([fdata[0], fdata[1]]) != 0x0100
        || entropy::has_long_ascii_prose_run(fdata, 24)
        || entropy::has_utf8_prose_span(fdata, 24)
    {
        return false;
    }
    let mut pos = 2usize;
    let mut saw_salt = false;
    for _ in 0..24usize {
        let Some(&val_type) = fdata.get(pos) else {
            return false;
        };
        pos += 1;
        if val_type == 0x00 {
            return pos == fdata.len() && saw_salt;
        }
        let Some(nlb) = fdata.get(pos..pos + 4) else {
            return false;
        };
        pos += 4;
        let name_len =
            u32::from_le_bytes([nlb[0], nlb[1], nlb[2], nlb[3]]) as usize;
        if !(1..=16).contains(&name_len) {
            return false;
        }
        let Some(name) = fdata.get(pos..pos + name_len) else {
            return false;
        };
        if !name.iter().all(|&b| b.is_ascii_graphic()) {
            return false;
        }
        pos += name_len;

        let Some(vlb) = fdata.get(pos..pos + 4) else {
            return false;
        };
        pos += 4;
        let val_len =
            u32::from_le_bytes([vlb[0], vlb[1], vlb[2], vlb[3]]) as usize;
        let type_ok = match val_type {
            0x04 | 0x0C => val_len == 4,
            0x05 | 0x0D => val_len == 8,
            0x08 => val_len == 1,
            0x18 => val_len <= 16,
            0x42 => (1..=64).contains(&val_len),
            _ => false,
        };
        if !type_ok {
            return false;
        }
        let Some(val) = fdata.get(pos..pos + val_len) else {
            return false;
        };
        pos += val_len;

        if matches!(name, b"S" | b"$S") {
            if val_type != 0x42 || !is_high_entropy_32b_field(val) {
                return false;
            }
            saw_salt = true;
        }
    }
    false
}

fn find_kdbx_ciphertext_start(slice: &[u8]) -> Option<usize> {
    if slice.len() < 128
        || !slice.starts_with(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
    {
        return None;
    }
    let ver_major = u16::from_le_bytes([slice[10], slice[11]]);
    if ver_major != 3 && ver_major != 4 {
        return None;
    }
    let mut pos = 12usize;
    let mut seen_fields = 0u16;
    let mut saw_cipher_id = false;
    let mut saw_master_seed = false;
    let mut saw_encryption_iv = false;
    let mut saw_kdf = false;
    for _ in 0..16usize {
        let field_id = *slice.get(pos)?;
        pos += 1;
        if field_id == 1 || field_id > 12 {
            return None;
        }
        let bit = 1u16 << field_id;
        if (seen_fields & bit) != 0 {
            return None;
        }
        seen_fields |= bit;

        let field_len = if ver_major == 3 {
            let lb = slice.get(pos..pos + 2)?;
            pos += 2;
            usize::from(u16::from_le_bytes([lb[0], lb[1]]))
        } else {
            let lb = slice.get(pos..pos + 4)?;
            pos += 4;
            u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize
        };
        if field_len > 256 || pos + field_len > slice.len() {
            return None;
        }
        let fdata = &slice[pos..pos + field_len];
        pos += field_len;
        match field_id {
            0 => {
                if field_len > 4
                    || !(saw_cipher_id
                        && saw_master_seed
                        && saw_encryption_iv
                        && saw_kdf)
                {
                    return None;
                }
                let tail = slice.get(pos..)?;
                if tail.len() < 32 {
                    return None;
                }
                let prefix_check = &tail[..tail.len().min(512)];
                if entropy::has_long_ascii_prose_run(prefix_check, 32)
                    || entropy::has_utf8_prose_span(prefix_check, 32)
                    || has_zero_byte_run(prefix_check, 16)
                    || has_identical_byte_run(prefix_check, 32)
                    || !entropy::is_plausible_encrypted_substream(prefix_check)
                    || !entropy::is_plausible_encrypted_substream(tail)
                {
                    return None;
                }
                if pos + 32 <= 512.min(slice.len())
                    && !entropy::is_plausible_encrypted_substream(
                        &slice[pos..512.min(slice.len())],
                    )
                {
                    return None;
                }
                if ver_major == 4
                    && tail.len() >= 96
                    && (!entropy::is_plausible_encrypted_substream(&tail[..64])
                        || !entropy::is_plausible_encrypted_substream(
                            &tail[64..],
                        ))
                {
                    return None;
                }
                return Some(pos);
            }
            2 => {
                if field_len != 16
                    || fdata == [0u8; 16]
                    || fdata.iter().all(|&b| {
                        b.is_ascii_graphic() || b.is_ascii_whitespace()
                    })
                {
                    return None;
                }
                saw_cipher_id = true;
            }
            3 => {
                if field_len != 4
                    || u32::from_le_bytes([
                        fdata[0], fdata[1], fdata[2], fdata[3],
                    ]) > 1
                {
                    return None;
                }
            }
            4 => {
                if !is_high_entropy_32b_field(fdata) {
                    return None;
                }
                saw_master_seed = true;
            }
            5 => {
                if ver_major != 3 || !is_high_entropy_32b_field(fdata) {
                    return None;
                }
                saw_kdf = true;
            }
            6 => {
                if ver_major != 3
                    || field_len != 8
                    || u64::from_le_bytes([
                        fdata[0], fdata[1], fdata[2], fdata[3], fdata[4],
                        fdata[5], fdata[6], fdata[7],
                    ]) == 0
                {
                    return None;
                }
            }
            7 => {
                if !(12..=16).contains(&field_len)
                    || fdata.iter().all(|&b| {
                        b.is_ascii_graphic() || b.is_ascii_whitespace()
                    })
                    || has_zero_byte_run(fdata, 8)
                    || calculate_entropy_slice(fdata) < 2.8
                {
                    return None;
                }
                saw_encryption_iv = true;
            }
            8 | 9 => {
                if ver_major != 3 || !is_high_entropy_32b_field(fdata) {
                    return None;
                }
            }
            10 => {
                if ver_major != 3
                    || field_len != 4
                    || u32::from_le_bytes([
                        fdata[0], fdata[1], fdata[2], fdata[3],
                    ]) > 4
                {
                    return None;
                }
            }
            11 => {
                if ver_major != 4 || !is_valid_kdbx_kdf_variant_dict(fdata) {
                    return None;
                }
                saw_kdf = true;
            }
            12 => {
                if ver_major != 4
                    || !(16..=256).contains(&field_len)
                    || u16::from_le_bytes([fdata[0], fdata[1]]) != 0x0100
                    || entropy::has_long_ascii_prose_run(fdata, 24)
                    || entropy::has_utf8_prose_span(fdata, 24)
                    || has_zero_byte_run(fdata, 16)
                    || !entropy::is_plausible_encrypted_substream(fdata)
                    || calculate_entropy_slice(fdata)
                        < effective_entropy_threshold(fdata.len(), 5.5)
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

fn has_valid_kdbx_encrypted_header(slice: &[u8]) -> bool {
    find_kdbx_ciphertext_start(slice).is_some()
}

fn validate_saltpack_binary_header_offset(slice: &[u8]) -> Option<usize> {
    // Saltpack v1/v2 binary encryption headers always double-encode inside an outer MessagePack `bin8` (0xC4) or `bin16` (0xC5) wrapper.
    let (inner_off, body_off) = if slice.first() == Some(&0xC4)
        && slice.get(2..13) == Some(b"\x96\xA8saltpack\x92")
    {
        let hlen = usize::from(slice[1]);
        if hlen < 80 {
            return None;
        }
        (2usize, 2 + hlen)
    } else if slice.first() == Some(&0xC5)
        && slice.get(3..14) == Some(b"\x96\xA8saltpack\x92")
    {
        let hlen = usize::from(u16::from_be_bytes([slice[1], slice[2]]));
        if hlen < 80 {
            return None;
        }
        (3usize, 3 + hlen)
    } else {
        return None;
    };

    let hdr = slice.get(inner_off + 11..inner_off + 16)?;
    // Version major in {1, 2}, minor == 0, mode == 0 (encryption; reject 1|2 attached/detached signing!)
    if !matches!(hdr[0], 1 | 2)
        || hdr[1] != 0
        || hdr[2] != 0
        || hdr[3] != 0xC4
        || hdr[4] != 32
    {
        return None;
    }

    let ephem = slice.get(inner_off + 16..inner_off + 48)?;
    if !is_high_entropy_32b_field(ephem) {
        return None;
    }

    let recip_end = body_off.min(slice.len());
    if recip_end < inner_off + 80 {
        return None;
    }
    let recip = &slice[inner_off + 48..recip_end];
    if entropy::has_long_ascii_prose_run(recip, 32)
        || entropy::has_utf8_prose_span(recip, 32)
        || has_zero_byte_run(recip, 16)
        || has_identical_byte_run(recip, 32)
    {
        return None;
    }
    if recip.len() >= 64 {
        if calculate_entropy_slice(recip) < 5.5 {
            return None;
        }
    } else if !entropy::is_plausible_encrypted_substream(recip) {
        return None;
    }

    if body_off < slice.len() {
        let body = &slice[body_off..];
        let body_head = &body[..body.len().min(512)];
        if entropy::has_long_ascii_prose_run(body_head, 32)
            || entropy::has_utf8_prose_span(body_head, 32)
            || has_zero_byte_run(body_head, 16)
            || has_identical_byte_run(body_head, 32)
        {
            return None;
        }
        if body_head.len() >= 32 {
            if !entropy::is_plausible_encrypted_substream(body_head)
                || !entropy::is_plausible_encrypted_substream(body)
            {
                return None;
            }
            if body_off + 32 <= 512.min(slice.len())
                && !entropy::is_plausible_encrypted_substream(
                    &slice[body_off..512.min(slice.len())],
                )
            {
                return None;
            }
        } else if body
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        {
            return None;
        }
    }

    Some(body_off)
}

fn find_saltpack_ciphertext_start(slice: &[u8]) -> Option<usize> {
    let body_off = validate_saltpack_binary_header_offset(slice)?;
    (slice.len() >= body_off + 32).then_some(body_off)
}

fn has_valid_saltpack_binary_header(slice: &[u8]) -> bool {
    validate_saltpack_binary_header_offset(slice).is_some()
}

pub(in crate::gateway::inspection) fn has_recognized_binary_encrypted_prefix(
    slice: &[u8],
) -> bool {
    if slice.starts_with(b"Salted__") || slice.starts_with(b"RCLONE\x00\x00") {
        return slice.get(8..512.min(slice.len())).is_some_and(|rest| {
            let rest_ent = calculate_entropy_slice(rest);
            let prose = entropy::has_long_ascii_prose_run(rest, 64)
                || entropy::has_utf8_prose_span(rest, 64)
                || entropy::has_utf16_ascii_prose_run(rest, 24);
            rest.len() >= 16
                && !prose
                && !has_zero_byte_run(rest, 16)
                && !has_identical_byte_run(rest, 32)
                && signatures::scan_interior_unaligned_magics(rest, &[])
                    .is_none()
                && rest_ent >= effective_entropy_threshold(rest.len(), 7.0)
        });
    }
    has_valid_luks_encrypted_header(slice)
        || has_valid_kdbx_encrypted_header(slice)
        || has_valid_saltpack_binary_header(slice)
}

fn starts_with_binary_encrypted_envelope_magic(slice: &[u8]) -> bool {
    slice.starts_with(b"Salted__")
        || slice.starts_with(b"RCLONE\x00\x00")
        || slice.starts_with(b"LUKS\xBA\xBE")
        || slice.starts_with(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
        || slice.starts_with(b"\x96\xA8saltpack")
        || (slice.first() == Some(&0xC4)
            && slice.get(2..12) == Some(b"\x96\xA8saltpack"))
        || (slice.first() == Some(&0xC5)
            && slice.get(3..13) == Some(b"\x96\xA8saltpack"))
}

/// Guards the 512-byte non-container header skip (`buffer.len() >= 768`) against plaintext smuggling
/// by inspecting `bytes[0..512]` unless a structurally verified binary encryption envelope accounts for the prefix.
fn has_unencrypted_skipped_header_prefix(buffer: &InspectionBuffer) -> bool {
    let slice = buffer.as_slice();
    let Some(prefix) = slice.get(..512) else {
        return false;
    };
    if has_recognized_binary_encrypted_prefix(slice) {
        return false;
    }
    if starts_with_binary_encrypted_envelope_magic(slice) {
        return true;
    }
    let prefix_ent = calculate_entropy_slice(prefix);
    let prefix_is_plaintext_text = !entropy::has_whatwg_binary_bytes(prefix)
        && std::str::from_utf8(prefix).is_ok();
    let prefix_has_prose = entropy::has_long_ascii_prose_run(prefix, 64)
        || entropy::has_utf8_prose_span(prefix, 64)
        || entropy::has_utf16_ascii_prose_run(prefix, 24)
        || has_zero_byte_run(prefix, 16)
        || has_identical_byte_run(prefix, 32);
    let prefix_low_entropy =
        prefix_ent < effective_entropy_threshold(prefix.len(), 7.1);
    prefix_is_plaintext_text || prefix_has_prose || prefix_low_entropy
}

/// Evaluates an `InspectionBuffer` using magic-byte detection and Shannon entropy to classify payload encryption status.
pub fn check_payload_security_status(
    buffer: &InspectionBuffer,
    entropy_threshold: f64,
) -> PayloadSecurityStatus {
    if buffer.len() < 10 {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    let raw_slice = buffer.as_slice();
    if raw_slice.len() >= 1_024
        && raw_slice.starts_with(b"LUKS\xBA\xBE")
        && has_valid_luks_encrypted_header(raw_slice)
    {
        let ver = u16::from_be_bytes([raw_slice[6], raw_slice[7]]);
        if ver == 2 && raw_slice[512..1_024].iter().all(|&b| b == 0) {
            let hdr_size = u64::from_be_bytes([
                raw_slice[8],
                raw_slice[9],
                raw_slice[10],
                raw_slice[11],
                raw_slice[12],
                raw_slice[13],
                raw_slice[14],
                raw_slice[15],
            ]);
            let luks =
                LuksStreamInspector::new_luks2(hdr_size, &raw_slice[1_024..]);
            return match luks.streaming_violation() {
                Some(BlockViolation::UnencryptedPlaintext(fmt)) => {
                    PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                }
                Some(BlockViolation::LowEntropy) => {
                    PayloadSecurityStatus::LowEntropyUnencrypted
                }
                None if buffer.len() == HEAD_INSPECTION_BYTES
                    || luks.is_valid_eof() =>
                {
                    PayloadSecurityStatus::EncryptedBlob
                }
                None => PayloadSecurityStatus::LowEntropyUnencrypted,
            };
        } else if ver == 1 && raw_slice[592..1_024].iter().all(|&b| b == 0) {
            let payload_offset = u32::from_be_bytes([
                raw_slice[104],
                raw_slice[105],
                raw_slice[106],
                raw_slice[107],
            ]);
            let luks = LuksStreamInspector::new_luks1(
                payload_offset,
                &raw_slice[1_024..],
            );
            return match luks.streaming_violation() {
                Some(BlockViolation::UnencryptedPlaintext(fmt)) => {
                    PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                }
                Some(BlockViolation::LowEntropy) => {
                    PayloadSecurityStatus::LowEntropyUnencrypted
                }
                None if buffer.len() == HEAD_INSPECTION_BYTES
                    || luks.is_valid_eof() =>
                {
                    PayloadSecurityStatus::EncryptedBlob
                }
                None => PayloadSecurityStatus::LowEntropyUnencrypted,
            };
        }
    }

    let extracted_payload =
        extract_encrypted_container_payload(buffer.as_slice());

    let (non_container_skip, verified_raw_hdr_end) =
        if extracted_payload.is_none() && buffer.len() >= 768 {
            let explicit_end = if raw_slice.starts_with(b"LUKS\xBA\xBE\x00\x01")
                && has_valid_luks_encrypted_header(raw_slice)
            {
                Some(592usize)
            } else if raw_slice.starts_with(b"LUKS\xBA\xBE\x00\x02")
                && has_valid_luks_encrypted_header(raw_slice)
            {
                Some(512usize)
            } else {
                find_kdbx_ciphertext_start(raw_slice)
                    .or_else(|| find_saltpack_ciphertext_start(raw_slice))
            };
            let hdr_end = explicit_end.unwrap_or({
                if raw_slice.starts_with(b"Salted__")
                    || raw_slice.starts_with(b"RCLONE\x00\x00")
                {
                    8usize
                } else {
                    0usize
                }
            });
            let candidate = explicit_end.unwrap_or(512).max(512);
            if buffer.len() >= candidate + 256 {
                (candidate, hdr_end)
            } else {
                (512, hdr_end)
            }
        } else {
            (0, 0)
        };

    // Calculate content entropy (using extracted container ciphertext when present,
    // or skipping first 512 bytes of file header metadata for buffers >= 768)
    let eval_len = if let Some(ref payload) = extracted_payload {
        if payload.len() < 10 {
            return PayloadSecurityStatus::LowEntropyUnencrypted;
        }
        payload.len()
    } else if buffer.len() < 768 {
        buffer.len()
    } else {
        buffer.len() - non_container_skip
    };
    let effective_threshold =
        effective_entropy_threshold(eval_len, entropy_threshold);

    let entropy = if let Some(ref payload) = extracted_payload {
        calculate_entropy_slice(payload)
    } else {
        calculate_content_entropy(buffer)
    };

    // 1. Magic byte & `mimetype` crate detection across all known file types
    if let Some(format_name) =
        detect_unencrypted_format(buffer, entropy, effective_threshold)
    {
        return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
    }

    if let Some(ref payload) = extracted_payload {
        let mut inner_buf = InspectionBuffer::new();
        inner_buf.push_chunk(payload);
        if let Some(format_name) =
            detect_unencrypted_format(&inner_buf, entropy, effective_threshold)
        {
            return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
        }
    }

    // 1b. Small buffers (< 256 bytes) composed entirely of printable ASCII / whitespace are plaintext
    let ascii_check_slice = extracted_payload
        .as_deref()
        .unwrap_or_else(|| buffer.as_slice());
    if ascii_check_slice.len() < 256
        && ascii_check_slice
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    // 1c. Guard the 512-byte non-container header skip (`buffer.len() >= 768`) against plaintext smuggling
    if extracted_payload.is_none() && buffer.len() >= 768 {
        if entropy_threshold >= 7.89
            && verified_raw_hdr_end < non_container_skip
        {
            let seam_end = (non_container_skip + 320).min(raw_slice.len());
            if let Some(fmt) = signatures::scan_interior_unaligned_magics(
                &raw_slice[verified_raw_hdr_end..seam_end],
                &[],
            ) {
                return PayloadSecurityStatus::UnencryptedPlaintext(fmt);
            }
        }
        if has_unencrypted_skipped_header_prefix(buffer) {
            return PayloadSecurityStatus::LowEntropyUnencrypted;
        }
    }

    // 2. Exact Q32.32 fixed-point Content Entropy & Sliding 64 KiB Head Window Evaluation
    tracing::info!(
        "Calculated content entropy: {} (effective threshold: {})",
        entropy,
        effective_threshold
    );

    let eval_slice: &[u8] = if let Some(ref payload) = extracted_payload {
        payload.as_ref()
    } else if buffer.len() < 768 {
        buffer.as_slice()
    } else {
        &buffer.as_slice()[non_container_skip..]
    };
    let entropy = calculate_entropy_slice(eval_slice);
    let _ = entropy;
    let tau_cap = entropy::f64_threshold_to_q32(entropy_threshold);
    let eval_counts = entropy::counts_from_slice(eval_slice);
    if !entropy::spec_entropy_passes_q32_with_tau(
        &eval_counts,
        eval_len,
        tau_cap,
    ) {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    if !containers::pdf::starts_with_pdf_magic(buffer.as_slice()) {
        if eval_slice.len() >= CIPHERTEXT_WINDOW_BYTES {
            let jitter_key = blake3::derive_key(
                "s3nomi-inspection-jitter-v1",
                &eval_slice[..eval_slice.len().min(64)],
            );
            let mut idx = 0u64;
            let mut off = 0usize;
            while off + CIPHERTEXT_WINDOW_BYTES <= eval_slice.len() {
                let w = &eval_slice[off..off + CIPHERTEXT_WINDOW_BYTES];
                let w_counts = entropy::counts_from_slice(w);
                if let Err(v) = evaluate_64k_ciphertext_window(
                    w,
                    &w_counts,
                    idx,
                    &jitter_key,
                    &[],
                ) && entropy_threshold >= 7.89
                {
                    return match v {
                        BlockViolation::UnencryptedPlaintext(fmt) => {
                            PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                        }
                        BlockViolation::LowEntropy => {
                            PayloadSecurityStatus::LowEntropyUnencrypted
                        }
                    };
                }
                off += CIPHERTEXT_WINDOW_BYTES;
                idx += 1;
            }
            if !eval_slice.len().is_multiple_of(CIPHERTEXT_WINDOW_BYTES) {
                let tail_w =
                    &eval_slice[eval_slice.len() - CIPHERTEXT_WINDOW_BYTES..];
                let tail_counts = entropy::counts_from_slice(tail_w);
                if let Err(v) = evaluate_64k_ciphertext_window(
                    tail_w,
                    &tail_counts,
                    (eval_slice.len() as u64) ^ 0x454F_4636,
                    &jitter_key,
                    &[],
                ) && entropy_threshold >= 7.89
                {
                    return match v {
                        BlockViolation::UnencryptedPlaintext(fmt) => {
                            PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                        }
                        BlockViolation::LowEntropy => {
                            PayloadSecurityStatus::LowEntropyUnencrypted
                        }
                    };
                }
            }
        } else if entropy_threshold >= 7.89 {
            if let Some(fmt) =
                signatures::scan_interior_unaligned_magics(eval_slice, &[])
            {
                return PayloadSecurityStatus::UnencryptedPlaintext(fmt);
            }
            if eval_slice.len() >= 96
                && (entropy::has_long_ascii_prose_run(eval_slice, 96)
                    || entropy::has_utf8_prose_span(eval_slice, 96)
                    || entropy::has_utf16_ascii_prose_run(eval_slice, 24)
                    || has_zero_byte_run(eval_slice, 32)
                    || has_identical_byte_run(eval_slice, 48))
            {
                return PayloadSecurityStatus::LowEntropyUnencrypted;
            }
        }
    }

    PayloadSecurityStatus::EncryptedBlob
}

/// Evaluates a full streamed object (`head` + `tail_scanner`), resolving `> 256 KiB` non-linearized
/// encrypted PDFs whose `trailer` / `/XRef` `/Encrypt` dictionaries reside in the `64 KiB` EOF tail ring buffer.
pub(crate) fn check_streamed_payload_security_status(
    head: &InspectionBuffer,
    tail_scanner: &TailEntropyScanner,
    entropy_threshold: f64,
) -> (PayloadSecurityStatus, bool) {
    if let Some(violation) = tail_scanner.streaming_violation() {
        return (violation, false);
    }
    if let StreamTrackState::Luks(ref luks) = tail_scanner.stream_track {
        if luks.is_valid_eof() {
            return (PayloadSecurityStatus::EncryptedBlob, true);
        }
        return (PayloadSecurityStatus::LowEntropyUnencrypted, false);
    }
    let status = check_payload_security_status(head, entropy_threshold);
    if status == PayloadSecurityStatus::UnencryptedPlaintext("PDF Document")
        && tail_scanner.total_bytes() > HEAD_INSPECTION_BYTES as u64
        && tail_scanner.meets_binary_container_tail_entropy()
    {
        let tail = tail_scanner.tail_bytes();
        if containers::pdf::verify_large_encrypted_pdf_head_and_tail(
            head.as_slice(),
            &tail,
            tail_scanner.total_bytes(),
            entropy_threshold,
        ) {
            return (PayloadSecurityStatus::EncryptedBlob, true);
        }
    }
    if status == PayloadSecurityStatus::EncryptedBlob
        && let StreamTrackState::Pdf(ref pdf) = tail_scanner.stream_track
        && let Some(fmt) = pdf.eof_unencrypted_format()
    {
        return (PayloadSecurityStatus::UnencryptedPlaintext(fmt), false);
    }
    if status == PayloadSecurityStatus::EncryptedBlob
        && let StreamTrackState::RawOrEnvelope { ref verifier } =
            tail_scanner.stream_track
        && (verifier.total_bytes() >= CIPHERTEXT_WINDOW_BYTES as u64
            || (verifier.total_bytes() >= 16
                && extract_encrypted_container_payload(head.as_slice())
                    .is_none()))
        && let Err(BlockViolation::UnencryptedPlaintext(fmt)) =
            verifier.evaluate_eof(false, 16)
    {
        return (PayloadSecurityStatus::UnencryptedPlaintext(fmt), false);
    }
    let tail_encrypted = tail_scanner.is_tail_encrypted(head);
    (status, tail_encrypted)
}

/// Sub-classification of a PDF `Part 1` head in a multi-part upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PdfPart1Subkind {
    NonLinearized,
    EncryptedWithHeadTrailer,
    LinearizedEncrypted,
}

/// Format classification of `Part 1` in a multi-part upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part1ContainerKind {
    Pdf(PdfPart1Subkind),
    AsciiArmor,
    EncryptedArchive,
    Ole2,
}

/// Classifies `Part 1`'s leading bytes as `Part1ContainerKind::Pdf(..)`, `AsciiArmor`, `EncryptedArchive`, `Ole2`, or `None`.
/// Returns `true` if a `64 B` Part-1 header prefix starts with a structured container magic
/// (`%PDF-`, `7z`, `RAR4/5`, `PKZIP`, or `OLE2 CFB`) requiring a `HEAD_INSPECTION_BYTES` (`256 KiB`)
/// read to classify accurately.
pub(crate) fn part1_prefix_requires_full_head_peek(head: &[u8]) -> bool {
    containers::pdf::starts_with_pdf_magic(head)
        || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || head.starts_with(b"Rar!\x1A\x07\x00")
        || head.starts_with(b"Rar!\x1A\x07\x01\x00")
        || head.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || head.starts_with(&[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04])
        || head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

pub(crate) fn classify_multipart_part1_kind(
    head: &[u8],
) -> Option<Part1ContainerKind> {
    if containers::pdf::starts_with_pdf_magic(head) {
        Some(Part1ContainerKind::Pdf(
            containers::pdf::classify_pdf_part1_head(head),
        ))
    } else if containers::envelopes::starts_with_ascii_armor_banner(head) {
        Some(Part1ContainerKind::AsciiArmor)
    } else if (head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || head.starts_with(b"Rar!\x1A\x07\x00")
        || head.starts_with(b"Rar!\x1A\x07\x01\x00")
        || head.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || head.starts_with(&[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04]))
        && containers::inspect_container(head).is_encrypted()
    {
        Some(Part1ContainerKind::EncryptedArchive)
    } else if head
        .starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        && containers::office_cms::is_encrypted_ole2(head)
    {
        Some(Part1ContainerKind::Ole2)
    } else {
        None
    }
}

/// Multipart container context governing per-part provisional rules across `UploadPart`,
/// `UploadPartCopy`, and `CompleteMultipartUpload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MultipartPartContext<'a> {
    /// `UploadPart` / `UploadPartCopy`: `known_part1` is `Some(kind_opt)` when Part 1 already exists on disk.
    UploadPart {
        part_number: i32,
        known_part1: Option<Option<Part1ContainerKind>>,
        prev_pdf_tail: Option<&'a [u8]>,
    },
    /// `CompleteMultipartUpload` per-part verification with exact knowledge of Part 1 and part finality.
    Assembling {
        part1_kind: Option<Part1ContainerKind>,
        prev_pdf_tail: Option<&'a [u8]>,
        is_first_part: bool,
        is_last_part: bool,
        is_multi_part: bool,
        exact_armor_quad_len: Option<u8>,
    },
}

fn is_archive_own_format_label(fmt: &str) -> bool {
    matches!(
        fmt,
        "application/zip"
            | "Unencrypted Zip Archive"
            | "ZIP Archive"
            | "Bare 7z Archive"
            | "7z Archive"
            | "application/x-7z-compressed"
            | "Unencrypted RAR Archive"
            | "RAR Archive"
            | "application/vnd.rar"
            | "application/x-rar-compressed"
    )
}

/// Evaluates a single multipart upload part (`UploadPart`, `UploadPartCopy`, or per-part check in
/// `CompleteMultipartUpload`), gating provisional PDF-tail and ASCII-armor continuation exemptions
/// strictly on matching Part-1 format and part position while `CompleteMultipartUpload` re-verifies
/// the assembled stream end-to-end.
pub(crate) fn check_multipart_part_security_status(
    head: &InspectionBuffer,
    tail_scanner: &TailEntropyScanner,
    ctx: MultipartPartContext<'_>,
    entropy_threshold: f64,
) -> (PayloadSecurityStatus, bool) {
    let (status, tail_encrypted) = check_streamed_payload_security_status(
        head,
        tail_scanner,
        entropy_threshold,
    );

    match ctx {
        MultipartPartContext::Assembling {
            is_multi_part: false,
            ..
        } => (status, tail_encrypted),
        MultipartPartContext::Assembling {
            part1_kind: None, ..
        } => (status, tail_encrypted),
        MultipartPartContext::Assembling {
            part1_kind: Some(Part1ContainerKind::Pdf(subkind)),
            prev_pdf_tail,
            is_first_part,
            is_last_part,
            is_multi_part: true,
            ..
        } => {
            if is_first_part {
                if status == PayloadSecurityStatus::EncryptedBlob
                    && tail_encrypted
                {
                    return (status, true);
                }
                if tail_scanner.total_bytes() >= HEAD_INSPECTION_BYTES as u64
                    && matches!(
                        status,
                        PayloadSecurityStatus::UnencryptedPlaintext(
                            "PDF Document"
                        ) | PayloadSecurityStatus::EncryptedBlob
                    )
                    && tail_scanner.meets_binary_container_tail_entropy()
                    && !containers::pdf::verify_pdf_tail_eof_clean(
                        &tail_scanner.tail_bytes(),
                    )
                    && containers::pdf::verify_pdf_head_stream_dominance(
                        head.as_slice(),
                        entropy_threshold,
                    )
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                return (PayloadSecurityStatus::LowEntropyUnencrypted, false);
            }
            if !is_last_part {
                if tail_scanner.meets_binary_container_tail_entropy()
                    && !containers::pdf::verify_pdf_tail_eof_clean(
                        &tail_scanner.tail_bytes(),
                    )
                    && !matches!(
                        status,
                        PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                            if fmt != "PDF Document"
                    )
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                return (status, tail_encrypted);
            }
            if status == PayloadSecurityStatus::EncryptedBlob && tail_encrypted
            {
                return (status, true);
            }
            let tail = tail_scanner.tail_bytes();
            if containers::pdf::is_valid_pdf_multipart_final_part(
                head.as_slice(),
                &tail,
                tail_scanner.total_bytes(),
                &status,
                tail_scanner.meets_binary_container_tail_entropy(),
                containers::pdf::PdfFinalPartContext {
                    head_kind: Some(subkind),
                    prev_pdf_tail,
                },
            ) {
                return (PayloadSecurityStatus::EncryptedBlob, true);
            }
            (status, tail_encrypted)
        }
        MultipartPartContext::Assembling {
            part1_kind: Some(Part1ContainerKind::AsciiArmor),
            is_first_part,
            is_last_part,
            is_multi_part: true,
            exact_armor_quad_len,
            ..
        } => {
            if is_first_part {
                if tail_scanner.total_bytes() >= HEAD_INSPECTION_BYTES as u64
                    && status == PayloadSecurityStatus::EncryptedBlob
                    && tail_scanner
                        .armor_tracker
                        .is_valid_encrypted_part1_prefix(false)
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                return (PayloadSecurityStatus::LowEntropyUnencrypted, false);
            }
            if tail_scanner
                .armor_tracker
                .is_valid_encrypted_continuation_part(
                    Some(is_last_part),
                    exact_armor_quad_len,
                )
            {
                return (PayloadSecurityStatus::EncryptedBlob, true);
            }
            (PayloadSecurityStatus::LowEntropyUnencrypted, false)
        }
        MultipartPartContext::Assembling {
            part1_kind: Some(Part1ContainerKind::EncryptedArchive),
            is_first_part,
            is_multi_part: true,
            ..
        } => {
            if is_first_part {
                if (status == PayloadSecurityStatus::EncryptedBlob
                    && tail_encrypted)
                    || (status == PayloadSecurityStatus::EncryptedBlob
                        && tail_scanner.is_valid_archive_part1_prefix())
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                return (status, false);
            }
            if !matches!(
                status,
                PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                    if !is_archive_own_format_label(fmt)
            ) && tail_scanner.is_valid_archive_continuation_part()
            {
                return (PayloadSecurityStatus::EncryptedBlob, true);
            }
            (status, tail_encrypted)
        }
        MultipartPartContext::Assembling {
            part1_kind: Some(Part1ContainerKind::Ole2),
            is_first_part,
            is_multi_part: true,
            ..
        } => {
            if is_first_part {
                if status == PayloadSecurityStatus::EncryptedBlob
                    && (tail_encrypted
                        || tail_scanner.is_valid_ole2_part1_prefix())
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                return (status, false);
            }
            if !matches!(status, PayloadSecurityStatus::UnencryptedPlaintext(_))
                && tail_scanner.is_valid_ole2_continuation_part()
            {
                return (PayloadSecurityStatus::EncryptedBlob, true);
            }
            (status, tail_encrypted)
        }
        MultipartPartContext::UploadPart {
            part_number,
            known_part1,
            prev_pdf_tail,
        } => {
            if status == PayloadSecurityStatus::EncryptedBlob && tail_encrypted
            {
                return (status, true);
            }
            if part_number == 1
                && tail_scanner.total_bytes() >= HEAD_INSPECTION_BYTES as u64
            {
                if containers::pdf::starts_with_pdf_magic(head.as_slice())
                    && matches!(
                        status,
                        PayloadSecurityStatus::UnencryptedPlaintext(
                            "PDF Document"
                        ) | PayloadSecurityStatus::EncryptedBlob
                    )
                    && tail_scanner.meets_binary_container_tail_entropy()
                {
                    let tail = tail_scanner.tail_bytes();
                    if !containers::pdf::verify_pdf_tail_eof_clean(&tail)
                        && containers::pdf::verify_pdf_head_stream_dominance(
                            head.as_slice(),
                            entropy_threshold,
                        )
                    {
                        return (PayloadSecurityStatus::EncryptedBlob, true);
                    }
                }
                if status == PayloadSecurityStatus::EncryptedBlob
                    && containers::envelopes::starts_with_ascii_armor_banner(
                        head.as_slice(),
                    )
                    && tail_scanner
                        .armor_tracker
                        .is_valid_encrypted_part1_prefix(false)
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                if status == PayloadSecurityStatus::EncryptedBlob
                    && (tail_scanner.is_valid_archive_part1_prefix()
                        || tail_scanner.is_valid_ole2_part1_prefix())
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
            } else if part_number >= 2 {
                let allow_armor = matches!(
                    known_part1,
                    None | Some(Some(Part1ContainerKind::AsciiArmor))
                );
                let allow_archive = matches!(
                    known_part1,
                    None | Some(Some(Part1ContainerKind::EncryptedArchive))
                );
                let allow_ole2 =
                    matches!(known_part1, Some(Some(Part1ContainerKind::Ole2)));
                let pdf_ctx = match known_part1 {
                    None => Some(containers::pdf::PdfFinalPartContext {
                        head_kind: None,
                        prev_pdf_tail: None,
                    }),
                    Some(Some(Part1ContainerKind::Pdf(subkind))) => {
                        Some(containers::pdf::PdfFinalPartContext {
                            head_kind: Some(subkind),
                            prev_pdf_tail,
                        })
                    }
                    _ => None,
                };
                if allow_armor
                    && tail_scanner
                        .armor_tracker
                        .is_valid_encrypted_continuation_part(None, None)
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                if let Some(ctx) = pdf_ctx {
                    let tail = tail_scanner.tail_bytes();
                    if containers::pdf::is_valid_pdf_multipart_final_part(
                        head.as_slice(),
                        &tail,
                        tail_scanner.total_bytes(),
                        &status,
                        tail_scanner.meets_binary_container_tail_entropy(),
                        ctx,
                    ) {
                        return (PayloadSecurityStatus::EncryptedBlob, true);
                    }
                    if tail_scanner.total_bytes()
                        >= HEAD_INSPECTION_BYTES as u64
                        && tail_scanner.meets_binary_container_tail_entropy()
                        && !containers::pdf::verify_pdf_tail_eof_clean(&tail)
                        && !matches!(
                            status,
                            PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                                if fmt != "PDF Document"
                        )
                    {
                        return (PayloadSecurityStatus::EncryptedBlob, true);
                    }
                }
                if allow_archive
                    && !matches!(
                        status,
                        PayloadSecurityStatus::UnencryptedPlaintext(fmt)
                            if !is_archive_own_format_label(fmt)
                    )
                    && tail_scanner.is_valid_archive_continuation_part()
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
                if allow_ole2
                    && !matches!(
                        status,
                        PayloadSecurityStatus::UnencryptedPlaintext(_)
                    )
                    && tail_scanner.is_valid_ole2_continuation_part()
                {
                    return (PayloadSecurityStatus::EncryptedBlob, true);
                }
            }
            (status, tail_encrypted)
        }
    }
}

/// Builds an O(1) serializable [`crate::db::MultipartPartInspectionSummary`] from an already-computed
/// `InspectionBuffer` and `TailEntropyScanner` without any extra disk reads.
pub(crate) fn summarize_multipart_part(
    head: &InspectionBuffer,
    tail_scanner: &TailEntropyScanner,
) -> crate::db::MultipartPartInspectionSummary {
    let (status, tail_ok) =
        check_streamed_payload_security_status(head, tail_scanner, 7.9);
    let head_slice = head.as_slice();
    let tail_bytes = tail_scanner.tail_bytes();
    let leading_sample =
        head_slice[..head_slice.len().min(TAIL_RING_BYTES)].to_vec();
    let trailing_sample =
        tail_bytes[tail_bytes.len().saturating_sub(TAIL_RING_BYTES)..].to_vec();
    let streaming_err = tail_scanner.streaming_violation();
    let raw_block_err = match &tail_scanner.stream_track {
        StreamTrackState::RawOrEnvelope { verifier }
        | StreamTrackState::OutOfOrderContinuation { verifier, .. } => {
            verifier.violation()
        }
        _ => None,
    };
    let had_block_violation =
        streaming_err.is_some() || raw_block_err.is_some();
    let block_violation_format = match streaming_err {
        Some(PayloadSecurityStatus::UnencryptedPlaintext(fmt)) => {
            Some(fmt.to_string())
        }
        _ => match raw_block_err {
            Some(BlockViolation::UnencryptedPlaintext(fmt)) => {
                Some(fmt.to_string())
            }
            _ => None,
        },
    };
    let streamed_unencrypted_format = match status {
        PayloadSecurityStatus::UnencryptedPlaintext(fmt) => {
            Some(fmt.to_string())
        }
        PayloadSecurityStatus::EncryptedBlob
        | PayloadSecurityStatus::LowEntropyUnencrypted => None,
    };
    let starts_with_pdf_magic =
        containers::pdf::starts_with_pdf_magic(head_slice);
    let pdf_head_stream_dominance_ok = starts_with_pdf_magic
        && containers::pdf::verify_pdf_head_stream_dominance(head_slice, 7.9);
    let pdf_tail_eof_clean =
        containers::pdf::verify_pdf_tail_eof_clean(&tail_bytes);
    let rem_window_counts = if tail_scanner.window_len > 0 {
        tail_scanner
            .window_counts
            .iter()
            .map(|&c| c as u64)
            .collect()
    } else {
        Vec::new()
    };
    let armor_part_summary = tail_scanner.armor_tracker.summarize_armor_part();
    crate::db::MultipartPartInspectionSummary {
        total_bytes: tail_scanner.total_bytes,
        total_counts: tail_scanner.total_counts.to_vec(),
        min_full_window_entropy_micro: (tail_scanner.min_full_window_entropy
            * 1_000_000.0)
            .round()
            .clamp(0.0, 8_000_000.0)
            as u64,
        rem_window_len: tail_scanner.window_len,
        rem_ascii_only: tail_scanner.rem_ascii_only,
        rem_window_counts,
        leading_sample,
        trailing_sample,
        streamed_unencrypted_format,
        streamed_is_encrypted_blob: matches!(
            status,
            PayloadSecurityStatus::EncryptedBlob
        ),
        streamed_tail_ok: tail_ok,
        binary_container_tail_entropy_ok: tail_scanner
            .meets_binary_container_tail_entropy(),
        starts_with_pdf_magic,
        pdf_head_stream_dominance_ok,
        pdf_tail_eof_clean,
        armor_part1_prefix_ok: tail_scanner
            .armor_tracker
            .is_valid_encrypted_part1_prefix(false),
        armor_cont_any_ok: tail_scanner
            .armor_tracker
            .is_valid_encrypted_continuation_part(None, None),
        had_block_violation,
        block_violation_format,
        armor_part_summary,
        pdf_xmp_bytes: match &tail_scanner.stream_track {
            StreamTrackState::Pdf(pdf) => pdf.xmp_bytes_total(),
            StreamTrackState::OutOfOrderContinuation { pdf_cont, .. } => {
                pdf_cont.xmp_bytes_total()
            }
            _ => 0,
        },
        pdf_xref_stream_bytes: match &tail_scanner.stream_track {
            StreamTrackState::Pdf(pdf) => pdf.xref_stream_total(),
            StreamTrackState::OutOfOrderContinuation { pdf_cont, .. } => {
                pdf_cont.xref_stream_total()
            }
            _ => 0,
        },
        pdf_low_entropy_string_bytes: match &tail_scanner.stream_track {
            StreamTrackState::Pdf(pdf) => {
                pdf.outside_low_entropy_string_bytes()
            }
            StreamTrackState::OutOfOrderContinuation { pdf_cont, .. } => {
                pdf_cont.outside_low_entropy_string_bytes()
            }
            _ => 0,
        },
        pdf_started_in_cipher_stream: match &tail_scanner.stream_track {
            StreamTrackState::Pdf(pdf) => pdf.started_in_cipher_stream(),
            StreamTrackState::OutOfOrderContinuation { pdf_cont, .. } => {
                pdf_cont.started_in_cipher_stream()
            }
            _ => false,
        },
        pdf_ended_in_cipher_stream: match &tail_scanner.stream_track {
            StreamTrackState::Pdf(pdf) => pdf.ended_in_cipher_stream(),
            StreamTrackState::OutOfOrderContinuation { pdf_cont, .. } => {
                pdf_cont.ended_in_cipher_stream()
            }
            _ => false,
        },
    }
}

pub(crate) enum SummaryVerificationOutcome {
    Passed,
    RejectedPart {
        part_idx: usize,
        unencrypted_format: Option<String>,
    },
    RejectedAssembled {
        unencrypted_format: Option<String>,
    },
    FallbackRequired,
}

/// Validates the final part of a multi-part PDF upload in O(1) using only its head/tail windows
/// and pre-computed tail-entropy flag.
pub(crate) fn is_valid_pdf_final_part_o1(
    head: &[u8],
    tail: &[u8],
    total_len: u64,
    status: &PayloadSecurityStatus,
    meets_binary_container_tail_entropy: bool,
    subkind: PdfPart1Subkind,
    prev_pdf_tail: Option<&[u8]>,
) -> bool {
    containers::pdf::is_valid_pdf_multipart_final_part(
        head,
        tail,
        total_len,
        status,
        meets_binary_container_tail_entropy,
        containers::pdf::PdfFinalPartContext {
            head_kind: Some(subkind),
            prev_pdf_tail,
        },
    )
}

/// Evaluates per-part, cross-part boundary, and assembled entropy checks from persisted
/// `MultipartPartInspectionSummary` records in O(1) disk I/O (zero full `.part` file reads).
pub(crate) fn verify_multipart_summaries_o1(
    insp: &InspectionBuffer,
    part1_kind: Option<Part1ContainerKind>,
    part_rows: &[crate::db::MultipartPartRecord],
    total_expected_bytes: i64,
    has_cse: bool,
    last_pdf_tail: Option<&[u8]>,
) -> SummaryVerificationOutcome {
    let mut summaries = Vec::with_capacity(part_rows.len());
    for row in part_rows {
        let Some(ref s) = row.inspection_summary else {
            return SummaryVerificationOutcome::FallbackRequired;
        };
        if s.total_bytes != row.size_bytes.max(0) as u64
            || s.total_counts.len() != 256
            || (!s.rem_window_counts.is_empty()
                && s.rem_window_counts.len() != 256)
        {
            return SummaryVerificationOutcome::FallbackRequired;
        }
        summaries.push(s);
    }

    let is_multi_part = summaries.len() > 1;
    if matches!(part1_kind, Some(Part1ContainerKind::AsciiArmor)) {
        // O(1) `ArmorPartSummary` phase-chain & decoded `64 KiB` window pre-filter:
        // rejects phase mismatches, bad decoded `64 KiB` windows, premature footers, or
        // mismatched PGP/age armor envelopes immediately with zero `.part` disk reads.
        let mut cur_phase: u8 = 0;
        let mut expect_pgp: Option<bool> = None;
        for (idx, s) in summaries.iter().enumerate() {
            let is_last = idx + 1 == summaries.len();
            if is_multi_part && is_last && s.total_bytes <= 64 {
                return SummaryVerificationOutcome::FallbackRequired;
            }
            let Some(ref ap) = s.armor_part_summary else {
                if (idx == 0 && s.armor_part1_prefix_ok)
                    || (idx > 0 && s.armor_cont_any_ok)
                {
                    return SummaryVerificationOutcome::FallbackRequired;
                }
                return SummaryVerificationOutcome::RejectedPart {
                    part_idx: idx,
                    unencrypted_format: s.block_violation_format.clone(),
                };
            };
            let trailing_only_tiny_tail = is_multi_part
                && !is_last
                && summaries[idx + 1..].iter().all(|rem| rem.total_bytes <= 64);
            if idx == 0 {
                if !ap.is_part1_banner || !ap.candidate_phase_blocks_ok[0] {
                    return SummaryVerificationOutcome::RejectedPart {
                        part_idx: 0,
                        unencrypted_format: s.block_violation_format.clone(),
                    };
                }
                if is_multi_part && ap.saw_end_footer {
                    if trailing_only_tiny_tail {
                        return SummaryVerificationOutcome::FallbackRequired;
                    }
                    return SummaryVerificationOutcome::RejectedPart {
                        part_idx: 0,
                        unencrypted_format: s.block_violation_format.clone(),
                    };
                }
                expect_pgp = ap.is_pgp;
                cur_phase = ap.exit_quad_len % 4;
            } else {
                if ap.is_part1_banner
                    || ap.pinned_phase.is_some_and(|p| p != cur_phase)
                    || !ap.candidate_phase_blocks_ok
                        [(cur_phase as usize).min(3)]
                    || (ap.is_pgp.is_some()
                        && expect_pgp.is_some()
                        && ap.is_pgp != expect_pgp)
                {
                    return SummaryVerificationOutcome::RejectedPart {
                        part_idx: idx,
                        unencrypted_format: s.block_violation_format.clone(),
                    };
                }
                if !is_last && ap.saw_end_footer {
                    if trailing_only_tiny_tail {
                        return SummaryVerificationOutcome::FallbackRequired;
                    }
                    return SummaryVerificationOutcome::RejectedPart {
                        part_idx: idx,
                        unencrypted_format: s.block_violation_format.clone(),
                    };
                }
                cur_phase = (cur_phase + ap.exit_quad_len) % 4;
            }
        }
        if !is_multi_part
            && summaries[0].streamed_is_encrypted_blob
            && summaries[0].streamed_tail_ok
            && summaries[0]
                .armor_part_summary
                .as_ref()
                .is_some_and(|ap| ap.saw_end_footer)
        {
            return SummaryVerificationOutcome::Passed;
        }
        // Valid phase chains proceed to streaming assembly check for running OpenPGP CRC24 & split lines.
        return SummaryVerificationOutcome::FallbackRequired;
    }

    if matches!(
        part1_kind,
        Some(Part1ContainerKind::EncryptedArchive | Part1ContainerKind::Ole2)
    ) {
        for (idx, s) in summaries.iter().enumerate() {
            if let Some(ref fmt) = s.block_violation_format {
                return SummaryVerificationOutcome::RejectedPart {
                    part_idx: idx,
                    unencrypted_format: Some(fmt.clone()),
                };
            }
            if let Some(ref fmt) = s.streamed_unencrypted_format {
                let allow_archive_tail_label = idx > 0
                    && matches!(
                        part1_kind,
                        Some(Part1ContainerKind::EncryptedArchive)
                    )
                    && is_archive_own_format_label(fmt);
                if !allow_archive_tail_label {
                    return SummaryVerificationOutcome::RejectedPart {
                        part_idx: idx,
                        unencrypted_format: Some(fmt.clone()),
                    };
                }
            }
        }
        if !is_multi_part
            && summaries[0].streamed_is_encrypted_blob
            && summaries[0].streamed_tail_ok
            && summaries[0].leading_sample.len()
                >= (summaries[0].total_bytes.min(TAIL_RING_BYTES as u64)
                    as usize)
            && summaries[0].trailing_sample.len()
                >= (summaries[0].total_bytes.min(TAIL_RING_BYTES as u64)
                    as usize)
        {
            return SummaryVerificationOutcome::Passed;
        }
        // Multi-part encrypted archives (`ZIP`, `7z`, `RAR`) and `OLE2` containers fall back to
        // full end-to-end streaming assembly verification across `Part 1..N`.
        return SummaryVerificationOutcome::FallbackRequired;
    }

    for s in &summaries {
        let expected_sample_len =
            s.total_bytes.min(TAIL_RING_BYTES as u64) as usize;
        if s.leading_sample.len() < expected_sample_len
            || s.trailing_sample.len() < expected_sample_len
        {
            return SummaryVerificationOutcome::FallbackRequired;
        }
    }

    let is_pdf_multipart =
        is_multi_part && matches!(part1_kind, Some(Part1ContainerKind::Pdf(_)));

    for (idx, s) in summaries.iter().enumerate() {
        let is_first_part = idx == 0;
        let is_last_part = idx + 1 == summaries.len();
        if s.total_bytes == 0 {
            if !has_cse && is_first_part {
                return SummaryVerificationOutcome::RejectedPart {
                    part_idx: idx,
                    unencrypted_format: None,
                };
            }
            continue;
        }
        let allow_tiny_part = s.total_bytes < 16
            && ((idx > 0 && is_last_part)
                || (has_cse
                    && (total_expected_bytes < 16
                        || is_first_part
                        || is_last_part)));

        if is_pdf_multipart && is_first_part {
            let ok = !s.had_block_violation
                && ((s.streamed_is_encrypted_blob && s.streamed_tail_ok)
                    || (s.total_bytes >= HEAD_INSPECTION_BYTES as u64
                        && (s.streamed_is_encrypted_blob
                            || s.streamed_unencrypted_format.as_deref()
                                == Some("PDF Document"))
                        && s.binary_container_tail_entropy_ok
                        && !s.pdf_tail_eof_clean
                        && s.pdf_head_stream_dominance_ok));
            if !ok {
                return SummaryVerificationOutcome::RejectedPart {
                    part_idx: idx,
                    unencrypted_format: None,
                };
            }
            continue;
        }

        if is_pdf_multipart && !is_first_part {
            if !s.binary_container_tail_entropy_ok {
                return SummaryVerificationOutcome::RejectedPart {
                    part_idx: idx,
                    unencrypted_format: s
                        .streamed_unencrypted_format
                        .clone()
                        .filter(|f| f != "PDF Document"),
                };
            }
            if !is_last_part {
                if s.pdf_tail_eof_clean {
                    return SummaryVerificationOutcome::RejectedPart {
                        part_idx: idx,
                        unencrypted_format: None,
                    };
                }
                if let Some(ref fmt) = s.streamed_unencrypted_format
                    && fmt != "PDF Document"
                {
                    return SummaryVerificationOutcome::RejectedPart {
                        part_idx: idx,
                        unencrypted_format: Some(fmt.clone()),
                    };
                }
            }
            continue;
        }

        if s.had_block_violation {
            return SummaryVerificationOutcome::RejectedPart {
                part_idx: idx,
                unencrypted_format: s.block_violation_format.clone(),
            };
        }
        if let Some(ref fmt) = s.streamed_unencrypted_format {
            return SummaryVerificationOutcome::RejectedPart {
                part_idx: idx,
                unencrypted_format: Some(fmt.clone()),
            };
        }
        if !s.streamed_is_encrypted_blob {
            if allow_tiny_part {
                continue;
            }
            return SummaryVerificationOutcome::RejectedPart {
                part_idx: idx,
                unencrypted_format: None,
            };
        }
        if !s.streamed_tail_ok {
            return SummaryVerificationOutcome::RejectedPart {
                part_idx: idx,
                unencrypted_format: None,
            };
        }
    }

    // For 1-part uploads, part 0's summary already holds the exact `check_streamed_payload_security_status`
    // result for the entire assembled stream (`insp` == part 0 head, `assembled_tail_scanner` == part 0 tail_scanner).
    if !is_multi_part {
        return SummaryVerificationOutcome::Passed;
    }

    if is_pdf_multipart && summaries.len() > 1 {
        let mut total_pdf_xmp = 0u64;
        let mut total_pdf_xref = 0u64;
        let mut total_pdf_low_ent_str = 0u64;
        for s in &summaries {
            total_pdf_xmp = total_pdf_xmp.saturating_add(s.pdf_xmp_bytes);
            total_pdf_xref =
                total_pdf_xref.saturating_add(s.pdf_xref_stream_bytes);
            total_pdf_low_ent_str = total_pdf_low_ent_str
                .saturating_add(s.pdf_low_entropy_string_bytes);
        }
        if total_pdf_xmp > 8_192 || total_pdf_low_ent_str > 2_048 {
            return SummaryVerificationOutcome::RejectedAssembled {
                unencrypted_format: Some("PDF Document".to_string()),
            };
        }
        if total_pdf_xref > 16_384 {
            return SummaryVerificationOutcome::FallbackRequired;
        }

        for i in 0..summaries.len() - 1 {
            let a = summaries[i].trailing_sample.as_slice();
            let b = summaries[i + 1].leading_sample.as_slice();
            let a_tail = &a[a.len().saturating_sub(512)..];
            let b_head = &b[..b.len().min(512)];
            let mut seam = Vec::with_capacity(a_tail.len() + b_head.len());
            seam.extend_from_slice(a_tail);
            seam.extend_from_slice(b_head);
            if let Some(fmt) =
                signatures::scan_interior_unaligned_magics(&seam, &[])
                && fmt != "PDF Document"
            {
                return SummaryVerificationOutcome::RejectedPart {
                    part_idx: i + 1,
                    unencrypted_format: Some(fmt.to_string()),
                };
            }
            if summaries[i].pdf_ended_in_cipher_stream
                && summaries[i + 1].pdf_started_in_cipher_stream
            {
                let mut a_cipher = a;
                for kw in [b"stream\r\n".as_slice(), b"stream\n".as_slice()] {
                    if let Some(pos) =
                        a_cipher.windows(kw.len()).rposition(|w| w == kw)
                    {
                        a_cipher = &a_cipher[pos + kw.len()..];
                        break;
                    }
                }
                let mut b_cipher = b;
                if let Some(pos) = b_cipher
                    .windows(b"endstream".len())
                    .position(|w| w == b"endstream")
                {
                    let mut trim_end = pos;
                    if trim_end > 0 && b_cipher[trim_end - 1] == b'\n' {
                        trim_end -= 1;
                    }
                    if trim_end > 0 && b_cipher[trim_end - 1] == b'\r' {
                        trim_end -= 1;
                    }
                    b_cipher = &b_cipher[..trim_end];
                }
                if !a_cipher.is_empty() && !b_cipher.is_empty() {
                    let mut boundary =
                        Vec::with_capacity(a_cipher.len() + b_cipher.len());
                    boundary.extend_from_slice(a_cipher);
                    boundary.extend_from_slice(b_cipher);
                    if boundary.len() >= CIPHERTEXT_WINDOW_BYTES {
                        let join = a_cipher.len();
                        let jitter_key = blake3::derive_key(
                            "s3nomi-inspection-jitter-v1",
                            &boundary[..boundary.len().min(64)],
                        );
                        let max_start =
                            boundary.len() - CIPHERTEXT_WINDOW_BYTES;
                        let min_span =
                            join.saturating_sub(CIPHERTEXT_WINDOW_BYTES);
                        let centered = join
                            .saturating_sub(CIPHERTEXT_WINDOW_BYTES / 2)
                            .min(max_start);
                        let mut candidate_starts = Vec::with_capacity(3);
                        candidate_starts.push(min_span);
                        if centered != min_span && centered != max_start {
                            candidate_starts.push(centered);
                        }
                        if max_start != min_span {
                            candidate_starts.push(max_start);
                        }
                        for (w_idx, start) in
                            candidate_starts.into_iter().enumerate()
                        {
                            let w = &boundary
                                [start..start + CIPHERTEXT_WINDOW_BYTES];
                            let w_counts = entropy::counts_from_slice(w);
                            if let Err(v) = evaluate_64k_ciphertext_window(
                                w,
                                &w_counts,
                                ((i as u64) << 16) | (w_idx as u64),
                                &jitter_key,
                                &[],
                            ) {
                                return SummaryVerificationOutcome::RejectedPart {
                                    part_idx: i + 1,
                                    unencrypted_format: match v {
                                        BlockViolation::UnencryptedPlaintext(
                                            fmt,
                                        ) => Some(fmt.to_string()),
                                        BlockViolation::LowEntropy => None,
                                    },
                                };
                            }
                        }
                    } else if boundary.len() >= 64 {
                        let b_counts = entropy::counts_from_slice(&boundary);
                        if entropy::has_long_ascii_prose_run(&boundary, 64)
                            || entropy::has_utf8_prose_span(&boundary, 64)
                            || has_zero_byte_run(&boundary, 32)
                            || has_identical_byte_run(&boundary, 48)
                            || !entropy::spec_entropy_passes_q32(
                                &b_counts,
                                boundary.len(),
                            )
                        {
                            return SummaryVerificationOutcome::RejectedPart {
                                part_idx: i + 1,
                                unencrypted_format: None,
                            };
                        }
                    }
                }
            }
        }
    }

    // Cross-part 64 KiB boundary stitch inspection (prev_part.tail + next_part.head, up to 128 KiB joined)
    if part1_kind.is_none() && summaries.len() > 1 {
        let insp_slice = insp.as_slice();
        let insp_is_container =
            extract_encrypted_container_payload(insp_slice).is_some();
        let part1_verified_hdr_end =
            containers::envelopes::find_age_ciphertext_start(insp_slice)
                .or_else(|| {
                    containers::envelopes::find_openpgp_ciphertext_start(
                        insp_slice,
                    )
                })
                .or_else(|| find_kdbx_ciphertext_start(insp_slice))
                .or_else(|| find_saltpack_ciphertext_start(insp_slice))
                .or_else(|| {
                    containers::office_cms::find_cms_streaming_ciphertext_start(
                        insp_slice,
                    )
                })
                .or_else(|| {
                    if insp_slice.starts_with(b"Salted__")
                        || insp_slice.starts_with(b"RCLONE\x00\x00")
                    {
                        Some(8usize)
                    } else if insp_slice.starts_with(b"LUKS\xBA\xBE\x00\x01")
                        && has_valid_luks_encrypted_header(insp_slice)
                    {
                        Some(592usize)
                    } else if insp_slice.starts_with(b"LUKS\xBA\xBE\x00\x02")
                        && has_valid_luks_encrypted_header(insp_slice)
                    {
                        Some(512usize)
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
        for i in 0..summaries.len() - 1 {
            let mut a = summaries[i].trailing_sample.as_slice();
            let b = summaries[i + 1].leading_sample.as_slice();
            // Strip any verified Part 1 binary envelope header bytes overlapping `a` (`p1_tail_start..p1_len`),
            // including when `64 KiB < Part 1 < 64 KiB + 16 KiB` (e.g. a 70 KiB Part 1 with a 12.5 KiB `mlkem768x25519` age header).
            if i == 0 && part1_verified_hdr_end > 0 {
                let p1_len =
                    summaries[0].total_bytes.min(usize::MAX as u64) as usize;
                let p1_tail_start = p1_len.saturating_sub(a.len());
                if part1_verified_hdr_end > p1_tail_start {
                    let strip =
                        (part1_verified_hdr_end - p1_tail_start).min(a.len());
                    a = &a[strip..];
                }
            }
            let mut boundary = Vec::with_capacity(a.len() + b.len());
            boundary.extend_from_slice(a);
            boundary.extend_from_slice(b);
            if boundary.len() >= 10 {
                if boundary.len() < CIPHERTEXT_WINDOW_BYTES {
                    let mut b_buf = InspectionBuffer::new();
                    b_buf.push_chunk(&boundary);
                    let ent = calculate_entropy_slice(&boundary);
                    let thr = effective_entropy_threshold(boundary.len(), 7.9);
                    if let Some(fmt) =
                        detect_unencrypted_format(&b_buf, ent, thr)
                    {
                        return SummaryVerificationOutcome::RejectedPart {
                            part_idx: i + 1,
                            unencrypted_format: Some(fmt.to_string()),
                        };
                    }
                    let part1_prefix_overlaps_boundary = i == 0
                        && summaries[0].total_bytes < 16_500
                        && (has_recognized_binary_encrypted_prefix(
                            insp.as_slice(),
                        ) || insp_is_container);
                    if !insp_is_container
                        && !part1_prefix_overlaps_boundary
                        && !entropy::slice_entropy_passes_q32(&boundary)
                    {
                        return SummaryVerificationOutcome::RejectedPart {
                            part_idx: i + 1,
                            unencrypted_format: None,
                        };
                    }
                    if boundary.len() >= 256
                        && !insp_is_container
                        && !part1_prefix_overlaps_boundary
                        && !entropy::is_plausible_encrypted_substream(&boundary)
                    {
                        return SummaryVerificationOutcome::RejectedPart {
                            part_idx: i + 1,
                            unencrypted_format: None,
                        };
                    }
                } else {
                    let join = a.len();
                    let jitter_key = blake3::derive_key(
                        "s3nomi-inspection-jitter-v1",
                        &boundary[..boundary.len().min(64)],
                    );
                    let max_start = boundary.len() - CIPHERTEXT_WINDOW_BYTES;
                    let min_span = join.saturating_sub(CIPHERTEXT_WINDOW_BYTES);
                    let centered = join
                        .saturating_sub(CIPHERTEXT_WINDOW_BYTES / 2)
                        .min(max_start);
                    let mut candidate_starts = Vec::with_capacity(4);
                    candidate_starts.push(min_span);
                    if centered != min_span && centered != max_start {
                        candidate_starts.push(centered);
                    }
                    if max_start != min_span {
                        candidate_starts.push(max_start);
                    }
                    for (w_idx, start) in
                        candidate_starts.into_iter().enumerate()
                    {
                        let w =
                            &boundary[start..start + CIPHERTEXT_WINDOW_BYTES];
                        let w_counts = entropy::counts_from_slice(w);
                        if let Err(v) = evaluate_64k_ciphertext_window(
                            w,
                            &w_counts,
                            ((i as u64) << 16) | (w_idx as u64),
                            &jitter_key,
                            &[],
                        ) {
                            return SummaryVerificationOutcome::RejectedPart {
                                part_idx: i + 1,
                                unencrypted_format: match v {
                                    BlockViolation::UnencryptedPlaintext(
                                        fmt,
                                    ) => Some(fmt.to_string()),
                                    BlockViolation::LowEntropy => None,
                                },
                            };
                        }
                    }
                }
            }
        }
    }

    let head_status = check_payload_security_status(insp, 7.9);
    let total_u64 = total_expected_bytes.max(0) as u64;
    if is_pdf_multipart {
        if let Some(tail) = last_pdf_tail {
            if !containers::pdf::verify_large_encrypted_pdf_head_and_tail(
                insp.as_slice(),
                tail,
                total_u64,
                7.5,
            ) {
                return SummaryVerificationOutcome::RejectedAssembled {
                    unencrypted_format: None,
                };
            }
        } else {
            return SummaryVerificationOutcome::FallbackRequired;
        }
    } else {
        match head_status {
            PayloadSecurityStatus::UnencryptedPlaintext(fmt) => {
                return SummaryVerificationOutcome::RejectedAssembled {
                    unencrypted_format: Some(fmt.to_string()),
                };
            }
            PayloadSecurityStatus::LowEntropyUnencrypted
                if !(has_cse && total_expected_bytes < 16) =>
            {
                return SummaryVerificationOutcome::RejectedAssembled {
                    unencrypted_format: None,
                };
            }
            _ => {}
        }
    }

    if total_u64 > HEAD_INSPECTION_BYTES as u64 {
        let mut assembled_counts = [0u64; 256];
        let mut min_full_window_entropy = 8.0f64;
        for s in &summaries {
            for (dst, src) in
                assembled_counts.iter_mut().zip(s.total_counts.iter())
            {
                *dst = dst.saturating_add(*src);
            }
            let part_min =
                (s.min_full_window_entropy_micro as f64) / 1_000_000.0;
            if part_min < min_full_window_entropy {
                min_full_window_entropy = part_min;
            }
        }
        let whole_entropy =
            entropy::entropy_from_u64_counts(&assembled_counts, total_u64);
        let is_container = is_pdf_multipart
            || extract_encrypted_container_payload(insp.as_slice()).is_some();
        let strict_stream = !is_container
            || containers::envelopes::is_binary_age_or_openpgp_container(
                insp.as_slice(),
            );
        if strict_stream {
            if whole_entropy < 7.8 || min_full_window_entropy < 7.5 {
                return SummaryVerificationOutcome::RejectedAssembled {
                    unencrypted_format: None,
                };
            }
            for s in &summaries {
                if s.total_bytes <= HEAD_INSPECTION_BYTES as u64 {
                    continue;
                }
                let rem_ent = if s.rem_window_len > 0 {
                    if s.rem_window_counts.len() != 256 {
                        None
                    } else {
                        let mut rem_arr = [0u64; 256];
                        rem_arr.copy_from_slice(&s.rem_window_counts);
                        Some(entropy::entropy_from_u64_counts(
                            &rem_arr,
                            s.rem_window_len as u64,
                        ))
                    }
                } else {
                    None
                };
                if !is_valid_strict_stream_tail_sample(
                    &s.trailing_sample,
                    s.rem_window_len,
                    s.rem_ascii_only,
                    rem_ent,
                ) {
                    return SummaryVerificationOutcome::RejectedAssembled {
                        unencrypted_format: None,
                    };
                }
            }

            // Reconstruct the assembled <= 64 KiB EOF tail across trailing part summaries in O(1)
            // so prose/padding split across a tiny final part or EOF boundary is caught cleanly at 7.9 + magic scan.
            let mut rev_chunks: Vec<&[u8]> = Vec::new();
            let mut collected = 0usize;
            for s in summaries.iter().rev() {
                if s.trailing_sample.is_empty() {
                    continue;
                }
                let need = TAIL_RING_BYTES - collected;
                let take = s.trailing_sample.len().min(need);
                rev_chunks
                    .push(&s.trailing_sample[s.trailing_sample.len() - take..]);
                collected += take;
                if collected == TAIL_RING_BYTES
                    || (s.total_bytes as usize) > s.trailing_sample.len()
                {
                    break;
                }
            }
            let mut assembled_eof_tail = Vec::with_capacity(collected);
            for chunk in rev_chunks.into_iter().rev() {
                assembled_eof_tail.extend_from_slice(chunk);
            }
            if assembled_eof_tail.len() == TAIL_RING_BYTES
                && !total_u64.is_multiple_of(CIPHERTEXT_WINDOW_BYTES as u64)
            {
                let eof_counts =
                    entropy::counts_from_slice(&assembled_eof_tail);
                let eof_key = blake3::derive_key(
                    "s3nomi-inspection-jitter-v1",
                    &assembled_eof_tail[..64],
                );
                if let Err(v) = evaluate_64k_ciphertext_window(
                    &assembled_eof_tail,
                    &eof_counts,
                    total_u64 ^ 0x454F_4636,
                    &eof_key,
                    &[],
                ) {
                    return SummaryVerificationOutcome::RejectedAssembled {
                        unencrypted_format: match v {
                            BlockViolation::UnencryptedPlaintext(fmt) => {
                                Some(fmt.to_string())
                            }
                            BlockViolation::LowEntropy => None,
                        },
                    };
                }
            }
            let assembled_rem_len =
                (total_u64 % (CIPHERTEXT_WINDOW_BYTES as u64)) as usize;
            let (eof_win_len, eof_ascii_only, eof_rem_ent) =
                if assembled_rem_len > 0
                    && assembled_rem_len <= assembled_eof_tail.len()
                {
                    let rem_slice = &assembled_eof_tail
                        [assembled_eof_tail.len() - assembled_rem_len..];
                    let ascii_only = rem_slice.iter().all(|&b| {
                        b.is_ascii_graphic() || b.is_ascii_whitespace()
                    });
                    (
                        assembled_rem_len,
                        ascii_only,
                        Some(calculate_entropy_slice(rem_slice)),
                    )
                } else if let Some(last) = summaries.last()
                    && last.total_bytes > HEAD_INSPECTION_BYTES as u64
                {
                    let rem_ent = if last.rem_window_len > 0 {
                        if last.rem_window_counts.len() != 256 {
                            None
                        } else {
                            let mut rem_arr = [0u64; 256];
                            rem_arr.copy_from_slice(&last.rem_window_counts);
                            Some(entropy::entropy_from_u64_counts(
                                &rem_arr,
                                last.rem_window_len as u64,
                            ))
                        }
                    } else {
                        None
                    };
                    (last.rem_window_len, last.rem_ascii_only, rem_ent)
                } else {
                    (0, false, None)
                };
            if !is_valid_strict_stream_tail_sample(
                &assembled_eof_tail,
                eof_win_len,
                eof_ascii_only,
                eof_rem_ent,
            ) {
                return SummaryVerificationOutcome::RejectedAssembled {
                    unencrypted_format: None,
                };
            }
        } else if whole_entropy < 7.5 || min_full_window_entropy < 6.5 {
            return SummaryVerificationOutcome::RejectedAssembled {
                unencrypted_format: None,
            };
        }
    }

    SummaryVerificationOutcome::Passed
}
