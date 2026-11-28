//! Payload security inspection, magic-byte format detection, and Shannon entropy evaluation.

mod containers;
mod entropy;
mod signatures;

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

/// Number of trailing bytes retained in `TailEntropyScanner`'s rolling ring buffer (`64 KiB`)
/// to inspect EOF container structures (`trailer` / `/XRef` `/Encrypt` on `> 256 KiB` PDFs and ASCII-armor footers).
pub const TAIL_RING_BYTES: usize = 65_536;

/// Streaming O(1)-memory entropy scanner and `64 KiB` rolling tail ring buffer for payload bytes beyond
/// `HEAD_INSPECTION_BYTES` (`256 KiB`), preventing post-window plaintext stuffing while supporting
/// non-linearized `> 256 KiB` encrypted PDFs and ASCII-armored `age` / `PGP` streams.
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
        }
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

    /// Feeds the next sequential byte chunk of the payload stream into the scanner.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.push_tail_ring(chunk);
        self.armor_tracker.push_chunk(chunk);
        for &b in chunk {
            self.total_counts[b as usize] += 1;
        }
        let start_offset = self.total_bytes;
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        let tail_slice = if start_offset < HEAD_INSPECTION_BYTES as u64 {
            let skip = (HEAD_INSPECTION_BYTES as u64 - start_offset) as usize;
            if skip >= chunk.len() {
                return;
            }
            &chunk[skip..]
        } else {
            chunk
        };

        let mut rest = tail_slice;
        while !rest.is_empty() {
            let space = HEAD_INSPECTION_BYTES - self.window_len;
            let take = rest.len().min(space);
            let sub = &rest[..take];
            for &b in sub {
                self.window_counts[b as usize] += 1;
                if self.rem_ascii_only
                    && !(b.is_ascii_graphic() || b.is_ascii_whitespace())
                {
                    self.rem_ascii_only = false;
                }
            }
            self.window_len += take;
            rest = &rest[take..];

            if self.window_len == HEAD_INSPECTION_BYTES {
                let ent = entropy::entropy_from_u32_counts(
                    &self.window_counts,
                    self.window_len,
                );
                if ent < self.min_full_window_entropy {
                    self.min_full_window_entropy = ent;
                }
                self.window_counts = [0u32; 256];
                self.window_len = 0;
                self.rem_ascii_only = true;
            }
        }
    }

    /// Returns the active Base64 quartet phase (`0..=3`) at the current stream boundary if tracking ASCII armor.
    pub(crate) fn current_armor_quad_len(&self) -> Option<u8> {
        self.armor_tracker.current_active_quad_len()
    }

    /// Returns `true` if whole-stream and 256 KiB-window entropies meet binary container ciphertext bounds.
    pub(in crate::gateway::inspection) fn meets_binary_container_tail_entropy(
        &self,
    ) -> bool {
        if self.total_bytes <= HEAD_INSPECTION_BYTES as u64 {
            return true;
        }
        let whole_entropy = entropy::entropy_from_u64_counts(
            &self.total_counts,
            self.total_bytes,
        );
        whole_entropy >= 7.5 && self.min_full_window_entropy >= 6.5
    }

    /// Returns `true` if whole-stream, 256 KiB-window, and partial-final-window entropies meet raw stream ciphertext bounds.
    fn meets_strict_stream_tail_entropy(&self, whole_entropy: f64) -> bool {
        if whole_entropy < 7.8 || self.min_full_window_entropy < 7.5 {
            return false;
        }
        if self.window_len >= 4_096 {
            let rem_ent = entropy::entropy_from_u32_counts(
                &self.window_counts,
                self.window_len,
            );
            if rem_ent < 7.0 {
                return false;
            }
        } else if self.window_len >= 256 && self.rem_ascii_only {
            return false;
        }
        true
    }

    /// Returns `true` if the bytes beyond `HEAD_INSPECTION_BYTES` remain consistent with an encrypted payload.
    pub fn is_tail_encrypted(&self, head: &InspectionBuffer) -> bool {
        if self.total_bytes <= HEAD_INSPECTION_BYTES as u64 {
            return true;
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
                return whole_entropy >= 7.5
                    && self.min_full_window_entropy >= 6.5;
            }
            if containers::envelopes::is_binary_age_or_openpgp_container(
                head_slice,
            ) {
                return self.meets_strict_stream_tail_entropy(whole_entropy);
            }
            whole_entropy >= 7.5 && self.min_full_window_entropy >= 6.5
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

/// Guards the 512-byte non-container header skip (`buffer.len() >= 768`) against plaintext smuggling
/// by rejecting payloads whose skipped 512-byte prefix is UTF-8/ASCII text or low-entropy on `< 2 KiB` buffers.
fn has_unencrypted_skipped_header_prefix(buffer: &InspectionBuffer) -> bool {
    let Some(prefix) = buffer.as_slice().get(..512) else {
        return false;
    };
    let prefix_is_plaintext_text = !prefix.starts_with(b"Salted__")
        && !entropy::has_whatwg_binary_bytes(prefix)
        && std::str::from_utf8(prefix).is_ok();
    let prefix_dominates_small_buf =
        buffer.len() < 2_048 && calculate_entropy_slice(prefix) < 5.0;
    prefix_is_plaintext_text || prefix_dominates_small_buf
}

/// Evaluates an `InspectionBuffer` using magic-byte detection and Shannon entropy to classify payload encryption status.
pub fn check_payload_security_status(
    buffer: &InspectionBuffer,
    entropy_threshold: f64,
) -> PayloadSecurityStatus {
    if buffer.len() < 10 {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    let extracted_payload =
        extract_encrypted_container_payload(buffer.as_slice());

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
        buffer.len() - 512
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
    if extracted_payload.is_none()
        && buffer.len() >= 768
        && has_unencrypted_skipped_header_prefix(buffer)
    {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    // 2. Content Entropy Evaluation
    tracing::info!(
        "Calculated content entropy: {} (effective threshold: {})",
        entropy,
        effective_threshold
    );

    if entropy >= effective_threshold {
        PayloadSecurityStatus::EncryptedBlob
    } else {
        PayloadSecurityStatus::LowEntropyUnencrypted
    }
}

/// Evaluates a full streamed object (`head` + `tail_scanner`), resolving `> 256 KiB` non-linearized
/// encrypted PDFs whose `trailer` / `/XRef` `/Encrypt` dictionaries reside in the `64 KiB` EOF tail ring buffer.
pub(crate) fn check_streamed_payload_security_status(
    head: &InspectionBuffer,
    tail_scanner: &TailEntropyScanner,
    entropy_threshold: f64,
) -> (PayloadSecurityStatus, bool) {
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
}

/// Classifies `Part 1`'s leading bytes as `Part1ContainerKind::Pdf(..)`, `AsciiArmor`, or `None`.
pub(crate) fn classify_multipart_part1_kind(
    head: &[u8],
) -> Option<Part1ContainerKind> {
    if containers::pdf::starts_with_pdf_magic(head) {
        Some(Part1ContainerKind::Pdf(
            containers::pdf::classify_pdf_part1_head(head),
        ))
    } else if containers::envelopes::starts_with_ascii_armor_banner(head) {
        Some(Part1ContainerKind::AsciiArmor)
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
            } else if part_number >= 2 {
                let allow_armor = matches!(
                    known_part1,
                    None | Some(Some(Part1ContainerKind::AsciiArmor))
                );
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
                }
            }
            (status, tail_encrypted)
        }
    }
}
