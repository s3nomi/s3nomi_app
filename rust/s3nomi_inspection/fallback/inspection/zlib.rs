//! Pure-Rust bounded RFC 1950 (zlib) + RFC 1951 (DEFLATE) + Adler-32 validator for zero-knowledge CSE inspection.

use super::entropy::{
    has_long_ascii_prose_run, has_utf8_prose_span,
    is_plausible_encrypted_substream,
};
use super::{calculate_entropy_slice, effective_entropy_threshold};

/// Maximum uncompressed bytes produced during bounded trial inflation (`32 KiB`).
const MAX_INFLATE_OUT_BYTES: usize = 32_768;

/// Maximum compressed input bytes inspected during bounded trial inflation (`64 KiB`).
const MAX_INFLATE_IN_BYTES: usize = 65_536;

/// Maximum DEFLATE blocks decoded per stream before halting trial inflation.
const MAX_DEFLATE_BLOCKS: usize = 64;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Computes the IEEE 802.3 CRC-32 checksum used by RFC 1952 GZIP headers (`FHCRC` low 16 bits) and trailers.
pub(in crate::gateway::inspection) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
    67, 83, 99, 115, 131, 163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5,
    5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513,
    769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10,
    11, 11, 12, 12, 13, 13,
];

const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Returns `true` if `slice` starts with a valid 2-byte RFC 1950 zlib header (`CM == 8`, `CINFO <= 7`, `FDICT == 0`, `FCHECK` mod 31).
#[inline]
pub(in crate::gateway::inspection) fn has_valid_zlib_header(
    slice: &[u8],
) -> bool {
    if slice.len() < 2 {
        return false;
    }
    let cmf = slice[0];
    let flg = slice[1];
    (cmf & 0x0F) == 8
        && (cmf >> 4) <= 7
        && (flg & 0x20) == 0
        && u16::from_be_bytes([cmf, flg]).is_multiple_of(31)
}

/// Computes the RFC 1950 Adler-32 checksum of `bytes`.
pub(in crate::gateway::inspection) fn adler32(bytes: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for chunk in bytes.chunks(5_552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD_ADLER;
        b %= MOD_ADLER;
    }
    (b << 16) | a
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bits_in_buf: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bits_in_buf <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf |=
                u64::from(self.data[self.byte_pos]) << self.bits_in_buf;
            self.byte_pos += 1;
            self.bits_in_buf += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, count: u8) -> Option<u32> {
        if count == 0 {
            return Some(0);
        }
        self.fill();
        if self.bits_in_buf < count {
            return None;
        }
        let val = (self.bit_buf & ((1u64 << count) - 1)) as u32;
        self.bit_buf >>= count;
        self.bits_in_buf -= count;
        Some(val)
    }

    fn align_to_byte(&mut self) -> usize {
        let rem = self.bits_in_buf % 8;
        if rem > 0 {
            self.bit_buf >>= rem;
            self.bits_in_buf -= rem;
        }
        let buffered_bytes = usize::from(self.bits_in_buf / 8);
        self.byte_pos -= buffered_bytes;
        self.bit_buf = 0;
        self.bits_in_buf = 0;
        self.byte_pos
    }

    fn read_exact_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let pos = self.align_to_byte();
        let end = pos.checked_add(len)?;
        let out = self.data.get(pos..end)?;
        self.byte_pos = end;
        Some(out)
    }
}

struct HuffmanTable<const MAX_SYMS: usize> {
    counts: [u16; 16],
    symbols: [u16; MAX_SYMS],
    max_bits: usize,
}

impl<const MAX_SYMS: usize> HuffmanTable<MAX_SYMS> {
    fn from_code_lengths(lengths: &[u8], allow_empty: bool) -> Option<Self> {
        if lengths.len() > MAX_SYMS {
            return None;
        }
        let mut counts = [0u16; 16];
        let mut nonzero = 0usize;
        let mut max_bits = 0usize;
        for &len in lengths {
            let b = usize::from(len);
            if b > 15 {
                return None;
            }
            if b > 0 {
                counts[b] += 1;
                nonzero += 1;
                if b > max_bits {
                    max_bits = b;
                }
            }
        }
        if nonzero == 0 {
            return if allow_empty {
                Some(Self {
                    counts,
                    symbols: [0u16; MAX_SYMS],
                    max_bits: 0,
                })
            } else {
                None
            };
        }

        // Verify exact Kraft completeness (allowing RFC 1951's single-symbol 1-bit tree).
        let mut left = 1i32 << max_bits;
        for (bits, &cnt) in counts.iter().enumerate().take(max_bits + 1).skip(1)
        {
            left -= i32::from(cnt) << (max_bits - bits);
            if left < 0 {
                return None;
            }
        }
        if left != 0 && !(nonzero == 1 && max_bits == 1) {
            return None;
        }

        let mut offsets = [0u16; 16];
        for bits in 1..15 {
            offsets[bits + 1] = offsets[bits] + counts[bits];
        }
        let mut symbols = [0u16; MAX_SYMS];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let slot = &mut offsets[usize::from(len)];
                symbols[usize::from(*slot)] = sym as u16;
                *slot += 1;
            }
        }

        Some(Self {
            counts,
            symbols,
            max_bits,
        })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        if self.max_bits == 0 {
            return None;
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for bits in 1..=self.max_bits {
            let bit = reader.read_bits(1)? as i32;
            code = (code << 1) | bit;
            let count = i32::from(self.counts[bits]);
            if code - count < first {
                return Some(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        None
    }
}

static FIXED_HUFFMAN_TABLES: std::sync::OnceLock<(
    HuffmanTable<288>,
    HuffmanTable<32>,
)> = std::sync::OnceLock::new();

fn fixed_huffman_tables() -> &'static (HuffmanTable<288>, HuffmanTable<32>) {
    FIXED_HUFFMAN_TABLES.get_or_init(|| {
        let mut lit_lens = [0u8; 288];
        lit_lens[..144].fill(8);
        lit_lens[144..256].fill(9);
        lit_lens[256..280].fill(7);
        lit_lens[280..288].fill(8);
        let dist_lens = [5u8; 32];
        let lt = HuffmanTable::<288>::from_code_lengths(&lit_lens, false)
            .expect("RFC 1951 fixed literal/length table is valid");
        let dt = HuffmanTable::<32>::from_code_lengths(&dist_lens, false)
            .expect("RFC 1951 fixed distance table is valid");
        (lt, dt)
    })
}

enum InflateOutcome {
    FinishedStream { end_byte_pos: usize },
    ReachedOutputCap { saw_dynamic_huffman: bool },
    TruncatedInput { saw_dynamic_huffman: bool },
    Invalid,
}

fn inflate_blocks(
    compressed: &[u8],
    max_window: usize,
    out: &mut Vec<u8>,
) -> InflateOutcome {
    let mut reader = BitReader::new(compressed);
    let mut saw_dynamic_huffman = false;
    let mut blocks_seen = 0usize;
    let mut consecutive_empty_blocks = 0usize;

    loop {
        if blocks_seen >= MAX_DEFLATE_BLOCKS {
            return if out.len() >= 1_024 {
                InflateOutcome::ReachedOutputCap {
                    saw_dynamic_huffman,
                }
            } else {
                InflateOutcome::Invalid
            };
        }
        let Some(bfinal) = reader.read_bits(1) else {
            return InflateOutcome::TruncatedInput {
                saw_dynamic_huffman,
            };
        };
        let Some(btype) = reader.read_bits(2) else {
            return InflateOutcome::TruncatedInput {
                saw_dynamic_huffman,
            };
        };
        blocks_seen += 1;
        let prev_out_len = out.len();

        match btype {
            0 => {
                // Stored (uncompressed) block
                let Some(hdr) = reader.read_exact_bytes(4) else {
                    return InflateOutcome::TruncatedInput {
                        saw_dynamic_huffman,
                    };
                };
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if (len ^ nlen) != 0xFFFF {
                    return InflateOutcome::Invalid;
                }
                let block_len = usize::from(len);
                let avail = MAX_INFLATE_OUT_BYTES.saturating_sub(out.len());
                if block_len > avail {
                    let Some(partial) = reader.read_exact_bytes(avail) else {
                        return InflateOutcome::TruncatedInput {
                            saw_dynamic_huffman,
                        };
                    };
                    out.extend_from_slice(partial);
                    return InflateOutcome::ReachedOutputCap {
                        saw_dynamic_huffman,
                    };
                }
                let Some(payload) = reader.read_exact_bytes(block_len) else {
                    return InflateOutcome::TruncatedInput {
                        saw_dynamic_huffman,
                    };
                };
                out.extend_from_slice(payload);
            }
            1 | 2 => {
                let dyn_tables: (HuffmanTable<288>, HuffmanTable<32>);
                let (lit_table, dist_table): (
                    &HuffmanTable<288>,
                    &HuffmanTable<32>,
                ) = if btype == 1 {
                    let fixed = fixed_huffman_tables();
                    (&fixed.0, &fixed.1)
                } else {
                    let Some(hlit_raw) = reader.read_bits(5) else {
                        return InflateOutcome::TruncatedInput {
                            saw_dynamic_huffman,
                        };
                    };
                    let Some(hdist_raw) = reader.read_bits(5) else {
                        return InflateOutcome::TruncatedInput {
                            saw_dynamic_huffman,
                        };
                    };
                    let Some(hclen_raw) = reader.read_bits(4) else {
                        return InflateOutcome::TruncatedInput {
                            saw_dynamic_huffman,
                        };
                    };
                    let hlit = (hlit_raw as usize) + 257;
                    let hdist = (hdist_raw as usize) + 1;
                    let hclen = (hclen_raw as usize) + 4;
                    if hlit > 286 || hdist > 30 {
                        return InflateOutcome::Invalid;
                    }
                    let mut cl_lens = [0u8; 19];
                    for &slot in CODE_LEN_ORDER.iter().take(hclen) {
                        let Some(v) = reader.read_bits(3) else {
                            return InflateOutcome::TruncatedInput {
                                saw_dynamic_huffman,
                            };
                        };
                        cl_lens[slot] = v as u8;
                    }
                    let Some(cl_table) =
                        HuffmanTable::<19>::from_code_lengths(&cl_lens, false)
                    else {
                        return InflateOutcome::Invalid;
                    };
                    let total_codes = hlit + hdist;
                    let mut combined = [0u8; 316];
                    let mut idx = 0usize;
                    while idx < total_codes {
                        if reader.bits_in_buf == 0
                            && reader.byte_pos >= reader.data.len()
                        {
                            return InflateOutcome::TruncatedInput {
                                saw_dynamic_huffman,
                            };
                        }
                        let Some(sym) = cl_table.decode(&mut reader) else {
                            return if reader.byte_pos >= reader.data.len() {
                                InflateOutcome::TruncatedInput {
                                    saw_dynamic_huffman,
                                }
                            } else {
                                InflateOutcome::Invalid
                            };
                        };
                        match sym {
                            0..=15 => {
                                combined[idx] = sym as u8;
                                idx += 1;
                            }
                            16 => {
                                if idx == 0 {
                                    return InflateOutcome::Invalid;
                                }
                                let Some(extra) = reader.read_bits(2) else {
                                    return InflateOutcome::TruncatedInput {
                                        saw_dynamic_huffman,
                                    };
                                };
                                let rep = (extra as usize) + 3;
                                if idx + rep > total_codes {
                                    return InflateOutcome::Invalid;
                                }
                                let prev = combined[idx - 1];
                                combined[idx..idx + rep].fill(prev);
                                idx += rep;
                            }
                            17 => {
                                let Some(extra) = reader.read_bits(3) else {
                                    return InflateOutcome::TruncatedInput {
                                        saw_dynamic_huffman,
                                    };
                                };
                                let rep = (extra as usize) + 3;
                                if idx + rep > total_codes {
                                    return InflateOutcome::Invalid;
                                }
                                idx += rep;
                            }
                            18 => {
                                let Some(extra) = reader.read_bits(7) else {
                                    return InflateOutcome::TruncatedInput {
                                        saw_dynamic_huffman,
                                    };
                                };
                                let rep = (extra as usize) + 11;
                                if idx + rep > total_codes {
                                    return InflateOutcome::Invalid;
                                }
                                idx += rep;
                            }
                            _ => return InflateOutcome::Invalid,
                        }
                    }
                    // Every valid RFC 1951 literal/length alphabet MUST assign a non-zero code to EOB (256).
                    if combined[256] == 0 {
                        return InflateOutcome::Invalid;
                    }
                    let Some(lt) = HuffmanTable::<288>::from_code_lengths(
                        &combined[..hlit],
                        false,
                    ) else {
                        return InflateOutcome::Invalid;
                    };
                    let Some(dt) = HuffmanTable::<32>::from_code_lengths(
                        &combined[hlit..total_codes],
                        true,
                    ) else {
                        return InflateOutcome::Invalid;
                    };
                    saw_dynamic_huffman = true;
                    dyn_tables = (lt, dt);
                    (&dyn_tables.0, &dyn_tables.1)
                };

                loop {
                    let Some(sym) = lit_table.decode(&mut reader) else {
                        return if reader.byte_pos >= reader.data.len() {
                            InflateOutcome::TruncatedInput {
                                saw_dynamic_huffman,
                            }
                        } else {
                            InflateOutcome::Invalid
                        };
                    };
                    if sym < 256 {
                        out.push(sym as u8);
                        if out.len() >= MAX_INFLATE_OUT_BYTES {
                            return InflateOutcome::ReachedOutputCap {
                                saw_dynamic_huffman,
                            };
                        }
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let len_idx = usize::from(sym - 257);
                        let Some(len_extra) =
                            reader.read_bits(LEN_EXTRA[len_idx])
                        else {
                            return InflateOutcome::TruncatedInput {
                                saw_dynamic_huffman,
                            };
                        };
                        let copy_len = usize::from(LEN_BASE[len_idx])
                            + (len_extra as usize);

                        let Some(dist_sym) = dist_table.decode(&mut reader)
                        else {
                            return if dist_table.max_bits > 0
                                && reader.byte_pos >= reader.data.len()
                            {
                                InflateOutcome::TruncatedInput {
                                    saw_dynamic_huffman,
                                }
                            } else {
                                InflateOutcome::Invalid
                            };
                        };
                        if dist_sym >= 30 {
                            return InflateOutcome::Invalid;
                        }
                        let dist_idx = usize::from(dist_sym);
                        let Some(dist_extra) =
                            reader.read_bits(DIST_EXTRA[dist_idx])
                        else {
                            return InflateOutcome::TruncatedInput {
                                saw_dynamic_huffman,
                            };
                        };
                        let dist = usize::from(DIST_BASE[dist_idx])
                            + (dist_extra as usize);
                        if dist == 0 || dist > out.len() || dist > max_window {
                            return InflateOutcome::Invalid;
                        }

                        let limit =
                            copy_len.min(MAX_INFLATE_OUT_BYTES - out.len());
                        for _ in 0..limit {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                        if out.len() >= MAX_INFLATE_OUT_BYTES {
                            return InflateOutcome::ReachedOutputCap {
                                saw_dynamic_huffman,
                            };
                        }
                    } else {
                        return InflateOutcome::Invalid;
                    }
                }
            }
            _ => return InflateOutcome::Invalid,
        }

        if bfinal == 1 {
            let end_byte_pos = reader.align_to_byte();
            return InflateOutcome::FinishedStream { end_byte_pos };
        }
        if out.len() == prev_out_len {
            consecutive_empty_blocks += 1;
            if consecutive_empty_blocks > 2 {
                return InflateOutcome::Invalid;
            }
        } else {
            consecutive_empty_blocks = 0;
        }
    }
}

fn inflated_output_is_unencrypted(out: &[u8], depth: u8) -> bool {
    if out.is_empty() {
        return false;
    }
    let ent = calculate_entropy_slice(out);
    let thr = effective_entropy_threshold(out.len(), 7.75);
    if ent < thr
        || !is_plausible_encrypted_substream(out)
        || (out.len() >= 64
            && (has_long_ascii_prose_run(out, 48)
                || has_utf8_prose_span(out, 56)))
    {
        return true;
    }
    if depth < 2 && out.len() >= 10 {
        let inner_thr = effective_entropy_threshold(out.len(), 7.9);
        if super::signatures::detect_unencrypted_format_with_depth(
            out,
            ent,
            inner_thr,
            depth + 1,
        )
        .is_some()
        {
            return true;
        }
    }
    false
}

/// Validates that `slice` is a genuine RFC 1950 zlib stream containing unencrypted data,
/// avoiding false-positive rejections on random AEAD ciphertexts starting with `78 01` / `78 5E` / `78 9C` / `78 DA`.
pub(in crate::gateway::inspection) fn is_unencrypted_zlib_stream_with_depth(
    slice: &[u8],
    depth: u8,
) -> bool {
    if depth >= 2 || slice.len() < 8 || !has_valid_zlib_header(slice) {
        return false;
    }
    let max_window = 1usize << (usize::from(slice[0] >> 4) + 8);
    let compressed = &slice[2..slice.len().min(MAX_INFLATE_IN_BYTES)];
    let mut out = Vec::with_capacity(4_096);

    match inflate_blocks(compressed, max_window, &mut out) {
        InflateOutcome::FinishedStream { end_byte_pos } => {
            let adler_pos = 2 + end_byte_pos;
            if adler_pos + 4 > slice.len() || out.is_empty() {
                return false;
            }
            let expected_adler = u32::from_be_bytes([
                slice[adler_pos],
                slice[adler_pos + 1],
                slice[adler_pos + 2],
                slice[adler_pos + 3],
            ]);
            if adler32(&out) != expected_adler {
                return false;
            }
            if adler_pos + 4 == slice.len() && out.len() < 64 {
                // Exact-length short zlib stream verified by 32-bit Adler-32 + DEFLATE + CMF/FLG (>= 56 constrained bits).
                true
            } else {
                inflated_output_is_unencrypted(&out, depth)
            }
        }
        InflateOutcome::ReachedOutputCap {
            saw_dynamic_huffman,
        } => {
            inflated_output_is_unencrypted(&out, depth)
                || (saw_dynamic_huffman && calculate_entropy_slice(&out) < 7.88)
        }
        InflateOutcome::TruncatedInput {
            saw_dynamic_huffman,
        } => {
            slice.len() >= 512
                && out.len() >= 1_024
                && (saw_dynamic_huffman || out.len() >= 2_048)
                && inflated_output_is_unencrypted(&out, depth)
        }
        InflateOutcome::Invalid => false,
    }
}

/// Validates that `deflate_bytes` (starting immediately after a verified RFC 1952 GZIP header)
/// is a genuine RFC 1951 DEFLATE stream + RFC 1952 `(CRC32, ISIZE)` trailer or bounded prefix,
/// avoiding 37-bit GZIP header false positives on random AEAD ciphertexts.
pub(in crate::gateway::inspection) fn is_unencrypted_raw_deflate_prefix(
    deflate_bytes: &[u8],
    depth: usize,
) -> bool {
    if depth >= 2 || deflate_bytes.len() < 10 {
        return false;
    }
    let depth_u8 = depth as u8;
    let compressed =
        &deflate_bytes[..deflate_bytes.len().min(MAX_INFLATE_IN_BYTES)];
    let mut out = Vec::with_capacity(4_096);

    match inflate_blocks(compressed, 32_768, &mut out) {
        InflateOutcome::FinishedStream { end_byte_pos } => {
            if let Some(trailer) =
                deflate_bytes.get(end_byte_pos..end_byte_pos + 8)
            {
                let expected_crc = u32::from_le_bytes([
                    trailer[0], trailer[1], trailer[2], trailer[3],
                ]);
                let expected_isize = u32::from_le_bytes([
                    trailer[4], trailer[5], trailer[6], trailer[7],
                ]);
                crc32_ieee(&out) == expected_crc
                    && (out.len() as u32) == expected_isize
            } else {
                out.len() >= 1_024
                    && inflated_output_is_unencrypted(&out, depth_u8)
            }
        }
        InflateOutcome::ReachedOutputCap {
            saw_dynamic_huffman,
        } => {
            inflated_output_is_unencrypted(&out, depth_u8)
                || saw_dynamic_huffman
        }
        InflateOutcome::TruncatedInput {
            saw_dynamic_huffman,
        } => {
            deflate_bytes.len() >= 256
                && out.len() >= 1_024
                && (saw_dynamic_huffman || out.len() >= 2_048)
                && inflated_output_is_unencrypted(&out, depth_u8)
        }
        InflateOutcome::Invalid => false,
    }
}

/// Attempts bounded RFC 1950 zlib inflation (`<= max_out` uncompressed bytes) of `slice`,
/// returning `Some(inflated)` when `slice` begins with a valid zlib header and produces non-empty
/// DEFLATE output (used to inspect `/Filter /FlateDecode` PDF `/Type /XRef` stream payloads).
pub(in crate::gateway::inspection) fn try_inflate_zlib_prefix(
    slice: &[u8],
    max_out: usize,
) -> Option<Vec<u8>> {
    if slice.len() < 8 || !has_valid_zlib_header(slice) {
        return None;
    }
    let max_window = (1usize << (usize::from(slice[0] >> 4) + 8)).min(max_out);
    let compressed = &slice[2..slice.len().min(MAX_INFLATE_IN_BYTES)];
    let mut out = Vec::with_capacity(max_out.min(4_096));
    match inflate_blocks(compressed, max_window, &mut out) {
        InflateOutcome::FinishedStream { .. }
        | InflateOutcome::ReachedOutputCap { .. }
        | InflateOutcome::TruncatedInput { .. }
            if !out.is_empty() =>
        {
            out.truncate(max_out);
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
pub(in crate::gateway::inspection) fn is_unencrypted_zlib_stream(
    slice: &[u8],
) -> bool {
    is_unencrypted_zlib_stream_with_depth(slice, 0)
}
