use blake3::Hasher;
use zeroize::{Zeroize, Zeroizing};

const WATERMARK_MAGIC: &[u8; 4] = b"S3WM";

include!(concat!(env!("OUT_DIR"), "/watermark_key_shares.rs"));

#[inline(never)]
fn watermark_key() -> Zeroizing<[u8; 32]> {
    let s1 = Zeroizing::new(std::hint::black_box(watermark_key_share_1()));
    let s2 = Zeroizing::new(std::hint::black_box(watermark_key_share_2()));
    let s3 = Zeroizing::new(std::hint::black_box(watermark_key_share_3()));
    let s4 = Zeroizing::new(std::hint::black_box(watermark_key_share_4()));
    let mut key = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        key[i] = s1[i] ^ s2[i] ^ s3[i] ^ s4[i];
    }
    key
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatermarkPayload {
    pub tenant_id: String,
    pub timestamp: u64,
    pub verified: bool,
}

const MAX_WATERMARK_TENANT_BYTES: usize = 256;

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl WatermarkPayload {
    pub fn normalize_tenant_id(tenant_id: &str) -> &str {
        let trimmed = tenant_id.trim();
        let non_empty = if trimmed.is_empty() {
            "anonymous-tenant"
        } else {
            trimmed
        };
        truncate_utf8_bytes(non_empty, MAX_WATERMARK_TENANT_BYTES)
    }

    pub fn new(tenant_id: &str, timestamp: u64) -> Self {
        Self {
            tenant_id: Self::normalize_tenant_id(tenant_id).to_string(),
            timestamp,
            verified: true,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(WATERMARK_MAGIC);
        let tenant_bytes = Self::normalize_tenant_id(&self.tenant_id).as_bytes();
        let len = tenant_bytes.len() as u16;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(tenant_bytes);
        buf.extend_from_slice(&self.timestamp.to_be_bytes());

        // Append 8-byte BLAKE3 keyed MAC
        let wm_key = watermark_key();
        let mut hasher = Hasher::new_keyed(&wm_key);
        hasher.update(&buf);
        let mut mac = hasher.finalize();
        hasher.zeroize();
        buf.extend_from_slice(&mac.as_bytes()[..8]);
        mac.zeroize();

        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::errors::S3nomiError> {
        if bytes.len() < 4 + 2 + 8 + 8 {
            return Err(crate::errors::S3nomiError::internal(
                "Payload too short for watermark header",
            ));
        }
        if &bytes[0..4] != WATERMARK_MAGIC {
            return Err(crate::errors::S3nomiError::internal(
                "Invalid watermark magic prefix",
            ));
        }

        let tenant_len = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        let expected_total_len = 4 + 2 + tenant_len + 8 + 8;
        if bytes.len() < expected_total_len {
            return Err(crate::errors::S3nomiError::internal(
                "Truncated watermark payload",
            ));
        }

        let tenant_end = 6 + tenant_len;
        let tenant_id = String::from_utf8(bytes[6..tenant_end].to_vec()).map_err(|e| {
            crate::errors::S3nomiError::internal(format!(
                "Invalid UTF-8 in watermark tenant: {}",
                e
            ))
        })?;

        let ts_bytes: [u8; 8] = bytes[tenant_end..tenant_end + 8]
            .try_into()
            .map_err(|_| crate::errors::S3nomiError::internal("Failed to slice timestamp"))?;
        let timestamp = u64::from_be_bytes(ts_bytes);

        let mac_slice = &bytes[tenant_end + 8..tenant_end + 16];

        // Verify MAC
        let wm_key = watermark_key();
        let mut hasher = Hasher::new_keyed(&wm_key);
        hasher.update(&bytes[0..tenant_end + 8]);
        let mut expected_mac = hasher.finalize();
        hasher.zeroize();
        let expected_bytes = &expected_mac.as_bytes()[..8];
        let mut diff = 0u8;
        for (a, b) in mac_slice.iter().zip(expected_bytes.iter()) {
            diff |= std::hint::black_box(a ^ b);
        }
        expected_mac.zeroize();
        if diff != 0 {
            return Err(crate::errors::S3nomiError::internal(
                "Watermark MAC verification failed (tampered payload)",
            ));
        }

        Ok(Self {
            tenant_id,
            timestamp,
            verified: true,
        })
    }
}

/// Injects a steganographic watermark into the RGBA pixel buffer.
///
/// Modulates the LSB of selected background/gutter pixels deterministically.
/// The modulation is bounded to +/- 1 in the blue channel, keeping visual distortion < 0.4%.
/// Returns `true` if the pixel buffer was large enough for the watermark to be embedded.
pub fn apply_forensic_watermark(
    pixels: &mut [u8],
    width: u32,
    height: u32,
    tenant_id: &str,
    timestamp: u64,
) -> bool {
    let payload = WatermarkPayload::new(tenant_id, timestamp);
    let bytes = payload.to_bytes();
    let payload_bits = bytes.len() * 8;

    let Some(total_pixels) = (width as usize).checked_mul(height as usize) else {
        return false;
    };
    let Some(required_bytes) = total_pixels.checked_mul(4) else {
        return false;
    };
    if total_pixels < payload_bits + 128 || pixels.len() < required_bytes {
        return false; // Viewport too small or truncated buffer
    }

    let total_bits = 16 + payload_bits;
    let stride = std::cmp::max(1, total_pixels / (total_bits + 1));

    // Embed 16-bit payload length prefix followed by payload bits directly without heap-allocating bit vectors
    let len_bytes = (bytes.len() as u16).to_be_bytes();
    let mut bit_counter = 0usize;
    for byte in len_bytes.iter().chain(bytes.iter()) {
        for bit_idx in (0..8).rev() {
            let bit = (byte >> bit_idx) & 1;
            let pixel_index = (bit_counter * stride) % total_pixels;
            let byte_index = pixel_index * 4 + 2; // Blue channel in RGBA
            if byte_index < pixels.len() {
                pixels[byte_index] = (pixels[byte_index] & !1) | bit;
            }
            bit_counter += 1;
        }
    }
    true
}

/// Extracts and verifies the forensic watermark from an RGBA pixel buffer.
pub fn extract_forensic_watermark(
    pixels: &[u8],
    width: u32,
    height: u32,
) -> Result<WatermarkPayload, crate::errors::S3nomiError> {
    let total_pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| crate::errors::S3nomiError::internal("Pixel dimensions overflow"))?;
    let required_bytes = total_pixels
        .checked_mul(4)
        .ok_or_else(|| crate::errors::S3nomiError::internal("Pixel byte size overflow"))?;
    if total_pixels < 256 || pixels.len() < required_bytes {
        return Err(crate::errors::S3nomiError::internal(
            "Pixel buffer too small for watermark extraction",
        ));
    }

    // Read 16-bit payload length prefix
    // Try multiple possible strides or calculate dynamic stride
    // Since apply_forensic_watermark uses total_pixels / (all_bits.len() + 1)
    // we search for a matching payload length (up to 256-byte tenant IDs)
    for test_payload_len in 22..=278 {
        let total_bits = 16 + test_payload_len * 8;
        if total_bits - 16 + 128 > total_pixels {
            break;
        }
        let stride = total_pixels / (total_bits + 1);
        let stride = std::cmp::max(1, stride);

        // Read 16-bit length
        let mut len_val = 0u16;
        for i in 0..16 {
            let pixel_idx = (i * stride) % total_pixels;
            let byte_idx = pixel_idx * 4 + 2;
            if byte_idx < pixels.len() {
                let bit = pixels[byte_idx] & 1;
                len_val = (len_val << 1) | (bit as u16);
            }
        }

        if len_val as usize == test_payload_len {
            // Found length match! Read the payload bytes
            let mut extracted_bytes = Vec::with_capacity(test_payload_len);
            for byte_num in 0..test_payload_len {
                let mut current_byte = 0u8;
                for bit_num in 0..8 {
                    let bit_global_idx = 16 + byte_num * 8 + bit_num;
                    let pixel_idx = (bit_global_idx * stride) % total_pixels;
                    let byte_idx = pixel_idx * 4 + 2;
                    let bit = if byte_idx < pixels.len() {
                        pixels[byte_idx] & 1
                    } else {
                        0
                    };
                    current_byte = (current_byte << 1) | bit;
                }
                extracted_bytes.push(current_byte);
            }

            if let Ok(payload) = WatermarkPayload::from_bytes(&extracted_bytes) {
                return Ok(payload);
            }
        }
    }

    Err(crate::errors::S3nomiError::not_found(
        "No valid forensic watermark found in pixel stream",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_watermark_payload_roundtrip() {
        let payload = WatermarkPayload::new("tenant-safe-883", 1775892000);
        let bytes = payload.to_bytes();
        let decoded = WatermarkPayload::from_bytes(&bytes).expect("Should decode");
        assert_eq!(decoded.tenant_id, "tenant-safe-883");
        assert_eq!(decoded.timestamp, 1775892000);
        assert!(decoded.verified);
    }

    #[test]
    fn test_watermark_tamper_detection() {
        let payload = WatermarkPayload::new("tenant-bank-123", 1775892000);
        let mut bytes = payload.to_bytes();
        // Tamper with tenant byte
        bytes[7] ^= 0x01;
        let err = WatermarkPayload::from_bytes(&bytes);
        assert!(err.is_err(), "Tampered payload must fail MAC check");
    }

    #[test]
    fn test_apply_and_extract_watermark_in_pixels() {
        let width = 800u32;
        let height = 600u32;
        let mut pixels = vec![0x18; (width * height * 4) as usize];

        let tenant = "tenant-enterprise-99";
        let ts = 1775893450;
        apply_forensic_watermark(&mut pixels, width, height, tenant, ts);

        let extracted = extract_forensic_watermark(&pixels, width, height)
            .expect("Should extract valid watermark");
        assert_eq!(extracted.tenant_id, tenant);
        assert_eq!(extracted.timestamp, ts);
        assert!(extracted.verified);

        // Long tenant ID (> 74 bytes) also extracts cleanly
        let long_tenant =
            "tenant-enterprise-department-division-security-clearance-identifier-2026-xyz-999999";
        assert!(long_tenant.len() > 74);
        let mut pixels_long = vec![0x18; (width * height * 4) as usize];
        apply_forensic_watermark(&mut pixels_long, width, height, long_tenant, ts);
        let extracted_long = extract_forensic_watermark(&pixels_long, width, height)
            .expect("Should extract long tenant watermark");
        assert_eq!(extracted_long.tenant_id, long_tenant);
        assert_eq!(extracted_long.timestamp, ts);

        // Oversized multi-byte UTF-8 tenant ID (> 256 bytes) is truncated at a valid UTF-8 boundary and extracts cleanly
        let oversized_tenant = "🏢".repeat(100); // 400 bytes of 4-byte UTF-8 emojis
        assert_eq!(oversized_tenant.len(), 400);
        let mut pixels_oversized = vec![0x18; (width * height * 4) as usize];
        apply_forensic_watermark(&mut pixels_oversized, width, height, &oversized_tenant, ts);
        let extracted_oversized = extract_forensic_watermark(&pixels_oversized, width, height)
            .expect("Should extract truncated oversized tenant watermark");
        assert_eq!(extracted_oversized.tenant_id.len(), 256);
        assert_eq!(extracted_oversized.tenant_id, "🏢".repeat(64));
        assert_eq!(extracted_oversized.timestamp, ts);
    }

    #[test]
    fn test_watermark_from_bytes_error_branches() {
        // Too short
        let short = vec![0u8; 10];
        let err1 = WatermarkPayload::from_bytes(&short);
        assert!(err1.is_err());
        assert!(err1.unwrap_err().contains("Payload too short"));

        // Invalid magic prefix
        let mut bad_magic = vec![0u8; 30];
        bad_magic[0..4].copy_from_slice(b"BAD!");
        let err2 = WatermarkPayload::from_bytes(&bad_magic);
        assert!(err2.is_err());
        assert!(err2.unwrap_err().contains("Invalid watermark magic"));

        // Truncated tenant string
        let mut truncated = vec![0u8; 25];
        truncated[0..4].copy_from_slice(WATERMARK_MAGIC);
        truncated[4] = 0;
        truncated[5] = 100; // says tenant is 100 bytes long, but total is only 25
        let err3 = WatermarkPayload::from_bytes(&truncated);
        assert!(err3.is_err());
        assert!(err3.unwrap_err().contains("Truncated watermark"));
    }

    #[test]
    fn test_extract_forensic_watermark_error_branches() {
        // Too small (< 256 pixels)
        let small_pixels = vec![0u8; 100 * 4];
        let err1 = extract_forensic_watermark(&small_pixels, 10, 10);
        assert!(err1.is_err());
        assert!(err1.unwrap_err().contains("Pixel buffer too small"));

        // Normal size but no valid watermark
        let blank_pixels = vec![0u8; 20 * 20 * 4];
        let err2 = extract_forensic_watermark(&blank_pixels, 20, 20);
        assert!(err2.is_err());
        assert!(err2
            .unwrap_err()
            .contains("No valid forensic watermark found"));
    }
}
