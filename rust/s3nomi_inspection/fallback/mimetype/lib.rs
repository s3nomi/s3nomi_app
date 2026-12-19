mod magic;
pub mod mime;
mod tree;

#[cfg(any(feature = "sync", feature = "async"))]
pub use mime::detech_from_reader;
pub use mime::{detect, detect_with_limit};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bom_ordering_utf16_utf32_validation_p7s_and_cr_shebang() {
        // 1. UTF-32LE ([0xFF, 0xFE, 0x00, 0x00]) must be reachable and not shadowed by UTF-16LE ([0xFF, 0xFE])
        let utf32_le_hi = [
            0xFF, 0xFE, 0x00, 0x00, b'H', 0x00, 0x00, 0x00, b'i', 0x00, 0x00,
            0x00,
        ];
        assert_eq!(magic::text::from_boom(&utf32_le_hi), Some("UTF-32LE"));
        assert_eq!(detect(&utf32_le_hi).mime, "text/plain");

        let utf32_be_hi = [
            0x00, 0x00, 0xFE, 0xFF, 0x00, 0x00, 0x00, b'H', 0x00, 0x00, 0x00,
            b'i',
        ];
        assert_eq!(magic::text::from_boom(&utf32_be_hi), Some("UTF-32BE"));
        assert_eq!(detect(&utf32_be_hi).mime, "text/plain");

        // Valid UTF-16BE and UTF-16LE text (including surrogate pair U+1F600 = D83D DE00)
        let utf16_be_text =
            [0xFE, 0xFF, 0x00, b'O', 0x00, b'K', 0xD8, 0x3D, 0xDE, 0x00];
        assert_eq!(magic::text::from_boom(&utf16_be_text), Some("UTF-16BE"));
        assert_eq!(detect(&utf16_be_text).mime, "text/plain");

        let utf16_le_text =
            [0xFF, 0xFE, b'O', 0x00, b'K', 0x00, 0x3D, 0xD8, 0x00, 0xDE];
        assert_eq!(magic::text::from_boom(&utf16_le_text), Some("UTF-16LE"));
        assert_eq!(detect(&utf16_le_text).mime, "text/plain");

        // 2. Bare BOMs, odd-length non-truncated UTF-16, unpaired surrogates, binary control codepoints,
        //    and random ciphertexts starting with 0xFE 0xFF / 0xFF 0xFE must NOT match text/plain
        assert_eq!(detect(&[0xFE, 0xFF]).mime, "application/octet-stream");
        assert_eq!(detect(&[0xFF, 0xFE]).mime, "application/octet-stream");
        assert_eq!(
            detect(&[0xFF, 0xFE, 0x00, 0x00]).mime,
            "application/octet-stream"
        );
        assert_eq!(
            detect(&[0xFE, 0xFF, 0x00, b'A', 0x7F]).mime,
            "application/octet-stream"
        );
        // Unpaired high surrogate (0xD800 followed by 0x0041) whose raw bytes are all >= 0x20 except 0x00
        assert_eq!(
            detect(&[0xFE, 0xFF, 0xD8, 0x20, 0x00, 0x41]).mime,
            "application/octet-stream"
        );
        // Unpaired low surrogate (0xDC20) with all raw bytes >= 0x20 (would have passed raw byte loop!)
        assert_eq!(
            detect(&[0xFE, 0xFF, 0xDC, 0x20, 0x00, 0x41]).mime,
            "application/octet-stream"
        );
        // UTF-16 NUL codepoint (U+0000) immediately after BOM
        assert_eq!(
            detect(&[0xFE, 0xFF, 0x00, 0x00, 0x00, b'A']).mime,
            "application/octet-stream"
        );
        // Invalid UTF-32LE (> 0x10FFFF)
        assert_eq!(
            detect(&[0xFF, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00]).mime,
            "application/octet-stream"
        );
        // Invalid UTF-8 after UTF-8 BOM
        assert_eq!(
            detect(&[0xEF, 0xBB, 0xBF, 0xFF, 0xFE, 0x80]).mime,
            "application/octet-stream"
        );

        // Deterministic pseudo-random 2 KiB ciphertext prefixed with 0xFE 0xFF and containing `<svg`
        let mut fake_cipher = vec![0xFE, 0xFF];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2048 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            fake_cipher.push((state & 0xFF) as u8);
        }
        fake_cipher[512..516].copy_from_slice(b"<svg");
        assert_eq!(
            detect(&fake_cipher).mime,
            "application/octet-stream",
            "High-entropy binary starting with 0xFE 0xFF and containing `<svg` must not match text/plain or image/svg+xml"
        );

        // 3. Short-form DER (< 128 bytes) PKCS#7 signedData (.p7s) must be detected
        let mut short_p7s = vec![
            0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x02,
        ];
        short_p7s.resize(28, 0x05);
        assert_eq!(detect(&short_p7s).extension, ".p7s");

        // 4. CR-delimited (`\r`) shebang script must be detected
        let cr_python = b"#!/usr/bin/env python3\rprint('hello')\r";
        assert_eq!(detect(cr_python).mime, "text/x-python");
    }

    #[cfg(feature = "sync")]
    #[test]
    fn test_sync_reader_handles_partial_reads_beyond_first_chunk() {
        struct TinyChunkReader<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl<'a> std::io::Read for TinyChunkReader<'a> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                // Return at most 3 bytes per read() call to simulate a fragmented pipe/socket
                let n = (self.data.len() - self.pos).min(buf.len()).min(3);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        // TAR header has `ustar` magic at offset 257 (requires >= 512 bytes, well past a 3-byte first read)
        let mut tar = vec![0u8; 512];
        tar[..8].copy_from_slice(b"test.txt");
        tar[100..107].copy_from_slice(b"0000644");
        tar[108..115].copy_from_slice(b"0000000");
        tar[116..123].copy_from_slice(b"0000000");
        tar[124..135].copy_from_slice(b"00000000000");
        tar[136..147].copy_from_slice(b"14712345670");
        tar[148..156].fill(b' ');
        tar[156] = b'0';
        tar[257..263].copy_from_slice(b"ustar\0");
        tar[263..265].copy_from_slice(b"00");
        let csum: u32 = tar.iter().map(|&b| b as u32).sum();
        let csum_str = format!("{csum:06o}\0 ");
        tar[148..156].copy_from_slice(csum_str.as_bytes());

        let detected = mime::detect_from_sync_reader(TinyChunkReader {
            data: &tar,
            pos: 0,
        });
        assert_eq!(detected.mime, "application/x-tar");
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn test_async_reader_handles_partial_reads_beyond_first_chunk() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct TinyAsyncChunkReader<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl<'a> tokio::io::AsyncRead for TinyAsyncChunkReader<'a> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.pos >= self.data.len() || buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n =
                    (self.data.len() - self.pos).min(buf.remaining()).min(3);
                buf.put_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Poll::Ready(Ok(()))
            }
        }

        let mut tar = vec![0u8; 512];
        tar[..8].copy_from_slice(b"test.txt");
        tar[100..107].copy_from_slice(b"0000644");
        tar[108..115].copy_from_slice(b"0000000");
        tar[116..123].copy_from_slice(b"0000000");
        tar[124..135].copy_from_slice(b"00000000000");
        tar[136..147].copy_from_slice(b"14712345670");
        tar[148..156].fill(b' ');
        tar[156] = b'0';
        tar[257..263].copy_from_slice(b"ustar\0");
        tar[263..265].copy_from_slice(b"00");
        let csum: u32 = tar.iter().map(|&b| b as u32).sum();
        let csum_str = format!("{csum:06o}\0 ");
        tar[148..156].copy_from_slice(csum_str.as_bytes());

        let detected = mime::detect_from_async_reader(TinyAsyncChunkReader {
            data: &tar,
            pos: 0,
        })
        .await;
        assert_eq!(detected.mime, "application/x-tar");
    }

    #[test]
    fn test_short_magic_structural_validation_and_detect_with_limit() {
        // 1. ICO positive + negative
        let mut valid_ico = vec![0u8; 64];
        valid_ico[0..6].copy_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x00]);
        valid_ico[6..14].copy_from_slice(&[32, 32, 0, 0, 1, 0, 32, 0]);
        valid_ico[14..18].copy_from_slice(&40u32.to_le_bytes());
        valid_ico[18..22].copy_from_slice(&22u32.to_le_bytes());
        assert_eq!(detect(&valid_ico).mime, "image/x-icon");
        let mut bad_ico = valid_ico.clone();
        bad_ico[4..6].copy_from_slice(&0x9999u16.to_le_bytes());
        assert_eq!(detect(&bad_ico).mime, "application/octet-stream");

        // 2. TTF positive + negative
        let mut valid_ttf = vec![0u8; 32];
        // numTables = 10 -> entrySelector = 3, searchRange = 128, rangeShift = 32
        valid_ttf[0..12].copy_from_slice(&[
            0x00, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x80, 0x00, 0x03, 0x00,
            0x20,
        ]);
        valid_ttf[12..16].copy_from_slice(b"cmap");
        assert_eq!(detect(&valid_ttf).mime, "font/ttf");
        let mut bad_ttf = valid_ttf.clone();
        bad_ttf[6..8].copy_from_slice(&0x1234u16.to_be_bytes());
        assert_eq!(detect(&bad_ttf).mime, "application/octet-stream");

        // 3. ZSTD positive (RFC 8878 + skippable) + negative (legacy 0x22 & reserved block_type=3)
        let valid_zstd =
            [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10, 0x29, 0x00, 0x00, b'A'];
        assert_eq!(detect(&valid_zstd).mime, "application/zstd");
        let mut skippable_zstd =
            vec![0x50, 0x2A, 0x4D, 0x18, 0x02, 0x00, 0x00, 0x00, 0xAA, 0xBB];
        skippable_zstd.extend_from_slice(&valid_zstd);
        assert_eq!(detect(&skippable_zstd).mime, "application/zstd");
        assert_eq!(
            detect(&[0x22, 0xB5, 0x2F, 0xFD, 0x20, 0x10, 0x29, 0x00, 0x00])
                .mime,
            "application/octet-stream"
        );
        assert_eq!(
            detect(&[0x28, 0xB5, 0x2F, 0xFD, 0x08, 0x10, 0x06, 0x00, 0x00])
                .mime,
            "application/octet-stream"
        );

        // 4. MPEG positive + negative
        let valid_mpeg_seq = [
            0x00, 0x00, 0x01, 0xB3, 0x2D, 0x01, 0xE0, 0x24, 0x09, 0xC4, 0x20,
            0x00,
        ];
        assert_eq!(detect(&valid_mpeg_seq).mime, "video/mpeg");
        assert_eq!(
            detect(&[
                0x00, 0x00, 0x01, 0xB3, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0
            ])
            .mime,
            "application/octet-stream"
        );

        // 5. EOT positive + negative (82-byte W3C header, Reserved1..4 + Padding1 == 0)
        let mut valid_eot = vec![0u8; 128];
        valid_eot[0..4].copy_from_slice(&512u32.to_le_bytes()); // EOTSize >= 82
        valid_eot[4..8].copy_from_slice(&256u32.to_le_bytes()); // FontDataSize > 0 && <= EOTSize - 82
        valid_eot[8..12].copy_from_slice(&0x0002_0002u32.to_le_bytes()); // Version 2.02
        valid_eot[26] = 0x01; // DEFAULT_CHARSET
        valid_eot[28..32].copy_from_slice(&400u32.to_le_bytes()); // Weight
        valid_eot[34..36].copy_from_slice(b"LP"); // MagicNumber 0x504C LE
        assert_eq!(detect(&valid_eot).mime, "application/vnd.ms-fontobject");

        let mut bad_eot_reserved = valid_eot.clone();
        bad_eot_reserved[70] = 0x99; // Non-zero Reserved2 byte
        assert_eq!(detect(&bad_eot_reserved).mime, "application/octet-stream");

        let mut bad_eot_charset = valid_eot.clone();
        bad_eot_charset[26] = 0x7F; // Invalid Charset > 1
        assert_eq!(detect(&bad_eot_charset).mime, "application/octet-stream");

        let mut bad_eot_sizes = valid_eot.clone();
        bad_eot_sizes[4..8].copy_from_slice(&600u32.to_le_bytes()); // FontDataSize > EOTSize
        assert_eq!(detect(&bad_eot_sizes).mime, "application/octet-stream");

        // 6. InstallShield CAB & AutoCAD DWG positive + negative
        let mut valid_isc = vec![0u8; 32];
        valid_isc[0..4].copy_from_slice(b"ISc(");
        valid_isc[4..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        valid_isc[8..12].copy_from_slice(&[0u8; 4]); // VolumeInfo == 0
        valid_isc[12..16].copy_from_slice(&512u32.to_le_bytes()); // CabDescriptorOffset == 0x200
        valid_isc[16..20].copy_from_slice(&4096u32.to_le_bytes());
        assert_eq!(detect(&valid_isc).mime, "application/x-installshield");
        let mut bad_isc = valid_isc.clone();
        bad_isc[8] = 0xAA; // Non-zero VolumeInfo
        assert_eq!(detect(&bad_isc).mime, "application/octet-stream");

        let mut valid_dwg = vec![0u8; 32];
        valid_dwg[0..6].copy_from_slice(b"AC1032");
        valid_dwg[19..21].copy_from_slice(&30u16.to_le_bytes()); // ANSI_1252
        assert_eq!(detect(&valid_dwg).mime, "image/vnd.dwg");
        let mut bad_dwg = valid_dwg.clone();
        bad_dwg[7] = 0x99; // Non-zero reserved byte in 6..11
        assert_eq!(detect(&bad_dwg).mime, "application/octet-stream");

        // 7. Stateless detect_with_limit
        assert_eq!(
            detect_with_limit(&valid_ttf, 8).mime,
            "application/octet-stream"
        );
        assert_eq!(detect_with_limit(&valid_ttf, 32).mime, "font/ttf");
    }
}
