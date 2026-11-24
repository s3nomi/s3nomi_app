mod magic;
pub mod mime;
mod tree;

#[cfg(any(feature = "sync", feature = "async"))]
pub use mime::detech_from_reader;
pub use mime::{detect, set_rate_limit};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_todo_5_23_bom_ordering_utf16_utf32_validation_p7s_and_cr_shebang() {
        // 1. UTF-32LE ([0xFF, 0xFE, 0x00, 0x00]) must be reachable and not shadowed by UTF-16LE ([0xFF, 0xFE])
        let utf32_le_hi = [
            0xFF, 0xFE, 0x00, 0x00, b'H', 0x00, 0x00, 0x00, b'i', 0x00, 0x00, 0x00,
        ];
        assert_eq!(magic::text::from_boom(&utf32_le_hi), Some("UTF-32LE"));
        assert_eq!(detect(&utf32_le_hi).mime, "text/plain");

        let utf32_be_hi = [
            0x00, 0x00, 0xFE, 0xFF, 0x00, 0x00, 0x00, b'H', 0x00, 0x00, 0x00, b'i',
        ];
        assert_eq!(magic::text::from_boom(&utf32_be_hi), Some("UTF-32BE"));
        assert_eq!(detect(&utf32_be_hi).mime, "text/plain");

        // Valid UTF-16BE and UTF-16LE text (including surrogate pair U+1F600 = D83D DE00)
        let utf16_be_text = [0xFE, 0xFF, 0x00, b'O', 0x00, b'K', 0xD8, 0x3D, 0xDE, 0x00];
        assert_eq!(magic::text::from_boom(&utf16_be_text), Some("UTF-16BE"));
        assert_eq!(detect(&utf16_be_text).mime, "text/plain");

        let utf16_le_text = [0xFF, 0xFE, b'O', 0x00, b'K', 0x00, 0x3D, 0xD8, 0x00, 0xDE];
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
            0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        ];
        short_p7s.resize(28, 0x05);
        assert_eq!(detect(&short_p7s).extension, ".p7s");

        // 4. CR-delimited (`\r`) shebang script must be detected
        let cr_python = b"#!/usr/bin/env python3\rprint('hello')\r";
        assert_eq!(detect(cr_python).mime, "text/x-python");
    }

    #[cfg(feature = "sync")]
    #[test]
    fn test_todo_5_25_sync_reader_handles_partial_reads_beyond_first_chunk() {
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
    async fn test_todo_5_25_async_reader_handles_partial_reads_beyond_first_chunk() {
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
                let n = (self.data.len() - self.pos).min(buf.remaining()).min(3);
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
}

