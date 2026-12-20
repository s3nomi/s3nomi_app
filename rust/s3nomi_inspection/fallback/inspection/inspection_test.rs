//! Standalone per-format positive and negative unit tests for `gateway::inspection` submodules (`TODO 10.10`).

use std::borrow::Cow;

use super::containers::{
    ContainerVerdict, archives, envelopes, inspect_container, office_cms, pdf,
};
use super::entropy::{
    entropy_from_u32_counts, entropy_from_u64_counts, has_long_ascii_prose_run,
    has_whatwg_binary_bytes, is_plausible_encrypted_substream,
};
use super::signatures::{
    is_mimetype_false_positive, is_valid_bzip2_header, is_valid_ftyp_header,
    is_valid_git_packfile, is_valid_gzip_header, is_valid_ico_header,
    is_valid_id3_header, is_valid_jpeg_header, is_valid_lz4_frame,
    is_valid_marc21, is_valid_mpeg_stream, is_valid_parquet,
    is_valid_quicktime_header, is_valid_riff_header, is_valid_sfnt_font_header,
    is_valid_swf_header, is_valid_zstd_frame,
    starts_with_explicit_php_signature, static_mime_str, xxh32,
};
use super::zlib::{adler32, crc32_ieee, is_unencrypted_zlib_stream};
use super::{
    HEAD_INSPECTION_BYTES, InspectionBuffer, PayloadSecurityStatus,
    SummaryVerificationOutcome, TailEntropyScanner, calculate_content_entropy,
    calculate_entropy_slice, check_payload_security_status,
    detect_unencrypted_format, extract_encrypted_container_payload,
    summarize_multipart_part, verify_multipart_summaries_o1,
};

/// Thread CPU-time (user + system) anchor used for the bounded-parser work ceilings in this module.
///
/// These ceilings guard the DEFLATE trial-inflater and the PDF `xref` token scanner against
/// algorithmic (quadratic / exponential) blowup, so the quantity under test is *CPU work*, not
/// wall-clock latency. Measuring them with `std::time::Instant` makes them flake: under a full
/// ~900-test parallel `cargo test` run in the unoptimized profile the scheduler preempts the worker
/// thread for milliseconds at a time, tripping the bound while the parser is still comfortably
/// inside its O(N) budget. `getrusage(RUSAGE_THREAD)` is immune to that preemption and to other
/// processes loading the machine.
struct CpuTimeBudget {
    total: std::time::Duration,
}

impl CpuTimeBudget {
    fn start() -> Self {
        Self {
            total: Self::thread_cpu_time(),
        }
    }

    /// CPU time consumed by the calling thread since `start()` was called.
    fn elapsed(&self) -> std::time::Duration {
        Self::thread_cpu_time().saturating_sub(self.total)
    }

    #[cfg(target_os = "linux")]
    fn thread_cpu_time() -> std::time::Duration {
        // `clock_gettime(CLOCK_THREAD_CPUTIME_ID)` reports per-thread CPU time
        // with nanosecond resolution, unlike `getrusage(RUSAGE_THREAD)` whose
        // `ru_utime`/`ru_stime` are quantized to kernel tick boundaries
        // (`1/HZ`, e.g. 4–10 ms). Under a fully-loaded parallel runner an
        // involuntary preemption can charge a whole tick to a sub-microsecond
        // call, inflating *every* min-of-N sample past the bound even though
        // the parser performs O(1) work (observed: 5 ms min-of-24 on a call
        // whose true CPU cost is < 1 µs). `clock_gettime` is not tick-
        // quantized, so the same strict bound measures true CPU work.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: writes into the valid local `timespec` we just zeroed.
        if unsafe {
            libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts)
        } == 0
            && ts.tv_sec >= 0
            && ts.tv_nsec >= 0
        {
            return std::time::Duration::new(
                ts.tv_sec as u64,
                ts.tv_nsec as u32,
            );
        }
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `RUSAGE_THREAD` writes into the valid local `rusage` we just zeroed.
        if unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut usage) } != 0 {
            // Fall back to wall time only if the kernel refuses both probes.
            return Self::wall_time();
        }
        let parts = |s: libc::time_t, us: libc::suseconds_t| {
            std::time::Duration::new(
                s.max(0) as u64,
                (us.max(0) as u32) * 1_000,
            )
        };
        parts(usage.ru_utime.tv_sec, usage.ru_utime.tv_usec)
            + parts(usage.ru_stime.tv_sec, usage.ru_stime.tv_usec)
    }

    #[cfg(not(target_os = "linux"))]
    fn thread_cpu_time() -> std::time::Duration {
        Self::wall_time()
    }

    fn wall_time() -> std::time::Duration {
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
    }
}

/// Generates deterministic high-entropy pseudo-random ciphertext bytes (`H == 8.0` on multiples of 256 bytes)
/// using SplitMix64-shuffled 256-byte blocks so no ASCII prose runs or magic prefixes occur.
fn pseudo_ciphertext(len: usize, seed: u64) -> Vec<u8> {
    fn next_u64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    let mut out = Vec::with_capacity(len);
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    while out.len() + 256 <= len {
        let mut block: [u8; 256] = std::array::from_fn(|i| i as u8);
        for i in (1..256).rev() {
            let j = (next_u64(&mut state) as usize) % (i + 1);
            block.swap(i, j);
        }
        out.extend_from_slice(&block);
    }
    while out.len() < len {
        out.push(next_u64(&mut state) as u8);
    }
    out
}

fn buf_from(bytes: &[u8]) -> InspectionBuffer {
    let mut buf = InspectionBuffer::new();
    buf.push_chunk(bytes);
    buf
}

#[test]
fn test_container_verdict_contract_helpers_and_short_dispatch() {
    let not_matched = ContainerVerdict::NotMatched;
    assert!(!not_matched.is_encrypted());
    assert_eq!(not_matched.into_payload(), None);

    let unenc = ContainerVerdict::Unencrypted("PDF Document");
    assert!(!unenc.is_encrypted());
    assert_eq!(unenc.into_payload(), None);

    let hdr_only = ContainerVerdict::EncryptedHeaderOnly;
    assert!(hdr_only.is_encrypted());
    assert_eq!(hdr_only.into_payload(), None);

    let sample = [0xAAu8; 32];
    let enc_payload =
        ContainerVerdict::EncryptedPayload(Cow::Borrowed(&sample));
    assert!(enc_payload.is_encrypted());
    assert_eq!(
        enc_payload.into_payload().as_deref(),
        Some(sample.as_slice())
    );

    // < 10-byte slices always yield NotMatched and None payload
    assert_eq!(inspect_container(b"%PDF-1.7"), ContainerVerdict::NotMatched);
    assert_eq!(extract_encrypted_container_payload(b"%PDF-1.7"), None);
}

#[test]
fn test_entropy_primitives_and_tail_scanner_positive_and_negative() {
    assert_eq!(entropy_from_u32_counts(&[0u32; 256], 0), 0.0);
    assert_eq!(entropy_from_u64_counts(&[0u64; 256], 0), 0.0);

    let cipher = pseudo_ciphertext(1024, 0x1234);
    assert!(
        calculate_entropy_slice(&cipher) > 7.95,
        "balanced ciphertext should approach 8.0 bits/byte"
    );
    let mut header_plus_cipher = vec![0u8; 512];
    header_plus_cipher.extend_from_slice(&cipher);
    assert!(
        (calculate_content_entropy(&buf_from(&header_plus_cipher))
            - calculate_entropy_slice(&cipher))
        .abs()
            < 1e-12,
        "buffers >= 768 bytes must skip the first 512 header bytes"
    );
    assert!(is_plausible_encrypted_substream(&cipher));

    // Negative: ASCII prose run & pure-ASCII substreams rejected
    let mut prose_padded = cipher[..64].to_vec();
    prose_padded.extend_from_slice(&[b'A'; 72]);
    prose_padded.extend_from_slice(&cipher[64..128]);
    assert!(has_long_ascii_prose_run(&prose_padded, 64));
    assert!(!is_plausible_encrypted_substream(&prose_padded));
    assert!(!is_plausible_encrypted_substream(&[b'x'; 64]));

    // WHATWG binary control byte detection (including UTF-8 BOM skip)
    assert!(!has_whatwg_binary_bytes(
        b"\xEF\xBB\xBFHello UTF-8 text\n\t\r"
    ));
    assert!(has_whatwg_binary_bytes(b"\xEF\xBB\xBFHello\x00world"));

    // Positive TailEntropyScanner: 2 full 256 KiB high-entropy windows pass
    let head_bytes = pseudo_ciphertext(HEAD_INSPECTION_BYTES, 1);
    let tail_bytes = pseudo_ciphertext(HEAD_INSPECTION_BYTES + 8_192, 2);
    let head_buf = buf_from(&head_bytes);
    let mut ok_scanner = TailEntropyScanner::new();
    ok_scanner.push_chunk(&head_bytes);
    ok_scanner.push_chunk(&tail_bytes);
    assert!(ok_scanner.is_tail_encrypted(&head_buf));

    // Negative TailEntropyScanner: 256 KiB encrypted head + 300-byte ASCII plaintext tail rejected
    let mut bad_scanner = TailEntropyScanner::new();
    bad_scanner.push_chunk(&head_bytes);
    bad_scanner.push_chunk(&vec![b'P'; 512]);
    assert!(!bad_scanner.is_tail_encrypted(&head_buf));

    // Negative 512-byte skipped-header smuggling guard in check_payload_security_status
    let mut smuggled = vec![b'A'; 512];
    smuggled.extend_from_slice(&pseudo_ciphertext(1024, 9));
    assert_eq!(
        check_payload_security_status(&buf_from(&smuggled), 7.9),
        PayloadSecurityStatus::LowEntropyUnencrypted
    );
}

#[test]
fn test_signatures_static_mime_and_false_positive_guards() {
    assert_eq!(static_mime_str("text/html; charset=utf-8"), "text/html");
    assert_eq!(
        static_mime_str("application/x-custom-unknown"),
        "Unencrypted File"
    );

    // Positive format validators
    assert!(is_valid_gzip_header(
        &[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03],
        false
    ));
    assert!(is_valid_jpeg_header(
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01",
        true
    ));
    assert!(is_valid_id3_header(
        b"ID3\x04\x00\x00\x00\x00\x00\x10",
        true
    ));
    assert!(is_valid_bzip2_header(b"BZh91AY&SY\x00\x00"));
    assert!(is_valid_ftyp_header(
        b"\x00\x00\x00\x18ftypisom\x00\x00",
        true
    ));
    assert!(is_valid_quicktime_header(
        b"\x00\x00\x00\x08wide\x00\x00\x01\x00mdat",
        true
    ));
    assert!(is_valid_swf_header(&[
        b'F', b'W', b'S', 10, 32, 0, 0, 0, 0, 0, 0, 0
    ]));
    assert!(is_valid_marc21(b"00128nam a2200037 a 45000010010\x1E"));
    assert!(starts_with_explicit_php_signature(
        b"#!/usr/bin/env -S php8.2\n<?php echo 1;"
    ));

    // Negative high-entropy false-positive guards (2-byte BMP / MZ / SWF collisions on random ciphertext)
    let mut fake_bmp = pseudo_ciphertext(512, 42);
    fake_bmp[0] = b'B';
    fake_bmp[1] = b'M';
    fake_bmp[6..10].copy_from_slice(&[1, 2, 3, 4]);
    let bmp_buf = buf_from(&fake_bmp);
    assert!(is_mimetype_false_positive("image/bmp", &bmp_buf, true));
    assert_eq!(detect_unencrypted_format(&bmp_buf, 7.99, 7.9), None);

    let mut fake_pe = pseudo_ciphertext(512, 43);
    fake_pe[0] = b'M';
    fake_pe[1] = b'Z';
    fake_pe[2..4].copy_from_slice(&1024u16.to_le_bytes());
    let pe_buf = buf_from(&fake_pe);
    assert!(is_mimetype_false_positive(
        "application/vnd.microsoft.portable-executable",
        &pe_buf,
        true
    ));
    assert_eq!(detect_unencrypted_format(&pe_buf, 7.99, 7.9), None);

    // Defensive bounds safety on <10-byte slices passed directly to `is_mimetype_false_positive`
    assert!(is_mimetype_false_positive(
        "image/bmp",
        &buf_from(b"BM"),
        true
    ));
    assert!(is_mimetype_false_positive(
        "application/vnd.microsoft.portable-executable",
        &buf_from(b"MZ"),
        true
    ));
    assert!(is_mimetype_false_positive(
        "video/mp4",
        &buf_from(b"0000ftyp"),
        true
    ));
    assert!(!is_mimetype_false_positive(
        "image/png",
        &buf_from(b""),
        true
    ));
}

#[test]
fn test_pdf_container_decomposed_stages_positive_and_negative() {
    // Stage unit checks: trailer `/Encrypt` parser & hex decoder
    assert_eq!(
        pdf::decode_pdf_hex_string(b"48 65 6c 6C 6F"),
        Some(b"Hello".to_vec())
    );
    assert_eq!(pdf::decode_pdf_hex_string(b"4G"), None);

    let mut refs = Vec::new();
    let mut inline = false;
    pdf::inspect_pdf_trailer_or_xref_dict(
        true,
        &[b"<<", b"/Size", b"5", b"/Encrypt", b"2", b"0", b"R", b">>"],
        &mut refs,
        &mut inline,
    );
    assert_eq!(refs, vec![(2, 0)]);
    assert!(!inline);

    // Positive end-to-end encrypted PDF container -> EncryptedPayload & EncryptedBlob
    let stream_cipher = pseudo_ciphertext(1024, 0x77);
    let mut enc_pdf = Vec::new();
    enc_pdf
        .extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Length 1024 >>\nstream\n");
    enc_pdf.extend_from_slice(&stream_cipher);
    enc_pdf.extend_from_slice(
        b"\nendstream\nendobj\n2 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\ntrailer\n<< /Size 3 /Root 1 0 R /Encrypt 2 0 R >>\n%%EOF\n",
    );
    match pdf::inspect_pdf_container(&enc_pdf) {
        ContainerVerdict::EncryptedPayload(extracted) => {
            assert_eq!(extracted.as_ref(), stream_cipher.as_slice());
        }
        other => panic!(
            "expected EncryptedPayload for valid encrypted PDF, got {other:?}"
        ),
    }
    assert_eq!(
        check_payload_security_status(&buf_from(&enc_pdf), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Negative 1: `/StmF /Identity` stream-filter bypass rejected as unencrypted PDF Document
    let mut identity_pdf = Vec::new();
    identity_pdf
        .extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Length 1024 >>\nstream\n");
    identity_pdf.extend_from_slice(&stream_cipher);
    identity_pdf.extend_from_slice(
        b"\nendstream\nendobj\n2 0 obj\n<< /Filter /Standard /V 4 /R 4 /StmF /Identity /StrF /StdCF >>\nendobj\ntrailer\n<< /Size 3 /Root 1 0 R /Encrypt 2 0 R >>\n%%EOF\n",
    );
    assert_eq!(
        pdf::inspect_pdf_container(&identity_pdf),
        ContainerVerdict::Unencrypted("PDF Document")
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&identity_pdf), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document")
    );

    // Negative 2: Post-`%%EOF` non-whitespace plaintext stuffing rejected
    let mut stuffed_pdf = enc_pdf.clone();
    stuffed_pdf.extend_from_slice(b"PLAINTEXT_AFTER_EOF");
    assert_eq!(
        pdf::inspect_pdf_container(&stuffed_pdf),
        ContainerVerdict::Unencrypted("PDF Document")
    );
}

#[test]
fn test_archives_7z_rar_and_zip_verdicts_positive_and_negative() {
    // 1. 7z positive (encoded header 0x17 with 06 F1 07 01 AES codec ID) vs negative (unencrypted header)
    let packed = pseudo_ciphertext(512, 0x37);
    let nh_bytes = [
        0x17u8, 0x06, 0x80, 0x01, 0x09, 0x06, 0xF1, 0x07, 0x01, 0x0A, 0x01,
        0x00,
    ];
    let mut seven_z = Vec::new();
    seven_z
        .extend_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
    seven_z.extend_from_slice(&[0u8; 4]); // start header CRC
    seven_z.extend_from_slice(&(packed.len() as u64).to_le_bytes());
    seven_z.extend_from_slice(&(nh_bytes.len() as u64).to_le_bytes());
    seven_z.extend_from_slice(&[0u8; 4]); // next header CRC
    seven_z.extend_from_slice(&packed);
    seven_z.extend_from_slice(&nh_bytes);
    assert_eq!(
        archives::inspect_7z_container(&seven_z),
        ContainerVerdict::EncryptedPayload(Cow::Borrowed(&packed))
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&seven_z), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    let mut plain_7z = seven_z.clone();
    let nh_off = 32 + packed.len();
    plain_7z[nh_off..].fill(0x01); // strip 06 F1 07 01 AES codec marker
    assert_eq!(
        archives::inspect_7z_container(&plain_7z),
        ContainerVerdict::Unencrypted("Bare 7z Archive")
    );

    // 2. RAR4 & RAR5 positive (header-encrypted) vs negative (unencrypted file header)
    let rar_cipher = pseudo_ciphertext(512, 0x52);
    let mut rar4_enc = b"Rar!\x1A\x07\x00".to_vec();
    rar4_enc.extend_from_slice(&[0x00, 0x00, 0x73]); // CRC + MAIN_HEAD (0x73)
    rar4_enc.extend_from_slice(&0x0080u16.to_le_bytes()); // MHD_PASSWORD
    rar4_enc.extend_from_slice(&13u16.to_le_bytes());
    rar4_enc.extend_from_slice(&[0u8; 6]);
    rar4_enc.extend_from_slice(&rar_cipher);
    assert!(archives::inspect_rar_container(&rar4_enc).is_encrypted());

    let mut rar5_enc = b"Rar!\x1A\x07\x01\x00".to_vec();
    rar5_enc.extend_from_slice(&[0, 0, 0, 0]); // CRC32
    rar5_enc.push(4); // header_size = 4
    rar5_enc.push(4); // header_type = 4 ( Archive encryption header )
    rar5_enc.push(0); // header_flags = 0
    rar5_enc.extend_from_slice(&[0x00, 0x0F]); // encryption version + flags
    rar5_enc.extend_from_slice(&rar_cipher);
    assert!(archives::inspect_rar_container(&rar5_enc).is_encrypted());

    let mut rar4_plain = b"Rar!\x1A\x07\x00".to_vec();
    rar4_plain.extend_from_slice(&[0x00, 0x00, 0x73, 0x00, 0x00]); // MAIN_HEAD without 0x0080
    rar4_plain.extend_from_slice(&13u16.to_le_bytes());
    rar4_plain.extend_from_slice(&[0u8; 6]);
    // Unencrypted FILE_HEAD (0x74) without 0x0004 password flag
    rar4_plain.extend_from_slice(&[0x00, 0x00, 0x74, 0x00, 0x00]);
    rar4_plain.extend_from_slice(&32u16.to_le_bytes());
    rar4_plain.extend_from_slice(&(rar_cipher.len() as u32).to_le_bytes());
    rar4_plain.extend_from_slice(&[0u8; 21]);
    rar4_plain.extend_from_slice(&rar_cipher);
    assert_eq!(
        archives::inspect_rar_container(&rar4_plain),
        ContainerVerdict::NotMatched
    );

    let mut rar5_plain = b"Rar!\x1A\x07\x01\x00".to_vec();
    rar5_plain.extend_from_slice(&[0, 0, 0, 0, 4, 2, 0, 0, 0]); // header_type = 2 (unencrypted file)
    rar5_plain.extend_from_slice(&rar_cipher);
    assert_eq!(
        archives::inspect_rar_container(&rar5_plain),
        ContainerVerdict::NotMatched
    );

    // 3. ZIP: <30B EncryptedHeaderOnly, <14B spanned Unencrypted, and full WinZip-AES EncryptedPayload
    let short_enc_zip = [
        0x50, 0x4B, 0x03, 0x04, 20, 0, 0x01, 0x00, 99, 0x00, 0, 0, 0, 0,
    ];
    assert_eq!(
        archives::inspect_zip_container(&short_enc_zip),
        ContainerVerdict::EncryptedHeaderOnly
    );
    let tiny_spanned_zip = [
        0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04, 20, 0, 0x01, 0x00,
    ];
    assert_eq!(
        archives::inspect_zip_container(&tiny_spanned_zip),
        ContainerVerdict::Unencrypted("Unencrypted Zip Archive")
    );

    let zip_cipher = pseudo_ciphertext(512, 0x5A);
    let fname = b"secret.bin";
    let aes_extra: [u8; 11] = [
        0x01, 0x99, 0x07,
        0x00, // 0x9901 WinZip AES extra header (7 bytes)
        0x02, 0x00, // AE-2
        b'A', b'E', 0x03, // AES-256
        0x08, 0x00, // underlying deflate
    ];
    let mut wz_zip = Vec::new();
    // Local File Header
    wz_zip.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04, 51, 0, 0x01, 0x00]);
    wz_zip.extend_from_slice(&99u16.to_le_bytes());
    wz_zip.extend_from_slice(&[0u8; 8]); // mtime/mdate/crc
    wz_zip.extend_from_slice(&(zip_cipher.len() as u32).to_le_bytes());
    wz_zip.extend_from_slice(&(zip_cipher.len() as u32).to_le_bytes());
    wz_zip.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    wz_zip.extend_from_slice(&(aes_extra.len() as u16).to_le_bytes());
    wz_zip.extend_from_slice(fname);
    wz_zip.extend_from_slice(&aes_extra);
    wz_zip.extend_from_slice(&zip_cipher);
    // Central Directory Header
    let cd_offset = wz_zip.len() as u32;
    wz_zip
        .extend_from_slice(&[0x50, 0x4B, 0x01, 0x02, 51, 0, 51, 0, 0x01, 0x00]);
    wz_zip.extend_from_slice(&99u16.to_le_bytes());
    wz_zip.extend_from_slice(&[0u8; 8]);
    wz_zip.extend_from_slice(&(zip_cipher.len() as u32).to_le_bytes());
    wz_zip.extend_from_slice(&(zip_cipher.len() as u32).to_le_bytes());
    wz_zip.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    wz_zip.extend_from_slice(&(aes_extra.len() as u16).to_le_bytes());
    wz_zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
    wz_zip.extend_from_slice(&[0u8; 12]); // disk/attrs/local offset
    wz_zip.extend_from_slice(fname);
    wz_zip.extend_from_slice(&aes_extra);
    let cd_size = (wz_zip.len() as u32) - cd_offset;
    // EOCD
    wz_zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0]);
    wz_zip.extend_from_slice(&1u16.to_le_bytes());
    wz_zip.extend_from_slice(&1u16.to_le_bytes());
    wz_zip.extend_from_slice(&cd_size.to_le_bytes());
    wz_zip.extend_from_slice(&cd_offset.to_le_bytes());
    wz_zip.extend_from_slice(&0u16.to_le_bytes());

    assert_eq!(
        archives::inspect_zip_container(&wz_zip),
        ContainerVerdict::EncryptedPayload(Cow::Owned(zip_cipher.clone()))
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&wz_zip), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Negative >=30B ZIP: clearing encryption bit & WinZip-AES method yields Unencrypted Zip Archive
    let mut plain_zip = wz_zip.clone();
    plain_zip[6..8].copy_from_slice(&0u16.to_le_bytes());
    plain_zip[8..10].copy_from_slice(&8u16.to_le_bytes());
    assert_eq!(
        archives::inspect_zip_container(&plain_zip),
        ContainerVerdict::Unencrypted("Unencrypted Zip Archive")
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&plain_zip), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("Unencrypted Zip Archive")
    );

    // 4. ODF/EPUB manifest-encrypted container positive & negative
    fn push_stored_lfh(out: &mut Vec<u8>, name: &[u8], body: &[u8]) {
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04, 20, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&[0u8; 8]); // mtime/mdate/crc
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(body);
    }
    fn push_stored_cd(out: &mut Vec<u8>, name: &[u8], body_len: usize) {
        out.extend_from_slice(&[
            0x50, 0x4B, 0x01, 0x02, 20, 0, 20, 0, 0, 0, 0, 0,
        ]);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&(body_len as u32).to_le_bytes());
        out.extend_from_slice(&(body_len as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 12]);
        out.extend_from_slice(name);
    }
    fn finish_eocd(out: &mut Vec<u8>, count: u16, cd_off: u32) {
        let cd_sz = (out.len() as u32) - cd_off;
        out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0]);
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
    }

    let odf_mime = b"application/vnd.oasis.opendocument.text";
    let enc_manifest = b"<?xml version=\"1.0\"?><manifest:manifest><manifest:encryption-data/></manifest:manifest>";
    let odf_cipher = pseudo_ciphertext(512, 0x4F);
    let mut odf_enc = Vec::new();
    push_stored_lfh(&mut odf_enc, b"mimetype", odf_mime);
    push_stored_lfh(&mut odf_enc, b"META-INF/manifest.xml", enc_manifest);
    push_stored_lfh(&mut odf_enc, b"content.xml", &odf_cipher);
    let odf_cd = odf_enc.len() as u32;
    push_stored_cd(&mut odf_enc, b"mimetype", odf_mime.len());
    push_stored_cd(&mut odf_enc, b"META-INF/manifest.xml", enc_manifest.len());
    push_stored_cd(&mut odf_enc, b"content.xml", odf_cipher.len());
    finish_eocd(&mut odf_enc, 3, odf_cd);

    assert!(archives::has_odf_or_epub_encryption_manifest(&odf_enc));
    assert_eq!(
        archives::inspect_zip_container(&odf_enc),
        ContainerVerdict::EncryptedPayload(Cow::Owned(odf_cipher.clone()))
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&odf_enc), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Negative ODF: manifest without encryption-data tags rejected as Unencrypted Zip Archive
    let plain_manifest =
        b"<?xml version=\"1.0\"?><manifest:manifest></manifest:manifest>";
    let mut odf_plain = Vec::new();
    push_stored_lfh(&mut odf_plain, b"mimetype", odf_mime);
    push_stored_lfh(&mut odf_plain, b"META-INF/manifest.xml", plain_manifest);
    push_stored_lfh(&mut odf_plain, b"content.xml", &odf_cipher);
    let odf_plain_cd = odf_plain.len() as u32;
    push_stored_cd(&mut odf_plain, b"mimetype", odf_mime.len());
    push_stored_cd(
        &mut odf_plain,
        b"META-INF/manifest.xml",
        plain_manifest.len(),
    );
    push_stored_cd(&mut odf_plain, b"content.xml", odf_cipher.len());
    finish_eocd(&mut odf_plain, 3, odf_plain_cd);

    assert!(!archives::has_odf_or_epub_encryption_manifest(&odf_plain));
    assert_eq!(
        archives::inspect_zip_container(&odf_plain),
        ContainerVerdict::Unencrypted("Unencrypted Zip Archive")
    );
}

#[test]
fn test_office_ole2_and_cms_verdicts_positive_and_negative() {
    // 1. OLE2 positive (`EncryptionInfo` + `EncryptedPackage` directory entries + ciphertext sector)
    let mut ole2 = vec![0u8; 512];
    ole2[..8]
        .copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    let mut dir_sector = vec![0u8; 512];
    let enc_info = b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0";
    dir_sector[..enc_info.len()].copy_from_slice(enc_info);
    dir_sector[64..66]
        .copy_from_slice(&((enc_info.len() + 2) as u16).to_le_bytes());
    dir_sector[66] = 2; // stream
    dir_sector[67] = 1;
    let enc_pkg = b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0";
    dir_sector[128..128 + enc_pkg.len()].copy_from_slice(enc_pkg);
    dir_sector[128 + 64..128 + 66]
        .copy_from_slice(&((enc_pkg.len() + 2) as u16).to_le_bytes());
    dir_sector[128 + 66] = 2;
    dir_sector[128 + 67] = 1;
    ole2.extend_from_slice(&dir_sector);
    let ole2_cipher = pseudo_ciphertext(1024, 0xD0);
    ole2.extend_from_slice(&ole2_cipher);

    assert_eq!(
        office_cms::inspect_ole2_container(&ole2),
        ContainerVerdict::EncryptedPayload(Cow::Owned(ole2_cipher))
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&ole2), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Negative OLE2: unencrypted WordDocument directory without encryption flag
    let mut plain_ole2 = vec![0u8; 512];
    plain_ole2[..8]
        .copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    let mut plain_dir = vec![0u8; 512];
    let word_doc = b"W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t\0";
    plain_dir[..word_doc.len()].copy_from_slice(word_doc);
    plain_dir[64..66]
        .copy_from_slice(&((word_doc.len() + 2) as u16).to_le_bytes());
    plain_dir[66] = 2;
    plain_ole2.extend_from_slice(&plain_dir);
    plain_ole2.extend_from_slice(&pseudo_ciphertext(1024, 0xD1));
    assert_eq!(
        office_cms::inspect_ole2_container(&plain_ole2),
        ContainerVerdict::NotMatched
    );

    // 1b. BIFF8 `Workbook` `FILEPASS` (`0x002F`) positive & negative
    let mut biff_ole2 = vec![0u8; 512];
    biff_ole2[..8]
        .copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    let mut wb_dir = vec![0u8; 512];
    let workbook = b"W\0o\0r\0k\0b\0o\0o\0k\0";
    wb_dir[..workbook.len()].copy_from_slice(workbook);
    wb_dir[64..66]
        .copy_from_slice(&((workbook.len() + 2) as u16).to_le_bytes());
    wb_dir[66] = 2;
    wb_dir[67] = 1;
    let mut biff_sector = pseudo_ciphertext(512, 0xB8);
    // BOF (0x0809, len 16, version 0x0600) + FILEPASS (0x002F, len 8)
    biff_sector[0..6].copy_from_slice(&[0x09, 0x08, 0x10, 0x00, 0x00, 0x06]);
    biff_sector[20..24].copy_from_slice(&[0x2F, 0x00, 0x08, 0x00]);
    assert!(office_cms::has_biff8_filepass_record(&biff_sector));
    biff_ole2.extend_from_slice(&wb_dir);
    biff_ole2.extend_from_slice(&biff_sector);
    biff_ole2.extend_from_slice(&pseudo_ciphertext(1024, 0xB9));
    assert!(office_cms::inspect_ole2_container(&biff_ole2).is_encrypted());
    assert_eq!(
        check_payload_security_status(&buf_from(&biff_ole2), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Negative BIFF8: BOF followed by EOF (0x000A) without FILEPASS
    let mut plain_biff_sector = biff_sector.clone();
    plain_biff_sector[20..24].copy_from_slice(&[0x0A, 0x00, 0x00, 0x00]);
    assert!(!office_cms::has_biff8_filepass_record(&plain_biff_sector));
    let mut plain_biff_ole2 = biff_ole2[..1024].to_vec();
    plain_biff_ole2.extend_from_slice(&plain_biff_sector);
    assert_eq!(
        office_cms::inspect_ole2_container(&plain_biff_ole2),
        ContainerVerdict::NotMatched
    );

    // 2. DER PKCS#7 / CMS positive (`envelopedData`) vs negative (prose stuffing & `signedData`)
    let cms_cipher = pseudo_ciphertext(512, 0x30);
    // EncryptedContentInfo: SEQUENCE { pkcs7-data OID (11B), alg SEQUENCE (11B), [0] IMPLICIT cipher (4 + 512B) }
    let mut eci_body = Vec::new();
    eci_body.extend_from_slice(&[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ]);
    eci_body.extend_from_slice(&[
        0x30, 0x09, 0x06, 0x07, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    ]);
    eci_body.extend_from_slice(&[0x80, 0x82, 0x02, 0x00]);
    eci_body.extend_from_slice(&cms_cipher);

    let mut env_seq_body = vec![0x02, 0x01, 0x00]; // version INTEGER 0
    env_seq_body.extend_from_slice(&[0x31, 0x04, 0x30, 0x02, 0x05, 0x00]); // RecipientInfos SET
    env_seq_body.extend_from_slice(&[
        0x30,
        0x82,
        ((eci_body.len() >> 8) & 0xFF) as u8,
        (eci_body.len() & 0xFF) as u8,
    ]);
    env_seq_body.extend_from_slice(&eci_body);

    let mut env_seq = vec![
        0x30,
        0x82,
        ((env_seq_body.len() >> 8) & 0xFF) as u8,
        (env_seq_body.len() & 0xFF) as u8,
    ];
    env_seq.extend_from_slice(&env_seq_body);

    let mut ctx_a0 = vec![
        0xA0,
        0x82,
        ((env_seq.len() >> 8) & 0xFF) as u8,
        (env_seq.len() & 0xFF) as u8,
    ];
    ctx_a0.extend_from_slice(&env_seq);

    let mut outer_body = vec![
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03,
    ]; // envelopedData OID
    outer_body.extend_from_slice(&ctx_a0);

    let mut cms_der = vec![
        0x30,
        0x82,
        ((outer_body.len() >> 8) & 0xFF) as u8,
        (outer_body.len() & 0xFF) as u8,
    ];
    cms_der.extend_from_slice(&outer_body);

    assert!(office_cms::is_encrypted_cms(&cms_der));
    assert_eq!(
        office_cms::inspect_cms_container(&cms_der),
        ContainerVerdict::EncryptedPayload(Cow::Borrowed(&cms_cipher))
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&cms_der), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Negative CMS 1: flip outer OID last byte from 0x03 (`envelopedData`) to 0x02 (`signedData`)
    let mut signed_cms = cms_der.clone();
    signed_cms[14] = 0x02;
    assert_eq!(
        office_cms::inspect_cms_container(&signed_cms),
        ContainerVerdict::NotMatched
    );

    // Negative CMS 2: ASCII prose stuffing inside `RecipientInfos` SET (>=64B with >=48 ASCII run)
    let mut prose_env_seq_body = vec![0x02, 0x01, 0x00]; // version INTEGER 0
    prose_env_seq_body.extend_from_slice(&[0x31, 72]); // RecipientInfos SET (72 bytes)
    prose_env_seq_body.extend_from_slice(&[b'P'; 72]);
    prose_env_seq_body.extend_from_slice(&[
        0x30,
        0x82,
        ((eci_body.len() >> 8) & 0xFF) as u8,
        (eci_body.len() & 0xFF) as u8,
    ]);
    prose_env_seq_body.extend_from_slice(&eci_body);
    let mut prose_env_seq = vec![
        0x30,
        0x82,
        ((prose_env_seq_body.len() >> 8) & 0xFF) as u8,
        (prose_env_seq_body.len() & 0xFF) as u8,
    ];
    prose_env_seq.extend_from_slice(&prose_env_seq_body);
    let mut prose_ctx = vec![
        0xA0,
        0x82,
        ((prose_env_seq.len() >> 8) & 0xFF) as u8,
        (prose_env_seq.len() & 0xFF) as u8,
    ];
    prose_ctx.extend_from_slice(&prose_env_seq);
    let mut prose_outer = vec![
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03,
    ];
    prose_outer.extend_from_slice(&prose_ctx);
    let mut prose_cms = vec![
        0x30,
        0x82,
        ((prose_outer.len() >> 8) & 0xFF) as u8,
        (prose_outer.len() & 0xFF) as u8,
    ];
    prose_cms.extend_from_slice(&prose_outer);
    assert_eq!(
        office_cms::inspect_cms_container(&prose_cms),
        ContainerVerdict::NotMatched
    );
}

#[test]
fn test_age_envelope_verdicts_positive_and_negative() {
    let age_cipher = pseudo_ciphertext(512, 0x61);
    let header = b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n--- 0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n";
    let mut valid_age = header.to_vec();
    valid_age.extend_from_slice(&age_cipher);

    assert_eq!(
        envelopes::inspect_envelope_container(&valid_age),
        ContainerVerdict::EncryptedPayload(Cow::Borrowed(&age_cipher))
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&valid_age), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Negative 1: Malformed MAC length rejected
    let bad_mac_hdr = b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n--- shortmac\n";
    let mut bad_mac_age = bad_mac_hdr.to_vec();
    bad_mac_age.extend_from_slice(&age_cipher);
    assert_eq!(
        envelopes::inspect_envelope_container(&bad_mac_age),
        ContainerVerdict::NotMatched
    );

    // Negative 2: Stanza header with empty body rejected
    assert!(!envelopes::validate_age_stanza_lines(
        b"-> X25519 arg1\n-> scrypt salt 18\nYWJjZGVmZ2hpamtsbW5vcA"
    ));

    // Positive 2 (`TODO 9.10`): Binary `age` encrypting 0..15 bytes of plaintext (`cipher_len = 16..31`) accepted
    let mut zero_plain_age = header.to_vec();
    zero_plain_age.extend_from_slice(&age_cipher[..16]);
    assert_eq!(
        envelopes::inspect_envelope_container(&zero_plain_age),
        ContainerVerdict::EncryptedPayload(Cow::Borrowed(&age_cipher[..16]))
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&zero_plain_age), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let mut small_24_age = header.to_vec();
    small_24_age.extend_from_slice(&age_cipher[..24]);
    assert_eq!(
        envelopes::inspect_envelope_container(&small_24_age),
        ContainerVerdict::EncryptedPayload(Cow::Borrowed(&age_cipher[..24]))
    );

    // Negative 3: Ciphertext < 16 bytes (< 16B Poly1305 tag) rejected
    let mut tiny_cipher_age = header.to_vec();
    tiny_cipher_age.extend_from_slice(&age_cipher[..15]);
    assert_eq!(
        envelopes::inspect_envelope_container(&tiny_cipher_age),
        ContainerVerdict::NotMatched
    );
}

fn encode_test_b64(bytes: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alpha = if url_safe { URL } else { STD };
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(alpha[(b0 >> 2) as usize] as char);
        out.push(alpha[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(alpha[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alpha[(b2 & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn wrap_b64_lines(b64: &str, width: usize) -> String {
    let mut out = String::with_capacity(b64.len() + b64.len() / width + 2);
    for chunk in b64.as_bytes().chunks(width) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out
}

#[test]
fn test_armored_age_and_openpgp_envelopes_positive_and_negative() {
    let age_hdr = b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n--- 0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n";
    let mut bin_age_16 = age_hdr.to_vec();
    bin_age_16.extend_from_slice(&pseudo_ciphertext(16, 91001));
    let armored_age_16 = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\n{}-----END AGE ENCRYPTED FILE-----\n",
        wrap_b64_lines(&encode_test_b64(&bin_age_16, false, false), 64)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(armored_age_16.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob,
        "PEM-armored age encrypting 0B plaintext (16B Poly1305 tag) must pass"
    );

    // > 256 KiB PEM-armored age with TailEntropyScanner
    let mut bin_age_large = age_hdr.to_vec();
    bin_age_large.extend_from_slice(&pseudo_ciphertext(240_000, 91002));
    let armored_age_large = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\n{}-----END AGE ENCRYPTED FILE-----\n",
        wrap_b64_lines(&encode_test_b64(&bin_age_large, false, false), 64)
    );
    assert!(armored_age_large.len() > HEAD_INSPECTION_BYTES);
    let large_age_bytes = armored_age_large.as_bytes();
    let head_age = buf_from(&large_age_bytes[..HEAD_INSPECTION_BYTES]);
    let mut age_scanner = TailEntropyScanner::new();
    for ch in large_age_bytes.chunks(17_389) {
        age_scanner.push_chunk(ch);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &head_age,
            &age_scanner,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true)
    );

    // Negative armored age: plaintext body, post-END stuffing, and >256 KiB tail prose stuffing
    let mut spoof_bin_age = age_hdr.to_vec();
    spoof_bin_age
        .extend_from_slice(b"Plaintext payload inside armored age body!!");
    let spoof_armored_age = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\n{}-----END AGE ENCRYPTED FILE-----\n",
        wrap_b64_lines(&encode_test_b64(&spoof_bin_age, false, false), 64)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(spoof_armored_age.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::LowEntropyUnencrypted
    );

    let mut post_end_age = armored_age_16.clone();
    post_end_age.push_str("Trailing smuggled plaintext after END AGE!");
    assert_eq!(
        check_payload_security_status(&buf_from(post_end_age.as_bytes()), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("ASCII-Armored Age File")
    );

    let mut bad_tail_scanner = age_scanner.clone();
    bad_tail_scanner
        .push_chunk(b"\nPlaintext appended after >256 KiB armored age!");
    assert!(!bad_tail_scanner.is_tail_encrypted(&head_age));

    // OpenPGP positive 1: SKESK v4 (tag 3 = 0xC3) + SEIPD v1 (tag 18 = 0xD2) in both binary & ASCII armor
    let mut pgp_skesk_seipd = vec![
        0xC3, 13, 4, 9, 3,
        8, // new-format Tag 3 len=13, v4, AES-256(9), IteratedS2K(3), SHA256(8)
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, // 8B salt
        0xFF, // count
    ];
    let pgp_cipher = pseudo_ciphertext(96, 91003);
    pgp_skesk_seipd.extend_from_slice(&[
        0xD2,
        (1 + pgp_cipher.len()) as u8,
        0x01,
    ]);
    pgp_skesk_seipd.extend_from_slice(&pgp_cipher);

    assert_eq!(
        check_payload_security_status(&buf_from(&pgp_skesk_seipd), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Small binary OpenPGP SKESK+SEIPD must pass"
    );

    let armored_pgp = format!(
        "-----BEGIN PGP MESSAGE-----\nVersion: GnuPG v2\n\n{}=AbCd\n-----END PGP MESSAGE-----\n",
        wrap_b64_lines(&encode_test_b64(&pgp_skesk_seipd, false, true), 64)
    );
    assert_eq!(
        check_payload_security_status(&buf_from(armored_pgp.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "ASCII-armored OpenPGP message with Version header and CRC24 must pass"
    );

    // OpenPGP positive 2: GnuPG 2.4 PKESK v3 (RFC 6637 §8 Curve25519 ECDH = alg 18) + Tag 20 OCB AEAD with partial body length
    // Real PKESK v3 alg=18 layout: version(1)=3 + key_id(8) + alg(1)=18 + MPI bitlen `[0x01, 0x07]` (263 bits => 33B `0x40 || X25519`) + 1B wrapped_len(40) + 40B AES-KW (`13 + 33 + 40 = 86`).
    let mut ephem_cv25519 = vec![0x40];
    ephem_cv25519.extend_from_slice(&pseudo_ciphertext(32, 91004));
    let wrapped_kw = pseudo_ciphertext(40, 91007);
    let mut pgp_aead_partial = vec![0xC1, 86, 3]; // PKESK v3 len=86
    pgp_aead_partial.extend_from_slice(&[0x11; 8]); // key id
    pgp_aead_partial.push(18); // ECDH
    pgp_aead_partial.extend_from_slice(&[0x01, 0x07]); // 263-bit MPI header -> 33 bytes
    pgp_aead_partial.extend_from_slice(&ephem_cv25519);
    pgp_aead_partial.push(40); // AES-KW wrapped session key length
    pgp_aead_partial.extend_from_slice(&wrapped_kw);
    // Tag 20 (0xD4) with partial chunk 512B (0xE9 => 1 << 9 = 512) + final chunk 64B
    pgp_aead_partial.extend_from_slice(&[0xD4, 0xE9]);
    let mut aead_chunk1 = vec![1, 9, 2, 6]; // v1, AES-256, OCB, chunk_size=6
    aead_chunk1.extend_from_slice(&pseudo_ciphertext(508, 91005));
    pgp_aead_partial.extend_from_slice(&aead_chunk1);
    pgp_aead_partial.push(64); // final 64-byte chunk
    pgp_aead_partial.extend_from_slice(&pseudo_ciphertext(64, 91006));
    let armored_pgp_aead = format!(
        "-----BEGIN PGP MESSAGE-----\n\n{}-----END PGP MESSAGE-----\n",
        wrap_b64_lines(&encode_test_b64(&pgp_aead_partial, false, true), 60)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(armored_pgp_aead.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob,
        "Headerless CRC-free RFC 9580 / GnuPG 2.4 Tag-20 partial-length armored PGP must pass"
    );

    // OpenPGP negatives: Literal Data (Tag 11 = 0xCB), PGP SIGNED MESSAGE, Comment prose stuffing
    let mut pgp_literal = vec![0xCB, 32, b'b', 4];
    pgp_literal.extend_from_slice(b"file\0\0\0\0Unencrypted literal body");
    let armored_literal = format!(
        "-----BEGIN PGP MESSAGE-----\n\n{}-----END PGP MESSAGE-----\n",
        wrap_b64_lines(&encode_test_b64(&pgp_literal, false, true), 64)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(armored_literal.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::UnencryptedPlaintext("OpenPGP Message"),
        "Unencrypted Literal Data inside BEGIN PGP MESSAGE must be rejected"
    );

    let clearsigned = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nPlaintext message\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n";
    assert_eq!(
        check_payload_security_status(&buf_from(clearsigned), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext(
            "OpenPGP Cleartext/Key Block"
        )
    );

    let comment_stuffed_pgp = format!(
        "-----BEGIN PGP MESSAGE-----\nComment: This comment smuggles more than six words of unencrypted English prose\n\n{}-----END PGP MESSAGE-----\n",
        wrap_b64_lines(&encode_test_b64(&pgp_skesk_seipd, false, true), 64)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(comment_stuffed_pgp.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::UnencryptedPlaintext("OpenPGP Message")
    );
}

#[test]
fn test_backup_kdf_envelopes_and_repo_markers_positive_and_negative() {
    // 1. restic key JSON
    let salt_64 = encode_test_b64(&pseudo_ciphertext(64, 91010), false, true);
    let data_192 = encode_test_b64(&pseudo_ciphertext(192, 91011), false, true);
    let restic_key = format!(
        r#"{{"created":"2026-11-26T20:00:00.123456789Z","username":"backup","hostname":"nas01","kdf":"scrypt","N":32768,"r":8,"p":1,"salt":"{salt_64}","data":"{data_192}"}}"#
    );
    assert_eq!(
        check_payload_security_status(&buf_from(restic_key.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let restic_smuggled = format!(
        r#"{{"created":"2026-11-26T20:00:00Z","username":"smuggled prose with four spaces","kdf":"scrypt","N":32768,"r":8,"p":1,"salt":"{salt_64}","data":"{data_192}"}}"#
    );
    assert_ne!(
        check_payload_security_status(
            &buf_from(restic_smuggled.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob
    );

    // 2. kopia.repository & kopia.blobcfg JSON
    let uid_32 = encode_test_b64(&pseudo_ciphertext(32, 91012), false, true);
    let fmt_160 = encode_test_b64(&pseudo_ciphertext(160, 91013), false, true);
    let kopia_repo = format!(
        r#"{{"tool":"https://github.com/kopia/kopia","buildVersion":"0.17.0","keyDerivationAlgorithm":"scrypt-65536-8-1","uniqueID":"{uid_32}","version":"1","encryptionAlgorithm":"AES256_GCM_HMAC_SHA256","encryptedFormatBytes":"{fmt_160}"}}"#
    );
    assert_eq!(
        check_payload_security_status(&buf_from(kopia_repo.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let kopia_blobcfg = format!(
        r#"{{"tool":"https://github.com/kopia/kopia","version":"1","encryptionAlgorithm":"CHACHA20_POLY1305_HMAC_SHA256","encryptedBlock":"{fmt_160}"}}"#
    );
    assert_eq!(
        check_payload_security_status(&buf_from(kopia_blobcfg.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let kopia_unenc = format!(
        r#"{{"tool":"https://github.com/kopia/kopia","keyDerivationAlgorithm":"scrypt-65536-8-1","uniqueID":"{uid_32}","version":"1","encryptionAlgorithm":"NONE","encryptedFormatBytes":"{fmt_160}"}}"#
    );
    assert_ne!(
        check_payload_security_status(&buf_from(kopia_unenc.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // 3. Cryptomator masterkey.cryptomator, vault.cryptomator JWT, and 36B dir.c9r
    let cm_salt = encode_test_b64(&pseudo_ciphertext(16, 91014), false, true);
    let cm_pk = encode_test_b64(&pseudo_ciphertext(40, 91015), false, true);
    let cm_hk = encode_test_b64(&pseudo_ciphertext(40, 91016), false, true);
    let cm_mac = encode_test_b64(&pseudo_ciphertext(32, 91017), false, true);
    let masterkey = format!(
        r#"{{"version":999,"scryptSalt":"{cm_salt}","scryptCostParam":32768,"scryptBlockSize":8,"primaryMasterKey":"{cm_pk}","hmacMasterKey":"{cm_hk}","versionMac":"{cm_mac}"}}"#
    );
    assert_eq!(
        check_payload_security_status(&buf_from(masterkey.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    let jwt_hdr = encode_test_b64(
        br#"{"kid":"masterkeyfile:masterkey.cryptomator","typ":"JWT","alg":"HS256"}"#,
        true,
        false,
    );
    let jwt_pay = encode_test_b64(
        br#"{"jti":"f47ac10b-58cc-4372-a567-0e02b2c3d479","format":8,"cipherCombo":"SIV_GCM","shorteningThreshold":220}"#,
        true,
        false,
    );
    let jwt_sig = encode_test_b64(&pseudo_ciphertext(32, 91018), true, false);
    let vault_jwt = format!("{jwt_hdr}.{jwt_pay}.{jwt_sig}");
    assert_eq!(
        check_payload_security_status(&buf_from(vault_jwt.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let generic_web_jwt = format!(
        "{}.{}.{jwt_sig}",
        encode_test_b64(
            br#"{"alg":"HS256","typ":"JWT","kid":"web-key"}"#,
            true,
            false
        ),
        encode_test_b64(
            br#"{"sub":"alice","note":"plaintext user jwt"}"#,
            true,
            false
        ),
    );
    assert_ne!(
        check_payload_security_status(
            &buf_from(generic_web_jwt.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob,
        "Non-Cryptomator arbitrary JWT claims must be rejected"
    );

    for valid_dir_uuid in [
        "a47ac10b-58cc-4372-a567-0e02b2c3d479",
        "e91b23c4-78de-4f01-9a23-456789abcdef",
        "f47ac10b-58cc-4372-a567-0e02b2c3d479\n",
    ] {
        assert_eq!(
            check_payload_security_status(
                &buf_from(valid_dir_uuid.as_bytes()),
                7.9
            ),
            PayloadSecurityStatus::EncryptedBlob,
            "Valid Cryptomator 36B dir.c9r UUIDv4 ({valid_dir_uuid:?}) must pass"
        );
    }
    for bad_uuid in [
        "00000000-0000-4000-8000-000000000000",
        "f47ac10b-58cc-1372-a567-0e02b2c3d479", // UUIDv1, not v4
    ] {
        assert_ne!(
            check_payload_security_status(&buf_from(bad_uuid.as_bytes()), 7.9),
            PayloadSecurityStatus::EncryptedBlob
        );
    }

    // 4. Borg repokey config (Borg 1.1 PBKDF2-SHA256 & Borg 1.4 Argon2id MessagePack KDF maps) + key-scoped markers
    let build_borg_pbkdf2_msgpack =
        |salt: &[u8], hash: &[u8], data: &[u8]| -> Vec<u8> {
            let mut m = vec![0x86];
            m.extend_from_slice(b"\xa9algorithm\xa6sha256");
            m.extend_from_slice(b"\xa4data\xc4");
            m.push(data.len() as u8);
            m.extend_from_slice(data);
            m.extend_from_slice(b"\xa4hash\xc4");
            m.push(hash.len() as u8);
            m.extend_from_slice(hash);
            m.extend_from_slice(b"\xaaiterations\xce\x00\x01\x86\xa0");
            m.extend_from_slice(b"\xa4salt\xc4");
            m.push(salt.len() as u8);
            m.extend_from_slice(salt);
            m.extend_from_slice(b"\xa7version\x01");
            m
        };
    let borg_id_hex = hex::encode(pseudo_ciphertext(32, 91019));
    let mut borg_key_raw = format!("BORG_KEY {borg_id_hex}\n").into_bytes();
    borg_key_raw.extend_from_slice(&build_borg_pbkdf2_msgpack(
        &pseudo_ciphertext(32, 91020),
        &pseudo_ciphertext(32, 91021),
        &pseudo_ciphertext(160, 91022),
    ));
    let borg_key_b64 = encode_test_b64(&borg_key_raw, false, true);
    let borg_cfg = format!(
        "[repository]\nversion = 1\nsegments_per_dir = 1000\nmax_segment_size = 524288000\nappend_only = 0\nstorage_quota = 0\nadditional_free_space = 0\nid = {borg_id_hex}\nkey = {}\n \t{}\n",
        &borg_key_b64[..64],
        &borg_key_b64[64..]
    );
    assert_eq!(
        check_payload_security_status(&buf_from(borg_cfg.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let borg_unenc_cfg = format!(
        "[repository]\nversion = 1\nsegments_per_dir = 1000\nid = {borg_id_hex}\n"
    );
    assert_ne!(
        check_payload_security_status(
            &buf_from(borg_unenc_cfg.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob,
        "Unencrypted Borg config (missing key) must be rejected"
    );

    assert!(super::is_permitted_key_scoped_repo_marker("dir/", b"", 0));
    assert!(!super::is_permitted_key_scoped_repo_marker(
        "file.txt", b"", 0
    ));
    assert!(!super::is_permitted_key_scoped_repo_marker("dir/", b"x", 1));
    let borg_readme =
        b"This is a Borg Backup repository.\nSee https://borgbackup.readthedocs.io/\n";
    assert!(super::is_permitted_key_scoped_repo_marker(
        "repo/README",
        borg_readme,
        borg_readme.len() as u64
    ));
    assert!(!super::is_permitted_key_scoped_repo_marker(
        "repo/notes.txt",
        borg_readme,
        borg_readme.len() as u64
    ));
    for real_borg_nonce in [
        b"0000000010000000".as_slice(),
        b"0000000020000000\n".as_slice(),
        b"9f86d081884c7d65\n".as_slice(),
    ] {
        assert!(
            super::is_permitted_key_scoped_repo_marker(
                "repo/nonce",
                real_borg_nonce,
                real_borg_nonce.len() as u64
            ),
            "Real Borg 64-bit reservation nonce {:?} must pass",
            std::str::from_utf8(real_borg_nonce)
        );
    }
    for bad_nonce in [
        b"0000000000000000".as_slice(),
        b"deadbeefcafebabe".as_slice(),
    ] {
        assert!(!super::is_permitted_key_scoped_repo_marker(
            "repo/nonce",
            bad_nonce,
            bad_nonce.len() as u64
        ));
    }
}

#[test]
fn test_pdf_encrypted_strings_and_large_eof_trailer_scanner_positive_and_negative()
 {
    // 1. TailEntropyScanner 64 KiB circular ring buffer wraparound check
    let full_320k = pseudo_ciphertext(330_000, 91030);
    let mut ring_scanner = TailEntropyScanner::new();
    for ch in full_320k.chunks(13_337) {
        ring_scanner.push_chunk(ch);
    }
    assert_eq!(ring_scanner.total_bytes(), 330_000);
    assert_eq!(
        ring_scanner.tail_bytes().as_ref(),
        &full_320k[full_320k.len() - super::TAIL_RING_BYTES..]
    );

    // 2. < 256 KiB encrypted PDF with > 2,048 bytes (~5 KiB) of encrypted bookmark/Info hex & literal strings
    let enc_str_hex_1 = hex::encode(pseudo_ciphertext(1800, 91031));
    let enc_str_hex_2 = hex::encode(pseudo_ciphertext(1800, 91032));
    let mut escaped_lit = Vec::new();
    for &b in &pseudo_ciphertext(1600, 91033) {
        match b {
            b'(' | b')' | b'\\' => {
                escaped_lit.push(b'\\');
                escaped_lit.push(b);
            }
            b'\r' => escaped_lit.extend_from_slice(b"\\r"),
            _ => escaped_lit.push(b),
        }
    }
    let mut pdf_many_enc_strings =
        b"%PDF-1.7\n1 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 /StmF /StdCF /StrF /StdCF >>\nendobj\n2 0 obj\n<< /Title <".to_vec();
    pdf_many_enc_strings.extend_from_slice(enc_str_hex_1.as_bytes());
    pdf_many_enc_strings.extend_from_slice(b"> /Subject <");
    pdf_many_enc_strings.extend_from_slice(enc_str_hex_2.as_bytes());
    pdf_many_enc_strings.extend_from_slice(b"> /Keywords (");
    pdf_many_enc_strings.extend_from_slice(&escaped_lit);
    pdf_many_enc_strings.extend_from_slice(
        b") >>\nendobj\n3 0 obj\n<< /Length 8192 >>\nstream\n",
    );
    pdf_many_enc_strings.extend_from_slice(&pseudo_ciphertext(8192, 91034));
    pdf_many_enc_strings.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Size 4 /Root 2 0 R /Encrypt 1 0 R >>\n%%EOF\n",
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&pdf_many_enc_strings), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "<256 KiB encrypted PDF with >2,048B of encrypted strings must be accepted"
    );

    // Negative: > 2,048 bytes of short (45-byte) unencrypted ASCII prose strings smuggled across 60 entries
    let mut pdf_short_prose_strings =
        b"%PDF-1.7\n1 0 obj << /Filter /Standard /V 5 /R 6 >> endobj\n2 0 obj << ".to_vec();
    for idx in 0..60 {
        pdf_short_prose_strings.extend_from_slice(
            format!(
                "/K{idx} (Short unencrypted English prose segment #{idx:02}!) "
            )
            .as_bytes(),
        );
    }
    pdf_short_prose_strings
        .extend_from_slice(b">>\nendobj\n3 0 obj << /Length 4096 >>\nstream\n");
    pdf_short_prose_strings.extend_from_slice(&pseudo_ciphertext(4096, 91035));
    pdf_short_prose_strings
        .extend_from_slice(b"\nendstream\nendobj\ntrailer << /Root 2 0 R /Encrypt 1 0 R >>\n%%EOF\n");
    assert_eq!(
        check_payload_security_status(&buf_from(&pdf_short_prose_strings), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document"),
        "PDF with >2,048B of multi-string unencrypted prose must be rejected"
    );

    // 3. > 256 KiB non-linearized encrypted PDF (classic xref + trailer /Encrypt at EOF)
    let mut nonlin_pdf =
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Length 340000 >>\nstream\n".to_vec();
    nonlin_pdf.extend_from_slice(&pseudo_ciphertext(340_000, 91036));
    nonlin_pdf.extend_from_slice(
        b"\nendstream\nendobj\n42 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 /StmF /StdCF /StrF /StdCF >>\nendobj\nxref\n0 43\n0000000000 65535 f \ntrailer\n<< /Size 43 /Root 1 0 R /Encrypt 42 0 R >>\nstartxref\n340150\n%%EOF\n",
    );
    assert!(nonlin_pdf.len() > HEAD_INSPECTION_BYTES + super::TAIL_RING_BYTES);
    let head_nonlin = buf_from(&nonlin_pdf[..HEAD_INSPECTION_BYTES]);
    let mut nonlin_scanner = TailEntropyScanner::new();
    for ch in nonlin_pdf.chunks(16_384) {
        nonlin_scanner.push_chunk(ch);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &head_nonlin,
            &nonlin_scanner,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        ">256 KiB non-linearized encrypted PDF with EOF trailer /Encrypt must pass"
    );

    // 4. > 256 KiB non-linearized encrypted PDF with /Type /XRef stream at EOF and /Encrypt obj in middle gap
    let mut xref_stm_pdf =
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Length 275000 >>\nstream\n".to_vec();
    xref_stm_pdf.extend_from_slice(&pseudo_ciphertext(275_000, 91037));
    xref_stm_pdf.extend_from_slice(
        b"\nendstream\nendobj\n9 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n10 0 obj\n<< /Length 90000 >>\nstream\n",
    );
    xref_stm_pdf.extend_from_slice(&pseudo_ciphertext(90_000, 91038));
    xref_stm_pdf.extend_from_slice(
        b"\nendstream\nendobj\n11 0 obj\n<< /Type /XRef /Size 12 /Root 1 0 R /Encrypt 9 0 R /W [1 3 1] /Length 25 >>\nstream\n",
    );
    xref_stm_pdf.extend_from_slice(&[0u8; 25]);
    xref_stm_pdf
        .extend_from_slice(b"\nendstream\nendobj\nstartxref\n365200\n%%EOF\n");
    let head_xref = buf_from(&xref_stm_pdf[..HEAD_INSPECTION_BYTES]);
    let mut xref_scanner = TailEntropyScanner::new();
    xref_scanner.push_chunk(&xref_stm_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &head_xref,
            &xref_scanner,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        ">256 KiB PDF with /Type /XRef stream and middle-gap /Encrypt object must pass"
    );

    // Negative > 256 KiB PDFs: missing /Encrypt at EOF, post-%%EOF plaintext stuffing, and dangling /Encrypt in overlapping 270 KiB PDF
    let mut unenc_large_pdf =
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Length 340000 >>\nstream\n".to_vec();
    unenc_large_pdf.extend_from_slice(&pseudo_ciphertext(340_000, 91039));
    unenc_large_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Size 3 /Root 1 0 R >>\n%%EOF\n",
    );
    let mut unenc_scanner = TailEntropyScanner::new();
    unenc_scanner.push_chunk(&unenc_large_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&unenc_large_pdf[..HEAD_INSPECTION_BYTES]),
            &unenc_scanner,
            7.9
        )
        .0,
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document")
    );

    let mut stuffed_eof_pdf = nonlin_pdf.clone();
    stuffed_eof_pdf
        .extend_from_slice(b"Plaintext smuggled after %%EOF on >256 KiB PDF!");
    let mut stuffed_scanner = TailEntropyScanner::new();
    stuffed_scanner.push_chunk(&stuffed_eof_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&stuffed_eof_pdf[..HEAD_INSPECTION_BYTES]),
            &stuffed_scanner,
            7.9
        )
        .0,
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document")
    );

    let mut dangling_270k_pdf =
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Length 270000 >>\nstream\n".to_vec();
    dangling_270k_pdf.extend_from_slice(&pseudo_ciphertext(270_000, 91040));
    dangling_270k_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Size 3 /Root 1 0 R /Encrypt 999 0 R >>\n%%EOF\n",
    );
    let mut dangling_scanner = TailEntropyScanner::new();
    dangling_scanner.push_chunk(&dangling_270k_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&dangling_270k_pdf[..HEAD_INSPECTION_BYTES]),
            &dangling_scanner,
            7.9
        )
        .0,
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document"),
        "270 KiB PDF fully covered by head+tail with dangling /Encrypt 999 0 R must fail closed"
    );
}

/// Regression suite for Step B red-team findings on `TODO 9.10`: verifies all 7 security & real-world edge vectors.
#[test]
fn test_armored_stream_smuggling_pkesk_v6_pdf_xref_tails_and_backup_configs() {
    let age_hdr = b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n--- 0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n";

    // 1a. Red-team Exploit #1a: >256 KiB armored age with 192 KiB English prose + 64 KiB 0x80..0xFF in middle
    let mut bin_head_age = age_hdr.to_vec();
    bin_head_age.extend_from_slice(&pseudo_ciphertext(200_000, 91050));
    let valid_b64 =
        wrap_b64_lines(&encode_test_b64(&bin_head_age, false, false), 64);
    let mut middle_exploit =
        valid_b64.as_bytes()[..HEAD_INSPECTION_BYTES].to_vec();
    middle_exploit.extend_from_slice(
        &b"The quick brown fox jumps over the lazy dog in cleartext prose!\n"
            .repeat(3_072),
    ); // 192 KiB prose
    let high_bytes: Vec<u8> = (0..65_536)
        .map(|i| 0x80u8.wrapping_add(i as u8 & 0x7F))
        .collect();
    middle_exploit.extend_from_slice(&high_bytes);
    middle_exploit.extend_from_slice(b"\n");
    middle_exploit.extend_from_slice(
        wrap_b64_lines(
            &encode_test_b64(&pseudo_ciphertext(50_000, 91051), false, false),
            64,
        )
        .as_bytes(),
    );
    middle_exploit.extend_from_slice(b"-----END AGE ENCRYPTED FILE-----\n");
    let mut mid_scanner = TailEntropyScanner::new();
    mid_scanner.push_chunk(&middle_exploit);
    assert!(
        !mid_scanner.is_tail_encrypted(&buf_from(
            &middle_exploit[..HEAD_INSPECTION_BYTES]
        )),
        "Armored >256 KiB stream with unvalidated raw prose + 0x80..0xFF middle must be rejected"
    );

    // 1b. Red-team Exploit #1b: >256 KiB armored age with Base64-encoded low-entropy binary (H_decoded < 6.5) in middle
    let mut low_ent_decoded = age_hdr.to_vec();
    low_ent_decoded.extend_from_slice(&pseudo_ciphertext(200_000, 91052));
    // Append 220 KiB of 64-symbol low-entropy bytes (`0..64` => H_decoded = 6.0 << 7.5)
    low_ent_decoded
        .extend((0..225_280usize).map(|i| ((i * 7 + 3) & 0x3F) as u8));
    low_ent_decoded.extend_from_slice(&pseudo_ciphertext(50_000, 91053));
    let armored_low_mid = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\n{}-----END AGE ENCRYPTED FILE-----\n",
        wrap_b64_lines(&encode_test_b64(&low_ent_decoded, false, false), 64)
    );
    let mut low_mid_scanner = TailEntropyScanner::new();
    low_mid_scanner.push_chunk(armored_low_mid.as_bytes());
    assert!(
        !low_mid_scanner.is_tail_encrypted(&buf_from(
            &armored_low_mid.as_bytes()[..HEAD_INSPECTION_BYTES]
        )),
        "Armored >256 KiB stream whose Base64-decoded middle has entropy 6.0 < 7.5 must be rejected"
    );

    // 2. Red-team Exploit #2: OpenPGP PKESK v6 packet stuffed with 4,095 zero/UTF-8 bytes before SEIPD
    let mut stuffed_pgp = Vec::new();
    for _ in 0..4 {
        stuffed_pgp.extend_from_slice(&[
            0xC1, 0xFF, 0x00, 0x00, 0x03, 0x80, 0x06, 0x00, 25,
        ]);
        stuffed_pgp.extend_from_slice(&vec![0u8; 893]);
    }
    let seipd_tail = pseudo_ciphertext(4_096, 91054);
    stuffed_pgp.extend_from_slice(&[0xD2, 0xFF, 0x00, 0x00, 0x10, 0x01, 0x01]);
    stuffed_pgp.extend_from_slice(&seipd_tail);
    assert_ne!(
        check_payload_security_status(&buf_from(&stuffed_pgp), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "OpenPGP PKESK packets containing zero/low-entropy bodies must be rejected"
    );

    // Positive PKESK v6 (RFC 9580 X25519 = alg 25) with high-entropy encrypted session key
    let mut valid_v6_pgp = vec![0xC1, 84, 6, 33, 4];
    valid_v6_pgp.extend_from_slice(&pseudo_ciphertext(32, 91055)); // v6 fingerprint
    valid_v6_pgp.push(25); // X25519
    valid_v6_pgp.extend_from_slice(&pseudo_ciphertext(48, 91056)); // ephemeral + wrapped key
    let seipd_small = pseudo_ciphertext(96, 91057);
    valid_v6_pgp.extend_from_slice(&[
        0xD2,
        (1 + seipd_small.len()) as u8,
        0x01,
    ]);
    valid_v6_pgp.extend_from_slice(&seipd_small);
    assert_eq!(
        check_payload_security_status(&buf_from(&valid_v6_pgp), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // 3a. Red-team Exploit #3a: Linearized >256 KiB encrypted PDF + 30 KiB English prose + fake %%EOF
    let mut lin_pdf =
        b"%PDF-1.7\n1 0 obj << /Linearized 1 /L 300000 >> endobj\n2 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Size 5 /Root 1 0 R /Encrypt 2 0 R >>\n4 0 obj << /Length 265000 >>\nstream\n".to_vec();
    lin_pdf.extend_from_slice(&pseudo_ciphertext(265_000, 91058));
    lin_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer << /Size 5 /Prev 120 >>\n%%EOF\n",
    );
    let head_lin = buf_from(&lin_pdf[..HEAD_INSPECTION_BYTES]);
    let mut clean_lin_scanner = TailEntropyScanner::new();
    clean_lin_scanner.push_chunk(&lin_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &head_lin,
            &clean_lin_scanner,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Clean >256 KiB linearized encrypted PDF must pass"
    );

    let mut exploited_lin_pdf = lin_pdf.clone();
    exploited_lin_pdf.extend_from_slice(
        &b"Smuggled post-EOF English prose before a fake second EOF marker!\n"
            .repeat(480),
    );
    exploited_lin_pdf.extend_from_slice(b"%%EOF\n");
    let mut bad_lin_scanner = TailEntropyScanner::new();
    bad_lin_scanner.push_chunk(&exploited_lin_pdf);
    assert!(
        !bad_lin_scanner.is_tail_encrypted(&head_lin),
        "Linearized >256 KiB PDF with 30 KiB prose + fake %%EOF must fail tail verification"
    );

    // 3b. Red-team Exploit #3b: Non-linearized >256 KiB PDF with 45 KiB UTF-8 curly-quote prose before endstream
    let mut utf8_stream_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 340000 >>\nstream\n".to_vec();
    utf8_stream_pdf.extend_from_slice(&pseudo_ciphertext(295_000, 91059));
    utf8_stream_pdf.extend_from_slice(
        &"Unencrypted UTF-8 prose with curly apostrophe \u{2019} breaking 7-bit runs! "
            .as_bytes()
            .repeat(620),
    );
    utf8_stream_pdf.extend_from_slice(
        b"\nendstream\nendobj\n3 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Root 1 0 R /Encrypt 3 0 R >>\n%%EOF\n",
    );
    let mut utf8_scanner = TailEntropyScanner::new();
    utf8_scanner.push_chunk(&utf8_stream_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&utf8_stream_pdf[..HEAD_INSPECTION_BYTES]),
            &utf8_scanner,
            7.9
        )
        .0,
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document"),
        "Non-linearized >256 KiB PDF with UTF-8 prose in trailing stream must fail closed"
    );

    // 4. Real BorgBackup 1.4 (`argon2 chacha20-poly1305`) `key = BORG_KEY <64-hex>\n\t<base64(msgpack)>` INI format
    let build_borg_argon2_msgpack = |salt: &[u8], data: &[u8]| -> Vec<u8> {
        let mut m = vec![0x89];
        m.extend_from_slice(b"\xa9algorithm\xb8argon2 chacha20-poly1305");
        m.extend_from_slice(b"\xb2argon2_memory_cost\xce\x00\x01\x00\x00");
        m.extend_from_slice(b"\xb2argon2_parallelism\x04");
        m.extend_from_slice(b"\xb0argon2_time_cost\x03");
        m.extend_from_slice(b"\xabargon2_type\xa2id");
        m.extend_from_slice(b"\xa4data\xc4");
        m.push(data.len() as u8);
        m.extend_from_slice(data);
        m.extend_from_slice(b"\xa4hash\xc4\x00");
        m.extend_from_slice(b"\xa4salt\xc4");
        m.push(salt.len() as u8);
        m.extend_from_slice(salt);
        m.extend_from_slice(b"\xa7version\x01");
        m
    };
    let real_borg_id = hex::encode(pseudo_ciphertext(32, 91060));
    let real_borg_outer = build_borg_argon2_msgpack(
        &pseudo_ciphertext(32, 91061),
        &pseudo_ciphertext(149, 91067),
    );
    let real_borg_msgpack_b64 = encode_test_b64(&real_borg_outer, false, true);
    let real_borg_cfg = format!(
        "[repository]\nversion = 1\nsegments_per_dir = 1000\nmax_segment_size = 524288000\nappend_only = 0\nstorage_quota = 0\nadditional_free_space = 0\nid = {real_borg_id}\nkey = BORG_KEY {real_borg_id}\n\t{}\n\t{}\n",
        &real_borg_msgpack_b64[..76],
        &real_borg_msgpack_b64[76..]
    );
    assert_eq!(
        check_payload_security_status(&buf_from(real_borg_cfg.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Real Borg 1.4 `argon2 chacha20-poly1305` MessagePack KDF config must pass"
    );

    // 5. Cryptomator `dir.c9r` starting with `'0'` (0x30) and `'7'` (0x37)
    for leading_collision_uuid in [
        "047ac10b-58cc-4372-a567-0e02b2c3d479",
        "747ac10b-58cc-4372-a567-0e02b2c3d479",
    ] {
        assert_eq!(
            check_payload_security_status(
                &buf_from(leading_collision_uuid.as_bytes()),
                7.9
            ),
            PayloadSecurityStatus::EncryptedBlob,
            "Cryptomator dir.c9r starting with '0' or '7' ({leading_collision_uuid}) must pass"
        );
    }

    // 6. Real `kopia.blobcfg` (`encryptedFormatBytes`, `"uniqueID": null`, 5-word `buildInfo`) & `restic` `""` / `"John Doe"` username
    let kopia_real_blobcfg = format!(
        r#"{{"tool":"https://github.com/kopia/kopia","buildInfo":"v0.17.0 build: a1b2c3d4 from: kopia/kopia","uniqueID":null,"encryptionAlgorithm":"AES256_GCM_HMAC_SHA256","encryptedFormatBytes":"{}"}}"#,
        encode_test_b64(&pseudo_ciphertext(128, 91062), false, true)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(kopia_real_blobcfg.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob
    );
    for valid_username in ["", "John Doe"] {
        let restic_u = format!(
            r#"{{"created":"2026-11-26T22:00:00Z","username":"{valid_username}","hostname":"k8s-pod","kdf":"scrypt","N":32768,"r":8,"p":1,"salt":"{}","data":"{}"}}"#,
            encode_test_b64(&pseudo_ciphertext(64, 91063), false, true),
            encode_test_b64(&pseudo_ciphertext(192, 91064), false, true),
        );
        assert_eq!(
            check_payload_security_status(&buf_from(restic_u.as_bytes()), 7.9),
            PayloadSecurityStatus::EncryptedBlob
        );
    }

    // 7a. >320 KiB PDF 1.5+ with 55 KiB of /Page dictionaries before /Type /XRef stream
    let mut dict_heavy_xref_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 330000 >>\nstream\n".to_vec();
    dict_heavy_xref_pdf.extend_from_slice(&pseudo_ciphertext(330_000, 91065));
    dict_heavy_xref_pdf.extend_from_slice(b"\nendstream\nendobj\n");
    for obj_id in 3..450u32 {
        dict_heavy_xref_pdf.extend_from_slice(
            format!(
                "{obj_id} 0 obj\n<< /Type /Page /Parent 1 0 R /MediaBox [ 0 0 612 792 ] /Resources << /Font << /F1 2 0 R >> >> >>\nendobj\n"
            )
            .as_bytes(),
        );
    }
    dict_heavy_xref_pdf.extend_from_slice(
        b"500 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n501 0 obj\n<< /Type /XRef /Size 502 /Root 1 0 R /Encrypt 500 0 R /W [1 3 1] /Length 32 >>\nstream\n",
    );
    dict_heavy_xref_pdf.extend_from_slice(&[0u8; 32]);
    dict_heavy_xref_pdf
        .extend_from_slice(b"\nendstream\nendobj\nstartxref\n386000\n%%EOF\n");
    let mut dict_xref_scanner = TailEntropyScanner::new();
    dict_xref_scanner.push_chunk(&dict_heavy_xref_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&dict_heavy_xref_pdf[..HEAD_INSPECTION_BYTES]),
            &dict_xref_scanner,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        ">320 KiB PDF 1.5+ with 55 KiB of object dictionaries preceding /Type /XRef stream must pass"
    );

    // 7b. >256 KiB classic-xref PDF with >3,500 xref entries (>64 KiB xref table cut mid-row at tail[0])
    let mut huge_xref_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n3 0 obj << /Length 290000 >>\nstream\n".to_vec();
    huge_xref_pdf.extend_from_slice(&pseudo_ciphertext(290_000, 91066));
    huge_xref_pdf.extend_from_slice(b"\nendstream\nendobj\nxref\n0 3600\n");
    for i in 0..3_600u32 {
        huge_xref_pdf
            .extend_from_slice(format!("{:010} 00000 n \n", i * 64).as_bytes());
    }
    huge_xref_pdf.extend_from_slice(
        b"trailer\n<< /Size 3600 /Root 1 0 R /Encrypt 2 0 R >>\nstartxref\n290200\n%%EOF\n",
    );
    let mut huge_xref_scanner = TailEntropyScanner::new();
    huge_xref_scanner.push_chunk(&huge_xref_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&huge_xref_pdf[..HEAD_INSPECTION_BYTES]),
            &huge_xref_scanner,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        ">256 KiB PDF with >64 KiB classic xref table cut mid-line at tail[0] must pass"
    );

    // 7c. Alignment sweep across all 0..64 byte ring-buffer cut offsets on `dict_heavy_xref_pdf`
    for pad in 0..64usize {
        let mut aligned_pdf = dict_heavy_xref_pdf.clone();
        aligned_pdf.extend(std::iter::repeat_n(b' ', pad.min(24)));
        if pad > 24 {
            // Vary pre-stream comment length inside head so `tail[0]` shifts across all 64 token offsets
            let comment = format!("%pad-{}\n", "x".repeat(pad - 24));
            aligned_pdf.splice(9..9, comment.into_bytes());
        }
        let mut sc = TailEntropyScanner::new();
        sc.push_chunk(&aligned_pdf);
        assert_eq!(
            super::check_streamed_payload_security_status(
                &buf_from(&aligned_pdf[..HEAD_INSPECTION_BYTES]),
                &sc,
                7.9
            ),
            (PayloadSecurityStatus::EncryptedBlob, true),
            "dict_heavy_xref_pdf must pass at every tail[0] mid-token cut offset (pad={pad})"
        );
    }
}

/// Regression suite for Pass-2 hostile red-team findings on `TODO 9.10`.
#[test]
fn test_openpgp_early_eof_rfc6637_ecdh_kopia_smuggling_and_pdf_string_dilution()
{
    // 1. [P0-1] >= 256 KiB OpenPGP early-EOF smuggling: short 80B SEIPD packet + 262 KiB unencrypted/low-entropy tail inside HEAD_INSPECTION_BYTES
    let mut early_eof_pgp = vec![
        0xC3, 13, 4, 9, 3, 8, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
        0xFF,
    ];
    let short_seipd = pseudo_ciphertext(80, 91070);
    early_eof_pgp.extend_from_slice(&[0xD2, 81, 0x01]);
    early_eof_pgp.extend_from_slice(&short_seipd);
    // Stuff 262,144 bytes of plaintext after the short SEIPD packet so slice.len() == HEAD_INSPECTION_BYTES
    early_eof_pgp.resize(HEAD_INSPECTION_BYTES, b'A');
    assert_ne!(
        check_payload_security_status(&buf_from(&early_eof_pgp), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P0-1] >=256 KiB OpenPGP stream whose SEIPD packet ends at byte 98 must reject trailing bytes"
    );

    // Partial-length OpenPGP packet ending early before 256 KiB boundary must also be rejected
    let mut early_partial_pgp = vec![
        0xC3, 13, 4, 9, 3, 8, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
        0xFF, 0xD2, 0xE9, // 512-byte partial chunk
    ];
    early_partial_pgp.push(0x01); // SEIPD v1
    early_partial_pgp.extend_from_slice(&pseudo_ciphertext(511, 91071));
    early_partial_pgp.push(32); // final 32-byte non-partial chunk
    early_partial_pgp.extend_from_slice(&pseudo_ciphertext(32, 91072));
    early_partial_pgp.resize(HEAD_INSPECTION_BYTES, b'B');
    assert_ne!(
        check_payload_security_status(&buf_from(&early_partial_pgp), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P0-1] >=256 KiB partial-length OpenPGP packet ending early inside head must be rejected"
    );

    // >256 KiB genuine binary OpenPGP (Exact 320 KiB ciphertext) passes, while 50 KiB trailing prose fails tail check
    let mut large_bin_pgp = vec![
        0xC3, 13, 4, 9, 3, 8, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
        0xFF, 0xD2, 0xFF, 0x00, 0x04, 0xE2, 0x01, 0x01, // Exact(320_001)
    ];
    large_bin_pgp.extend_from_slice(&pseudo_ciphertext(320_000, 91073));
    let mut good_pgp_tail = TailEntropyScanner::new();
    good_pgp_tail.push_chunk(&large_bin_pgp);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&large_bin_pgp[..HEAD_INSPECTION_BYTES]),
            &good_pgp_tail,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true)
    );
    let mut bad_bin_pgp = large_bin_pgp.clone();
    bad_bin_pgp.extend_from_slice(&vec![b'P'; 16_384]);
    let mut bad_pgp_tail = TailEntropyScanner::new();
    bad_pgp_tail.push_chunk(&bad_bin_pgp);
    assert!(
        !bad_pgp_tail.is_tail_encrypted(&buf_from(
            &bad_bin_pgp[..HEAD_INSPECTION_BYTES]
        )),
        "Binary OpenPGP >256 KiB with 16 KiB trailing ASCII prose must fail strict stream tail check"
    );

    // 2. [P0-2] Kopia JSON smuggling via maxPackSize / indexVersion / dual encryptedBlock
    let fmt_160 = encode_test_b64(&pseudo_ciphertext(160, 91074), false, true);
    let valid_kopia_with_ints = format!(
        r#"{{"tool":"https://github.com/kopia/kopia","version":"1","maxPackSize":20971520,"indexVersion":2,"encryptionAlgorithm":"AES256_GCM_HMAC_SHA256","encryptedFormatBytes":"{fmt_160}"}}"#
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(valid_kopia_with_ints.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob
    );
    for smuggled_kopia in [
        format!(
            r#"{{"tool":"https://github.com/kopia/kopia","version":"1","maxPackSize":"3.5 KiB of arbitrary plaintext novel smuggled here","encryptionAlgorithm":"AES256_GCM_HMAC_SHA256","encryptedFormatBytes":"{fmt_160}"}}"#
        ),
        format!(
            r#"{{"tool":"https://github.com/kopia/kopia","version":"1","indexVersion":["plaintext","array"],"encryptionAlgorithm":"AES256_GCM_HMAC_SHA256","encryptedFormatBytes":"{fmt_160}"}}"#
        ),
        format!(
            r#"{{"tool":"https://github.com/kopia/kopia","version":"1","encryptionAlgorithm":"AES256_GCM_HMAC_SHA256","encryptedFormatBytes":"{fmt_160}","encryptedBlock":"smuggled uninspected plaintext string"}}"#
        ),
    ] {
        assert_ne!(
            check_payload_security_status(
                &buf_from(smuggled_kopia.as_bytes()),
                7.9
            ),
            PayloadSecurityStatus::EncryptedBlob,
            "[P0-2] Kopia JSON smuggling must be rejected: {smuggled_kopia}"
        );
    }

    // 3. [P1-1] Real RFC 6637 §8 NIST P-256 (`[0x02, 0x03]` = 515 bits => 65B `0x04 || X || Y`) PKESK v3 + Argon2 SKESK v4, plus negative length mismatch
    let mut nistp256_pkesk = vec![0xC1, 118, 3];
    nistp256_pkesk.extend_from_slice(&[0x22; 8]);
    nistp256_pkesk.push(18);
    nistp256_pkesk.extend_from_slice(&[0x02, 0x03]); // 515 bits => 65 bytes
    nistp256_pkesk.push(0x04);
    nistp256_pkesk.extend_from_slice(&pseudo_ciphertext(64, 91075));
    nistp256_pkesk.push(40); // wrapped key len (`13 + 65 + 40 = 118`)
    nistp256_pkesk.extend_from_slice(&pseudo_ciphertext(40, 91076));
    let seipd_96 = pseudo_ciphertext(96, 91077);
    nistp256_pkesk.extend_from_slice(&[0xD2, 97, 0x01]);
    nistp256_pkesk.extend_from_slice(&seipd_96);
    assert_eq!(
        check_payload_security_status(&buf_from(&nistp256_pkesk), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P1-1] Real GnuPG NIST P-256 ECDH PKESK v3 must pass"
    );

    // [P1-2] SKESK v4 stuffed with 200 zero/binary bytes must be rejected; valid Argon2 SKESK v4 passes
    let mut stuffed_skesk = vec![0xC3, 0xC0, 0x10, 4, 9, 3, 8]; // len = 208
    stuffed_skesk.extend_from_slice(&[
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0xFF,
    ]);
    stuffed_skesk.extend_from_slice(&[0u8; 195]);
    stuffed_skesk.extend_from_slice(&[0xD2, 97, 0x01]);
    stuffed_skesk.extend_from_slice(&seipd_96);
    assert_ne!(
        check_payload_security_status(&buf_from(&stuffed_skesk), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P1-2] Oversized/zero-stuffed SKESK v4 packet must be rejected"
    );

    let mut argon2_skesk = vec![0xC3, 22, 4, 9, 4]; // v4, AES-256, Argon2 S2K(4)
    argon2_skesk.extend_from_slice(&pseudo_ciphertext(16, 91078)); // 16B salt
    argon2_skesk.extend_from_slice(&[4, 4, 19]); // t, p, m (`hdr = 22`, no ESK)
    argon2_skesk.extend_from_slice(&[0xD2, 97, 0x01]);
    argon2_skesk.extend_from_slice(&seipd_96);
    assert_eq!(
        check_payload_security_status(&buf_from(&argon2_skesk), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Valid RFC 9580 Argon2 SKESK v4 must pass"
    );

    // 4. [P1-3] Defect A & B:
    //    (a) >256 KiB PDF with unreferenced dummy `/Encrypt` in head and unencrypted trailer at EOF -> rejected!
    let mut dummy_enc_large_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n999 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n2 0 obj << /Length 310000 >>\nstream\n".to_vec();
    dummy_enc_large_pdf.extend_from_slice(&pseudo_ciphertext(310_000, 91079));
    dummy_enc_large_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer << /Size 4 /Root 1 0 R >>\n%%EOF\n",
    );
    let mut dummy_enc_sc = TailEntropyScanner::new();
    dummy_enc_sc.push_chunk(&dummy_enc_large_pdf);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&dummy_enc_large_pdf[..HEAD_INSPECTION_BYTES]),
            &dummy_enc_sc,
            7.9
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P1-3b] >256 KiB PDF with unreferenced standalone /Encrypt obj in head and plain EOF trailer must fail"
    );

    //    (b) >256 KiB PDF with 45 KiB random + 15 KiB UTF-8 prose before endstream -> rejected!
    let mut diluted_tail_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 340000 >>\nstream\n".to_vec();
    diluted_tail_pdf.extend_from_slice(&pseudo_ciphertext(325_000, 91080));
    diluted_tail_pdf.extend_from_slice(
        &"UTF-8 prose with curly quote \u{2019} diluted by 45 KiB random tail! "
            .as_bytes()
            .repeat(220),
    );
    diluted_tail_pdf.extend_from_slice(
        b"\nendstream\nendobj\n3 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Root 1 0 R /Encrypt 3 0 R >>\n%%EOF\n",
    );
    let mut diluted_sc = TailEntropyScanner::new();
    diluted_sc.push_chunk(&diluted_tail_pdf);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&diluted_tail_pdf[..HEAD_INSPECTION_BYTES]),
            &diluted_sc,
            7.9
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P1-3a] >256 KiB PDF with 45 KiB random + 15 KiB UTF-8 prose in tail stream must fail 4 KiB window check"
    );

    //    (c) >256 KiB PDF with unencrypted 2nd stream in tail before 2nd endstream -> rejected (no candidate skipping)!
    let mut two_stream_tail_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 310000 >>\nstream\n".to_vec();
    two_stream_tail_pdf.extend_from_slice(&pseudo_ciphertext(310_000, 91081));
    two_stream_tail_pdf.extend_from_slice(
        b"\nendstream\nendobj\n5 0 obj << /Length 4096 >>\nstream\n",
    );
    two_stream_tail_pdf.extend_from_slice(
        &b"Unencrypted second PDF stream in tail!\n".repeat(105),
    );
    two_stream_tail_pdf.extend_from_slice(
        b"\nendstream\nendobj\n6 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Root 1 0 R /Encrypt 6 0 R >>\n%%EOF\n",
    );
    let mut two_stm_sc = TailEntropyScanner::new();
    two_stm_sc.push_chunk(&two_stream_tail_pdf);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&two_stream_tail_pdf[..HEAD_INSPECTION_BYTES]),
            &two_stm_sc,
            7.9
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P1-3a] >256 KiB PDF with unencrypted second stream in tail must never resync past it"
    );

    // 5. [P1-4] PDF string-dilution smuggling: 315 x 64B (`63B` prose + `\000`) alongside high-entropy strings/streams
    let mut str_diluted_pdf =
        b"%PDF-1.7\n1 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n2 0 obj << /Enc <".to_vec();
    str_diluted_pdf.extend_from_slice(
        hex::encode(pseudo_ciphertext(8192, 91082)).as_bytes(),
    );
    str_diluted_pdf.extend_from_slice(b"> ");
    for idx in 0..80 {
        str_diluted_pdf.extend_from_slice(
            format!(
                "/P{idx} (Smuggled sixty-three bytes of English prose plus NUL #{idx:04}!!\\000) "
            )
            .as_bytes(),
        );
    }
    str_diluted_pdf
        .extend_from_slice(b">> endobj\n3 0 obj << /Length 16384 >>\nstream\n");
    str_diluted_pdf.extend_from_slice(&pseudo_ciphertext(16_384, 91083));
    str_diluted_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer << /Size 4 /Root 2 0 R /Encrypt 1 0 R >>\n%%EOF\n",
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&str_diluted_pdf), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document"),
        "[P1-4] PDF string-dilution with 63B prose + NUL strings must fail low_entropy_string_bytes <= 2,048"
    );

    // 6. [P2-1] Cryptomator zero-filled field & Borg zero-padded key tail rejection
    let cm_zero_mac = format!(
        r#"{{"version":999,"scryptSalt":"{}","scryptCostParam":32768,"scryptBlockSize":8,"primaryMasterKey":"{}","hmacMasterKey":"{}","versionMac":"{}"}}"#,
        encode_test_b64(&pseudo_ciphertext(16, 91084), false, true),
        encode_test_b64(&pseudo_ciphertext(40, 91085), false, true),
        encode_test_b64(&pseudo_ciphertext(40, 91086), false, true),
        encode_test_b64(&[0u8; 32], false, true),
    );
    assert_ne!(
        check_payload_security_status(&buf_from(cm_zero_mac.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P2-1] Cryptomator masterkey.cryptomator with all-zero versionMac must be rejected"
    );

    let borg_id = hex::encode(pseudo_ciphertext(32, 91087));
    let mut padded_borg_data = pseudo_ciphertext(120, 91088);
    padded_borg_data.extend_from_slice(&[0u8; 120]);
    let mut bad_msgpack = vec![0x89];
    bad_msgpack.extend_from_slice(b"\xa9algorithm\xb8argon2 chacha20-poly1305");
    bad_msgpack
        .extend_from_slice(b"\xb2argon2_memory_cost\xce\x00\x01\x00\x00");
    bad_msgpack.extend_from_slice(b"\xb2argon2_parallelism\x04");
    bad_msgpack.extend_from_slice(b"\xb0argon2_time_cost\x03");
    bad_msgpack.extend_from_slice(b"\xabargon2_type\xa2id");
    bad_msgpack.extend_from_slice(b"\xa4data\xc4");
    bad_msgpack.push(padded_borg_data.len() as u8);
    bad_msgpack.extend_from_slice(&padded_borg_data);
    bad_msgpack.extend_from_slice(b"\xa4hash\xc4\x00\xa4salt\xc4\x20");
    bad_msgpack.extend_from_slice(&pseudo_ciphertext(32, 91089));
    bad_msgpack.extend_from_slice(b"\xa7version\x01");
    let padded_borg_cfg = format!(
        "[repository]\nversion = 1\nid = {borg_id}\nkey = BORG_KEY {borg_id}\n\t{}\n",
        encode_test_b64(&bad_msgpack, false, true)
    );
    assert_ne!(
        check_payload_security_status(
            &buf_from(padded_borg_cfg.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob,
        "[P2-1 / P1-4] Borg config MessagePack with zero-padded `data` must fail per-128B chunk check"
    );

    // 7. Pass-3 Red-Team Exploits:
    //    (a) [P0 #2] 60 KiB verbatim bare English prose inside `<< ... >>` PDF dictionaries in tail (and head)
    let mut dict_prose_tail_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 310000 >>\nstream\n".to_vec();
    dict_prose_tail_pdf.extend_from_slice(&pseudo_ciphertext(310_000, 91090));
    dict_prose_tail_pdf.extend_from_slice(b"\nendstream\nendobj\n");
    for obj_id in 10..18u32 {
        dict_prose_tail_pdf.extend_from_slice(
            format!(
                "{obj_id} 0 obj << {} >> endobj\n",
                "The quick brown fox jumps over the lazy dog inside PDF dict "
                    .repeat(120)
            )
            .as_bytes(),
        );
    }
    dict_prose_tail_pdf.extend_from_slice(
        b"18 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Size 19 /Root 1 0 R /Encrypt 18 0 R >>\n%%EOF\n",
    );
    let mut dict_prose_sc = TailEntropyScanner::new();
    dict_prose_sc.push_chunk(&dict_prose_tail_pdf);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&dict_prose_tail_pdf[..HEAD_INSPECTION_BYTES]),
            &dict_prose_sc,
            7.9
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P0 #2] 60 KiB bare English prose inside `<< ... >>` PDF dictionaries must be rejected"
    );

    //    (b) [P0 #2] Slashed English words `/The /quick /brown /fox ...` (> 1,024 custom `/Name` bytes) inside `<< ... >>`
    let mut slashed_prose_pdf =
        b"%PDF-1.7\n1 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n2 0 obj << ".to_vec();
    for _ in 0..40 {
        slashed_prose_pdf.extend_from_slice(
            b"/Smuggled /English /Sentence /Disguised /As /Pdf /Names ",
        );
    }
    slashed_prose_pdf
        .extend_from_slice(b">> endobj\n3 0 obj << /Length 8192 >>\nstream\n");
    slashed_prose_pdf.extend_from_slice(&pseudo_ciphertext(8192, 91091));
    slashed_prose_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer << /Size 4 /Root 2 0 R /Encrypt 1 0 R >>\n%%EOF\n",
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&slashed_prose_pdf), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("PDF Document"),
        "[P0 #2] >1,024B of custom `/Name` prose tokens inside `<< ... >>` must be rejected"
    );

    //    (c) [P1 #5] ArmorContinuationState `<= 96` raw-byte final part with 45B Base64-encoded ASCII prose -> rejected!
    let prose_45b_b64 = encode_test_b64(
        b"Forty-five bytes of secret English plaintext!",
        false,
        true,
    );
    let smuggled_short_cont =
        format!("{prose_45b_b64}\n-----END PGP MESSAGE-----\n");
    assert!(smuggled_short_cont.len() <= 96);
    let mut short_cont_sc = TailEntropyScanner::new();
    short_cont_sc.push_chunk(smuggled_short_cont.as_bytes());
    assert_ne!(
        super::check_multipart_part_security_status(
            &buf_from(smuggled_short_cont.as_bytes()),
            &short_cont_sc,
            super::MultipartPartContext::Assembling {
                part1_kind: Some(super::Part1ContainerKind::AsciiArmor),
                prev_pdf_tail: None,
                is_first_part: false,
                is_last_part: true,
                is_multi_part: true,
                exact_armor_quad_len: Some(0),
            },
            7.9,
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P1 #5] <=96B final armor continuation part with 45B decoded ASCII prose must be rejected"
    );
    assert_ne!(
        super::check_multipart_part_security_status(
            &buf_from(smuggled_short_cont.as_bytes()),
            &short_cont_sc,
            super::MultipartPartContext::UploadPart {
                part_number: 2,
                known_part1: Some(Some(super::Part1ContainerKind::AsciiArmor)),
                prev_pdf_tail: None,
            },
            7.9,
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P1 #5] UploadPart(2) must also reject <=96B final PGP continuation with 45B decoded ASCII prose"
    );

    // 8. Pass-4 Red-Team Exploits & Real-World Edge Cases:
    //    (a) [P0 1A] 1,000 x 15-byte unencrypted streams (`Attack chunk XX` & `14B prose + \x80`) in 64 KiB PDF tail -> rejected!
    for binary_pad in [false, true] {
        let mut tiny_stm_tail_pdf =
            b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 295000 >>\nstream\n".to_vec();
        tiny_stm_tail_pdf.extend_from_slice(&pseudo_ciphertext(295_000, 91092));
        tiny_stm_tail_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        for idx in 10..410u32 {
            tiny_stm_tail_pdf.extend_from_slice(
                format!("{idx} 0 obj << /F 15 >>\nstream\n").as_bytes(),
            );
            if binary_pad {
                tiny_stm_tail_pdf.extend_from_slice(
                    format!("Attack ch #{:03}", idx % 1000).as_bytes(),
                );
                tiny_stm_tail_pdf.push(0x80);
            } else {
                tiny_stm_tail_pdf.extend_from_slice(
                    format!("Attack ch #{:04}", idx % 10000).as_bytes(),
                );
            }
            tiny_stm_tail_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        }
        tiny_stm_tail_pdf.extend_from_slice(
            b"3 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Size 420 /Root 1 0 R /Encrypt 3 0 R >>\n%%EOF\n",
        );
        let mut sc = TailEntropyScanner::new();
        sc.push_chunk(&tiny_stm_tail_pdf);
        assert_ne!(
            super::check_streamed_payload_security_status(
                &buf_from(&tiny_stm_tail_pdf[..HEAD_INSPECTION_BYTES]),
                &sc,
                7.9
            )
            .0,
            PayloadSecurityStatus::EncryptedBlob,
            "[P0 1A] 15-byte unencrypted stream array in 64 KiB PDF tail (binary_pad={binary_pad}) must be rejected"
        );
    }

    //    (b) [P0 1B] Post-resync second stream with 45 KiB random + 15 KiB UTF-8 curly-quote prose -> rejected!
    let mut post_resync_diluted_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 295000 >>\nstream\n".to_vec();
    post_resync_diluted_pdf
        .extend_from_slice(&pseudo_ciphertext(295_000, 91093));
    post_resync_diluted_pdf.extend_from_slice(
        b"\nendstream\nendobj\n3 0 obj << /Length 58000 >>\nstream\n",
    );
    post_resync_diluted_pdf
        .extend_from_slice(&pseudo_ciphertext(44_000, 91094));
    post_resync_diluted_pdf.extend_from_slice(
        &"Post-resync UTF-8 prose \u{2019} diluted inside second stream! "
            .as_bytes()
            .repeat(210),
    );
    post_resync_diluted_pdf.extend_from_slice(
        b"\nendstream\nendobj\n4 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Size 5 /Root 1 0 R /Encrypt 4 0 R >>\n%%EOF\n",
    );
    let mut pr_sc = TailEntropyScanner::new();
    pr_sc.push_chunk(&post_resync_diluted_pdf);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&post_resync_diluted_pdf[..HEAD_INSPECTION_BYTES]),
            &pr_sc,
            7.9
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P0 1B] Post-resync second stream with 44 KiB random + 14 KiB UTF-8 prose must fail 4 KiB window check"
    );

    //    (c) [P0 1C] 16 KiB ASCII or UTF-8 curly-quote prose inside `/Type /XRef` stream -> rejected!
    for utf8_xref in [false, true] {
        let mut xref_prose_pdf =
            b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 295000 >>\nstream\n".to_vec();
        xref_prose_pdf.extend_from_slice(&pseudo_ciphertext(295_000, 91095));
        let fake_xref_body = if utf8_xref {
            "Smuggled UTF-8 XRef prose \u{2019} segment! "
                .as_bytes()
                .repeat(320)
        } else {
            b"Smuggled 7-bit ASCII prose inside /Type /XRef stream!\n"
                .repeat(260)
        };
        xref_prose_pdf.extend_from_slice(
            format!(
                "\nendstream\nendobj\n10 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n11 0 obj << /Type /XRef /Size 12 /W [1 3 1] /Root 1 0 R /Encrypt 10 0 R /Length {} >>\nstream\n",
                fake_xref_body.len()
            )
            .as_bytes(),
        );
        xref_prose_pdf.extend_from_slice(&fake_xref_body);
        xref_prose_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let mut xr_sc = TailEntropyScanner::new();
        xr_sc.push_chunk(&xref_prose_pdf);
        assert_ne!(
            super::check_streamed_payload_security_status(
                &buf_from(&xref_prose_pdf[..HEAD_INSPECTION_BYTES]),
                &xr_sc,
                7.9
            )
            .0,
            PayloadSecurityStatus::EncryptedBlob,
            "[P0 1C] Prose smuggled inside `/Type /XRef` stream (utf8={utf8_xref}) must be rejected"
        );
    }

    //    (d) [P2] >320 KiB encrypted PDF whose 64 KiB tail ring cuts mid-encrypted-literal-string `(...>` before `<`...)`
    let mut mid_lit_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 295000 >>\nstream\n".to_vec();
    mid_lit_pdf.extend_from_slice(&pseudo_ciphertext(295_000, 91096));
    mid_lit_pdf.extend_from_slice(b"\nendstream\nendobj\n");
    for obj_id in 3..160u32 {
        // Build AES-like binary literal string containing `4F>` before `<` (escaping `(`, `)`, `\`)
        let mut raw_enc = vec![b'4', b'F', b'>'];
        raw_enc
            .extend_from_slice(&pseudo_ciphertext(320, 91100 + obj_id as u64));
        raw_enc.push(b'<');
        let mut esc = Vec::with_capacity(raw_enc.len() + 16);
        for b in raw_enc {
            if matches!(b, b'(' | b')' | b'\\') {
                esc.push(b'\\');
            }
            esc.push(b);
        }
        mid_lit_pdf.extend_from_slice(
            format!("{obj_id} 0 obj\n<< /Title (").as_bytes(),
        );
        mid_lit_pdf.extend_from_slice(&esc);
        mid_lit_pdf.extend_from_slice(b") /Parent 1 0 R >>\nendobj\n");
    }
    mid_lit_pdf.extend_from_slice(
        b"500 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\ntrailer\n<< /Size 501 /Root 1 0 R /Encrypt 500 0 R >>\n%%EOF\n",
    );
    let mut ml_sc = TailEntropyScanner::new();
    ml_sc.push_chunk(&mid_lit_pdf);
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&mid_lit_pdf[..HEAD_INSPECTION_BYTES]),
            &ml_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "[P2] >320 KiB encrypted PDF with `64 KiB` tail cutting mid-encrypted-literal-string containing `>` before `<` must pass"
    );

    // 7. Pass-5 Red-Team & Real-World Regressions:
    //    (a) [P0] Unencrypted compressed archives (`GZIP`, `ZSTD`, `XZ`, `ZIP`) smuggled inside `> 256 KiB`
    //        and `< 256 KiB` multi-stream PDF streams MUST be rejected!
    let mut gz_raw =
        b"ustar\x00smuggled-unencrypted-tar-gzip-archive-entry-header-record-plaintext\n"
            .repeat(5);
    gz_raw.extend_from_slice(&pseudo_ciphertext(300_000, 91201));
    let mut gzip_blob = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03];
    let gz_chunks: Vec<&[u8]> = gz_raw.chunks(30_000).collect();
    for (idx, ch) in gz_chunks.iter().enumerate() {
        let bfinal = u8::from(idx + 1 == gz_chunks.len());
        let clen = ch.len() as u16;
        gzip_blob.push(bfinal);
        gzip_blob.extend_from_slice(&clen.to_le_bytes());
        gzip_blob.extend_from_slice(&(!clen).to_le_bytes());
        gzip_blob.extend_from_slice(ch);
    }
    gzip_blob.extend_from_slice(&crc32_ieee(&gz_raw).to_le_bytes());
    gzip_blob.extend_from_slice(&(gz_raw.len() as u32).to_le_bytes());
    // Valid RFC 8878 multi-block ZSTD stream (`FHD = 0x00`, `WD = 0x58` [4 MiB window], three 100 KiB compressed blocks)
    let mut zstd_blob = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x58];
    for blk_idx in 0..3u64 {
        let is_last = u32::from(blk_idx == 2);
        let blk_len = 100_000u32;
        let bh = is_last | (2u32 << 1) | (blk_len << 3);
        zstd_blob.extend_from_slice(&bh.to_le_bytes()[..3]);
        let mut blk_body = pseudo_ciphertext(blk_len as usize, 91202 + blk_idx);
        blk_body[0] = 0x09; // RLE_Literals_Block (1B header, regen=1)
        blk_body[1] = b'Z';
        blk_body[2] = 0x01; // 1 sequence
        blk_body[3] = 0x00; // Symbol_Compression_Modes reserved bits 1..0 == 00
        zstd_blob.extend_from_slice(&blk_body);
    }
    let mut xz_blob = vec![0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
    xz_blob.extend_from_slice(&pseudo_ciphertext(300_000, 91203));
    for (label, archive_stream) in
        [("GZIP", &gzip_blob), ("ZSTD", &zstd_blob), ("XZ", &xz_blob)]
    {
        let mut smuggled_large_pdf = format!(
            "%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length {} >>\nstream\n",
            archive_stream.len()
        )
        .into_bytes();
        smuggled_large_pdf.extend_from_slice(archive_stream);
        smuggled_large_pdf.extend_from_slice(
            b"\nendstream\nendobj\n3 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer\n<< /Size 4 /Root 1 0 R /Encrypt 3 0 R >>\n%%EOF\n",
        );
        let mut sm_sc = TailEntropyScanner::new();
        sm_sc.push_chunk(&smuggled_large_pdf);
        assert_ne!(
            super::check_streamed_payload_security_status(
                &buf_from(&smuggled_large_pdf[..HEAD_INSPECTION_BYTES]),
                &sm_sc,
                7.9
            )
            .0,
            PayloadSecurityStatus::EncryptedBlob,
            "[P0] >256 KiB PDF smuggling unencrypted {label} archive inside stream must be rejected"
        );

        // Also test `< 256 KiB` 2-stream PDF where Stream 1 is 32B random ciphertext and Stream 2 is an unencrypted archive!
        let small_archive = &archive_stream[..40_000];
        let mut two_stream_pdf =
            b"%PDF-1.7\n1 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n2 0 obj << /Length 32 >>\nstream\n".to_vec();
        two_stream_pdf.extend_from_slice(&pseudo_ciphertext(32, 91204));
        two_stream_pdf.extend_from_slice(
            format!(
                "\nendstream\nendobj\n3 0 obj << /Length {} >>\nstream\n",
                small_archive.len()
            )
            .as_bytes(),
        );
        two_stream_pdf.extend_from_slice(small_archive);
        two_stream_pdf.extend_from_slice(
            b"\nendstream\nendobj\ntrailer\n<< /Size 4 /Root 2 0 R /Encrypt 1 0 R >>\n%%EOF\n",
        );
        assert_ne!(
            check_payload_security_status(&buf_from(&two_stream_pdf), 7.9),
            PayloadSecurityStatus::EncryptedBlob,
            "[P0] <256 KiB multi-stream PDF smuggling unencrypted {label} in Stream 2 must be rejected"
        );
    }

    //    (b) [P1] UTF-8 `\u{00A0}` (NBSP) prose smuggling in PDF hex strings & `ObjectBoundary` tail prefix MUST be rejected!
    let nbsp_prose = "Confidential\u{00A0}financial\u{00A0}report\u{00A0}with\u{00A0}UTF-8\u{00A0}NBSP\u{00A0}separators!\n"
        .as_bytes()
        .repeat(180);
    let mut nbsp_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 290000 >>\nstream\n".to_vec();
    nbsp_pdf.extend_from_slice(&pseudo_ciphertext(290_000, 91210));
    nbsp_pdf.extend_from_slice(b"\nendstream\nendobj\n3 0 obj\n<< /Title <");
    nbsp_pdf.extend_from_slice(hex::encode(&nbsp_prose).as_bytes());
    nbsp_pdf.extend_from_slice(
        hex::encode(pseudo_ciphertext(12_000, 91211)).as_bytes(),
    );
    nbsp_pdf.extend_from_slice(
        b"> >>\nendobj\n4 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n5 0 obj << /Length 42000 >>\nstream\n",
    );
    nbsp_pdf.extend_from_slice(&pseudo_ciphertext(42_000, 91212));
    nbsp_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Size 6 /Root 1 0 R /Encrypt 4 0 R >>\n%%EOF\n",
    );
    let mut nb_sc = TailEntropyScanner::new();
    nb_sc.push_chunk(&nbsp_pdf);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&nbsp_pdf[..HEAD_INSPECTION_BYTES]),
            &nb_sc,
            7.9
        )
        .0,
        PayloadSecurityStatus::EncryptedBlob,
        "[P1] UTF-8 NBSP prose smuggled across `ObjectBoundary` hex-string prefix must be rejected"
    );

    //    (c) [P1] `age` / armored-`age` Base64 prose stanza body smuggling MUST be rejected!
    let prose_stanza_b64 = wrap_b64_lines(
        &encode_test_b64(
            &b"Classified plaintext smuggled inside an age recipient stanza body!\n"
                .repeat(40),
            false,
            false,
        ),
        64,
    );
    let mut smuggled_age = format!(
        "age-encryption.org/v1\n-> ssh-rsa YmFkNDE\n{}--- {}\n",
        prose_stanza_b64,
        encode_test_b64(&pseudo_ciphertext(32, 91220), false, false)
    )
    .into_bytes();
    smuggled_age.extend_from_slice(&pseudo_ciphertext(512, 91221));
    assert_ne!(
        check_payload_security_status(&buf_from(&smuggled_age), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P1] age file with Base64-encoded prose inside recipient stanza body must be rejected"
    );
    let smuggled_armored_age = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\n{}-----END AGE ENCRYPTED FILE-----\n",
        wrap_b64_lines(&encode_test_b64(&smuggled_age, false, false), 64)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(smuggled_armored_age.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::UnencryptedPlaintext("ASCII-Armored Age File"),
        "[P1] PEM-armored age file with Base64-encoded prose stanza body must fail closed"
    );

    //    (d) [P2] `< 16 B` binary & PEM-armored `age` encrypted to `4096`-bit `ssh-rsa` (`512 B` body)
    //        and `4` `X25519` recipients (`cipher_len = 16`) MUST pass!
    let rsa_4096_stanza = wrap_b64_lines(
        &encode_test_b64(&pseudo_ciphertext(512, 91230), false, false),
        64,
    );
    let mut tiny_ssh_rsa_age = format!(
        "age-encryption.org/v1\n-> ssh-rsa a1B2c3\n{}--- {}\n",
        rsa_4096_stanza,
        encode_test_b64(&pseudo_ciphertext(32, 91231), false, false)
    )
    .into_bytes();
    tiny_ssh_rsa_age.extend_from_slice(&pseudo_ciphertext(16, 91232));
    assert_eq!(
        check_payload_security_status(&buf_from(&tiny_ssh_rsa_age), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P2] 0-byte plaintext age file encrypted to 4096-bit ssh-rsa (`body_start ~ 784 B`) must pass"
    );
    let armored_ssh_rsa_age = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\n{}-----END AGE ENCRYPTED FILE-----\n",
        wrap_b64_lines(&encode_test_b64(&tiny_ssh_rsa_age, false, false), 64)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(armored_ssh_rsa_age.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::EncryptedBlob,
        "[P2] PEM-armored 0-byte plaintext age file encrypted to 4096-bit ssh-rsa must pass"
    );

    // 8. Pass-6 Regression ([P2]): >256 KiB CRLF-delimited PEM-armored `age` and RFC 4880 ASCII-armored
    //    `OpenPGP` with HTTP/stream chunk splits right between `\r` and `\n` on the opening banner
    //    AND 1-byte-at-a-time streaming MUST pass!
    let age_hdr = b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n--- 0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n";
    let mut crlf_bin_age = age_hdr.to_vec();
    crlf_bin_age.extend_from_slice(&pseudo_ciphertext(240_000, 91240));
    let crlf_armored_age = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\r\n{}-----END AGE ENCRYPTED FILE-----\r\n",
        wrap_b64_lines(&encode_test_b64(&crlf_bin_age, false, false), 64)
            .replace('\n', "\r\n")
    );
    let crlf_age_bytes = crlf_armored_age.as_bytes();
    assert_eq!(
        &crlf_age_bytes[..36],
        b"-----BEGIN AGE ENCRYPTED FILE-----\r\n"
    );
    for split_mode in [0u8, 1u8] {
        let mut sc = TailEntropyScanner::new();
        if split_mode == 0 {
            sc.push_chunk(&crlf_age_bytes[..35]);
            sc.push_chunk(&crlf_age_bytes[35..]);
        } else {
            for b in crlf_age_bytes.chunks(1) {
                sc.push_chunk(b);
            }
        }
        assert_eq!(
            super::check_streamed_payload_security_status(
                &buf_from(&crlf_age_bytes[..HEAD_INSPECTION_BYTES]),
                &sc,
                7.9
            ),
            (PayloadSecurityStatus::EncryptedBlob, true),
            "[P2] >256 KiB CRLF armored age split on `\\r|\\n` / 1-byte chunks (mode={split_mode}) must pass"
        );
    }

    let mut crlf_pgp_bin = vec![
        0xC3, 13, 4, 9, 3, 8, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0xFF, 0xD2, 0xFF, 0x00, 0x03, 0xA9, 0x81, 0x01,
    ];
    crlf_pgp_bin.extend_from_slice(&pseudo_ciphertext(240_000, 91241));
    let crlf_armored_pgp = format!(
        "-----BEGIN PGP MESSAGE-----\r\n\r\n{}=12ab\r\n-----END PGP MESSAGE-----\r\n",
        wrap_b64_lines(&encode_test_b64(&crlf_pgp_bin, false, true), 64)
            .replace('\n', "\r\n")
    );
    let crlf_pgp_bytes = crlf_armored_pgp.as_bytes();
    assert_eq!(&crlf_pgp_bytes[..29], b"-----BEGIN PGP MESSAGE-----\r\n");
    for split_mode in [0u8, 1u8] {
        let mut sc = TailEntropyScanner::new();
        if split_mode == 0 {
            sc.push_chunk(&crlf_pgp_bytes[..28]);
            sc.push_chunk(&crlf_pgp_bytes[28..]);
        } else {
            for b in crlf_pgp_bytes.chunks(1) {
                sc.push_chunk(b);
            }
        }
        assert_eq!(
            super::check_streamed_payload_security_status(
                &buf_from(&crlf_pgp_bytes[..HEAD_INSPECTION_BYTES]),
                &sc,
                7.9
            ),
            (PayloadSecurityStatus::EncryptedBlob, true),
            "[P2] >256 KiB CRLF armored OpenPGP split on `\\r|\\n` / 1-byte chunks (mode={split_mode}) must pass"
        );
    }

    // 9. Pass-7 Regressions:
    //    (a) [P2] >256 KiB ASCII-armored OpenPGP whose `HEAD_INSPECTION_BYTES` (`193_560` decoded bytes)
    //        truncates mid-2-byte (`192..=223`) or mid-5-byte (`255`) final partial-body length header MUST pass!
    for (five_byte_hdr, partial_exponents) in [
        (false, &[15u8, 14, 13, 12, 9, 9][..]),
        (true, &[15u8, 14, 13, 12, 9, 8, 7, 6, 5, 4, 2, 2][..]),
    ] {
        let mut pgp_partial = vec![
            0xC3, 13, 4, 9, 3, 8, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
            0x80, 0xFF, 0xD2,
        ];
        pgp_partial.push(224 + 17);
        pgp_partial.push(0x01); // SEIPD v1 byte at start of first partial chunk
        pgp_partial.extend_from_slice(&pseudo_ciphertext((1 << 17) - 1, 91250));
        for (idx, &k) in partial_exponents.iter().enumerate() {
            pgp_partial.push(224 + k);
            pgp_partial.extend_from_slice(&pseudo_ciphertext(
                1usize << k,
                91251 + idx as u64,
            ));
        }
        if five_byte_hdr {
            assert_eq!(pgp_partial.len(), 193_557);
            pgp_partial.extend_from_slice(&[255, 0, 0, 0x04, 0x00]);
            pgp_partial.extend_from_slice(&pseudo_ciphertext(1_024, 91270));
        } else {
            assert_eq!(pgp_partial.len(), 193_559);
            pgp_partial.extend_from_slice(&[195, 200]);
            pgp_partial.extend_from_slice(&pseudo_ciphertext(1_160, 91271));
        }
        let armored_split_hdr = format!(
            "-----BEGIN PGP MESSAGE-----\n\n{}=12ab\n-----END PGP MESSAGE-----\n",
            wrap_b64_lines(&encode_test_b64(&pgp_partial, false, true), 64)
        );
        let split_bytes = armored_split_hdr.as_bytes();
        assert!(split_bytes.len() > HEAD_INSPECTION_BYTES);
        let mut ph_sc = TailEntropyScanner::new();
        ph_sc.push_chunk(split_bytes);
        assert_eq!(
            super::check_streamed_payload_security_status(
                &buf_from(&split_bytes[..HEAD_INSPECTION_BYTES]),
                &ph_sc,
                7.9
            ),
            (PayloadSecurityStatus::EncryptedBlob, true),
            "[P2] >256 KiB armored OpenPGP splitting final partial-body header at 256 KiB (5-byte={five_byte_hdr}) must pass"
        );
    }

    // 10. Pass-8 Red-Team & Real-World Regressions:
    //     (a) [P1] Duplicate JSON keys in `restic` / `kopia` / `masterkey.cryptomator` & `vault.cryptomator` JWT
    //         and duplicate INI keys in `borg/config` MUST be rejected!
    let dup_restic = format!(
        r#"{{"username":"{}","created":"2026-11-27T18:35:02Z","username":"alice","hostname":"srv1","kdf":"scrypt","N":32768,"r":8,"p":1,"salt":"{}","data":"{}"}}"#,
        "CONFIDENTIAL PLAINTEXT PROSE ".repeat(80),
        encode_test_b64(&pseudo_ciphertext(32, 91301), false, true),
        encode_test_b64(&pseudo_ciphertext(64, 91302), false, true),
    );
    assert_ne!(
        check_payload_security_status(&buf_from(dup_restic.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P1] restic JSON with duplicate `username` key smuggling prose must be rejected"
    );
    let dup_jwt = format!(
        "{}.{}.{}",
        encode_test_b64(
            br#"{"kid":"smuggled prose in duplicate kid","kid":"masterkeyfile:masterkey.cryptomator","typ":"JWT","alg":"HS256"}"#,
            true,
            false
        ),
        encode_test_b64(
            br#"{"jti":"12345678-1234-4234-8234-1234567890ab","format":8,"cipherCombo":"SIV_GCM"}"#,
            true,
            false
        ),
        encode_test_b64(&pseudo_ciphertext(32, 91303), true, false),
    );
    assert_ne!(
        check_payload_security_status(&buf_from(dup_jwt.as_bytes()), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P1] Cryptomator JWT with duplicate JSON key must be rejected"
    );

    //     (b) [P1] 48-col CRLF armored `age` smuggling ~3.24 KiB Base64 ASCII prose immediately after byte 262_144 MUST be rejected!
    let mut crlf48_age = age_hdr.to_vec();
    crlf48_age.extend_from_slice(&pseudo_ciphertext(188_600, 91310));
    let mut exploit_48 = format!(
        "-----BEGIN AGE ENCRYPTED FILE-----\r\n{}",
        wrap_b64_lines(&encode_test_b64(&crlf48_age, false, false), 48)
            .replace('\n', "\r\n")
    );
    exploit_48.truncate(HEAD_INSPECTION_BYTES);
    // Ensure we end cleanly on `\r\n` before appending 90 lines of 48-char CRLF Base64 prose (`3_240` decoded ASCII bytes)
    if let Some(last_lf) = exploit_48.rfind('\n') {
        exploit_48.truncate(last_lf + 1);
    }
    while exploit_48.len() < HEAD_INSPECTION_BYTES {
        let line48 = encode_test_b64(
            &pseudo_ciphertext(36, 91311 + exploit_48.len() as u64),
            false,
            false,
        );
        exploit_48.push_str(&line48);
        exploit_48.push_str("\r\n");
    }
    let prose_3240 =
        b"Plaintext English prose right past 256 KiB!!\r\n".repeat(80);
    exploit_48.push_str(
        &wrap_b64_lines(
            &encode_test_b64(&prose_3240[..3_240], false, false),
            48,
        )
        .replace('\n', "\r\n"),
    );
    exploit_48.push_str("-----END AGE ENCRYPTED FILE-----\r\n");
    let ex48_bytes = exploit_48.as_bytes();
    let mut ex48_sc = TailEntropyScanner::new();
    ex48_sc.push_chunk(ex48_bytes);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&ex48_bytes[..HEAD_INSPECTION_BYTES]),
            &ex48_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "[P1] 48-col CRLF armored age smuggling 3.24 KiB Base64 prose right after 262_144 must be rejected"
    );

    //     (c) [P2] >256 KiB encrypted PDFs where byte `262_144` cuts mid-`endobj` (`endob`) or mid-`>>` (`>`),
    //         AND where `tail[0]` (`EOF - 65_536`) lands mid-dictionary before `stream\n`, MUST pass!
    for cut_mid_dict_close in [false, true] {
        let mut p =
            b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 262050 >>\nstream\n".to_vec();
        let stm1_len = if cut_mid_dict_close {
            // Position `3 0 obj << /Filter /Standard >>` so `>>` straddles `262_143..262_145`!
            let suffix_before_gt =
                b"\nendstream\nendobj\n3 0 obj << /Length 50000 ";
            HEAD_INSPECTION_BYTES - p.len() - suffix_before_gt.len() - 1
        } else {
            // Position `\nendstream\nendob` so `endobj` straddles `262_144`!
            HEAD_INSPECTION_BYTES - p.len() - b"\nendstream\nendob".len()
        };
        p = format!(
            "%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length {stm1_len} >>\nstream\n"
        )
        .into_bytes();
        // Adjust exact stm1_len after header formatting
        let target_before = if cut_mid_dict_close {
            b"\nendstream\nendobj\n3 0 obj << /Length 42000 >".as_slice()
        } else {
            b"\nendstream\nendob".as_slice()
        };
        let exact_stm1 = HEAD_INSPECTION_BYTES - p.len() - target_before.len();
        p = format!(
            "%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length {exact_stm1} >>\nstream\n"
        )
        .into_bytes();
        let pad_spaces = HEAD_INSPECTION_BYTES
            .saturating_sub(p.len() + exact_stm1 + target_before.len());
        p.extend_from_slice(&pseudo_ciphertext(exact_stm1, 91320));
        if cut_mid_dict_close {
            p.extend_from_slice(
                b"\nendstream\nendobj\n3 0 obj << /Length 42000 ",
            );
            p.extend(std::iter::repeat_n(b' ', pad_spaces));
            p.extend_from_slice(b">>\nstream\n");
            assert_eq!(p[HEAD_INSPECTION_BYTES - 1], b'>');
            assert_eq!(p[HEAD_INSPECTION_BYTES], b'>');
        } else {
            p.push(b'\n');
            p.extend(std::iter::repeat_n(b' ', pad_spaces));
            p.extend_from_slice(
                b"endstream\nendobj\n3 0 obj << /Length 42000 >>\nstream\n",
            );
            assert_eq!(
                &p[HEAD_INSPECTION_BYTES - 5..HEAD_INSPECTION_BYTES + 1],
                b"endobj"
            );
        }
        p.extend_from_slice(&pseudo_ciphertext(42_000, 91321));
        // Also add a stream object whose dictionary lands right at `EOF - 65_536` (`tail[0]` mid-dict before `stream\n`)!
        p.extend_from_slice(
            b"\nendstream\nendobj\n4 0 obj\n<< /Type /XObject /Subtype /Image /Width 1200 /Height 800 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 65320 >>\nstream\n",
        );
        p.extend_from_slice(&pseudo_ciphertext(65_320, 91322));
        p.extend_from_slice(
            b"\nendstream\nendobj\n5 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\ntrailer << /Size 6 /Root 1 0 R /Encrypt 5 0 R >>\n%%EOF\n",
        );
        let mut pdf_sc = TailEntropyScanner::new();
        pdf_sc.push_chunk(&p);
        assert_eq!(
            super::check_streamed_payload_security_status(
                &buf_from(&p[..HEAD_INSPECTION_BYTES]),
                &pdf_sc,
                7.9
            ),
            (PayloadSecurityStatus::EncryptedBlob, true),
            "[P2] >256 KiB encrypted PDF with mid-token/mid-`>>` head cut (dict_close={cut_mid_dict_close}) & mid-dict tail cut must pass"
        );
    }

    //     (d) [P2] Direct-S2K OpenPGP `SKESK v5` (`rem.is_empty()`) + `SEIPD v2` valid 32-byte salt MUST pass,
    //         while `SEIPD v2` smuggling 32-byte ASCII prose in its unencrypted salt MUST be rejected!
    let mut skesk_v5_direct = vec![
        0xC3, 14, 5, 9, 2, 3, 8, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07,
        0x18, 0xFF, 0xD2, 52, 2, 9, 2, 12,
    ];
    skesk_v5_direct.extend_from_slice(&pseudo_ciphertext(32, 91330)); // 32B SEIPD v2 salt
    skesk_v5_direct.extend_from_slice(&pseudo_ciphertext(16, 91331)); // 16B AEAD tag (0B plaintext)
    assert_eq!(
        check_payload_security_status(&buf_from(&skesk_v5_direct), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P2] Direct-S2K OpenPGP SKESK v5 (`rem.is_empty()`) + SEIPD v2 must pass"
    );
    let mut bad_seipd_v2_salt = skesk_v5_direct.clone();
    bad_seipd_v2_salt[22..54]
        .copy_from_slice(b"32 bytes of ASCII prose in salt!");
    assert_eq!(
        envelopes::inspect_envelope_container(&bad_seipd_v2_salt),
        ContainerVerdict::NotMatched,
        "[P2] Binary SEIPD v2 with 32-byte ASCII prose salt must not extract ciphertext"
    );
    let mut zero_seipd_v2_salt = skesk_v5_direct.clone();
    zero_seipd_v2_salt[22..54].fill(b'A');
    assert_ne!(
        check_payload_security_status(&buf_from(&zero_seipd_v2_salt), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "[P2] Tiny binary SEIPD v2 with constant 32-byte salt must be rejected"
    );
    let armored_bad_salt = format!(
        "-----BEGIN PGP MESSAGE-----\n\n{}=12ab\n-----END PGP MESSAGE-----\n",
        wrap_b64_lines(&encode_test_b64(&bad_seipd_v2_salt, false, true), 64)
    );
    assert_eq!(
        check_payload_security_status(
            &buf_from(armored_bad_salt.as_bytes()),
            7.9
        ),
        PayloadSecurityStatus::UnencryptedPlaintext("OpenPGP Message"),
        "[P2] Armored SEIPD v2 with 32-byte ASCII prose salt must fail closed"
    );

    // 11. Pass-9 Regression ([P1]): ISO 32000-1 Annex F linearized encrypted PDF multipart classification & final-part validation!
    let mut annex_f_part1 =
        b"%PDF-1.7\n15 0 obj << /Linearized 1 /L 310000 /H [ 600 120 ] /O 18 /E 295000 /N 2 /T 309800 >> endobj\nxref\n15 4\n0000000010 00000 n \n0000000120 00000 n \n0000000240 00000 n \n0000000360 00000 n \ntrailer << /Size 19 /Root 16 0 R /Encrypt 17 0 R /Prev 309800 >>\nstartxref\n0\n%%EOF\n17 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 >> endobj\n18 0 obj << /Length 292000 >>\nstream\n".to_vec();
    annex_f_part1.extend_from_slice(&pseudo_ciphertext(292_000, 91401));
    assert_eq!(
        super::classify_multipart_part1_kind(
            &annex_f_part1[..HEAD_INSPECTION_BYTES]
        ),
        Some(super::Part1ContainerKind::Pdf(
            super::PdfPart1Subkind::LinearizedEncrypted
        )),
        "[P1] ISO 32000-1 Annex F linearized encrypted Part 1 must classify as LinearizedEncrypted"
    );
    let mut xref_100 =
        b"\nendstream\nendobj\nxref\n0 100\n0000000000 65535 f \n".to_vec();
    for i in 1..100u32 {
        xref_100
            .extend_from_slice(format!("{:010} 00000 n \n", i * 64).as_bytes());
    }
    let mut annex_f_part2 = pseudo_ciphertext(8_000, 91402);
    annex_f_part2.extend_from_slice(&xref_100);
    annex_f_part2
        .extend_from_slice(b"trailer << /Size 100 >>\nstartxref\n82\n%%EOF\n");
    let mut p2_sc = TailEntropyScanner::new();
    p2_sc.push_chunk(&annex_f_part2);
    assert_eq!(
        super::check_multipart_part_security_status(
            &buf_from(&annex_f_part2),
            &p2_sc,
            super::MultipartPartContext::UploadPart {
                part_number: 2,
                known_part1: None,
                prev_pdf_tail: None,
            },
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "[P1] ISO 32000-1 Annex F main trailer (`trailer << /Size 100 >>` without `/Prev` or `/Root`) must pass UploadPart(2)"
    );
    // Out-of-order plain unencrypted PDF tail (`trailer << /Size 100 /Root 1 0 R >>` without `/Encrypt` or `/Prev`) MUST be rejected!
    let mut unenc_p2 = pseudo_ciphertext(8_000, 91402);
    unenc_p2.extend_from_slice(&xref_100);
    unenc_p2.extend_from_slice(
        b"trailer << /Size 100 /Root 1 0 R >>\nstartxref\n82\n%%EOF\n",
    );
    let mut up2_sc = TailEntropyScanner::new();
    up2_sc.push_chunk(&unenc_p2);
    assert_ne!(
        super::check_multipart_part_security_status(
            &buf_from(&unenc_p2),
            &up2_sc,
            super::MultipartPartContext::UploadPart {
                part_number: 2,
                known_part1: None,
                prev_pdf_tail: None,
            },
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "[P1] Out-of-order plain unencrypted PDF tail with `/Root` and no `/Encrypt` must be rejected"
    );

    // 12. Pass-10 Regressions:
    //     (a) [P1] Adversarial `320 KiB` `xref\n` flood in `UploadPart(2)` and `330 KiB` `PutObject`
    //         MUST run in O(N) linear time (< 250 ms) with capped `XrefBoundary` candidates & zero-alloc token ring!
    let mut xref_flood_320k = b"xref\n".repeat(65_533);
    xref_flood_320k.extend_from_slice(b"bad!\n%%EOF\n");
    assert_eq!(xref_flood_320k.len(), 327_676);
    // 2.4 GHz virtualized CI runners take ~280ms at `opt-level = 0`, whereas
    // a quadratic blowup takes >15s.
    let xref_cpu_budget =
        std::time::Duration::from_millis(if cfg!(debug_assertions) {
            750
        } else {
            250
        });
    let t0 = CpuTimeBudget::start();
    let mut xf_sc = TailEntropyScanner::new();
    xf_sc.push_chunk(&xref_flood_320k);
    assert_ne!(
        super::check_multipart_part_security_status(
            &buf_from(&xref_flood_320k[..HEAD_INSPECTION_BYTES]),
            &xf_sc,
            super::MultipartPartContext::UploadPart {
                part_number: 2,
                known_part1: None,
                prev_pdf_tail: None,
            },
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "[P1] 320 KiB `xref` flood in UploadPart(2) must be rejected"
    );
    assert!(
        t0.elapsed() < xref_cpu_budget,
        "[P1] 320 KiB `xref` flood must complete in O(N) (< {xref_cpu_budget:?} CPU), took {:?}",
        t0.elapsed()
    );

    let mut put_xref_flood =
        b"%PDF-1.7\n1 0 obj << /Length 262100 >>\nstream\n".to_vec();
    put_xref_flood.extend_from_slice(&pseudo_ciphertext(262_100, 91450));
    put_xref_flood.extend_from_slice(&b"xref\n".repeat(13_100));
    put_xref_flood.extend_from_slice(b"bad!\n%%EOF\n");
    let t1 = CpuTimeBudget::start();
    let mut pxf_sc = TailEntropyScanner::new();
    pxf_sc.push_chunk(&put_xref_flood);
    assert_ne!(
        super::check_streamed_payload_security_status(
            &buf_from(&put_xref_flood[..HEAD_INSPECTION_BYTES]),
            &pxf_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "[P1] 330 KiB PutObject `xref` flood must be rejected"
    );
    assert!(
        t1.elapsed() < xref_cpu_budget,
        "[P1] 330 KiB PutObject `xref` flood must complete in O(N) (< {xref_cpu_budget:?} CPU), took {:?}",
        t1.elapsed()
    );
}

/// Generates true IID uniform pseudo-random AEAD-like bytes via SplitMix64 (NOT 256-byte permutations)
/// so finite-sample Shannon entropy variance and accidental byte prefix collisions are realistically stressed.
fn iid_aead_ciphertext(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0xD1B5_4A32_D192_ED03);
    let mut out = Vec::with_capacity(len);
    let full_words = len / 8;
    for _ in 0..full_words {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    let rem = len % 8;
    if rem > 0 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes()[..rem]);
    }
    out
}

fn decode_hex_test(hex_str: &str) -> Vec<u8> {
    assert!(hex_str.len().is_multiple_of(2));
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap())
        .collect()
}

fn build_stored_zlib_stream(cmf: u8, flg: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + 5 + payload.len() + 4);
    out.push(cmf);
    out.push(flg);
    out.push(0x01); // BFINAL = 1, BTYPE = 00 (stored)
    let len = payload.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&adler32(payload).to_be_bytes());
    out
}

#[test]
fn test_compressed_plaintext_detectors_parquet_lz4_zlib_and_git_pack() {
    // 1. Official xxHash32 (seed 0) reference vectors & LZ4 Frame positive/negative validation
    assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
    assert_eq!(xxh32(b"test", 0), 0x3E20_23CF);
    let stripe_32: [u8; 32] =
        std::array::from_fn(|i| (i as u8).wrapping_mul(7));
    let _ = xxh32(&stripe_32, 0);

    // 1a. LZ4 frame with 2-byte descriptor (FLG=0x60: v1 + B.Indep, BD=0x40: 64 KiB max block) + high-entropy compressed block
    let mut lz4_min = vec![0x04, 0x22, 0x4D, 0x18, 0x60, 0x40];
    let hc_min = ((xxh32(&lz4_min[4..6], 0) >> 8) & 0xFF) as u8;
    lz4_min.push(hc_min);
    let lz4_body = pseudo_ciphertext(4_096, 0x1213_0001);
    lz4_min.extend_from_slice(&(lz4_body.len() as u32).to_le_bytes());
    lz4_min.extend_from_slice(&lz4_body);
    lz4_min.extend_from_slice(&0u32.to_le_bytes()); // EndMark
    assert!(is_valid_lz4_frame(&lz4_min));
    assert_eq!(
        check_payload_security_status(&buf_from(&lz4_min), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("LZ4 Archive"),
        "LZ4 frame with valid xxHash32 header checksum and high-entropy compressed block must be rejected"
    );

    // 1b. LZ4 frame with 14-byte descriptor (C.Size + DictID + C.Checksum)
    let mut lz4_full = vec![0x04, 0x22, 0x4D, 0x18, 0x6D, 0x70];
    lz4_full.extend_from_slice(&65_536u64.to_le_bytes()); // Content Size
    lz4_full.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // Dict ID
    let hc_full = ((xxh32(&lz4_full[4..18], 0) >> 8) & 0xFF) as u8;
    lz4_full.push(hc_full);
    lz4_full.extend_from_slice(&(lz4_body.len() as u32).to_le_bytes());
    lz4_full.extend_from_slice(&lz4_body);
    assert_eq!(
        check_payload_security_status(&buf_from(&lz4_full), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("LZ4 Archive")
    );

    // 1c. Negative LZ4: wrong xxHash32 HC byte, non-zero reserved FLG/BD bits, or oversized block_len -> accepted as ciphertext
    let mut bad_lz4_hc = lz4_min.clone();
    bad_lz4_hc[6] ^= 0x01;
    assert!(!is_valid_lz4_frame(&bad_lz4_hc));
    assert_eq!(
        check_payload_security_status(&buf_from(&bad_lz4_hc), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // 2. Apache Parquet (`PAR1`) complete-footer & head-only (`> 256 KiB`) PageHeader validation
    // 2a. Complete Parquet file: PAR1 + high-entropy column chunk + Thrift Compact FileMetaData + footer_len + PAR1
    let mut parquet_full = b"PAR1".to_vec();
    parquet_full.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0002));
    let footer_meta = [
        0x15, 0x04, // 1: i32 version = 2 (zigzag 4)
        0x19, 0x1C, // 2: list<SchemaElement> (len 1, CT_STRUCT)
        0x00, // SchemaElement STOP
        0x16, 0xC8, 0x01, // 3: i64 num_rows = 100
        0x19, 0x0C, // 4: list<RowGroup> (len 0)
        0x00, // FileMetaData STOP
    ];
    parquet_full.extend_from_slice(&footer_meta);
    parquet_full.extend_from_slice(&(footer_meta.len() as u32).to_le_bytes());
    parquet_full.extend_from_slice(b"PAR1");
    assert!(is_valid_parquet(&parquet_full));
    assert_eq!(
        check_payload_security_status(&buf_from(&parquet_full), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("Apache Parquet")
    );

    // 2b. Head-only Parquet (`> 256 KiB` stream prefix without trailing PAR1): valid Thrift Compact PageHeader at offset 4
    let mut parquet_head = b"PAR1".to_vec();
    parquet_head.extend_from_slice(&[
        0x15, 0x04, // 1: PageType = DICTIONARY_PAGE (2 -> zigzag 4)
        0x15, 0x80,
        0x40, // 2: uncompressed_page_size = 4096 (zigzag 8192)
        0x15, 0x80, 0x20, // 3: compressed_page_size = 2048 (zigzag 4096)
        0x4C, // 7: dictionary_page_header (delta = 7 - 3 = 4, CT_STRUCT = 0x0C)
        0x15, 0x64, // 1: num_values = 50 (zigzag 100)
        0x15, 0x00, // 2: encoding = PLAIN
        0x00, 0x00, // DictionaryPageHeader STOP + PageHeader STOP
    ]);
    parquet_head.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0003));
    assert!(is_valid_parquet(&parquet_head));
    assert_eq!(
        check_payload_security_status(&buf_from(&parquet_head), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("Apache Parquet")
    );

    // 3. Raw RFC 1950 zlib streams (`78 01`, `78 5E`, `78 9C`, `78 DA` across Stored, Fixed, and Dynamic Huffman)
    // 3a. Dynamic Huffman zlib streams (levels 1/6/9 -> `78 01`, `78 9C`, `78 DA`)
    let zlib_lvl1 = decode_hex_test(
        "7801ed983d0ac24010467b4ff1913a37101b75c442096c04b1924ddc625041321bc1dbeb312cde05a61866be9fd7dbc13627f9ad5579667fb4ca2fbfdecb47bbd41d15f310e3e4439942e7bd2553d45ce7d04a4d1eabbf4ba32e6d2d697df90d592e7ae6b13fee85ff400fd053fc03bf241f90afc893e467fa02fd887e499f861fc04be04d7fc3d7bebdbe5c1b",
    );
    let zlib_lvl6 = decode_hex_test(
        "789cedcc310ac2401086d1de53fca4ce0dc4461db150021b41ac6413b7185490cc46f0f67a0c8bef1de0f576b0cd497e6b559ed91fadf2cbaff7f2d12e7547c53cc438f950a6d0796fc91435d739b45293c7eaefd2a84b5b4b5a5f7ec972d1f3f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1fdcdf705bdbe5c1b",
    );
    let zlib_lvl9 = decode_hex_test(
        "78daedcc310ac2401086d1de53fca4ce0dc4461db150021b41ac6413b7185490cc46f0f67a0c8bef1de0f576b0cd497e6b559ed91fadf2cbaff7f2d12e7547c53cc438f950a6d0796fc91435d739b45293c7eaefd2a84b5b4b5a5f7ec972d1f3f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1fdcdf705bdbe5c1b",
    );
    // Short Fixed Huffman `78 5E` ("hello world\n") -> `78 5e cb 48 cd c9 c9 57 28 cf 2f ca 49 e1 02 00 1e 72 04 67`
    let zlib_fixed_short =
        decode_hex_test("785ecb48cdc9c95728cf2fca49e102001e720467");
    // Stored-block `78 01` wrapping a PNG header + high-entropy image data (`H > 7.95`!)
    let mut inner_png = b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR".to_vec();
    inner_png.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0004));
    let zlib_stored_png = build_stored_zlib_stream(0x78, 0x01, &inner_png);
    assert!(
        calculate_content_entropy(&buf_from(&zlib_stored_png)) > 7.92,
        "Stored zlib wrapping high-entropy PNG must exceed 7.90 entropy threshold"
    );

    for (label, stream) in [
        ("78 01 dynamic", &zlib_lvl1),
        ("78 9C dynamic", &zlib_lvl6),
        ("78 DA dynamic", &zlib_lvl9),
        ("78 5E fixed short", &zlib_fixed_short),
        ("78 01 stored high-entropy PNG", &zlib_stored_png),
    ] {
        assert!(
            is_unencrypted_zlib_stream(stream),
            "Zlib validator must detect {label}"
        );
        assert_eq!(
            check_payload_security_status(&buf_from(stream), 7.9),
            PayloadSecurityStatus::UnencryptedPlaintext(
                "ZLIB Compressed Stream"
            ),
            "Zlib stream ({label}) must be rejected as UnencryptedPlaintext"
        );
    }

    // 3b. Negative zlib: 1,000 high-entropy ciphertexts explicitly starting with `78 01`, `78 5E`, `78 9C`, `78 DA` -> 0 false positives!
    for (idx, hdr) in [[0x78u8, 0x01], [0x78, 0x5E], [0x78, 0x9C], [0x78, 0xDA]]
        .into_iter()
        .cycle()
        .take(1_000)
        .enumerate()
    {
        let mut fake_zlib =
            iid_aead_ciphertext(2_048, 0x789C_0000 + idx as u64);
        fake_zlib[0..2].copy_from_slice(&hdr);
        assert!(
            !is_unencrypted_zlib_stream(&fake_zlib),
            "Random AEAD ciphertext #{idx} starting with {:02X?} must not match zlib",
            hdr
        );
        assert_eq!(
            check_payload_security_status(&buf_from(&fake_zlib), 7.9),
            PayloadSecurityStatus::EncryptedBlob,
            "Random AEAD ciphertext #{idx} starting with {:02X?} must be accepted",
            hdr
        );
    }

    // 4. Git `PACK` v2 and v3 packfiles
    for version in [2u32, 3u32] {
        let mut pack = b"PACK".to_vec();
        pack.extend_from_slice(&version.to_be_bytes());
        pack.extend_from_slice(&1u32.to_be_bytes()); // 1 object
        pack.push(0x38); // OBJ_BLOB (type 3), size 8 (single-byte varint)
        pack.extend_from_slice(&zlib_fixed_short);
        pack.extend_from_slice(&pseudo_ciphertext(
            4_096,
            0x1213_0010 + u64::from(version),
        ));
        assert!(is_valid_git_packfile(&pack));
        assert_eq!(
            check_payload_security_status(&buf_from(&pack), 7.9),
            PayloadSecurityStatus::UnencryptedPlaintext("Git Packfile"),
            "Git PACK v{version} payload must be rejected as Git Packfile"
        );
    }
}

#[test]
fn test_short_magic_false_positives_prefix_tail_smuggling_and_10k_aead_ciphertexts()
 {
    // 1. Real unencrypted `.mpg`, `.zst`, `.ico`, `.ttf`, and `.wav` payloads with high-entropy bodies -> REJECTED
    // 1a. Real MPEG-1/2 Video Sequence (`00 00 01 B3` + `00 00 01 B8` GOP) & MPEG-2 Pack (`00 00 01 BA`)
    let mut real_mpg_seq = vec![
        0x00, 0x00, 0x01, 0xB3, // sequence_header_code
        0x2D, 0x01, 0xE0, // 720 x 480
        0x24, // aspect=2 (4:3), fps=4 (29.97)
        0x09, 0xC4, 0x20, // bitrate + marker bit 1
        0x00, // no custom quant matrices
        0x00, 0x00, 0x01, 0xB8, // group_start_code at exact offset 12
    ];
    real_mpg_seq.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0101));
    assert!(is_valid_mpeg_stream(&real_mpg_seq));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_mpg_seq), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("video/mpeg")
    );

    let mut real_mpg_pack = vec![
        0x00, 0x00, 0x01, 0xBA, // pack_start_code
        0x44, 0x00, 0x04, 0x00, 0x04, 0x01, // MPEG-2 SCR + markers
        0x01, 0x89, 0xC3, // mux_rate + '11' markers
        0xF8, // reserved '11111' + stuffing=0
        0x00, 0x00, 0x01,
        0xBB, // system_header_start_code at exact offset 14
    ];
    real_mpg_pack.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0102));
    assert!(is_valid_mpeg_stream(&real_mpg_pack));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_mpg_pack), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("video/mpeg")
    );

    // 1b. Real RFC 8878 `.zst` frame (single-segment + compressed block with valid literals/sequences headers & exact frame_end)
    let zstd_comp_body = pseudo_ciphertext(2_048, 0x1213_0103);
    let mut real_zst = vec![
        0x28, 0xB5, 0x2F, 0xFD, // RFC 8878 magic
        0x60, // FHD: FCS_Flag=1 (2B FCS), Single_Segment=1, reserved=0
        0x00, 0x10, // FCS = 4096 + 256 = 4352
    ];
    let block_len = (2 + zstd_comp_body.len()) as u32;
    let bh = 1u32 | (2u32 << 1) | (block_len << 3); // last_block=1, Compressed_Block=2
    real_zst.extend_from_slice(&bh.to_le_bytes()[..3]);
    real_zst.push(0x09); // RLE_Literals_Block (type=1, size_fmt=2 -> 1B hdr, regen=1), 1B payload follows
    real_zst.push(b'X');
    let mut seq_payload = zstd_comp_body;
    seq_payload[0] = 0x01; // 1 sequence
    seq_payload[1] = 0x00; // Symbol_Compression_Modes reserved bits 1..0 == 00
    real_zst.extend_from_slice(&seq_payload);
    assert!(is_valid_zstd_frame(&real_zst));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_zst), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("ZSTD Archive")
    );

    // 1c. Real `.ico` (ICONDIR + ICONDIRENTRY + embedded PNG icon payload)
    let mut real_ico = vec![0u8; 22];
    real_ico[0..6].copy_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x00]);
    real_ico[6..14].copy_from_slice(&[64, 64, 0, 0, 1, 0, 32, 0]);
    real_ico[14..18].copy_from_slice(&4_104u32.to_le_bytes());
    real_ico[18..22].copy_from_slice(&22u32.to_le_bytes());
    real_ico
        .extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    real_ico.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0104));
    assert!(is_valid_ico_header(&real_ico));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_ico), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("image/x-icon")
    );

    // 1d. Real `.ttf` (TrueType OffsetSubtable with algebraic searchRange/entrySelector/rangeShift + ASCII tag)
    let mut real_ttf = vec![
        0x00, 0x01, 0x00, 0x00, // sfnt version 1.0
        0x00, 0x0C, // numTables = 12
        0x00, 0x80, // searchRange = 8 * 16 = 128
        0x00, 0x03, // entrySelector = log2(8) = 3
        0x00, 0x40, // rangeShift = 192 - 128 = 64
        b'h', b'e', b'a', b'd', // ASCII table tag
    ];
    real_ttf.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0105));
    assert!(is_valid_sfnt_font_header(&real_ttf));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_ttf), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("font/ttf")
    );

    // 1e. Real `.wav` (`RIFF....WAVEfmt ` + high-entropy PCM audio)
    let mut real_wav = b"RIFF".to_vec();
    real_wav.extend_from_slice(&4_120u32.to_le_bytes());
    real_wav.extend_from_slice(b"WAVEfmt ");
    real_wav.extend_from_slice(&pseudo_ciphertext(4_096, 0x1213_0106));
    assert!(is_valid_riff_header(&real_wav));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_wav), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("RIFF/WAVE Container")
    );

    // 2. Synthetic high-entropy ciphertexts colliding with short/4-byte magic prefixes -> ACCEPTED (`0` false positives)
    let collision_prefixes: &[(&[u8], &str)] = &[
        (
            &[0x00, 0x00, 0x01, 0xB3, 0x00, 0x00],
            "MPEG 00 00 01 B3 invalid size",
        ),
        (
            &[0x00, 0x00, 0x01, 0xBA, 0xFF, 0x00],
            "MPEG 00 00 01 BA invalid SCR",
        ),
        (
            &[0x28, 0xB5, 0x2F, 0xFD, 0x08, 0x00],
            "ZSTD 28 B5 2F FD reserved FHD bit",
        ),
        (
            &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10, 0x07, 0x00, 0x00],
            "ZSTD reserved block_type=3",
        ),
        (&[0x22, 0xB5, 0x2F, 0xFD], "Legacy ZSTD v0.2 22 B5 2F FD"),
        (&[0x1E, 0xB5, 0x2F, 0xFD], "Legacy ZSTD v0.1 1E B5 2F FD"),
        (
            &[0x50, 0x2A, 0x4D, 0x18, 0xFF, 0xFF, 0xFF, 0x7F],
            "ZSTD skippable without frame",
        ),
        (
            &[0x00, 0x00, 0x01, 0x00, 0x55, 0x77],
            "ICO 00 00 01 00 invalid idCount",
        ),
        (
            &[0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 16, 16, 0, 9],
            "CUR nonzero bReserved",
        ),
        (
            &[0x00, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x12, 0x34],
            "TTF bad searchRange",
        ),
        (
            &[0x78, 0x9C, 0xFF, 0xFF, 0xAA, 0x55],
            "Zlib 78 9C invalid DEFLATE",
        ),
        (b"PAR1\x99\x88\x77\x66", "Parquet PAR1 random body"),
        (
            &[0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x00],
            "LZ4 bad xxHash32 HC",
        ),
        (b"PACK\x00\x00\x00\x99", "Git PACK invalid version"),
        (
            b"RIFF\x24\x10\x00\x00\xDE\xAD\xBE\xEF",
            "RIFF unrecognized 4CC",
        ),
        (b"8BPS\x99\x99", "PSD invalid version"),
        (b"\x00asm\x99\x88\x77\x66", "WASM invalid version"),
        (
            &[0xCA, 0xFE, 0xBA, 0xBE, 0x12, 0x34, 0x56, 0x40],
            "CAFEBABE invalid minor/major",
        ),
        (
            &[0xCF, 0xFA, 0xED, 0xFE, 0x99, 0x88, 0x77, 0x66],
            "Mach-O invalid cputype",
        ),
    ];
    for (idx, &(prefix, label)) in collision_prefixes.iter().enumerate() {
        let mut cipher = iid_aead_ciphertext(4_096, 0xC011_0000 + idx as u64);
        cipher[..prefix.len()].copy_from_slice(prefix);
        assert_eq!(
            check_payload_security_status(&buf_from(&cipher), 7.9),
            PayloadSecurityStatus::EncryptedBlob,
            "High-entropy ciphertext with collision prefix [{label}] was falsely rejected"
        );
    }

    // Also test offset-magic collisions (`DICM` at 128, `GPAT`/`GIMP` at 20) on high-entropy ciphertext
    let mut dicm_cipher = iid_aead_ciphertext(4_096, 0xD1C4_0001);
    dicm_cipher[128..132].copy_from_slice(b"DICM");
    dicm_cipher[132..134].copy_from_slice(&[0x99, 0x88]);
    assert_eq!(
        check_payload_security_status(&buf_from(&dicm_cipher), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let mut gpat_cipher = iid_aead_ciphertext(4_096, 0xD1C4_0002);
    gpat_cipher[20..24].copy_from_slice(b"GPAT");
    gpat_cipher[0..4].copy_from_slice(&0x9988_7766u32.to_be_bytes());
    assert_eq!(
        check_payload_security_status(&buf_from(&gpat_cipher), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // 3. 511-Byte Prefix & 4,094-Byte Tail-Remainder Plaintext Smuggling -> REJECTED
    // 3a. >= 4 KiB ciphertext prefixed with `\x00` + 511 ASCII bytes OR `\x00` + 511 zero bytes
    let mut nul_ascii_prefix = vec![0x00u8];
    nul_ascii_prefix
        .extend_from_slice(&b"CONFIDENTIAL HEADER RECORD ".repeat(19)[..511]);
    assert_eq!(nul_ascii_prefix.len(), 512);
    nul_ascii_prefix
        .extend_from_slice(&iid_aead_ciphertext(4_096, 0x5110_0001));
    assert_eq!(
        check_payload_security_status(&buf_from(&nul_ascii_prefix), 7.9),
        PayloadSecurityStatus::LowEntropyUnencrypted,
        "4.5 KiB payload prefixed with \\x00 + 511 ASCII bytes must be rejected"
    );

    let mut nul_zero_prefix = vec![0x00u8; 512];
    nul_zero_prefix.extend_from_slice(&iid_aead_ciphertext(4_096, 0x5110_0002));
    assert_eq!(
        check_payload_security_status(&buf_from(&nul_zero_prefix), 7.9),
        PayloadSecurityStatus::LowEntropyUnencrypted,
        "4.5 KiB payload prefixed with 512 zero bytes must be rejected"
    );

    // Spoofed `Salted__` + 504 ASCII bytes + 4 KiB ciphertext -> rejected; genuine `RCLONE\x00\x00` + nonce + cipher -> accepted
    let mut spoof_salted = b"Salted__".to_vec();
    spoof_salted.extend_from_slice(&[b'A'; 504]);
    spoof_salted.extend_from_slice(&iid_aead_ciphertext(4_096, 0x5110_0003));
    assert_eq!(
        check_payload_security_status(&buf_from(&spoof_salted), 7.9),
        PayloadSecurityStatus::LowEntropyUnencrypted
    );

    let mut valid_rclone = b"RCLONE\x00\x00".to_vec();
    valid_rclone.extend_from_slice(&iid_aead_ciphertext(4_096, 0x5110_0004));
    assert_eq!(
        check_payload_security_status(&buf_from(&valid_rclone), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Genuine LUKS2 & KeePass KDBX4 headers + high-entropy encrypted body -> accepted
    let mut valid_luks2 = vec![0u8; 512];
    valid_luks2[..8].copy_from_slice(b"LUKS\xBA\xBE\x00\x02");
    valid_luks2[8..16].copy_from_slice(&16_384u64.to_be_bytes());
    valid_luks2[16..24].copy_from_slice(&1u64.to_be_bytes());
    valid_luks2[24..33].copy_from_slice(b"cryptroot");
    valid_luks2[72..78].copy_from_slice(b"sha256");
    valid_luks2[104..168]
        .copy_from_slice(&iid_aead_ciphertext(64, 0x5110_0005));
    valid_luks2[168..204]
        .copy_from_slice(b"01234567-89ab-cdef-0123-456789abcdef");
    valid_luks2[448..480]
        .copy_from_slice(&iid_aead_ciphertext(32, 0x5110_0007));
    valid_luks2.extend_from_slice(&iid_aead_ciphertext(4_096, 0x5110_0006));
    assert_eq!(
        check_payload_security_status(&buf_from(&valid_luks2), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // 3b. Tail remainder (`256 B`, `2,049 B`, `4,095 B`) starting with `\x80` + ASCII/zero plaintext after `256 KiB` -> REJECTED
    let head_256k = iid_aead_ciphertext(HEAD_INSPECTION_BYTES, 0x7A11_0000);
    let head_buf = buf_from(&head_256k);
    for rem_plain_len in [255usize, 2_048, 4_094] {
        for fill_byte in [b'A', 0x00u8] {
            let mut sc = TailEntropyScanner::new();
            sc.push_chunk(&head_256k);
            let mut smuggled_rem = Vec::with_capacity(1 + rem_plain_len);
            smuggled_rem.push(0x80);
            smuggled_rem.resize(1 + rem_plain_len, fill_byte);
            sc.push_chunk(&smuggled_rem);
            let (st, tail_ok) = super::check_streamed_payload_security_status(
                &head_buf, &sc, 7.9,
            );
            assert_eq!(st, PayloadSecurityStatus::EncryptedBlob);
            assert!(
                !tail_ok,
                "Post-256KiB \\x80 + {rem_plain_len} bytes of {fill_byte:#04x} must fail tail entropy validation"
            );
        }
    }

    // 4. 10,000 deterministic-PRNG IID AEAD ciphertexts across varied sizes -> 0 false rejections!
    let shared_256k_prefix =
        iid_aead_ciphertext(HEAD_INSPECTION_BYTES, 0xAEAD_B000);
    for trial in 0u64..10_000 {
        if trial < 8_000 {
            let sz = match trial % 4 {
                0 => 512,
                1 => 2_048,
                2 => 4_096,
                _ => 8_192,
            };
            let blob = iid_aead_ciphertext(sz, 0xAEAD_0000_0000 + trial);
            let status = check_payload_security_status(&buf_from(&blob), 7.9);
            assert_eq!(
                status,
                PayloadSecurityStatus::EncryptedBlob,
                "AEAD trial #{trial} (size={sz}) suffered false rejection: {status:?}"
            );
        } else {
            let tail_rem = match trial % 6 {
                0 => 64,
                1 => 200,
                2 => 256,
                3 => 2_048,
                4 => 4_095,
                _ => HEAD_INSPECTION_BYTES, // exact 512 KiB (`window_len == 0`)
            };
            let mut head = shared_256k_prefix.clone();
            let unique_head =
                iid_aead_ciphertext(1_024, 0xAEAD_1000_0000 + trial);
            head[..1_024].copy_from_slice(&unique_head);
            let tail_chunk = if tail_rem == HEAD_INSPECTION_BYTES {
                let mut second_256k = shared_256k_prefix.clone();
                let unique_tail =
                    iid_aead_ciphertext(4_096, 0xAEAD_2000_0000 + trial);
                let start = HEAD_INSPECTION_BYTES - 4_096;
                second_256k[start..].copy_from_slice(&unique_tail);
                second_256k
            } else {
                iid_aead_ciphertext(tail_rem, 0xAEAD_2000_0000 + trial)
            };
            let mut sc = TailEntropyScanner::new();
            sc.push_chunk(&head);
            sc.push_chunk(&tail_chunk);
            let (status, tail_ok) =
                super::check_streamed_payload_security_status(
                    &buf_from(&head),
                    &sc,
                    7.9,
                );
            assert_eq!(
                (status, tail_ok),
                (PayloadSecurityStatus::EncryptedBlob, true),
                "Streamed AEAD trial #{trial} (256 KiB + {tail_rem} B) suffered false rejection"
            );
        }
    }
}

#[test]
fn test_step_c_defects_1_to_4_binary_headers_tail_remainders_deflate_cpu_and_short_magics()
 {
    // =========================================================================
    // DEFECT #1: `bytes[0..512]` Prefix Plaintext Smuggling vs Genuine Envelopes
    // =========================================================================
    // 1a. Saltpack v2 positive (`bin8` 0xC4 and `bin16` 0xC5 double-encoded) & smuggling negatives
    let build_valid_saltpack_v2 = |use_bin16: bool,
                                   num_recips: usize|
     -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(b"\x96\xA8saltpack\x92\x02\x00\x00\xC4\x20");
        inner.extend_from_slice(&iid_aead_ciphertext(32, 0x5A17_0001)); // 32B ephemeral key
        inner.extend_from_slice(&[0xC4, 48]);
        inner.extend_from_slice(&iid_aead_ciphertext(48, 0x5A17_0002)); // 48B sender secretbox
        inner.push(0x90 | (num_recips as u8));
        for r in 0..num_recips {
            inner.extend_from_slice(&[0x92, 0xC4, 32]);
            inner.extend_from_slice(&iid_aead_ciphertext(
                32,
                0x5A17_0100 + r as u64,
            ));
            inner.extend_from_slice(&[0xC4, 48]);
            inner.extend_from_slice(&iid_aead_ciphertext(
                48,
                0x5A17_0200 + r as u64,
            ));
        }
        let mut out = Vec::new();
        if use_bin16 {
            out.push(0xC5);
            out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        } else {
            out.push(0xC4);
            out.push(inner.len() as u8);
        }
        out.extend_from_slice(&inner);
        out.extend_from_slice(&iid_aead_ciphertext(4_096, 0x5A17_0999));
        out
    };
    let sp_bin8 = build_valid_saltpack_v2(false, 1);
    let sp_bin16 = build_valid_saltpack_v2(true, 3);
    assert_eq!(
        check_payload_security_status(&buf_from(&sp_bin8), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&sp_bin16), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    // Saltpack `bin16` (`0xC5`) + 480B ASCII prose inside header recipient area -> REJECTED
    let mut sp_bin16_smuggle = vec![0xC5];
    let smuggle_hlen = 16u16 + 32 + 445; // 493B inner header -> body_off = 496
    sp_bin16_smuggle.extend_from_slice(&smuggle_hlen.to_be_bytes());
    sp_bin16_smuggle
        .extend_from_slice(b"\x96\xA8saltpack\x92\x02\x00\x00\xC4\x20");
    sp_bin16_smuggle.extend_from_slice(&iid_aead_ciphertext(32, 0x5A17_1001));
    sp_bin16_smuggle.extend_from_slice(
        &b"EXFILTRATED PLAINTEXT SECRET RECORD INSIDE SALTPACK BIN16 "
            .repeat(9)[..445],
    );
    sp_bin16_smuggle
        .extend_from_slice(&iid_aead_ciphertext(4_096, 0x5A17_1002));
    assert_ne!(
        check_payload_security_status(&buf_from(&sp_bin16_smuggle), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Saltpack bin16 (0xC5) smuggling 445B ASCII prose inside 0..512 must be rejected"
    );

    // Bare non-spec `\x96\xA8saltpack` + prose -> REJECTED
    let mut sp_bare_smuggle =
        b"\x96\xA8saltpack\x92\x02\x00\x00\xC4\x20".to_vec();
    sp_bare_smuggle.extend_from_slice(&iid_aead_ciphertext(32, 0x5A17_1003));
    sp_bare_smuggle.extend_from_slice(
        &b"SMUGGLED PLAINTEXT AFTER BARE FIXARRAY SALTPACK ".repeat(10)[..464],
    );
    sp_bare_smuggle.extend_from_slice(&iid_aead_ciphertext(4_096, 0x5A17_1004));
    assert_ne!(
        check_payload_security_status(&buf_from(&sp_bare_smuggle), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Bare \\x96\\xA8saltpack without outer bin8/bin16 wrapper must be rejected"
    );

    // 1b. KDBX4 positive & KDBX Comment TLV (`field_id = 1`) / PublicCustomData prose smuggling negatives
    let build_kdbx4_vdict = |salt_seed: u64| -> Vec<u8> {
        let mut vd = vec![0x00, 0x01]; // Version 0x0100 LE
        // "$UUID" -> 16B Argon2id UUID
        vd.push(0x42);
        vd.extend_from_slice(&5u32.to_le_bytes());
        vd.extend_from_slice(b"$UUID");
        vd.extend_from_slice(&16u32.to_le_bytes());
        vd.extend_from_slice(&iid_aead_ciphertext(16, salt_seed + 1));
        // "S" -> 32B high-entropy KDF salt
        vd.push(0x42);
        vd.extend_from_slice(&1u32.to_le_bytes());
        vd.extend_from_slice(b"S");
        vd.extend_from_slice(&32u32.to_le_bytes());
        vd.extend_from_slice(&iid_aead_ciphertext(32, salt_seed + 2));
        // "I" -> u64 iterations = 3
        vd.push(0x05);
        vd.extend_from_slice(&1u32.to_le_bytes());
        vd.extend_from_slice(b"I");
        vd.extend_from_slice(&8u32.to_le_bytes());
        vd.extend_from_slice(&3u64.to_le_bytes());
        vd.push(0x00); // VariantDictionary terminator
        vd
    };
    let build_kdbx4 = |extra_field: Option<(u8, &[u8])>| -> Vec<u8> {
        let mut k = vec![
            0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, // KDBX sig
            0x00, 0x00, 0x04, 0x00, // v4.0 LE
        ];
        let push_tlv = |buf: &mut Vec<u8>, fid: u8, data: &[u8]| {
            buf.push(fid);
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(data);
        };
        // 2: CipherID (16B ChaCha20 UUID)
        push_tlv(
            &mut k,
            2,
            &[
                0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24,
                0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
            ],
        );
        // 3: CompressionFlags = 1 (GZip)
        push_tlv(&mut k, 3, &1u32.to_le_bytes());
        // 4: MasterSeed (32B)
        push_tlv(&mut k, 4, &iid_aead_ciphertext(32, 0x4DB8_0001));
        // 7: EncryptionIV (12B ChaCha20 nonce)
        push_tlv(&mut k, 7, &iid_aead_ciphertext(12, 0x4DB8_0002));
        // 11: KdfParameters VariantDictionary
        let vd = build_kdbx4_vdict(0x4DB8_0010);
        push_tlv(&mut k, 11, &vd);
        if let Some((fid, fbytes)) = extra_field {
            push_tlv(&mut k, fid, fbytes);
        }
        // 0: EndOfHeader (\r\n\r\n)
        push_tlv(&mut k, 0, b"\r\n\r\n");
        // 64B SHA-256 + HMAC-SHA-256 + encrypted payload
        k.extend_from_slice(&iid_aead_ciphertext(4_096, 0x4DB8_0099));
        k
    };
    let valid_kdbx4 = build_kdbx4(None);
    assert_eq!(
        check_payload_security_status(&buf_from(&valid_kdbx4), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    let kdbx_comment_smuggle = build_kdbx4(Some((
        1,
        b"Smuggled plaintext comment inside KDBX header TLV field 1!!",
    )));
    assert_ne!(
        check_payload_security_status(&buf_from(&kdbx_comment_smuggle), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "KDBX Comment TLV (field_id = 1) smuggling plaintext must be rejected"
    );

    let mut custom_prose = vec![0x00, 0x01];
    custom_prose.extend_from_slice(
        b"Smuggled plaintext prose inside KDBX PublicCustomData field 12!!",
    );
    let kdbx_custom_smuggle = build_kdbx4(Some((12, &custom_prose)));
    assert_ne!(
        check_payload_security_status(&buf_from(&kdbx_custom_smuggle), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "KDBX PublicCustomData (field_id = 12) carrying ASCII prose must be rejected"
    );

    // 1c. LUKS1 positive + LUKS1/LUKS2 header padding prose smuggling -> REJECTED
    let mut valid_luks1 = vec![0u8; 592];
    valid_luks1[..8].copy_from_slice(b"LUKS\xBA\xBE\x00\x01");
    valid_luks1[8..11].copy_from_slice(b"aes");
    valid_luks1[40..51].copy_from_slice(b"xts-plain64");
    valid_luks1[72..78].copy_from_slice(b"sha256");
    valid_luks1[104..108].copy_from_slice(&4_096u32.to_be_bytes());
    valid_luks1[108..112].copy_from_slice(&32u32.to_be_bytes());
    valid_luks1[112..164]
        .copy_from_slice(&iid_aead_ciphertext(52, 0x10C5_0001));
    valid_luks1[164..168].copy_from_slice(&100_000u32.to_be_bytes());
    valid_luks1[168..204]
        .copy_from_slice(b"fedcba98-7654-3210-fedc-ba9876543210");
    // Keyslot 0 active (0x00AC71F3), slots 1..7 disabled (0x0000DEAD)
    valid_luks1[208..212].copy_from_slice(&0x00AC_71F3u32.to_be_bytes());
    valid_luks1[212..216].copy_from_slice(&150_000u32.to_be_bytes());
    valid_luks1[216..248]
        .copy_from_slice(&iid_aead_ciphertext(32, 0x10C5_0002));
    valid_luks1[248..252].copy_from_slice(&8u32.to_be_bytes());
    valid_luks1[252..256].copy_from_slice(&4_000u32.to_be_bytes());
    for s in 1..8usize {
        let off = 208 + s * 48;
        valid_luks1[off..off + 4]
            .copy_from_slice(&0x0000_DEADu32.to_be_bytes());
    }
    valid_luks1.extend_from_slice(&iid_aead_ciphertext(4_096, 0x10C5_0003));
    assert_eq!(
        check_payload_security_status(&buf_from(&valid_luks1), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    let mut luks1_pad_smuggle = valid_luks1.clone();
    luks1_pad_smuggle[260..300]
        .copy_from_slice(b"SECRET PLAINTEXT IN INACTIVE KEYSLOT PAD");
    assert_ne!(
        check_payload_security_status(&buf_from(&luks1_pad_smuggle), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "LUKS1 inactive keyslot prose smuggling must be rejected"
    );

    let mut valid_luks2 = vec![0u8; 512];
    valid_luks2[..8].copy_from_slice(b"LUKS\xBA\xBE\x00\x02");
    valid_luks2[8..16].copy_from_slice(&16_384u64.to_be_bytes());
    valid_luks2[16..24].copy_from_slice(&1u64.to_be_bytes());
    valid_luks2[24..33].copy_from_slice(b"cryptroot");
    valid_luks2[72..78].copy_from_slice(b"sha256");
    valid_luks2[104..168]
        .copy_from_slice(&iid_aead_ciphertext(64, 0x10C5_0010));
    valid_luks2[168..204]
        .copy_from_slice(b"01234567-89ab-cdef-0123-456789abcdef");
    valid_luks2[448..480]
        .copy_from_slice(&iid_aead_ciphertext(32, 0x10C5_0011));
    valid_luks2.extend_from_slice(&iid_aead_ciphertext(4_096, 0x10C5_0012));
    assert_eq!(
        check_payload_security_status(&buf_from(&valid_luks2), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );

    let mut luks2_pad_smuggle = valid_luks2.clone();
    luks2_pad_smuggle[300..348]
        .copy_from_slice(b"SMUGGLED PLAINTEXT IN LUKS2 RESERVED PADDING 264");
    assert_ne!(
        check_payload_security_status(&buf_from(&luks2_pad_smuggle), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "LUKS2 _padding (264..448) prose smuggling must be rejected"
    );

    let mut luks2_pad4096_smuggle = valid_luks2;
    luks2_pad4096_smuggle[480..512]
        .copy_from_slice(b"SMUGGLED PROSE IN LUKS2 480..512");
    assert_ne!(
        check_payload_security_status(&buf_from(&luks2_pad4096_smuggle), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "LUKS2 _padding4096 (480..512) prose smuggling must be rejected"
    );

    // =========================================================================
    // DEFECT #2: `< 256` Remainder, `0`-Remainder (`512 KiB`), & Multipart `5 MiB`
    // =========================================================================
    let head_256k = iid_aead_ciphertext(HEAD_INSPECTION_BYTES, 0xDEF2_0001);
    let head_buf = buf_from(&head_256k);

    // 2a. `256 KiB` + `200`B ASCII prose (`< 256` remainder, both pure ASCII & `\x80` + 199B prose) -> REJECTED
    for with_leading_high_bit in [false, true] {
        let mut sc = TailEntropyScanner::new();
        sc.push_chunk(&head_256k);
        let mut rem200 =
            b"Smuggled 200-byte ASCII prose tail after 256 KiB head window! "
                .repeat(4)[..200]
                .to_vec();
        if with_leading_high_bit {
            rem200[0] = 0x80;
        }
        sc.push_chunk(&rem200);
        let (_, tail_ok) =
            super::check_streamed_payload_security_status(&head_buf, &sc, 7.9);
        assert!(
            !tail_ok,
            "256 KiB + 200B prose (high_bit={with_leading_high_bit}) must fail tail verification"
        );
    }

    // 2b. Exact `512 KiB` (`window_len == 0`) ending in `4,000`B ASCII prose -> REJECTED
    let mut second_256k_bad =
        iid_aead_ciphertext(HEAD_INSPECTION_BYTES - 4_000, 0xDEF2_0002);
    second_256k_bad.extend_from_slice(
        &b"EXACT 512 KiB ZERO-REMAINDER TAIL SMUGGLING ATTACK PAYLOAD! "
            .repeat(67)[..4_000],
    );
    assert_eq!(second_256k_bad.len(), HEAD_INSPECTION_BYTES);
    let mut sc_512k = TailEntropyScanner::new();
    sc_512k.push_chunk(&head_256k);
    sc_512k.push_chunk(&second_256k_bad);
    assert_eq!(sc_512k.window_len, 0);
    let (_, tail_512k_ok) =
        super::check_streamed_payload_security_status(&head_buf, &sc_512k, 7.9);
    assert!(
        !tail_512k_ok,
        "Exact 512 KiB stream (window_len == 0) ending in 4,000B ASCII prose must be rejected"
    );

    // 2c. `5 MiB` (`20 * 256 KiB`) multipart `Part 1` starting with `RCLONE\x00\x00` and ending in `4,000`B ASCII prose -> REJECTED
    let five_mib = 20 * HEAD_INSPECTION_BYTES;
    let mut part1_5m = iid_aead_ciphertext(five_mib, 0xDEF2_0003);
    part1_5m[..8].copy_from_slice(b"RCLONE\x00\x00");
    part1_5m[five_mib - 4_000..].copy_from_slice(
        &b"MULTIPART 5 MiB RCLONE PART 1 TAIL SMUGGLING PROSE! ".repeat(77)
            [..4_000],
    );
    let p1_head = buf_from(&part1_5m[..HEAD_INSPECTION_BYTES]);
    let mut p1_sc = TailEntropyScanner::new();
    p1_sc.push_chunk(&part1_5m);
    let mut p1_summary = summarize_multipart_part(&p1_head, &p1_sc);
    assert!(
        !p1_summary.streamed_tail_ok,
        "5 MiB RCLONE Part 1 ending in 4,000B prose must fail streamed_tail_ok"
    );
    // Even if `streamed_tail_ok` were forged true on a legacy persisted summary, `verify_multipart_summaries_o1`
    // MUST still reject at the cross-part boundary & assembled tail check!
    p1_summary.streamed_tail_ok = true;
    let part2_5m = iid_aead_ciphertext(five_mib, 0xDEF2_0004);
    let p2_head = buf_from(&part2_5m[..HEAD_INSPECTION_BYTES]);
    let mut p2_sc = TailEntropyScanner::new();
    p2_sc.push_chunk(&part2_5m);
    let p2_summary = summarize_multipart_part(&p2_head, &p2_sc);
    let rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u1".to_string(),
            part_number: 1,
            part_path: String::new(),
            etag: "\"p1\"".to_string(),
            size_bytes: five_mib as i64,
            created_at: String::new(),
            sort_timestamp_ns: 0,
            inspection_summary: Some(p1_summary),
        },
        crate::db::MultipartPartRecord {
            upload_id: "u1".to_string(),
            part_number: 2,
            part_path: String::new(),
            etag: "\"p2\"".to_string(),
            size_bytes: five_mib as i64,
            created_at: String::new(),
            sort_timestamp_ns: 0,
            inspection_summary: Some(p2_summary),
        },
    ];
    let mp_outcome = verify_multipart_summaries_o1(
        &p1_head,
        None,
        &rows,
        (2 * five_mib) as i64,
        false,
        None,
    );
    assert!(
        !matches!(mp_outcome, SummaryVerificationOutcome::Passed),
        "verify_multipart_summaries_o1 must not exempt >= 5 MiB RCLONE Part 1 boundary/tail"
    );

    // =========================================================================
    // DEFECT #3: `64 KiB` `78 9C` Packed With `50,000` Empty Fixed-Huffman Blocks
    // =========================================================================
    // 4 empty non-final Fixed-Huffman blocks (`bfinal=0, btype=01, EOB=0000000` = 10 bits `0x002`) pack into 5 exact bytes.
    let mut empty_fixed_flood = vec![0x78, 0x9C];
    for _ in 0..12_500 {
        empty_fixed_flood.extend_from_slice(&[0x02, 0x08, 0x20, 0x80, 0x00]);
    }
    empty_fixed_flood.resize(65_536, 0x00);
    // Warm the code path once, then take the MINIMUM CPU time over 3 runs: a
    // single cold sample under a fully-loaded 1000-test parallel runner inflates
    // `getrusage` deltas with page-fault/scheduler noise even though the parser
    // halts after the 3rd empty block (O(1) work). A genuine algorithmic blowup
    // repeats its cost on every run, so the min-of-3 guard stays strict.
    // 256 KiB full-buffer inspection at `opt-level = 0` takes ~5.5ms on
    // 2.4 GHz CI runners, whereas an unbounded 50k empty-block deflate DoS
    // takes >200ms.
    let deflate_cpu_budget =
        std::time::Duration::from_millis(if cfg!(debug_assertions) {
            20
        } else {
            5
        });
    assert!(!is_unencrypted_zlib_stream(&empty_fixed_flood));
    let mut elapsed_raw = std::time::Duration::MAX;
    for _ in 0..3 {
        let t0 = CpuTimeBudget::start();
        assert!(!is_unencrypted_zlib_stream(&empty_fixed_flood));
        elapsed_raw = elapsed_raw.min(t0.elapsed());
    }
    assert!(
        elapsed_raw < deflate_cpu_budget,
        "50,000 empty Fixed-Huffman blocks took {elapsed_raw:?} CPU (>= {deflate_cpu_budget:?})"
    );

    // High-entropy ciphertext starting with `78 9C` + 3 empty Fixed-Huffman blocks + random AEAD tail -> `EncryptedBlob` in `< deflate_cpu_budget`
    let mut zlib_empty_then_cipher = iid_aead_ciphertext(65_536, 0xDEF3_0001);
    zlib_empty_then_cipher[0..7]
        .copy_from_slice(&[0x78, 0x9C, 0x02, 0x08, 0x20, 0x80, 0x00]);
    // The DEFECT #3 guarantee is that the zlib trial-inflater rejects the
    // empty-block prefix in O(1): measure the zlib gate directly (min-of-3,
    // sub-microsecond work). The full `check_payload_security_status` call also
    // runs the O(N) 64 KiB entropy pass, whose single-shot `getrusage` delta is
    // inflated to a full scheduler quantum whenever the kernel accounts an
    // involuntary preemption as consumed CPU under the loaded runner. Block
    // averaging is NOT sufficient (one 50ms quantum over 10 calls still trips
    // a 5ms bound), so time each call individually and take the MINIMUM: a
    // sporadic preemption inflates only one sample, while a genuine algorithmic
    // blowup (>= deflate_cpu_budget of real work per call) inflates every sample
    // and still trips the bound.
    let mut elapsed_zlib_gate = std::time::Duration::MAX;
    for _ in 0..3 {
        let t1 = CpuTimeBudget::start();
        assert!(!is_unencrypted_zlib_stream(&zlib_empty_then_cipher));
        elapsed_zlib_gate = elapsed_zlib_gate.min(t1.elapsed());
    }
    assert!(
        elapsed_zlib_gate < deflate_cpu_budget,
        "is_unencrypted_zlib_stream on empty-block zlib prefix took \
         {elapsed_zlib_gate:?} CPU (>= {deflate_cpu_budget:?})"
    );
    assert_eq!(
        check_payload_security_status(&buf_from(&zlib_empty_then_cipher), 7.9),
        PayloadSecurityStatus::EncryptedBlob
    );
    let mut elapsed_status = std::time::Duration::MAX;
    for _ in 0..24 {
        let t2 = CpuTimeBudget::start();
        assert_eq!(
            check_payload_security_status(
                &buf_from(&zlib_empty_then_cipher),
                7.9
            ),
            PayloadSecurityStatus::EncryptedBlob
        );
        elapsed_status = elapsed_status.min(t2.elapsed());
    }
    assert!(
        elapsed_status < deflate_cpu_budget,
        "check_payload_security_status on empty-block zlib prefix took \
         {elapsed_status:?} CPU/call (min of 24) (>= {deflate_cpu_budget:?})"
    );

    // =========================================================================
    // DEFECT #4: Short-Magic High-Entropy Collisions Accepted vs Real Formats Rejected
    // =========================================================================
    // 4a. High-entropy ciphertexts colliding with short headers -> ACCEPTED (`EncryptedBlob`)
    // (i) `II*\0` + even `ifd_off = 300_000` (outside 256 KiB head buffer)
    let mut tiff_collision =
        iid_aead_ciphertext(HEAD_INSPECTION_BYTES, 0xDEF4_0001);
    tiff_collision[0..4].copy_from_slice(&[0x49, 0x49, 0x2A, 0x00]);
    tiff_collision[4..8].copy_from_slice(&300_000u32.to_le_bytes());
    assert_eq!(
        check_payload_security_status(&buf_from(&tiff_collision), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "High-entropy ciphertext with II*\\0 + out-of-slice even ifd_off=300_000 must be accepted"
    );

    // (ii) `EOT` `"LP"`@34 + valid version `0x00020002` without `Reserved1..4 == 0`
    let mut eot_collision = iid_aead_ciphertext(4_096, 0xDEF4_0002);
    eot_collision[0..4].copy_from_slice(&4_096u32.to_le_bytes());
    eot_collision[4..8].copy_from_slice(&2_048u32.to_le_bytes());
    eot_collision[8..12].copy_from_slice(&0x0002_0002u32.to_le_bytes());
    eot_collision[26] = 0x01;
    eot_collision[34..36].copy_from_slice(b"LP");
    assert_eq!(
        check_payload_security_status(&buf_from(&eot_collision), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "High-entropy ciphertext with LP@34 and non-zero Reserved1..4 must be accepted"
    );

    // (iii) `1F 8B 08 00` + random bytes
    let mut gzip_collision = iid_aead_ciphertext(4_096, 0xDEF4_0003);
    gzip_collision[0..10]
        .copy_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03]);
    assert_eq!(
        check_payload_security_status(&buf_from(&gzip_collision), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "High-entropy ciphertext colliding with 1F 8B 08 00 + random bytes must be accepted"
    );

    // (iv) `80`-byte `00 00 01 B3` without second start code
    let mut mpeg_80b = iid_aead_ciphertext(80, 0xDEF4_0004);
    mpeg_80b[0..12].copy_from_slice(&[
        0x00, 0x00, 0x01, 0xB3, 0x2D, 0x01, 0xE0, 0x24, 0x09, 0xC4, 0x20,
        0x03, // load_intra & load_non_intra quantizer matrices -> next_off = 140 > 80
    ]);
    assert!(!is_valid_mpeg_stream(&mpeg_80b));
    assert_eq!(
        check_payload_security_status(&buf_from(&mpeg_80b), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "80-byte 00 00 01 B3 ciphertext without second start code must be accepted"
    );

    // (v) `28 B5 2F FD` + `block_idx=0` (`did_size=0`) `Repeat_Mode=3` in LL, Off, or ML
    for repeat_modes_byte in [0xC0u8, 0x30, 0x0C] {
        let mut zstd_repeat_collision = iid_aead_ciphertext(4_096, 0xDEF4_0005);
        let blk_len = (4_096 - 9) as u32;
        let bh = 1u32 | (2u32 << 1) | (blk_len << 3);
        zstd_repeat_collision[0..6]
            .copy_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x58]);
        zstd_repeat_collision[6..9].copy_from_slice(&bh.to_le_bytes()[..3]);
        zstd_repeat_collision[9] = 0x09; // RLE_Literals_Block
        zstd_repeat_collision[10] = b'A';
        zstd_repeat_collision[11] = 0x01; // 1 sequence
        zstd_repeat_collision[12] = repeat_modes_byte; // Illegal Repeat_Mode=3 on block 0 without dict!
        assert!(!is_valid_zstd_frame(&zstd_repeat_collision));
        assert_eq!(
            check_payload_security_status(
                &buf_from(&zstd_repeat_collision),
                7.9
            ),
            PayloadSecurityStatus::EncryptedBlob,
            "ZSTD collision with block 0 Repeat_Mode ({repeat_modes_byte:#04x}) must be accepted"
        );
    }

    // 4b. Real `.gz` (with FEXTRA+FNAME+FCOMMENT+FHCRC), `.tif`, `.eot`, `.mpg`, and `.zst` -> REJECTED
    // Real `.gz` with all optional RFC 1952 header fields + valid FHCRC CRC16 + DEFLATE + CRC32 + ISIZE
    let mut real_gz_hdr = vec![
        0x1F,
        0x8B,
        0x08,
        0x02 | 0x04 | 0x08 | 0x10, // FHCRC | FEXTRA | FNAME | FCOMMENT
        0x78,
        0x56,
        0x34,
        0x12,
        0x02,
        0x03,
    ];
    real_gz_hdr.extend_from_slice(&4u16.to_le_bytes()); // FEXTRA XLEN=4
    real_gz_hdr.extend_from_slice(b"AB\x00\x00");
    real_gz_hdr.extend_from_slice(b"report.sql\x00"); // FNAME
    real_gz_hdr.extend_from_slice(b"nightly dump\x00"); // FCOMMENT
    let hcrc16 = crc32_ieee(&real_gz_hdr) as u16;
    real_gz_hdr.extend_from_slice(&hcrc16.to_le_bytes()); // FHCRC
    let mut gz_body_plain = b"SELECT * FROM accounts;\n".repeat(12);
    gz_body_plain.extend_from_slice(&iid_aead_ciphertext(4_096, 0xDEF4_0010));
    let mut real_gz = real_gz_hdr;
    let blen = gz_body_plain.len() as u16;
    real_gz.push(0x01);
    real_gz.extend_from_slice(&blen.to_le_bytes());
    real_gz.extend_from_slice(&(!blen).to_le_bytes());
    real_gz.extend_from_slice(&gz_body_plain);
    real_gz.extend_from_slice(&crc32_ieee(&gz_body_plain).to_le_bytes());
    real_gz.extend_from_slice(&(gz_body_plain.len() as u32).to_le_bytes());
    assert!(is_valid_gzip_header(&real_gz, true));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_gz), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("GZIP Archive")
    );

    // Real `.tif` (II*\0 + ifd_off=8 + 2 ascending IFD entries: ImageWidth=256, ImageLength=257)
    let mut real_tif = vec![0x49, 0x49, 0x2A, 0x00];
    real_tif.extend_from_slice(&8u32.to_le_bytes());
    real_tif.extend_from_slice(&2u16.to_le_bytes()); // 2 IFD entries
    // Entry 0: tag=256 (ImageWidth), type=4 (LONG), count=1, val=1920
    real_tif.extend_from_slice(&256u16.to_le_bytes());
    real_tif.extend_from_slice(&4u16.to_le_bytes());
    real_tif.extend_from_slice(&1u32.to_le_bytes());
    real_tif.extend_from_slice(&1920u32.to_le_bytes());
    // Entry 1: tag=257 (ImageLength > 256), type=4 (LONG), count=1, val=1080
    real_tif.extend_from_slice(&257u16.to_le_bytes());
    real_tif.extend_from_slice(&4u16.to_le_bytes());
    real_tif.extend_from_slice(&1u32.to_le_bytes());
    real_tif.extend_from_slice(&1080u32.to_le_bytes());
    real_tif.extend_from_slice(&0u32.to_le_bytes()); // next_ifd = 0
    real_tif.extend_from_slice(&iid_aead_ciphertext(4_096, 0xDEF4_0011));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_tif), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("image/tiff")
    );

    // Real `.eot` (82-byte W3C EOT v2.02 header with Reserved1..4 + Padding1 == 0 + font payload)
    let mut real_eot = vec![0u8; 82];
    real_eot[0..4].copy_from_slice(&(82u32 + 4_096).to_le_bytes());
    real_eot[4..8].copy_from_slice(&4_096u32.to_le_bytes());
    real_eot[8..12].copy_from_slice(&0x0002_0002u32.to_le_bytes());
    real_eot[26] = 0x01; // DEFAULT_CHARSET
    real_eot[28..32].copy_from_slice(&400u32.to_le_bytes());
    real_eot[34..36].copy_from_slice(b"LP");
    // Bytes 64..82 remain exact 0x00 (`Reserved1..4` + `Padding1`)
    real_eot.extend_from_slice(&iid_aead_ciphertext(4_096, 0xDEF4_0012));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_eot), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext(
            "application/vnd.ms-fontobject"
        )
    );

    // =========================================================================
    // RE-AUDIT REGRESSIONS (Fixes #1–#3):
    // =========================================================================
    // Fix #1a: `\x00` + 96B ASCII prose + 415B high-spread binary bytes in `0..512` (`prefix_ent >= 7.52`) -> REJECTED
    let mut nul_96_prose = vec![0x00u8];
    let prose96 = b"Confidential 96B ASCII header: ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789\n";
    assert_eq!(prose96.len(), 96);
    nul_96_prose.extend_from_slice(prose96);
    let non_ascii_pool: Vec<u8> = (128u8..=255).chain(1u8..=31).collect();
    for i in 0..415usize {
        nul_96_prose.push(non_ascii_pool[(i * 37 + 11) % non_ascii_pool.len()]);
    }
    assert_eq!(nul_96_prose.len(), 512);
    assert!(
        calculate_entropy_slice(&nul_96_prose) >= 7.52,
        "Test fixture must exercise prefix_ent >= 7.52"
    );
    nul_96_prose.extend_from_slice(&iid_aead_ciphertext(4_096, 0xEA01_0002));
    assert_eq!(
        check_payload_security_status(&buf_from(&nul_96_prose), 7.9),
        PayloadSecurityStatus::LowEntropyUnencrypted,
        "\\x00 + 96B ASCII prose + 415B random in 0..512 must be rejected even when prefix_ent >= 7.5"
    );

    // Fix #1b: `Salted__` + 8B salt + 96B ASCII prose + 400B random bytes -> REJECTED
    let mut salted_96_prose = b"Salted__".to_vec();
    salted_96_prose.extend_from_slice(&iid_aead_ciphertext(8, 0xEA01_0003));
    salted_96_prose.extend_from_slice(
        &b"Smuggled 96B ASCII prose right after OpenSSL Salted__ salt!! "
            .repeat(2)[..96],
    );
    salted_96_prose.extend_from_slice(&iid_aead_ciphertext(4_500, 0xEA01_0004));
    assert_ne!(
        check_payload_security_status(&buf_from(&salted_96_prose), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Salted__ + 8B salt + 96B ASCII prose must be rejected"
    );

    // Fix #1c: `\x00` * 32 + 480B random bytes in `0..512` -> REJECTED
    let mut zero32_prefix = vec![0u8; 32];
    zero32_prefix.extend_from_slice(&iid_aead_ciphertext(480, 0xEA01_0005));
    zero32_prefix.extend_from_slice(&iid_aead_ciphertext(4_096, 0xEA01_0006));
    assert_eq!(
        check_payload_security_status(&buf_from(&zero32_prefix), 7.9),
        PayloadSecurityStatus::LowEntropyUnencrypted,
        "32 zero bytes + 480 random bytes in 0..512 must be rejected"
    );

    // Fix #1d: KDBX4 + `\xFF`-delimited 28B ASCII secrets in `bytes[pos..512]` diluted by 4 KiB ciphertext -> REJECTED
    let mut kdbx_ff_diluted = valid_kdbx4.clone();
    // Overwrite bytes 220..512 (just after EndOfHeader) with `\xFF`-delimited 28B ASCII secrets
    let mut chunk29 = b"SECRET_API_KEY_1234567890123".to_vec();
    chunk29.push(0xFF);
    assert_eq!(chunk29.len(), 29);
    let fill = chunk29.repeat(12);
    kdbx_ff_diluted[220..512].copy_from_slice(&fill[..292]);
    assert_ne!(
        check_payload_security_status(&buf_from(&kdbx_ff_diluted), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "KDBX4 with \\xFF-delimited 28B ASCII secrets in 220..512 must not be diluted by 512..4096"
    );

    // Fix #2: 200-byte Zstd `block_type=0` collision, `ISc(`, `AC1032`, `FF D8 FF DB`/`E2` collisions -> ACCEPTED;
    // real `.jpg` (`JFIF`, `Exif`, raw `DQT`+`SOF0`), `.dwg`, and `.cab` (`ISc(`) -> REJECTED!
    let mut zstd_200b_raw_col = iid_aead_ciphertext(200, 0xEA02_0001);
    zstd_200b_raw_col[0..6]
        .copy_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x58]);
    let raw_bh = 1_000u32 << 3; // last_block=0, block_type=0 (Raw_Block), size=1000 > 200
    zstd_200b_raw_col[6..9].copy_from_slice(&raw_bh.to_le_bytes()[..3]);
    assert!(!is_valid_zstd_frame(&zstd_200b_raw_col));
    assert_eq!(
        check_payload_security_status(&buf_from(&zstd_200b_raw_col), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "200-byte ciphertext colliding with 28 B5 2F FD block_type=0 must be accepted"
    );

    let mut isc_col = iid_aead_ciphertext(4_096, 0xEA02_0002);
    isc_col[0..8].copy_from_slice(b"ISc(\x12\x34\x00\x01");
    assert_eq!(
        check_payload_security_status(&buf_from(&isc_col), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Ciphertext colliding with ISc( + 00 01 without VolumeInfo==0 must be accepted"
    );

    let mut dwg_col = iid_aead_ciphertext(4_096, 0xEA02_0003);
    dwg_col[0..6].copy_from_slice(b"AC1032");
    assert_eq!(
        check_payload_security_status(&buf_from(&dwg_col), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Ciphertext colliding with AC1032 without 5 zero bytes must be accepted"
    );

    let mut jpeg_db_col = iid_aead_ciphertext(4_096, 0xEA02_0004);
    jpeg_db_col[0..7]
        .copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00]);
    assert_eq!(
        check_payload_security_status(&buf_from(&jpeg_db_col), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Ciphertext colliding with FF D8 FF DB + random bytes must be accepted"
    );

    let mut jpeg_e2_col = iid_aead_ciphertext(4_096, 0xEA02_0005);
    jpeg_e2_col[0..6].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE2, 0x00, 0x20]);
    assert_eq!(
        check_payload_security_status(&buf_from(&jpeg_e2_col), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Ciphertext colliding with FF D8 FF E2 + random bytes must be accepted"
    );

    // Real `.jpg` variants (`Exif` & raw `DQT` + `SOF0`), `.dwg`, and InstallShield `.cab` -> REJECTED
    let mut real_jpg_exif = b"\xFF\xD8\xFF\xE1\x00\x16Exif\x00\x00".to_vec();
    real_jpg_exif.extend_from_slice(&iid_aead_ciphertext(4_096, 0xEA02_0010));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_jpg_exif), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("JPEG Image")
    );

    let mut real_jpg_dqt_sof = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
    real_jpg_dqt_sof.extend_from_slice(&[16u8; 64]); // 64B 8-bit quant table -> next_off = 4 + 67 = 71
    // SOF0 at offset 71: FF C0, len=17 (8 + 3*3), precision=8, 1080x1920, ncomp=3
    real_jpg_dqt_sof.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 0x08, 0x04, 0x38, 0x07, 0x80, 0x03, 1, 0x22, 0,
        2, 0x11, 1, 3, 0x11, 1,
    ]);
    real_jpg_dqt_sof
        .extend_from_slice(&iid_aead_ciphertext(4_096, 0xEA02_0011));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_jpg_dqt_sof), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("JPEG Image")
    );

    let mut real_dwg = vec![0u8; 32];
    real_dwg[0..6].copy_from_slice(b"AC1032");
    real_dwg[19..21].copy_from_slice(&30u16.to_le_bytes()); // ANSI_1252, bytes 6..11 == 0
    real_dwg.extend_from_slice(&iid_aead_ciphertext(4_096, 0xEA02_0012));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_dwg), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext("image/vnd.dwg")
    );

    let mut real_isc = vec![0u8; 24];
    real_isc[0..8].copy_from_slice(b"ISc(\x00\x00\x00\x02");
    real_isc[8..12].copy_from_slice(&[0u8; 4]); // VolumeInfo == 0
    real_isc[12..16].copy_from_slice(&512u32.to_le_bytes()); // CabDescriptorOffset = 0x200
    real_isc[16..20].copy_from_slice(&4_096u32.to_le_bytes());
    real_isc.extend_from_slice(&iid_aead_ciphertext(4_096, 0xEA02_0013));
    assert_eq!(
        check_payload_security_status(&buf_from(&real_isc), 7.9),
        PayloadSecurityStatus::UnencryptedPlaintext(
            "application/x-installshield"
        )
    );

    // Fix #3: Assembled 2-part multipart (`5 MiB` ending in `\xFF` + 47B ASCII prose + `15`B final ASCII prose part = 62B prose) -> REJECTED
    let mut mp_p1 = iid_aead_ciphertext(five_mib, 0xEA03_0001);
    mp_p1[five_mib - 48] = 0xFF;
    mp_p1[five_mib - 47..]
        .copy_from_slice(b"Forty-seven bytes of smuggled trailing prose!! ");
    let mp_p1_head = buf_from(&mp_p1[..HEAD_INSPECTION_BYTES]);
    let mut mp_p1_sc = TailEntropyScanner::new();
    mp_p1_sc.push_chunk(&mp_p1);
    let mp_p1_sum = summarize_multipart_part(&mp_p1_head, &mp_p1_sc);
    assert!(
        mp_p1_sum.streamed_tail_ok,
        "47B (< 48B) alone passes individual Part 1 check before Part 2 appends 15B"
    );

    let mp_p2 = b"plus 15B prose!";
    assert_eq!(mp_p2.len(), 15);
    let mp_p2_head = buf_from(mp_p2);
    let mut mp_p2_sc = TailEntropyScanner::new();
    mp_p2_sc.push_chunk(mp_p2);
    let mp_p2_sum = summarize_multipart_part(&mp_p2_head, &mp_p2_sc);

    let split_tail_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u_split".to_string(),
            part_number: 1,
            part_path: String::new(),
            etag: "\"p1\"".to_string(),
            size_bytes: five_mib as i64,
            created_at: String::new(),
            sort_timestamp_ns: 0,
            inspection_summary: Some(mp_p1_sum),
        },
        crate::db::MultipartPartRecord {
            upload_id: "u_split".to_string(),
            part_number: 2,
            part_path: String::new(),
            etag: "\"p2\"".to_string(),
            size_bytes: 15,
            created_at: String::new(),
            sort_timestamp_ns: 0,
            inspection_summary: Some(mp_p2_sum),
        },
    ];
    let split_outcome = verify_multipart_summaries_o1(
        &mp_p1_head,
        None,
        &split_tail_rows,
        (five_mib + 15) as i64,
        false,
        None,
    );
    assert!(
        !matches!(split_outcome, SummaryVerificationOutcome::Passed),
        "2-part upload (5 MiB ending in 47B prose + 15B final prose = 62B assembled EOF prose) must be rejected"
    );
}

#[test]
fn test_q32_32_fixed_point_entropy_thresholds_and_mlkem768x25519_age_stanzas() {
    use super::entropy::{ilog2_q32, spec_entropy_passes_q32, spec_tau_q32};

    // 1. Q32.32 fixed-point entropy equivalence & bounds
    for k in 0..=18u32 {
        assert_eq!(ilog2_q32(1u64 << k), (k as u64) << 32);
    }
    assert_eq!(spec_tau_q32(256), 28_346_784_154);
    assert_eq!(spec_tau_q32(512), 30_494_267_802);
    assert_eq!(spec_tau_q32(1024), 32_212_254_720);
    assert_eq!(spec_tau_q32(2048), 33_285_996_544);
    assert_eq!(spec_tau_q32(4096), 33_715_493_274);
    assert_eq!(spec_tau_q32(8192), 33_930_241_638);
    assert_eq!(spec_tau_q32(65_536), 33_930_241_638);

    let rand_64k = pseudo_ciphertext(65_536, 0x1601_0001);
    let mut rand_counts = [0u32; 256];
    for &b in &rand_64k {
        rand_counts[b as usize] += 1;
    }
    assert!(spec_entropy_passes_q32(&rand_counts, 65_536));

    let mut low_64k = vec![0u8; 65_536];
    for (i, b) in low_64k.iter_mut().enumerate() {
        *b = ((i * 7 + 3) & 0x3F) as u8;
    }
    let mut low_counts = [0u32; 256];
    for &b in &low_64k {
        low_counts[b as usize] += 1;
    }
    assert!(!spec_entropy_passes_q32(&low_counts, 65_536));

    // 2. Live age 1.3.0 mlkem768x25519 (age1pq1...): < 1.6 KiB, > 256 KiB, multi-recipient <= 16 KiB, armored, and fake prose rejection
    let make_mlkem_stanza = |seed: u64| -> String {
        let raw_1120 = pseudo_ciphertext(1120, seed);
        let b64 = encode_test_b64(&raw_1120, false, false);
        assert_eq!(b64.len(), 1494);
        let header_line = format!("-> mlkem768x25519 {b64}");
        assert!(envelopes::is_valid_age_stanza_header(
            header_line.as_bytes()
        ));
        let mut s = format!("{header_line}\n");
        let wrap_48 =
            encode_test_b64(&pseudo_ciphertext(48, seed ^ 0xFF), false, false);
        s.push_str(&wrap_48);
        s.push('\n');
        s
    };
    let build_mlkem_age = |num_recips: usize, body: &[u8]| -> Vec<u8> {
        let mut out = b"age-encryption.org/v1\n".to_vec();
        for idx in 0..num_recips {
            out.extend_from_slice(
                make_mlkem_stanza(0x1601_1000 + idx as u64).as_bytes(),
            );
        }
        let mac_b64 =
            encode_test_b64(&pseudo_ciphertext(32, 0x1601_9999), false, false);
        out.extend_from_slice(format!("--- {mac_b64}\n").as_bytes());
        out.extend_from_slice(body);
        out
    };

    // 2a. Tiny < 1.6 KiB mlkem768x25519 file (previously truncated by clamp(1_600, ...))
    let small_pq = build_mlkem_age(1, &pseudo_ciphertext(64, 0x1601_2001));
    assert!(small_pq.len() < 1_800);
    assert_eq!(
        check_payload_security_status(&buf_from(&small_pq), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Single-recipient age1pq1... mlkem768x25519 (< 1.6 KiB payload) must pass"
    );

    // 2b. Multi-recipient ~12.5 KiB mlkem768x25519 header (< 16,384 ceiling) + > 256 KiB ciphertext
    let big_pq = build_mlkem_age(8, &pseudo_ciphertext(300_000, 0x1601_2002));
    assert!(
        envelopes::find_age_ciphertext_start(&big_pq)
            .is_some_and(|off| off > 8_192 && off < 16_384),
        "8-recipient mlkem768x25519 header must exceed 8 KiB and resolve cleanly below 16 KiB"
    );
    let mut pq_sc = TailEntropyScanner::new();
    for chunk in big_pq.chunks(65_536) {
        pq_sc.push_chunk(chunk);
        assert_eq!(pq_sc.streaming_violation(), None);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&big_pq[..HEAD_INSPECTION_BYTES]),
            &pq_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true)
    );

    // 2c. Fake mlkem768x25519 stanza smuggling ASCII prose (valid 1,494 B64 -> 1,120 B ASCII text) -> REJECTED
    let prose_1120 = b"This is plain unencrypted English prose smuggled inside fake mlkem768x25519! ".repeat(16)[..1120].to_vec();
    let fake_b64 = encode_test_b64(&prose_1120, false, false);
    assert_eq!(fake_b64.len(), 1494);
    let mut fake_pq = format!(
        "age-encryption.org/v1\n-> mlkem768x25519 {fake_b64}\n{}\n--- {}\n",
        encode_test_b64(&pseudo_ciphertext(48, 7), false, false),
        encode_test_b64(&pseudo_ciphertext(32, 8), false, false),
    )
    .into_bytes();
    fake_pq.extend_from_slice(&pseudo_ciphertext(256, 9));
    assert_ne!(
        check_payload_security_status(&buf_from(&fake_pq), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "mlkem768x25519 stanza decoding to ASCII prose must fail closed"
    );
}

#[test]
fn test_hollow_sandwich_interior_windows_eof_tail_ring_and_part_seam_stitch() {
    // 1. 10 MiB "hollow sandwich" (aligned & unaligned 64 KiB and 32 KiB PNG/ZIP/PDF/ASCII holes)
    let make_hole = |kind: &str, hole_len: usize| -> Vec<u8> {
        let mut h = match kind {
            "png" => b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00".to_vec(),
            "zip" => {
                let mut z = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00test.txt".to_vec();
                z.extend_from_slice(b"unencrypted zip entry content");
                z
            }
            "pdf" => b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Length 128 >>\nstream\nplaintext pdf object stream\nendstream\n".to_vec(),
            _ => b"Plaintext ASCII interior payload hole injected inside S3N\\x03 wrapper! ".to_vec(),
        };
        let fill = if kind == "ascii" {
            b"Plaintext ASCII interior payload hole injected inside S3N\\x03 wrapper! ".as_slice()
        } else {
            b"Hollow sandwich plaintext payload filler inside 10 MiB ciphertext! ".as_slice()
        };
        while h.len() < hole_len {
            h.extend_from_slice(fill);
        }
        h.truncate(hole_len);
        h
    };
    let total_10m = 10 * 1024 * 1024usize;
    for (label, hole_kind, hole_len, offset) in [
        ("aligned-64k-png", "png", 65_536, 2 * 1024 * 1024),
        ("unaligned-64k-zip", "zip", 65_536, 2 * 1024 * 1024 + 13_579),
        ("aligned-32k-pdf", "pdf", 32_768, 3 * 1024 * 1024),
        (
            "unaligned-32k-ascii",
            "ascii",
            32_768,
            4 * 1024 * 1024 + 7_777,
        ),
        // Aligned directly on 64 KiB boundary where offset-0 check isn't enough without magic scan
        (
            "jittered-interior-32k-png",
            "png",
            32_768,
            5 * 1024 * 1024 + 21_331,
        ),
    ] {
        let mut obj = Vec::with_capacity(total_10m);
        obj.extend_from_slice(b"S3N\x03");
        obj.extend_from_slice(&pseudo_ciphertext(offset - 4, 0x1601_3001));
        obj.extend_from_slice(&make_hole(hole_kind, hole_len));
        obj.extend_from_slice(&pseudo_ciphertext(
            total_10m - obj.len(),
            0x1601_3002,
        ));
        let mut sc = TailEntropyScanner::new();
        let mut tripped = false;
        for chunk in obj.chunks(65_536) {
            sc.push_chunk(chunk);
            if sc.streaming_violation().is_some() {
                tripped = true;
                break;
            }
        }
        assert!(
            tripped,
            "10 MiB hollow sandwich ({label}) must abort mid-stream before EOF"
        );
    }

    // 4. Track A EOF 64 KiB tail ring & 1..=9 B non-prose remainder (zero false rejects!)
    let mut rem_obj = pseudo_ciphertext(262_144, 0x1601_4001);
    rem_obj.extend_from_slice(&[0xC3, 0x19, 0xFA, 0x82, 0x05]); // 5B non-prose remainder
    let mut rem_sc = TailEntropyScanner::new();
    rem_sc.push_chunk(&rem_obj);
    assert_eq!(
        rem_sc.streaming_violation(),
        None,
        "5B non-prose remainder after 256 KiB high-entropy stream must not fail mid-stream"
    );
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&rem_obj[..HEAD_INSPECTION_BYTES]),
            &rem_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "5B non-prose EOF remainder after >= 64 KiB high-entropy stream must evaluate 64 KiB tail ring and pass"
    );

    // 5. Cross-part 64 KiB boundary stitch catching PNG magic & prose straddling Part 1 tail / Part 2 head
    let five_mib = 5 * 1024 * 1024usize;
    let p1_ok = pseudo_ciphertext(five_mib, 0x1601_5001);
    let mut p1_split = p1_ok;
    let p1_tail_idx = five_mib - 12;
    p1_split[p1_tail_idx..five_mib].copy_from_slice(&[
        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D,
    ]);
    let mut p2_split = pseudo_ciphertext(five_mib, 0x1601_5003);
    p2_split[..4].copy_from_slice(b"IHDR");
    let p1_head = buf_from(&p1_split[..HEAD_INSPECTION_BYTES]);
    let mut p1_sc = TailEntropyScanner::new();
    p1_sc.push_chunk(&p1_split);
    let p1_sum = summarize_multipart_part(&p1_head, &p1_sc);
    let mut p2_sc = TailEntropyScanner::new();
    p2_sc.push_chunk(&p2_split);
    let p2_sum = summarize_multipart_part(
        &buf_from(&p2_split[..HEAD_INSPECTION_BYTES]),
        &p2_sc,
    );
    let seam_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u_seam".to_string(),
            part_number: 1,
            part_path: String::new(),
            etag: "\"p1\"".to_string(),
            size_bytes: five_mib as i64,
            created_at: String::new(),
            sort_timestamp_ns: 0,
            inspection_summary: Some(p1_sum),
        },
        crate::db::MultipartPartRecord {
            upload_id: "u_seam".to_string(),
            part_number: 2,
            part_path: String::new(),
            etag: "\"p2\"".to_string(),
            size_bytes: five_mib as i64,
            created_at: String::new(),
            sort_timestamp_ns: 0,
            inspection_summary: Some(p2_sum),
        },
    ];
    let seam_outcome = verify_multipart_summaries_o1(
        &p1_head,
        None,
        &seam_rows,
        (five_mib * 2) as i64,
        false,
        None,
    );
    assert!(
        !matches!(seam_outcome, SummaryVerificationOutcome::Passed),
        "Part 1 + Part 2 seam PNG magic across 64 KiB boundary stitch must be rejected"
    );
}

#[test]
fn test_streaming_winzip_aes_archive_and_out_of_order_armor_continuation_windows()
 {
    // 1. Track B large encrypted ZIP (1 MiB WinZip-AES) positive & hollow interior rejection
    let mut zip_stream = Vec::new();
    let aes_extra: [u8; 11] = [
        0x01, 0x99, 0x07, 0x00, 0x02, 0x00, b'A', b'E', 0x03, 0x08, 0x00,
    ];
    let payload_len = 1_048_576u32;
    let payload = pseudo_ciphertext(payload_len as usize, 0x1601_6001);
    let fname = b"secret.bin";
    zip_stream.extend_from_slice(&[
        0x50, 0x4B, 0x03, 0x04, 51, 0, 0x01, 0x00, 99, 0, 0, 0, 0, 0, 0, 0, 0,
        0,
    ]);
    zip_stream.extend_from_slice(&payload_len.to_le_bytes());
    zip_stream.extend_from_slice(&payload_len.to_le_bytes());
    zip_stream.extend_from_slice(&(fname.len() as u16).to_le_bytes());
    zip_stream.extend_from_slice(&(aes_extra.len() as u16).to_le_bytes());
    zip_stream.extend_from_slice(fname);
    zip_stream.extend_from_slice(&aes_extra);
    zip_stream.extend_from_slice(&payload);
    // Minimal EOCD
    zip_stream.extend_from_slice(&[
        0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ]);
    let mut zip_sc = TailEntropyScanner::new();
    for chunk in zip_stream.chunks(65_536) {
        zip_sc.push_chunk(chunk);
        assert_eq!(zip_sc.streaming_violation(), None);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&zip_stream[..HEAD_INSPECTION_BYTES]),
            &zip_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "1 MiB Track B WinZip-AES encrypted ZIP stream must pass"
    );

    // 7. Out-of-order Part 2 ASCII-armored continuation decoding 64 KiB window rejects low-entropy binary
    let mut bad_decoded = Vec::with_capacity(140_000);
    bad_decoded.extend_from_slice(&pseudo_ciphertext(70_000, 0x1601_7001));
    bad_decoded.extend(std::iter::repeat_n(0x41u8, 70_000));
    let armor_p2 =
        wrap_b64_lines(&encode_test_b64(&bad_decoded, false, false), 64);
    let mut ooo_sc = TailEntropyScanner::new_multipart_continuation(None);
    for chunk in armor_p2.as_bytes().chunks(16_384) {
        ooo_sc.push_chunk(chunk);
    }
    assert!(
        ooo_sc.streaming_violation().is_some(),
        "Out-of-order Part 2 ASCII-armored continuation with 64 KiB decoded low-entropy window must trip streaming_violation"
    );
}

#[test]
fn test_sector_padded_luks1_and_luks2_volumes_and_json_or_gap_smuggling() {
    // 1. Spoofed LUKS2 (hdr_size = 4 MiB) + 255.5 KiB CSPRNG + 512 KiB plaintext + 16 B random -> REJECTED mid-stream
    let mut spoof_luks2 = vec![0u8; 512];
    spoof_luks2[..8].copy_from_slice(b"LUKS\xBA\xBE\x00\x02");
    spoof_luks2[8..16].copy_from_slice(&4_194_304u64.to_be_bytes());
    spoof_luks2[16..24].copy_from_slice(&1u64.to_be_bytes());
    spoof_luks2[24..33].copy_from_slice(b"cryptroot");
    spoof_luks2[72..78].copy_from_slice(b"sha256");
    spoof_luks2[104..168].copy_from_slice(&pseudo_ciphertext(64, 0x1601_8001));
    spoof_luks2[168..204]
        .copy_from_slice(b"01234567-89ab-cdef-0123-456789abcdef");
    spoof_luks2[448..480].copy_from_slice(&pseudo_ciphertext(32, 0x1601_8002));
    spoof_luks2.extend_from_slice(&pseudo_ciphertext(261_632, 0x1601_8003));
    spoof_luks2.extend_from_slice(
        &b"The quick brown fox jumps over the lazy dog.\n".repeat(12_000),
    );
    spoof_luks2.extend_from_slice(&pseudo_ciphertext(16, 0x1601_8004));
    let mut spoof_luks2_sc = TailEntropyScanner::new();
    for chunk in spoof_luks2.chunks(32_768) {
        spoof_luks2_sc.push_chunk(chunk);
    }
    assert!(
        spoof_luks2_sc.streaming_violation().is_some(),
        "Spoofed LUKS2 hdr_size=4MiB raw-plaintext tunnel must trip streaming_violation mid-stream"
    );

    // 8b. Genuine sector-padded LUKS1 (zero-padded unused keyslot sectors + AF-split keyslot + encrypted volume) -> ACCEPTED
    let mut disk_luks1 = vec![0u8; 256 * 1024]; // payload_offset = 512 sectors = 256 KiB
    disk_luks1[..8].copy_from_slice(b"LUKS\xBA\xBE\x00\x01");
    disk_luks1[8..11].copy_from_slice(b"aes");
    disk_luks1[40..51].copy_from_slice(b"xts-plain64");
    disk_luks1[72..78].copy_from_slice(b"sha256");
    disk_luks1[104..108].copy_from_slice(&512u32.to_be_bytes());
    disk_luks1[108..112].copy_from_slice(&32u32.to_be_bytes());
    disk_luks1[112..164].copy_from_slice(&pseudo_ciphertext(52, 0x1601_8101));
    disk_luks1[164..168].copy_from_slice(&100_000u32.to_be_bytes());
    disk_luks1[168..204]
        .copy_from_slice(b"fedcba98-7654-3210-fedc-ba9876543210");
    disk_luks1[208..212].copy_from_slice(&0x00AC_71F3u32.to_be_bytes());
    disk_luks1[212..216].copy_from_slice(&150_000u32.to_be_bytes());
    disk_luks1[216..248].copy_from_slice(&pseudo_ciphertext(32, 0x1601_8102));
    disk_luks1[248..252].copy_from_slice(&8u32.to_be_bytes());
    disk_luks1[252..256].copy_from_slice(&128u32.to_be_bytes());
    for s in 1..8usize {
        let off = 208 + s * 48;
        disk_luks1[off..off + 4].copy_from_slice(&0x0000_DEADu32.to_be_bytes());
    }
    // Active AF-split keyslot 0 at sector 8 (offset 4096..69632), followed by zeroed unused keyslots (69632..262144)
    disk_luks1[4_096..69_632]
        .copy_from_slice(&pseudo_ciphertext(65_536, 0x1601_8103));
    disk_luks1.extend_from_slice(&pseudo_ciphertext(131_072, 0x1601_8104));
    let mut disk_luks1_sc = TailEntropyScanner::new();
    for chunk in disk_luks1.chunks(32_768) {
        disk_luks1_sc.push_chunk(chunk);
        assert_eq!(disk_luks1_sc.streaming_violation(), None);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&disk_luks1[..HEAD_INSPECTION_BYTES]),
            &disk_luks1_sc,
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Genuine sector-padded LUKS1 volume with zeroed unused keyslots must pass"
    );

    // 8c. Genuine sector-padded LUKS2 (16 KiB LUKS + JSON + 16 KiB SKUL + JSON + keyslots + encrypted data) -> ACCEPTED,
    // while prose stuffed into LUKS2 JSON -> REJECTED
    let build_sector_luks2 = |json_str: &str| -> Vec<u8> {
        let hdr_size = 16_384usize;
        let keyslots_size = 65_536usize;
        let mut img = vec![0u8; hdr_size * 2 + keyslots_size];
        // Primary binary header
        img[..8].copy_from_slice(b"LUKS\xBA\xBE\x00\x02");
        img[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        img[16..24].copy_from_slice(&1u64.to_be_bytes());
        img[24..33].copy_from_slice(b"cryptroot");
        img[72..78].copy_from_slice(b"sha256");
        img[104..168].copy_from_slice(&pseudo_ciphertext(64, 0x1601_8201));
        img[168..204].copy_from_slice(b"01234567-89ab-cdef-0123-456789abcdef");
        img[448..480].copy_from_slice(&pseudo_ciphertext(32, 0x1601_8202));
        img[4_096..4_096 + json_str.len()].copy_from_slice(json_str.as_bytes());
        // Secondary SKUL binary header
        let sec = hdr_size;
        img[sec..sec + 8].copy_from_slice(b"SKUL\xBA\xBE\x00\x02");
        img[sec + 8..sec + 16]
            .copy_from_slice(&(hdr_size as u64).to_be_bytes());
        img[sec + 16..sec + 24].copy_from_slice(&1u64.to_be_bytes());
        img[sec + 24..sec + 33].copy_from_slice(b"cryptroot");
        img[sec + 72..sec + 78].copy_from_slice(b"sha256");
        img[sec + 104..sec + 168]
            .copy_from_slice(&pseudo_ciphertext(64, 0x1601_8203));
        img[sec + 168..sec + 204]
            .copy_from_slice(b"01234567-89ab-cdef-0123-456789abcdef");
        img[sec + 256..sec + 264]
            .copy_from_slice(&(hdr_size as u64).to_be_bytes());
        img[sec + 448..sec + 480]
            .copy_from_slice(&pseudo_ciphertext(32, 0x1601_8204));
        img[sec + 4_096..sec + 4_096 + json_str.len()]
            .copy_from_slice(json_str.as_bytes());
        // Keyslots: 32 KiB active AF-split + 32 KiB unused zeros
        let ks_off = hdr_size * 2;
        img[ks_off..ks_off + 32_768]
            .copy_from_slice(&pseudo_ciphertext(32_768, 0x1601_8205));
        img.extend_from_slice(&pseudo_ciphertext(196_608, 0x1601_8206));
        img
    };
    let clean_luks2 = build_sector_luks2(
        r#"{"keyslots":{"0":{"type":"luks2","key_size":64}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"98304"}},"digests":{"0":{"type":"pbkdf2"}},"config":{"json_size":"12288","keyslots_size":"65536"}}"#,
    );
    let mut clean_luks2_sc = TailEntropyScanner::new();
    for chunk in clean_luks2.chunks(32_768) {
        clean_luks2_sc.push_chunk(chunk);
        assert_eq!(clean_luks2_sc.streaming_violation(), None);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &buf_from(&clean_luks2[..HEAD_INSPECTION_BYTES]),
            &clean_luks2_sc,
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Genuine sector-padded LUKS2 volume must pass"
    );

    let stuffed_luks2 = build_sector_luks2(
        r#"{"keyslots":{},"tokens":{"0":{"note":"Smuggled English prose sentence inside LUKS2 JSON token metadata area"}},"segments":{},"digests":{},"config":{"json_size":"12288","keyslots_size":"65536"}}"#,
    );
    let mut stuffed_luks2_sc = TailEntropyScanner::new();
    for chunk in stuffed_luks2.chunks(32_768) {
        stuffed_luks2_sc.push_chunk(chunk);
    }
    assert!(
        stuffed_luks2_sc.streaming_violation().is_some(),
        "Prose stuffed inside LUKS2 JSON metadata must trip streaming_violation"
    );
}

#[test]
fn test_out_of_order_continuation_png_pdf_gap_and_armor_phase_summary_rejection()
 {
    // 1. Out-of-order Part 2 Base64-encoded PNG & `endstream`-sprinkled PDF hollow sandwich -> REJECTED mid-stream
    let mut raw_png_70k = Vec::with_capacity(70_000);
    raw_png_70k.extend_from_slice(&[
        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D, b'I',
        b'H', b'D', b'R',
    ]);
    raw_png_70k.extend_from_slice(&pseudo_ciphertext(70_000 - 16, 0x1601_8301));
    let b64_png_p2 =
        wrap_b64_lines(&encode_test_b64(&raw_png_70k, false, false), 64);
    let mut ooo_png_sc = TailEntropyScanner::new_multipart_continuation(None);
    for chunk in b64_png_p2.as_bytes().chunks(16_384) {
        ooo_png_sc.push_chunk(chunk);
    }
    assert_eq!(
        ooo_png_sc.streaming_violation(),
        Some(PayloadSecurityStatus::UnencryptedPlaintext("PNG Image")),
        "Out-of-order Part 2 Base64-encoded PNG must abort mid-stream with PNG Image"
    );

    let mut ooo_pdf_sw = Vec::with_capacity(512 * 1024);
    ooo_pdf_sw.extend_from_slice(&pseudo_ciphertext(262_144, 0x1601_8302));
    for _ in 0..4 {
        ooo_pdf_sw.extend_from_slice(&[
            0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D,
            b'I', b'H', b'D', b'R',
        ]);
        ooo_pdf_sw
            .extend_from_slice(&pseudo_ciphertext(32_768 - 27, 0x1601_8303));
        ooo_pdf_sw.extend_from_slice(b"\nendstream\n");
    }
    ooo_pdf_sw.extend_from_slice(
        b"xref\n0 2\n0000000000 65535 f \n0000000018 00000 n \ntrailer << /Size 2 /Root 1 0 R /Encrypt 2 0 R >>\nstartxref\n100\n%%EOF\n",
    );
    let mut ooo_pdf_sc = TailEntropyScanner::new_multipart_continuation(None);
    for chunk in ooo_pdf_sw.chunks(32_768) {
        ooo_pdf_sc.push_chunk(chunk);
    }
    assert!(
        ooo_pdf_sc.streaming_violation().is_some()
            || !ooo_pdf_sc.meets_binary_container_tail_entropy(),
        "Out-of-order Part 2 endstream-sprinkled PNG hollow sandwich must be rejected"
    );

    // 8e. PdfStreamInspector < 4 KiB gap PNG & << /Note (prose) >> dictionary smuggling -> REJECTED
    let mut pdf_gap_png = Vec::new();
    pdf_gap_png
        .extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Length 65536 >>\nstream\n");
    pdf_gap_png.extend_from_slice(&pseudo_ciphertext(65_536, 0x1601_8401));
    pdf_gap_png.extend_from_slice(b"\nendstream\nendobj\n");
    pdf_gap_png.extend_from_slice(&[
        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D, b'I',
        b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0,
    ]);
    pdf_gap_png.extend_from_slice(b"\n2 0 obj\n<< /Length 65536 >>\nstream\n");
    pdf_gap_png.extend_from_slice(&pseudo_ciphertext(65_536, 0x1601_8402));
    pdf_gap_png.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    let mut pdf_gap_sc = TailEntropyScanner::new();
    pdf_gap_sc.push_chunk(&pdf_gap_png);
    assert!(
        pdf_gap_sc.streaming_violation().is_some(),
        "< 4 KiB PNG smuggled in outside gap between encrypted PDF streams must trip streaming_violation"
    );

    let mut pdf_dict_prose = Vec::new();
    pdf_dict_prose
        .extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Length 65536 >>\nstream\n");
    pdf_dict_prose.extend_from_slice(&pseudo_ciphertext(65_536, 0x1601_8403));
    pdf_dict_prose
        .extend_from_slice(b"\nendstream\nendobj\n2 0 obj\n<< /Note (");
    pdf_dict_prose.extend_from_slice(
        &b"This is an unencrypted English prose paragraph smuggled inside a PDF dictionary literal string. "
            .repeat(8),
    );
    pdf_dict_prose.extend_from_slice(b") /Length 65536 >>\nstream\n");
    pdf_dict_prose.extend_from_slice(&pseudo_ciphertext(65_536, 0x1601_8404));
    pdf_dict_prose.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    let mut pdf_dict_sc = TailEntropyScanner::new();
    pdf_dict_sc.push_chunk(&pdf_dict_prose);
    assert!(
        pdf_dict_sc.streaming_violation().is_some(),
        "Unencrypted prose inside PDF dictionary literal string << /Note (...) >> must trip streaming_violation"
    );

    // 8f. O(1) `ArmorPartSummary` phase-chain fast-reject in `verify_multipart_summaries_o1`
    let mut ap_p1 = crate::db::MultipartPartInspectionSummary {
        total_bytes: 300_000,
        total_counts: vec![1_171u64; 256],
        streamed_is_encrypted_blob: true,
        streamed_tail_ok: true,
        armor_part_summary: Some(crate::db::ArmorPartSummary {
            is_part1_banner: true,
            is_pgp: Some(false),
            saw_end_footer: false,
            exit_quad_len: 2,
            candidate_phase_blocks_ok: [true, false, false, false],
            candidate_phase_decoded_bytes: [220_000, 0, 0, 0],
            pinned_phase: Some(0),
        }),
        ..Default::default()
    };
    ap_p1.total_counts[0] += 300_000 - 1_171 * 256;
    let mut ap_p2_bad = ap_p1.clone();
    ap_p2_bad.armor_part_summary = Some(crate::db::ArmorPartSummary {
        is_part1_banner: false,
        is_pgp: Some(false),
        saw_end_footer: true,
        exit_quad_len: 2,
        // Phase 2 (`cur_phase == 2`) decoded 64 KiB window failed!
        candidate_phase_blocks_ok: [true, true, false, true],
        candidate_phase_decoded_bytes: [220_000; 4],
        pinned_phase: Some(2),
    });
    let armor_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u-armor".into(),
            part_number: 1,
            part_path: "/nonexistent/p1.part".into(),
            etag: "e1".into(),
            size_bytes: 300_000,
            created_at: String::new(),
            inspection_summary: Some(ap_p1.clone()),
            ..Default::default()
        },
        crate::db::MultipartPartRecord {
            upload_id: "u-armor".into(),
            part_number: 2,
            part_path: "/nonexistent/p2.part".into(),
            etag: "e2".into(),
            size_bytes: 300_000,
            created_at: String::new(),
            inspection_summary: Some(ap_p2_bad),
            ..Default::default()
        },
    ];
    let armor_head = buf_from(b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCg==\n");
    assert!(
        matches!(
            verify_multipart_summaries_o1(
                &armor_head,
                Some(super::Part1ContainerKind::AsciiArmor),
                &armor_rows,
                600_000,
                false,
                None,
            ),
            SummaryVerificationOutcome::RejectedPart { part_idx: 1, .. }
        ),
        "verify_multipart_summaries_o1 must fast-reject failing phase-2 ArmorPartSummary in O(1) without disk I/O"
    );
}

#[test]
fn test_sub256k_tail_remainder_smuggling_rejection() {
    // Sub-256 KiB (130 KiB & 60 KiB) S3N\x03 envelope + trailing 1.5..3 KiB PNG or prose -> REJECTED!
    let png_hdr = [
        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D, b'I',
        b'H', b'D', b'R',
    ];
    let prose_tail = b"CONFIDENTIAL PLAINTEXT RECORD APPENDED IN TRAILING SUB-64K REMAINDER WINDOW AFTER CSPRNG BODY!\n"
        .repeat(20);

    for (total_sz, kind, contraband) in [
        (130 * 1024usize, "130k-png", {
            let mut v = png_hdr.to_vec();
            v.extend_from_slice(&pseudo_ciphertext(3_072 - 16, 0x1602_0101));
            v
        }),
        (130 * 1024usize, "130k-prose", prose_tail.clone()),
        (60 * 1024usize, "60k-png", {
            let mut v = png_hdr.to_vec();
            v.extend_from_slice(&pseudo_ciphertext(1_536 - 16, 0x1602_0102));
            v
        }),
        (60 * 1024usize, "60k-prose", prose_tail[..1_536].to_vec()),
    ] {
        let mut obj = Vec::with_capacity(total_sz);
        obj.extend_from_slice(b"S3N\x03");
        obj.extend_from_slice(&pseudo_ciphertext(
            total_sz - 4 - contraband.len(),
            0x1602_0110,
        ));
        obj.extend_from_slice(&contraband);
        assert_eq!(obj.len(), total_sz);
        let head = buf_from(&obj);
        let mut sc = TailEntropyScanner::new();
        for ch in obj.chunks(8_192) {
            sc.push_chunk(ch);
        }
        let (st, tail_ok) =
            super::check_streamed_payload_security_status(&head, &sc, 7.9);
        assert!(
            !(st == PayloadSecurityStatus::EncryptedBlob && tail_ok),
            "Sub-256 KiB tail-smuggling case {kind} must NOT pass as (EncryptedBlob, true), got ({st:?}, {tail_ok})"
        );
    }
}

#[test]
fn test_streaming_odf_meta_inf_xml_bounds_and_pdf_xref_or_xmp_magic_rejection()
{
    let png_hdr = [
        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D, b'I',
        b'H', b'D', b'R',
    ];
    // 1. ZipStreamInspector bounded META-INF/container.xml (reject prose tunnel, embedded PNG, and duplicates)
    let write_lfh = |out: &mut Vec<u8>,
                     flags: u16,
                     method: u16,
                     name: &[u8],
                     body: &[u8]| {
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04, 20, 0]);
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(body);
    };
    let odf_mime = b"application/vnd.oasis.opendocument.text";
    let enc_manifest = b"<?xml version=\"1.0\"?><manifest:manifest><manifest:encryption-data/></manifest:manifest>";
    let mut big_meta_xml = b"<?xml version=\"1.0\"?><container>".to_vec();
    big_meta_xml.extend_from_slice(
        &b" Plaintext novel chapter smuggled inside META-INF/container.xml! "
            .repeat(400),
    );
    big_meta_xml.extend_from_slice(b"</container>");
    assert!(big_meta_xml.len() > 16_384);

    let mut stuffed_odf = Vec::new();
    write_lfh(&mut stuffed_odf, 0, 0, b"mimetype", odf_mime);
    write_lfh(
        &mut stuffed_odf,
        0,
        0,
        b"META-INF/manifest.xml",
        enc_manifest,
    );
    write_lfh(
        &mut stuffed_odf,
        0,
        0,
        b"META-INF/container.xml",
        &big_meta_xml,
    );
    write_lfh(
        &mut stuffed_odf,
        0,
        0,
        b"content.xml",
        &pseudo_ciphertext(131_072, 0x1602_0201),
    );
    let mut zip_sc = TailEntropyScanner::new();
    zip_sc.push_chunk(&stuffed_odf);
    assert_eq!(
        zip_sc.streaming_violation(),
        Some(PayloadSecurityStatus::UnencryptedPlaintext(
            "Unencrypted Zip Archive"
        )),
        "Oversized (> 16 KiB) META-INF/container.xml prose tunnel must trip streaming_violation"
    );

    let mut png_in_meta = b"<?xml version=\"1.0\"?><container>".to_vec();
    png_in_meta.extend_from_slice(&png_hdr);
    png_in_meta.extend_from_slice(b"</container>");
    let mut png_meta_odf = Vec::new();
    write_lfh(&mut png_meta_odf, 0, 0, b"mimetype", odf_mime);
    write_lfh(
        &mut png_meta_odf,
        0,
        0,
        b"META-INF/manifest.xml",
        enc_manifest,
    );
    write_lfh(
        &mut png_meta_odf,
        0,
        0,
        b"META-INF/container.xml",
        &png_in_meta,
    );
    let mut png_zip_sc = TailEntropyScanner::new();
    png_zip_sc.push_chunk(&png_meta_odf);
    assert_eq!(
        png_zip_sc.streaming_violation(),
        Some(PayloadSecurityStatus::UnencryptedPlaintext(
            "Unencrypted Zip Archive"
        )),
        "Embedded PNG magic inside META-INF/container.xml must trip streaming_violation"
    );

    // 3. PdfStreamInspector: raw PNG / prose inside `/Type /XRef` stream & PNG inside `/Metadata /XML` -> REJECTED!
    let build_large_pdf_with_aux_stream = |dict: &[u8],
                                           stream_body: &[u8]|
     -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n3 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n4 0 obj\n<< /Length 330000 >>\nstream\n".to_vec();
        pdf.extend_from_slice(&pseudo_ciphertext(330_000, 0x1602_0301));
        pdf.extend_from_slice(b"\nendstream\nendobj\n5 0 obj\n");
        pdf.extend_from_slice(dict);
        pdf.extend_from_slice(b"\nstream\n");
        pdf.extend_from_slice(stream_body);
        pdf.extend_from_slice(
                b"\nendstream\nendobj\ntrailer\n<< /Size 6 /Root 1 0 R /Encrypt 3 0 R >>\nstartxref\n330200\n%%EOF\n",
            );
        pdf
    };

    let mut xref_png_body = vec![0x81, 0x00, 0x12, 0x34];
    xref_png_body.extend_from_slice(&png_hdr);
    xref_png_body.extend_from_slice(&[0x55; 64]);
    let bad_xref_png_pdf = build_large_pdf_with_aux_stream(
        b"<< /Type /XRef /Size 6 /W [ 1 2 1 ] /Length 84 >>",
        &xref_png_body,
    );
    let mut sc_xref_png = TailEntropyScanner::new();
    sc_xref_png.push_chunk(&bad_xref_png_pdf);
    assert_eq!(
        sc_xref_png.streaming_violation(),
        Some(PayloadSecurityStatus::UnencryptedPlaintext("PNG Image")),
        "Embedded PNG inside PDF /Type /XRef stream must trip streaming_violation"
    );

    let bad_xref_prose_pdf = build_large_pdf_with_aux_stream(
        b"<< /Type /XRef /Size 6 /W [ 1 2 1 ] /Length 200 >>",
        &b"Smuggled raw English prose paragraph inside uncompressed PDF /Type /XRef stream body! ".repeat(3),
    );
    let mut sc_xref_prose = TailEntropyScanner::new();
    sc_xref_prose.push_chunk(&bad_xref_prose_pdf);
    assert!(
        sc_xref_prose.streaming_violation().is_some(),
        "Raw prose inside PDF /Type /XRef stream must trip streaming_violation"
    );

    let mut xmp_with_png =
        b"<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?><x:xmpmeta>"
            .to_vec();
    xmp_with_png.extend_from_slice(&png_hdr);
    xmp_with_png.extend_from_slice(b"</x:xmpmeta><?xpacket end=\"w\"?>");
    let bad_xmp_png_pdf = build_large_pdf_with_aux_stream(
        b"<< /Type /Metadata /Subtype /XML /Length 120 >>",
        &xmp_with_png,
    );
    let mut sc_xmp_png = TailEntropyScanner::new();
    sc_xmp_png.push_chunk(&bad_xmp_png_pdf);
    assert_eq!(
        sc_xmp_png.streaming_violation(),
        Some(PayloadSecurityStatus::UnencryptedPlaintext("PNG Image")),
        "Embedded PNG inside PDF /Metadata /XML stream must trip streaming_violation"
    );
}

#[test]
fn test_cfb_v4_ole2_sector_alignment_and_multi_pkesk_openpgp_chunk_streaming() {
    // 1. Ole2StreamInspector fed in exact 4,096 B chunks on CFB v4 Office Agile document -> ACCEPTED!
    let mut enc_cfb_v4 = vec![0u8; 81_920];
    enc_cfb_v4[0..8]
        .copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    enc_cfb_v4[26..28].copy_from_slice(&[0x04, 0x00]);
    enc_cfb_v4[30..32].copy_from_slice(&12u16.to_le_bytes());
    enc_cfb_v4[48..52].copy_from_slice(&0u32.to_le_bytes());
    let write_dir =
        |sec: &mut [u8], slot: usize, utf16_name: &[u8], obj_type: u8| {
            let base = slot * 128;
            sec[base..base + utf16_name.len()].copy_from_slice(utf16_name);
            let cb = (utf16_name.len() + 2) as u16;
            sec[base + 64..base + 66].copy_from_slice(&cb.to_le_bytes());
            sec[base + 66] = obj_type;
            sec[base + 67] = 1;
        };
    write_dir(
        &mut enc_cfb_v4[4096..8192],
        0,
        b"R\0o\0o\0t\0 \0E\0n\0t\0r\0y\0",
        5,
    );
    write_dir(
        &mut enc_cfb_v4[4096..8192],
        1,
        b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0",
        2,
    );
    write_dir(
        &mut enc_cfb_v4[4096..8192],
        2,
        b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0",
        2,
    );
    enc_cfb_v4[8192..12288].fill(0xFF);
    let agile_xml = b"\x04\x00\x04\x00\x40\x00\x00\x00<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><encryption xmlns=\"http://schemas.microsoft.com/office/2006/encryption\"></encryption>";
    enc_cfb_v4[12288..12288 + agile_xml.len()].copy_from_slice(agile_xml);
    enc_cfb_v4[16384..]
        .copy_from_slice(&pseudo_ciphertext(81_920 - 16_384, 0x1602_0401));

    let mut ole2_4k_sc = TailEntropyScanner::new();
    let mut ole2_head = InspectionBuffer::new();
    for ch in enc_cfb_v4.chunks(4_096) {
        ole2_head.push_chunk(ch);
        ole2_4k_sc.push_chunk(ch);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &ole2_head,
            &ole2_4k_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "CFB v4 Office Agile OLE2 document streamed in exact 4,096 B chunks must resolve 4,096 B sectors and pass"
    );

    // 5. Multi-PKESK (> 900 B header) OpenPGP streamed in 256 B chunks & streaming < 64 KiB-chunk DER CMS -> ACCEPTED!
    let mut multi_pkesk_pgp = Vec::new();
    for s in 0..3u64 {
        // New-format Tag 1 (PKESK, 0xC1), 2-octet length = 526 (version 3 + 8B keyid + algo 1 RSA + 2 MPIs = 2 + 512 + 2 + 1? No: RSA PKESK v3 has 1 MPI = 2B bitlen + 512B = 514B + 10B = 524B)
        let pkt_len = 524usize;
        multi_pkesk_pgp.push(0xC1);
        multi_pkesk_pgp.push((((pkt_len - 192) >> 8) as u8) + 192);
        multi_pkesk_pgp.push(((pkt_len - 192) & 0xFF) as u8);
        multi_pkesk_pgp.push(3); // PKESK v3
        multi_pkesk_pgp
            .extend_from_slice(&pseudo_ciphertext(8, 0x1602_0500 + s)); // Key ID
        multi_pkesk_pgp.push(1); // RSA Encrypt-or-Sign
        multi_pkesk_pgp.extend_from_slice(&4096u16.to_be_bytes());
        let mut mpi = pseudo_ciphertext(512, 0x1602_0510 + s);
        mpi[0] |= 0x80;
        multi_pkesk_pgp.extend_from_slice(&mpi);
    }
    assert!(multi_pkesk_pgp.len() > 1_500);
    // SEIPD v1 (Tag 18 = 0xD2), partial length 2^16 (0xF0 = 1 << 16 = 65536) + final 5-octet length 8192
    let seipd_body = pseudo_ciphertext(70_000, 0x1602_0520);
    multi_pkesk_pgp.push(0xD2);
    multi_pkesk_pgp.push(0xFF);
    multi_pkesk_pgp
        .extend_from_slice(&((1u32 + seipd_body.len() as u32).to_be_bytes()));
    multi_pkesk_pgp.push(1); // SEIPD v1
    multi_pkesk_pgp.extend_from_slice(&seipd_body);

    let mut pgp_head = InspectionBuffer::new();
    let mut pgp_sc = TailEntropyScanner::new();
    for ch in multi_pkesk_pgp.chunks(256) {
        pgp_head.push_chunk(ch);
        pgp_sc.push_chunk(ch);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(&pgp_head, &pgp_sc, 7.9),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "3-PKESK RSA-4096 OpenPGP (> 1.5 KiB header) streamed in 256 B chunks must start BlockCipherVerifier at exact SEIPD offset and pass"
    );
}

#[test]
fn test_streaming_data_descriptor_encrypted_zips_and_central_directory_contraband()
 {
    // 1. Streaming Data-Descriptor encrypted ZIPs (`GPBF = 0x0009`, `comp_size = 0` in LFH):
    //    - 16 B signed `PK\x07\x08` DD
    //    - 12 B signless DD
    //    - 24 B ZIP64 signed DD
    let build_dd_zip =
        |use_sig: bool, use_zip64: bool, body_len: usize| -> Vec<u8> {
            let body = pseudo_ciphertext(body_len, 0x1603_0101);
            let name = b"streamed.enc";
            let extra: &[u8] = if use_zip64 {
                &[
                    0x01, 0x00, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0,
                ]
            } else {
                &[]
            };
            let mut z = Vec::new();
            z.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04, 45, 0]);
            z.extend_from_slice(&0x0009u16.to_le_bytes()); // encrypted + data descriptor
            z.extend_from_slice(&8u16.to_le_bytes());
            z.extend_from_slice(&[0u8; 8]);
            z.extend_from_slice(&0u32.to_le_bytes()); // comp_size = 0 in LFH
            z.extend_from_slice(&0u32.to_le_bytes()); // uncomp_size = 0 in LFH
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            z.extend_from_slice(name);
            z.extend_from_slice(extra);
            z.extend_from_slice(&body);
            if use_sig {
                z.extend_from_slice(&[0x50, 0x4B, 0x07, 0x08]);
            }
            z.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            if use_zip64 {
                z.extend_from_slice(&(body_len as u64).to_le_bytes());
                z.extend_from_slice(&(body_len as u64).to_le_bytes());
            } else {
                z.extend_from_slice(&(body_len as u32).to_le_bytes());
                z.extend_from_slice(&(body_len as u32).to_le_bytes());
            }
            let cd_off = z.len() as u32;
            z.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02, 45, 0, 45, 0]);
            z.extend_from_slice(&0x0009u16.to_le_bytes());
            z.extend_from_slice(&8u16.to_le_bytes());
            z.extend_from_slice(&[0u8; 8]);
            z.extend_from_slice(&(body_len as u32).to_le_bytes());
            z.extend_from_slice(&(body_len as u32).to_le_bytes());
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&[0u8; 12]);
            z.extend_from_slice(name);
            let cd_sz = (z.len() as u32) - cd_off;
            z.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0]);
            z.extend_from_slice(&1u16.to_le_bytes());
            z.extend_from_slice(&1u16.to_le_bytes());
            z.extend_from_slice(&cd_sz.to_le_bytes());
            z.extend_from_slice(&cd_off.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z
        };

    for (label, zbytes) in [
        ("signed-16b-1k", build_dd_zip(true, false, 1_024)),
        ("signed-16b-90k", build_dd_zip(true, false, 90_000)),
        ("signless-12b-90k", build_dd_zip(false, false, 90_000)),
        ("zip64-signed-24b-90k", build_dd_zip(true, true, 90_000)),
    ] {
        let mut head = InspectionBuffer::new();
        let mut sc = TailEntropyScanner::new();
        for ch in zbytes.chunks(4_096) {
            head.push_chunk(ch);
            sc.push_chunk(ch);
        }
        assert_eq!(
            super::check_streamed_payload_security_status(&head, &sc, 7.9),
            (PayloadSecurityStatus::EncryptedBlob, true),
            "Streaming Data-Descriptor encrypted ZIP ({label}) must pass"
        );
    }

    // 2. ZIP contraband tunnels in CD `cd_extra` / interior LFH `extra` / excess CD entries / missing EOCD -> REJECTED!
    let png_hdr = [
        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D, b'I',
        b'H', b'D', b'R',
    ];
    let valid_dd_zip = build_dd_zip(true, false, 300_000);
    // (a) Truncated ZIP missing CD + EOCD -> is_tail_encrypted == false!
    let trunc_no_eocd = &valid_dd_zip[..295_000];
    let mut trunc_head = InspectionBuffer::new();
    let mut trunc_sc = TailEntropyScanner::new();
    for ch in trunc_no_eocd.chunks(16_384) {
        trunc_head.push_chunk(ch);
        trunc_sc.push_chunk(ch);
    }
    let (_, trunc_tail_ok) = super::check_streamed_payload_security_status(
        &trunc_head,
        &trunc_sc,
        7.9,
    );
    assert!(
        !trunc_tail_ok,
        "Truncated encrypted ZIP missing Central Directory and EOCD must fail EOF validation"
    );

    // (b) 300 KiB encrypted Entry 0 + CD entry embedding PNG or prose in `cd_extra` -> REJECTED!
    let mut cd_png_zip = Vec::new();
    let e0_body = pseudo_ciphertext(300_000, 0x1603_0201);
    cd_png_zip.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04, 20, 0, 1, 0, 8, 0]);
    cd_png_zip.extend_from_slice(&[0u8; 8]);
    cd_png_zip.extend_from_slice(&(e0_body.len() as u32).to_le_bytes());
    cd_png_zip.extend_from_slice(&(e0_body.len() as u32).to_le_bytes());
    cd_png_zip.extend_from_slice(&5u16.to_le_bytes());
    cd_png_zip.extend_from_slice(&0u16.to_le_bytes());
    cd_png_zip.extend_from_slice(b"a.enc");
    cd_png_zip.extend_from_slice(&e0_body);
    let cd_start = cd_png_zip.len() as u32;
    let mut bad_cd_extra = vec![0x99, 0x88, 20, 0];
    bad_cd_extra.extend_from_slice(&png_hdr);
    bad_cd_extra.extend_from_slice(&[1, 2, 3, 4]);
    cd_png_zip
        .extend_from_slice(&[0x50, 0x4B, 0x01, 0x02, 20, 0, 20, 0, 1, 0, 8, 0]);
    cd_png_zip.extend_from_slice(&[0u8; 8]);
    cd_png_zip.extend_from_slice(&(e0_body.len() as u32).to_le_bytes());
    cd_png_zip.extend_from_slice(&(e0_body.len() as u32).to_le_bytes());
    cd_png_zip.extend_from_slice(&5u16.to_le_bytes());
    cd_png_zip.extend_from_slice(&(bad_cd_extra.len() as u16).to_le_bytes());
    cd_png_zip.extend_from_slice(&0u16.to_le_bytes());
    cd_png_zip.extend_from_slice(&[0u8; 12]);
    cd_png_zip.extend_from_slice(b"a.enc");
    cd_png_zip.extend_from_slice(&bad_cd_extra);
    let cd_len = (cd_png_zip.len() as u32) - cd_start;
    cd_png_zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0]);
    cd_png_zip.extend_from_slice(&1u16.to_le_bytes());
    cd_png_zip.extend_from_slice(&1u16.to_le_bytes());
    cd_png_zip.extend_from_slice(&cd_len.to_le_bytes());
    cd_png_zip.extend_from_slice(&cd_start.to_le_bytes());
    cd_png_zip.extend_from_slice(&0u16.to_le_bytes());
    let mut cd_png_head = InspectionBuffer::new();
    let mut cd_png_sc = TailEntropyScanner::new();
    for ch in cd_png_zip.chunks(16_384) {
        cd_png_head.push_chunk(ch);
        cd_png_sc.push_chunk(ch);
    }
    assert!(
        !cd_png_sc.is_tail_encrypted(&cd_png_head),
        "PNG smuggled inside ZIP Central Directory cd_extra must fail is_tail_encrypted"
    );
}

#[test]
fn test_multipart_seventy_kib_mlkem_age_header_strip_in_summary_stitch() {
    // 70 KiB Part 1 (`12.5 KiB` 8-recipient `mlkem768x25519` age header + `57.5 KiB` ciphertext) + 70 KiB Part 2
    // must strip overlapping header bytes in `verify_multipart_summaries_o1` and PASS!
    let mut age_8pq_p1 = b"age-encryption.org/v1\n".to_vec();
    for s in 0..8u64 {
        let arg = encode_test_b64(
            &pseudo_ciphertext(1_120, 0x1603_0300 + s),
            false,
            false,
        );
        let body = encode_test_b64(
            &pseudo_ciphertext(32, 0x1603_0320 + s),
            false,
            false,
        );
        age_8pq_p1.extend_from_slice(
            format!("-> mlkem768x25519 {arg}\n{body}\n").as_bytes(),
        );
    }
    let mac =
        encode_test_b64(&pseudo_ciphertext(32, 0x1603_0340), false, false);
    age_8pq_p1.extend_from_slice(format!("--- {mac}\n").as_bytes());
    assert!(age_8pq_p1.len() > 12_000 && age_8pq_p1.len() < 16_384);
    let p1_target = 70 * 1024usize;
    age_8pq_p1.extend_from_slice(&pseudo_ciphertext(
        p1_target - age_8pq_p1.len(),
        0x1603_0350,
    ));
    let age_8pq_p2 = pseudo_ciphertext(70 * 1024, 0x1603_0351);

    let mut p1_ib = InspectionBuffer::new();
    p1_ib.push_chunk(&age_8pq_p1);
    let mut p1_sc = TailEntropyScanner::new();
    p1_sc.push_chunk(&age_8pq_p1);
    let sum1 = super::summarize_multipart_part(&p1_ib, &p1_sc);

    let mut p2_ib = InspectionBuffer::new();
    p2_ib.push_chunk(&age_8pq_p2);
    let mut p2_sc = TailEntropyScanner::new_multipart_continuation(Some(None));
    p2_sc.push_chunk(&age_8pq_p2);
    let sum2 = super::summarize_multipart_part(&p2_ib, &p2_sc);

    let mut assembled_ib = InspectionBuffer::new();
    assembled_ib.push_chunk(&age_8pq_p1);
    assembled_ib.push_chunk(&age_8pq_p2);
    let age_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u-age70k".into(),
            part_number: 1,
            part_path: "/nonexistent/p1".into(),
            etag: "e1".into(),
            size_bytes: age_8pq_p1.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(sum1),
            ..Default::default()
        },
        crate::db::MultipartPartRecord {
            upload_id: "u-age70k".into(),
            part_number: 2,
            part_path: "/nonexistent/p2".into(),
            etag: "e2".into(),
            size_bytes: age_8pq_p2.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(sum2),
            ..Default::default()
        },
    ];
    assert!(
        matches!(
            verify_multipart_summaries_o1(
                &assembled_ib,
                None,
                &age_rows,
                (age_8pq_p1.len() + age_8pq_p2.len()) as i64,
                false,
                None,
            ),
            SummaryVerificationOutcome::Passed
        ),
        "70 KiB Part 1 with 12.5 KiB 8-recipient mlkem768x25519 age header + 70 KiB Part 2 must pass O(1) stitch"
    );
}

#[test]
fn test_multipart_pdf_cumulative_xmp_cap_split_seam_prose_and_gif_introducer() {
    // 1. Multipart PDF cross-part XMP cap (> 8 KiB across parts) & split 110 B seam prose -> REJECTED!
    let xmp_6k = format!(
        "<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?><x:xmpmeta>{}</x:xmpmeta><?xpacket end=\"w\"?>",
        "<rdf:li>x</rdf:li>".repeat(320)
    );
    assert!(xmp_6k.len() > 5_000 && xmp_6k.len() < 8_000);
    let mut pdf_xmp_p1 = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Type /Metadata /Subtype /XML /Length 6000 >>\nstream\n".to_vec();
    pdf_xmp_p1.extend_from_slice(xmp_6k.as_bytes());
    pdf_xmp_p1.extend_from_slice(
        b"\nendstream\nendobj\n3 0 obj\n<< /Length 300000 >>\nstream\n",
    );
    pdf_xmp_p1.extend_from_slice(&pseudo_ciphertext(300_000, 0x1603_0401));

    let mut pdf_xmp_p2 =
        b"\nendstream\nendobj\n4 0 obj\n<< /Type /Metadata /Subtype /XML /Length 6000 >>\nstream\n"
            .to_vec();
    pdf_xmp_p2.extend_from_slice(xmp_6k.as_bytes());
    pdf_xmp_p2.extend_from_slice(
        b"\nendstream\nendobj\n5 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n6 0 obj\n<< /Length 80000 >>\nstream\n",
    );
    pdf_xmp_p2.extend_from_slice(&pseudo_ciphertext(80_000, 0x1603_0402));
    pdf_xmp_p2.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Size 7 /Root 1 0 R /Encrypt 5 0 R >>\nstartxref\n80200\n%%EOF\n",
    );

    let mut px1_ib = InspectionBuffer::new();
    px1_ib.push_chunk(&pdf_xmp_p1[..HEAD_INSPECTION_BYTES]);
    let mut px1_sc = TailEntropyScanner::new();
    px1_sc.push_chunk(&pdf_xmp_p1);
    let px1_sum = super::summarize_multipart_part(&px1_ib, &px1_sc);

    let mut px2_ib = InspectionBuffer::new();
    px2_ib.push_chunk(&pdf_xmp_p2);
    let mut px2_sc = TailEntropyScanner::new_multipart_continuation(Some(
        Some(super::Part1ContainerKind::Pdf(
            super::PdfPart1Subkind::NonLinearized,
        )),
    ));
    px2_sc.push_chunk(&pdf_xmp_p2);
    let px2_sum = super::summarize_multipart_part(&px2_ib, &px2_sc);
    let px_tail = px2_sc.tail_bytes().into_owned();
    let px_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u-pxmp".into(),
            part_number: 1,
            part_path: "/nonexistent/px1".into(),
            etag: "e1".into(),
            size_bytes: pdf_xmp_p1.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(px1_sum),
            ..Default::default()
        },
        crate::db::MultipartPartRecord {
            upload_id: "u-pxmp".into(),
            part_number: 2,
            part_path: "/nonexistent/px2".into(),
            etag: "e2".into(),
            size_bytes: pdf_xmp_p2.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(px2_sum),
            ..Default::default()
        },
    ];
    assert!(
        matches!(
            verify_multipart_summaries_o1(
                &px1_ib,
                Some(super::Part1ContainerKind::Pdf(
                    super::PdfPart1Subkind::NonLinearized
                )),
                &px_rows,
                (pdf_xmp_p1.len() + pdf_xmp_p2.len()) as i64,
                false,
                Some(&px_tail),
            ),
            SummaryVerificationOutcome::RejectedAssembled { .. }
        ),
        "Multipart PDF exceeding 8 KiB cumulative XMP across parts (6 KiB + 6 KiB) must be rejected"
    );

    // Split 110 B ASCII prose (55 B tail of Part 1 cipher stream + 55 B head of Part 2 cipher stream) -> REJECTED!
    let mut pdf_seam_p1 = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Length 380000 >>\nstream\n".to_vec();
    pdf_seam_p1.extend_from_slice(&pseudo_ciphertext(300_000, 0x1603_0410));
    pdf_seam_p1.extend_from_slice(
        b"SMUGGLED_ASCII_PROSE_HALF_A_AT_END_OF_PDF_PART_1_STREAM",
    );
    let mut pdf_seam_p2 =
        b"_AND_SMUGGLED_ASCII_PROSE_HALF_B_AT_START_OF_PDF_PART_2".to_vec();
    pdf_seam_p2.extend_from_slice(&pseudo_ciphertext(80_000, 0x1603_0411));
    pdf_seam_p2.extend_from_slice(
        b"\nendstream\nendobj\n3 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\ntrailer\n<< /Size 4 /Root 1 0 R /Encrypt 3 0 R >>\nstartxref\n380200\n%%EOF\n",
    );
    let mut ps1_ib = InspectionBuffer::new();
    ps1_ib.push_chunk(&pdf_seam_p1[..HEAD_INSPECTION_BYTES]);
    let mut ps1_sc = TailEntropyScanner::new();
    ps1_sc.push_chunk(&pdf_seam_p1);
    let ps1_sum = super::summarize_multipart_part(&ps1_ib, &ps1_sc);

    let mut ps2_ib = InspectionBuffer::new();
    ps2_ib.push_chunk(&pdf_seam_p2);
    let mut ps2_sc = TailEntropyScanner::new_multipart_continuation(Some(
        Some(super::Part1ContainerKind::Pdf(
            super::PdfPart1Subkind::NonLinearized,
        )),
    ));
    ps2_sc.push_chunk(&pdf_seam_p2);
    let ps2_sum = super::summarize_multipart_part(&ps2_ib, &ps2_sc);
    let ps_tail = ps2_sc.tail_bytes().into_owned();
    let ps_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u-pseam".into(),
            part_number: 1,
            part_path: "/nonexistent/ps1".into(),
            etag: "e1".into(),
            size_bytes: pdf_seam_p1.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(ps1_sum),
            ..Default::default()
        },
        crate::db::MultipartPartRecord {
            upload_id: "u-pseam".into(),
            part_number: 2,
            part_path: "/nonexistent/ps2".into(),
            etag: "e2".into(),
            size_bytes: pdf_seam_p2.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(ps2_sum),
            ..Default::default()
        },
    ];
    assert!(
        matches!(
            verify_multipart_summaries_o1(
                &ps1_ib,
                Some(super::Part1ContainerKind::Pdf(
                    super::PdfPart1Subkind::NonLinearized
                )),
                &ps_rows,
                (pdf_seam_p1.len() + pdf_seam_p2.len()) as i64,
                false,
                Some(&ps_tail),
            ),
            SummaryVerificationOutcome::RejectedPart { part_idx: 1, .. }
        ),
        "110 B ASCII prose split 55 B + 55 B across PDF cipher-stream seam must be rejected"
    );

    // 5. Interior unaligned GIF magic: GCT-less genuine GIF detected, while random GIF89a + invalid block introducer accepted!
    let mut gct_less_gif = pseudo_ciphertext(4_096, 0x1603_0501);
    gct_less_gif[500..514].copy_from_slice(&[
        b'G', b'I', b'F', b'8', b'9', b'a', 16, 0, 16, 0, 0x00, // no GCT
        0x00, // bg = 0
        0x00, // aspect = 0
        0x2C, // Image Descriptor `,`
    ]);
    assert_eq!(
        super::signatures::scan_interior_unaligned_magics(&gct_less_gif, &[]),
        Some("GIF Image"),
        "Unaligned GCT-less GIF with valid Image Descriptor introducer (0x2C) must be detected"
    );

    let mut gif_collision = pseudo_ciphertext(4_096, 0x1603_0502);
    gif_collision[500..520].copy_from_slice(&[
        b'G', b'I', b'F', b'8', b'9', b'a', 16, 0, 16, 0,
        0x80, // 2-entry GCT (6 bytes at 513..519)
        0x05, 0x11, 1, 2, 3, 4, 5, 6,
        0x9F, // invalid GIF block introducer at 13 + 6 = 19!
    ]);
    assert_eq!(
        super::signatures::scan_interior_unaligned_magics(&gif_collision, &[]),
        None,
        "Random 6-byte GIF89a collision with invalid post-GCT block introducer must NOT false-positive"
    );
}

#[test]
fn test_sub256k_encrypted_pdf_tail_magic_and_sixty_four_kib_multipart_seam_entropy()
 {
    let png_hdr = [
        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n', 0, 0, 0, 0x0D, b'I',
        b'H', b'D', b'R',
    ];

    // 1a. <= 256 KiB (245 KiB) PDF with 240,000 B stream embedding PNG at bytes 200,704..240,000 -> REJECTED!
    let mut sub256k_bad_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n3 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n4 0 obj\n<< /Length 240000 >>\nstream\n".to_vec();
    sub256k_bad_pdf.extend_from_slice(&pseudo_ciphertext(200_704, 0x1604_0101));
    sub256k_bad_pdf.extend_from_slice(&png_hdr);
    sub256k_bad_pdf.extend_from_slice(&pseudo_ciphertext(
        240_000 - 200_704 - 16,
        0x1604_0102,
    ));
    sub256k_bad_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 3 0 R >>\n%%EOF\n",
    );
    assert!(sub256k_bad_pdf.len() < HEAD_INSPECTION_BYTES);
    let mut sub_pdf_head = InspectionBuffer::new();
    let mut sub_pdf_sc = TailEntropyScanner::new();
    for ch in sub256k_bad_pdf.chunks(8_192) {
        sub_pdf_head.push_chunk(ch);
        sub_pdf_sc.push_chunk(ch);
    }
    let (sub_st, sub_tail_ok) = super::check_streamed_payload_security_status(
        &sub_pdf_head,
        &sub_pdf_sc,
        7.9,
    );
    assert_eq!(
        (sub_st, sub_tail_ok),
        (
            PayloadSecurityStatus::UnencryptedPlaintext("PNG Image"),
            false
        ),
        "245 KiB (<= 256 KiB) PDF with PNG in trailing < 64 KiB stream remainder must be rejected as PNG Image"
    );

    // Positive 245 KiB encrypted PDF -> ACCEPTED!
    let mut sub256k_ok_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n3 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n4 0 obj\n<< /Length 240000 >>\nstream\n".to_vec();
    sub256k_ok_pdf.extend_from_slice(&pseudo_ciphertext(240_000, 0x1604_0103));
    sub256k_ok_pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 3 0 R >>\n%%EOF\n",
    );
    let mut ok_pdf_head = InspectionBuffer::new();
    let mut ok_pdf_sc = TailEntropyScanner::new();
    for ch in sub256k_ok_pdf.chunks(8_192) {
        ok_pdf_head.push_chunk(ch);
        ok_pdf_sc.push_chunk(ch);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &ok_pdf_head,
            &ok_pdf_sc,
            7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Genuine 245 KiB (<= 256 KiB) encrypted PDF must pass"
    );

    // 1b. Multipart PDF 64 KiB cipher-stream seam stitch: 2,600 B 2-symbol [0x80, 0x81] + 5,000 B CSPRNG | 5,000 B CSPRNG + 2,600 B 2-symbol
    //     passes Part 1 alone (H=7.933 >= 7.9) and Part 2 alone (H=7.933 >= 7.9),
    //     but fails the stitched 64 KiB window (M=5,200 -> H=7.809 < 7.9) -> REJECTED at part_idx 1!
    let low2_2600: Vec<u8> =
        (0..2_600usize).map(|i| 0x80u8 + ((i & 1) as u8)).collect();
    let mut seam_64k_p1 =
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Length 432000 >>\nstream\n"
            .to_vec();
    seam_64k_p1.extend_from_slice(&pseudo_ciphertext(320_000, 0x1604_0110));
    seam_64k_p1.extend_from_slice(&low2_2600);
    seam_64k_p1.extend_from_slice(&pseudo_ciphertext(5_000, 0x1604_0111));

    let mut seam_64k_p2 = Vec::new();
    seam_64k_p2.extend_from_slice(&pseudo_ciphertext(5_000, 0x1604_0112));
    seam_64k_p2.extend_from_slice(&low2_2600);
    seam_64k_p2.extend_from_slice(&pseudo_ciphertext(95_000, 0x1604_0113));
    seam_64k_p2.extend_from_slice(
        b"\nendstream\nendobj\n3 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\ntrailer\n<< /Size 4 /Root 1 0 R /Encrypt 3 0 R >>\nstartxref\n420100\n%%EOF\n",
    );

    let mut s64_1_ib = InspectionBuffer::new();
    s64_1_ib.push_chunk(&seam_64k_p1[..HEAD_INSPECTION_BYTES]);
    let mut s64_1_sc = TailEntropyScanner::new();
    s64_1_sc.push_chunk(&seam_64k_p1);
    let s64_1_sum = super::summarize_multipart_part(&s64_1_ib, &s64_1_sc);

    let mut s64_2_ib = InspectionBuffer::new();
    s64_2_ib.push_chunk(&seam_64k_p2);
    let mut s64_2_sc = TailEntropyScanner::new_multipart_continuation(Some(
        Some(super::Part1ContainerKind::Pdf(
            super::PdfPart1Subkind::NonLinearized,
        )),
    ));
    s64_2_sc.push_chunk(&seam_64k_p2);
    let s64_2_sum = super::summarize_multipart_part(&s64_2_ib, &s64_2_sc);
    let s64_tail = s64_2_sc.tail_bytes().into_owned();
    let s64_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u-s64".into(),
            part_number: 1,
            part_path: "/nonexistent/s1".into(),
            etag: "e1".into(),
            size_bytes: seam_64k_p1.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(s64_1_sum),
            ..Default::default()
        },
        crate::db::MultipartPartRecord {
            upload_id: "u-s64".into(),
            part_number: 2,
            part_path: "/nonexistent/s2".into(),
            etag: "e2".into(),
            size_bytes: seam_64k_p2.len() as i64,
            created_at: String::new(),
            inspection_summary: Some(s64_2_sum),
            ..Default::default()
        },
    ];
    assert!(
        matches!(
            verify_multipart_summaries_o1(
                &s64_1_ib,
                Some(super::Part1ContainerKind::Pdf(
                    super::PdfPart1Subkind::NonLinearized
                )),
                &s64_rows,
                (seam_64k_p1.len() + seam_64k_p2.len()) as i64,
                false,
                Some(&s64_tail),
            ),
            SummaryVerificationOutcome::RejectedPart { part_idx: 1, .. }
        ),
        "64 KiB stitched PDF cipher-stream seam with 1,200 B + 1,200 B low-entropy flanking 512 B CSPRNG must be rejected at part_idx 1"
    );
}

#[test]
fn test_sevenz_next_header_tunnels_and_real_office_cfb_v3_freesect_fat_acceptance()
 {
    // 1. 7z 0x01 NextHeader contraband tunnels ([0xFF; 500], UTF-16LE prose, WebP, > 1,024 B) & out-of-order Part 2 -> REJECTED!
    let build_300k_7z = |nh: &[u8]| -> Vec<u8> {
        let body = pseudo_ciphertext(280_000, 0x1604_0201);
        let mut z = Vec::with_capacity(32 + body.len() + nh.len());
        z.extend_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&(body.len() as u64).to_le_bytes());
        z.extend_from_slice(&(nh.len() as u64).to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&body);
        z.extend_from_slice(nh);
        z
    };
    let mut ff_nh = vec![0x01, 0x04, 0x06, 0x80, 0x06, 0xF1, 0x07, 0x01];
    ff_nh.extend_from_slice(&[0xFF; 500]);
    let mut utf16_nh = vec![0x01, 0x04, 0x06, 0x80, 0x06, 0xF1, 0x07, 0x01];
    for &ch in b"Secret UTF-16LE plaintext smuggled inside 7z NextHeader!" {
        utf16_nh.push(ch);
        utf16_nh.push(0);
    }
    let mut webp_nh = vec![0x01, 0x04, 0x06, 0x80, 0x06, 0xF1, 0x07, 0x01];
    webp_nh.extend_from_slice(b"RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00");
    webp_nh.extend_from_slice(&pseudo_ciphertext(32, 0x1604_0202));
    let mut big_nh = vec![0x01, 0x04, 0x06, 0x80, 0x06, 0xF1, 0x07, 0x01];
    big_nh.extend_from_slice(&pseudo_ciphertext(2_048, 0x1604_0203));

    for (lbl, nh) in [
        ("ff-run", ff_nh),
        ("utf16le", utf16_nh.clone()),
        ("webp", webp_nh),
        ("oversized-2k", big_nh),
    ] {
        let z = build_300k_7z(&nh);
        let mut h = InspectionBuffer::new();
        h.push_chunk(&z[..HEAD_INSPECTION_BYTES]);
        let mut sc = TailEntropyScanner::new();
        for ch in z.chunks(16_384) {
            sc.push_chunk(ch);
        }
        let (st, tail_ok) =
            super::check_streamed_payload_security_status(&h, &sc, 7.9);
        assert!(
            !(st == PayloadSecurityStatus::EncryptedBlob && tail_ok),
            "7z NextHeader tunnel ({lbl}) must NOT pass as (EncryptedBlob, true)"
        );
    }

    // Out-of-order Part 2 (`known_part1 == None`) with 2 KiB UTF-16LE / 7z tail -> REJECTED!
    let mut ooo_7z_p2 = pseudo_ciphertext(280_000, 0x1604_0210);
    ooo_7z_p2.extend_from_slice(&utf16_nh);
    let mut ooo_ib = InspectionBuffer::new();
    ooo_ib.push_chunk(&ooo_7z_p2[..HEAD_INSPECTION_BYTES]);
    let mut ooo_sc = TailEntropyScanner::new_multipart_continuation(None);
    ooo_sc.push_chunk(&ooo_7z_p2);
    let (ooo_st, ooo_tail_ok) = super::check_multipart_part_security_status(
        &ooo_ib,
        &ooo_sc,
        super::MultipartPartContext::UploadPart {
            part_number: 2,
            known_part1: None,
            prev_pdf_tail: None,
        },
        7.9,
    );
    assert!(
        !(ooo_st == PayloadSecurityStatus::EncryptedBlob && ooo_tail_ok),
        "Out-of-order UploadPart (known_part1 == None) must NOT strip fake 7z NextHeader tails"
    );

    // 3. Real MS Office / LibreOffice CFB v3 (512 B sectors) encrypted `.docx` with 75%-FREESECT Mini-FAT,
    //    62.5%-FREESECT FAT, and `\x06DataSpaces` Mini-Stream sector -> ACCEPTED!
    let mut real_cfb_v3 = vec![0u8; 81_920];
    real_cfb_v3[0..8]
        .copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    real_cfb_v3[26..28].copy_from_slice(&[0x03, 0x00]);
    real_cfb_v3[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512 B sectors
    real_cfb_v3[48..52].copy_from_slice(&0u32.to_le_bytes()); // Root dir at sector 0
    let write_dir3 =
        |sec: &mut [u8], slot: usize, utf16_name: &[u8], obj_type: u8| {
            let base = slot * 128;
            sec[base..base + utf16_name.len()].copy_from_slice(utf16_name);
            let cb = (utf16_name.len() + 2) as u16;
            sec[base + 64..base + 66].copy_from_slice(&cb.to_le_bytes());
            sec[base + 66] = obj_type;
            sec[base + 67] = 1;
        };
    // Sector 0 (512..1024): Directory
    write_dir3(
        &mut real_cfb_v3[512..1024],
        0,
        b"R\0o\0o\0t\0 \0E\0n\0t\0r\0y\0",
        5,
    );
    write_dir3(
        &mut real_cfb_v3[512..1024],
        1,
        b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0",
        2,
    );
    write_dir3(
        &mut real_cfb_v3[512..1024],
        2,
        b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0",
        2,
    );
    write_dir3(
        &mut real_cfb_v3[512..1024],
        3,
        b"\x06\0D\0a\0t\0a\0S\0p\0a\0c\0e\0s\0",
        1,
    );
    // Sector 1 (1024..1536): Terminal FAT (48 chain pointers + 80 FREESECT = 62.5% 0xFF < 90%)
    for i in 0..128usize {
        let w: u32 = if i < 47 {
            (i as u32) + 2
        } else if i == 47 {
            0xFFFF_FFFE // ENDOFCHAIN
        } else {
            0xFFFF_FFFF // FREESECT
        };
        real_cfb_v3[1024 + i * 4..1024 + (i + 1) * 4]
            .copy_from_slice(&w.to_le_bytes());
    }
    // Sector 2 (1536..2048): Mini-FAT (32 chain pointers + 96 FREESECT = 75% 0xFF < 90%)
    for i in 0..128usize {
        let w: u32 = if i < 31 {
            (i as u32) + 1
        } else if i == 31 {
            0xFFFF_FFFE
        } else {
            0xFFFF_FFFF
        };
        real_cfb_v3[1536 + i * 4..1536 + (i + 1) * 4]
            .copy_from_slice(&w.to_le_bytes());
    }
    // Sector 3 (2048..2560): Office Agile XML EncryptionInfo
    let agile_xml = b"\x04\x00\x04\x00\x40\x00\x00\x00<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><encryption xmlns=\"http://schemas.microsoft.com/office/2006/encryption\"></encryption>";
    real_cfb_v3[2048..2048 + agile_xml.len()].copy_from_slice(agile_xml);
    // Sector 4 (2560..3072): `\x06DataSpaces` Mini-Stream sector with zero padding
    let ds_blob = b"\x08\x00\x00\x00\x01\x00\x00\x00S\0t\0r\0o\0n\0g\0E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0D\0a\0t\0a\0S\0p\0a\0c\0e\0\0\0D\0a\0t\0a\0S\0p\0a\0c\0e\0M\0a\0p\0";
    real_cfb_v3[2560..2560 + ds_blob.len()].copy_from_slice(ds_blob);
    // Remaining sectors (3072..81920): EncryptedPackage AES-CBC ciphertext
    real_cfb_v3[3072..]
        .copy_from_slice(&pseudo_ciphertext(81_920 - 3_072, 0x1604_0301));

    assert_eq!(
        check_payload_security_status(&buf_from(&real_cfb_v3), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Real MS Office CFB v3 encrypted document with <90% FREESECT FAT/Mini-FAT and DataSpaces sector must pass head check"
    );
    let mut cfb3_head = InspectionBuffer::new();
    let mut cfb3_sc = TailEntropyScanner::new();
    for ch in real_cfb_v3.chunks(4_096) {
        cfb3_head.push_chunk(ch);
        cfb3_sc.push_chunk(ch);
    }
    assert_eq!(
        super::check_streamed_payload_security_status(
            &cfb3_head, &cfb3_sc, 7.9
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Real MS Office CFB v3 encrypted document must pass streaming Track B Ole2StreamInspector"
    );
}

#[test]
fn test_pdf_outside_top_level_arrays_slash_name_dicts_and_nul_separated_prose()
{
    // Track B PdfStreamInspector `Outside` tunnels:
    //    (a) Top-level `[ ... ]` array prose, (b) `<< /Slash /name /prose ... >>`, (c) NUL-separated `Outside` words -> REJECTED!
    let build_pdf_with_interior_outside = |outside_snippet: &[u8]| -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Length 280000 >>\nstream\n".to_vec();
        pdf.extend_from_slice(&pseudo_ciphertext(280_000, 0x1605_0101));
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(outside_snippet);
        pdf.extend_from_slice(b"\n6 0 obj\n<< /Length 70000 >>\nstream\n");
        pdf.extend_from_slice(&pseudo_ciphertext(70_000, 0x1605_0102));
        pdf.extend_from_slice(b"\nendstream\nendobj\n7 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 /O <");
        for &b in &pseudo_ciphertext(48, 0x1605_0103) {
            pdf.extend_from_slice(format!("{:02X}", b).as_bytes());
        }
        pdf.extend_from_slice(b"> /U <");
        for &b in &pseudo_ciphertext(48, 0x1605_0104) {
            pdf.extend_from_slice(format!("{:02X}", b).as_bytes());
        }
        pdf.extend_from_slice(
            b"> >>\nendobj\nxref\n0 8\n0000000000 65535 f \ntrailer\n<< /Size 8 /Root 1 0 R /Encrypt 7 0 R >>\nstartxref\n350500\n%%EOF\n",
        );
        pdf
    };

    let array_prose = b"5 0 obj\n[ The quick brown fox jumps over the lazy dog inside an unencrypted PDF top level array object ]\nendobj";
    let mut slash_prose = b"5 0 obj\n<< ".to_vec();
    for i in 0..105usize {
        slash_prose
            .extend_from_slice(format!("/Word{:03} {} ", i, i).as_bytes());
    }
    slash_prose.extend_from_slice(b">>\nendobj");
    let nul_prose =
        b"5 0 obj\nAlphaWord\0BravoWord\0CharlieWord\0DeltaWord\0EchoWord\nendobj";

    for (lbl, snippet) in [
        ("top-level-array-prose", array_prose.as_slice()),
        ("slash-name-dict-stuffing", slash_prose.as_slice()),
        ("nul-separated-outside-words", nul_prose.as_slice()),
    ] {
        let pdf = build_pdf_with_interior_outside(snippet);
        let mut h = InspectionBuffer::new();
        h.push_chunk(&pdf[..HEAD_INSPECTION_BYTES]);
        let mut sc = TailEntropyScanner::new();
        for ch in pdf.chunks(8_192) {
            sc.push_chunk(ch);
        }
        assert!(
            sc.streaming_violation().is_some(),
            "PDF Outside contraband ({lbl}) must trigger PdfStreamInspector violation"
        );
        let (st, tail_ok) =
            super::check_streamed_payload_security_status(&h, &sc, 7.9);
        assert!(
            !(st == PayloadSecurityStatus::EncryptedBlob && tail_ok),
            "PDF Outside contraband ({lbl}) must NOT pass check_streamed_payload_security_status"
        );
    }
}

#[test]
fn test_rar4_unencrypted_file_header_and_sub64k_skipped_header_magic_rejection()
{
    // 1. Track B `RarStreamInspector` `<= 4,096 B` unencrypted file-header contraband tunnel -> REJECTED!
    let build_rar4_with_second_hdr_extra = |extra: &[u8]| -> Vec<u8> {
        let mut rar = b"Rar!\x1A\x07\x00".to_vec();
        // Main archive header (0x73, size 13, no header crypt)
        rar.extend_from_slice(&[0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00]);
        rar.extend_from_slice(&[0u8; 6]);
        // Entry 1: clean encrypted file header (0x74, flags = 0x8004, size = 40, pack_size = 280_000)
        let pack1: u32 = 280_000;
        let mut fh1 = vec![0x00, 0x00, 0x74, 0x04, 0x80, 40, 0x00];
        fh1.extend_from_slice(&pack1.to_le_bytes()); // PACK_SIZE
        fh1.extend_from_slice(&pack1.to_le_bytes()); // UNP_SIZE
        fh1.push(0x03); // HOST_OS
        fh1.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // FILE_CRC
        fh1.extend_from_slice(&0x5A21_0000u32.to_le_bytes()); // FTIME
        fh1.push(29); // UNP_VER
        fh1.push(0x30); // METHOD
        fh1.extend_from_slice(&4u16.to_le_bytes()); // NAME_SIZE
        fh1.extend_from_slice(&0x20u32.to_le_bytes()); // ATTR
        fh1.extend_from_slice(b"a.db");
        fh1.resize(40, 0xA5);
        rar.extend_from_slice(&fh1);
        rar.extend_from_slice(&pseudo_ciphertext(pack1 as usize, 0x1605_0201));

        // Entry 2 past 256 KiB: encrypted file header with `extra` stuffed inside `head_size <= 4,096`
        let pack2: u32 = 32_768;
        let hsize2 = (36 + extra.len()) as u16;
        let mut fh2 = Vec::with_capacity(hsize2 as usize);
        fh2.extend_from_slice(&[0x00, 0x00, 0x74, 0x04, 0x80]);
        fh2.extend_from_slice(&hsize2.to_le_bytes());
        fh2.extend_from_slice(&pack2.to_le_bytes());
        fh2.extend_from_slice(&pack2.to_le_bytes());
        fh2.resize(36, 0x5A);
        fh2.extend_from_slice(extra);
        rar.extend_from_slice(&fh2);
        rar.extend_from_slice(&pseudo_ciphertext(pack2 as usize, 0x1605_0202));
        rar
    };

    let clean_rar4 = build_rar4_with_second_hdr_extra(b"b.db\x91\x42\x77\x13");
    let mut cr_h = InspectionBuffer::new();
    cr_h.push_chunk(&clean_rar4[..HEAD_INSPECTION_BYTES]);
    let mut cr_sc = TailEntropyScanner::new();
    cr_sc.push_chunk(&clean_rar4);
    assert_eq!(
        super::check_streamed_payload_security_status(&cr_h, &cr_sc, 7.9),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Genuine >256 KiB RAR4 archive with clean file headers must pass"
    );

    let mut png_in_rar_hdr =
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00\x1f\xf3\xffa"
            .to_vec();
    png_in_rar_hdr.extend_from_slice(&pseudo_ciphertext(256, 0x1605_0203));
    let bad_rar4_png = build_rar4_with_second_hdr_extra(&png_in_rar_hdr);
    let mut br_sc1 = TailEntropyScanner::new();
    br_sc1.push_chunk(&bad_rar4_png);
    assert!(
        br_sc1.streaming_violation().is_some(),
        "PNG smuggled inside RAR4 <= 4,096 B file header past 256 KiB must trip streaming_violation"
    );

    let prose_in_rar_hdr =
        b"Confidential plaintext paragraph smuggled inside a RAR4 file header! "
            .repeat(6);
    let bad_rar4_prose = build_rar4_with_second_hdr_extra(&prose_in_rar_hdr);
    let mut br_sc2 = TailEntropyScanner::new();
    br_sc2.push_chunk(&bad_rar4_prose);
    assert!(
        br_sc2.streaming_violation().is_some(),
        "Prose smuggled inside RAR4 <= 4,096 B file header past 256 KiB must trip streaming_violation"
    );

    // 3. Track A `< 64 KiB` (`768 <= len < 65,536`) interior magic inside `bytes[0..512]` & `Salted__` `bytes[8..512]` -> REJECTED!
    let valid_png_hdr =
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x20\x00\x00\x00\x20\x08\x06\x00\x00\x00szz\xf4";
    for use_salted in [false, true] {
        let mut sub64k = Vec::with_capacity(10_240);
        if use_salted {
            sub64k.extend_from_slice(b"Salted__");
            sub64k.extend_from_slice(&pseudo_ciphertext(16, 0x1605_0301));
        } else {
            sub64k.extend_from_slice(&pseudo_ciphertext(24, 0x1605_0302));
        }
        sub64k.extend_from_slice(valid_png_hdr);
        sub64k.resize(10_240, 0);
        let fill_off = 24 + valid_png_hdr.len();
        sub64k[fill_off..].copy_from_slice(&pseudo_ciphertext(
            10_240 - fill_off,
            0x1605_0303,
        ));

        let mut h = InspectionBuffer::new();
        h.push_chunk(&sub64k);
        let mut sc = TailEntropyScanner::new();
        sc.push_chunk(&sub64k);
        assert_eq!(
            super::check_streamed_payload_security_status(&h, &sc, 7.9).0,
            PayloadSecurityStatus::UnencryptedPlaintext("PNG Image"),
            "10 KiB payload (salted={use_salted}) with PNG inside bytes[8..512] must be rejected as PNG Image"
        );
    }

    let mut clean_salted_10k = b"Salted__".to_vec();
    clean_salted_10k.extend_from_slice(&pseudo_ciphertext(10_232, 0x1605_0304));
    assert_eq!(
        check_payload_security_status(&buf_from(&clean_salted_10k), 7.9),
        PayloadSecurityStatus::EncryptedBlob,
        "Genuine 10 KiB OpenSSL Salted__ ciphertext must pass"
    );
}

#[test]
fn test_multipart_ole2_unaligned_fat_continuation_and_legacy_summary_fallbacks()
{
    let valid_png_hdr =
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x20\x00\x00\x00\x20\x08\x06\x00\x00\x00szz\xf4";

    // 1. Multi-part Track B `Part1ContainerKind::Ole2` with `0xFFFF_FFFF`-padded FAT sector across unaligned cut -> ACCEPTED,
    //    while `Part 2` smuggling interior PNG -> REJECTED!
    let mut ole2_full = vec![0u8; 360_448]; // 704 * 512 B sectors
    ole2_full[0..8]
        .copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    ole2_full[26..28].copy_from_slice(&[0x03, 0x00]);
    ole2_full[30..32].copy_from_slice(&9u16.to_le_bytes());
    ole2_full[512..542]
        .copy_from_slice(b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0\0\0");
    ole2_full[512 + 64..512 + 66].copy_from_slice(&30u16.to_le_bytes());
    ole2_full[512 + 66] = 2;
    ole2_full[512 + 67] = 1;
    ole2_full[640..674].copy_from_slice(
        b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0\0\0",
    );
    ole2_full[640 + 64..640 + 66].copy_from_slice(&34u16.to_le_bytes());
    ole2_full[640 + 66] = 2;
    ole2_full[640 + 67] = 1;
    ole2_full[1024..]
        .copy_from_slice(&pseudo_ciphertext(360_448 - 1024, 0x1605_0401));
    // Place a valid `0xFFFF_FFFF`-padded FAT sector inside Part 2 (at sector 600 = offset 307_200)
    ole2_full[307_200..307_200 + 512].fill(0xFF);
    for s_idx in 0..20u32 {
        let off = 307_200 + (s_idx as usize) * 4;
        ole2_full[off..off + 4].copy_from_slice(&(s_idx + 100).to_le_bytes());
    }
    ole2_full[307_200 + 80..307_200 + 84]
        .copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());

    // Split at an intentionally unaligned offset (`270_017`)!
    let (ole_p1, ole_p2) = ole2_full.split_at(270_017);
    assert_eq!(
        super::classify_multipart_part1_kind(&ole_p1[..HEAD_INSPECTION_BYTES]),
        Some(super::Part1ContainerKind::Ole2),
        "Encrypted OLE2 Part 1 must classify as Part1ContainerKind::Ole2"
    );
    let mut ole_p1_ib = InspectionBuffer::new();
    ole_p1_ib.push_chunk(&ole_p1[..HEAD_INSPECTION_BYTES]);
    let mut ole_p1_sc = TailEntropyScanner::new();
    ole_p1_sc.push_chunk(ole_p1);
    assert_eq!(
        super::check_multipart_part_security_status(
            &ole_p1_ib,
            &ole_p1_sc,
            super::MultipartPartContext::UploadPart {
                part_number: 1,
                known_part1: None,
                prev_pdf_tail: None,
            },
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Encrypted OLE2 Part 1 (unaligned cut) must pass UploadPart"
    );

    let mut ole_p2_ib = InspectionBuffer::new();
    ole_p2_ib.push_chunk(ole_p2);
    let mut ole_p2_sc = TailEntropyScanner::new_multipart_continuation(Some(
        Some(super::Part1ContainerKind::Ole2),
    ));
    ole_p2_sc.push_chunk(ole_p2);
    assert_eq!(
        super::check_multipart_part_security_status(
            &ole_p2_ib,
            &ole_p2_sc,
            super::MultipartPartContext::UploadPart {
                part_number: 2,
                known_part1: Some(Some(super::Part1ContainerKind::Ole2)),
                prev_pdf_tail: None,
            },
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Encrypted OLE2 Part 2 with 0xFFFF_FFFF-padded FAT sector across unaligned cut must pass UploadPart"
    );

    let mut ole_p2_bad = ole_p2.to_vec();
    ole_p2_bad[10_000..10_000 + valid_png_hdr.len()]
        .copy_from_slice(valid_png_hdr);
    let mut ole_p2_bad_sc = TailEntropyScanner::new_multipart_continuation(
        Some(Some(super::Part1ContainerKind::Ole2)),
    );
    ole_p2_bad_sc.push_chunk(&ole_p2_bad);
    assert!(
        ole_p2_bad_sc.streaming_violation().is_some(),
        "OLE2 Part 2 smuggling interior PNG must trigger Ole2ContinuationInspector violation"
    );

    // 5. Pre-upgrade `#[serde(default)]` `MultipartPartInspectionSummary` backward compatibility:
    //    (a) `armor_part_summary: None` with legacy `armor_part1_prefix_ok: true` / `armor_cont_any_ok: true` -> `FallbackRequired` (not false 403!)
    //    (b) `4,096 B` pre-upgrade `leading_sample`/`trailing_sample` on `5 MiB` raw/PDF parts -> `FallbackRequired`!
    let legacy_armor_p1 = crate::db::MultipartPartInspectionSummary {
        total_bytes: 300_000,
        total_counts: vec![1_171u64; 256],
        armor_part1_prefix_ok: true,
        armor_part_summary: None,
        ..Default::default()
    };
    let legacy_armor_p2 = crate::db::MultipartPartInspectionSummary {
        total_bytes: 200_000,
        total_counts: vec![781u64; 256],
        armor_cont_any_ok: true,
        armor_part_summary: None,
        ..Default::default()
    };
    let legacy_armor_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u-leg-arm".into(),
            part_number: 1,
            size_bytes: 300_000,
            inspection_summary: Some(legacy_armor_p1),
            ..Default::default()
        },
        crate::db::MultipartPartRecord {
            upload_id: "u-leg-arm".into(),
            part_number: 2,
            size_bytes: 200_000,
            inspection_summary: Some(legacy_armor_p2),
            ..Default::default()
        },
    ];
    let armor_banner_head = buf_from(
        b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCg==\n",
    );
    assert!(
        matches!(
            verify_multipart_summaries_o1(
                &armor_banner_head,
                Some(super::Part1ContainerKind::AsciiArmor),
                &legacy_armor_rows,
                500_000,
                false,
                None,
            ),
            SummaryVerificationOutcome::FallbackRequired
        ),
        "Pre-upgrade AsciiArmor MultipartPartRecord (armor_part_summary: None, legacy flags true) must return FallbackRequired instead of false RejectedPart"
    );

    let legacy_4k_raw_sum = crate::db::MultipartPartInspectionSummary {
        total_bytes: 5_242_880,
        total_counts: vec![20_480u64; 256],
        leading_sample: pseudo_ciphertext(4_096, 0x1605_0501),
        trailing_sample: pseudo_ciphertext(4_096, 0x1605_0502),
        streamed_is_encrypted_blob: true,
        streamed_tail_ok: true,
        ..Default::default()
    };
    let legacy_raw_rows = vec![
        crate::db::MultipartPartRecord {
            upload_id: "u-leg-raw".into(),
            part_number: 1,
            size_bytes: 5_242_880,
            inspection_summary: Some(legacy_4k_raw_sum.clone()),
            ..Default::default()
        },
        crate::db::MultipartPartRecord {
            upload_id: "u-leg-raw".into(),
            part_number: 2,
            size_bytes: 5_242_880,
            inspection_summary: Some(legacy_4k_raw_sum),
            ..Default::default()
        },
    ];
    let raw_head_ib =
        buf_from(&pseudo_ciphertext(HEAD_INSPECTION_BYTES, 0x1605_0503));
    assert!(
        matches!(
            verify_multipart_summaries_o1(
                &raw_head_ib,
                None,
                &legacy_raw_rows,
                10_485_760,
                false,
                None,
            ),
            SummaryVerificationOutcome::FallbackRequired
        ),
        "Pre-upgrade 4 KiB-sample MultipartPartRecord on >4 KiB parts must return FallbackRequired for full 64 KiB disk inspection"
    );
}

#[test]
fn test_pdf_xref_stream_odf_manifest_and_multipart_archive_footer_splits() {
    // 1. PDF `/Type /XRef` 16 KiB contraband tunnels:
    //    (a) BOM-less UTF-16LE prose, [0x00; 256], [0xFF; 256], and 4-byte-prefixed WebP inside `/Type /XRef` -> REJECTED!
    //    (b) Unclosed `> 16,384 B` `/Type /XRef` stream trips `streaming_violation()` immediately mid-stream!
    let build_pdf_with_xref_body = |xref_body: &[u8]| -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n3 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n4 0 obj\n<< /Length 70000 >>\nstream\n".to_vec();
        pdf.extend_from_slice(&pseudo_ciphertext(70_000, 0x1606_0101));
        pdf.extend_from_slice(
            format!(
                "\nendstream\nendobj\n5 0 obj\n<< /Type /XRef /Size 6 /Root 1 0 R /Encrypt 3 0 R /W [ 1 2 1 ] /Length {} >>\nstream\n",
                xref_body.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(xref_body);
        pdf.extend_from_slice(
            b"\nendstream\nendobj\nstartxref\n70150\n%%EOF\n",
        );
        pdf
    };

    let mut utf16_xref = Vec::new();
    for &b in
        b"BOM-less UTF-16LE English prose smuggled inside PDF Type XRef stream!"
    {
        utf16_xref.push(b);
        utf16_xref.push(0);
    }
    let zero_xref = vec![0x00u8; 256];
    let ff_xref = vec![0xFFu8; 256];
    let mut shifted_webp_xref = vec![0x81, 0x00, 0x12, 0x34];
    shifted_webp_xref
        .extend_from_slice(b"RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00");
    shifted_webp_xref.extend_from_slice(&pseudo_ciphertext(48, 0x1606_0102));

    for (lbl, body) in [
        ("utf16le", utf16_xref),
        ("zeros-256", zero_xref),
        ("ff-256", ff_xref),
        ("shifted-webp", shifted_webp_xref),
    ] {
        let pdf = build_pdf_with_xref_body(&body);
        assert_ne!(
            check_payload_security_status(&buf_from(&pdf), 7.9),
            PayloadSecurityStatus::EncryptedBlob,
            "Sub-256 KiB PDF /Type /XRef contraband ({lbl}) must fail head check"
        );
        let mut sc = TailEntropyScanner::new();
        sc.push_chunk(&pdf);
        assert!(
            sc.streaming_violation().is_some(),
            "PDF /Type /XRef contraband ({lbl}) must trip PdfStreamInspector streaming_violation"
        );
    }

    let mut unclosed_xref =
        b"%PDF-1.7\n1 0 obj\n<< /Type /XRef /Length 104857600 >>\nstream\n"
            .to_vec();
    unclosed_xref.extend_from_slice(&pseudo_ciphertext(20_000, 0x1606_0103));
    let mut unclosed_sc = TailEntropyScanner::new();
    unclosed_sc.push_chunk(&unclosed_xref);
    assert!(
        unclosed_sc.streaming_violation().is_some(),
        "Unclosed /Type /XRef stream exceeding 16,384 B must trip streaming_violation immediately before holdback flush"
    );

    // 2. ODF/EPUB `ZipStreamInspector`:
    //    (a) `mimetype = application/epub+zip` + `270 KiB` encrypted `pad.bin` + `META-INF/manifest.xml` WITHOUT `<encryption-data>` -> REJECTED!
    //    (b) `META-INF/manifest.xml` WITH `<manifest:encryption-data/>` + `<!-- 300 B prose comment -->` -> REJECTED!
    //    (c) Genuine `> 256 KiB` encrypted ODF ZIP WITH verified `<manifest:encryption-data/>` + bounded `<= 2 KiB` `META-INF/container.xml` -> ACCEPTED!
    let build_large_odf_zip =
        |manifest_xml: &[u8], container_xml: Option<&[u8]>| -> Vec<u8> {
            let mut z = Vec::new();
            let mut entries: Vec<(&[u8], u16, &[u8])> = Vec::new();
            let mime = b"application/epub+zip".as_slice();
            let pad = pseudo_ciphertext(270_000, 0x1606_0201);
            entries.push((b"mimetype", 0, mime));
            entries.push((b"pad.bin", 0x0001, &pad));
            if let Some(cxml) = container_xml {
                entries.push((b"META-INF/container.xml", 0, cxml));
            }
            entries.push((b"META-INF/manifest.xml", 0, manifest_xml));

            for &(name, flags, body) in &entries {
                z.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04, 20, 0]);
                z.extend_from_slice(&flags.to_le_bytes());
                z.extend_from_slice(&0u16.to_le_bytes());
                z.extend_from_slice(&[0u8; 8]);
                z.extend_from_slice(&(body.len() as u32).to_le_bytes());
                z.extend_from_slice(&(body.len() as u32).to_le_bytes());
                z.extend_from_slice(&(name.len() as u16).to_le_bytes());
                z.extend_from_slice(&0u16.to_le_bytes());
                z.extend_from_slice(name);
                z.extend_from_slice(body);
            }
            let cd_off = z.len() as u32;
            for &(name, flags, body) in &entries {
                z.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02, 20, 0, 20, 0]);
                z.extend_from_slice(&flags.to_le_bytes());
                z.extend_from_slice(&0u16.to_le_bytes());
                z.extend_from_slice(&[0u8; 8]);
                z.extend_from_slice(&(body.len() as u32).to_le_bytes());
                z.extend_from_slice(&(body.len() as u32).to_le_bytes());
                z.extend_from_slice(&(name.len() as u16).to_le_bytes());
                z.extend_from_slice(&0u16.to_le_bytes());
                z.extend_from_slice(&0u16.to_le_bytes());
                z.extend_from_slice(&[0u8; 12]);
                z.extend_from_slice(name);
            }
            let cd_sz = (z.len() as u32) - cd_off;
            let cnt = entries.len() as u16;
            z.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0]);
            z.extend_from_slice(&cnt.to_le_bytes());
            z.extend_from_slice(&cnt.to_le_bytes());
            z.extend_from_slice(&cd_sz.to_le_bytes());
            z.extend_from_slice(&cd_off.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z
        };

    let unenc_manifest_zip = build_large_odf_zip(
        b"<?xml version=\"1.0\"?><manifest:manifest><manifest:file-entry/></manifest:manifest>",
        Some(b"<?xml version=\"1.0\"?><container><rootfiles><rootfile full-path=\"OEBPS/content.opf\"/></rootfiles></container>"),
    );
    let mut um_h = InspectionBuffer::new();
    um_h.push_chunk(&unenc_manifest_zip[..HEAD_INSPECTION_BYTES]);
    let mut um_sc = TailEntropyScanner::new();
    um_sc.push_chunk(&unenc_manifest_zip);
    let (um_st, um_tail_ok) =
        super::check_streamed_payload_security_status(&um_h, &um_sc, 7.9);
    assert!(
        !(um_st == PayloadSecurityStatus::EncryptedBlob && um_tail_ok),
        "ODF/EPUB ZIP with META-INF/manifest.xml lacking encryption-data declaration must be rejected"
    );

    let mut comment_stuffed_manifest =
        b"<?xml version=\"1.0\"?><manifest:manifest><!-- ".to_vec();
    comment_stuffed_manifest.extend_from_slice(
        &b"Smuggled English prose inside XML comment! ".repeat(6),
    );
    comment_stuffed_manifest.extend_from_slice(
        b" --><manifest:encryption-data/></manifest:manifest>",
    );
    let comment_zip = build_large_odf_zip(&comment_stuffed_manifest, None);
    let mut cm_sc = TailEntropyScanner::new();
    cm_sc.push_chunk(&comment_zip);
    assert!(
        cm_sc.streaming_violation().is_some(),
        "XML comment prose stuffing inside META-INF/manifest.xml must trip ZipStreamInspector violation"
    );

    let valid_odf_zip = build_large_odf_zip(
        b"<?xml version=\"1.0\"?><manifest:manifest><manifest:encryption-data/></manifest:manifest>",
        Some(b"<?xml version=\"1.0\"?><container><rootfiles><rootfile full-path=\"OEBPS/content.opf\"/></rootfiles></container>"),
    );
    let mut vo_h = InspectionBuffer::new();
    vo_h.push_chunk(&valid_odf_zip[..HEAD_INSPECTION_BYTES]);
    let mut vo_sc = TailEntropyScanner::new();
    vo_sc.push_chunk(&valid_odf_zip);
    assert_eq!(
        super::check_streamed_payload_security_status(&vo_h, &vo_sc, 7.9),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Genuine >256 KiB encrypted ODF/EPUB ZIP with verified encryption-data manifest and bounded container.xml must pass"
    );

    // 3. Multipart `Part1ContainerKind::EncryptedArchive` continuation starting directly at `PK\x05\x06` EOCD -> ACCEPTED!
    let eocd_only_p2: [u8; 22] = [
        0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0, 56, 0, 0, 0, 0x40,
        0x00, 0x05, 0x00, 0, 0,
    ];
    let mut eocd_ib = InspectionBuffer::new();
    eocd_ib.push_chunk(&eocd_only_p2);
    let mut eocd_sc = TailEntropyScanner::new_multipart_continuation(Some(
        Some(super::Part1ContainerKind::EncryptedArchive),
    ));
    eocd_sc.push_chunk(&eocd_only_p2);
    assert_eq!(
        super::check_multipart_part_security_status(
            &eocd_ib,
            &eocd_sc,
            super::MultipartPartContext::UploadPart {
                part_number: 2,
                known_part1: Some(Some(
                    super::Part1ContainerKind::EncryptedArchive
                )),
                prev_pdf_tail: None,
            },
            7.9,
        ),
        (PayloadSecurityStatus::EncryptedBlob, true),
        "Final Part 2 of EncryptedArchive starting directly with PK\\x05\\x06 EOCD must pass UploadPart"
    );
}
