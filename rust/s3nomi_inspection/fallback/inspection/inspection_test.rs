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
    is_valid_gzip_header, is_valid_id3_header, is_valid_jpeg_header,
    is_valid_marc21, is_valid_quicktime_header, is_valid_swf_header,
    starts_with_explicit_php_signature, static_mime_str,
};
use super::{
    HEAD_INSPECTION_BYTES, InspectionBuffer, PayloadSecurityStatus,
    TailEntropyScanner, calculate_content_entropy, calculate_entropy_slice,
    check_payload_security_status, detect_unencrypted_format,
    extract_encrypted_container_payload,
};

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
    assert!(is_valid_gzip_header(&[
        0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03
    ]));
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
    let mut gzip_blob = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03];
    gzip_blob.extend_from_slice(&pseudo_ciphertext(300_000, 91201));
    let mut zstd_blob = vec![0x28, 0xB5, 0x2F, 0xFD];
    zstd_blob.extend_from_slice(&pseudo_ciphertext(300_000, 91202));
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
    let t0 = std::time::Instant::now();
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
        t0.elapsed() < std::time::Duration::from_millis(250),
        "[P1] 320 KiB `xref` flood must complete in O(N) (< 250ms), took {:?}",
        t0.elapsed()
    );

    let mut put_xref_flood =
        b"%PDF-1.7\n1 0 obj << /Length 262100 >>\nstream\n".to_vec();
    put_xref_flood.extend_from_slice(&pseudo_ciphertext(262_100, 91450));
    put_xref_flood.extend_from_slice(&b"xref\n".repeat(13_100));
    put_xref_flood.extend_from_slice(b"bad!\n%%EOF\n");
    let t1 = std::time::Instant::now();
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
        t1.elapsed() < std::time::Duration::from_millis(250),
        "[P1] 330 KiB PutObject `xref` flood must complete in O(N) (< 250ms), took {:?}",
        t1.elapsed()
    );
}
