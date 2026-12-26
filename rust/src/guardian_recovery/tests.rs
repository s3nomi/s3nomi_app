use super::*;
use crate::errors::S3nomiErrorCode;
use crate::s3_client::ManifestEntry;
use crate::share_links::encode_base64url_nopad;
use crate::transfer_engine::{export_manifest_entries_to_bytes, ManifestArchiveFormat};
use zeroize::Zeroizing;

fn sample_claim(pm: GuardianPathMode) -> GuardianClaimPayloadV1 {
    GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "Grandparent-Tenant_01".to_string(),
        bucket: "sn-k7m4r2wt8x3p9q1z".to_string(),
        access_key: "AKIA_TEST_GUARDIAN_KEY".to_string(),
        secret_key: "sk_test_super_secret_guardian_access_key_value".to_string(),
        vault_key: [0x42u8; 32],
        keyless_vault_key: None,
        path_mode: pm,
    }
}

/// Full ISO/IEC 18004 QR Matrix structural verifier + Reed-Solomon syndrome checker +
/// Alphanumeric decoder used exclusively in tests to prove every bit of `encode_qr_alphanumeric_m`
/// matches real-world QR scanners (`40.1`).
fn verify_and_decode_qr_matrix_for_test(qr: &QrCodeMatrix) -> String {
    let size = qr.size;
    assert_eq!(size, 17 + 4 * (qr.version as usize));
    assert_eq!(qr.modules.len(), size * size);

    // 1. Verify all 3 7x7 finder patterns + 1-module light separators.
    for &(top, left) in &[(0usize, 0usize), (0, size - 7), (size - 7, 0)] {
        for dr in -1isize..=7 {
            for dc in -1isize..=7 {
                let rr = top as isize + dr;
                let cc = left as isize + dc;
                if rr < 0 || cc < 0 || rr >= size as isize || cc >= size as isize {
                    continue;
                }
                let expected = if dr == -1 || dr == 7 || dc == -1 || dc == 7 {
                    false
                } else {
                    dr == 0
                        || dr == 6
                        || dc == 0
                        || dc == 6
                        || ((2..=4).contains(&dr) && (2..=4).contains(&dc))
                };
                assert_eq!(
                    qr.get(rr as usize, cc as usize),
                    expected,
                    "Finder mismatch at ({rr}, {cc}) for v{}",
                    qr.version
                );
            }
        }
    }

    // 2. Verify dark module `(size - 8, 8)` and timing patterns.
    assert!(qr.get(size - 8, 8), "Mandatory dark module missing");
    for i in 8..(size - 8) {
        let dark = i % 2 == 0;
        assert_eq!(qr.get(6, i), dark, "Horizontal timing mismatch at {i}");
        assert_eq!(qr.get(i, 6), dark, "Vertical timing mismatch at {i}");
    }

    // 3. Read & verify Format Information copies (`15` bits, BCH(15, 5) ^ 0x5412).
    let mut fmt1 = 0u32;
    for c in 0..=5 {
        fmt1 = (fmt1 << 1) | u32::from(qr.get(8, c));
    }
    fmt1 = (fmt1 << 1) | u32::from(qr.get(8, 7));
    fmt1 = (fmt1 << 1) | u32::from(qr.get(8, 8));
    fmt1 = (fmt1 << 1) | u32::from(qr.get(7, 8));
    for r in (0..=5).rev() {
        fmt1 = (fmt1 << 1) | u32::from(qr.get(r, 8));
    }

    let mut fmt2 = 0u32;
    for k in 0..7 {
        fmt2 = (fmt2 << 1) | u32::from(qr.get(size - 1 - k, 8));
    }
    for k in 0..8 {
        fmt2 = (fmt2 << 1) | u32::from(qr.get(8, size - 8 + k));
    }
    assert_eq!(fmt1, fmt2, "Format info copy 1 vs copy 2 mismatch");
    let raw_fmt = fmt1 ^ 0x5412;
    assert_eq!((raw_fmt >> 13) & 0b11, 0b00, "ECC level must be M (00)");
    let decoded_mask = ((raw_fmt >> 10) & 0b111) as u8;
    assert_eq!(decoded_mask, qr.mask_id);

    // Verify BCH(15, 5) syndrome == 0.
    let mut rem_fmt = raw_fmt;
    for shift in (0..=4).rev() {
        if (rem_fmt & (1 << (shift + 10))) != 0 {
            rem_fmt ^= 0x537 << shift;
        }
    }
    assert_eq!(rem_fmt, 0, "Format BCH(15,5) check failed");

    // 4. Verify Version Information copies for v >= 7.
    if qr.version >= 7 {
        let mut ver1 = 0u32;
        let mut ver2 = 0u32;
        for k in (0..18usize).rev() {
            let a = k / 3;
            let b = k % 3;
            ver1 = (ver1 << 1) | u32::from(qr.get(a, size - 11 + b));
            ver2 = (ver2 << 1) | u32::from(qr.get(size - 11 + b, a));
        }
        assert_eq!(ver1, ver2, "Version info copy 1 vs copy 2 mismatch");
        assert_eq!((ver1 >> 12) as u8, qr.version);
        let mut rem_ver = ver1;
        for shift in (0..=5).rev() {
            if (rem_ver & (1 << (shift + 12))) != 0 {
                rem_ver ^= 0x1F25 << shift;
            }
        }
        assert_eq!(rem_ver, 0, "Version BCH(18,6) check failed");
    }

    // 5. Reconstruct function-module mask for the version and unmask data + ECC bits.
    let spec = &QR_ECC_M_SPECS[(qr.version - 1) as usize];
    let mut is_func = vec![false; size * size];
    for &(top, left) in &[(0usize, 0usize), (0, size - 7), (size - 7, 0)] {
        for dr in -1isize..=7 {
            for dc in -1isize..=7 {
                let rr = top as isize + dr;
                let cc = left as isize + dc;
                if rr >= 0 && cc >= 0 && rr < size as isize && cc < size as isize {
                    is_func[(rr as usize) * size + (cc as usize)] = true;
                }
            }
        }
    }
    for i in 8..(size - 8) {
        is_func[6 * size + i] = true;
        is_func[i * size + 6] = true;
    }
    for &ar in spec.alignment_centers {
        for &ac in spec.alignment_centers {
            if !((ar <= 8 && ac <= 8) || (ar <= 8 && ac >= size - 9) || (ar >= size - 9 && ac <= 8))
            {
                for dr in -2isize..=2 {
                    for dc in -2isize..=2 {
                        let r = (ar as isize + dr) as usize;
                        let c = (ac as isize + dc) as usize;
                        assert_eq!(
                            qr.get(r, c),
                            dr.abs().max(dc.abs()) == 0 || dr.abs().max(dc.abs()) == 2
                        );
                        is_func[r * size + c] = true;
                    }
                }
            }
        }
    }
    for i in 0..=8 {
        if i != 6 {
            is_func[8 * size + i] = true;
            is_func[i * size + 8] = true;
        }
    }
    for i in (size - 8)..size {
        is_func[8 * size + i] = true;
        is_func[i * size + 8] = true;
    }
    if qr.version >= 7 {
        for r in 0..6 {
            for c in (size - 11)..(size - 8) {
                is_func[r * size + c] = true;
                is_func[c * size + r] = true;
            }
        }
    }

    let mut raw_bits = Vec::new();
    let mut col_is_right = size as isize - 1;
    let mut going_up = true;
    while col_is_right > 0 {
        if col_is_right == 6 {
            col_is_right -= 1;
        }
        for step in 0..size {
            let row = if going_up { size - 1 - step } else { step };
            for dc in 0..=1usize {
                let col = (col_is_right - dc as isize) as usize;
                if !is_func[row * size + col] {
                    let mask = match decoded_mask {
                        0 => (row + col).is_multiple_of(2),
                        1 => row.is_multiple_of(2),
                        2 => col.is_multiple_of(3),
                        3 => (row + col).is_multiple_of(3),
                        4 => ((row / 2) + (col / 3)).is_multiple_of(2),
                        5 => ((row * col) % 2 + (row * col) % 3) == 0,
                        6 => ((row * col) % 2 + (row * col) % 3).is_multiple_of(2),
                        7 => ((row + col) % 2 + (row * col) % 3).is_multiple_of(2),
                        _ => unreachable!(),
                    };
                    raw_bits.push(qr.get(row, col) ^ mask);
                }
            }
        }
        col_is_right -= 2;
        going_up = !going_up;
    }

    assert!(raw_bits.len() >= spec.total_codewords * 8);
    let mut interleaved = Vec::with_capacity(spec.total_codewords);
    for cw_idx in 0..spec.total_codewords {
        let mut b = 0u8;
        for bit in 0..8 {
            b = (b << 1) | u8::from(raw_bits[cw_idx * 8 + bit]);
        }
        interleaved.push(b);
    }

    // 6. De-interleave blocks & verify Reed-Solomon syndromes == 0 on EVERY block!
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut block_data: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);
    for b in 0..total_blocks {
        let cap = if b < spec.g1_blocks {
            spec.g1_data_cw
        } else {
            spec.g2_data_cw
        };
        block_data.push(Vec::with_capacity(cap));
    }

    let max_d = spec.g1_data_cw.max(spec.g2_data_cw);
    let mut idx = 0usize;
    for col in 0..max_d {
        for (b, blk_vec) in block_data.iter_mut().enumerate().take(total_blocks) {
            let cap = if b < spec.g1_blocks {
                spec.g1_data_cw
            } else {
                spec.g2_data_cw
            };
            if col < cap {
                blk_vec.push(interleaved[idx]);
                idx += 1;
            }
        }
    }

    let mut block_ecc: Vec<Vec<u8>> = vec![Vec::with_capacity(spec.ecc_per_block); total_blocks];
    for _col in 0..spec.ecc_per_block {
        for ecc in &mut block_ecc {
            ecc.push(interleaved[idx]);
            idx += 1;
        }
    }
    assert_eq!(idx, spec.total_codewords);

    // Check Reed-Solomon evaluation at alpha^0 .. alpha^(ecc_per_block - 1) == 0.
    for (b_idx, (data, ecc)) in block_data.iter().zip(block_ecc.iter()).enumerate() {
        let mut alpha_k = 1u8;
        for root_idx in 0..spec.ecc_per_block {
            let mut eval = 0u8;
            for &c in data.iter().chain(ecc.iter()) {
                eval = qr_gf256_mul_0x11d(eval, alpha_k) ^ c;
            }
            assert_eq!(
                eval, 0,
                "RS syndrome non-zero on v{} block {b_idx} root {root_idx}",
                qr.version
            );
            alpha_k = qr_gf256_mul_0x11d(alpha_k, 2);
        }
    }

    // 7. Decode Alphanumeric mode bitstream back into string!
    let mut data_bits = Vec::new();
    for blk in &block_data {
        for &byte in blk {
            for shift in (0..8).rev() {
                data_bits.push(((byte >> shift) & 1) as u32);
            }
        }
    }
    let read_bits = |pos: &mut usize, count: usize| -> u32 {
        let mut v = 0u32;
        for _ in 0..count {
            v = (v << 1) | data_bits[*pos];
            *pos += 1;
        }
        v
    };

    let mut cursor = 0usize;
    let mode = read_bits(&mut cursor, 4);
    assert_eq!(mode, 0b0010, "Expected Alphanumeric mode 0010");
    let count_bits = if qr.version <= 9 { 9 } else { 11 };
    let char_count = read_bits(&mut cursor, count_bits) as usize;

    let mut decoded = String::with_capacity(char_count);
    let mut remaining = char_count;
    while remaining >= 2 {
        let pair = read_bits(&mut cursor, 11) as usize;
        decoded.push(QR_ALPHANUMERIC_ALPHABET[pair / 45] as char);
        decoded.push(QR_ALPHANUMERIC_ALPHABET[pair % 45] as char);
        remaining -= 2;
    }
    if remaining == 1 {
        let single = read_bits(&mut cursor, 6) as usize;
        decoded.push(QR_ALPHANUMERIC_ALPHABET[single] as char);
    }
    decoded
}

#[test]
fn test_gf256_aes_vector_and_exhaustive_multiplicative_inverses() {
    assert_eq!(gf256_mul(0x57, 0x83), 0xC1);
    assert_eq!(gf256_mul(0x83, 0x57), 0xC1);
    assert_eq!(gf256_inv(0), 0);
    for a in 1u8..=255 {
        let inv = gf256_inv(a);
        assert_eq!(gf256_mul(a, inv), 1, "Failed inverse for {a:#04x}");
        assert_eq!(gf256_mul(inv, a), 1);
    }
}

#[test]
fn test_shamir_validation_rejects_invalid_quorums_zeros_duplicates_and_short_sets() {
    let secret = [0xABu8; 32];
    for &(t, n) in &[(0, 3), (1, 3), (3, 2), (2, 6), (6, 6)] {
        let err = split_secret_32(&secret, t, n).expect_err("invalid quorum must fail");
        assert_eq!(err.code, S3nomiErrorCode::GuardianShareCorrupt);
    }

    let empty_err = interpolate_at_zero_32(&[]).expect_err("empty shares must fail");
    assert_eq!(empty_err.code, S3nomiErrorCode::GuardianInsufficientShares);

    let one_err = interpolate_at_zero_32(&[(1, [0x11; 32])]).expect_err("single share must fail");
    assert_eq!(one_err.code, S3nomiErrorCode::GuardianInsufficientShares);

    let too_many = vec![
        (1, [0; 32]),
        (2, [0; 32]),
        (3, [0; 32]),
        (4, [0; 32]),
        (5, [0; 32]),
        (6, [0; 32]),
    ];
    let too_many_err = interpolate_at_zero_32(&too_many).expect_err(">5 shares must fail");
    assert_eq!(too_many_err.code, S3nomiErrorCode::GuardianShareCorrupt);

    let zero_x_err =
        interpolate_at_zero_32(&[(0, [1; 32]), (1, [2; 32])]).expect_err("x=0 must fail");
    assert_eq!(zero_x_err.code, S3nomiErrorCode::GuardianShareCorrupt);

    let dup_x_err =
        interpolate_at_zero_32(&[(2, [1; 32]), (2, [9; 32])]).expect_err("duplicate x must fail");
    assert_eq!(dup_x_err.code, S3nomiErrorCode::GuardianDuplicateShare);
}

#[test]
fn test_guardian_claim_json_canonical_validation_and_redacted_debug() {
    let claim = sample_claim(GuardianPathMode::Siv);
    let json_bytes = claim
        .to_canonical_claim_json()
        .expect("canonical claim JSON");
    let json_str = std::str::from_utf8(&json_bytes).expect("utf8");
    assert!(json_str.starts_with(r#"{"v":1,"m":"guardian_claim","ep":"#));
    assert!(json_str.contains(r#""mk":"#));
    assert!(!json_str.contains(r#""vk":"#));
    assert!(json_str.contains(r#""pm":"siv""#));

    let vk_b64 = encode_base64url_nopad(&claim.vault_key).expect("b64");
    assert_eq!(vk_b64.len(), 43);
    assert!(json_str.contains(vk_b64.as_str()));

    let roundtrip =
        GuardianClaimPayloadV1::from_guardian_claim_json_strict(&json_bytes).expect("roundtrip");
    assert_eq!(roundtrip, claim);

    // Pre-44.1 legacy `{"v":1,"m":"claim",...,"vk":...}` inside an S3G\x01 frame still decodes via
    // `from_canonical_claim_json`, while standalone strict Guardian import rejects it.
    let legacy_claim_json = format!(
        r#"{{"v":1,"m":"claim","ep":"{}","tid":"{}","bkt":"{}","ak":"{}","sk":"{}","vk":"{}","pm":"siv"}}"#,
        claim.endpoint,
        claim.tenant,
        claim.bucket,
        claim.access_key,
        claim.secret_key,
        vk_b64.as_str()
    );
    assert_eq!(
        GuardianClaimPayloadV1::from_canonical_claim_json(legacy_claim_json.as_bytes())
            .expect("legacy container claim"),
        claim
    );
    assert_eq!(
        GuardianClaimPayloadV1::from_guardian_claim_json_strict(legacy_claim_json.as_bytes())
            .expect_err("strict guardian import must reject legacy m=claim kit")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    // Recovery Kit parser must reject Guardian claim JSON so it is never double-derived (44.1).
    let kit_err = crate::local_profile::ParsedRecoveryKitV1::from_canonical_json_bytes(&json_bytes)
        .expect_err("Recovery Kit parser must reject guardian_claim");
    assert!(
        kit_err.message.contains("post-KDF") && kit_err.message.contains("--guardian-claim"),
        "unexpected error: {}",
        kit_err.message
    );
    let kd_master_json = format!(
        r#"{{"v":1,"m":"claim","kd":"master","ep":"{}","tid":"{}","bkt":"{}","ak":"{}","sk":"{}","vk":"{}","pm":"siv"}}"#,
        claim.endpoint,
        claim.tenant,
        claim.bucket,
        claim.access_key,
        claim.secret_key,
        vk_b64.as_str()
    );
    assert!(
        crate::local_profile::ParsedRecoveryKitV1::from_canonical_json_bytes(
            kd_master_json.as_bytes()
        )
        .is_err(),
        "Recovery Kit parser must reject kd=master"
    );

    // Legacy 64-char hex `vk` and omitted `pm` must be rejected (45.3).
    let hex_vk = hex::encode(claim.vault_key);
    let legacy_vk_json = format!(
        r#"{{"v":1,"m":"claim","ep":"{}","tid":"{}","bkt":"{}","ak":"{}","sk":"{}","vk":"{}","pm":"siv"}}"#,
        claim.endpoint, claim.tenant, claim.bucket, claim.access_key, claim.secret_key, hex_vk
    );
    assert_eq!(
        GuardianClaimPayloadV1::from_canonical_claim_json(legacy_vk_json.as_bytes())
            .expect_err("64-char hex vk must be rejected")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );
    let missing_pm_json = format!(
        r#"{{"v":1,"m":"claim","ep":"{}","tid":"{}","bkt":"{}","ak":"{}","sk":"{}","vk":"{}"}}"#,
        claim.endpoint,
        claim.tenant,
        claim.bucket,
        claim.access_key,
        claim.secret_key,
        vk_b64.as_str()
    );
    assert_eq!(
        GuardianClaimPayloadV1::from_canonical_claim_json(missing_pm_json.as_bytes())
            .expect_err("omitted pm must be rejected")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    // Unknown JSON fields rejected (`deny_unknown_fields`).
    let extra_field = format!(
        r#"{{"v":1,"m":"claim","ep":"{}","tid":"{}","bkt":"{}","ak":"{}","sk":"{}","vk":"{}","extra":1}}"#,
        claim.endpoint,
        claim.tenant,
        claim.bucket,
        claim.access_key,
        claim.secret_key,
        vk_b64.as_str()
    );
    assert_eq!(
        GuardianClaimPayloadV1::from_canonical_claim_json(extra_field.as_bytes())
            .expect_err("unknown field must fail")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    // Insecure HTTP remote endpoint & SSRF metadata host rejected.
    let mut insecure = claim.clone();
    insecure.endpoint = "http://s3.example.com".to_string();
    assert_eq!(
        insecure.validate().expect_err("http remote").code,
        S3nomiErrorCode::InsecureEndpoint
    );

    let mut imds = claim.clone();
    imds.endpoint = "https://169.254.169.254".to_string();
    assert_eq!(
        imds.validate().expect_err("IMDS SSRF").code,
        S3nomiErrorCode::InvalidEndpoint
    );

    // Redacted Debug never prints secrets.
    let dbg = format!("{claim:?}");
    assert!(!dbg.contains(&claim.access_key));
    assert!(!dbg.contains(&claim.secret_key));
    assert!(!dbg.contains(&hex_vk));
    assert!(dbg.contains("***REDACTED***"));
}

#[test]
fn test_mint_combine_qr_svg_and_macro_free_frame_parser_roundtrip() {
    let claim = sample_claim(GuardianPathMode::Cleartext);
    let minted = mint_guardian_share_set(&claim, 2, 3).expect("mint 2-of-3");
    assert_eq!(minted.threshold, 2);
    assert_eq!(minted.total, 3);
    assert_eq!(minted.shares.len(), 3);
    assert!(minted.set_badge.starts_with('#'));
    assert_eq!(minted.set_badge.len(), 5);
    assert_eq!(minted.set_badge, set_badge_hex(&minted.set_id));

    // Debug redacts secrets across MintedGuardianSetV1 and GuardianShareCardV1.
    let minted_dbg = format!("{minted:?}");
    assert!(!minted_dbg.contains(&minted.shares[0].qr_uri));
    let card_dbg = format!("{:?}", minted.shares[0]);
    assert!(!card_dbg.contains(&minted.shares[0].qr_uri));
    assert!(!card_dbg.contains(&minted.shares[0].fragment_uri));

    for (idx, card) in minted.shares.iter().enumerate() {
        assert_eq!(card.share_index, (idx + 1) as u8);
        assert!(card.wire.starts_with(b"S3G\x01"));
        assert!((GUARDIAN_MIN_FRAME_BYTES..=GUARDIAN_MAX_FRAME_BYTES).contains(&card.wire.len()));

        // Macro-free slice parser matches card fields.
        let frame = parse_guardian_share_v1_frame(&card.wire).expect("parse frame");
        assert_eq!(frame.set_id, &minted.set_id);
        assert_eq!(frame.threshold, 2);
        assert_eq!(frame.total, 3);
        assert_eq!(frame.share_index, (idx + 1) as u8);

        // Emitted QR payload is strictly scheme-free uppercase RFC 4648 Base32 no-pad (A-Z2-7).
        assert!(card
            .qr_uri
            .bytes()
            .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7')));
        assert!(card
            .qr_uri
            .bytes()
            .all(|b| qr_alphanumeric_index(b).is_some()));
        assert!(!card.qr_uri.contains("://"));
        assert!(!card.qr_uri.contains('#'));
        assert!(!card.qr_uri.contains('='));

        // Decode raw binary, lowercase/uppercase opaque Base32, legacy URI, and fragment URI.
        assert_eq!(
            decode_guardian_share_input(&card.wire).expect("raw").wire,
            card.wire
        );
        assert_eq!(
            decode_guardian_share_input(format!("  {}  \n", card.qr_uri).as_bytes())
                .expect("opaque qr")
                .wire,
            card.wire
        );
        assert_eq!(
            decode_guardian_share_input(card.qr_uri.to_ascii_lowercase().as_bytes())
                .expect("lowercase opaque qr")
                .wire,
            card.wire
        );
        let legacy_qr_uri = format!(
            "{GUARDIAN_QR_URI_PREFIX}{}",
            encode_rfc4648_base32_upper_nopad(&card.wire)
        );
        assert_eq!(
            decode_guardian_share_input(legacy_qr_uri.as_bytes())
                .expect("legacy uppercase guardian uri")
                .wire,
            card.wire
        );
        assert_eq!(
            decode_guardian_share_input(legacy_qr_uri.to_ascii_lowercase().as_bytes())
                .expect("legacy lowercase guardian uri")
                .wire,
            card.wire
        );
        let upper_scheme_frag = format!(
            "{}{}",
            GUARDIAN_FRAGMENT_URI_PREFIX.to_ascii_uppercase(),
            &card.fragment_uri[GUARDIAN_FRAGMENT_URI_PREFIX.len()..]
        );
        assert_eq!(
            decode_guardian_share_input(upper_scheme_frag.as_bytes())
                .expect("uppercase fragment prefix")
                .wire,
            decode_guardian_share_input(card.fragment_uri.as_bytes())
                .expect("fragment uri")
                .wire
        );
    }

    // All 2-of-3 combinations + 3-of-3 reconstruct exact claim and K_rec.
    for pair in [[0usize, 1usize], [0, 2], [1, 2], [2, 0]] {
        let (rec_claim, rec_k) = combine_guardian_shares(&[
            minted.shares[pair[0]].clone(),
            minted.shares[pair[1]].clone(),
        ])
        .expect("2-of-3 combine");
        assert_eq!(rec_claim, claim);
        assert_eq!(*rec_k, minted.k_rec);
    }
    let (all_claim, all_k) = combine_guardian_shares(&minted.shares).expect("3-of-3 combine");
    assert_eq!(all_claim, claim);
    assert_eq!(*all_k, minted.k_rec);

    // Scanning Share #1 twice reports GuardianDuplicateShare (even in 3-of-5 where len(2) < T(3)).
    let dup_err = combine_guardian_shares(&[minted.shares[0].clone(), minted.shares[0].clone()])
        .expect_err("duplicate share must fail");
    assert_eq!(dup_err.code, S3nomiErrorCode::GuardianDuplicateShare);

    // Different set mismatch fails with GuardianSetMismatch.
    let other_set = mint_guardian_share_set(&claim, 2, 3).expect("other set");
    let mismatch_err =
        combine_guardian_shares(&[minted.shares[0].clone(), other_set.shares[1].clone()])
            .expect_err("different sets must fail");
    assert_eq!(mismatch_err.code, S3nomiErrorCode::GuardianSetMismatch);

    // 1 share fails with GuardianInsufficientShares.
    let insuff_err =
        combine_guardian_shares(&[minted.shares[0].clone()]).expect_err("1 share insufficient");
    assert_eq!(insuff_err.code, S3nomiErrorCode::GuardianInsufficientShares);

    // SVG Fridge Sheet checks: 21:1 contrast, exact title, >= 160x160mm, ZERO secrets leaked.
    let svg = render_guardian_fridge_sheet_svg(&minted.shares[0]).expect("render SVG");
    assert!(svg.contains(r#"width="180mm" height="240mm""#));
    assert!(svg.contains(r##"fill="#ffffff""##));
    assert!(svg.contains(r##"fill="#000000""##));
    assert!(svg.contains(r#"width="160.00" height="160.00""#));
    assert!(svg.contains(&format!(
        "Family Cloud Safety Card \u{2014} Set {} (Needs 1 Family Helper to Unlock)",
        minted.set_badge
    )));
    assert!(!svg.contains(&claim.endpoint));
    assert!(!svg.contains(&claim.tenant));
    assert!(!svg.contains(&claim.bucket));
    assert!(!svg.contains(&claim.access_key));
    assert!(!svg.contains(&claim.secret_key));
    assert!(!svg.contains(&hex::encode(claim.vault_key)));
    assert!(!svg.contains(
        encode_base64url_nopad(&claim.vault_key)
            .expect("b64")
            .as_str()
    ));
    assert!(!svg.contains(&minted.shares[0].qr_uri));
}

#[test]
fn test_qr_encoder_compact_size_and_full_matrix_rs_roundtrip_across_payload_sizes() {
    // 1. Compact unambiguous `"m":"guardian_claim"` share (`44.1`, +9 B vs legacy `"m":"claim"`)
    //    fits cleanly in QR Version <= 14 (<= 73x73 modules) at ECC Level M with exact RS roundtrip.
    let compact_claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "alice".to_string(),
        bucket: "sn-1234567890abcdef".to_string(),
        access_key: "ak_12345".to_string(),
        secret_key: "sk_1234567890abcdef".to_string(),
        vault_key: [0x77u8; 32],
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let compact_minted = mint_guardian_share_set(&compact_claim, 2, 3).expect("compact mint");
    assert!(
        compact_minted.shares[0].wire.len() <= 296,
        "Expected <= 296 B wire frame, got {}",
        compact_minted.shares[0].wire.len()
    );
    let compact_qr =
        encode_qr_alphanumeric_m(&compact_minted.shares[0].qr_uri).expect("compact QR");
    assert!(
        compact_qr.version <= 14 && compact_qr.size <= 73,
        "Expected compact QR <= v14 (73x73), got v{} ({}x{})",
        compact_qr.version,
        compact_qr.size,
        compact_qr.size
    );
    assert_eq!(
        verify_and_decode_qr_matrix_for_test(&compact_qr),
        compact_minted.shares[0].qr_uri
    );

    let typical_311_claim = sample_claim(GuardianPathMode::Siv);
    let typical_minted = mint_guardian_share_set(&typical_311_claim, 2, 3).expect("311B mint");
    let typical_qr = encode_qr_alphanumeric_m(&typical_minted.shares[0].qr_uri).expect("311B QR");
    assert!(typical_qr.version <= 15 && typical_qr.size == 17 + 4 * typical_qr.version as usize);
    assert_eq!(
        verify_and_decode_qr_matrix_for_test(&typical_qr),
        typical_minted.shares[0].qr_uri
    );

    // 2. Test EVERY QR Version 1..=20-M by sizing alphanumeric strings into each capacity tier
    //    and verifying finder/timing/format/version/RS-syndrome/payload roundtrip!
    let mut seen_versions = std::collections::BTreeSet::new();
    for target_len in [
        10usize, 25, 45, 70, 100, 140, 170, 190, 240, 310, 350, 380, 460, 525, 600, 640, 690, 780,
        880, 954,
    ] {
        let s: String = (0..target_len)
            .map(|i| QR_ALPHANUMERIC_ALPHABET[i % QR_ALPHANUMERIC_ALPHABET.len()] as char)
            .collect();
        let qr = encode_qr_alphanumeric_m(&s).expect("encode target_len");
        seen_versions.insert(qr.version);
        let decoded = verify_and_decode_qr_matrix_for_test(&qr);
        assert_eq!(
            decoded, s,
            "QR round-trip mismatch at len {target_len} (v{})",
            qr.version
        );
    }
    assert_eq!(
        seen_versions,
        (1u8..=20u8).collect::<std::collections::BTreeSet<_>>(),
        "Expected all 20 QR versions 1..=20-M to be exercised"
    );

    // 3. Non-char-boundary UTF-8 straddling byte index 21 (`GUARDIAN_QR_URI_PREFIX.len()`) must
    //    return a clean `GuardianShareCorrupt` error and never panic on string slicing.
    let straddling_utf8 = "01234567890123456789🔒";
    assert_eq!(straddling_utf8.len(), 24);
    assert!(!straddling_utf8.is_char_boundary(GUARDIAN_QR_URI_PREFIX.len()));
    let utf8_err = decode_guardian_share_input(straddling_utf8.as_bytes())
        .expect_err("multibyte UTF-8 straddling byte 21 must fail cleanly without panicking");
    assert_eq!(utf8_err.code, S3nomiErrorCode::GuardianShareCorrupt);

    // 4. Bidi override / zero-width spoofing codepoints in access_key or secret_key must be rejected.
    let mut bidi_claim = sample_claim(GuardianPathMode::Siv);
    bidi_claim.access_key = "ak_\u{202e}spoof".to_string();
    assert!(bidi_claim.validate().is_err());
    let mut zw_claim = sample_claim(GuardianPathMode::Siv);
    zw_claim.secret_key = "sk_\u{200b}hidden".to_string();
    assert!(zw_claim.validate().is_err());
}

#[test]
fn test_fresh_nonce_manifest_bundle_non_determinism_kit_and_offline_session_mount() {
    let claim = sample_claim(GuardianPathMode::Siv);
    let minted = mint_guardian_share_set(&claim, 2, 3).expect("mint");

    let entries = vec![
        ManifestEntry {
            key: "docs/will.pdf".to_string(),
            size: 1024,
            etag: "a".repeat(64),
            datamap: "autonomi://deadbeef01".to_string(),
            batch_offset: 0,
            file_length: 1024,
            created_at: "2026-12-01T12:00:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            standalone: true,
            s3n_bind: None,
        },
        ManifestEntry {
            key: "photos/grandkids.jpg".to_string(),
            size: 4096,
            etag: "b".repeat(64),
            datamap: "autonomi://deadbeef02".to_string(),
            batch_offset: 1024,
            file_length: 4096,
            created_at: "2026-12-01T12:05:00Z".to_string(),
            version_id: None,
            is_latest: Some(true),
            standalone: false,
            s3n_bind: None,
        },
    ];
    let (inner_v3_bytes, _) = export_manifest_entries_to_bytes(
        entries,
        ManifestArchiveFormat::SealedV3,
        Some(claim.vault_key),
        None,
    )
    .expect("export inner v3 manifest");

    // Sealing twice under identical K_rec + identical manifest MUST sample fresh salt & base_nonce.
    let sealed_a = seal_manifest_for_guardian_set(&minted.k_rec, &inner_v3_bytes).expect("seal A");
    let sealed_b = seal_manifest_for_guardian_set(&minted.k_rec, &inner_v3_bytes).expect("seal B");
    assert_ne!(
        sealed_a, sealed_b,
        "Fresh-nonce manifest seal must be non-deterministic"
    );
    assert_ne!(
        &sealed_a[8..32],
        &sealed_b[8..32],
        "salt+base_nonce must differ"
    );

    // Empty 0-byte and streaming reader/writer roundtrips work cleanly.
    let sealed_empty = seal_manifest_for_guardian_set(&minted.k_rec, &[]).expect("seal empty");
    assert_eq!(
        &*unseal_manifest_from_guardian_set(&minted.k_rec, &sealed_empty).expect("unseal empty"),
        &[] as &[u8]
    );

    let mut streamed_sealed = Vec::new();
    let written_wire = seal_manifest_reader_for_guardian_set(
        &minted.k_rec,
        std::io::Cursor::new(&inner_v3_bytes),
        &mut streamed_sealed,
    )
    .expect("stream seal");
    assert_eq!(written_wire as usize, streamed_sealed.len());
    let mut streamed_plain = Vec::new();
    let read_plain = unseal_manifest_reader_from_guardian_set(
        &minted.k_rec,
        std::io::Cursor::new(&streamed_sealed),
        &mut streamed_plain,
        Some(written_wire),
    )
    .expect("stream unseal");
    assert_eq!(read_plain as usize, inner_v3_bytes.len());
    assert_eq!(streamed_plain, inner_v3_bytes);

    // Wrong K_rec or bit-flipped ciphertext fails closed with AeadDecryptionFailed.
    let wrong_k = [0x99u8; 32];
    assert_eq!(
        unseal_manifest_from_guardian_set(&wrong_k, &sealed_a)
            .expect_err("wrong K_rec must fail")
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );
    let mut tampered = sealed_a.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    assert_eq!(
        unseal_manifest_from_guardian_set(&minted.k_rec, &tampered)
            .expect_err("tampered tag must fail")
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // .s3nomi-guardian-kit JSON contains ZERO plaintext filenames/DataMaps, verifies cleanly,
    // and mounts Read-Only Offline Recovery onto S3nomiSession when combined with Share #1!
    let kit2 =
        GuardianKitFileV1::from_card_and_optional_manifest(&minted.shares[1], Some(&sealed_a))
            .expect("kit2");
    let kit2_bytes = kit2.to_json_bytes().expect("kit2 json");
    let kit2_str = std::str::from_utf8(&kit2_bytes).expect("utf8");
    assert!(!kit2_str.contains("docs/will.pdf"));
    assert!(!kit2_str.contains("photos/grandkids.jpg"));
    assert!(!kit2_str.contains("autonomi://"));
    assert!(!kit2_str.contains(&claim.tenant));
    assert!(!kit2_str.contains(&claim.bucket));

    // Debug redacts kit secrets.
    let kit_dbg = format!("{kit2:?}");
    assert!(!kit_dbg.contains(&kit2.share_qr_uri));

    let parsed_kit2 = GuardianKitFileV1::from_json_bytes(&kit2_bytes).expect("parse kit2");
    let (card2, opt_manifest) = parsed_kit2.decode_and_verify().expect("verify kit2");
    let attached_sealed = opt_manifest.expect("manifest attached");

    let (reconstructed_claim, reconstructed_k_rec) =
        combine_guardian_shares(&[minted.shares[0].clone(), card2])
            .expect("combine Share 1 + Kit 2");
    assert_eq!(reconstructed_claim, claim);

    let (session, imported) = mount_guardian_offline_manifest_session(
        &reconstructed_claim,
        &reconstructed_k_rec,
        &attached_sealed,
    )
    .expect("mount offline guardian session");
    assert!(session.is_oob_recovery_only());
    assert_eq!(imported.objects.len(), 2);
    let listed = session.list_objects();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().any(|o| o.key == "docs/will.pdf"));
    assert!(listed.iter().any(|o| o.key == "photos/grandkids.jpg"));
}

#[test]
fn test_3_of_5_duplicate_before_insufficient_and_inconsistent_extra_share() {
    let claim = sample_claim(GuardianPathMode::Siv);
    let minted = mint_guardian_share_set(&claim, 3, 5).expect("mint 3-of-5");
    assert_eq!(minted.shares.len(), 5);

    // Passing [Share #1, Share #1] in a 3-of-5 set (2 < 3) must report GuardianDuplicateShare
    // immediately rather than GuardianInsufficientShares.
    let dup_err = combine_guardian_shares(&[minted.shares[0].clone(), minted.shares[0].clone()])
        .expect_err("duplicate must precede insufficient");
    assert_eq!(dup_err.code, S3nomiErrorCode::GuardianDuplicateShare);

    // Passing 4 shares where the 4th share's `share_y` is forged AND re-MAC'd (since mac_key derives
    // from public set_id) MUST still be caught by over-threshold polynomial consistency check!
    let mut forged_share4 = minted.shares[3].clone();
    forged_share4.wire[23] ^= 0xFF;
    let hdr23: [u8; GUARDIAN_HEADER_LEN] = forged_share4.wire[0..GUARDIAN_HEADER_LEN]
        .try_into()
        .expect("hdr");
    let mut new_y = [0u8; 32];
    new_y.copy_from_slice(&forged_share4.wire[23..55]);
    let ct_slice = forged_share4.wire[GUARDIAN_FRAME_OVERHEAD_BYTES..].to_vec();
    let new_mac = compute_guardian_share_mac(&hdr23, &new_y, &ct_slice);
    forged_share4.wire[55..71].copy_from_slice(&new_mac);

    let extra_err = combine_guardian_shares(&[
        minted.shares[0].clone(),
        minted.shares[1].clone(),
        minted.shares[2].clone(),
        forged_share4,
    ])
    .expect_err("inconsistent 4th share must fail");
    assert_eq!(extra_err.code, S3nomiErrorCode::GuardianShareCorrupt);
}

#[cfg(not(target_arch = "wasm32"))]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    fn fast_proptest_config() -> ProptestConfig {
        ProptestConfig {
            cases: 128,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn all_subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
        fn rec(start: usize, n: usize, k: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
            if cur.len() == k {
                out.push(cur.clone());
                return;
            }
            for i in start..n {
                cur.push(i);
                rec(i + 1, n, k, cur, out);
                cur.pop();
            }
        }
        let mut out = Vec::new();
        let mut cur = Vec::new();
        rec(0, n, k, &mut cur, &mut out);
        out
    }

    proptest! {
        #![proptest_config(fast_proptest_config())]

        #[test]
        fn prop_gf256_0x11b_field_axioms(a in any::<u8>(), b in any::<u8>(), c in any::<u8>()) {
            prop_assert_eq!(gf256_add(a, b), gf256_add(b, a));
            prop_assert_eq!(gf256_add(a, gf256_add(b, c)), gf256_add(gf256_add(a, b), c));
            prop_assert_eq!(gf256_add(a, 0), a);
            prop_assert_eq!(gf256_add(a, a), 0);

            prop_assert_eq!(gf256_mul(a, b), gf256_mul(b, a));
            prop_assert_eq!(gf256_mul(a, gf256_mul(b, c)), gf256_mul(gf256_mul(a, b), c));
            prop_assert_eq!(gf256_mul(a, 1), a);
            prop_assert_eq!(gf256_mul(a, 0), 0);
            prop_assert_eq!(
                gf256_mul(a, gf256_add(b, c)),
                gf256_add(gf256_mul(a, b), gf256_mul(a, c))
            );
            if a != 0 {
                prop_assert_eq!(gf256_mul(a, gf256_inv(a)), 1);
            } else {
                prop_assert_eq!(gf256_inv(0), 0);
            }
        }

        #[test]
        fn prop_shamir_all_quorums_all_subsets_and_t_minus_1_independence(
            k_rec in any::<[u8; 32]>(),
            alt_k_rec in any::<[u8; 32]>(),
            quorum_idx in 0usize..10,
            rng_seed in any::<[u8; 32]>(),
        ) {
            const QUORUMS: [(u8, u8); 10] = [
                (2, 2), (2, 3), (2, 4), (2, 5),
                (3, 3), (3, 4), (3, 5),
                (4, 4), (4, 5),
                (5, 5),
            ];
            let (t, n) = QUORUMS[quorum_idx];

            let mut ctr: u64 = 0;
            let shares = split_secret_32_with_rng(&k_rec, t, n, |buf| {
                for b in buf.iter_mut() {
                    let mut h = blake3::Hasher::new_keyed(&rng_seed);
                    h.update(&ctr.to_le_bytes());
                    *b = h.finalize().as_bytes()[0];
                    ctr += 1;
                }
                Ok(())
            })
            .expect("split");

            // Every C(N, T) subset (and reversed permutation) reconstructs k_rec bit-for-bit.
            for subset in all_subsets(n as usize, t as usize) {
                let chosen: Vec<(u8, [u8; 32])> =
                    subset.iter().map(|&idx| (shares[idx].0, *shares[idx].1)).collect();
                let rev: Vec<(u8, [u8; 32])> = chosen.iter().rev().copied().collect();
                let r1 = interpolate_at_zero_32(&chosen).expect("subset");
                let r2 = interpolate_at_zero_32(&rev).expect("reversed");
                prop_assert_eq!(*r1, k_rec);
                prop_assert_eq!(*r2, k_rec);
            }

            // Information-theoretic (T - 1)-share independence:
            // Given ONLY the first (T - 1) shares (x_1, y_1), ..., (x_{T-1}, y_{T-1}) AND ANY
            // arbitrary alternate secret `alt_k_rec`, the unique degree-(T-1) Lagrange polynomial
            // through {(0, alt_k_rec)} U {(x_i, y_i) : i < T - 1} passes through ALL (T - 1)
            // observed shares identically while interpolating to `alt_k_rec` at x = 0.
            let t_minus_1 = (t - 1) as usize;
            let mut points_with_alt: Vec<(u8, [u8; 32])> = Vec::with_capacity(t as usize);
            points_with_alt.push((0u8, alt_k_rec));
            for s in shares.iter().take(t_minus_1) {
                points_with_alt.push((s.0, *s.1));
            }
            for byte_idx in 0..32 {
                // Evaluate Lagrange polynomial defined by `points_with_alt` at every observed x_m.
                for m in 1..=t_minus_1 {
                    let x_eval = points_with_alt[m].0;
                    let mut acc: u8 = 0;
                    for i in 0..points_with_alt.len() {
                        let xi = points_with_alt[i].0;
                        let mut num = 1u8;
                        let mut den = 1u8;
                        for (j, &(xj, _)) in points_with_alt.iter().enumerate() {
                            if j == i {
                                continue;
                            }
                            num = gf256_mul(num, gf256_add(x_eval, xj));
                            den = gf256_mul(den, gf256_add(xi, xj));
                        }
                        let li = gf256_mul(num, gf256_inv(den));
                        acc = gf256_add(acc, gf256_mul(points_with_alt[i].1[byte_idx], li));
                    }
                    prop_assert_eq!(acc, shares[m - 1].1[byte_idx]);
                }
            }
        }

        #[test]
        fn prop_s3g_v1_single_bit_flip_anywhere_rejected_before_or_at_unseal(
            k_rec in any::<[u8; 32]>().prop_filter("non-zero k_rec", |k| k.iter().any(|&b| b != 0)),
            seed in any::<[u8; 32]>(),
            flip_byte_seed in any::<usize>(),
            flip_bit in 0u8..8,
            use_cleartext in any::<bool>(),
        ) {
            let mut claim = sample_claim(if use_cleartext {
                GuardianPathMode::Cleartext
            } else {
                GuardianPathMode::Siv
            });
            claim.vault_key = k_rec;
            let minted = mint_guardian_share_set_with_secrets(&claim, 2, 3, &k_rec, &seed)
                .expect("deterministic mint");

            let flip_pos = flip_byte_seed % minted.shares[0].wire.len();
            let mut corrupted_wire = Zeroizing::new(minted.shares[0].wire.clone());
            corrupted_wire[flip_pos] ^= 1u8 << flip_bit;

            let dec_res = decode_guardian_share_input(&corrupted_wire);
            match dec_res {
                Err(e) => prop_assert_eq!(e.code, S3nomiErrorCode::GuardianShareCorrupt),
                Ok(corrupt_card) => {
                    // Even if raw wire bypassed MAC somehow (impossible), combine must fail.
                    let err = combine_guardian_shares(&[corrupt_card, minted.shares[1].clone()])
                        .expect_err("corrupted wire must fail");
                    prop_assert!(matches!(
                        err.code,
                        S3nomiErrorCode::GuardianShareCorrupt | S3nomiErrorCode::GuardianSetMismatch
                    ));
                }
            }
        }
    }
}

#[test]
fn opaque_guardian_qr_and_plain_matrix_svg_omit_brand_terms_and_roundtrip() {
    let claim = sample_claim(GuardianPathMode::Siv);
    let minted = mint_guardian_share_set(&claim, 2, 3).expect("mint guardian shares");

    let forbidden_terms = ["s3nomi", "guardian", "claim", "vault", "safe", "://"];
    for card in &minted.shares {
        assert!(card
            .qr_uri
            .bytes()
            .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7')));
        let lower_qr = card.qr_uri.to_ascii_lowercase();
        for term in forbidden_terms {
            assert!(
                !lower_qr.contains(term),
                "guardian QR string leaked {term:?}"
            );
        }

        let decoded_bytes =
            decode_rfc4648_base32_nopad_bounded(&card.qr_uri, GUARDIAN_MAX_FRAME_BYTES + 32)
                .expect("decode base32");
        assert!(
            !decoded_bytes.starts_with(b"S3G\x01"),
            "raw S3G magic must be masked inside opaque QR payload"
        );
        let decoded_text = String::from_utf8_lossy(&decoded_bytes).to_ascii_lowercase();
        for term in forbidden_terms {
            assert!(
                !decoded_text.contains(term),
                "Base32-decoded guardian QR bytes leaked {term:?}"
            );
        }

        let plain_svg =
            render_guardian_plain_matrix_svg(card).expect("render plain matrix wall-art SVG");
        assert!(plain_svg.contains(r#"aria-label="QR Code""#));
        assert!(plain_svg.contains(r##"fill="#000000""##));
        assert!(plain_svg.contains(r##"fill="#ffffff""##));
        assert!(!plain_svg.contains("<text"));
        assert!(!plain_svg.contains("<title"));
        let lower_svg = plain_svg
            .replace(r#"xmlns="http://www.w3.org/2000/svg""#, "")
            .to_ascii_lowercase();
        for term in forbidden_terms {
            assert!(
                !lower_svg.contains(term),
                "plain matrix SVG leaked {term:?}"
            );
        }

        let roundtripped =
            try_decode_guardian_fridge_svg(&plain_svg).expect("decode plain matrix SVG");
        assert_eq!(roundtripped.wire, card.wire);
        assert_eq!(
            decode_guardian_share_or_kit_or_svg_input(plain_svg.as_bytes())
                .expect("decode plain matrix via unified entrypoint")
                .0
                .wire,
            card.wire
        );

        let mut tampered = card.qr_uri.clone();
        let mid = tampered.len() / 2;
        let rep = if tampered.as_bytes()[mid] == b'A' {
            "B"
        } else {
            "A"
        };
        tampered.replace_range(mid..mid + 1, rep);
        assert!(decode_guardian_share_input(tampered.as_bytes()).is_err());
    }

    // Distinct shares in the same set must share zero common prefix bytes.
    assert_ne!(&minted.shares[0].qr_uri[..8], &minted.shares[1].qr_uri[..8]);
    assert_ne!(&minted.shares[1].qr_uri[..8], &minted.shares[2].qr_uri[..8]);
}
