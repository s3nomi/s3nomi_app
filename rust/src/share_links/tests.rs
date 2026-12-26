use super::*;
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::api::client::ConnectionConfig;
use crate::crypto_v3::{
    seal_single_chunk_v3_slice, seal_v3_in_place, StreamDecryptorV3, StreamEncryptorV3,
    DEFAULT_STREAM_CHUNK_SHIFT, ENVELOPE_HEADER_LEN, MIN_STREAM_CHUNK_SHIFT,
};
use crate::errors::S3nomiErrorCode;
use crate::oob_read::{ChunkFetcher, OobRangeRetryPolicy};
use crate::s3_client::{
    fetch_public_share_capsule_from_endpoint, CreateShareCapsuleRequest, S3HttpClient,
    DEFAULT_CONTROL_PLANE_TIMEOUT,
};
use crate::test_support::mock_s3::{MockHttpResponse, MockS3Store, StoredMockObject, TestS3Server};
use crate::transfer_engine::{
    collect_datamap_updates_remote, collect_datamap_updates_via_head_with_verified,
    export_manifest_entries_to_bytes, import_offline_manifest_from_bytes,
    manifest_entry_from_object_metadata, resolve_coordinates_for_key_remote,
    resolve_coordinates_for_prefix_remote, session_begin_streaming_upload_with_options,
    session_upload_object_with_options, session_upload_streaming_chunk, ManifestArchiveFormat,
};
use ant_core::data::XorName;
use bytes::Bytes;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

struct InMemorySelfEncFetcher {
    chunks: HashMap<XorName, Bytes>,
    fetch_calls: AtomicUsize,
}

impl InMemorySelfEncFetcher {
    fn from_payload(wire_bytes: &[u8]) -> (String, Self) {
        let (datamap, encrypted_chunks) =
            self_encryption::encrypt(Bytes::copy_from_slice(wire_bytes))
                .expect("self_encryption::encrypt");
        let mut chunks = HashMap::with_capacity(encrypted_chunks.len());
        for c in encrypted_chunks {
            let addr = self_encryption::hash::content_hash(&c.content).0;
            chunks.insert(addr, c.content);
        }
        let uri = format!(
            "autonomi://{}",
            serde_json::to_string(&datamap).expect("serialize DataMap")
        );
        (
            uri,
            Self {
                chunks,
                fetch_calls: AtomicUsize::new(0),
            },
        )
    }

    fn calls(&self) -> usize {
        self.fetch_calls.load(Ordering::Relaxed)
    }
}

impl ChunkFetcher for InMemorySelfEncFetcher {
    fn fetch_chunk<'a>(
        &'a self,
        addr: XorName,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, crate::errors::S3nomiError>> + Send + 'a>>
    {
        self.fetch_calls.fetch_add(1, Ordering::Relaxed);
        let found = self.chunks.get(&addr).cloned();
        Box::pin(async move { Ok(found) })
    }
}

#[test]
fn stream_decryptor_from_header_and_payload_key_authenticates_multi_chunk_without_master_key() {
    let master_key = [0x42u8; 32];
    let mut enc =
        StreamEncryptorV3::new(master_key, MIN_STREAM_CHUNK_SHIFT).expect("init encryptor");
    let chunk_size = enc.chunk_plain_len();
    let plain_0: Vec<u8> = (0..chunk_size).map(|i| (i % 251) as u8).collect();
    let plain_1: Vec<u8> = (0..3_333).map(|i| ((i * 7) % 253) as u8).collect();

    let frame_0 = enc.encrypt_chunk(&plain_0, false).expect("encrypt chunk 0");
    let frame_1 = enc.encrypt_chunk(&plain_1, true).expect("encrypt chunk 1");

    let mut wire = Vec::with_capacity(frame_0.len() + frame_1.len());
    wire.extend_from_slice(&frame_0);
    wire.extend_from_slice(&frame_1);

    let mut header_arr = [0u8; ENVELOPE_HEADER_LEN];
    header_arr.copy_from_slice(&wire[..ENVELOPE_HEADER_LEN]);
    let decoded_hdr = crate::crypto_v3::EnvelopeHeaderV3::decode(&header_arr).unwrap();
    let payload_key = crate::crypto_v3::derive_payload_key_v3(
        &master_key,
        decoded_hdr.kdf_profile,
        decoded_hdr.chunk_shift,
        &decoded_hdr.salt,
    );

    // Recipient possesses ONLY `payload_key` + `header_arr` (zero `master_key`).
    let mut dec = StreamDecryptorV3::from_header_and_payload_key(payload_key, &header_arr)
        .expect("init decryptor from payload_key");

    let mut c0 = frame_0[ENVELOPE_HEADER_LEN..].to_vec();
    dec.decrypt_chunk_in_place(&mut c0, false)
        .expect("decrypt chunk 0");
    assert_eq!(c0, plain_0);

    // Anti-truncation: treating final chunk as non-final (`is_final = false`) must fail Poly1305 AAD.
    let mut c1_wrong_final = frame_1.clone();
    let trunc_err = dec
        .decrypt_chunk_in_place(&mut c1_wrong_final, false)
        .expect_err("wrong is_final flag must fail Poly1305");
    assert_eq!(trunc_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    let mut c1 = frame_1.clone();
    dec.decrypt_chunk_in_place(&mut c1, true)
        .expect("decrypt final chunk 1");
    assert_eq!(c1, plain_1);
    assert!(dec.is_finished());

    // Sibling object sealed under the SAME `master_key` has a fresh random salt -> undecryptable
    // with the first object's `payload_key`!
    let sibling_wire =
        seal_single_chunk_v3_slice(b"sibling private vault file", master_key).unwrap();
    let mut sib_hdr = [0u8; ENVELOPE_HEADER_LEN];
    sib_hdr.copy_from_slice(&sibling_wire[..ENVELOPE_HEADER_LEN]);
    let mut sib_dec =
        StreamDecryptorV3::from_header_and_payload_key(payload_key, &sib_hdr).unwrap();
    let mut sib_frame = sibling_wire[ENVELOPE_HEADER_LEN..].to_vec();
    let sib_err = sib_dec
        .decrypt_chunk_in_place(&mut sib_frame, true)
        .expect_err("shared payload_key must never decrypt sibling vault objects");
    assert_eq!(sib_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    // Corrupted `S3N\x03` header (reserved non-zero flags / bad chunk_shift) must fail with
    // `S3nomiErrorCode::AeadDecryptionFailed` (never `Internal`).
    let mut bad_hdr = header_arr;
    bad_hdr[6] = 0xFF;
    let bad_hdr_err = match StreamDecryptorV3::from_header_and_payload_key(payload_key, &bad_hdr) {
        Ok(_) => panic!("corrupted v3 header reserved byte must fail"),
        Err(e) => e,
    };
    assert_eq!(bad_hdr_err.code, S3nomiErrorCode::AeadDecryptionFailed);
}

#[test]
fn s3s_v1_capsule_codec_bounds_aead_fragment_canonicality_redaction_and_filename_sanitization() {
    let capsule_key = generate_share_capsule_key().expect("CSPRNG capsule key");
    let token = encode_capsule_fragment_token(&capsule_key).expect("encode 43-char token");
    assert_eq!(token.len(), SHARE_CAPSULE_FRAGMENT_TOKEN_LEN);

    let id_token = generate_share_capsule_id_token().expect("CSPRNG id token");
    let share_id = derive_share_id_from_token(&id_token).expect("derive sh_ id");
    assert!(share_id.starts_with(SHARE_ID_PREFIX));
    assert_eq!(share_id.len(), 3 + 32);

    let sample_dm = "autonomi://{\"chunk_identifiers\":[{\"index\":0,\"dst_hash\":\"d435542ee0d5f4d541e2865ab86ad6e0cb5da3283c7faf14fc252852f9195805\",\"src_hash\":\"1cf89359ee04dc2ea83c7c16035b0d9630593e85117ea7786d9f48a8d9cf774e\",\"src_size\":512},{\"index\":1,\"dst_hash\":\"66551552ba25cbc7e1c9a0fa298a967c1322f73dd3ae42644fe81d00a0f5e6cc\",\"src_hash\":\"1cf89359ee04dc2ea83c7c16035b0d9630593e85117ea7786d9f48a8d9cf774e\",\"src_size\":512},{\"index\":2,\"dst_hash\":\"3b5a4da6d79520135f2560b77a4cf4e5f27109466bdd63eee64c1102c712eb67\",\"src_hash\":\"7c907938203f53ebee9d306bc07e39e7c75e51bb0fb10928bf1aefb560be5846\",\"src_size\":48}],\"child\":null}";
    let v3_wire_len = 1024 + 48;
    let v3_root_digest = compute_datamap_root_blake3_for_uri(sample_dm, v3_wire_len).unwrap();
    let v3_capsule = ShareCapsuleV1 {
        data_map: sample_dm.to_string(),
        file_length: v3_wire_len,
        expires_at_unix_ms: Some(1_800_000_000_000),
        datamap_root_blake3: v3_root_digest,
        display_filename: Some("../../nested/dir/quarterly\x00\u{202E}_report.pdf".to_string()),
        payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x77u8; 32], 1024),
    };

    // Debug impls must redact secrets and DataMaps.
    let dbg_capsule = format!("{v3_capsule:?}");
    assert!(!dbg_capsule.contains("chunk_identifiers"));
    assert!(dbg_capsule.contains("***REDACTED***"));

    let sealed =
        seal_share_capsule_v1(&v3_capsule, &capsule_key, &share_id).expect("seal V3Subkey capsule");
    assert!((SHARE_CAPSULE_MIN_WIRE_BYTES..=SHARE_CAPSULE_MAX_WIRE_BYTES).contains(&sealed.len()));
    assert_eq!(&sealed[..4], &SHARE_CAPSULE_MAGIC_V1);

    let now_before_exp = 1_799_999_999_999;
    let unsealed = unseal_share_capsule_from_fragment(
        &sealed,
        &share_id,
        &format!("#{}", *token),
        now_before_exp,
    )
    .expect("unseal #tok");
    assert_eq!(unsealed.batch_offset(), 0);
    assert_eq!(unsealed.data_map, sample_dm);
    assert_eq!(unsealed.file_length, v3_wire_len);
    assert_eq!(unsealed.expires_at_unix_ms, Some(1_800_000_000_000));
    assert_eq!(unsealed.datamap_root_blake3, v3_root_digest);
    assert_eq!(
        unsealed.display_filename.as_deref(),
        Some("quarterly_report.pdf")
    );
    assert_eq!(unsealed.payload_mode, v3_capsule.payload_mode);

    // Client-enforced expiry: even if gateway replays capsule past `expires_at_unix_ms`, client
    // rejects with `ShareLinkExpiredOrRevoked`.
    let expired_err =
        unseal_share_capsule_from_fragment(&sealed, &share_id, &token, 1_800_000_000_000)
            .unwrap_err();
    assert_eq!(expired_err.code, S3nomiErrorCode::ShareLinkExpiredOrRevoked);

    // Cross-share AAD binding: unsealing under a different `share_id` (or invalid non-`sh_` id) fails!
    let other_id_token = generate_share_capsule_id_token().unwrap();
    let other_share_id = derive_share_id_from_token(&other_id_token).unwrap();
    let aad_err = unseal_share_capsule_v1(&sealed, &capsule_key, &other_share_id, now_before_exp)
        .unwrap_err();
    assert_eq!(aad_err.code, S3nomiErrorCode::ShareCapsuleInvalid);
    assert_eq!(
        unseal_share_capsule_v1(&sealed, &capsule_key, "not_sh_prefix", now_before_exp)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );
    assert_eq!(
        seal_share_capsule_v1(&v3_capsule, &capsule_key, "bad_prefix")
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // RawCiphertext mode round-trip (with 32-byte BLAKE3 ETag).
    let raw_len = 8192;
    let raw_root_digest = compute_datamap_root_blake3_for_uri(sample_dm, raw_len).unwrap();
    let raw_capsule = ShareCapsuleV1 {
        data_map: sample_dm.to_string(),
        file_length: raw_len,
        expires_at_unix_ms: None,
        datamap_root_blake3: raw_root_digest,
        display_filename: None,
        payload_mode: SharePayloadMode::RawCiphertext {
            expected_blake3_etag: Some([0xAB; 32]),
        },
    };
    let sealed_raw = seal_share_capsule_v1(&raw_capsule, &capsule_key, &share_id).unwrap();
    let unsealed_raw =
        unseal_share_capsule_from_fragment(&sealed_raw, &share_id, &token, now_before_exp).unwrap();
    assert_eq!(unsealed_raw, raw_capsule);

    // Tampered Poly1305 tag, wrong key, bad magic, truncated (< 48B), oversized (> 4096B) all fail closed.
    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    let err_tag = unseal_share_capsule_from_fragment(&flipped, &share_id, &token, now_before_exp)
        .unwrap_err();
    assert_eq!(err_tag.code, S3nomiErrorCode::ShareCapsuleInvalid);

    let wrong_key = generate_share_capsule_key().unwrap();
    let err_key =
        unseal_share_capsule_v1(&sealed, &wrong_key, &share_id, now_before_exp).unwrap_err();
    assert_eq!(err_key.code, S3nomiErrorCode::ShareCapsuleInvalid);

    let mut bad_magic = sealed.clone();
    bad_magic[3] = 0x02;
    assert_eq!(
        unseal_share_capsule_v1(&bad_magic, &capsule_key, &share_id, now_before_exp)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );
    assert_eq!(
        unseal_share_capsule_v1(&sealed[..47], &capsule_key, &share_id, now_before_exp)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );
    let oversized = vec![0u8; SHARE_CAPSULE_MAX_WIRE_BYTES + 1];
    assert_eq!(
        unseal_share_capsule_v1(&oversized, &capsule_key, &share_id, now_before_exp)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // Tampered `datamap_root_blake3` fails on seal and on unseal!
    let mut bad_digest = v3_root_digest;
    bad_digest[0] ^= 0x01;
    let mut tampered_digest_capsule = v3_capsule.clone();
    tampered_digest_capsule.datamap_root_blake3 = bad_digest;
    assert_eq!(
        seal_share_capsule_v1(&tampered_digest_capsule, &capsule_key, &share_id)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // Cross-target bincode v1 DataMap root digest matches native self_encryption DataMap digest.
    let parsed_sample_dm =
        crate::oob_read::parse_autonomi_datamap_uri(sample_dm).expect("parse sample DataMap");
    let bincode_bytes = parsed_sample_dm.to_bytes().expect("bincode DataMap");
    assert_eq!(
        capsule::parse_bincode_v1_datamap_digest_raw(&bincode_bytes, v3_wire_len),
        Some(v3_root_digest)
    );
    let hex_dm_uri = format!("autonomi://{}", hex::encode(&bincode_bytes));
    assert_eq!(
        compute_datamap_root_blake3_for_uri(&hex_dm_uri, v3_wire_len).unwrap(),
        v3_root_digest
    );

    // Forged/tampered `datamap_root_blake3` sealed inside valid AEAD ciphertext is STILL caught
    // in O(1) on unseal (`unseal_share_capsule_v1`)!
    {
        use chacha20poly1305::aead::{AeadInPlace, KeyInit};
        use chacha20poly1305::ChaCha20Poly1305;
        let aead_key = derive_share_capsule_aead_key(&capsule_key).unwrap();
        let aad = build_share_capsule_aad(&share_id).unwrap();
        let mut plain_inner = Vec::new();
        plain_inner.push(0x01u8); // inner_version
        plain_inner.push(0x02u8); // RawCiphertext
        plain_inner.push(0x00u8); // has_etag = 0
        plain_inner.extend_from_slice(&raw_len.to_be_bytes());
        plain_inner.push(0x00u8); // has_expiry = 0
        plain_inner.extend_from_slice(&bad_digest); // tampered digest!
        plain_inner.push(0x00u8); // has_name = 0
        plain_inner.extend_from_slice(&(sample_dm.len() as u16).to_be_bytes());
        plain_inner.extend_from_slice(sample_dm.as_bytes());
        let nonce_bytes = [0x42u8; 12];
        let cipher = ChaCha20Poly1305::new((&*aead_key).into());
        let tag = cipher
            .encrypt_in_place_detached(
                chacha20poly1305::Nonce::from_slice(&nonce_bytes),
                &aad,
                &mut plain_inner,
            )
            .unwrap();
        let mut forged_wire = Vec::new();
        forged_wire.extend_from_slice(&SHARE_CAPSULE_MAGIC_V1);
        forged_wire.extend_from_slice(&nonce_bytes);
        forged_wire.extend_from_slice(&plain_inner);
        forged_wire.extend_from_slice(tag.as_slice());
        assert_eq!(
            unseal_share_capsule_v1(&forged_wire, &capsule_key, &share_id, now_before_exp)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ShareCapsuleInvalid
        );
    }

    // Oversized inner DataMap rejected on seal (> 4096 B).
    let huge_dm = format!("autonomi://{{\"pad\":\"{}\"}}", "x".repeat(4100));
    let huge_dm_capsule = ShareCapsuleV1 {
        data_map: huge_dm.clone(),
        file_length: 128,
        expires_at_unix_ms: None,
        datamap_root_blake3: compute_datamap_root_blake3_for_uri(&huge_dm, 128).unwrap(),
        display_filename: None,
        payload_mode: SharePayloadMode::RawCiphertext {
            expected_blake3_etag: None,
        },
    };
    assert_eq!(
        seal_share_capsule_v1(&huge_dm_capsule, &capsule_key, &share_id)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // Non-canonical 43rd base64url sextet (low 2 bits != 0) & secret redaction in error message.
    let mut malleable = (*token).clone().into_bytes();
    // Force final sextet value = 1 (`'B'`, low 2 bits = `0b01` != `0`).
    let zero_key_plus_one = {
        let mut k = [0u8; 32];
        k[0] = 0x80;
        k
    };
    let canon_tok = encode_capsule_fragment_token(&zero_key_plus_one).unwrap();
    malleable.clear();
    malleable.extend_from_slice(canon_tok.as_bytes());
    // Last char of `zero_key_plus_one` is `'A'` (sextet 0); `'B'` (sextet 1) has non-zero low bit!
    malleable[42] = b'B';
    let malleable_str = String::from_utf8(malleable).unwrap();
    let mal_err = decode_capsule_fragment_token(&malleable_str).unwrap_err();
    assert_eq!(mal_err.code, S3nomiErrorCode::ShareCapsuleInvalid);
    assert!(
        !mal_err.message.contains(&malleable_str),
        "error message must never echo secret fragment tokens"
    );

    // Impossible V3Subkey `(plaintext_size, file_length)` pairs rejected (`(47, 48)`, `(0, 49)`,
    // `(u64::MAX - 1, u64::MAX)`).
    for (bad_plain, bad_wire) in [(47u64, 48u64), (0u64, 49u64), (u64::MAX - 1, u64::MAX)] {
        let bad_pair_capsule = ShareCapsuleV1 {
            data_map: sample_dm.to_string(),
            file_length: bad_wire,
            expires_at_unix_ms: None,
            datamap_root_blake3: compute_datamap_root_blake3_for_uri(sample_dm, bad_wire).unwrap(),
            display_filename: None,
            payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x77u8; 32], bad_plain),
        };
        assert_eq!(
            seal_share_capsule_v1(&bad_pair_capsule, &capsule_key, &share_id)
                .unwrap_err()
                .code,
            S3nomiErrorCode::ShareCapsuleInvalid,
            "impossible pair ({bad_plain}, {bad_wire}) must fail seal"
        );
    }

    // All-zero key rejected.
    let all_zero_b64 = "A".repeat(43);
    assert_eq!(
        decode_capsule_fragment_token(&all_zero_b64)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // Filename sanitization edge cases.
    assert_eq!(sanitize_share_display_filename(Some("..")), None);
    assert_eq!(sanitize_share_display_filename(Some("dir/..")), None);
    assert_eq!(sanitize_share_display_filename(Some("dir/")), None);
    assert_eq!(sanitize_share_display_filename(Some("dir/\x1b[31m")), None);
    assert_eq!(
        sanitize_share_display_filename(Some("dir/..\u{e0041}")),
        None
    );
    assert_eq!(
        sanitize_share_display_filename(Some("dir/a\x1b]0;hdr/evil.exe\x07")),
        Some("a".to_string())
    );
    assert_eq!(
        sanitize_share_display_filename(Some("docs/\u{061c}rep\u{200b}ort\u{e0041}\u{00ad}.pdf")),
        Some("report.pdf".to_string())
    );
    assert_eq!(
        sanitize_share_display_filename(Some("\x00\x07\u{202E}")),
        None
    );
    let long_utf8 = format!("{}.tar.zst", "日".repeat(120)); // 368 UTF-8 bytes
    let truncated = sanitize_share_display_filename(Some(&long_utf8)).expect("truncate UTF-8");
    assert!(truncated.len() <= MAX_SHARE_DISPLAY_FILENAME_BYTES);
    assert!(truncated.ends_with(".tar.zst"));
}

#[test]
fn oob_share_minting_enforces_standalone_container_identity_and_v3_or_raw_modes() {
    let master_key = [0x55u8; 32];
    let mut plain: Vec<u8> = (0..180_000).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    let orig_plain = plain.clone();
    seal_v3_in_place(&mut plain, master_key).expect("seal v3 payload");
    let wire_v3 = plain;

    let (v3_dm_uri, v3_fetcher) = InMemorySelfEncFetcher::from_payload(&wire_v3);

    // 1. Uncommitted ("spooled") rejected with OutOfBandNotCommitted.
    let spooled_coords = ShareMintCoordinates {
        data_map: "spooled".to_string(),
        is_standalone: true,
        batch_offset: 0,
        file_length: wire_v3.len() as u64,
        etag: None,
    };
    let err_spooled = mint_share_capsule_oob_with_fetcher(
        &v3_fetcher,
        &spooled_coords,
        Some(&master_key),
        false,
        None,
        None,
        OobRangeRetryPolicy::default(),
        None,
    )
    .unwrap_err();
    assert_eq!(err_spooled.code, S3nomiErrorCode::OutOfBandNotCommitted);

    // 2. Non-standalone (`is_standalone == false`) rejected with ShareRequiresStandaloneCommit.
    let private_coords = ShareMintCoordinates {
        data_map: v3_dm_uri.clone(),
        is_standalone: false,
        batch_offset: 0,
        file_length: wire_v3.len() as u64,
        etag: None,
    };
    let err_priv = mint_share_capsule_oob_with_fetcher(
        &v3_fetcher,
        &private_coords,
        Some(&master_key),
        false,
        None,
        None,
        OobRangeRetryPolicy::default(),
        None,
    )
    .unwrap_err();
    assert_eq!(
        err_priv.code,
        S3nomiErrorCode::ShareRequiresStandaloneCommit
    );

    // 3. Co-batched (`batch_offset > 0` or `root_index.file_size() != file_length`) rejected!
    let mismatch_coords = ShareMintCoordinates {
        data_map: v3_dm_uri.clone(),
        is_standalone: true,
        batch_offset: 0,
        file_length: (wire_v3.len() - 64) as u64,
        etag: None,
    };
    let err_mismatch = mint_share_capsule_oob_with_fetcher(
        &v3_fetcher,
        &mismatch_coords,
        Some(&master_key),
        false,
        None,
        None,
        OobRangeRetryPolicy::default(),
        None,
    )
    .unwrap_err();
    assert_eq!(
        err_mismatch.code,
        S3nomiErrorCode::ShareRequiresStandaloneCommit
    );

    // 4. Valid standalone `S3N\x03` mint reads only leading 32B header and produces a `V3Subkey`
    //    capsule that decrypts the entire payload without `master_key`.
    let valid_coords = ShareMintCoordinates {
        data_map: v3_dm_uri.clone(),
        is_standalone: true,
        batch_offset: 0,
        file_length: wire_v3.len() as u64,
        etag: None,
    };
    let minted = mint_share_capsule_oob_with_fetcher(
        &v3_fetcher,
        &valid_coords,
        Some(&master_key),
        false,
        Some("nested/archive/evidence.bin"),
        Some(600),
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("mint V3Subkey capsule");
    assert!(!minted.is_raw_ciphertext);
    assert!(minted.share_id.starts_with(SHARE_ID_PREFIX));
    assert_eq!(minted.share_id.len(), 35);
    assert_eq!(
        derive_share_id_from_token(&minted.capsule_id_token).unwrap(),
        minted.share_id
    );
    assert!(minted.expires_at_unix_ms.is_some());
    assert_eq!(minted.output_size_bytes, orig_plain.len() as u64);
    assert_eq!(minted.wire_size_bytes, wire_v3.len() as u64);
    assert_eq!(minted.display_filename.as_deref(), Some("evidence.bin"));
    // Header probe on a 3-chunk ~180 KiB file fetches only Chunk 0 (+ optional Child DataMap), never all 3 chunks!
    assert_eq!(
        v3_fetcher.calls(),
        1,
        "32B header probe must fetch only the first overlapping chunk"
    );

    let now_ms = crate::utc_time::now_unix_millis().max(0) as u64;
    let unsealed = unseal_share_capsule_from_fragment(
        &minted.sealed_capsule,
        &minted.share_id,
        &minted.fragment_token,
        now_ms,
    )
    .expect("unseal minted capsule");
    let SharePayloadMode::V3Subkey {
        payload_key,
        plaintext_size,
    } = &unsealed.payload_mode
    else {
        panic!("expected V3Subkey mode");
    };
    assert_eq!(*plaintext_size, orig_plain.len() as u64);
    let mut hdr = [0u8; ENVELOPE_HEADER_LEN];
    hdr.copy_from_slice(&wire_v3[..ENVELOPE_HEADER_LEN]);
    let mut dec = StreamDecryptorV3::from_header_and_payload_key(**payload_key, &hdr).unwrap();
    let mut frame = wire_v3[ENVELOPE_HEADER_LEN..].to_vec();
    dec.decrypt_chunk_in_place(&mut frame, true)
        .expect("decrypt with capsule payload_key");
    assert_eq!(frame, orig_plain);

    // 5. External bespoke ciphertext (`.age`) requires explicit `allow_raw_ciphertext == true`
    //    and embeds single-part 64-hex BLAKE3 ETag.
    let bespoke_bytes: Vec<u8> = (0..12_288).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
    let bespoke_blake3_hex = blake3::hash(&bespoke_bytes).to_hex().to_string();
    let (raw_dm_uri, raw_fetcher) = InMemorySelfEncFetcher::from_payload(&bespoke_bytes);
    let raw_coords = ShareMintCoordinates {
        data_map: raw_dm_uri,
        is_standalone: true,
        batch_offset: 0,
        file_length: bespoke_bytes.len() as u64,
        etag: Some(format!("\"{bespoke_blake3_hex}\"")),
    };

    let err_bespoke = mint_share_capsule_oob_with_fetcher(
        &raw_fetcher,
        &raw_coords,
        None,
        false,
        Some("backup.age"),
        None,
        OobRangeRetryPolicy::default(),
        None,
    )
    .unwrap_err();
    assert_eq!(err_bespoke.code, S3nomiErrorCode::NonV3BespokeCiphertext);

    let minted_raw = mint_share_capsule_oob_with_fetcher(
        &raw_fetcher,
        &raw_coords,
        None,
        true,
        Some("backup.age"),
        None,
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("mint RawCiphertext capsule on explicit confirmation");
    assert!(minted_raw.is_raw_ciphertext);
    assert!(minted_raw.has_verified_blake3_etag);
    let unsealed_raw = unseal_share_capsule_from_fragment(
        &minted_raw.sealed_capsule,
        &minted_raw.share_id,
        &minted_raw.fragment_token,
        now_ms,
    )
    .unwrap();
    assert_eq!(
        unsealed_raw.payload_mode,
        SharePayloadMode::RawCiphertext {
            expected_blake3_etag: Some(*blake3::hash(&bespoke_bytes).as_bytes()),
        }
    );

    // 6. Malformed `S3N\x03` header (reserved non-zero byte) or invalid wire layout (trailing
    //    multi-chunk frame <= 16B) in `mint_share_capsule_from_header_probe` returns
    //    `S3nomiErrorCode::AeadDecryptionFailed` (never `Internal`).
    let mut corrupt_hdr = [0u8; ENVELOPE_HEADER_LEN];
    corrupt_hdr.copy_from_slice(&wire_v3[..ENVELOPE_HEADER_LEN]);
    corrupt_hdr[6] = 0x01;
    let err_bad_hdr = mint_share_capsule_from_header_probe(
        &valid_coords,
        valid_coords.file_length,
        None,
        &corrupt_hdr,
        Some(&master_key),
        false,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err_bad_hdr.code, S3nomiErrorCode::AeadDecryptionFailed);

    let mut min_shift_hdr = crate::crypto_v3::EnvelopeHeaderV3 {
        kdf_profile: crate::crypto_v3::KDF_PROFILE_ARGON2ID_64MIB,
        chunk_shift: MIN_STREAM_CHUNK_SHIFT,
        salt: [0x22; 16],
        base_nonce: [0x33; 8],
    }
    .encode();
    let bad_trailing_len = (1u64 << MIN_STREAM_CHUNK_SHIFT) + 16 + 32 + 10; // trailing frame = 10B <= 16B tag
    let bad_layout_coords = ShareMintCoordinates {
        data_map: v3_dm_uri,
        is_standalone: true,
        batch_offset: 0,
        file_length: bad_trailing_len,
        etag: None,
    };
    let err_bad_layout = mint_share_capsule_from_header_probe(
        &bad_layout_coords,
        bad_trailing_len,
        None,
        &min_shift_hdr,
        Some(&master_key),
        false,
        None,
        None,
    )
    .unwrap_err();
    min_shift_hdr.fill(0);
    assert_eq!(err_bad_layout.code, S3nomiErrorCode::AeadDecryptionFailed);

    // 7. Large (> 12.6 MiB) shrunk child DataMap `RawCiphertext` share mints in O(1) (fetching ONLY
    //    the 3 child DataMap wrapper chunks + Chunk 0 prefix, NOT all data chunks!) and commits
    //    the domain-separated Child-DataMap BLAKE3 digest uniformly with HTTPS Range minting!
    let large_raw_len = 3 * self_encryption::MAX_CHUNK_SIZE + 500_000;
    let large_raw: Vec<u8> = (0..large_raw_len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    let (large_child_uri, large_fetcher) = InMemorySelfEncFetcher::from_payload(&large_raw);
    let parsed_child = crate::oob_read::parse_autonomi_datamap_uri(&large_child_uri).unwrap();
    assert!(parsed_child.is_child(), "expected shrunk child DataMap");
    let large_coords = ShareMintCoordinates {
        data_map: large_child_uri,
        is_standalone: true,
        batch_offset: 0,
        file_length: large_raw_len as u64,
        etag: None,
    };
    let minted_large = mint_share_capsule_oob_with_fetcher(
        &large_fetcher,
        &large_coords,
        None,
        true,
        Some("archive.age"),
        None,
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("mint > 12.6 MiB RawCiphertext child-DataMap share");
    assert!(
        large_fetcher.calls() <= 4,
        "must unwrap in O(1) without reading all payload chunks"
    );
    let unsealed_large = unseal_share_capsule_from_fragment(
        &minted_large.sealed_capsule,
        &minted_large.share_id,
        &minted_large.fragment_token,
        now_ms,
    )
    .unwrap();
    let expected_child_digest =
        compute_datamap_child_blake3(&parsed_child, large_raw_len as u64).unwrap();
    assert_eq!(unsealed_large.datamap_root_blake3, expected_child_digest);
    let mut wrong_len_capsule = unsealed_large.clone();
    wrong_len_capsule.file_length = wrong_len_capsule.file_length.saturating_sub(1);
    let unwrapped_root = crate::oob_read::block_on_oob(crate::oob_read::resolve_root_datamap(
        parsed_child,
        &large_fetcher,
        &OobRangeRetryPolicy::default(),
        None,
    ))
    .unwrap();
    assert_eq!(
        verify_unwrapped_root_datamap_digest(&wrong_len_capsule, &unwrapped_root)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // Child DataMap exceeding MAX_SHARE_DATAMAP_CHILD_DEPTH (4) must be rejected when minting.
    let mut deep_val: serde_json::Value =
        serde_json::from_str(large_coords.data_map.strip_prefix("autonomi://").unwrap()).unwrap();
    deep_val
        .as_object_mut()
        .unwrap()
        .insert("child".to_string(), serde_json::json!(5));
    let deep_coords = ShareMintCoordinates {
        data_map: format!("autonomi://{}", serde_json::to_string(&deep_val).unwrap()),
        is_standalone: true,
        batch_offset: 0,
        file_length: large_raw_len as u64,
        etag: None,
    };
    assert_eq!(
        mint_share_capsule_oob_with_fetcher(
            &large_fetcher,
            &deep_coords,
            None,
            true,
            Some("too-deep.bin"),
            None,
            OobRangeRetryPolicy::default(),
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );
}

#[test]
fn standalone_upload_headers_catalog_reconciliation_and_shares_transport_lifecycle() {
    let server = TestS3Server::start_permissive();
    server.set_shares_eligible(true);
    let bucket = "share-bucket";
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "share-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "ak-share".to_string(),
        secret_key: "sk-share".to_string(),
        passphrase: "  ShareVaultPassphrase!2026  ".to_string(),
    });
    session.set_object_path_encryption_mode(
        crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
    );
    let _ = session.verify_and_connect().expect("connect session");

    // 1. Standalone single-part upload sets `x-s3nomi-standalone: true` + `x-s3nomi-sync: true`.
    server.take_requests();
    let standalone_meta = session_upload_object_with_options(
        &session,
        "shared/doc.txt",
        b"standalone zero-knowledge file".to_vec(),
        false,
        true,
        None,
    )
    .expect("upload standalone object");
    assert!(standalone_meta.is_standalone);
    assert_eq!(standalone_meta.batch_offset, 0);
    assert!(standalone_meta.data_map.starts_with("autonomi://"));

    let put_reqs: Vec<_> = server
        .take_requests()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path.ends_with("/shared/doc.txt"))
        .collect();
    assert_eq!(put_reqs.len(), 1);
    assert_eq!(put_reqs[0].header("x-s3nomi-standalone"), Some("true"));
    assert_eq!(put_reqs[0].header("x-s3nomi-sync"), Some("true"));

    // 2. Streaming multipart standalone upload (> 1 chunk via explicit 2-chunk stream) forwards
    //    `x-s3nomi-standalone: true` on BOTH `CreateMultipartUpload` and `CompleteMultipartUpload`.
    let full_chunk = vec![0x33u8; 1 << DEFAULT_STREAM_CHUNK_SHIFT];
    let tail_chunk = b"tail-bytes".to_vec();
    let stream_core = session_begin_streaming_upload_with_options(
        &session,
        "shared/large.bin",
        (full_chunk.len() + tail_chunk.len()) as u64,
        false,
        true,
        None,
    )
    .expect("begin standalone streaming upload");
    assert!(
        session_upload_streaming_chunk(&session, &stream_core, full_chunk, false)
            .unwrap()
            .is_none()
    );
    let mpu_meta = session_upload_streaming_chunk(&session, &stream_core, tail_chunk, true)
        .unwrap()
        .expect("complete standalone multipart upload");
    assert!(mpu_meta.is_standalone);

    let mpu_reqs = server.take_requests();
    let initiate_req = mpu_reqs
        .iter()
        .find(|r| r.method == "POST" && r.has_query_flag("uploads"))
        .expect("CreateMultipartUpload recorded");
    assert_eq!(initiate_req.header("x-s3nomi-standalone"), Some("true"));
    assert_eq!(initiate_req.header("x-s3nomi-sync"), Some("true"));

    // 3. ListObjectsV2 page refresh (XML without `x-amz-meta-standalone`) preserves `is_standalone`,
    //    while manifest/HEAD reconciliation resets `is_standalone = false` if overwritten co-batched!
    session.begin_object_sync();
    session.apply_object_page(vec![ObjectMetadata {
        key: "shared/doc.txt".to_string(),
        size_bytes: standalone_meta.size_bytes,
        last_modified_epoch_ms: standalone_meta.last_modified_epoch_ms,
        data_map: String::new(),
        batch_offset: 0,
        file_length: 0,
        is_standalone: false,
        s3n_bind: None,
    }]);
    session.finish_object_sync(true, false);
    let after_list = session
        .get_object_metadata_in_bucket("shared/doc.txt".to_string(), None)
        .unwrap();
    assert!(
        after_list.is_standalone,
        "ListObjectsV2 refresh with unchanged size must preserve is_standalone"
    );

    // Verify `resolve_coordinates_for_key_remote`, `resolve_coordinates_for_prefix_remote`,
    // `collect_datamap_updates_remote`, `collect_datamap_updates_via_head_with_verified`, and
    // offline `.s3nomi-manifest.v3` export/import all preserve `is_standalone`.
    let client = S3HttpClient::new(
        server.endpoint(),
        "ak-share".to_string(),
        "sk-share".to_string(),
    );
    let key_coords = resolve_coordinates_for_key_remote(&client, bucket, "shared/doc.txt")
        .unwrap()
        .unwrap();
    assert!(key_coords.is_standalone);
    let prefix_coords =
        resolve_coordinates_for_prefix_remote(&client, bucket, "shared/", None).unwrap();
    assert!(prefix_coords["shared/doc.txt"].is_standalone);

    let pending_probe = vec![ObjectMetadata {
        key: "shared/doc.txt".to_string(),
        size_bytes: standalone_meta.size_bytes,
        last_modified_epoch_ms: 0,
        data_map: "spooled".to_string(),
        batch_offset: 0,
        file_length: standalone_meta.file_length,
        is_standalone: false,
        s3n_bind: None,
    }];
    let manifest_outcome = collect_datamap_updates_remote(
        &client,
        &server.endpoint(),
        bucket,
        &pending_probe,
        &HashMap::new(),
    );
    assert!(manifest_outcome.updates[0].is_standalone);
    let (head_updates, _) = collect_datamap_updates_via_head_with_verified(
        &client,
        bucket,
        &pending_probe,
        &HashMap::new(),
    );
    assert!(head_updates[0].is_standalone);

    let entry = manifest_entry_from_object_metadata(&after_list).unwrap();
    assert!(entry.standalone);
    let (archive_bytes, _) = export_manifest_entries_to_bytes(
        vec![entry],
        ManifestArchiveFormat::SealedV3,
        Some([0x11u8; 32]),
        None,
    )
    .unwrap();
    let imported =
        import_offline_manifest_from_bytes(&archive_bytes, Some([0x11u8; 32]), None, None).unwrap();
    assert!(imported.objects[0].is_standalone);
    assert!(imported.coordinates_by_key["shared/doc.txt"].is_standalone);

    // 4. `/_s3nomi/shares` create (with `capsule_id_token_b64` -> exact `sh_...` attestation) ->
    //    list -> public unauthenticated fetch (`max_opens = 2`) -> `410 Gone` -> `451 Legal` ->
    //    revoke -> auto-cascade on `DELETE /{bucket}/{key}`.
    let capsule_key = generate_share_capsule_key().unwrap();
    let id_token = generate_share_capsule_id_token().unwrap();
    let derived_share_id = derive_share_id_from_token(&id_token).unwrap();
    let root_digest =
        compute_datamap_root_blake3_for_uri(&standalone_meta.data_map, standalone_meta.file_length)
            .unwrap();
    let capsule_val = ShareCapsuleV1 {
        data_map: standalone_meta.data_map.clone(),
        file_length: standalone_meta.file_length,
        expires_at_unix_ms: None,
        datamap_root_blake3: root_digest,
        display_filename: Some("doc.txt".to_string()),
        payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x99u8; 32], 30),
    };
    let sealed_capsule =
        seal_share_capsule_v1(&capsule_val, &capsule_key, &derived_share_id).unwrap();

    // Private batched object (`standalone = false`) rejected by `POST /_s3nomi/shares` with `409`.
    let _ = session_upload_object_with_options(
        &session,
        "private/batched.txt",
        b"batched private".to_vec(),
        true,
        false,
        None,
    )
    .unwrap();
    // Object-blind capability share mint sends ZERO `bucket`, `key`, or raw `revoke_token` on the wire!
    let cap_root = derive_share_capability_root_from_master_key(&[0x42u8; 32]);
    let slot_0 =
        derive_deterministic_share_slot(&cap_root, bucket, "shared/doc.txt", "", 0).unwrap();
    let sealed_slot_0 =
        seal_share_capsule_v1(&capsule_val, &capsule_key, &slot_0.share_id).unwrap();
    server.take_requests();
    let created = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            capsule_id_token: *slot_0.capsule_id_token,
            revoke_verifier: slot_0.revoke_verifier,
            sealed_capsule: sealed_slot_0.clone(),
            ttl_secs: 3600,
            max_opens: Some(2),
        })
        .expect("create object-blind capability share capsule");
    assert_eq!(created.share_id, slot_0.share_id);
    let mint_reqs = server.take_requests();
    assert_eq!(mint_reqs.len(), 1);
    let mint_json: serde_json::Value = serde_json::from_slice(&mint_reqs[0].body).unwrap();
    assert!(mint_json.get("bucket").is_none());
    assert!(mint_json.get("key").is_none());
    assert!(mint_json.get("revoke_token_b64").is_none());
    assert!(mint_json.get("revoke_verifier_b64").is_some());

    // Gateway attempting to return a swapped `share_id` for `capsule_id_token_b64` is rejected!
    let bad_gw_slot =
        derive_deterministic_share_slot(&cap_root, bucket, "shared/doc.txt", "", 1).unwrap();
    server.with_store(|store: &mut MockS3Store| {
        store
            .queued_responses
            .push_back(MockHttpResponse::status(201).with_json(
                r#"{"share_id":"sh_attacker_swapped_id","created_day_utc":1,"open_count":0}"#,
            ));
    });
    let swap_err = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            capsule_id_token: *bad_gw_slot.capsule_id_token,
            revoke_verifier: bad_gw_slot.revoke_verifier,
            sealed_capsule: sealed_capsule.clone(),
            ttl_secs: 3600,
            max_opens: None,
        })
        .unwrap_err();
    assert_eq!(swap_err.code, S3nomiErrorCode::ShareCapsuleInvalid);

    // Capability status batch probe (`POST /_s3nomi/shares/status`) locates slot 0 without server indexes!
    let probes = vec![
        crate::s3_client::ShareStatusProbe {
            share_id: slot_0.share_id.clone(),
            revoke_token: *slot_0.revoke_token,
        },
        crate::s3_client::ShareStatusProbe {
            share_id: bad_gw_slot.share_id.clone(),
            revoke_token: *bad_gw_slot.revoke_token,
        },
    ];
    let statuses = client
        .probe_share_capsule_statuses(&probes)
        .expect("probe capability statuses");
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0].status, "active");
    assert_eq!(statuses[1].status, "not_found");

    // Public unauthenticated fetch sends ZERO `Authorization` header!
    server.take_requests();
    let fetched_1 = fetch_public_share_capsule_from_endpoint(
        &server.endpoint(),
        &created.share_id,
        DEFAULT_CONTROL_PLANE_TIMEOUT,
        None,
    )
    .expect("public fetch #1");
    assert_eq!(fetched_1, sealed_slot_0);
    let pub_reqs = server.take_requests();
    assert_eq!(pub_reqs.len(), 1);
    assert!(
        pub_reqs[0].header("authorization").is_none(),
        "public share fetch must never attach SigV4 credentials"
    );

    // Legal takedown (HTTP 451 ShareLinkDisabledLegal) maps cleanly to ShareLinkExpiredOrRevoked
    // while retaining the legal takedown indicator.
    server.with_store(|store: &mut MockS3Store| {
        assert!(store.disable_share_legal(&created.share_id, true));
    });
    let legal_err = client
        .fetch_public_share_capsule(&created.share_id)
        .unwrap_err();
    assert_eq!(legal_err.code, S3nomiErrorCode::ShareLinkExpiredOrRevoked);
    assert!(legal_err.message.contains("451"));
    assert!(legal_err.message.contains("ShareLinkDisabledLegal"));
    server.with_store(|store: &mut MockS3Store| {
        assert!(store.disable_share_legal(&created.share_id, false));
    });

    let fetched_2 = client
        .fetch_public_share_capsule(&created.share_id)
        .expect("public fetch #2");
    assert_eq!(fetched_2, sealed_slot_0);

    // 3rd open exceeds `max_opens == 2` -> `410 Gone` -> `ShareLinkExpiredOrRevoked`.
    let exhausted_err = client
        .fetch_public_share_capsule(&created.share_id)
        .unwrap_err();
    assert_eq!(
        exhausted_err.code,
        S3nomiErrorCode::ShareLinkExpiredOrRevoked
    );

    // Create a second slot share, revoke it with `X-S3nomi-Share-Revoke-Token`, and verify public fetch fails.
    let slot_2 =
        derive_deterministic_share_slot(&cap_root, bucket, "shared/doc.txt", "", 2).unwrap();
    let sealed_slot_2 =
        seal_share_capsule_v1(&capsule_val, &capsule_key, &slot_2.share_id).unwrap();
    let created_2 = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            capsule_id_token: *slot_2.capsule_id_token,
            revoke_verifier: slot_2.revoke_verifier,
            sealed_capsule: sealed_slot_2,
            ttl_secs: 3600,
            max_opens: None,
        })
        .unwrap();
    // Wrong revoke token fails closed.
    assert_eq!(
        client
            .revoke_share_capsule(&created_2.share_id, &[0xFFu8; 32])
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareLinkExpiredOrRevoked
    );
    client
        .revoke_share_capsule(&created_2.share_id, &slot_2.revoke_token)
        .expect("revoke share with valid capability token");
    assert_eq!(
        client
            .fetch_public_share_capsule(&created_2.share_id)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareLinkExpiredOrRevoked
    );

    // Create a third slot share and cascade-revoke it client-side (zero server object index).
    let slot_3 =
        derive_deterministic_share_slot(&cap_root, bucket, "shared/doc.txt", "", 3).unwrap();
    let sealed_slot_3 =
        seal_share_capsule_v1(&capsule_val, &capsule_key, &slot_3.share_id).unwrap();
    let created_3 = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            capsule_id_token: *slot_3.capsule_id_token,
            revoke_verifier: slot_3.revoke_verifier,
            sealed_capsule: sealed_slot_3,
            ttl_secs: 3600,
            max_opens: None,
        })
        .unwrap();
    let revoked_count =
        cascade_revoke_object_share_links(&client, &cap_root, bucket, "shared/doc.txt", &[""]);
    assert_eq!(revoked_count, 1);
    assert_eq!(
        client
            .fetch_public_share_capsule(&created_3.share_id)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareLinkExpiredOrRevoked
    );

    // 5. Security hardening on `fetch_public_share_capsule_from_endpoint`:
    //    - Path traversal `share_id` rejected before network
    //    - `302` redirect rejected (`Policy::none()`)
    //    - `> 8 KiB` oversized response rejected with `ShareCapsuleInvalid`
    assert_eq!(
        fetch_public_share_capsule_from_endpoint(
            &server.endpoint(),
            "../metrics",
            DEFAULT_CONTROL_PLANE_TIMEOUT,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    server.with_store(|store: &mut MockS3Store| {
        store.queued_responses.push_back(
            MockHttpResponse::status(302).with_header("Location", "http://169.254.169.254/latest"),
        );
    });
    assert_eq!(
        fetch_public_share_capsule_from_endpoint(
            &server.endpoint(),
            "sh_redirect_test",
            DEFAULT_CONTROL_PLANE_TIMEOUT,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InvalidEndpoint
    );

    server.with_store(|store: &mut MockS3Store| {
        store
            .queued_responses
            .push_back(MockHttpResponse::status(200).with_body(vec![b'S'; 9_000]));
    });
    assert_eq!(
        fetch_public_share_capsule_from_endpoint(
            &server.endpoint(),
            "sh_oversized_test",
            DEFAULT_CONTROL_PLANE_TIMEOUT,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // Accidental `<share_id>#<43-char-capsule_key>` passed into `validate_share_id` /
    // `fetch_public_share_capsule_from_endpoint` must NEVER echo the `#fragment` secret!
    let accidental_secret = "K7gNU3sdo-OL0wNhqoVWhr3g6s1xYv72ol_pe_Unols";
    let smuggled_id = format!("sh_123#{accidental_secret}");
    let id_err = fetch_public_share_capsule_from_endpoint(
        &server.endpoint(),
        &smuggled_id,
        DEFAULT_CONTROL_PLANE_TIMEOUT,
        None,
    )
    .unwrap_err();
    assert_eq!(id_err.code, S3nomiErrorCode::ShareCapsuleInvalid);
    assert!(
        !id_err.message.contains(accidental_secret),
        "validate_share_id must never echo #fragment secrets: {}",
        id_err.message
    );

    // Oversized non-2xx error body (`64 KiB` > `8 KiB`) is bounded cleanly without OOM, and
    // `429` transient slow-down retries with jittered backoff before succeeding on attempt 2.
    server.with_store(|store: &mut MockS3Store| {
        store
            .queued_responses
            .push_back(MockHttpResponse::status(410).with_body(vec![b'X'; 65_536]));
    });
    let big_err = fetch_public_share_capsule_from_endpoint(
        &server.endpoint(),
        "sh_big_410",
        DEFAULT_CONTROL_PLANE_TIMEOUT,
        None,
    )
    .unwrap_err();
    assert_eq!(big_err.code, S3nomiErrorCode::ShareLinkExpiredOrRevoked);
    assert!(big_err.message.len() <= 9_000);

    server.with_store(|store: &mut MockS3Store| {
        store
            .queued_responses
            .push_back(MockHttpResponse::status(429).with_json(r#"{"error":"TooManyRequests"}"#));
        store.queued_responses.push_back(
            MockHttpResponse::status(200)
                .with_header("Content-Type", "application/octet-stream")
                .with_body(sealed_capsule.clone()),
        );
    });
    let t0 = std::time::Instant::now();
    let retried_ok = fetch_public_share_capsule_from_endpoint(
        &server.endpoint(),
        "sh_rate_limited",
        DEFAULT_CONTROL_PLANE_TIMEOUT,
        None,
    )
    .expect("429 backoff retry should succeed on attempt 2");
    assert_eq!(retried_ok, sealed_capsule);
    assert!(
        t0.elapsed() >= std::time::Duration::from_millis(80),
        "429 retry must apply exponential backoff delay"
    );

    // Pre-set cancellation flag aborts immediately with `S3nomiErrorCode::Cancelled`.
    let cancelled = std::sync::atomic::AtomicBool::new(true);
    assert_eq!(
        fetch_public_share_capsule_from_endpoint(
            &server.endpoint(),
            "sh_cancelled",
            DEFAULT_CONTROL_PLANE_TIMEOUT,
            Some(&cancelled),
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::Cancelled
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod share_links_proptests {
    use super::*;
    use crate::crypto_v3::{
        EnvelopeHeaderV3, V3WireLayout, KDF_PROFILE_ARGON2ID_64MIB, MAX_STREAM_CHUNK_SHIFT,
        MIN_STREAM_CHUNK_SHIFT,
    };
    use proptest::prelude::*;
    use zeroize::Zeroizing;

    fn non_zero_key_32() -> impl Strategy<Value = [u8; 32]> {
        any::<[u8; 32]>().prop_map(|mut k| {
            if k == [0u8; 32] {
                k[0] = 0x01;
            }
            k
        })
    }

    fn non_zero_token_24() -> impl Strategy<Value = [u8; SHARE_ID_TOKEN_LEN]> {
        any::<[u8; SHARE_ID_TOKEN_LEN]>().prop_map(|mut t| {
            if t == [0u8; SHARE_ID_TOKEN_LEN] {
                t[0] = 0x01;
            }
            t
        })
    }

    fn arb_committed_datamap() -> impl Strategy<Value = String> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            1024usize..=65536,
        )
            .prop_map(|(h0, h1, h2, sz)| {
                let mut c0 = self_encryption::ChunkInfo {
                    index: 0,
                    src_size: sz,
                    ..Default::default()
                };
                c0.dst_hash.0 = h0;
                c0.src_hash.0 = h1;
                let mut c1 = self_encryption::ChunkInfo {
                    index: 1,
                    src_size: sz,
                    ..Default::default()
                };
                c1.dst_hash.0 = h1;
                c1.src_hash.0 = h2;
                let mut c2 = self_encryption::ChunkInfo {
                    index: 2,
                    src_size: sz,
                    ..Default::default()
                };
                c2.dst_hash.0 = h2;
                c2.src_hash.0 = h0;
                let dm = self_encryption::DataMap::new(vec![c0, c1, c2]);
                format!(
                    "autonomi://{}",
                    serde_json::to_string(&dm).expect("serialize DataMap")
                )
            })
    }

    fn arb_hostile_display_filename() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            "[\\x00-\\x1f/\\\\. \u{061c}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2066}-\u{2069}\u{00ad}\u{feff}\u{e0041}\u{00a0}\u{3000}a-zA-Z0-9é🦀]{0,360}",
            "(\\.\\.|\\.)(\u{00a0}| )*[a-z]{0,10}(\\.tar\\.gz|\\.txt)?",
            "[a-zé🦀]{240,300}\\.(tar\\.gz|bin|txt)",
            any::<String>().prop_map(|s| format!("dir/a\x1b]0;hdr/evil\x07\x1b[31m\u{009b}2J{s}\u{e0041}")),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_share_capsule_v3_subkey_and_raw_ciphertext_roundtrip_and_tamper_rejection(
            capsule_key in non_zero_key_32(),
            id_token in non_zero_token_24(),
            other_id_token in non_zero_token_24(),
            payload_key in non_zero_key_32(),
            chunk_shift in MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT,
            extra_chunks in 0u64..=3,
            tail_plain in 0u64..=65_536,
            use_raw in any::<bool>(),
            raw_etag in any::<Option<[u8; 32]>>(),
            raw_file_len in 0u64..=u64::MAX,
            datamap in arb_committed_datamap(),
            exp_offset_ms in prop::option::of(1u64..=86_400_000),
            display_filename in prop::option::of(arb_hostile_display_filename()),
            wire_bit in any::<usize>(),
            key_bit in 0usize..256,
            digest_bit in 0usize..256,
        ) {
            let chunk_plain = 1u64 << (chunk_shift as u64);
            let plaintext_size = if extra_chunks == 0 {
                tail_plain.min(chunk_plain)
            } else {
                extra_chunks * chunk_plain + tail_plain.clamp(1, chunk_plain)
            };
            let v3_probe_hdr = EnvelopeHeaderV3 {
                kdf_profile: KDF_PROFILE_ARGON2ID_64MIB,
                chunk_shift,
                salt: [0u8; 16],
                base_nonce: [0u8; 8],
            };
            let total_chunks = if plaintext_size == 0 {
                1u64
            } else {
                plaintext_size.div_ceil(chunk_plain)
            };
            let v3_wire_len = 32u64 + plaintext_size + total_chunks * 16;
            let layout = V3WireLayout::compute(v3_probe_hdr, v3_wire_len)
                .expect("synthetic v3 wire len must be valid");
            prop_assert_eq!(layout.total_plaintext_len, plaintext_size);

            let (file_length, payload_mode) = if use_raw {
                (
                    raw_file_len,
                    SharePayloadMode::RawCiphertext {
                        expected_blake3_etag: raw_etag,
                    },
                )
            } else {
                (
                    v3_wire_len,
                    SharePayloadMode::V3Subkey {
                        payload_key: Zeroizing::new(payload_key),
                        plaintext_size,
                    },
                )
            };

            let share_id = derive_share_id_from_token(&id_token).unwrap();
            let base_now_ms = 1_760_000_000_000u64;
            let expires_at_unix_ms = exp_offset_ms.map(|d| base_now_ms + d);
            let datamap_root_blake3 =
                compute_datamap_root_blake3_for_uri(&datamap, file_length).unwrap();

            let capsule = ShareCapsuleV1 {
                data_map: datamap.clone(),
                file_length,
                expires_at_unix_ms,
                datamap_root_blake3,
                display_filename: display_filename.clone(),
                payload_mode: payload_mode.clone(),
            };

            let sealed = seal_share_capsule_v1(&capsule, &capsule_key, &share_id)
                .expect("valid ShareCapsuleV1 must seal");
            prop_assert!((SHARE_CAPSULE_MIN_WIRE_BYTES..=SHARE_CAPSULE_MAX_WIRE_BYTES).contains(&sealed.len()));
            prop_assert_eq!(&sealed[..4], &SHARE_CAPSULE_MAGIC_V1);

            let fragment_token = encode_capsule_fragment_token(&capsule_key).unwrap();
            prop_assert_eq!(fragment_token.len(), SHARE_CAPSULE_FRAGMENT_TOKEN_LEN);

            let unsealed = unseal_share_capsule_from_fragment(
                &sealed,
                &share_id,
                &fragment_token,
                base_now_ms,
            )
            .expect("valid fragment must unseal ShareCapsuleV1");
            prop_assert_eq!(unsealed.data_map.as_str(), datamap.as_str());
            prop_assert_eq!(unsealed.file_length, file_length);
            prop_assert_eq!(unsealed.expires_at_unix_ms, expires_at_unix_ms);
            prop_assert_eq!(unsealed.datamap_root_blake3, datamap_root_blake3);
            prop_assert_eq!(unsealed.batch_offset(), 0);
            let expected_display = sanitize_share_display_filename(display_filename.as_deref());
            prop_assert_eq!(unsealed.display_filename.as_deref(), expected_display.as_deref());
            prop_assert_eq!(&unsealed.payload_mode, &payload_mode);

            // Client expiry enforcement: unsealing at `now_unix_ms >= exp_ms` rejects with ShareLinkExpiredOrRevoked.
            if let Some(exp_ms) = expires_at_unix_ms {
                prop_assert_eq!(
                    unseal_share_capsule_from_fragment(&sealed, &share_id, &fragment_token, exp_ms)
                        .unwrap_err()
                        .code,
                    S3nomiErrorCode::ShareLinkExpiredOrRevoked
                );
            }

            // share_id AAD mismatch rejection (whenever `other_id_token != id_token`).
            let other_share_id = derive_share_id_from_token(&other_id_token).unwrap();
            if other_share_id != share_id {
                prop_assert_eq!(
                    unseal_share_capsule_v1(&sealed, &capsule_key, &other_share_id, base_now_ms)
                        .unwrap_err()
                        .code,
                    S3nomiErrorCode::ShareCapsuleInvalid
                );
            }

            // 1-bit mutation in `datamap_root_blake3` fails validation on seal.
            let mut bad_digest = datamap_root_blake3;
            bad_digest[digest_bit / 8] ^= 1u8 << (digest_bit % 8);
            let mut bad_digest_capsule = capsule.clone();
            bad_digest_capsule.datamap_root_blake3 = bad_digest;
            prop_assert_eq!(
                seal_share_capsule_v1(&bad_digest_capsule, &capsule_key, &share_id)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::ShareCapsuleInvalid
            );

            // 1-bit mutation anywhere in wire envelope fails AEAD authentication or envelope check.
            let mut tampered = sealed.clone();
            let bit = wire_bit % (tampered.len() * 8);
            tampered[bit / 8] ^= 1u8 << (bit % 8);
            prop_assert_eq!(
                unseal_share_capsule_v1(&tampered, &capsule_key, &share_id, base_now_ms)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::ShareCapsuleInvalid
            );

            // 1-bit mutation in capsule_key fails AEAD authentication (or zero-key check).
            let mut wrong_key = capsule_key;
            wrong_key[key_bit / 8] ^= 1u8 << (key_bit % 8);
            prop_assert_eq!(
                unseal_share_capsule_v1(&sealed, &wrong_key, &share_id, base_now_ms)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::ShareCapsuleInvalid
            );
        }

        #[test]
        fn prop_share_capsule_wire_size_ceiling_enforced(oversize in 4060usize..=4300) {
            let capsule_key = [0x11u8; 32];
            let share_id = "sh_oversize_test_000000000000000000";
            let dm = format!("autonomi://{}", "a".repeat(oversize));
            let oversized_capsule = ShareCapsuleV1 {
                data_map: dm.clone(),
                file_length: 48,
                expires_at_unix_ms: None,
                datamap_root_blake3: compute_datamap_root_blake3_for_uri(&dm, 48).unwrap(),
                display_filename: Some("test.bin".to_string()),
                payload_mode: SharePayloadMode::RawCiphertext {
                    expected_blake3_etag: None,
                },
            };
            prop_assert_eq!(
                seal_share_capsule_v1(&oversized_capsule, &capsule_key, share_id)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::ShareCapsuleInvalid
            );
        }

        #[test]
        fn prop_display_filename_sanitization_unicode_bidi_and_idempotence(
            raw in arb_hostile_display_filename(),
        ) {
            if let Some(clean) = sanitize_share_display_filename(Some(&raw)) {
                prop_assert!(!clean.is_empty());
                prop_assert!(clean.len() <= MAX_SHARE_DISPLAY_FILENAME_BYTES);
                prop_assert_ne!(&clean, ".");
                prop_assert_ne!(&clean, "..");
                prop_assert!(!clean.contains('/'));
                prop_assert!(!clean.contains('\\'));
                prop_assert!(!clean.ends_with('.'));
                let has_forbidden = clean.chars().any(|c| {
                    c.is_control()
                        || crate::s3_utils::is_unicode_bidi_control(c)
                        || crate::s3_utils::is_zero_width_spoof_char(c)
                });
                prop_assert!(!has_forbidden);
                prop_assert!(!clean.ends_with(|c: char| c.is_whitespace()));
                let re_sanitized = sanitize_share_display_filename(Some(&clean));
                prop_assert_eq!(
                    re_sanitized.as_deref(),
                    Some(clean.as_str()),
                    "sanitized filename must be strictly idempotent"
                );
            }
        }
    }
}

#[test]
fn parses_share_link_urls_and_redacts_fragment_secrets() {
    let key_tok = "K7gNU3sdo-OL0wNhqoVWhr3g6s1xYv72ol_pe_Unols";
    let share_id = "sh_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";

    let https_parsed = parse_share_link_url(
        &format!("https://share.s3nomi.net/s/{share_id}#{key_tok}"),
        None,
    )
    .expect("parse valid https share URL");
    assert_eq!(
        https_parsed.share_origin.as_deref(),
        Some("https://share.s3nomi.net")
    );
    assert_eq!(https_parsed.share_id, share_id);
    assert_eq!(https_parsed.fragment_token, key_tok);
    assert!(!https_parsed.is_deep_link);
    assert!(!format!("{https_parsed:?}").contains(key_tok));
    assert!(format!("{https_parsed:?}").contains("***REDACTED***"));

    let deep_parsed = parse_share_link_url(
        &format!("s3nomi://share/{share_id}#{key_tok}"),
        Some("https://gw.s3nomi.net/"),
    )
    .expect("parse s3nomi://share deep link with explicit origin");
    assert_eq!(
        deep_parsed.share_origin.as_deref(),
        Some("https://gw.s3nomi.net")
    );
    assert_eq!(deep_parsed.share_id, share_id);
    assert!(deep_parsed.is_deep_link);

    // Rejects remote http://, IMDS/SSRF, userinfo, missing fragment, bad share_id without leaking key_tok.
    for bad in [
        format!("http://remote.example.com/s/{share_id}#{key_tok}"),
        format!("https://user:pass@share.s3nomi.net/s/{share_id}#{key_tok}"),
        format!("https://169.254.169.254/s/{share_id}#{key_tok}"),
        format!("https://share.s3nomi.net/s/{share_id}"),
        format!("https://share.s3nomi.net/s/bad_id#{key_tok}"),
        format!("s3nomi://share/{share_id}#{key_tok}"),
    ] {
        let origin_arg = if bad.starts_with("s3nomi://") {
            Some("http://169.254.169.254")
        } else {
            None
        };
        let err = parse_share_link_url(&bad, origin_arg).unwrap_err();
        assert!(
            !err.message.contains(key_tok),
            "parse_share_link_url error must never leak #fragment secret: {}",
            err.message
        );
    }
}

#[test]
fn native_share_open_roundtrip_handles_v3_raw_takedown_and_status_probe() {
    use crate::api::client::CreatedShareLink;

    let server = TestS3Server::start();
    server.set_shares_eligible(true);
    let bucket = "native-share-35-3";
    let pass = "NativeSharePass353!2026";
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "dev-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_SHARE_TEST".to_string(),
        secret_key: "SECRET_SHARE_TEST".to_string(),
        passphrase: pass.to_string(),
    });
    session.set_object_path_encryption_mode(
        crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
    );
    assert!(session.verify_and_connect().unwrap().is_connected);

    // 1. Upload standalone S3N\x03 object via session options and mint share link (including filename).
    let plain_payload = b"Zero-knowledge native share receiver plaintext 35.3!".repeat(24);
    let temp_dir =
        std::env::temp_dir().join(format!("s3nomi_35_3_share_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    session
        .set_downloads_dir_override(Some(temp_dir.to_string_lossy().to_string()))
        .unwrap();

    let uploaded = session
        .upload_object_with_options(
            "reports/briefing.txt".to_string(),
            plain_payload.clone(),
            true,
            true,
            None,
        )
        .expect("standalone sync upload");
    assert!(uploaded.is_standalone);

    // Store real Autonomi DataMap + encrypted chunks in InMemorySelfEncFetcher and update gateway record.
    let wire_bytes = server.with_store(|store: &mut MockS3Store| {
        store
            .get_object(bucket, "reports/briefing.txt")
            .unwrap()
            .bytes
            .clone()
    });
    let (v3_dm_uri, v3_fetcher) = InMemorySelfEncFetcher::from_payload(&wire_bytes);
    server.with_store(|store: &mut MockS3Store| {
        let obj = store
            .get_object_mut(bucket, "reports/briefing.txt")
            .unwrap();
        obj.datamap = v3_dm_uri.clone();
        obj.standalone = true;
        obj.batch_offset = 0;
        obj.file_length = wire_bytes.len() as u64;
    });

    let created_res = mint_and_register_object_share_link(
        &session,
        "reports/briefing.txt",
        Some(bucket.to_string()),
        true,
        Some(3600),
        Some(2),
        false,
        None,
    )
    .expect("mint and register V3Subkey share link");
    assert!(!created_res.is_raw_ciphertext);
    assert_eq!(
        created_res.display_filename.as_deref(),
        Some("briefing.txt")
    );
    assert_eq!(created_res.output_size_bytes, plain_payload.len() as u64);
    assert!(!format!("{created_res:?}").contains(created_res.share_url.split('#').nth(1).unwrap()));

    let frb_created = CreatedShareLink {
        share_id: created_res.share_id.clone(),
        bucket: created_res.bucket.clone(),
        key: created_res.key.clone(),
        share_url: created_res.share_url.clone(),
        deep_link_url: created_res.deep_link_url.clone(),
        created_at_ms: created_res.created_at_ms,
        expires_at_ms: created_res.expires_at_ms,
        max_opens: created_res.max_opens,
        is_raw_ciphertext: created_res.is_raw_ciphertext,
        has_verified_blake3_etag: created_res.has_verified_blake3_etag,
        display_filename: created_res.display_filename.clone(),
        output_size_bytes: created_res.output_size_bytes,
    };
    let frag = created_res.share_url.split('#').nth(1).unwrap();
    assert!(!format!("{frb_created:?}").contains(frag));

    // 2. Fetch and unseal via URL (1st open of 2), then stream via OOB fetcher to AtomicPartFile Downloads dir!
    let unsealed = fetch_and_unseal_share_link(&created_res.share_url, None, None)
        .expect("fetch_and_unseal_share_link V3Subkey");
    let tampered_capsule = unsealed.capsule.clone();
    let dl_outcome = download_unsealed_share_with_fetcher_to_downloads_dir(
        &unsealed,
        &v3_fetcher,
        &temp_dir.to_string_lossy(),
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("download V3Subkey share via OOB fetcher");
    let saved_path = dl_outcome.committed_path.expect("committed path");
    assert_eq!(std::fs::read(&saved_path).unwrap(), plain_payload);

    // 3. Legal takedown (HTTP 451) + AdminDisabled listing surface + Revocation!
    server.with_store(|store: &mut MockS3Store| {
        assert!(store.disable_share_legal(&created_res.share_id, true));
    });
    let err_451 = fetch_and_unseal_share_link(&created_res.share_url, None, None).unwrap_err();
    assert_eq!(err_451.code, S3nomiErrorCode::ShareLinkExpiredOrRevoked);
    assert!(err_451.message.contains("451"));

    // Active capability-authenticated POST /_s3nomi/shares/status surfaces admin_disabled = true.
    let listed = list_object_share_links_for_session(
        &session,
        Some("reports/briefing.txt"),
        Some(bucket.to_string()),
    )
    .expect("list object share links with admin_disabled via capability probe");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].admin_disabled);
    assert_eq!(listed[0].share_id, created_res.share_id);

    let probe_client = S3HttpClient::new(
        server.endpoint(),
        "AKIA_SHARE_TEST".into(),
        "SECRET_SHARE_TEST".into(),
    );
    let dummy_probes = [crate::s3_client::ShareStatusProbe {
        share_id: created_res.share_id.clone(),
        revoke_token: [0x5Au8; 32],
    }];

    // Direct capability probe returns admin_disabled when server reports canonical status.
    server.with_store(|store: &mut MockS3Store| {
        store.queued_responses.push_back(
            MockHttpResponse::status(200).with_json(format!(
                r#"{{"results":[{{"share_id":"{}","status":"admin_disabled","created_day_utc":20000,"open_count":1,"max_opens":2}}]}}"#,
                created_res.share_id
            )),
        );
    });
    let probed_disabled = probe_client
        .probe_share_capsule_statuses(&dummy_probes)
        .expect("probe share capsule statuses with admin_disabled");
    assert_eq!(probed_disabled.len(), 1);
    assert_eq!(probed_disabled[0].status, "admin_disabled");

    // Dead aliases (admin_disabled_legal, disabled_legal, is_admin_disabled) are ignored,
    // and signed negative / invalid string u64 fields fail closed.
    server.with_store(|store: &mut MockS3Store| {
        store.queued_responses.push_back(
            MockHttpResponse::status(200).with_json(format!(
                r#"{{"results":[{{"share_id":"{}","status":"active","created_day_utc":20000,"open_count":1,"admin_disabled_legal":true,"disabled_legal":true,"is_admin_disabled":true}}]}}"#,
                created_res.share_id
            )),
        );
    });
    let probed_alias = probe_client
        .probe_share_capsule_statuses(&dummy_probes)
        .expect("dead aliases must not override status");
    assert_eq!(probed_alias.len(), 1);
    assert_eq!(probed_alias[0].status, "active");

    // Negative open_count clamps to 0 under deserialize_non_negative_u64;
    // non-integer strings fail closed.
    server.with_store(|store: &mut MockS3Store| {
        store
            .queued_responses
            .push_back(MockHttpResponse::status(200).with_json(format!(
                r#"{{"results":[{{"share_id":"{}","status":"active","open_count":-5}}]}}"#,
                created_res.share_id
            )));
    });
    let clamped = probe_client
        .probe_share_capsule_statuses(&dummy_probes)
        .expect("negative open_count clamps to 0 via deserialize_non_negative_u64");
    assert_eq!(clamped[0].open_count, 0);

    for bad_num in ["\"not-a-number\"", "\"\""] {
        server.with_store(|store: &mut MockS3Store| {
            store
                .queued_responses
                .push_back(MockHttpResponse::status(200).with_json(format!(
                r#"{{"results":[{{"share_id":"{}","status":"active","open_count":{bad_num}}}]}}"#,
                created_res.share_id
            )));
        });
        assert!(
            probe_client
                .probe_share_capsule_statuses(&dummy_probes)
                .is_err(),
            "malformed open_count ({bad_num}) must fail closed"
        );
    }

    // HTTP 500 from POST /_s3nomi/shares/status propagates immediately as an error.
    server.with_store(|store: &mut MockS3Store| {
        store.queued_responses.push_back(
            MockHttpResponse::status(500)
                .with_json(r#"{"code":"InternalError","message":"status backend failure"}"#),
        );
    });
    let err_500 = probe_client
        .probe_share_capsule_statuses(&dummy_probes)
        .expect_err("HTTP 500 from POST /_s3nomi/shares/status must propagate");
    assert!(
        err_500.message.contains("500"),
        "expected HTTP 500 error context, got: {}",
        err_500.message
    );

    // 4. Native deep-link receiver WITHOUT S3 credentials/vault key (`ConnectionView` zero-browser P2P).
    server.with_store(|store: &mut MockS3Store| {
        assert!(store.disable_share_legal(&created_res.share_id, false));
    });
    let deep_url = format!("s3nomi://share/{}#{frag}", created_res.share_id);
    let deep_unsealed = fetch_and_unseal_share_link(&deep_url, Some(&server.endpoint()), None)
        .expect("fetch_and_unseal_share_link via s3nomi://share/ deep link");
    let custom_out = temp_dir.join("deep_link_received.txt");
    let deep_outcome = download_unsealed_share_with_fetcher_to_path(
        &deep_unsealed,
        &v3_fetcher,
        &custom_out.to_string_lossy(),
        false,
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("download via s3nomi:// deep link");
    assert_eq!(
        deep_outcome.output_bytes_written,
        plain_payload.len() as u64
    );
    assert_eq!(std::fs::read(&custom_out).unwrap(), plain_payload);

    // 3rd open exceeds max_opens = 2 -> 410 Gone.
    let err_410 = fetch_and_unseal_share_link(&created_res.share_url, None, None).unwrap_err();
    assert_eq!(err_410.code, S3nomiErrorCode::ShareLinkExpiredOrRevoked);

    // 5. External RawCiphertext object: rejected with NonV3BespokeCiphertext until allow_raw_ciphertext = true.
    let raw_external = b"age-encryption.org/v1\n-> X25519 bespoke encrypted archive\n".repeat(12);
    let raw_blake3 = blake3::hash(&raw_external).to_hex().to_string();
    let (raw_dm_uri, raw_fetcher) = InMemorySelfEncFetcher::from_payload(&raw_external);
    server.with_store(|store: &mut MockS3Store| {
        let mut obj = StoredMockObject::new(
            "external/backup.age",
            raw_external.clone(),
            raw_dm_uri.clone(),
        );
        obj.etag = raw_blake3.clone();
        obj.standalone = true;
        obj.batch_offset = 0;
        obj.file_length = raw_external.len() as u64;
        store.put_object_record(bucket, obj);
    });
    let prompt_err = mint_and_register_object_share_link(
        &session,
        "external/backup.age",
        Some(bucket.to_string()),
        false,
        None,
        None,
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(prompt_err.code, S3nomiErrorCode::NonV3BespokeCiphertext);

    let raw_created = mint_and_register_object_share_link(
        &session,
        "external/backup.age",
        Some(bucket.to_string()),
        false,
        None,
        Some(1),
        true,
        None,
    )
    .expect("mint RawCiphertext share link after explicit confirmation");
    assert!(raw_created.is_raw_ciphertext);
    assert!(raw_created.has_verified_blake3_etag);
    assert_eq!(raw_created.display_filename, None);

    let raw_unsealed = fetch_and_unseal_share_link(&raw_created.share_url, None, None)
        .expect("fetch RawCiphertext share");
    assert_eq!(
        raw_unsealed.suggested_filename(),
        "shared-object.s3nomi-enc"
    );
    let raw_dl = download_unsealed_share_with_fetcher_to_downloads_dir(
        &raw_unsealed,
        &raw_fetcher,
        &temp_dir.to_string_lossy(),
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("download RawCiphertext verifying BLAKE3 ETag");
    assert!(raw_dl.verified_blake3_etag);
    assert_eq!(
        std::fs::read(raw_dl.committed_path.unwrap()).unwrap(),
        raw_external
    );

    // 6. Revoke share link via session.
    revoke_object_share_link_for_session(&session, &created_res.share_id, Some(bucket.to_string()))
        .expect("revoke share link");

    // 7. Native OOB receiver on dead loopback gateway fails with OutOfBandUdpBlocked (0 GetObject fallback!).
    let dead_unsealed = UnsealedShareHandle {
        share_id: "sh_oob_blocked_test_000000000000".to_string(),
        share_origin: "http://127.0.0.1:19999".to_string(),
        capsule: ShareCapsuleV1 {
            data_map: v3_dm_uri,
            file_length: wire_bytes.len() as u64,
            expires_at_unix_ms: None,
            datamap_root_blake3: compute_datamap_root_blake3_for_uri(
                &server.with_store(|s| {
                    s.get_object(bucket, "reports/briefing.txt")
                        .unwrap()
                        .datamap
                        .clone()
                }),
                wire_bytes.len() as u64,
            )
            .unwrap(),
            display_filename: Some("briefing.txt".to_string()),
            payload_mode: SharePayloadMode::v3_subkey_zeroizing(
                [0x11u8; 32],
                plain_payload.len() as u64,
            ),
        },
    };
    server.take_requests();
    let udp_err = download_unsealed_share_oob_to_downloads_dir(
        &dead_unsealed,
        &temp_dir.to_string_lossy(),
        &[],
        None,
    )
    .unwrap_err();
    assert_eq!(udp_err.code, S3nomiErrorCode::OutOfBandUdpBlocked);
    assert!(
        server.take_requests().is_empty(),
        "Native share receiver must never fall back to gateway GetObject"
    );

    // 8. Mismatched capsule plaintext_size fails BEFORE committing AtomicPartFile (0 committed files, 0 .s3nomi.part leftovers).
    let mismatch_dir = temp_dir.join("size_mismatch_check");
    std::fs::create_dir_all(&mismatch_dir).unwrap();
    let mismatch_target = mismatch_dir.join("tampered_size.txt");
    let mut tampered_unsealed = UnsealedShareHandle {
        share_id: created_res.share_id.clone(),
        share_origin: server.endpoint(),
        capsule: tampered_capsule,
    };
    if let SharePayloadMode::V3Subkey {
        ref mut plaintext_size,
        ..
    } = tampered_unsealed.capsule.payload_mode
    {
        *plaintext_size = plaintext_size.saturating_add(64);
    }
    let mismatch_err = download_unsealed_share_with_fetcher_to_path(
        &tampered_unsealed,
        &v3_fetcher,
        &mismatch_target.to_string_lossy(),
        false,
        OobRangeRetryPolicy::default(),
        None,
    )
    .unwrap_err();
    assert_eq!(mismatch_err.code, S3nomiErrorCode::AeadDecryptionFailed);
    assert!(
        !mismatch_target.exists(),
        "Target file must NOT be committed on size mismatch"
    );
    let dl_mismatch_err = download_unsealed_share_with_fetcher_to_downloads_dir(
        &tampered_unsealed,
        &v3_fetcher,
        &mismatch_dir.to_string_lossy(),
        OobRangeRetryPolicy::default(),
        None,
    )
    .unwrap_err();
    assert_eq!(dl_mismatch_err.code, S3nomiErrorCode::AeadDecryptionFailed);
    let leftover_entries: Vec<_> = std::fs::read_dir(&mismatch_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftover_entries.is_empty(),
        "Mismatched share download must drop AtomicPartFile uncommitted with 0 leftover files, found: {leftover_entries:?}"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn official_share_origin_defaults_to_s3nomi_link_and_preserves_loopback() {
    assert_eq!(
        crate::share_links::native_open::resolve_share_origin("https://s3.s3nomi.net", None)
            .expect("official endpoint"),
        "https://s3nomi.link"
    );
    assert_eq!(
        crate::share_links::native_open::resolve_share_origin("https://www.s3nomi.net", None)
            .expect("www official endpoint"),
        "https://s3nomi.link"
    );
    assert_eq!(
        crate::share_links::native_open::resolve_share_origin("http://127.0.0.1:9000", None)
            .expect("loopback endpoint"),
        "http://127.0.0.1:9000"
    );
    assert_eq!(
        crate::share_links::native_open::resolve_share_origin(
            "https://s3.s3nomi.net",
            Some("https://www.s3nomi.link"),
        )
        .expect("explicit www override"),
        "https://s3nomi.link"
    );
}

#[test]
fn child_datamap_share_capsule_mints_and_verifies_without_udp_unwrap() {
    let large_len = 3 * self_encryption::MAX_CHUNK_SIZE + 250_000;
    let payload: Vec<u8> = (0..large_len)
        .map(|i| ((i.wrapping_mul(29) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let (child_uri, fetcher) = InMemorySelfEncFetcher::from_payload(&payload);
    let parsed_child = crate::oob_read::parse_autonomi_datamap_uri(&child_uri).unwrap();
    assert!(parsed_child.is_child(), "fixture must be a Child DataMap");

    let digest = compute_datamap_root_blake3_for_uri(&child_uri, large_len as u64)
        .expect("Child DataMap digest must succeed without UDP unwrap");
    let coords = ShareMintCoordinates {
        data_map: child_uri.clone(),
        is_standalone: true,
        batch_offset: 0,
        file_length: large_len as u64,
        etag: None,
    };
    let minted = mint_share_capsule_from_header_probe(
        &coords,
        large_len as u64,
        Some(digest),
        &payload[..32],
        None,
        true,
        Some("large.bin"),
        Some(3600),
    )
    .expect("HTTPS header-probe mint must succeed for > 12 MiB Child DataMap");
    assert_eq!(minted.datamap_root_blake3, digest);

    let now_ms = crate::utc_time::now_unix_millis().max(0) as u64;
    let unsealed = unseal_share_capsule_from_fragment(
        &minted.sealed_capsule,
        &minted.share_id,
        &minted.fragment_token,
        now_ms,
    )
    .expect("unseal Child DataMap capsule");
    let temp_dir = std::env::temp_dir().join(format!("s3nomi-child-share-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let handle = UnsealedShareHandle {
        share_id: minted.share_id,
        share_origin: "https://s3nomi.link".to_string(),
        capsule: unsealed,
    };
    let outcome = download_unsealed_share_with_fetcher_to_downloads_dir(
        &handle,
        &fetcher,
        &temp_dir.to_string_lossy(),
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("stream Child DataMap share verified by Child commitment");
    assert_eq!(outcome.output_bytes_written, large_len as u64);
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn tampered_child_datamap_commitment_fails_closed_before_wrapper_chunk_fetches() {
    let large_len = 3 * self_encryption::MAX_CHUNK_SIZE + 250_000;
    let payload: Vec<u8> = (0..large_len)
        .map(|i| ((i.wrapping_mul(31) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let (child_uri, fetcher) = InMemorySelfEncFetcher::from_payload(&payload);
    let real_digest = compute_datamap_root_blake3_for_uri(&child_uri, large_len as u64)
        .expect("compute Child DataMap digest");
    let mut wrong_digest = real_digest;
    wrong_digest[0] ^= 0xFF;

    let coords = ShareMintCoordinates {
        data_map: child_uri,
        is_standalone: true,
        batch_offset: 0,
        file_length: large_len as u64,
        etag: None,
    };
    let minted = mint_share_capsule_from_header_probe(
        &coords,
        large_len as u64,
        Some(real_digest),
        &payload[..32],
        None,
        true,
        Some("tampered.bin"),
        Some(3600),
    )
    .expect("mint capsule with real Child digest");
    let now_ms = crate::utc_time::now_unix_millis().max(0) as u64;
    let mut unsealed = unseal_share_capsule_from_fragment(
        &minted.sealed_capsule,
        &minted.share_id,
        &minted.fragment_token,
        now_ms,
    )
    .expect("unseal capsule");
    unsealed.datamap_root_blake3 = wrong_digest;
    let temp_dir =
        std::env::temp_dir().join(format!("s3nomi-tampered-child-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let handle = UnsealedShareHandle {
        share_id: minted.share_id,
        share_origin: "https://s3nomi.link".to_string(),
        capsule: unsealed,
    };
    let fetches_before = fetcher.calls();
    let err = download_unsealed_share_with_fetcher_to_downloads_dir(
        &handle,
        &fetcher,
        &temp_dir.to_string_lossy(),
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect_err("tampered Child DataMap commitment must fail closed");
    assert_eq!(
        err.code,
        crate::errors::S3nomiErrorCode::ShareCapsuleInvalid
    );
    assert_eq!(
        fetcher.calls(),
        fetches_before,
        "must reject mismatched Child DataMap before fetching any wrapper chunks"
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn share_mint_rejects_swapped_v3_header_from_gateway_range_before_subkey_derivation() {
    let server = TestS3Server::start();
    server.set_shares_eligible(true);
    let bucket = "share-swap-detect-bucket";
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "dev-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_SWAP_TEST".to_string(),
        secret_key: "SECRET_SWAP_TEST".to_string(),
        passphrase: "SwapDetectPass!2026".to_string(),
    });
    session.set_object_path_encryption_mode(
        crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
    );
    assert!(session.verify_and_connect().unwrap().is_connected);

    let brochure_plain = b"public brochure plaintext contents for share swap test".repeat(8);
    let secret_plain = b"top secret private vault object plaintext contents!".repeat(8);
    session
        .upload_object_with_options(
            "docs/brochure.pdf".to_string(),
            brochure_plain,
            true,
            true,
            None,
        )
        .expect("upload brochure.pdf");
    session
        .upload_object_with_options(
            "private/secret.pdf".to_string(),
            secret_plain,
            true,
            true,
            None,
        )
        .expect("upload secret.pdf");

    let (secret_wire, secret_bind) = server.with_store(|store: &mut MockS3Store| {
        let obj = store.get_object(bucket, "private/secret.pdf").unwrap();
        (obj.bytes.clone(), obj.s3n_bind.clone())
    });
    let (brochure_dm, _) = InMemorySelfEncFetcher::from_payload(&server.with_store(|store| {
        store
            .get_object(bucket, "docs/brochure.pdf")
            .unwrap()
            .bytes
            .clone()
    }));
    // Subcase A: gateway keeps brochure.pdf's s3n-bind while serving secret.pdf's 32-byte header.
    let orig_brochure_bind = server.with_store(|store: &mut MockS3Store| {
        let obj = store.get_object_mut(bucket, "docs/brochure.pdf").unwrap();
        obj.datamap = brochure_dm.clone();
        obj.standalone = true;
        obj.batch_offset = 0;
        obj.file_length = obj.bytes.len() as u64;
        let orig_bind = obj.s3n_bind.clone();
        obj.bytes[..ENVELOPE_HEADER_LEN].copy_from_slice(&secret_wire[..ENVELOPE_HEADER_LEN]);
        orig_bind
    });
    assert!(orig_brochure_bind.is_some());

    server.take_requests();
    let err_a = mint_and_register_object_share_link(
        &session,
        "docs/brochure.pdf",
        Some(bucket.to_string()),
        true,
        Some(3600),
        Some(1),
        false,
        None,
    )
    .expect_err("swapped v3 header must fail closed");
    assert_eq!(err_a.code, S3nomiErrorCode::ServerObjectSwapDetected);
    assert!(
        server
            .take_requests()
            .iter()
            .all(|r| !(r.method == "POST" && r.path.starts_with("/_s3nomi/shares"))),
        "must issue zero POST /_s3nomi/shares calls on swapped v3 header"
    );

    // Subcase B: gateway swaps BOTH secret.pdf's 32-byte header AND secret.pdf's s3n-bind tag.
    assert!(secret_bind.is_some());
    server.with_store(|store: &mut MockS3Store| {
        let obj = store.get_object_mut(bucket, "docs/brochure.pdf").unwrap();
        obj.s3n_bind = secret_bind.clone();
    });
    server.take_requests();
    let err_b = mint_and_register_object_share_link(
        &session,
        "docs/brochure.pdf",
        Some(bucket.to_string()),
        true,
        Some(3600),
        Some(1),
        false,
        None,
    )
    .expect_err("cross-object header + s3n-bind swap must fail closed");
    assert_eq!(err_b.code, S3nomiErrorCode::ServerObjectSwapDetected);
    assert!(
        server
            .take_requests()
            .iter()
            .all(|r| !(r.method == "POST" && r.path.starts_with("/_s3nomi/shares"))),
        "must issue zero POST /_s3nomi/shares calls on cross-object header + s3n-bind swap"
    );
}

#[test]
fn share_mint_rejects_missing_s3n_bind_on_v3_object_even_at_zero_epoch_clock() {
    let server = TestS3Server::start();
    server.set_shares_eligible(true);
    let bucket = "share-missing-bind-zero-epoch";
    let pass = "MissingBindZeroEpoch!2026";
    let uploader = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "dev-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_ZERO_EPOCH".to_string(),
        secret_key: "SECRET_ZERO_EPOCH".to_string(),
        passphrase: pass.to_string(),
    });
    uploader.set_object_path_encryption_mode(
        crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
    );
    assert!(uploader.verify_and_connect().unwrap().is_connected);

    let payload = b"standalone object whose s3n-bind gets stripped at epoch 0".repeat(8);
    uploader
        .upload_object_with_options("docs/unbound.txt".to_string(), payload, true, true, None)
        .expect("upload unbound.txt");

    let wire_bytes = server.with_store(|store: &mut MockS3Store| {
        store
            .get_object(bucket, "docs/unbound.txt")
            .unwrap()
            .bytes
            .clone()
    });
    let (dm_uri, _) = InMemorySelfEncFetcher::from_payload(&wire_bytes);
    server.with_store(|store: &mut MockS3Store| {
        let obj = store.get_object_mut(bucket, "docs/unbound.txt").unwrap();
        obj.datamap = dm_uri;
        obj.standalone = true;
        obj.batch_offset = 0;
        obj.file_length = wire_bytes.len() as u64;
        obj.s3n_bind = None;
    });
    crate::transfer_engine::vault_epoch::record_object_s3n_bind(
        &server.endpoint(),
        "dev-tenant",
        bucket,
        "docs/unbound.txt",
        None,
    );

    // Fresh session at epoch clock == 0 with zero cached s3n-bind.
    let fresh_session = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "dev-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_ZERO_EPOCH".to_string(),
        secret_key: "SECRET_ZERO_EPOCH".to_string(),
        passphrase: pass.to_string(),
    });
    fresh_session.set_object_path_encryption_mode(
        crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
    );
    assert!(fresh_session.verify_and_connect().unwrap().is_connected);

    server.take_requests();
    let err = mint_and_register_object_share_link(
        &fresh_session,
        "docs/unbound.txt",
        Some(bucket.to_string()),
        true,
        Some(3600),
        Some(1),
        false,
        None,
    )
    .expect_err("missing x-amz-meta-s3n-bind on S3N\\x03 object must fail closed even at epoch 0");
    assert_eq!(err.code, S3nomiErrorCode::ServerObjectSwapDetected);
    assert!(
        server
            .take_requests()
            .iter()
            .all(|r| !(r.method == "POST" && r.path.starts_with("/_s3nomi/shares"))),
        "must issue zero POST /_s3nomi/shares calls when x-amz-meta-s3n-bind is missing"
    );
}

#[test]
fn share_mint_retains_oob_header_bytes_without_gateway_range_fallback() {
    let server = TestS3Server::start();
    server.set_shares_eligible(true);
    let bucket = "share-oob-retain-bucket";
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "dev-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_OOB_RETAIN".to_string(),
        secret_key: "SECRET_OOB_RETAIN".to_string(),
        passphrase: "OobRetainPass!2026".to_string(),
    });
    session.set_object_path_encryption_mode(
        crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
    );
    assert!(session.verify_and_connect().unwrap().is_connected);

    let plain_payload = b"authentic OOB header retained without gateway Range fallback!".repeat(16);
    session
        .upload_object_with_options(
            "reports/oob_share.txt".to_string(),
            plain_payload.clone(),
            true,
            true,
            None,
        )
        .expect("upload oob_share.txt");

    let wire_bytes = server.with_store(|store: &mut MockS3Store| {
        store
            .get_object(bucket, "reports/oob_share.txt")
            .unwrap()
            .bytes
            .clone()
    });
    let (v3_dm_uri, v3_fetcher) = InMemorySelfEncFetcher::from_payload(&wire_bytes);
    server.with_store(|store: &mut MockS3Store| {
        let obj = store
            .get_object_mut(bucket, "reports/oob_share.txt")
            .unwrap();
        obj.datamap = v3_dm_uri;
        obj.standalone = true;
        obj.batch_offset = 0;
        obj.file_length = wire_bytes.len() as u64;
    });

    server.take_requests();
    let created = crate::share_links::native_open::mint_and_register_object_share_link_impl(
        &session,
        "reports/oob_share.txt",
        Some(bucket.to_string()),
        true,
        Some(3600),
        Some(1),
        false,
        None,
        Some(&v3_fetcher),
    )
    .expect("OOB share mint must succeed using retained OOB header bytes");
    let reqs = server.take_requests();
    assert!(
        reqs.iter()
            .all(|r| !(r.method == "GET" && r.path.contains("oob_share.txt"))),
        "must not issue gateway GetObject Range requests when OOB probe succeeds; got: {reqs:?}"
    );
    assert!(
        reqs.iter()
            .any(|r| r.method == "POST" && r.path.starts_with("/_s3nomi/shares")),
        "expected POST /_s3nomi/shares registration"
    );

    let unsealed = fetch_and_unseal_share_link(&created.share_url, None, None)
        .expect("fetch_and_unseal_share_link");
    let temp_dir =
        std::env::temp_dir().join(format!("s3nomi_oob_retain_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let outcome = download_unsealed_share_with_fetcher_to_downloads_dir(
        &unsealed,
        &v3_fetcher,
        &temp_dir.to_string_lossy(),
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("download OOB-minted share");
    assert_eq!(
        std::fs::read(outcome.committed_path.unwrap()).unwrap(),
        plain_payload
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn mint_share_link_falls_back_to_created_day_utc_when_created_at_ms_zero() {
    let expected_day: u32 = 20_512;
    let bucket = "share-day-fallback";
    for omit_created_at_ms in [false, true] {
        let server = TestS3Server::with_hook(move |req, _store| {
            if req.method == "POST" && req.path == "/_s3nomi/shares" {
                let body_json: serde_json::Value =
                    serde_json::from_slice(&req.body).expect("valid POST /_s3nomi/shares JSON");
                let tok_b64 = body_json["capsule_id_token_b64"].as_str().unwrap();
                let tok_vec = crate::share_links::decode_base64url_nopad_bounded(
                    tok_b64,
                    crate::share_links::SHARE_ID_TOKEN_LEN,
                )
                .unwrap();
                let mut tok = [0u8; crate::share_links::SHARE_ID_TOKEN_LEN];
                tok.copy_from_slice(&tok_vec);
                let share_id = crate::share_links::derive_share_id_from_token(&tok).unwrap();
                let resp = if omit_created_at_ms {
                    serde_json::json!({
                        "share_id": share_id,
                        "created_day_utc": expected_day,
                        "open_count": 0u64,
                    })
                } else {
                    serde_json::json!({
                        "share_id": share_id,
                        "created_day_utc": expected_day,
                        "created_at_ms": 0u64,
                        "open_count": 0u64,
                    })
                };
                return crate::test_support::mock_s3::HookAction::Respond(
                    MockHttpResponse::status(201).with_json(resp.to_string()),
                );
            }
            crate::test_support::mock_s3::HookAction::Delegate
        });
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: server.endpoint(),
            tenant: "dev-tenant".to_string(),
            bucket: bucket.to_string(),
            access_key: "AKIA_SHARE_DAY".to_string(),
            secret_key: "SECRET_SHARE_DAY".to_string(),
            passphrase: "ShareDayFallbackPass!2026".to_string(),
        });
        session.set_object_path_encryption_mode(
            crate::api::client::config::ObjectPathEncryptionMode::Cleartext,
        );
        assert!(session.verify_and_connect().unwrap().is_connected);

        let plain_payload = b"Object-blind share created_day_utc fallback payload!".repeat(8);
        session
            .upload_object_with_options(
                "notes/day.txt".to_string(),
                plain_payload,
                true,
                true,
                None,
            )
            .expect("upload standalone v3 object");
        let wire_bytes = server.with_store(|store: &mut MockS3Store| {
            store
                .get_object(bucket, "notes/day.txt")
                .unwrap()
                .bytes
                .clone()
        });
        let (v3_dm_uri, v3_fetcher) = InMemorySelfEncFetcher::from_payload(&wire_bytes);
        server.with_store(|store: &mut MockS3Store| {
            let obj = store
                .objects
                .get_mut(&(bucket.to_string(), "notes/day.txt".to_string()))
                .unwrap();
            obj.datamap = v3_dm_uri;
            obj.standalone = true;
            obj.batch_offset = 0;
            obj.file_length = wire_bytes.len() as u64;
        });

        let minted = crate::share_links::native_open::mint_and_register_object_share_link_impl(
            &session,
            "notes/day.txt",
            Some(bucket.to_string()),
            true,
            Some(3600),
            Some(1),
            false,
            None,
            Some(&v3_fetcher),
        )
        .expect("mint share link with created_day_utc fallback");
        assert_eq!(minted.created_at_ms, (expected_day as u64) * 86_400_000);
    }
}

#[test]
fn rejects_share_creation_without_eligibility_header_and_unlocks_with_header() {
    let server = TestS3Server::start_permissive();
    let bucket = "tenure-gate-bucket";
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "tenure-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_TENURE_GATE".to_string(),
        secret_key: "SECRET_TENURE_GATE".to_string(),
        passphrase: "TenureGatePassphrase!2026".to_string(),
    });
    assert!(!session.is_shares_eligible());
    assert!(session.verify_and_connect().unwrap().is_connected);
    assert!(
        !session.is_shares_eligible(),
        "default gateway response without x-s3nomi-shares-eligible must keep shares hidden"
    );

    let client = S3HttpClient::new(
        server.endpoint(),
        "AKIA_TENURE_GATE".to_string(),
        "SECRET_TENURE_GATE".to_string(),
    );
    let capsule_key = generate_share_capsule_key().unwrap();
    let id_token = generate_share_capsule_id_token().unwrap();
    let share_id = derive_share_id_from_token(&id_token).unwrap();
    let root_digest =
        compute_datamap_root_blake3_for_uri("autonomi://{\"chunks\":[\"mock\"]}", 64).unwrap();
    let capsule_val = ShareCapsuleV1 {
        data_map: "autonomi://{\"chunks\":[\"mock\"]}".to_string(),
        file_length: 64,
        expires_at_unix_ms: None,
        datamap_root_blake3: root_digest,
        display_filename: Some("tenure.bin".to_string()),
        payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x44u8; 32], 16),
    };
    let sealed_capsule = seal_share_capsule_v1(&capsule_val, &capsule_key, &share_id).unwrap();

    let err = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            capsule_id_token: *id_token,
            revoke_verifier: [0x22u8; 32],
            sealed_capsule,
            ttl_secs: 3600,
            max_opens: Some(1),
        })
        .expect_err("POST /_s3nomi/shares must fail 403 when tenant is not shares-eligible");
    assert_eq!(err.code, S3nomiErrorCode::AuthFailed);
    assert!(err.message.contains("403"));

    server.set_shares_eligible(true);
    let _ = client
        .list_buckets_with_quota()
        .expect("list buckets eligible");
    assert!(
        session.is_shares_eligible(),
        "x-s3nomi-shares-eligible: true must unlock shares on active session"
    );

    // Omitting the header on a subsequent ListBuckets resets eligibility back to false.
    server.set_shares_eligible(false);
    let _ = client
        .list_buckets_with_quota()
        .expect("list buckets ineligible");
    assert!(
        !session.is_shares_eligible(),
        "omitting x-s3nomi-shares-eligible on ListBuckets must reset state to false"
    );

    // Re-enable, then confirm forget_credentials resets eligibility to false.
    server.set_shares_eligible(true);
    let _ = client
        .list_buckets_with_quota()
        .expect("list buckets eligible again");
    assert!(session.is_shares_eligible());
    session.forget_credentials();
    assert!(!session.is_shares_eligible());
}

#[test]
fn minting_share_capsule_for_tenant_sealed_datamap_unseals_locally_for_recipient() {
    use crate::oob_read::{
        block_on_oob, stream_oob_object_verified_to_writer_async, OobObjectCoordinates, OobReadMode,
    };
    use std::time::Duration;

    let master_key = [0x7Eu8; 32];
    let wrong_key = [0xE7u8; 32];
    let plaintext = b"Shared secret readable by recipient without sk_dm!".to_vec();

    let wire = crate::crypto_v3::seal_single_chunk_v3_slice(&plaintext, master_key).unwrap();
    let (plain_dm_uri, store) = InMemorySelfEncFetcher::from_payload(&wire);
    let dm_json = plain_dm_uri.strip_prefix("autonomi://").unwrap();
    let kp = crate::crypto_v3::derive_tenant_datamap_keypair_v1(&master_key).unwrap();
    let sealed_dm_uri = format!(
        "autonomi-sealed://{}",
        crate::crypto_v3::seal_tenant_datamap_v1(kp.pubkey(), dm_json)
            .unwrap()
            .as_str()
    );

    let coords = ShareMintCoordinates {
        data_map: sealed_dm_uri,
        is_standalone: true,
        batch_offset: 0,
        file_length: wire.len() as u64,
        etag: None,
    };
    let policy = OobRangeRetryPolicy {
        max_attempts: 2,
        base_backoff: Duration::from_millis(1),
        idle_timeout: Duration::from_secs(5),
        prefetch_chunks: 4,
    };

    // Missing or wrong master_key fails closed before sealing any capsule.
    let err_missing = mint_share_capsule_oob_with_fetcher(
        &store,
        &coords,
        None,
        false,
        Some("secret.txt"),
        Some(3600),
        policy,
        None,
    )
    .expect_err("minting s3dm1: without master_key must fail");
    assert_eq!(err_missing.code, S3nomiErrorCode::MissingVaultKey);

    let err_wrong = mint_share_capsule_oob_with_fetcher(
        &store,
        &coords,
        Some(&wrong_key),
        false,
        Some("secret.txt"),
        Some(3600),
        policy,
        None,
    )
    .expect_err("minting s3dm1: with wrong master_key must fail");
    assert_eq!(err_wrong.code, S3nomiErrorCode::AeadDecryptionFailed);

    // Minting with owner's master_key unseals locally and seals unsealed autonomi:// inside S3S\x01.
    let minted = mint_share_capsule_oob_with_fetcher(
        &store,
        &coords,
        Some(&master_key),
        false,
        Some("secret.txt"),
        Some(3600),
        policy,
        None,
    )
    .expect("mint share capsule from s3dm1: succeeds");

    // Recipient opens capsule using ONLY #capsule_key (zero master_key / zero sk_dm).
    let opened = unseal_share_capsule_v1(
        &minted.sealed_capsule,
        &minted.capsule_key,
        &minted.share_id,
        crate::utc_time::now_unix_millis().max(0) as u64,
    )
    .expect("recipient opens capsule with only #capsule_key");
    assert!(
        opened.data_map.starts_with("autonomi://"),
        "capsule must contain unsealed autonomi:// DataMap for recipient"
    );
    assert!(!opened.data_map.contains("s3dm1:"));

    let mut recipient_out = Vec::new();
    let mode = match &opened.payload_mode {
        SharePayloadMode::V3Subkey { payload_key, .. } => OobReadMode::StrictV3PayloadKey {
            payload_key: payload_key.clone(),
        },
        other => panic!("expected V3Subkey mode, got {other:?}"),
    };
    let oob_coords = OobObjectCoordinates {
        datamap: opened.data_map.clone(),
        batch_offset: 0,
        file_length: opened.file_length,
        etag: None,
    };
    block_on_oob(stream_oob_object_verified_to_writer_async(
        &oob_coords,
        mode,
        &store,
        &policy,
        None,
        Some(opened.datamap_root_blake3),
        &mut recipient_out,
    ))
    .expect("recipient streams decrypted plaintext with zero sk_dm");
    assert_eq!(recipient_out, plaintext);
}
