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

    let sample_dm = "autonomi://{\"V0\":[{\"index\":0,\"src_size\":1024}]}";
    let v3_capsule = ShareCapsuleV1 {
        data_map: sample_dm.to_string(),
        file_length: 1024 + 48,
        display_filename: Some("../../nested/dir/quarterly\x00\u{202E}_report.pdf".to_string()),
        payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x77u8; 32], 1024),
    };

    // Debug impls must redact secrets and DataMaps.
    let dbg_capsule = format!("{v3_capsule:?}");
    assert!(!dbg_capsule.contains("V0"));
    assert!(dbg_capsule.contains("***REDACTED***"));

    let sealed = seal_share_capsule_v1(&v3_capsule, &capsule_key).expect("seal V3Subkey capsule");
    assert!((SHARE_CAPSULE_MIN_WIRE_BYTES..=SHARE_CAPSULE_MAX_WIRE_BYTES).contains(&sealed.len()));
    assert_eq!(&sealed[..4], &SHARE_CAPSULE_MAGIC_V1);

    let unsealed =
        unseal_share_capsule_from_fragment(&sealed, &format!("#{}", *token)).expect("unseal #tok");
    assert_eq!(unsealed.batch_offset(), 0);
    assert_eq!(unsealed.data_map, sample_dm);
    assert_eq!(unsealed.file_length, 1024 + 48);
    assert_eq!(
        unsealed.display_filename.as_deref(),
        Some("quarterly_report.pdf")
    );
    assert_eq!(unsealed.payload_mode, v3_capsule.payload_mode);

    // RawCiphertext mode round-trip (with 32-byte BLAKE3 ETag).
    let raw_capsule = ShareCapsuleV1 {
        data_map: sample_dm.to_string(),
        file_length: 8192,
        display_filename: None,
        payload_mode: SharePayloadMode::RawCiphertext {
            expected_blake3_etag: Some([0xAB; 32]),
        },
    };
    let sealed_raw = seal_share_capsule_v1(&raw_capsule, &capsule_key).unwrap();
    let unsealed_raw = unseal_share_capsule_from_fragment(&sealed_raw, &token).unwrap();
    assert_eq!(unsealed_raw, raw_capsule);

    // Tampered Poly1305 tag, wrong key, bad magic, truncated (< 48B), oversized (> 4096B) all fail closed.
    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    let err_tag = unseal_share_capsule_from_fragment(&flipped, &token).unwrap_err();
    assert_eq!(err_tag.code, S3nomiErrorCode::ShareCapsuleInvalid);

    let wrong_key = generate_share_capsule_key().unwrap();
    let err_key = unseal_share_capsule_v1(&sealed, &wrong_key).unwrap_err();
    assert_eq!(err_key.code, S3nomiErrorCode::ShareCapsuleInvalid);

    let mut bad_magic = sealed.clone();
    bad_magic[3] = 0x02;
    assert_eq!(
        unseal_share_capsule_v1(&bad_magic, &capsule_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );
    assert_eq!(
        unseal_share_capsule_v1(&sealed[..47], &capsule_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );
    let oversized = vec![0u8; SHARE_CAPSULE_MAX_WIRE_BYTES + 1];
    assert_eq!(
        unseal_share_capsule_v1(&oversized, &capsule_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareCapsuleInvalid
    );

    // Oversized inner DataMap rejected on seal (> 4096 B).
    let huge_dm_capsule = ShareCapsuleV1 {
        data_map: format!("autonomi://{{\"pad\":\"{}\"}}", "x".repeat(4100)),
        file_length: 128,
        display_filename: None,
        payload_mode: SharePayloadMode::RawCiphertext {
            expected_blake3_etag: None,
        },
    };
    assert_eq!(
        seal_share_capsule_v1(&huge_dm_capsule, &capsule_key)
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
            display_filename: None,
            payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x77u8; 32], bad_plain),
        };
        assert_eq!(
            seal_share_capsule_v1(&bad_pair_capsule, &capsule_key)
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
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("mint V3Subkey capsule");
    assert!(!minted.is_raw_ciphertext);
    assert_eq!(minted.output_size_bytes, orig_plain.len() as u64);
    assert_eq!(minted.wire_size_bytes, wire_v3.len() as u64);
    assert_eq!(minted.display_filename.as_deref(), Some("evidence.bin"));
    // Header probe on a 3-chunk ~180 KiB file fetches only Chunk 0 (+ optional Child DataMap), never all 3 chunks!
    assert_eq!(
        v3_fetcher.calls(),
        1,
        "32B header probe must fetch only the first overlapping chunk"
    );

    let unsealed =
        unseal_share_capsule_from_fragment(&minted.sealed_capsule, &minted.fragment_token)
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
        OobRangeRetryPolicy::default(),
        None,
    )
    .expect("mint RawCiphertext capsule on explicit confirmation");
    assert!(minted_raw.is_raw_ciphertext);
    assert!(minted_raw.has_verified_blake3_etag);
    let unsealed_raw =
        unseal_share_capsule_from_fragment(&minted_raw.sealed_capsule, &minted_raw.fragment_token)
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
        &corrupt_hdr,
        Some(&master_key),
        false,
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
        &min_shift_hdr,
        Some(&master_key),
        false,
        None,
    )
    .unwrap_err();
    min_shift_hdr.fill(0);
    assert_eq!(err_bad_layout.code, S3nomiErrorCode::AeadDecryptionFailed);
}

#[test]
fn standalone_upload_headers_catalog_reconciliation_and_shares_transport_lifecycle() {
    let server = TestS3Server::start_permissive();
    let bucket = "share-bucket";
    let session = S3nomiSession::new(ConnectionConfig {
        endpoint: server.endpoint(),
        tenant: "share-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "ak-share".to_string(),
        secret_key: "sk-share".to_string(),
        passphrase: "  ShareVaultPassphrase!2026  ".to_string(),
    });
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

    // 4. `/_s3nomi/shares` create -> list -> public unauthenticated fetch (`max_opens = 2`) ->
    //    `410 Gone` exhaustion -> revoke -> auto-cascade on `DELETE /{bucket}/{key}`.
    let capsule_key = generate_share_capsule_key().unwrap();
    let sealed_capsule = seal_share_capsule_v1(
        &ShareCapsuleV1 {
            data_map: standalone_meta.data_map.clone(),
            file_length: standalone_meta.file_length,
            display_filename: Some("doc.txt".to_string()),
            payload_mode: SharePayloadMode::v3_subkey_zeroizing([0x99u8; 32], 30),
        },
        &capsule_key,
    )
    .unwrap();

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
    let batched_err = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            bucket: bucket.to_string(),
            key: "private/batched.txt".to_string(),
            sealed_capsule: sealed_capsule.clone(),
            ttl_secs: None,
            max_opens: None,
        })
        .unwrap_err();
    assert_eq!(
        batched_err.code,
        S3nomiErrorCode::ShareRequiresStandaloneCommit
    );

    // Spooled uncommitted standalone object rejected with `OutOfBandNotCommitted`.
    server.with_store(|store: &mut MockS3Store| {
        let mut spooled_obj = StoredMockObject::new("shared/spooled.txt", vec![1, 2, 3], "spooled");
        spooled_obj.standalone = true;
        store.put_object_record(bucket, spooled_obj);
    });
    let spooled_share_err = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            bucket: bucket.to_string(),
            key: "shared/spooled.txt".to_string(),
            sealed_capsule: sealed_capsule.clone(),
            ttl_secs: None,
            max_opens: None,
        })
        .unwrap_err();
    assert_eq!(
        spooled_share_err.code,
        S3nomiErrorCode::OutOfBandNotCommitted
    );

    // Create valid share with `max_opens: Some(2)`.
    let created = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            bucket: bucket.to_string(),
            key: "shared/doc.txt".to_string(),
            sealed_capsule: sealed_capsule.clone(),
            ttl_secs: Some(3600),
            max_opens: Some(2),
        })
        .expect("create share capsule");
    assert!(!created.share_id.is_empty());

    let listed = client
        .list_share_capsules(bucket, Some("shared/doc.txt"))
        .expect("list shares");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].share_id, created.share_id);

    // Public unauthenticated fetch sends ZERO `Authorization` header!
    server.take_requests();
    let fetched_1 = fetch_public_share_capsule_from_endpoint(
        &server.endpoint(),
        &created.share_id,
        DEFAULT_CONTROL_PLANE_TIMEOUT,
        None,
    )
    .expect("public fetch #1");
    assert_eq!(fetched_1, sealed_capsule);
    let pub_reqs = server.take_requests();
    assert_eq!(pub_reqs.len(), 1);
    assert!(
        pub_reqs[0].header("authorization").is_none(),
        "public share fetch must never attach SigV4 credentials"
    );

    let fetched_2 = client
        .fetch_public_share_capsule(&created.share_id)
        .expect("public fetch #2");
    assert_eq!(fetched_2, sealed_capsule);

    // 3rd open exceeds `max_opens == 2` -> `410 Gone` -> `ShareLinkExpiredOrRevoked`.
    let exhausted_err = client
        .fetch_public_share_capsule(&created.share_id)
        .unwrap_err();
    assert_eq!(
        exhausted_err.code,
        S3nomiErrorCode::ShareLinkExpiredOrRevoked
    );

    // Create a second share, revoke it explicitly, and verify public fetch fails with `ShareLinkExpiredOrRevoked`.
    let created_2 = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            bucket: bucket.to_string(),
            key: "shared/doc.txt".to_string(),
            sealed_capsule: sealed_capsule.clone(),
            ttl_secs: None,
            max_opens: None,
        })
        .unwrap();
    client
        .revoke_share_capsule(&created_2.share_id)
        .expect("revoke share");
    assert_eq!(
        client
            .fetch_public_share_capsule(&created_2.share_id)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ShareLinkExpiredOrRevoked
    );

    // Create a third share and delete `shared/doc.txt` -> gateway auto-cascades revocation!
    let created_3 = client
        .create_share_capsule(&CreateShareCapsuleRequest {
            bucket: bucket.to_string(),
            key: "shared/doc.txt".to_string(),
            sealed_capsule: sealed_capsule.clone(),
            ttl_secs: None,
            max_opens: None,
        })
        .unwrap();
    client
        .delete_object(bucket, "shared/doc.txt")
        .expect("delete shared object");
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

    fn arb_committed_datamap() -> impl Strategy<Value = String> {
        "[a-f0-9]{16,128}".prop_map(|hex_body| format!("autonomi://{hex_body}"))
    }

    fn arb_hostile_display_filename() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            "[\\x00-\\x1f/\\\\. \u{200e}\u{200f}\u{202a}-\u{202e}\u{2066}-\u{2069}\u{00a0}\u{3000}a-zA-Z0-9é🦀]{0,360}",
            "(\\.\\.|\\.)(\u{00a0}| )*[a-z]{0,10}(\\.tar\\.gz|\\.txt)?",
            "[a-zé🦀]{240,300}\\.(tar\\.gz|bin|txt)",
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
            payload_key in non_zero_key_32(),
            chunk_shift in MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT,
            extra_chunks in 0u64..=3,
            tail_plain in 0u64..=65_536,
            use_raw in any::<bool>(),
            raw_etag in any::<Option<[u8; 32]>>(),
            raw_file_len in 0u64..=u64::MAX,
            datamap in arb_committed_datamap(),
            display_filename in prop::option::of(arb_hostile_display_filename()),
            wire_bit in any::<usize>(),
            key_bit in 0usize..256,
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

            let capsule = ShareCapsuleV1 {
                data_map: datamap.clone(),
                file_length,
                display_filename: display_filename.clone(),
                payload_mode: payload_mode.clone(),
            };

            let sealed = seal_share_capsule_v1(&capsule, &capsule_key)
                .expect("valid ShareCapsuleV1 must seal");
            prop_assert!((SHARE_CAPSULE_MIN_WIRE_BYTES..=SHARE_CAPSULE_MAX_WIRE_BYTES).contains(&sealed.len()));
            prop_assert_eq!(&sealed[..4], &SHARE_CAPSULE_MAGIC_V1);

            let fragment_token = encode_capsule_fragment_token(&capsule_key).unwrap();
            prop_assert_eq!(fragment_token.len(), SHARE_CAPSULE_FRAGMENT_TOKEN_LEN);

            let unsealed = unseal_share_capsule_from_fragment(&sealed, &fragment_token)
                .expect("valid fragment must unseal ShareCapsuleV1");
            prop_assert_eq!(unsealed.data_map.as_str(), datamap.as_str());
            prop_assert_eq!(unsealed.file_length, file_length);
            prop_assert_eq!(unsealed.batch_offset(), 0);
            let expected_display = sanitize_share_display_filename(display_filename.as_deref());
            prop_assert_eq!(unsealed.display_filename.as_deref(), expected_display.as_deref());
            prop_assert_eq!(&unsealed.payload_mode, &payload_mode);

            // 1-bit mutation anywhere in wire envelope fails AEAD authentication or envelope check.
            let mut tampered = sealed.clone();
            let bit = wire_bit % (tampered.len() * 8);
            tampered[bit / 8] ^= 1u8 << (bit % 8);
            prop_assert_eq!(
                unseal_share_capsule_v1(&tampered, &capsule_key)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::ShareCapsuleInvalid
            );

            // 1-bit mutation in capsule_key fails AEAD authentication (or zero-key check).
            let mut wrong_key = capsule_key;
            wrong_key[key_bit / 8] ^= 1u8 << (key_bit % 8);
            prop_assert_eq!(
                unseal_share_capsule_v1(&sealed, &wrong_key)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::ShareCapsuleInvalid
            );
        }

        #[test]
        fn prop_share_capsule_wire_size_ceiling_enforced(oversize in 4060usize..=4300) {
            let capsule_key = [0x11u8; 32];
            let dm = format!("autonomi://{}", "a".repeat(oversize));
            let oversized_capsule = ShareCapsuleV1 {
                data_map: dm,
                file_length: 48,
                display_filename: Some("test.bin".to_string()),
                payload_mode: SharePayloadMode::RawCiphertext {
                    expected_blake3_etag: None,
                },
            };
            prop_assert_eq!(
                seal_share_capsule_v1(&oversized_capsule, &capsule_key)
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
                        || matches!(
                            c,
                            '\u{200E}'
                                | '\u{200F}'
                                | '\u{202A}'..='\u{202E}'
                                | '\u{2066}'..='\u{2069}'
                        )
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
