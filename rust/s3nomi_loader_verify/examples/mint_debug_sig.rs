//! Debug/test-only helper for `./tool/dev.sh linux-smoke` (`39.2`):
//! streams a shared library file, mints a real 2-of-2 (`Ed25519 + FIPS 204 ML-DSA-65`)
//! detached signature (`DetachedLibrarySigV1`), and outputs both the `.so.sig` JSON and
//! `S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON` JSON.

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use s3nomi_loader_verify::{
    sign_detached_library_digest, ReleaseRootPubkey, ED25519_PUBKEY_LEN, ML_DSA_65_PRIVKEY_LEN,
};
use std::error::Error;
use std::fs::File;
use std::io::Read;
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err(
            "usage: mint_debug_sig <so_path> <sig_out_path> <root_pubkey_json_out_path>".into(),
        );
    }
    let so_path = &args[0];
    let sig_out_path = &args[1];
    let root_out_path = &args[2];

    let mut file = File::open(so_path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_size = total_size
            .checked_add(n as u64)
            .ok_or("shared library size overflow")?;
    }
    let digest = hasher.finalize();

    let mut ed_seed = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut ed_seed[..]).map_err(|_| "ed25519 csprng failed")?;
    let ed_pair =
        Ed25519KeyPair::from_seed_unchecked(&ed_seed[..]).map_err(|_| "ed25519 keypair failed")?;
    let mut ed_pk = [0u8; ED25519_PUBKEY_LEN];
    ed_pk.copy_from_slice(ed_pair.public_key().as_ref());

    let (ml_pk_obj, ml_sk_obj) =
        ml_dsa_65::KG::try_keygen().map_err(|e| format!("ml-dsa-65 keygen failed: {e}"))?;
    let ml_pk = ml_pk_obj.into_bytes();
    let ml_sk: Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]> = Zeroizing::new(ml_sk_obj.into_bytes());
    let root = ReleaseRootPubkey {
        ed25519_pubkey: ed_pk,
        ml_dsa_65_pubkey: ml_pk,
    };

    let sig = sign_detached_library_digest(total_size, digest.as_bytes(), &ed_seed, &ml_sk)?;
    let sig_json = serde_json::to_vec_pretty(&sig)?;
    std::fs::write(sig_out_path, sig_json)?;

    let root_json = serde_json::json!({
        "ed25519_pubkey_hex": root.ed25519_pubkey_hex(),
        "ml_dsa_65_pubkey_hex": root.ml_dsa_65_pubkey_hex(),
    });
    std::fs::write(root_out_path, serde_json::to_vec(&root_json)?)?;
    Ok(())
}
