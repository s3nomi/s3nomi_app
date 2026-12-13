//! Constant-time table-free `GF(2^8)` arithmetic over `x^8 + x^4 + x^3 + x + 1` (`0x11B`)
//! and byte-wise Shamir secret splitting / Lagrange interpolation at `x = 0` (`40.1`).
//!
//! Zero `EXP`/`LOG` lookup tables are allocated or indexed, eliminating cache-timing side channels
//! across both Native and `wasm32` targets.

use crate::errors::S3nomiError;
use zeroize::Zeroizing;

/// Minimum Shamir reconstruction threshold supported for `S3G\x01` Guardian sets.
pub const MIN_GUARDIAN_THRESHOLD: u8 = 2;

/// Maximum number of shares (`N <= 5`) supported for `S3G\x01` Guardian sets.
pub const MAX_GUARDIAN_SHARES: u8 = 5;

/// Default `"Grandparent Preset"` threshold (`T = 2`).
pub const DEFAULT_GUARDIAN_THRESHOLD: u8 = 2;

/// Default `"Grandparent Preset"` total share count (`N = 3`).
pub const DEFAULT_GUARDIAN_TOTAL: u8 = 3;

/// Irreducible reduction byte (`0x1B`) for `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
const GF256_REDUCTION_POLY: u8 = 0x1B;

/// Addition in `GF(2^8)` (`a ^ b`).
#[inline]
pub fn gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Constant-time, table-free Russian-peasant multiplication in `GF(2^8)` modulo `0x11B`.
///
/// Executes exactly 8 fixed iterations using bitwise/arithmetic masks (`0u8.wrapping_sub(...)`)
/// with zero data-dependent branches or table lookups.
#[inline]
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let lsb_mask = 0u8.wrapping_sub(b & 1);
        p ^= a & lsb_mask;
        let carry_mask = 0u8.wrapping_sub((a >> 7) & 1) & GF256_REDUCTION_POLY;
        a = (a << 1) ^ carry_mask;
        b >>= 1;
    }
    p
}

/// Constant-time squaring in `GF(2^8)` modulo `0x11B`.
#[inline]
fn gf256_square(a: u8) -> u8 {
    gf256_mul(a, a)
}

/// Constant-time multiplicative inverse in `GF(2^8)` via `a^254` addition chain
/// (7 squarings + 4 multiplications). Returns `0` for `a == 0`.
#[inline]
pub fn gf256_inv(a: u8) -> u8 {
    let a2 = gf256_square(a); // a^2   (1 sq)
    let a3 = gf256_mul(a2, a); // a^3   (1 mul)
    let a6 = gf256_square(a3); // a^6   (2 sq)
    let a12 = gf256_square(a6); // a^12  (3 sq)
    let a15 = gf256_mul(a12, a3); // a^15  (2 mul)
    let a30 = gf256_square(a15); // a^30  (4 sq)
    let a60 = gf256_square(a30); // a^60  (5 sq)
    let a120 = gf256_square(a60); // a^120 (6 sq)
    let a126 = gf256_mul(a120, a6); // a^126 (3 mul)
    let a252 = gf256_square(a126); // a^252 (7 sq)
    gf256_mul(a252, a2) // a^254 (4 mul)
}

/// Validates `(threshold, total)` Shamir set parameters (`2 <= threshold <= total <= 5`).
pub fn validate_guardian_quorum(threshold: u8, total: u8) -> Result<(), S3nomiError> {
    if threshold < MIN_GUARDIAN_THRESHOLD || total > MAX_GUARDIAN_SHARES || threshold > total {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Invalid guardian quorum ({threshold}-of-{total}): requires {MIN_GUARDIAN_THRESHOLD} <= threshold <= total <= {MAX_GUARDIAN_SHARES}"
        )));
    }
    Ok(())
}

/// Type alias for a single Shamir share `(x_i, y_i)` with zeroizing 32-byte coordinate.
pub type ShamirShare32 = (u8, Zeroizing<[u8; 32]>);

/// Splits a 32-byte recovery key `k_rec` into `total` Shamir shares `(x_i, y_i)` with
/// `x_i in 1..=total` and reconstruction threshold `threshold` (`2 <= threshold <= total <= 5`).
pub fn split_secret_32(
    k_rec: &[u8; 32],
    threshold: u8,
    total: u8,
) -> Result<Vec<ShamirShare32>, S3nomiError> {
    split_secret_32_with_rng(k_rec, threshold, total, |buf| {
        getrandom::getrandom(buf)
            .map_err(|e| S3nomiError::internal(format!("CSPRNG failure splitting secret: {e}")))
    })
}

/// Deterministic-RNG-injectable helper for unit/property testing of `split_secret_32`.
pub(crate) fn split_secret_32_with_rng<F>(
    k_rec: &[u8; 32],
    threshold: u8,
    total: u8,
    mut fill_random: F,
) -> Result<Vec<ShamirShare32>, S3nomiError>
where
    F: FnMut(&mut [u8]) -> Result<(), S3nomiError>,
{
    validate_guardian_quorum(threshold, total)?;

    let mut shares: Vec<ShamirShare32> = Vec::with_capacity(total as usize);
    for idx in 1..=total {
        shares.push((idx, Zeroizing::new([0u8; 32])));
    }

    let degree = (threshold - 1) as usize;
    let mut coeffs = Zeroizing::new([0u8; MAX_GUARDIAN_SHARES as usize]);

    for (byte_idx, &secret_byte) in k_rec.iter().enumerate() {
        coeffs[0] = secret_byte;
        fill_random(&mut coeffs[1..=degree])?;

        for (share_pos, share_slot) in shares.iter_mut().enumerate() {
            let x = (share_pos + 1) as u8;
            let mut y = coeffs[degree];
            for k in (0..degree).rev() {
                y = gf256_add(gf256_mul(y, x), coeffs[k]);
            }
            share_slot.1[byte_idx] = y;
        }
    }

    Ok(shares)
}

/// Reconstructs a 32-byte secret at `x = 0` from `2..=5` Shamir shares `(x_i, y_i)` using
/// constant-time `GF(2^8)` Lagrange interpolation inside `Zeroizing<[u8; 32]>`.
pub fn interpolate_at_zero_32(
    shares: &[(u8, [u8; 32])],
) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    if shares.len() < MIN_GUARDIAN_THRESHOLD as usize {
        return Err(S3nomiError::guardian_insufficient_shares(format!(
            "At least {MIN_GUARDIAN_THRESHOLD} distinct guardian shares are required (received {})",
            shares.len()
        )));
    }
    if shares.len() > MAX_GUARDIAN_SHARES as usize {
        return Err(S3nomiError::guardian_share_corrupt(format!(
            "Too many guardian shares supplied ({} > max {MAX_GUARDIAN_SHARES})",
            shares.len()
        )));
    }

    let n = shares.len();
    for (i, &(xi, _)) in shares.iter().enumerate() {
        if xi == 0 {
            return Err(S3nomiError::guardian_share_corrupt(
                "Guardian share coordinate x_i cannot be 0",
            ));
        }
        for &(xm, _) in &shares[(i + 1)..] {
            if xi == xm {
                return Err(S3nomiError::guardian_duplicate_share(format!(
                    "Duplicate guardian share index #{xi}"
                )));
            }
        }
    }

    let mut weights = Zeroizing::new([0u8; MAX_GUARDIAN_SHARES as usize]);
    for i in 0..n {
        let xi = shares[i].0;
        let mut num: u8 = 1;
        let mut den: u8 = 1;
        for (m, &(xm, _)) in shares.iter().enumerate() {
            if m == i {
                continue;
            }
            num = gf256_mul(num, xm);
            den = gf256_mul(den, gf256_add(xm, xi));
        }
        weights[i] = gf256_mul(num, gf256_inv(den));
    }

    let mut secret = Zeroizing::new([0u8; 32]);
    for (j, out_byte) in secret.iter_mut().enumerate() {
        let mut acc: u8 = 0;
        for (i, (_, yi)) in shares.iter().enumerate() {
            acc = gf256_add(acc, gf256_mul(yi[j], weights[i]));
        }
        *out_byte = acc;
    }

    Ok(secret)
}
