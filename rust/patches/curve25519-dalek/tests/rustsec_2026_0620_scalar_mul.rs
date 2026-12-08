//! Standalone offline regression and parity suite for `RUSTSEC-2026-0620`
//! (`curve25519-dalek` AVX-512 IFMA scalar multiplication arithmetic bug).

use curve25519_dalek::constants::{
    ED25519_BASEPOINT_POINT, ED25519_BASEPOINT_TABLE, EIGHT_TORSION, RISTRETTO_BASEPOINT_POINT,
    RISTRETTO_BASEPOINT_TABLE,
};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint, VartimeEdwardsPrecomputation};
use curve25519_dalek::ristretto::{
    CompressedRistretto, RistrettoPoint, VartimeRistrettoPrecomputation,
};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{
     Identity, IsIdentity, MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// Independent binary double-and-add reference using only Edwards group addition
/// (completely bypassing windowed/SIMD scalar multiplication backends).
fn reference_edwards_double_and_add(point: &EdwardsPoint, scalar: &Scalar) -> EdwardsPoint {
    let bytes = scalar.to_bytes();
    let mut acc = EdwardsPoint::identity();
    for byte in bytes.iter().rev() {
        for bit in (0..8).rev() {
            acc = &acc + &acc;
            if ((byte >> bit) & 1) == 1 {
                acc = &acc + point;
            }
        }
    }
    acc
}

fn reference_ristretto_double_and_add(point: &RistrettoPoint, scalar: &Scalar) -> RistrettoPoint {
    let bytes = scalar.to_bytes();
    let mut acc = RistrettoPoint::identity();
    for byte in bytes.iter().rev() {
        for bit in (0..8).rev() {
            acc = acc + acc;
            if ((byte >> bit) & 1) == 1 {
                acc = acc + point;
            }
        }
    }
    acc
}

#[test]
fn test_rustsec_2026_0620_edwards_and_ristretto_scalar_mul_limb_carry_and_torsion() {
    // High-bit, 51/52-bit limb boundary, and group-order boundary scalars
    let limb_52_mask: u64 = (1u64 << 52) - 1;
    let limb_51_mask: u64 = (1u64 << 51) - 1;
    let scalars = [
        Scalar::ZERO,
        Scalar::ONE,
        Scalar::from(2u64),
        Scalar::from(7u64),
        Scalar::from(8u64),
        Scalar::from(limb_51_mask),
        Scalar::from(limb_51_mask + 1),
        Scalar::from(limb_52_mask),
        Scalar::from(limb_52_mask + 1),
        Scalar::from(u64::MAX),
        -Scalar::ONE, // l - 1
        -Scalar::from(2u64),
        Scalar::from_bytes_mod_order([0xff; 32]),
        Scalar::from_bytes_mod_order([0x7f; 32]),
        Scalar::from_bytes_mod_order([0xaa; 32]),
        Scalar::from_bytes_mod_order([0x55; 32]),
        Scalar::from_bytes_mod_order([
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x0f, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x0f, 0x0f,
        ]),
    ];

    // Identity and basepoint invariants
    for s in &scalars {
        let id_mul = &EdwardsPoint::identity() * s;
        assert!(id_mul.is_identity());
        assert_eq!(id_mul, EdwardsPoint::identity());

        let r_id_mul = RistrettoPoint::identity() * s;
        assert!(r_id_mul.is_identity());
        assert_eq!(r_id_mul, RistrettoPoint::identity());

        // Fixed-base vs variable-base vs binary double-and-add parity
        let ed_fixed = ED25519_BASEPOINT_TABLE * s;
        let ed_var = &ED25519_BASEPOINT_POINT * s;
        let ed_ref = reference_edwards_double_and_add(&ED25519_BASEPOINT_POINT, s);
        assert_eq!(ed_var, ed_fixed);
        assert_eq!(ed_var, ed_ref);

        let ri_fixed = RISTRETTO_BASEPOINT_TABLE * s;
        let ri_var = RISTRETTO_BASEPOINT_POINT * s;
        let ri_ref = reference_ristretto_double_and_add(&RISTRETTO_BASEPOINT_POINT, s);
        assert_eq!(ri_var, ri_fixed);
        assert_eq!(ri_var, ri_ref);
    }

    // Small-order 8-torsion points and attacker-chosen torsion-mixed Edwards points
    for (idx, torsion) in EIGHT_TORSION.iter().enumerate() {
        assert!(torsion.is_small_order());
        // [8]T_i == Identity for every 8-torsion element
        assert!((torsion * Scalar::from(8u64)).is_identity());
        // Group order l == 5 (mod 8), so l - 1 == 4 (mod 8) -> [l - 1]T_i == [4]T_i
        let l_minus_1_t = torsion * (-Scalar::ONE);
        assert_eq!(l_minus_1_t, torsion * Scalar::from(4u64));

        let mixed =
            (&ED25519_BASEPOINT_POINT * Scalar::from((idx as u64) * 65_537 + 1)) + torsion;
        for s in &scalars {
            let got = &mixed * s;
            let expected = reference_edwards_double_and_add(&mixed, s);
            assert_eq!(
                got.compress(),
                expected.compress(),
                "Edwards scalar mul mismatch on torsion-mixed point idx={idx}"
            );
        }
    }

    // Variable-time double-base scalar multiplication (a*A + b*B) on Edwards and Ristretto
    for (i, a) in scalars.iter().enumerate() {
        let b = &scalars[(i * 5 + 3) % scalars.len()];
        let dyn_ed = (&ED25519_BASEPOINT_POINT * Scalar::from((i as u64) * 1021 + 17))
            + EIGHT_TORSION[i % EIGHT_TORSION.len()];
        let got_ed = EdwardsPoint::vartime_double_scalar_mul_basepoint(a, &dyn_ed, b);
        let exp_ed = reference_edwards_double_and_add(&dyn_ed, a)
            + reference_edwards_double_and_add(&ED25519_BASEPOINT_POINT, b);
        assert_eq!(got_ed.compress(), exp_ed.compress());

        let dyn_ri = RISTRETTO_BASEPOINT_POINT * Scalar::from((i as u64) * 4093 + 29);
        let got_ri = RistrettoPoint::vartime_double_scalar_mul_basepoint(a, &dyn_ri, b);
        let exp_ri = reference_ristretto_double_and_add(&dyn_ri, a)
            + reference_ristretto_double_and_add(&RISTRETTO_BASEPOINT_POINT, b);
        assert_eq!(got_ri.compress(), exp_ri.compress());
    }

    // Multiscalar multiplication: Straus (small batch) and Pippenger (large batch >= 200)
    let n_large = 200usize;
    let msm_scalars: Vec<Scalar> = (0..n_large)
        .map(|i| scalars[i % scalars.len()] + Scalar::from((i as u64) * 131 + 1))
        .collect();
    let msm_ed_points: Vec<EdwardsPoint> = (0..n_large)
        .map(|i| {
            (&ED25519_BASEPOINT_POINT * Scalar::from((i as u64) * 17 + 3))
                + EIGHT_TORSION[i % EIGHT_TORSION.len()]
        })
        .collect();
    let expected_ed_sum: EdwardsPoint = msm_scalars
        .iter()
        .zip(msm_ed_points.iter())
        .fold(EdwardsPoint::identity(), |acc, (s, p)| acc + (p * s));

    // Small batch (Straus path)
    let expected_ed_small: EdwardsPoint = msm_scalars[..16]
        .iter()
        .zip(msm_ed_points[..16].iter())
        .fold(EdwardsPoint::identity(), |acc, (s, p)| acc + (p * s));
    assert_eq!(
        EdwardsPoint::multiscalar_mul(&msm_scalars[..16], &msm_ed_points[..16]),
        expected_ed_small
    );
    assert_eq!(
        EdwardsPoint::vartime_multiscalar_mul(&msm_scalars[..16], &msm_ed_points[..16]),
        expected_ed_small
    );
    let pre_ed = VartimeEdwardsPrecomputation::new(&msm_ed_points[..8]);
    assert_eq!(
        pre_ed.vartime_mixed_multiscalar_mul(
            &msm_scalars[..8],
            &msm_scalars[8..16],
            &msm_ed_points[8..16],
        ),
        expected_ed_small
    );

    // Large batch (Pippenger path)
    assert_eq!(
        EdwardsPoint::multiscalar_mul(&msm_scalars, &msm_ed_points),
        expected_ed_sum
    );
    assert_eq!(
        EdwardsPoint::vartime_multiscalar_mul(&msm_scalars, &msm_ed_points),
        expected_ed_sum
    );

    // Ristretto multiscalar mul (Straus + Pippenger + Precomputed)
    let msm_ri_points: Vec<RistrettoPoint> = (0..n_large)
        .map(|i| RISTRETTO_BASEPOINT_POINT * Scalar::from((i as u64) * 23 + 5))
        .collect();
    let expected_ri_sum: RistrettoPoint = msm_scalars
        .iter()
        .zip(msm_ri_points.iter())
        .fold(RistrettoPoint::identity(), |acc, (s, p)| acc + (p * s));
    assert_eq!(
        RistrettoPoint::multiscalar_mul(&msm_scalars, &msm_ri_points),
        expected_ri_sum
    );
    assert_eq!(
        RistrettoPoint::vartime_multiscalar_mul(&msm_scalars, &msm_ri_points),
        expected_ri_sum
    );
    let pre_ri = VartimeRistrettoPrecomputation::new(&msm_ri_points[..8]);
    let expected_ri_small: RistrettoPoint = msm_scalars[..16]
        .iter()
        .zip(msm_ri_points[..16].iter())
        .fold(RistrettoPoint::identity(), |acc, (s, p)| acc + (p * s));
    assert_eq!(
        pre_ri.vartime_mixed_multiscalar_mul(
            &msm_scalars[..8],
            &msm_scalars[8..16],
            &msm_ri_points[8..16],
        ),
        expected_ri_small
    );
}

#[test]
fn test_rustsec_2026_0620_invalid_encodings_zeroize_and_constant_time_traits() {
    // Negative tests: non-canonical field / Ristretto encodings and None optionals fail closed
    let mut non_canonical_ed = [0xffu8; 32];
    non_canonical_ed[31] = 0x7f; // 2^255 - 1 >= p (2^255 - 19), non-canonical y
    // CompressedRistretto strictly rejects non-canonical >= p encodings and odd/negative encodings
    assert!(CompressedRistretto(non_canonical_ed).decompress().is_none());
    let mut odd_ristretto = RISTRETTO_BASEPOINT_POINT.compress().to_bytes();
    odd_ristretto[0] |= 1; // Ristretto encodings must have bit 0 == 0
    assert!(CompressedRistretto(odd_ristretto).decompress().is_none());

    // Optional multiscalar mul must fail closed (`None`) if any point is `None`
    let scalars = [Scalar::from(3u64), Scalar::from(5u64)];
    let bad_ed_points = [Some(ED25519_BASEPOINT_POINT), None];
    assert!(EdwardsPoint::optional_multiscalar_mul(&scalars, bad_ed_points).is_none());
    let bad_ri_points = [Some(RISTRETTO_BASEPOINT_POINT), None];
    assert!(RistrettoPoint::optional_multiscalar_mul(&scalars, bad_ri_points).is_none());

    // Invalid compressed Edwards y that is not on the curve must decompress to None
    let mut off_curve = [0u8; 32];
    off_curve[0] = 2; // y = 2 has no solution on Curve25519 twisted Edwards over F_p
    assert!(CompressedEdwardsY(off_curve).decompress().is_none());

    // Zeroize & subtle constant-time traits must remain intact
    let mut secret = Scalar::from_bytes_mod_order([0x42; 32]);
    assert_eq!(secret.ct_eq(&Scalar::ZERO).unwrap_u8(), 0);
    secret.zeroize();
    assert_eq!(secret.ct_eq(&Scalar::ZERO).unwrap_u8(), 1);
    assert_eq!(secret.to_bytes(), [0u8; 32]);

    let p0 = ED25519_BASEPOINT_POINT;
    let p1 = &ED25519_BASEPOINT_POINT * Scalar::from(9u64);
    assert_eq!(EdwardsPoint::conditional_select(&p0, &p1, Choice::from(0)), p0);
    assert_eq!(EdwardsPoint::conditional_select(&p0, &p1, Choice::from(1)), p1);
}
