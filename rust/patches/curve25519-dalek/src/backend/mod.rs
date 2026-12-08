// -*- mode: rust; -*-
//
// This file is part of curve25519-dalek.
// Copyright (c) 2016-2021 isis lovecruft
// Copyright (c) 2016-2019 Henry de Valence
// See LICENSE for licensing information.
//
// Authors:
// - isis agora lovecruft <isis@patternsinthevoid.net>
// - Henry de Valence <hdevalence@hdevalence.ca>

//! **INTERNALS:** Pluggable implementations for different architectures.
//!
//! The backend code is split into two parts: a serial backend,
//! and a vector backend.
//!
//! The [`serial`] backend contains 32- and 64-bit implementations of
//! field arithmetic and scalar arithmetic, as well as implementations
//! of point operations using the mixed-model strategy (passing
//! between different curve models depending on the operation).
//!
//! The [`vector`] backend contains implementations of vectorized
//! field arithmetic, used to implement point operations using a novel
//! implementation strategy derived from parallel formulas of Hisil,
//! Wong, Carter, and Dawson.
//!
//! Because the two strategies give rise to different curve models,
//! it's not possible to reuse exactly the same scalar multiplication
//! code (or to write it generically), so both serial and vector
//! backends contain matching implementations of scalar multiplication
//! algorithms.  These are intended to be selected by a `#[cfg]`-based
//! type alias.
//!
//! The [`vector`] backend is selected by the `simd_backend` cargo
//! feature; it uses the [`serial`] backend for non-vectorized operations.

use crate::EdwardsPoint;
use crate::Scalar;

pub mod serial;

#[cfg(curve25519_dalek_backend = "simd")]
pub mod vector;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BackendKind {
    #[cfg(curve25519_dalek_backend = "simd")]
    Avx2,
    Serial,
}

#[inline]
fn get_selected_backend() -> BackendKind {
    #[cfg(curve25519_dalek_backend = "simd")]
    {
        cpufeatures::new!(cpuid_avx2, "avx2");
        let token_avx2: cpuid_avx2::InitToken = cpuid_avx2::init();
        if token_avx2.get() {
            return BackendKind::Avx2;
        }
    }

    BackendKind::Serial
}

#[allow(missing_docs)]
#[cfg(feature = "alloc")]
pub fn pippenger_optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<EdwardsPoint>
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<Scalar>,
    J: IntoIterator<Item = Option<EdwardsPoint>>,
{
    use crate::traits::VartimeMultiscalarMul;

    match get_selected_backend() {
        #[cfg(curve25519_dalek_backend = "simd")]
        BackendKind::Avx2 => {
            vector::scalar_mul::pippenger::spec_avx2::Pippenger::optional_multiscalar_mul::<I, J>(
                scalars, points,
            )
        }
        BackendKind::Serial => {
            serial::scalar_mul::pippenger::Pippenger::optional_multiscalar_mul::<I, J>(
                scalars, points,
            )
        }
    }
}

#[cfg(feature = "alloc")]
pub(crate) enum VartimePrecomputedStraus {
    #[cfg(curve25519_dalek_backend = "simd")]
    Avx2(vector::scalar_mul::precomputed_straus::spec_avx2::VartimePrecomputedStraus),
    Scalar(serial::scalar_mul::precomputed_straus::VartimePrecomputedStraus),
}

#[cfg(feature = "alloc")]
impl VartimePrecomputedStraus {
    pub fn new<I>(static_points: I) -> Self
    where
        I: IntoIterator,
        I::Item: core::borrow::Borrow<EdwardsPoint>,
    {
        use crate::traits::VartimePrecomputedMultiscalarMul;

        match get_selected_backend() {
            #[cfg(curve25519_dalek_backend = "simd")]
            BackendKind::Avx2 => VartimePrecomputedStraus::Avx2(
                vector::scalar_mul::precomputed_straus::spec_avx2::VartimePrecomputedStraus::new(
                    static_points,
                ),
            ),
            BackendKind::Serial => VartimePrecomputedStraus::Scalar(
                serial::scalar_mul::precomputed_straus::VartimePrecomputedStraus::new(
                    static_points,
                ),
            ),
        }
    }

    pub fn optional_mixed_multiscalar_mul<I, J, K>(
        &self,
        static_scalars: I,
        dynamic_scalars: J,
        dynamic_points: K,
    ) -> Option<EdwardsPoint>
    where
        I: IntoIterator,
        I::Item: core::borrow::Borrow<Scalar>,
        J: IntoIterator,
        J::Item: core::borrow::Borrow<Scalar>,
        K: IntoIterator<Item = Option<EdwardsPoint>>,
    {
        use crate::traits::VartimePrecomputedMultiscalarMul;

        match self {
            #[cfg(curve25519_dalek_backend = "simd")]
            VartimePrecomputedStraus::Avx2(inner) => inner.optional_mixed_multiscalar_mul(
                static_scalars,
                dynamic_scalars,
                dynamic_points,
            ),
            VartimePrecomputedStraus::Scalar(inner) => inner.optional_mixed_multiscalar_mul(
                static_scalars,
                dynamic_scalars,
                dynamic_points,
            ),
        }
    }
}

#[allow(missing_docs)]
#[cfg(feature = "alloc")]
pub fn straus_multiscalar_mul<I, J>(scalars: I, points: J) -> EdwardsPoint
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<Scalar>,
    J: IntoIterator,
    J::Item: core::borrow::Borrow<EdwardsPoint>,
{
    use crate::traits::MultiscalarMul;

    match get_selected_backend() {
        #[cfg(curve25519_dalek_backend = "simd")]
        BackendKind::Avx2 => {
            vector::scalar_mul::straus::spec_avx2::Straus::multiscalar_mul::<I, J>(scalars, points)
        }
        BackendKind::Serial => {
            serial::scalar_mul::straus::Straus::multiscalar_mul::<I, J>(scalars, points)
        }
    }
}

#[allow(missing_docs)]
#[cfg(feature = "alloc")]
pub fn straus_optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<EdwardsPoint>
where
    I: IntoIterator,
    I::Item: core::borrow::Borrow<Scalar>,
    J: IntoIterator<Item = Option<EdwardsPoint>>,
{
    use crate::traits::VartimeMultiscalarMul;

    match get_selected_backend() {
        #[cfg(curve25519_dalek_backend = "simd")]
        BackendKind::Avx2 => {
            vector::scalar_mul::straus::spec_avx2::Straus::optional_multiscalar_mul::<I, J>(
                scalars, points,
            )
        }
        BackendKind::Serial => {
            serial::scalar_mul::straus::Straus::optional_multiscalar_mul::<I, J>(scalars, points)
        }
    }
}

/// Perform constant-time, variable-base scalar multiplication.
pub fn variable_base_mul(point: &EdwardsPoint, scalar: &Scalar) -> EdwardsPoint {
    match get_selected_backend() {
        #[cfg(curve25519_dalek_backend = "simd")]
        BackendKind::Avx2 => vector::scalar_mul::variable_base::spec_avx2::mul(point, scalar),
        BackendKind::Serial => serial::scalar_mul::variable_base::mul(point, scalar),
    }
}

/// Compute \\(aA + bB\\) in variable time, where \\(B\\) is the Ed25519 basepoint.
#[allow(non_snake_case)]
pub fn vartime_double_base_mul(a: &Scalar, A: &EdwardsPoint, b: &Scalar) -> EdwardsPoint {
    match get_selected_backend() {
        #[cfg(curve25519_dalek_backend = "simd")]
        BackendKind::Avx2 => vector::scalar_mul::vartime_double_base::spec_avx2::mul(a, A, b),
        BackendKind::Serial => serial::scalar_mul::vartime_double_base::mul(a, A, b),
    }
}

#[cfg(test)]
mod rustsec_2026_0620_backend_parity_tests {
    use super::*;
    use crate::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    use crate::traits::Identity;

    #[test]
    fn test_rustsec_2026_0620_selected_backend_and_avx2_serial_parity() {
        let selected = get_selected_backend();
        #[cfg(curve25519_dalek_backend = "simd")]
        {
            cpufeatures::new!(probe_avx2, "avx2");
            let has_avx2 = probe_avx2::init().get();
            if has_avx2 {
                assert_eq!(selected, BackendKind::Avx2);
            } else {
                assert_eq!(selected, BackendKind::Serial);
            }
        }
        #[cfg(not(curve25519_dalek_backend = "simd"))]
        {
            assert_eq!(selected, BackendKind::Serial);
        }

        let edge_scalars = [
            Scalar::ZERO,
            Scalar::ONE,
            Scalar::from(2u64),
            Scalar::from(8u64),
            Scalar::from(u64::MAX),
            -Scalar::ONE,
            Scalar::from_bytes_mod_order([0xff; 32]),
            Scalar::from_bytes_mod_order([0xaa; 32]),
            Scalar::from_bytes_mod_order([
                0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x10,
            ]),
        ];

        let mut test_points = alloc::vec![
            EdwardsPoint::identity(),
            ED25519_BASEPOINT_POINT,
            -&ED25519_BASEPOINT_POINT,
        ];
        for (idx, torsion) in EIGHT_TORSION.iter().enumerate() {
            test_points.push(*torsion);
            test_points.push(&ED25519_BASEPOINT_POINT * &Scalar::from((idx as u64) * 257 + 19) + torsion);
        }

        #[cfg(curve25519_dalek_backend = "simd")]
        {
            cpufeatures::new!(probe_avx2, "avx2");
            if probe_avx2::init().get() {
                use crate::traits::{
                    MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul,
                };

                for p in &test_points {
                    for s in &edge_scalars {
                        let serial_out = serial::scalar_mul::variable_base::mul(p, s);
                        let avx2_out = vector::scalar_mul::variable_base::spec_avx2::mul(p, s);
                        assert_eq!(
                            avx2_out.compress(),
                            serial_out.compress(),
                            "variable_base AVX2 vs serial mismatch"
                        );
                    }
                }

                for p in &test_points {
                    for (a, b) in edge_scalars.iter().zip(edge_scalars.iter().rev()) {
                        let serial_out = serial::scalar_mul::vartime_double_base::mul(a, p, b);
                        let avx2_out =
                            vector::scalar_mul::vartime_double_base::spec_avx2::mul(a, p, b);
                        assert_eq!(
                            avx2_out.compress(),
                            serial_out.compress(),
                            "vartime_double_base AVX2 vs serial mismatch"
                        );
                    }
                }

                let msm_scalars: alloc::vec::Vec<Scalar> = edge_scalars.to_vec();
                let msm_points: alloc::vec::Vec<EdwardsPoint> =
                    test_points.iter().copied().take(msm_scalars.len()).collect();
                let serial_straus = serial::scalar_mul::straus::Straus::multiscalar_mul(
                    msm_scalars.iter(),
                    msm_points.iter(),
                );
                let avx2_straus =
                    vector::scalar_mul::straus::spec_avx2::Straus::multiscalar_mul(
                        msm_scalars.iter(),
                        msm_points.iter(),
                    );
                assert_eq!(avx2_straus.compress(), serial_straus.compress());

                let opt_points: alloc::vec::Vec<Option<EdwardsPoint>> =
                    msm_points.iter().copied().map(Some).collect();
                let serial_pipp =
                    serial::scalar_mul::pippenger::Pippenger::optional_multiscalar_mul(
                        msm_scalars.iter(),
                        opt_points.iter().copied(),
                    )
                    .unwrap();
                let avx2_pipp = vector::scalar_mul::pippenger::spec_avx2::Pippenger::optional_multiscalar_mul(
                    msm_scalars.iter(),
                    opt_points.iter().copied(),
                )
                .unwrap();
                assert_eq!(avx2_pipp.compress(), serial_pipp.compress());

                let serial_pre =
                    serial::scalar_mul::precomputed_straus::VartimePrecomputedStraus::new(
                        msm_points.iter(),
                    );
                let avx2_pre = vector::scalar_mul::precomputed_straus::spec_avx2::VartimePrecomputedStraus::new(
                    msm_points.iter(),
                );
                let serial_mixed = serial_pre
                    .optional_mixed_multiscalar_mul(
                        msm_scalars.iter(),
                        msm_scalars.iter().rev(),
                        opt_points.iter().copied(),
                    )
                    .unwrap();
                let avx2_mixed = avx2_pre
                    .optional_mixed_multiscalar_mul(
                        msm_scalars.iter(),
                        msm_scalars.iter().rev(),
                        opt_points.iter().copied(),
                    )
                    .unwrap();
                assert_eq!(avx2_mixed.compress(), serial_mixed.compress());
            }
        }
    }
}
