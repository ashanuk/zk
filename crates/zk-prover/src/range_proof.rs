//! Logarithmic Bulletproof range proofs over BLS12-381 G1.
//!
//! The proof follows the standard Bulletproof range construction: bit vectors
//! are committed once, the polynomial opening is reduced to an inner product,
//! and the inner product is proved with logarithmically many L/R points.

use ark_bls12_381::{g1::Config, Fr, G1Affine, G1Projective};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    CurveGroup, VariableBaseMSM,
};
use ark_ff::{Field, PrimeField, Zero};
use ark_serialize::CanonicalSerialize;
use ark_std::UniformRand;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use zk_core::{BlindingFactor, Commitment, CommitmentParams, ZkError};

const MAX_BITS: usize = 16;

/// Kept for source compatibility with the previous linear proof API. New
/// proofs do not contain per-bit OR proofs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitCommitmentProof {
    #[serde(with = "g1_serde")]
    pub a0: G1Affine,
    #[serde(with = "g1_serde")]
    pub a1: G1Affine,
    #[serde(with = "fr_serde")]
    pub e0: Fr,
    #[serde(with = "fr_serde")]
    pub e1: Fr,
    #[serde(with = "fr_serde")]
    pub s0: Fr,
    #[serde(with = "fr_serde")]
    pub s1: Fr,
}

/// A Bulletproof range proof for `commitment - lower_bound*G`.
///
/// The `l_points` and `r_points` fields are the logarithmic inner-product
/// argument transcript. No secret value or bit vector is serialized.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RangeProof {
    #[serde(with = "g1_serde")]
    pub commitment: G1Affine,
    #[serde(with = "g1_serde")]
    pub a: G1Affine,
    #[serde(with = "g1_serde")]
    pub s: G1Affine,
    #[serde(with = "g1_serde")]
    pub t1: G1Affine,
    #[serde(with = "g1_serde")]
    pub t2: G1Affine,
    #[serde(with = "fr_serde")]
    pub tau_x: Fr,
    #[serde(with = "fr_serde")]
    pub mu: Fr,
    #[serde(with = "fr_serde")]
    pub t_hat: Fr,
    #[serde(with = "g1_vec_serde")]
    pub l_points: Vec<G1Affine>,
    #[serde(with = "g1_vec_serde")]
    pub r_points: Vec<G1Affine>,
    #[serde(with = "fr_serde")]
    pub a_final: Fr,
    #[serde(with = "fr_serde")]
    pub b_final: Fr,
    pub n_bits: usize,
    pub lower_bound: u64,
}

/// One Bulletproof transcript proving several range commitments at once.
/// Each commitment is a separate value block in the concatenated IPA vector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedRangeProof {
    #[serde(with = "g1_vec_serde")]
    pub commitments: Vec<G1Affine>,
    #[serde(with = "g1_serde")]
    pub a: G1Affine,
    #[serde(with = "g1_serde")]
    pub s: G1Affine,
    #[serde(with = "g1_serde")]
    pub t1: G1Affine,
    #[serde(with = "g1_serde")]
    pub t2: G1Affine,
    #[serde(with = "fr_serde")]
    pub tau_x: Fr,
    #[serde(with = "fr_serde")]
    pub mu: Fr,
    #[serde(with = "fr_serde")]
    pub t_hat: Fr,
    #[serde(with = "g1_vec_serde")]
    pub l_points: Vec<G1Affine>,
    #[serde(with = "g1_vec_serde")]
    pub r_points: Vec<G1Affine>,
    #[serde(with = "fr_serde")]
    pub a_final: Fr,
    #[serde(with = "fr_serde")]
    pub b_final: Fr,
    pub n_bits: usize,
    pub lower_bounds: Vec<u64>,
}

/// Input parameters for proving a single range predicate.
pub struct RangeProofInput<'a> {
    pub params: &'a CommitmentParams,
    pub value: u64,
    pub blinding: &'a BlindingFactor,
    pub commitment: &'a Commitment,
    pub lower_bound: u64,
    pub n_bits: usize,
    pub nonce: &'a [u8; 32],
}

pub fn prove_range<R: RngCore + CryptoRng>(
    input: RangeProofInput<'_>,
    rng: &mut R,
) -> Result<RangeProof, ZkError> {
    if input.n_bits == 0 || input.n_bits > MAX_BITS {
        return Err(ZkError::CryptoError(format!(
            "invalid range width: {}",
            input.n_bits
        )));
    }
    if input.value < input.lower_bound {
        // Return an opaque error: leaking "range predicate is false" would
        // reveal that value < lower_bound, violating FR-8 result-only output.
        return Err(ZkError::VerificationFailed);
    }
    let shifted = input.value - input.lower_bound;
    if shifted >= (1u64 << input.n_bits) {
        return Err(ZkError::CryptoError("value does not fit the range".into()));
    }

    let n = input.n_bits.next_power_of_two();
    let (g_vec, h_vec, u) = generators(n)?;
    let one = vec![Fr::from(1u64); n];
    let two = (0..n).map(|i| Fr::from(1u64 << i)).collect::<Vec<_>>();

    let a_l = (0..n)
        .map(|i| Fr::from((shifted >> i) & 1))
        .collect::<Vec<_>>();
    let a_r = a_l.iter().map(|v| *v - Fr::from(1u64)).collect::<Vec<_>>();
    let s_l = (0..n).map(|_| Fr::rand(rng)).collect::<Vec<_>>();
    let s_r = (0..n).map(|_| Fr::rand(rng)).collect::<Vec<_>>();
    let alpha = Fr::rand(rng);
    let rho = Fr::rand(rng);

    let a = msm(&g_vec, &a_l)? + msm(&h_vec, &a_r)? + G1Projective::from(input.params.h) * alpha;
    let s = msm(&g_vec, &s_l)? + msm(&h_vec, &s_r)? + G1Projective::from(input.params.h) * rho;
    let a_affine = a.into_affine();
    let s_affine = s.into_affine();
    let y = challenge_scalars(b"bp-y", input.nonce, &[a_affine, s_affine], &[])?;
    if y.is_zero() {
        return Err(ZkError::CryptoError("invalid Bulletproof challenge".into()));
    }
    let z = challenge_scalars(b"bp-z", input.nonce, &[a_affine, s_affine], &[y])?;
    let y_pows = powers(y, n);
    let y_inv_pows = powers(
        y.inverse()
            .ok_or_else(|| ZkError::CryptoError("invalid Bulletproof challenge".into()))?,
        n,
    );
    let ipa_h_vec = h_vec
        .iter()
        .zip(y_inv_pows.iter())
        .map(|(h, y_inv)| (G1Projective::from(*h) * *y_inv).into_affine())
        .collect::<Vec<_>>();
    let z_sq = z * z;

    let l0 = a_l
        .iter()
        .zip(one.iter())
        .map(|(a, o)| *a - z * o)
        .collect::<Vec<_>>();
    let l1 = s_l.clone();
    let r0 = y_pows
        .iter()
        .zip(a_r.iter().zip(one.iter()))
        .map(|(y_i, (a_i, o))| *y_i * (*a_i + z * o))
        .zip(two.iter())
        .map(|(v, two_i)| v + z_sq * two_i)
        .collect::<Vec<_>>();
    let r1 = y_pows
        .iter()
        .zip(s_r.iter())
        .map(|(y_i, s_i)| *y_i * *s_i)
        .collect::<Vec<_>>();
    let t0 = inner_product(&l0, &r0);
    let t1_scalar = inner_product(&l0, &r1) + inner_product(&l1, &r0);
    let t2_scalar = inner_product(&l1, &r1);
    let tau1 = Fr::rand(rng);
    let tau2 = Fr::rand(rng);
    let t1 =
        G1Projective::from(input.params.g) * t1_scalar + G1Projective::from(input.params.h) * tau1;
    let t2 =
        G1Projective::from(input.params.g) * t2_scalar + G1Projective::from(input.params.h) * tau2;
    let t1_affine = t1.into_affine();
    let t2_affine = t2.into_affine();
    let x = challenge_scalars(
        b"bp-x",
        input.nonce,
        &[a_affine, s_affine, t1_affine, t2_affine],
        &[y, z],
    )?;
    if x.is_zero() {
        return Err(ZkError::CryptoError("invalid Bulletproof challenge".into()));
    }
    let x_sq = x * x;
    let gamma = input.blinding.last_bit_factor(Fr::zero(), Fr::from(1u64));
    let tau_x = tau2 * x_sq + tau1 * x + z_sq * gamma;
    let mu = alpha + rho * x;
    let t_hat = t0 + t1_scalar * x + t2_scalar * x_sq;

    let l = l0
        .iter()
        .zip(l1.iter())
        .map(|(l0_i, l1_i)| *l0_i + x * *l1_i)
        .collect();
    let r = r0
        .iter()
        .zip(r1.iter())
        .map(|(r0_i, r1_i)| *r0_i + x * *r1_i)
        .collect();
    let (l_points, r_points, a_final, b_final) = ipa_prove(IpaProveInput {
        a: l,
        b: r,
        g: g_vec,
        h: ipa_h_vec,
        u,
        nonce: input.nonce,
        a_commit: a_affine,
        s_commit: s_affine,
        t1: t1_affine,
        t2: t2_affine,
    })?;

    Ok(RangeProof {
        commitment: *input.commitment.inner(),
        a: a_affine,
        s: s_affine,
        t1: t1_affine,
        t2: t2_affine,
        tau_x,
        mu,
        t_hat,
        l_points,
        r_points,
        a_final,
        b_final,
        n_bits: n,
        lower_bound: input.lower_bound,
    })
}

/// Input parameters for proving an aggregated range predicate.
pub struct AggregateRangeProofInput<'a> {
    pub params: &'a CommitmentParams,
    pub values: &'a [u64],
    pub blindings: &'a [BlindingFactor],
    pub commitments: &'a [Commitment],
    pub lower_bounds: &'a [u64],
    pub n_bits: usize,
    pub nonce: &'a [u8; 32],
}

/// Prove several equal-width ranges with one shared logarithmic IPA.
pub fn prove_aggregated_range<R: RngCore + CryptoRng>(
    input: AggregateRangeProofInput<'_>,
    rng: &mut R,
) -> Result<AggregatedRangeProof, ZkError> {
    if input.values.is_empty()
        || input.values.len() != input.blindings.len()
        || input.values.len() != input.commitments.len()
        || input.values.len() != input.lower_bounds.len()
        || input.n_bits == 0
        || input.n_bits > MAX_BITS
    {
        return Err(ZkError::CryptoError(
            "invalid aggregated range inputs".into(),
        ));
    }
    for ((value, lower), commitment) in input
        .values
        .iter()
        .zip(input.lower_bounds)
        .zip(input.commitments)
    {
        if value < lower || value - lower >= (1u64 << input.n_bits) {
            return Err(ZkError::CryptoError("value does not fit the range".into()));
        }
        let expected = G1Projective::from(input.params.g) * Fr::from(*value)
            + G1Projective::from(input.params.h)
                * blinding_for_commitment(input.blindings, input.commitments, commitment)?;
        if expected.into_affine() != *commitment.inner() {
            return Err(ZkError::CryptoError("commitment mismatch".into()));
        }
    }

    let block_count = input.values.len();
    let n = block_count * input.n_bits;
    let (g_vec, h_vec, u) = generators(n.next_power_of_two())?;
    let n = g_vec.len();
    let mut a_l = vec![Fr::zero(); n];
    // Padded slots represent zero bits, so they still satisfy a_R = a_L - 1.
    let mut a_r = vec![-Fr::from(1u64); n];
    let mut two = vec![Fr::zero(); n];
    for block in 0..block_count {
        for i in 0..input.n_bits {
            let index = block * input.n_bits + i;
            a_l[index] = Fr::from(((input.values[block] - input.lower_bounds[block]) >> i) & 1);
            a_r[index] = a_l[index] - Fr::from(1u64);
            two[index] = Fr::from(1u64 << i);
        }
    }
    let one = vec![Fr::from(1u64); n];
    let s_l = (0..n).map(|_| Fr::rand(rng)).collect::<Vec<_>>();
    let s_r = (0..n).map(|_| Fr::rand(rng)).collect::<Vec<_>>();
    let alpha = Fr::rand(rng);
    let rho = Fr::rand(rng);
    let a = msm(&g_vec, &a_l)? + msm(&h_vec, &a_r)? + G1Projective::from(input.params.h) * alpha;
    let s = msm(&g_vec, &s_l)? + msm(&h_vec, &s_r)? + G1Projective::from(input.params.h) * rho;
    let a_affine = a.into_affine();
    let s_affine = s.into_affine();
    let y = challenge_scalars(b"bp-y", input.nonce, &[a_affine, s_affine], &[])?;
    let y_inverse = y
        .inverse()
        .ok_or_else(|| ZkError::CryptoError("invalid challenge".into()))?;
    let z = challenge_scalars(b"bp-z", input.nonce, &[a_affine, s_affine], &[y])?;
    let y_pows = powers(y, n);
    let ipa_h_vec = h_vec
        .iter()
        .zip(powers(y_inverse, n))
        .map(|(h, y_i)| (G1Projective::from(*h) * y_i).into_affine())
        .collect::<Vec<_>>();
    let mut z_pows = Vec::with_capacity(block_count);
    for block in 0..block_count {
        z_pows.push(z.pow([block as u64 + 2]));
    }
    let l0 = a_l
        .iter()
        .zip(one.iter())
        .map(|(a, one)| *a - z * one)
        .collect::<Vec<_>>();
    let l1 = s_l.clone();
    let r0 = y_pows
        .iter()
        .zip(a_r.iter().zip(two.iter()))
        .enumerate()
        .map(|(i, (y_i, (a_i, two_i)))| {
            let block_z = if i < block_count * input.n_bits {
                z_pows[i / input.n_bits]
            } else {
                Fr::zero()
            };
            *y_i * (*a_i + z) + block_z * *two_i
        })
        .collect::<Vec<_>>();
    let r1 = y_pows
        .iter()
        .zip(s_r.iter())
        .map(|(y_i, s_i)| *y_i * *s_i)
        .collect::<Vec<_>>();
    let t0 = inner_product(&l0, &r0);
    let t1_scalar = inner_product(&l0, &r1) + inner_product(&l1, &r0);
    let t2_scalar = inner_product(&l1, &r1);
    let tau1 = Fr::rand(rng);
    let tau2 = Fr::rand(rng);
    let t1 = (G1Projective::from(input.params.g) * t1_scalar
        + G1Projective::from(input.params.h) * tau1)
        .into_affine();
    let t2 = (G1Projective::from(input.params.g) * t2_scalar
        + G1Projective::from(input.params.h) * tau2)
        .into_affine();
    let x = challenge_scalars(b"bp-x", input.nonce, &[a_affine, s_affine, t1, t2], &[y, z])?;
    let x_sq = x * x;
    let mut tau_x = tau2 * x_sq + tau1 * x;
    for (block, commitment) in input.commitments.iter().enumerate().take(block_count) {
        tau_x += z_pows[block]
            * blinding_for_commitment(input.blindings, input.commitments, commitment)?;
    }
    let mu = alpha + rho * x;
    let t_hat = t0 + t1_scalar * x + t2_scalar * x_sq;
    let l: Vec<Fr> = l0
        .iter()
        .zip(l1.iter())
        .map(|(left, right)| *left + x * *right)
        .collect();
    let r: Vec<Fr> = r0
        .iter()
        .zip(r1.iter())
        .map(|(left, right)| *left + x * *right)
        .collect();
    if t_hat != inner_product(&l, &r) {
        return Err(ZkError::CryptoError(
            "aggregated inner-product mismatch".into(),
        ));
    }
    let (l_points, r_points, a_final, b_final) = ipa_prove(IpaProveInput {
        a: l,
        b: r,
        g: g_vec,
        h: ipa_h_vec,
        u,
        nonce: input.nonce,
        a_commit: a_affine,
        s_commit: s_affine,
        t1,
        t2,
    })?;
    Ok(AggregatedRangeProof {
        commitments: input.commitments.iter().map(|c| *c.inner()).collect(),
        a: a_affine,
        s: s_affine,
        t1,
        t2,
        tau_x,
        mu,
        t_hat,
        l_points,
        r_points,
        a_final,
        b_final,
        n_bits: input.n_bits,
        lower_bounds: input.lower_bounds.to_vec(),
    })
}

fn blinding_for_commitment(
    blindings: &[BlindingFactor],
    commitments: &[Commitment],
    commitment: &Commitment,
) -> Result<Fr, ZkError> {
    let index = commitments
        .iter()
        .position(|candidate| candidate == commitment)
        .ok_or_else(|| ZkError::CryptoError("commitment not found in blinding lookup".into()))?;
    Ok(blindings[index].last_bit_factor(Fr::zero(), Fr::from(1u64)))
}

pub fn verify_range_proof(
    params: &CommitmentParams,
    proof: &RangeProof,
    nonce: &[u8; 32],
) -> Result<(), ZkError> {
    let n = proof.n_bits;
    if n == 0
        || n > MAX_BITS
        || !n.is_power_of_two()
        || proof.l_points.len() != n.trailing_zeros() as usize
        || proof.r_points.len() != proof.l_points.len()
    {
        return Err(ZkError::VerificationFailed);
    }
    let (g_vec, h_vec, u) = generators(n).map_err(|_| ZkError::VerificationFailed)?;
    let one = vec![Fr::from(1u64); n];
    let two = (0..n).map(|i| Fr::from(1u64 << i)).collect::<Vec<_>>();
    let y = challenge_scalars(b"bp-y", nonce, &[proof.a, proof.s], &[])
        .map_err(|_| ZkError::VerificationFailed)?;
    if y.is_zero() {
        return Err(ZkError::VerificationFailed);
    }
    let z = challenge_scalars(b"bp-z", nonce, &[proof.a, proof.s], &[y])
        .map_err(|_| ZkError::VerificationFailed)?;
    let y_pows = powers(y, n);
    let y_inv_pows = powers(y.inverse().ok_or(ZkError::VerificationFailed)?, n);
    let ipa_h_vec = h_vec
        .iter()
        .zip(y_inv_pows.iter())
        .map(|(h, y_inv)| (G1Projective::from(*h) * *y_inv).into_affine())
        .collect::<Vec<_>>();
    let x = challenge_scalars(
        b"bp-x",
        nonce,
        &[proof.a, proof.s, proof.t1, proof.t2],
        &[y, z],
    )
    .map_err(|_| ZkError::VerificationFailed)?;
    if x.is_zero() {
        return Err(ZkError::VerificationFailed);
    }
    let x_sq = x * x;
    let z_sq = z * z;

    let delta = (z - z_sq) * inner_product(&one, &y_pows) - z_sq * z * inner_product(&one, &two);
    let shifted = G1Projective::from(proof.commitment)
        - G1Projective::from(params.g) * Fr::from(proof.lower_bound);
    let rhs = shifted * z_sq
        + G1Projective::from(params.g) * delta
        + G1Projective::from(proof.t1) * x
        + G1Projective::from(proof.t2) * x_sq;
    let lhs =
        G1Projective::from(params.g) * proof.t_hat + G1Projective::from(params.h) * proof.tau_x;
    if lhs != rhs {
        return Err(ZkError::VerificationFailed);
    }

    let p = G1Projective::from(proof.a) + G1Projective::from(proof.s) * x - msm(&g_vec, &one)? * z
        + msm(
            &ipa_h_vec,
            &y_pows
                .iter()
                .zip(two.iter())
                .map(|(y_i, two_i)| z * *y_i + z_sq * *two_i)
                .collect::<Vec<_>>(),
        )?
        - G1Projective::from(params.h) * proof.mu
        + u * proof.t_hat;
    let mut folded_g = g_vec;
    let mut folded_h = ipa_h_vec;
    let mut folded_p = p;
    for (round, (l, r)) in proof.l_points.iter().zip(proof.r_points.iter()).enumerate() {
        let challenge = ipa_challenge(
            nonce,
            round,
            &[proof.a, proof.s, proof.t1, proof.t2],
            *l,
            *r,
        )
        .map_err(|_| ZkError::VerificationFailed)?;
        let inverse = challenge.inverse().ok_or(ZkError::VerificationFailed)?;
        folded_p = G1Projective::from(*l) * (challenge * challenge)
            + folded_p
            + G1Projective::from(*r) * (inverse * inverse);
        let half = folded_g.len() / 2;
        let (g_left, g_right) = folded_g.split_at(half);
        let (h_left, h_right) = folded_h.split_at(half);
        folded_g = g_left
            .iter()
            .zip(g_right.iter())
            .map(|(left, right)| {
                (G1Projective::from(*left) * inverse + G1Projective::from(*right) * challenge)
                    .into_affine()
            })
            .collect();
        folded_h = h_left
            .iter()
            .zip(h_right.iter())
            .map(|(left, right)| {
                (G1Projective::from(*left) * challenge + G1Projective::from(*right) * inverse)
                    .into_affine()
            })
            .collect();
    }
    let expected = G1Projective::from(folded_g[0]) * proof.a_final
        + G1Projective::from(folded_h[0]) * proof.b_final
        + u * (proof.a_final * proof.b_final);
    if folded_p != expected {
        return Err(ZkError::VerificationFailed);
    }
    Ok(())
}

/// Verify one aggregated transcript and all of its committed value blocks.
pub fn verify_aggregated_range(
    params: &CommitmentParams,
    proof: &AggregatedRangeProof,
    nonce: &[u8; 32],
) -> Result<(), ZkError> {
    if proof.commitments.is_empty()
        || proof.commitments.len() != proof.lower_bounds.len()
        || proof.n_bits == 0
        || proof.n_bits > MAX_BITS
    {
        return Err(ZkError::VerificationFailed);
    }
    let block_count = proof.commitments.len();
    let vector_len = block_count * proof.n_bits;
    let (g_vec, h_vec, u) =
        generators(vector_len.next_power_of_two()).map_err(|_| ZkError::VerificationFailed)?;
    let n = g_vec.len();
    let one = vec![Fr::from(1u64); n];
    let mut two = vec![Fr::zero(); n];
    for block in 0..block_count {
        for i in 0..proof.n_bits {
            two[block * proof.n_bits + i] = Fr::from(1u64 << i);
        }
    }
    let y = challenge_scalars(b"bp-y", nonce, &[proof.a, proof.s], &[])
        .map_err(|_| ZkError::VerificationFailed)?;
    let y_inverse = y.inverse().ok_or(ZkError::VerificationFailed)?;
    let z = challenge_scalars(b"bp-z", nonce, &[proof.a, proof.s], &[y])
        .map_err(|_| ZkError::VerificationFailed)?;
    let y_pows = powers(y, n);
    let ipa_h_vec = h_vec
        .iter()
        .zip(powers(y_inverse, n))
        .map(|(h, y_i)| (G1Projective::from(*h) * y_i).into_affine())
        .collect::<Vec<_>>();
    let mut z_pows = Vec::with_capacity(block_count);
    for block in 0..block_count {
        z_pows.push(z.pow([block as u64 + 2]));
    }
    let x = challenge_scalars(
        b"bp-x",
        nonce,
        &[proof.a, proof.s, proof.t1, proof.t2],
        &[y, z],
    )
    .map_err(|_| ZkError::VerificationFailed)?;
    let x_sq = x * x;
    let mut delta = (z - z * z) * inner_product(&one, &y_pows);
    for (block, _) in z_pows.iter().enumerate() {
        let block_two = &two[block * proof.n_bits..(block + 1) * proof.n_bits];
        delta -= z.pow([block as u64 + 3]) * inner_product(&one[..proof.n_bits], block_two);
    }
    let mut rhs = G1Projective::from(params.g) * delta
        + G1Projective::from(proof.t1) * x
        + G1Projective::from(proof.t2) * x_sq;
    for (commitment, (lower, z_power)) in proof
        .commitments
        .iter()
        .zip(proof.lower_bounds.iter().zip(z_pows.iter()))
    {
        let shifted =
            G1Projective::from(*commitment) - G1Projective::from(params.g) * Fr::from(*lower);
        rhs += shifted * *z_power;
    }
    let lhs =
        G1Projective::from(params.g) * proof.t_hat + G1Projective::from(params.h) * proof.tau_x;
    if lhs != rhs {
        return Err(ZkError::VerificationFailed);
    }

    // The z*y^i component applies to every IPA slot, including padded slots.
    // Only the power-of-two term is limited to real predicate blocks.
    let mut h_scalars = y_pows.iter().map(|y_i| z * *y_i).collect::<Vec<_>>();
    for (block, z_power) in z_pows.iter().enumerate().take(block_count) {
        for i in 0..proof.n_bits {
            let index = block * proof.n_bits + i;
            h_scalars[index] += *z_power * two[index];
        }
    }
    let p = G1Projective::from(proof.a) + G1Projective::from(proof.s) * x - msm(&g_vec, &one)? * z
        + msm(&ipa_h_vec, &h_scalars)?
        - G1Projective::from(params.h) * proof.mu
        + u * proof.t_hat;
    let mut folded_g = g_vec;
    let mut folded_h = ipa_h_vec;
    let mut folded_p = p;
    for (round, (l, r)) in proof.l_points.iter().zip(proof.r_points.iter()).enumerate() {
        let challenge = ipa_challenge(
            nonce,
            round,
            &[proof.a, proof.s, proof.t1, proof.t2],
            *l,
            *r,
        )
        .map_err(|_| ZkError::VerificationFailed)?;
        let inverse = challenge.inverse().ok_or(ZkError::VerificationFailed)?;
        folded_p = G1Projective::from(*l) * (challenge * challenge)
            + folded_p
            + G1Projective::from(*r) * (inverse * inverse);
        let half = folded_g.len() / 2;
        let (g_left, g_right) = folded_g.split_at(half);
        let (h_left, h_right) = folded_h.split_at(half);
        folded_g = g_left
            .iter()
            .zip(g_right.iter())
            .map(|(left, right)| {
                (G1Projective::from(*left) * inverse + G1Projective::from(*right) * challenge)
                    .into_affine()
            })
            .collect();
        folded_h = h_left
            .iter()
            .zip(h_right.iter())
            .map(|(left, right)| {
                (G1Projective::from(*left) * challenge + G1Projective::from(*right) * inverse)
                    .into_affine()
            })
            .collect();
    }
    let expected = G1Projective::from(folded_g[0]) * proof.a_final
        + G1Projective::from(folded_h[0]) * proof.b_final
        + u * (proof.a_final * proof.b_final);
    if folded_p != expected {
        return Err(ZkError::VerificationFailed);
    }
    Ok(())
}

pub struct IpaProveInput<'a> {
    pub a: Vec<Fr>,
    pub b: Vec<Fr>,
    pub g: Vec<G1Affine>,
    pub h: Vec<G1Affine>,
    pub u: G1Projective,
    pub nonce: &'a [u8; 32],
    pub a_commit: G1Affine,
    pub s_commit: G1Affine,
    pub t1: G1Affine,
    pub t2: G1Affine,
}

fn ipa_prove(input: IpaProveInput<'_>) -> Result<(Vec<G1Affine>, Vec<G1Affine>, Fr, Fr), ZkError> {
    let mut a = input.a;
    let mut b = input.b;
    let mut g = input.g;
    let mut h = input.h;
    let mut l_points = Vec::new();
    let mut r_points = Vec::new();
    while a.len() > 1 {
        let half = a.len() / 2;
        let (a_l, a_r) = a.split_at(half);
        let (b_l, b_r) = b.split_at(half);
        let (g_l, g_r) = g.split_at(half);
        let (h_l, h_r) = h.split_at(half);
        let l = msm(g_r, a_l)? + msm(h_l, b_r)? + input.u * inner_product(a_l, b_r);
        let r = msm(g_l, a_r)? + msm(h_r, b_l)? + input.u * inner_product(a_r, b_l);
        let l_affine = l.into_affine();
        let r_affine = r.into_affine();
        let challenge = ipa_challenge(
            input.nonce,
            l_points.len(),
            &[input.a_commit, input.s_commit, input.t1, input.t2],
            l_affine,
            r_affine,
        )?;
        let inverse = challenge
            .inverse()
            .ok_or_else(|| ZkError::CryptoError("invalid IPA challenge".into()))?;
        a = a_l
            .iter()
            .zip(a_r.iter())
            .map(|(left, right)| challenge * *left + inverse * *right)
            .collect();
        b = b_l
            .iter()
            .zip(b_r.iter())
            .map(|(left, right)| inverse * *left + challenge * *right)
            .collect();
        g = g_l
            .iter()
            .zip(g_r.iter())
            .map(|(left, right)| {
                (G1Projective::from(*left) * inverse + G1Projective::from(*right) * challenge)
                    .into_affine()
            })
            .collect();
        h = h_l
            .iter()
            .zip(h_r.iter())
            .map(|(left, right)| {
                (G1Projective::from(*left) * challenge + G1Projective::from(*right) * inverse)
                    .into_affine()
            })
            .collect();
        l_points.push(l_affine);
        r_points.push(r_affine);
    }
    Ok((l_points, r_points, a[0], b[0]))
}

fn generators(n: usize) -> Result<(Vec<G1Affine>, Vec<G1Affine>, G1Projective), ZkError> {
    let g = derive_generators(b"ZK-IPA-G-")?;
    let h = derive_generators(b"ZK-IPA-H-")?;
    let mut g_vec = Vec::with_capacity(n);
    let mut h_vec = Vec::with_capacity(n);
    for i in 0..n {
        g_vec.push(g(i));
        h_vec.push(h(i));
    }
    let u = derive_point(b"ZK-IPA-U-", 0)?;
    Ok((g_vec, h_vec, G1Projective::from(u)))
}

fn derive_generators(dst: &'static [u8]) -> Result<impl Fn(usize) -> G1Affine, ZkError> {
    let hasher = MapToCurveBasedHasher::<
        G1Projective,
        ark_ff::field_hashers::DefaultFieldHasher<Sha256>,
        WBMap<Config>,
    >::new(dst)
    .map_err(|_| ZkError::CryptoError("generator derivation failed".into()))?;
    // Hash the index as a fixed-width u64: `usize::to_le_bytes` is 4 bytes on
    // 32-bit targets (wasm32, armv7) and 8 on 64-bit ones, which would give a
    // 32-bit Prover different generators than a 64-bit Verifier. The u64
    // encoding is byte-identical to what 64-bit targets already produced.
    Ok(move |index: usize| {
        hasher
            .hash(&(index as u64).to_le_bytes())
            .expect("fixed generator hash")
    })
}

fn derive_point(dst: &'static [u8], index: usize) -> Result<G1Affine, ZkError> {
    let hasher = MapToCurveBasedHasher::<
        G1Projective,
        ark_ff::field_hashers::DefaultFieldHasher<Sha256>,
        WBMap<Config>,
    >::new(dst)
    .map_err(|_| ZkError::CryptoError("generator derivation failed".into()))?;
    // Fixed-width u64 for cross-platform generators — see `derive_generators`.
    hasher
        .hash(&(index as u64).to_le_bytes())
        .map_err(|_| ZkError::CryptoError("generator derivation failed".into()))
}

fn msm(points: &[G1Affine], scalars: &[Fr]) -> Result<G1Projective, ZkError> {
    // Propagate errors rather than panic: a length mismatch indicates a bug in
    // the caller, but panics in crypto code are observable side-channels.
    G1Projective::msm(points, scalars)
        .map_err(|_| ZkError::CryptoError("msm: point and scalar slice lengths differ".into()))
}

fn inner_product(a: &[Fr], b: &[Fr]) -> Fr {
    a.iter().zip(b.iter()).map(|(x, y)| *x * *y).sum()
}

fn powers(base: Fr, n: usize) -> Vec<Fr> {
    let mut out = Vec::with_capacity(n);
    let mut current = Fr::from(1u64);
    for _ in 0..n {
        out.push(current);
        current *= base;
    }
    out
}

fn challenge_scalars(
    tag: &[u8],
    nonce: &[u8; 32],
    points: &[G1Affine],
    scalars: &[Fr],
) -> Result<Fr, ZkError> {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(nonce);
    for point in points {
        let mut bytes = Vec::new();
        point
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::CryptoError("transcript serialization failed".into()))?;
        h.update(bytes);
    }
    for scalar in scalars {
        let mut bytes = Vec::new();
        scalar
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::CryptoError("transcript serialization failed".into()))?;
        h.update(bytes);
    }
    Ok(Fr::from_be_bytes_mod_order(&h.finalize()))
}

fn ipa_challenge(
    nonce: &[u8; 32],
    round: usize,
    anchors: &[G1Affine],
    l: G1Affine,
    r: G1Affine,
) -> Result<Fr, ZkError> {
    let mut h = Sha256::new();
    h.update(b"bp-ipa");
    h.update(nonce);
    h.update((round as u64).to_le_bytes());
    for point in anchors.iter().chain([&l, &r]) {
        let mut bytes = Vec::new();
        point
            .serialize_compressed(&mut bytes)
            .map_err(|_| ZkError::CryptoError("transcript serialization failed".into()))?;
        h.update(bytes);
    }
    Ok(Fr::from_be_bytes_mod_order(&h.finalize()))
}

mod g1_serde {
    use super::*;
    use ark_serialize::CanonicalDeserialize;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(p: &G1Affine, s: S) -> Result<S::Ok, S::Error> {
        let mut b = Vec::new();
        p.serialize_compressed(&mut b)
            .map_err(serde::ser::Error::custom)?;
        s.serialize_bytes(&b)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<G1Affine, D::Error> {
        let b = serde_bytes::ByteBuf::deserialize(d)?.into_vec();
        G1Affine::deserialize_compressed(b.as_slice()).map_err(serde::de::Error::custom)
    }
}

mod g1_vec_serde {
    use super::*;
    use ark_serialize::CanonicalDeserialize;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[G1Affine], s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for p in v {
            let mut b = Vec::new();
            p.serialize_compressed(&mut b)
                .map_err(serde::ser::Error::custom)?;
            seq.serialize_element(&serde_bytes::Bytes::new(&b))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<G1Affine>, D::Error> {
        let raw: Vec<serde_bytes::ByteBuf> = Deserialize::deserialize(d)?;
        raw.iter()
            .map(|b| G1Affine::deserialize_compressed(b.as_ref()).map_err(serde::de::Error::custom))
            .collect()
    }
}

mod fr_serde {
    use super::*;
    use ark_serialize::CanonicalDeserialize;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(f: &Fr, s: S) -> Result<S::Ok, S::Error> {
        let mut b = Vec::new();
        f.serialize_compressed(&mut b)
            .map_err(serde::ser::Error::custom)?;
        s.serialize_bytes(&b)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fr, D::Error> {
        let b = serde_bytes::ByteBuf::deserialize(d)?.into_vec();
        Fr::deserialize_compressed(b.as_slice()).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::AffineRepr;
    use rand::thread_rng;

    #[test]
    fn sixteen_bit_proof_round_trips_and_uses_logarithmic_rounds() {
        let mut rng = thread_rng();
        let params = CommitmentParams::default();
        let nonce = [7u8; 32];
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &Fr::from(42u64), &blinding);
        let proof = prove_range(
            RangeProofInput {
                params: &params,
                value: 42,
                blinding: &blinding,
                commitment: &commitment,
                lower_bound: 0,
                n_bits: 16,
                nonce: &nonce,
            },
            &mut rng,
        )
        .unwrap();
        assert_eq!(proof.l_points.len(), 4);
        assert!(verify_range_proof(&params, &proof, &nonce).is_ok());
    }

    #[test]
    fn wrong_nonce_and_tampering_are_rejected() {
        let mut rng = thread_rng();
        let params = CommitmentParams::default();
        let nonce = [7u8; 32];
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &Fr::from(42u64), &blinding);
        let mut proof = prove_range(
            RangeProofInput {
                params: &params,
                value: 42,
                blinding: &blinding,
                commitment: &commitment,
                lower_bound: 0,
                n_bits: 16,
                nonce: &nonce,
            },
            &mut rng,
        )
        .unwrap();
        assert!(verify_range_proof(&params, &proof, &[8u8; 32]).is_err());
        proof.l_points[0] = G1Affine::generator();
        assert!(verify_range_proof(&params, &proof, &nonce).is_err());
    }
}
