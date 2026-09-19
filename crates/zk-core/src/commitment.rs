//! Pedersen Commitment over BLS12-381 G1.
//!
//! # What is a Pedersen Commitment?
//!
//! A Pedersen commitment is a way to "lock" a secret value into a single
//! curve point such that:
//!
//! - **Hiding**: the commitment reveals nothing about the value. An observer
//!   who sees `C` cannot determine `v`, even with unlimited compute, because
//!   the random blinding factor `r` makes every commitment look uniform.
//!
//! - **Binding**: the Prover cannot open `C` to a *different* value than the
//!   one they originally committed to. This requires solving the discrete
//!   logarithm problem — computationally infeasible on BLS12-381.
//!
//! The formula is:
//!
//! ```text
//! C = v·G + r·H
//! ```
//!
//! Where:
//! - `v` is the secret value (e.g., age = 28), as a BLS12-381 scalar
//! - `r` is a fresh random scalar (the blinding factor) — kept secret by the Prover
//! - `G` is the standard generator of the BLS12-381 G1 group (public, fixed)
//! - `H` is a second generator with *unknown* discrete log relative to G (public, fixed)
//! - `C` is the resulting G1 curve point — the commitment (public, sent to Verifier)
//!
//! # Why must H have unknown discrete log relative to G?
//!
//! If we knew `k` such that `H = k·G`, then given any commitment `C = v·G + r·H`,
//! we could compute `C = (v + r·k)·G` — collapsing it to a single-generator
//! commitment. The binding property would break: an attacker could open `C`
//! to *any* value they want by choosing a different `r`. To prevent this, `H`
//! must be generated via a hash-to-curve function from a domain separator string
//! — a "nothing up my sleeve" point whose discrete log nobody knows.
//!
//! # Why the same curve as BBS+? (Option 1 rationale)
//!
//! BBS+ also operates on BLS12-381 and produces its own commitments to hidden
//! attributes internally. Because our Pedersen commitment and the BBS+ attribute
//! commitment live in the *same scalar field*, the scalar `v` (age) is literally
//! the same mathematical object in both. The Verifier can confirm that the value
//! range-proved in the Bulletproof is identical to the value signed by the
//! Authority — without either side learning what that value is.
//!
//! If we used a different curve (e.g. Ristretto25519), `v` would need to be
//! represented in a different field, and linking the two would require a complex
//! cross-group Sigma protocol — the risk we explicitly chose to avoid.

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    AffineRepr, CurveGroup,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ZkError;

// ============================================================================
// Commitment Parameters (public, fixed for the lifetime of the system)
// ============================================================================

/// Domain separator string used to derive the H generator via hash-to-curve.
///
/// This string must never change. Changing it would produce a different H point,
/// making all existing proofs unverifiable. It is deliberately specific to this
/// system and version to avoid cross-system confusion.
const PEDERSEN_H_DST: &[u8] = b"ZK-IDENTITY-PEDERSEN-H-BLS12381-v1";

/// The fixed public parameters for the Pedersen commitment scheme.
///
/// Both G and H are curve points on BLS12-381 G1. They are the same for every
/// commitment made in this system — every Prover and every Verifier uses the
/// same parameters. Changing these parameters invalidates all existing proofs.
///
/// This struct is constructed once at startup via `CommitmentParams::default()`
/// and reused for all commitment operations.
pub struct CommitmentParams {
    /// G — the standard generator of the BLS12-381 G1 group.
    ///
    /// This is a well-known, standardised point. Its discrete log is defined
    /// to be 1 by convention. Every BLS12-381 implementation uses the same G.
    pub g: G1Affine,

    /// H — a second generator whose discrete log relative to G is unknown.
    ///
    /// Derived deterministically via the IETF hash-to-curve algorithm (RFC 9380)
    /// from the domain separator `PEDERSEN_H_DST`. Because hash-to-curve is
    /// modelled as a random oracle, nobody (not even the system designers) knows
    /// the value `k` such that `H = k·G`. This is what makes Pedersen
    /// commitments computationally binding.
    pub h: G1Affine,
}

impl CommitmentParams {
    /// Construct the commitment parameters.
    ///
    /// `G` is fetched from the BLS12-381 standard constants.
    /// `H` is derived via hash-to-curve from the fixed domain separator.
    ///
    /// This operation runs once and the result should be reused. It involves
    /// a hash-to-curve computation (a few hundred microseconds) but no
    /// cryptographic secrets.
    pub fn new() -> Result<Self, ZkError> {
        // G — the standard BLS12-381 G1 generator.
        let g = G1Affine::generator();

        // H — hash-to-curve using the WB (Wahby-Boneh) map, which is the
        // IETF-standardised method for BLS12-381 G1 (RFC 9380, Section 8.8.1).
        //
        // `WBMap` maps a field element to a curve point in a way that is
        // provably indistinguishable from a random oracle. This gives us the
        // "unknown discrete log" property we need for Pedersen binding.
        //
        // The DST (domain separation tag) ensures that this H is specific to
        // our system — a different DST produces a completely different H.
        let hasher = MapToCurveBasedHasher::<
            G1Projective,
            ark_ff::field_hashers::DefaultFieldHasher<sha2::Sha256>,
            WBMap<ark_bls12_381::g1::Config>,
        >::new(PEDERSEN_H_DST)
        .map_err(|e| ZkError::CryptoError(format!("failed to construct H generator: {e:?}")))?;

        let h = hasher
            .hash(PEDERSEN_H_DST)
            .map_err(|e| ZkError::CryptoError(format!("hash-to-curve failed: {e:?}")))?;
        // Note: MapToCurveBasedHasher::hash already returns G1Affine directly.

        Ok(Self { g, h })
    }
}

impl Default for CommitmentParams {
    fn default() -> Self {
        // Panic here is acceptable because this is a hard system invariant —
        // if H cannot be generated, the system cannot function at all.
        Self::new().expect("Pedersen H generator derivation must succeed")
    }
}

// ============================================================================
// Blinding Factor (secret — zeroized on drop)
// ============================================================================

/// A cryptographically random scalar used to blind a Pedersen commitment.
///
/// The blinding factor is the `r` in `C = v·G + r·H`. It must be:
/// - Fresh (newly generated from a CSPRNG) for every new commitment.
/// - Secret — never transmitted, never stored to disk.
/// - Zeroized from RAM as soon as the commitment is assembled.
///
/// # Why zeroize?
///
/// If `r` leaks (e.g. via a memory dump, a swap file, or a side-channel),
/// an attacker can compute `v = (C - r·H) · (G⁻¹)`, recovering the hidden
/// value from the public commitment. Zeroize eliminates this risk.
///
/// # Lifetime
///
/// A `BlindingFactor` is created at the start of proof generation, used to
/// produce a commitment, and then must be passed alongside the commitment to
/// the range proof function (which needs `r` to prove things about `v`).
/// After the range proof is assembled, the `BlindingFactor` should be dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BlindingFactor(pub(crate) Fr);

impl BlindingFactor {
    /// Construct the zero blinding used when linking a public device-key hash.
    pub fn zero() -> Self {
        Self(Fr::from(0u64))
    }

    /// Generate a fresh random blinding factor from a cryptographically
    /// secure random number generator.
    ///
    /// The `rng` must implement `CryptoRng` — the marker trait that asserts
    /// the source is suitable for cryptographic use. Passing a deterministic
    /// PRNG (e.g. `SmallRng`) will cause a compile-time error.
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        // `Fr::rand` generates a uniform random scalar in [0, q).
        // `ark_std::UniformRand` uses the provided RNG internally.
        use ark_std::UniformRand;
        Self(Fr::rand(rng))
    }

    /// Return the negated blinding factor (-r).
    /// Used when generating correlated linking and range proofs.
    pub fn negate(&self) -> Self {
        use std::ops::Neg;
        Self(self.0.neg())
    }

    /// Expose the inner scalar for use within `zk-core` only.
    ///
    /// `pub(crate)` — the raw `Fr` scalar must not escape this crate.
    /// External crates use the named operation methods below instead.
    pub(crate) fn inner(&self) -> &Fr {
        &self.0
    }

    /// Compute the Schnorr response `r̃ + c·r` for a Sigma protocol.
    ///
    /// This is the standard Fiat-Shamir response formula used in linking
    /// proofs: given a random commitment `r̃`, a Fiat-Shamir challenge `c`,
    /// and this blinding factor `r`, returns `r̃ + c·r`.
    ///
    /// # Why a method instead of exposing `inner()`?
    ///
    /// Providing only the *result* of the operation — not the raw scalar —
    /// ensures the secret never escapes this type. Callers in `zk-prover`
    /// can perform the Sigma protocol response step without being able to
    /// log, serialise, or otherwise leak `r`.
    pub fn schnorr_response(&self, r_tilde: Fr, challenge: Fr) -> Fr {
        r_tilde + challenge * self.0
    }

    /// Compute `(r − partial_sum) · inv_power` — the last bit-blinding factor
    /// in the range proof bit decomposition.
    ///
    /// During range proof generation the prover chooses `n-1` blinding factors
    /// `r[0..n-2]` uniformly at random and then must set the final one so that
    /// `Σ(2ⁱ·rᵢ) = r` (the original blinding for the commitment). This method
    /// computes that final factor without exposing the raw scalar.
    ///
    /// `partial_sum = Σ_{i<n-1}(2ⁱ·r[i])` and `inv_power = (2^(n-1))⁻¹ mod q`.
    pub fn last_bit_factor(&self, partial_sum: Fr, inv_power: Fr) -> Fr {
        (self.0 - partial_sum) * inv_power
    }
}

// ============================================================================
// Commitment (public — sent to Verifier)
// ============================================================================

/// A Pedersen commitment: `C = v·G + r·H` on BLS12-381 G1.
///
/// This is a BLS12-381 G1 affine point. It is:
/// - Public — included in the `ProofPacket` sent to the Verifier.
/// - Hiding — reveals nothing about `v` without knowing `r`.
/// - Binding — cannot be opened to a different `v` without solving DLP.
///
/// The commitment is the bridge between the BBS+ proof and the Bulletproof:
/// - The BBS+ proof commits to the hidden attribute as this exact point.
/// - The Bulletproof range proof proves a statement about the value inside it.
/// - The Verifier checks that both proofs reference the same commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commitment(
    // We store the point in compressed affine form (48 bytes) for efficient
    // serialization. Projective form is used only during arithmetic.
    #[serde(
        serialize_with = "serialize_g1affine",
        deserialize_with = "deserialize_g1affine"
    )]
    G1Affine,
);

impl Commitment {
    /// Create a commitment to `value` with blinding factor `blinding`.
    ///
    /// Computes `C = value·G + blinding·H` using the provided parameters.
    ///
    /// # Why projective arithmetic?
    ///
    /// G1 points can be represented in two forms:
    /// - **Affine** `(x, y)`: compact, used for serialization and storage.
    /// - **Projective** `(X, Y, Z)` where `x = X/Z, y = Y/Z`: avoids modular
    ///   inversions during point addition, making arithmetic ~2-3× faster.
    ///
    /// We convert G and H to projective, do the multiplications and addition
    /// in projective space, then convert back to affine at the end. The final
    /// `into_affine()` call performs the expensive modular inversion once,
    /// amortising the cost over both multiplications.
    pub fn commit(params: &CommitmentParams, value: &Fr, blinding: &BlindingFactor) -> Self {
        // Convert generators to projective for efficient arithmetic.
        let g_proj = G1Projective::from(params.g);
        let h_proj = G1Projective::from(params.h);

        // v·G — the "message" component. Encodes the secret value.
        let vg = g_proj * value;

        // r·H — the "blinding" component. Makes the commitment uniform and
        // hides the message from anyone who doesn't know r.
        let rh = h_proj * blinding.inner();

        // C = v·G + r·H — point addition in G1.
        let c = (vg + rh).into_affine();

        Self(c)
    }

    /// Serialize this commitment to compressed bytes (48 bytes for G1).
    ///
    /// BLS12-381 G1 affine points use compressed serialization: only the
    /// x-coordinate is stored (48 bytes), and a single flag bit indicates
    /// which of the two possible y-coordinates to use. This halves the
    /// serialized size compared to uncompressed form (96 bytes).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ZkError> {
        let mut buf = Vec::new();
        self.0
            .serialize_compressed(&mut buf)
            .map_err(|e| ZkError::CryptoError(format!("commitment serialization failed: {e}")))?;
        Ok(buf)
    }

    /// Deserialize a commitment from compressed bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let point = G1Affine::deserialize_compressed(bytes)
            .map_err(|e| ZkError::CryptoError(format!("commitment deserialization failed: {e}")))?;
        Ok(Self(point))
    }

    /// Expose the inner G1 affine point for use in proof verification.
    pub fn inner(&self) -> &G1Affine {
        &self.0
    }
}

// ============================================================================
// Serde helpers for G1Affine (arkworks types are not natively serde-compatible)
// ============================================================================

fn serialize_g1affine<S>(point: &G1Affine, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut buf = Vec::new();
    point
        .serialize_compressed(&mut buf)
        .map_err(serde::ser::Error::custom)?;
    serializer.serialize_bytes(&buf)
}

fn deserialize_g1affine<'de, D>(deserializer: D) -> Result<G1Affine, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
    G1Affine::deserialize_compressed(bytes.as_slice()).map_err(serde::de::Error::custom)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::Zero;
    use rand::thread_rng;

    fn params() -> CommitmentParams {
        CommitmentParams::default()
    }

    #[test]
    fn commit_and_roundtrip_serialization() {
        let params = params();
        let mut rng = thread_rng();

        let value = Fr::from(28u64); // age = 28
        let blinding = BlindingFactor::random(&mut rng);

        let commitment = Commitment::commit(&params, &value, &blinding);

        // Serialize and deserialize — must produce the same point.
        let bytes = commitment.to_bytes().expect("serialization failed");
        assert_eq!(bytes.len(), 48, "G1 compressed point must be 48 bytes");

        let restored = Commitment::from_bytes(&bytes).expect("deserialization failed");
        assert_eq!(commitment, restored, "round-trip must be lossless");
    }

    #[test]
    fn different_values_produce_different_commitments() {
        let params = params();
        let mut rng = thread_rng();

        let blinding = BlindingFactor::random(&mut rng);
        let c1 = Commitment::commit(&params, &Fr::from(18u64), &blinding);
        let c2 = Commitment::commit(&params, &Fr::from(25u64), &blinding);

        // Same blinding factor, different values — must produce different points.
        // (If they were equal, the scheme would be broken.)
        assert_ne!(c1, c2);
    }

    #[test]
    fn different_blindings_produce_different_commitments() {
        let params = params();
        let mut rng = thread_rng();

        let value = Fr::from(28u64);
        let b1 = BlindingFactor::random(&mut rng);
        let b2 = BlindingFactor::random(&mut rng);

        let c1 = Commitment::commit(&params, &value, &b1);
        let c2 = Commitment::commit(&params, &value, &b2);

        // Same value, different blinding — must produce different commitments.
        // This is what makes the scheme hiding: the blinding factor randomises
        // the commitment so an observer cannot tell which value was committed to.
        assert_ne!(c1, c2);
    }

    #[test]
    fn commitment_is_homomorphic() {
        // Pedersen commitments are additively homomorphic:
        //   commit(v1, r1) + commit(v2, r2) == commit(v1 + v2, r1 + r2)
        //
        // This property is used in aggregated range proofs and is a fundamental
        // mathematical property we want to confirm our implementation preserves.
        let params = params();
        let mut rng = thread_rng();

        let v1 = Fr::from(10u64);
        let v2 = Fr::from(8u64);
        let b1 = BlindingFactor::random(&mut rng);
        let b2 = BlindingFactor::random(&mut rng);

        let c1 = Commitment::commit(&params, &v1, &b1);
        let c2 = Commitment::commit(&params, &v2, &b2);

        // Add the two commitments as curve points.
        let c_sum_point =
            (G1Projective::from(*c1.inner()) + G1Projective::from(*c2.inner())).into_affine();

        // Commit to the sum of the values with the sum of the blinding factors.
        let v_sum = v1 + v2;
        let b_sum = BlindingFactor(b1.0 + b2.0);
        let c_expected = Commitment::commit(&params, &v_sum, &b_sum);

        assert_eq!(
            c_sum_point,
            *c_expected.inner(),
            "commitment addition must equal commitment of summed values"
        );
    }

    #[test]
    fn commit_to_zero_value_is_valid() {
        // Committing to 0 must still produce a valid, non-identity curve point,
        // because the blinding factor keeps it off the identity.
        let params = params();
        let mut rng = thread_rng();
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &Fr::zero(), &blinding);
        let bytes = commitment.to_bytes().expect("serialization must succeed");
        assert_eq!(
            bytes.len(),
            48,
            "zero-value commitment must still be 48 bytes"
        );
        // Verify round-trip is lossless.
        let restored = Commitment::from_bytes(&bytes).expect("deserialization must succeed");
        assert_eq!(commitment, restored);
    }

    #[test]
    fn tampered_commitment_bytes_fail_deserialization() {
        // Flipping a byte in a valid commitment should cause deserialization to
        // fail rather than produce a silently corrupted point. This guards
        // against adversarial proof packets.
        let params = params();
        let mut rng = thread_rng();
        let value = Fr::from(42u64);
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &value, &blinding);
        let mut bytes = commitment.to_bytes().expect("serialization must succeed");
        bytes[0] ^= 0xFF; // Flip the first byte.
        let result = Commitment::from_bytes(&bytes);
        assert!(result.is_err(), "tampered bytes must fail deserialization");
    }

    #[test]
    fn two_random_blinding_factors_differ() {
        // Two consecutive BlindingFactor::random() calls must produce different
        // scalars, confirming the CSPRNG is live and not returning a constant.
        let mut rng = thread_rng();
        let b1 = BlindingFactor::random(&mut rng);
        let b2 = BlindingFactor::random(&mut rng);
        assert_ne!(
            b1.0, b2.0,
            "consecutive random blinding factors must differ"
        );
    }
}
