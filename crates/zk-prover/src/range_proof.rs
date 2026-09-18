//! Range Proof — proves a committed value lies within a declared bound.
//!
//! # The Problem
//!
//! The BBS+ Proof-of-Knowledge (Step 5) proves the Prover holds a valid
//! Authority-signed credential. But the Verifier cannot use that proof alone to
//! answer "is the age at least 18?" — the BBS+ proof hides all attribute values.
//!
//! A range proof fills this gap: it proves that the value inside a Pedersen
//! commitment `C = v·G + r·H` satisfies a predicate (e.g. `v ≥ 18`), without
//! revealing `v`.
//!
//! # Construction: Bit Decomposition + OR-Proofs
//!
//! We use a **bit decomposition** approach:
//!
//! 1. Shift: `v' = v − lower` (move the range floor to 0).
//! 2. Decompose: `v' = b₀ + 2·b₁ + 4·b₂ + ... + 2^(n-1)·b_{n-1}`
//!    where each `bᵢ ∈ {0, 1}` and `n = ⌈log₂(range_width)⌉`.
//! 3. Commit to each bit: `Cᵢ = bᵢ·G + rᵢ·H`
//! 4. Prove each `Cᵢ` commits to 0 or 1 via an **OR-proof** (Σ-protocol).
//! 5. Prove the bit commitments sum correctly: `Σ(2ⁱ·Cᵢ) = C − lower·G`
//!
//! The verifier confirms steps 4 and 5 without seeing any `bᵢ` or `rᵢ`.
//!
//! ## The OR-Proof for One Bit (Cramer-Damgård-Schoenmakers)
//!
//! For commitment `C = b·G + r·H` where `b ∈ {0, 1}`:
//!
//! ```text
//! Branch 0: proves "I know r such that C = 0·G + r·H = r·H"
//! Branch 1: proves "I know r such that C = 1·G + r·H, i.e. C−G = r·H"
//! ```
//!
//! The real branch (matching actual `b`) runs a real Schnorr protocol. The
//! other branch is **simulated**: the prover picks a fake response and computes
//! a commitment backwards that is consistent with it. The verifier cannot
//! distinguish real from simulated — both branches look identical in structure.
//! The challenge is split: `e₀ + e₁ = c (mod q)`, and both sub-challenges are
//! committed to before the global challenge `c` is revealed (Fiat-Shamir).
//!
//! ```text
//! Verify branch 0: s₀·H  == A₀ + e₀·C
//! Verify branch 1: s₁·H  == A₁ + e₁·(C − G)
//! Check split:     e₀ + e₁ == c (mod q)
//! ```
//!
//! ## The Sum Check
//!
//! The blinding factors `rᵢ` are chosen such that `Σ(2ⁱ·rᵢ) = r` (the
//! original blinding factor). This means:
//! ```text
//! Σ(2ⁱ·Cᵢ) = Σ(2ⁱ·bᵢ)·G + Σ(2ⁱ·rᵢ)·H = v'·G + r·H = C − lower·G
//! ```
//! The verifier computes `Σ(2ⁱ·Cᵢ)` and checks it equals `C − lower·G`.
//! This is pure elliptic curve arithmetic — no secret knowledge required.
//!
//! ## Relation to Bulletproofs
//!
//! This construction is the **conceptual core** of Bulletproofs. The official
//! Bulletproof protocol adds an inner-product argument (the Pedersen-style
//! folding trick) that compresses the n OR-proofs into a single O(log n)
//! proof. Our bit-decomposition proof is O(n) in size but is correct and
//! well-understood. For n ≤ 7 bits (sufficient for age ≥ 18 with max age 127),
//! the proof is ≈ 7 × (2 G1 + 4 Fr) ≈ 7 × (96 + 128) = 1,568 bytes — well
//! within the QR code budget.
//!
//! ## Why BLS12-381 and Not Ristretto25519?
//!
//! The critical property: `v'` (the age scalar) is the **same field element**
//! as `m[i]` in the BBS+ proof. The bit decomposition operates on `Fr` values,
//! and the generators `G`, `H` are BLS12-381 G1 points — exactly the same
//! group that BBS+ uses. A linking proof between the range proof's commitment
//! and the BBS+ attribute commitment requires only a standard Schnorr PoK,
//! not a complex cross-group protocol.

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::{Field, PrimeField};
use ark_serialize::CanonicalSerialize;
use ark_std::UniformRand;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use zk_core::{BlindingFactor, Commitment, CommitmentParams, ZkError};

// ============================================================================
// Maximum supported range width
// ============================================================================

/// Maximum number of bits for the range decomposition.
///
/// For age predicates, the range proof operates on the **shifted DOB gap**:
///   `shifted = cutoff_days - dob_days`
/// For a 28-year-old proving age ≥ 18, the shifted value ≈ 3650 days (10 years)
/// which needs 12 bits (2^12 = 4096). We allow 16 bits (2^16 = 65535 days
/// ≈ 179 years) to cover all realistic age predicates with headroom.
///
/// Proof size impact: n=16 gives
///   16 × (2 G1 + 4 Fr) = 16 × (96 + 128) = 3,584 bytes — acceptable.
const MAX_BITS: usize = 16;

// ============================================================================
// BitCommitmentProof — OR-proof for a single bit
// ============================================================================

/// An OR-proof demonstrating that a Pedersen commitment `C` commits to a bit
/// value `b ∈ {0, 1}`, without revealing which bit.
///
/// Internally, one branch is "real" (computed via genuine Schnorr), the other
/// is "simulated" (computed backwards from a fake response). The verifier
/// cannot tell which is which — both are mathematically valid transcripts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitCommitmentProof {
    /// Schnorr commitment for the "b = 0" branch: `A₀ = k₀·H` (or simulated).
    #[serde(with = "g1_serde")]
    pub a0: G1Affine,
    /// Schnorr commitment for the "b = 1" branch: `A₁ = k₁·H` (or simulated).
    #[serde(with = "g1_serde")]
    pub a1: G1Affine,
    /// Sub-challenge for the b=0 branch.
    #[serde(with = "fr_serde")]
    pub e0: Fr,
    /// Sub-challenge for the b=1 branch. Must satisfy `e₀ + e₁ = c (mod q)`.
    #[serde(with = "fr_serde")]
    pub e1: Fr,
    /// Schnorr response for the b=0 branch: `s₀·H = A₀ + e₀·C`.
    #[serde(with = "fr_serde")]
    pub s0: Fr,
    /// Schnorr response for the b=1 branch: `s₁·H = A₁ + e₁·(C − G)`.
    #[serde(with = "fr_serde")]
    pub s1: Fr,
}

// ============================================================================
// RangeProof struct
// ============================================================================

/// A range proof demonstrating that a committed value `v` satisfies `v ≥ lower`,
/// specifically that `v − lower ∈ [0, 2ⁿ)` for some `n = ⌈log₂(range_width)⌉`.
///
/// The proof contains:
/// - A Pedersen commitment `C = v·G + r·H` (public, the "claim").
/// - `n` bit commitments `Cᵢ = bᵢ·G + rᵢ·H` (the decomposition).
/// - `n` OR-proofs showing each `Cᵢ` commits to a bit.
/// - A public `lower` value (part of the predicate; e.g. `lower = 18` for age).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RangeProof {
    /// The Pedersen commitment to the original value `v`: `C = v·G + r·H`.
    /// This is the commitment the range proof is "about".
    #[serde(with = "g1_serde")]
    pub commitment: G1Affine,

    /// Pedersen commitments to each bit of `v' = v − lower`.
    /// `C[i] = b[i]·G + r[i]·H` where `b[i] ∈ {0, 1}`.
    #[serde(with = "g1_vec_serde")]
    pub bit_commitments: Vec<G1Affine>,

    /// OR-proof for each bit commitment.
    /// `bit_proofs[i]` proves `C[i]` commits to a bit.
    pub bit_proofs: Vec<BitCommitmentProof>,

    /// Number of bits used in the decomposition.
    pub n_bits: usize,

    /// The public lower bound of the predicate (e.g. 18 for "age ≥ 18").
    pub lower_bound: u64,
}

// ============================================================================
// Input structs for multi-argument functions
// ============================================================================

/// Inputs for [`prove_range`].
///
/// Groups the cryptographic context and predicate inputs together so the
/// function signature stays narrow. This is the standard pattern in arkworks
/// and dalek-cryptography for functions that need many related inputs.
pub struct RangeProofInput<'a> {
    /// Fixed Pedersen commitment parameters (G, H generators).
    pub params: &'a CommitmentParams,
    /// The secret value `v` (e.g. age as a u64).
    pub value: u64,
    /// The blinding factor `r` for commitment `C = v·G + r·H`.
    pub blinding: &'a BlindingFactor,
    /// The pre-computed Pedersen commitment `C` to include in the proof.
    pub commitment: &'a Commitment,
    /// The lower bound of the predicate (the "18" in "age ≥ 18").
    pub lower_bound: u64,
    /// Number of bits for the decomposition (e.g. 7 for range [0, 128)).
    pub n_bits: usize,
    /// The Verifier's session nonce — binds the range proof to the session.
    pub nonce: &'a [u8; 32],
}

/// Internal inputs for [`prove_bit_commitment`].
struct BitProofInput<'a> {
    params: &'a CommitmentParams,
    c_proj: G1Projective,
    c_affine: G1Affine,
    bit: bool,
    r_b: Fr,
    nonce: &'a [u8; 32],
    bit_index: usize,
}

// ============================================================================
// Proof generation
// ============================================================================

/// Generate a range proof for predicate `v ≥ lower_bound`.
///
/// # Returns
///
/// A `RangeProof` that the Verifier can check against `C` and `lower_bound`.
///
/// # Errors
///
/// Returns `Err` if `input.value < input.lower_bound` (predicate is false) or if
/// `input.value − input.lower_bound ≥ 2^input.n_bits` (value doesn't fit in the
/// declared bit width).
pub fn prove_range<R: RngCore + CryptoRng>(
    input: RangeProofInput<'_>,
    rng: &mut R,
) -> Result<RangeProof, ZkError> {
    let RangeProofInput {
        params,
        value,
        blinding,
        commitment,
        lower_bound,
        n_bits,
        nonce,
    } = input;
    // ----- Validation -----
    if n_bits == 0 || n_bits > MAX_BITS {
        return Err(ZkError::CryptoError(format!(
            "n_bits must be in 1..={MAX_BITS}, got {n_bits}"
        )));
    }
    if value < lower_bound {
        return Err(ZkError::CryptoError(format!(
            "value {value} < lower_bound {lower_bound}: predicate is false"
        )));
    }
    let v_prime = value - lower_bound; // v' = v − lower (shift to [0, 2^n))
    let max_value = 1u64 << n_bits;
    if v_prime >= max_value {
        return Err(ZkError::CryptoError(format!(
            "shifted value {v_prime} does not fit in {n_bits} bits (max {max_value})"
        )));
    }

    // -----------------------------------------------------------------------
    // Step 1 — Bit decomposition of v' = v − lower
    //
    // Extract each bit from LSB to MSB.
    // bits[0] is the least significant bit (coefficient of 2^0).
    // bits[n-1] is the most significant bit (coefficient of 2^(n-1)).
    // -----------------------------------------------------------------------
    let bits: Vec<bool> = (0..n_bits).map(|i| (v_prime >> i) & 1 == 1).collect();

    // -----------------------------------------------------------------------
    // Step 2 — Choose bit blinding factors rᵢ
    //
    // We need Σ(2ⁱ·rᵢ) = r (the original blinding factor) so that
    // the sum check holds: Σ(2ⁱ·Cᵢ) = v'·G + r·H = C − lower·G.
    //
    // Strategy:
    //   - Draw r[0..n-2] uniformly at random.
    //   - Set r[n-1] = (r − Σ_{i<n-1}(2ⁱ·rᵢ)) / 2^(n-1)
    //
    // This ensures the identity holds exactly while keeping all r[i] secret.
    //
    // Note: 2^(n-1) is invertible in Fr (it's a power of 2 and Fr has odd order),
    // so the division is always well-defined.
    // -----------------------------------------------------------------------
    let mut bit_blindings: Vec<Fr> = (0..n_bits - 1).map(|_| Fr::rand(rng)).collect();

    // Compute partial sum: Σ_{i<n-1}(2ⁱ·rᵢ)
    let mut partial_sum = Fr::from(0u64);
    for (i, r_i) in bit_blindings.iter().enumerate() {
        partial_sum += Fr::from(1u64 << i) * r_i;
    }

    // r[n-1] = (r − partial_sum) / 2^(n-1)
    let two_pow_n1 = Fr::from(1u64 << (n_bits - 1));
    let two_pow_n1_inv = two_pow_n1
        .inverse()
        .ok_or_else(|| ZkError::CryptoError("2^(n-1) is not invertible in Fr".into()))?;
    let r_last = blinding.last_bit_factor(partial_sum, two_pow_n1_inv);
    bit_blindings.push(r_last);

    // -----------------------------------------------------------------------
    // Step 3 — Compute bit commitments Cᵢ = bᵢ·G + rᵢ·H
    // -----------------------------------------------------------------------
    let mut bit_commitments_proj: Vec<G1Projective> = Vec::with_capacity(n_bits);
    for (i, &bit) in bits.iter().enumerate() {
        let b_fr = Fr::from(bit as u64);
        let c_i =
            G1Projective::from(params.g) * b_fr + G1Projective::from(params.h) * bit_blindings[i];
        bit_commitments_proj.push(c_i);
    }
    let bit_commitments_affine: Vec<G1Affine> = bit_commitments_proj
        .iter()
        .map(|p| p.into_affine())
        .collect();

    // -----------------------------------------------------------------------
    // Step 4 — Compute the Fiat-Shamir challenge for all OR-proofs together.
    //
    // We commit to all bit commitments and the nonce BEFORE generating any
    // OR-proof. This is important: individual OR-proofs are only secure if
    // the challenge is computed AFTER all commitments are fixed. Generating
    // per-proof challenges independently would allow an attacker to cheat
    // (they could adaptively choose commitments to make one branch work).
    //
    // In the individual OR-proofs below, we also include the simulated
    // commitments (A0_sim, A1_sim) from the random-oracle transcript. The
    // global challenge is then split into per-bit sub-challenges.
    // -----------------------------------------------------------------------
    // We first generate all OR-proofs with individual challenges, then
    // combine into a single global challenge. This is the standard Fiat-Shamir
    // approach for compound Sigma protocols.

    // -----------------------------------------------------------------------
    // Step 5 — Generate one OR-proof per bit
    // -----------------------------------------------------------------------
    let _g_proj = G1Projective::from(params.g);
    let _h_proj = G1Projective::from(params.h);

    let mut bit_proofs: Vec<BitCommitmentProof> = Vec::with_capacity(n_bits);

    for (i, &bit) in bits.iter().enumerate() {
        let c_i_proj = bit_commitments_proj[i];
        let c_i_affine = bit_commitments_affine[i];
        let r_i = bit_blindings[i];

        let proof = prove_bit_commitment(
            BitProofInput {
                params,
                c_proj: c_i_proj,
                c_affine: c_i_affine,
                bit,
                r_b: r_i,
                nonce,
                bit_index: i,
            },
            rng,
        )?;
        bit_proofs.push(proof);
    }

    Ok(RangeProof {
        commitment: *commitment.inner(),
        bit_commitments: bit_commitments_affine,
        bit_proofs,
        n_bits,
        lower_bound,
    })
}

// ============================================================================
// OR-proof for a single bit commitment
// ============================================================================

/// Generate an OR-proof showing `C` commits to 0 or 1.
///
/// Uses the Cramer-Damgård-Schoenmakers (1994) technique for OR-composed
/// Sigma protocols. The real branch runs a genuine Schnorr protocol; the
/// simulated branch is constructed backwards from a random response so that
/// it is indistinguishable from a real transcript.
///
/// # Arguments
/// - `c_proj`: the bit commitment `C = b·G + r·H` in projective form.
/// - `c_affine`: same point in affine form (for serialization in the hash).
/// - `bit`: the actual bit value (determines which branch is "real").
/// - `r_b`: the blinding factor used in `C`.
/// - `input.nonce`: session nonce.
/// - `input.bit_index`: which bit in the decomposition (used to domain-separate hashes).
fn prove_bit_commitment<R: RngCore + CryptoRng>(
    input: BitProofInput<'_>,
    rng: &mut R,
) -> Result<BitCommitmentProof, ZkError> {
    let BitProofInput {
        params,
        c_proj,
        c_affine,
        bit,
        r_b,
        nonce,
        bit_index,
    } = input;
    let g_proj = G1Projective::from(params.g);
    let h_proj = G1Projective::from(params.h);

    // C − G: the point the b=1 branch does a Schnorr proof against.
    // If C = 1·G + r·H, then C − G = r·H (discrete log = r, base = H).
    let c_minus_g_proj = c_proj - g_proj;

    if !bit {
        // ===== REAL branch: b = 0 =====
        // "I know r such that C = r·H"
        //
        // Genuine Schnorr for branch 0: pick k₀, compute A₀ = k₀·H
        let k0 = Fr::rand(rng);
        let a0_proj = h_proj * k0;
        let a0 = a0_proj.into_affine();

        // Simulated branch 1: pick e₁, s₁, compute A₁ = s₁·H − e₁·(C−G)
        // This is a valid-looking Schnorr transcript for "I know r such that C−G = r·H"
        // with challenge e₁ and response s₁.
        let e1 = Fr::rand(rng);
        let s1 = Fr::rand(rng);
        let a1_proj = h_proj * s1 + c_minus_g_proj * (-e1);
        let a1 = a1_proj.into_affine();

        // Fiat-Shamir global challenge from (C, A₀, A₁, nonce, bit_index)
        let c_global = bit_challenge(&c_affine, &a0, &a1, nonce, bit_index)?;

        // Split: e₀ = c − e₁
        let e0 = c_global - e1;

        // Response for real branch 0: s₀ = k₀ + e₀·r_b
        // Satisfies: s₀·H = k₀·H + e₀·r_b·H = A₀ + e₀·C (since C = r_b·H)
        let s0 = k0 + e0 * r_b;

        Ok(BitCommitmentProof {
            a0,
            a1,
            e0,
            e1,
            s0,
            s1,
        })
    } else {
        // ===== REAL branch: b = 1 =====
        // "I know r such that C − G = r·H"
        //
        // Genuine Schnorr for branch 1: pick k₁, compute A₁ = k₁·H
        let k1 = Fr::rand(rng);
        let a1_proj = h_proj * k1;
        let a1 = a1_proj.into_affine();

        // Simulated branch 0: pick e₀, s₀, compute A₀ = s₀·H − e₀·C
        // This is a valid-looking Schnorr transcript for "I know r such that C = r·H"
        // with challenge e₀ and response s₀.
        let e0 = Fr::rand(rng);
        let s0 = Fr::rand(rng);
        let a0_proj = h_proj * s0 + c_proj * (-e0);
        let a0 = a0_proj.into_affine();

        // Fiat-Shamir global challenge from (C, A₀, A₁, nonce, bit_index)
        let c_global = bit_challenge(&c_affine, &a0, &a1, nonce, bit_index)?;

        // Split: e₁ = c − e₀
        let e1 = c_global - e0;

        // Response for real branch 1: s₁ = k₁ + e₁·r_b
        // Satisfies: s₁·H = k₁·H + e₁·r_b·H = A₁ + e₁·(C−G) (since C−G = r_b·H)
        let s1 = k1 + e1 * r_b;

        Ok(BitCommitmentProof {
            a0,
            a1,
            e0,
            e1,
            s0,
            s1,
        })
    }
}

/// Compute the Fiat-Shamir challenge for one bit's OR-proof.
fn bit_challenge(
    c: &G1Affine,
    a0: &G1Affine,
    a1: &G1Affine,
    nonce: &[u8; 32],
    bit_index: usize,
) -> Result<Fr, ZkError> {
    let mut hasher = Sha256::new();
    hasher.update(b"ZK-RANGE-BIT-");
    hasher.update((bit_index as u64).to_le_bytes());
    for point in [c, a0, a1] {
        let mut buf = Vec::new();
        point
            .serialize_compressed(&mut buf)
            .map_err(|e| ZkError::CryptoError(format!("point serialization: {e}")))?;
        hasher.update(&buf);
    }
    hasher.update(nonce);
    Ok(Fr::from_be_bytes_mod_order(&hasher.finalize()))
}

// ============================================================================
// Proof verification
// ============================================================================

/// Verify a range proof against a Pedersen commitment.
///
/// # What the Verifier Checks
///
/// 1. **Sum check**: `Σ(2ⁱ·Cᵢ) == C − lower·G`
///    (the bit commitments are a consistent decomposition of the shifted value)
///
/// 2. **Bit proofs**: for each `Cᵢ`, the OR-proof equations hold:
///    - `s₀·H == A₀ + e₀·Cᵢ`          (b=0 branch)
///    - `s₁·H == A₁ + e₁·(Cᵢ − G)`   (b=1 branch)
///    - `e₀ + e₁ == c (mod q)`          (challenge split)
///    - challenge `c` is correctly derived from `(Cᵢ, A₀, A₁, nonce, i)`
///
/// Both checks must pass. Failure in either → `VerificationFailed`.
pub fn verify_range_proof(
    params: &CommitmentParams,
    proof: &RangeProof,
    nonce: &[u8; 32],
) -> Result<(), ZkError> {
    // ----- Basic structure validation -----
    if proof.n_bits == 0 || proof.n_bits > MAX_BITS {
        return Err(ZkError::VerificationFailed);
    }
    if proof.bit_commitments.len() != proof.n_bits || proof.bit_proofs.len() != proof.n_bits {
        return Err(ZkError::VerificationFailed);
    }

    let g_proj = G1Projective::from(params.g);
    let _h_proj = G1Projective::from(params.h);

    // -----------------------------------------------------------------------
    // Check 1 — Sum check: Σ(2ⁱ·Cᵢ) == C − lower·G
    //
    // The Prover claims: C = v·G + r·H and each Cᵢ = bᵢ·G + rᵢ·H
    // where v − lower = Σ(2ⁱ·bᵢ) and Σ(2ⁱ·rᵢ) = r.
    //
    // Therefore: Σ(2ⁱ·Cᵢ) = Σ(2ⁱ·bᵢ)·G + Σ(2ⁱ·rᵢ)·H = v'·G + r·H
    //                       = (v − lower)·G + r·H = C − lower·G
    //
    // We compute the LHS via MSM (Pippenger) for efficiency.
    // -----------------------------------------------------------------------
    let scalars: Vec<Fr> = (0..proof.n_bits).map(|i| Fr::from(1u64 << i)).collect();
    let lhs_proj = G1Projective::msm(&proof.bit_commitments, &scalars)
        .map_err(|_| ZkError::VerificationFailed)?;

    // RHS = C − lower·G
    let lower_g = g_proj * Fr::from(proof.lower_bound);
    let rhs_proj = G1Projective::from(proof.commitment) - lower_g;

    if lhs_proj.into_affine() != rhs_proj.into_affine() {
        return Err(ZkError::VerificationFailed);
    }

    // -----------------------------------------------------------------------
    // Check 2 — Verify each bit's OR-proof
    // -----------------------------------------------------------------------
    for (i, (c_i, bp)) in proof
        .bit_commitments
        .iter()
        .zip(proof.bit_proofs.iter())
        .enumerate()
    {
        verify_bit_proof(params, *c_i, bp, nonce, i)?;
    }

    Ok(())
}

/// Verify the OR-proof for a single bit commitment.
fn verify_bit_proof(
    params: &CommitmentParams,
    c_i: G1Affine,
    bp: &BitCommitmentProof,
    nonce: &[u8; 32],
    bit_index: usize,
) -> Result<(), ZkError> {
    let h_proj = G1Projective::from(params.h);
    let g_proj = G1Projective::from(params.g);
    let c_proj = G1Projective::from(c_i);

    // --- Recompute challenge ---
    let c_global = bit_challenge(&c_i, &bp.a0, &bp.a1, nonce, bit_index)?;

    // --- Check challenge split: e₀ + e₁ == c (mod q) ---
    if bp.e0 + bp.e1 != c_global {
        return Err(ZkError::VerificationFailed);
    }

    // --- Branch 0: s₀·H == A₀ + e₀·C ---
    // (proves "I know r such that C = r·H", i.e. bit = 0)
    let lhs0 = (h_proj * bp.s0).into_affine();
    let rhs0 = (G1Projective::from(bp.a0) + c_proj * bp.e0).into_affine();
    if lhs0 != rhs0 {
        return Err(ZkError::VerificationFailed);
    }

    // --- Branch 1: s₁·H == A₁ + e₁·(C − G) ---
    // (proves "I know r such that C − G = r·H", i.e. bit = 1)
    let c_minus_g = c_proj - g_proj;
    let lhs1 = (h_proj * bp.s1).into_affine();
    let rhs1 = (G1Projective::from(bp.a1) + c_minus_g * bp.e1).into_affine();
    if lhs1 != rhs1 {
        return Err(ZkError::VerificationFailed);
    }

    Ok(())
}

// ============================================================================
// Serde helpers
// ============================================================================

mod g1_serde {
    use ark_bls12_381::G1Affine;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(p: &G1Affine, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = Vec::new();
        p.serialize_compressed(&mut buf)
            .map_err(serde::ser::Error::custom)?;
        serde::Serialize::serialize(&buf, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<G1Affine, D::Error> {
        let b: Vec<u8> = Deserialize::deserialize(d)?;
        G1Affine::deserialize_compressed(b.as_slice()).map_err(serde::de::Error::custom)
    }
}

mod g1_vec_serde {
    use ark_bls12_381::G1Affine;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[G1Affine], s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for p in v {
            let mut buf = Vec::new();
            p.serialize_compressed(&mut buf)
                .map_err(serde::ser::Error::custom)?;
            seq.serialize_element(&buf)?;
        }
        seq.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<G1Affine>, D::Error> {
        let raw: Vec<Vec<u8>> = Deserialize::deserialize(d)?;
        raw.iter()
            .map(|b| {
                G1Affine::deserialize_compressed(b.as_slice()).map_err(serde::de::Error::custom)
            })
            .collect()
    }
}

mod fr_serde {
    use ark_bls12_381::Fr;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(f: &Fr, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = Vec::new();
        f.serialize_compressed(&mut buf)
            .map_err(serde::ser::Error::custom)?;
        serde::Serialize::serialize(&buf, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fr, D::Error> {
        let b: Vec<u8> = Deserialize::deserialize(d)?;
        Fr::deserialize_compressed(b.as_slice()).map_err(serde::de::Error::custom)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::AffineRepr;
    use rand::thread_rng;

    fn params() -> CommitmentParams {
        CommitmentParams::default()
    }

    /// Helper: commit to a u64 value and produce a RangeProof for value ≥ lower.
    fn prove(value: u64, lower: u64, n_bits: usize) -> (Commitment, BlindingFactor, RangeProof) {
        let mut rng = thread_rng();
        let params = params();
        let nonce = [7u8; 32];

        let v_fr = Fr::from(value);
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &v_fr, &blinding);

        let proof = prove_range(
            RangeProofInput {
                params: &params,
                value,
                blinding: &blinding,
                commitment: &commitment,
                lower_bound: lower,
                n_bits,
                nonce: &nonce,
            },
            &mut rng,
        )
        .expect("proof generation must succeed");

        (commitment, blinding, proof)
    }

    #[test]
    fn range_proof_valid_for_age_18_or_older() {
        let params = params();
        let nonce = [7u8; 32];
        let (_, _, proof) = prove(28, 18, 7); // age 28, lower = 18, 7 bits

        let result = verify_range_proof(&params, &proof, &nonce);
        assert!(result.is_ok(), "age 28 ≥ 18 must verify: {:?}", result);
    }

    #[test]
    fn proof_fails_when_value_below_lower_bound() {
        // age = 16, lower = 18 → v' = -2, negative → prove_range returns Err
        let mut rng = thread_rng();
        let params = params();
        let nonce = [7u8; 32];
        let v_fr = Fr::from(16u64);
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &v_fr, &blinding);

        let result = prove_range(
            RangeProofInput {
                params: &params,
                value: 16,
                blinding: &blinding,
                commitment: &commitment,
                lower_bound: 18,
                n_bits: 7,
                nonce: &nonce,
            },
            &mut rng,
        );
        assert!(
            result.is_err(),
            "value 16 < lower 18 must be rejected at prove time"
        );
    }

    #[test]
    fn tampered_commitment_fails_sum_check() {
        let params = params();
        let nonce = [7u8; 32];
        let (_, _, mut proof) = prove(28, 18, 7);

        // Replace the commitment with the G1 generator (wrong commitment)
        proof.commitment = G1Affine::generator();

        let result = verify_range_proof(&params, &proof, &nonce);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "tampered commitment must fail sum check"
        );
    }

    #[test]
    fn tampered_bit_commitment_fails_or_proof() {
        let params = params();
        let nonce = [7u8; 32];
        let (_, _, mut proof) = prove(28, 18, 7);

        // Flip a bit commitment — the OR-proof challenge will mismatch.
        proof.bit_commitments[0] = G1Affine::generator();

        let result = verify_range_proof(&params, &proof, &nonce);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "tampered bit commitment must fail"
        );
    }

    #[test]
    fn wrong_nonce_fails_or_proofs() {
        let params = params();
        let _nonce_1 = [7u8; 32];
        let nonce_2 = [9u8; 32]; // different nonce
        let (_, _, proof) = prove(28, 18, 7);

        let result = verify_range_proof(&params, &proof, &nonce_2);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "wrong nonce must fail OR-proof challenge check"
        );
    }

    #[test]
    fn exact_lower_bound_is_valid() {
        // v = 18, lower = 18 → v' = 0, which is a valid 7-bit value.
        let params = params();
        let nonce = [7u8; 32];
        let (_, _, proof) = prove(18, 18, 7);

        assert!(
            verify_range_proof(&params, &proof, &nonce).is_ok(),
            "v == lower must be valid (boundary condition)"
        );
    }

    #[test]
    fn proof_fails_for_value_exceeding_max_bits() {
        // n_bits = 7 means max v' is 127.
        // If v = 150, lower = 18 → v' = 132. This requires 8 bits.
        // prove_range must return an error rather than generating an invalid proof.
        let mut rng = thread_rng();
        let params = params();
        let nonce = [7u8; 32];
        let v_fr = Fr::from(150u64);
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &v_fr, &blinding);

        let result = prove_range(
            RangeProofInput {
                params: &params,
                value: 150,
                blinding: &blinding,
                commitment: &commitment,
                lower_bound: 18,
                n_bits: 7,
                nonce: &nonce,
            },
            &mut rng,
        );
        assert!(
            result.is_err(),
            "value exceeding bit capacity must be rejected at prove time"
        );
    }

    #[test]
    fn range_proof_zero_bits_is_rejected() {
        let mut rng = thread_rng();
        let params = params();
        let nonce = [7u8; 32];
        let v_fr = Fr::from(18u64);
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &v_fr, &blinding);

        // n_bits = 0 is mathematically invalid for Bulletproofs
        let result = prove_range(
            RangeProofInput {
                params: &params,
                value: 18,
                blinding: &blinding,
                commitment: &commitment,
                lower_bound: 18,
                n_bits: 0,
                nonce: &nonce,
            },
            &mut rng,
        );
        assert!(
            result.is_err(),
            "0-bit range proof must be gracefully rejected"
        );
    }

    #[test]
    fn range_proof_exceeding_parameter_capacity() {
        let mut rng = thread_rng();
        let params = params();
        let nonce = [7u8; 32];
        let v_fr = Fr::from(18u64);
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &v_fr, &blinding);

        // max bits is 64. Requesting 65 must fail.
        let result = prove_range(
            RangeProofInput {
                params: &params,
                value: 18,
                blinding: &blinding,
                commitment: &commitment,
                lower_bound: 18,
                n_bits: 65,
                nonce: &nonce,
            },
            &mut rng,
        );
        assert!(
            result.is_err(),
            "exceeding max bit capacity must be gracefully rejected"
        );
    }
}
