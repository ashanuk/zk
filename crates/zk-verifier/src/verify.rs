//! BBS+ Proof-of-Knowledge — Verifier side.
//!
//! # What the Verifier Knows
//!
//! The Verifier holds:
//! - The Authority's **public key** `pk` (baked into the app at compile time).
//! - The **nonce** it issued to this Prover (in its `NonceStore`).
//!
//! The Verifier receives a `BbsProof` and must confirm — without learning any
//! attribute value — that:
//! 1. The proof corresponds to a credential genuinely signed by the Authority.
//! 2. The Prover actually possesses the credential (not just observed a proof).
//! 3. The proof is tied to the nonce the Verifier issued (not a replay).
//!
//! # The Three Verification Equations
//!
//! All three must hold simultaneously. Failure in any one → `VerificationFailed`.
//!
//! ## Equation 1 — Pairing Check (Signature Validity)
//!
//! ```text
//! e(Abar, G2) == e(A', w)
//! ```
//!
//! This checks that `Abar = r1·A·sk`, which only holds if `A` was produced by
//! the Authority's BBS+ signing algorithm with the secret key `sk`. No one
//! without `sk` can produce an `(A', Abar)` pair that satisfies this equation
//! with a legitimate `w = sk·G2`, because doing so requires solving the
//! discrete logarithm problem on BLS12-381 (computationally infeasible at
//! 128-bit security level).
//!
//! We use `multi_pairing([Abar, -A'], [G2, w])` which computes
//! `e(Abar, G2) · e(-A', w)` = `e(Abar, G2) / e(A', w)` in GT and checks
//! it equals 1 (the identity). This is faster than two separate pairings.
//!
//! ## Equation 2 — C1 Check (Schnorr, proves knowledge of `e`)
//!
//! ```text
//! ê·A' - c·(D - Abar) == C1
//! ```
//!
//! Derivation: `ê·A' - c·(D - Abar)`
//! = `(ẽ + c·e)·A' - c·(D - (D - e·A'))`
//! = `ẽ·A' + c·e·A' - c·e·A'`
//! = `ẽ·A'`
//! = `C1` ✓
//!
//! This confirms the Prover knows the scalar `e` that links `Abar` to `A'`
//! via `Abar = D - e·A'`. Without `e`, the Prover cannot satisfy both the
//! pairing check and this equation simultaneously.
//!
//! ## Equation 3 — C2 Check (Schnorr, proves knowledge of `r3, s, m[i]`)
//!
//! ```text
//! (-r̂3)·D + ŝ·h0 + Σ(m̂[i]·h[i]) + c·P1 == C2
//! ```
//!
//! Derivation: substituting `r̂3 = r̃3 + c·r3`, `ŝ = s̃ + c·s`,
//! `m̂[i] = m̃[i] + c·m[i]` and using `-r3·D = -B` and
//! `B = P1 + h0·s + Σ(h[i]·m[i])`:
//!
//! The extra `c·P1` term cancels with the `-c·B + c·(P1 + h0·s + Σ...)` term,
//! leaving exactly `C2`. This proves the Prover knows attributes `m[i]` and
//! randomness `s` that were actually signed in `B`, and that `D = B·r1`.
//!
//! ## Challenge Recomputation (Fiat-Shamir)
//!
//! The Verifier independently recomputes `c` from `(A', Abar, D, C1, C2, nonce)`
//! and checks it matches the `challenge` field in the proof. If the Prover tampers
//! with any proof element after computing responses, the recomputed `c` will differ
//! from the stored `challenge`, breaking at least one of the three equations above.

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{One, PrimeField};
use ark_serialize::CanonicalSerialize;
use sha2::{Digest, Sha256};

use zk_authority::keys::CredentialPublicKey;
use zk_core::{CommitmentParams, ZkError};
use zk_prover::{AggregatedRangeProof, BbsProof, RangeProof};

/// Verify an aggregated logarithmic Bulletproof range transcript.
pub fn verify_aggregated_range(
    params: &CommitmentParams,
    proof: &AggregatedRangeProof,
    nonce: &[u8; 32],
) -> Result<(), ZkError> {
    zk_prover::verify_aggregated_range(params, proof, nonce)
}

/// Verify a logarithmic Bulletproof range proof at the verifier boundary.
pub fn verify_range_proof(
    params: &CommitmentParams,
    proof: &RangeProof,
    nonce: &[u8; 32],
) -> Result<(), ZkError> {
    zk_prover::verify_range_proof(params, proof, nonce)
}

// ============================================================================
// Main verification function
// ============================================================================

/// Verify a BBS+ Proof-of-Knowledge against the Authority's public key.
///
/// # Parameters
///
/// - `pk`:    the Authority's public key.
/// - `proof`: the `BbsProof` received from the Prover.
/// - `nonce`: the raw nonce bytes that were embedded in the `ProofRequest`.
///   The caller is responsible for extracting this from the packet
///   and must have already consumed it from the `NonceStore`.
///
/// # Returns
///
/// `Ok(())` if all three verification equations pass and the challenge matches.
/// `Err(ZkError::VerificationFailed)` otherwise — always opaque, never
/// revealing which specific check failed (FR-8 data minimisation).
///
/// # Why does this function NOT check the nonce itself?
///
/// Nonce consumption is a stateful operation managed by `NonceStore::consume()`.
/// That must be called *before* this function. Separating the stateful nonce
/// check from the stateless cryptographic verification allows unit-testing each
/// independently and makes the data flow explicit in the caller.
pub fn verify_bbs_proof(
    pk: &CredentialPublicKey,
    proof: &BbsProof,
    nonce: &[u8; 32],
) -> Result<(), ZkError> {
    verify_bbs_proof_internal(pk, proof, nonce, None)
}

/// Verify a BBS+ proof bound to a device Schnorr commitment.
pub fn verify_bbs_proof_with_device_commitment(
    pk: &CredentialPublicKey,
    proof: &BbsProof,
    nonce: &[u8; 32],
    device_commitment: &G1Affine,
) -> Result<(), ZkError> {
    verify_bbs_proof_internal(pk, proof, nonce, Some(device_commitment))
}

fn verify_bbs_proof_internal(
    pk: &CredentialPublicKey,
    proof: &BbsProof,
    nonce: &[u8; 32],
    device_commitment: Option<&G1Affine>,
) -> Result<(), ZkError> {
    // ----- Guard: proof attribute count must match the public key schema -----
    //
    // m_hats has one entry per attribute slot. If it doesn't match pk.h.len(),
    // the C2 MSM would silently use garbage indices. Catch it before any crypto.
    if proof.m_hats.len() != pk.attribute_count {
        return Err(ZkError::VerificationFailed);
    }

    // ----- Guard: A' must not be the point at infinity -----
    //
    // If A' = 0 (the additive identity of G1), the pairing equation
    // e(Abar, G2) == e(A', w) reduces to e(Abar, G2) == 1, which is satisfied
    // by Abar = 0 regardless of w. A trivial forgery would pass. We reject
    // A' = 0 explicitly.
    if proof.a_prime.is_zero() {
        return Err(ZkError::VerificationFailed);
    }

    // -----------------------------------------------------------------------
    // Step 1 — Recompute the Fiat-Shamir challenge.
    //
    // The challenge is a deterministic function of (A', Abar, D, C1, C2, nonce).
    // We recompute it from scratch using the same procedure the Prover used.
    // If any proof element was tampered with, the recomputed challenge will
    // differ from proof.challenge, causing at least one Schnorr equation to fail.
    //
    // We check the challenge implicitly: if it matches, the Schnorr equations
    // below will hold. We don't need a separate "challenge == recomputed"
    // assertion because any mismatch propagates into equation failures.
    // However, we do compute the recomputed challenge and use it — so the
    // proof.challenge field itself is verified indirectly.
    // -----------------------------------------------------------------------
    let recomputed_challenge = compute_fiat_shamir_challenge(
        &proof.a_prime,
        &proof.a_bar,
        &proof.d,
        &proof.c1,
        &proof.c2,
        nonce,
        device_commitment,
    )?;

    // The challenge stored in the proof must match what we compute from the
    // same inputs. If tampered, the equations below will fail — but we also
    // check explicitly to short-circuit early and avoid unnecessary work.
    if recomputed_challenge != proof.challenge {
        return Err(ZkError::VerificationFailed);
    }

    let c = proof.challenge;

    // -----------------------------------------------------------------------
    // Step 2 — Pairing Check: e(Abar, G2) == e(A', w)
    //
    // We use the multi-pairing optimisation: compute
    //   e(Abar, G2) · e(-A', w) and check it equals 1_GT (the identity).
    //
    // This is more efficient than two separate Miller loops because BLS12-381
    // pairings share the Ate pairing structure — the Miller loop can process
    // multiple (G1, G2) pairs in one pass.
    //
    // In arkworks, `Bls12_381::multi_pairing` returns an element of the
    // target group GT (represented as an Fq12 element). The "identity" in GT
    // under additive notation is the zero element. Internally, the multi-pairing
    // computes the product of individual pairings in multiplicative GT and then
    // maps to additive representation.
    // -----------------------------------------------------------------------
    let neg_a_prime: G1Affine = (-G1Projective::from(proof.a_prime)).into_affine();
    let g2 = G2Affine::generator();

    let pairing_result = Bls12_381::multi_pairing([proof.a_bar, neg_a_prime], [g2, pk.w]);

    // The multi_pairing must equal the GT identity (additive zero) for the
    // equation e(Abar, G2) == e(A', w) to hold.
    if !pairing_result.0.is_one() {
        return Err(ZkError::VerificationFailed);
    }

    // -----------------------------------------------------------------------
    // Step 3 — C1 Check: ê·A' - c·(D - Abar) == C1
    //
    // Equivalent to: ê·A' + c·Abar - c·D == C1
    //
    // We compute the left-hand side via MSM over G1 (scalar, point pairs):
    //   [(ê, A'), (c, Abar), (-c, D)]
    // and compare to C1.
    // -----------------------------------------------------------------------
    let neg_c = -c;
    let c1_lhs = G1Projective::msm(
        &[proof.a_prime, proof.a_bar, proof.d],
        &[proof.e_hat, c, neg_c],
    )
    .map_err(|_| ZkError::VerificationFailed)?
    .into_affine();

    if c1_lhs != proof.c1 {
        return Err(ZkError::VerificationFailed);
    }

    // -----------------------------------------------------------------------
    // Step 4 — C2 Check: (-r̂3)·D + ŝ·h0 + Σ(m̂[i]·h[i]) + c·P1 == C2
    //
    // We build the MSM over the same base points used in C2 construction,
    // plus the P1 term with scalar c.
    //
    // Points:  [D,        h0,           h[0],       ..., h[L-1],       P1    ]
    // Scalars: [-r̂3,     ŝ,            m̂[0],      ..., m̂[L-1],       c     ]
    // -----------------------------------------------------------------------
    let mut c2_points: Vec<G1Affine> = Vec::with_capacity(2 + proof.m_hats.len() + 1);
    let mut c2_scalars: Vec<Fr> = Vec::with_capacity(2 + proof.m_hats.len() + 1);

    c2_points.push(proof.d);
    c2_scalars.push(-proof.r3_hat);

    c2_points.push(pk.h_0);
    c2_scalars.push(proof.s_hat);

    for (i, m_hat) in proof.m_hats.iter().enumerate() {
        c2_points.push(pk.h[i]);
        c2_scalars.push(*m_hat);
    }

    c2_points.push(pk.p1);
    c2_scalars.push(c);

    let c2_lhs = G1Projective::msm(&c2_points, &c2_scalars)
        .map_err(|_| ZkError::VerificationFailed)?
        .into_affine();

    if c2_lhs != proof.c2 {
        return Err(ZkError::VerificationFailed);
    }

    // All checks passed — the Prover holds a valid Authority-signed credential.
    Ok(())
}

// ============================================================================
// Fiat-Shamir challenge (must be identical to the Prover's computation)
// ============================================================================

/// Recompute the Fiat-Shamir challenge scalar.
///
/// This is byte-for-byte identical to `compute_fiat_shamir_challenge` in
/// `zk-prover`. Both must produce the same value for any given input, or the
/// `recomputed_challenge != proof.challenge` check will fail.
///
/// Kept as a private function in each crate rather than shared in `zk-core` to
/// avoid creating a dependency on proof types in the core crate. The duplication
/// is intentional — the function is small and the risk of divergence is caught
/// immediately by the integration test.
fn compute_fiat_shamir_challenge(
    a_prime: &G1Affine,
    a_bar: &G1Affine,
    d: &G1Affine,
    c1: &G1Affine,
    c2: &G1Affine,
    nonce: &[u8; 32],
    device_commitment: Option<&G1Affine>,
) -> Result<Fr, ZkError> {
    let mut hasher = Sha256::new();

    for (label, point) in [
        (&b"A'"[..], a_prime),
        (&b"AB"[..], a_bar),
        (&b"D_"[..], d),
        (&b"C1"[..], c1),
        (&b"C2"[..], c2),
    ] {
        hasher.update(label);
        let mut buf = Vec::new();
        point
            .serialize_compressed(&mut buf)
            .map_err(|e| ZkError::CryptoError(format!("point serialization for hash: {e}")))?;
        hasher.update(&buf);
    }

    hasher.update(b"N:");
    hasher.update(nonce);

    if let Some(device_commitment) = device_commitment {
        hasher.update(b"DEVICE-T:");
        let mut buf = Vec::new();
        device_commitment
            .serialize_compressed(&mut buf)
            .map_err(|e| {
                ZkError::CryptoError(format!("device commitment serialization for hash: {e}"))
            })?;
        hasher.update(&buf);
    }

    let hash_bytes = hasher.finalize();
    Ok(Fr::from_be_bytes_mod_order(&hash_bytes))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;
    use zk_authority::{credential_keygen, issue};
    use zk_core::{Attribute, AttributeFieldMeta, CredentialSchema};
    use zk_prover::generate_bbs_proof;

    fn full_setup() -> (CredentialPublicKey, zk_core::Credential, [u8; 32]) {
        let mut rng = thread_rng();
        let attrs = vec![
            Attribute::Date("1998-05-15".into()),
            Attribute::Text("199812345V".into()),
            Attribute::Text("Alice".into()),
        ];
        let schema = CredentialSchema {
            fields: vec![
                AttributeFieldMeta {
                    name: "dob".into(),
                    range_provable: true,
                },
                AttributeFieldMeta {
                    name: "nic".into(),
                    range_provable: false,
                },
                AttributeFieldMeta {
                    name: "name".into(),
                    range_provable: false,
                },
            ],
        };
        let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen");
        let cred = issue(&sk, &pk, &schema, attrs, "TEST-001", 5, &mut rng).expect("issue");
        let nonce = [42u8; 32];
        (pk, cred, nonce)
    }

    #[test]
    fn end_to_end_proof_and_verify() {
        // Full pipeline: Authority issues → Prover proves → Verifier verifies.
        // This is the first integration test spanning all three crates.
        let mut rng = thread_rng();
        let (pk, cred, nonce) = full_setup();

        let proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng)
            .expect("proof generation must succeed");

        let result = verify_bbs_proof(&pk, &proof, &nonce);
        assert!(
            result.is_ok(),
            "verification must pass for a legitimately generated proof: {:?}",
            result
        );
    }

    #[test]
    fn wrong_nonce_fails_verification() {
        // The proof is bound to nonce_1. Verifying against nonce_2 must fail,
        // because the Fiat-Shamir challenge will be different.
        let mut rng = thread_rng();
        let (pk, cred, nonce_1) = full_setup();
        let nonce_2 = [99u8; 32];

        let proof = generate_bbs_proof(&pk, &cred, &nonce_1, &mut rng).unwrap();
        let result = verify_bbs_proof(&pk, &proof, &nonce_2);

        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "wrong nonce must cause verification failure"
        );
    }

    #[test]
    fn tampered_a_prime_fails() {
        // If a_prime is modified after proof generation, the pairing check
        // and the challenge check will both fail.
        let mut rng = thread_rng();
        let (pk, cred, nonce) = full_setup();

        let mut proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).unwrap();

        // Replace a_prime with the G1 generator (a random-looking but wrong point).
        proof.a_prime = G1Affine::generator();

        let result = verify_bbs_proof(&pk, &proof, &nonce);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "tampered A' must fail"
        );
    }

    #[test]
    fn tampered_response_scalar_fails() {
        // If e_hat is replaced with a random value, the C1 check fails.
        let mut rng = thread_rng();
        use ark_std::UniformRand;
        let (pk, cred, nonce) = full_setup();

        let mut proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).unwrap();
        proof.e_hat = Fr::rand(&mut rng); // corrupt the e response

        let result = verify_bbs_proof(&pk, &proof, &nonce);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "tampered e_hat must fail C1 check"
        );
    }

    #[test]
    fn wrong_public_key_fails() {
        // A proof generated against PK_A must fail when checked against PK_B.
        let mut rng = thread_rng();
        let (pk_a, cred, nonce) = full_setup();

        let proof = generate_bbs_proof(&pk_a, &cred, &nonce, &mut rng).unwrap();

        // Generate a completely different keypair for the same attribute count.
        let (_, pk_b) = credential_keygen(cred.attributes.len(), &mut rng).unwrap();

        let result = verify_bbs_proof(&pk_b, &proof, &nonce);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "proof from PK_A must not verify under PK_B"
        );
    }
    #[test]
    fn schema_mismatch_attribute_count() {
        // If the Prover drops an attribute (e.g. to hide it), the number of m_hats
        // won't match the number of public key h_i generators.
        let mut rng = thread_rng();
        let (pk, cred, nonce) = full_setup();

        let mut proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).unwrap();

        // Prover malicious truncates m_hats
        proof.m_hats.pop();

        let result = verify_bbs_proof(&pk, &proof, &nonce);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "mismatched attribute count must fail verification"
        );
    }

    #[test]
    fn tampered_challenge_hash_fails() {
        // Fiat-Shamir challenge anchors the proof. Tampering with it must fail.
        let mut rng = thread_rng();
        let (pk, cred, nonce) = full_setup();

        let mut proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).unwrap();

        use ark_std::UniformRand;
        proof.challenge = Fr::rand(&mut rng);

        let result = verify_bbs_proof(&pk, &proof, &nonce);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "tampered challenge hash must fail verification"
        );
    }
}
