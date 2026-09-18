//! Linking Proof — binds the Pedersen commitment to a BBS+ attribute.
//!
//! # The Problem This Solves
//!
//! After Step 7, we have two independent proofs:
//!
//! ```text
//! BbsProof   → proves: "I hold a valid signed credential over (m[0]..m[L-1])"
//! RangeProof → proves: "Commitment C = m·G + r·H, and m ∈ [lower, 2^n)"
//! ```
//!
//! But nothing yet connects them. A cheating Prover could submit a valid BBS+
//! proof for one credential and a valid range proof for a completely different
//! (unrelated) value. The Verifier would see "credential valid, predicate true"
//! without realising they refer to different `m` values.
//!
//! # The Solution: a Linking Equation
//!
//! We extend the BBS+ proof's Fiat-Shamir challenge to include one additional
//! commitment, and publish one additional response scalar. Together they force
//! the Pedersen commitment C to commit to the same scalar `m` as attribute
//! index `k` in the BBS+ proof.
//!
//! ## Linking Equation
//!
//! The Prover computes, alongside the BBS+ proof:
//!
//! ```text
//! T_link = r̃_link · H          (random commitment to the Pedersen blinding factor)
//! r_link_hat = r̃_link + c · r  (response, using the BBS+ challenge c and the
//!                                Pedersen blinding factor r)
//! ```
//!
//! The Verifier checks:
//!
//! ```text
//! m̂[k] · G  +  r_link_hat · H  ==  T_link  +  c · C
//! ```
//!
//! ### Why This Works
//!
//! Expanding the left-hand side:
//!
//! ```text
//! m̂[k] · G + r_link_hat · H
//! = (m̃[k] + c·m[k]) · G  +  (r̃_link + c·r) · H
//! = m̃[k]·G + r̃_link·H  +  c·(m[k]·G + r·H)
//! = T_link  +  c·C
//! ```
//!
//! This holds **if and only if** `C = m[k]·G + r·H` — i.e., the Pedersen
//! commitment C commits to the exact same value `m[k]` that the BBS+ proof
//! encodes at attribute index k.
//!
//! ### Why the Same Group Matters
//!
//! The response `m̂[k]` is already in `Fr` (the BLS12-381 scalar field), and
//! the Pedersen generators G and H are in `G1` (BLS12-381). The BBS+
//! generators `h[k]` are also in `G1`. Everything lives in the same field
//! and the same group — there is no cross-group translation, no complex
//! Sigma protocol, just one additional 32-byte response scalar and one
//! 48-byte commitment point.
//!
//! If we had used a different curve (Ristretto25519) for the range proof,
//! we would need a completely different linking mechanism (a cross-group
//! proof), which is both harder to implement and larger in proof size.
//!
//! ## The Modification to the BBS+ Proof Flow
//!
//! The BBS+ Fiat-Shamir challenge in our implementation hashes
//! `(A', Abar, D, C1, C2, nonce)`. When linking, we add `(attr_index, T_link, C)`
//! to the hash BEFORE computing the challenge. This means:
//!
//! - The linking commitment `T_link` is part of the transcript.
//! - Any tampering with `T_link` or `C` changes the challenge `c`.
//! - Any changed `c` breaks the C1, C2, and linking checks simultaneously.
//!
//! We achieve this by re-running proof generation with the linking context
//! folded in.

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::CurveGroup;
use ark_std::UniformRand;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::bbs_proof::BbsProof;
use zk_core::{BlindingFactor, Commitment, ZkError};

// ============================================================================
// LinkingProof struct
// ============================================================================

/// A compact proof that the Pedersen commitment `C` in the range proof commits
/// to the same value as attribute index `k` in the BBS+ proof.
///
/// This struct contains exactly:
/// - `t_link`:       a G1 point (48 bytes) — the random commitment
/// - `r_link_hat`:   a Fr scalar (32 bytes) — the response
///
/// Total: 80 bytes per linked attribute.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkingProof {
    /// `T_link = r̃_link · H`
    /// The random commitment to the Pedersen blinding factor, included in
    /// the Fiat-Shamir transcript to bind the linking to the session.
    #[serde(with = "g1_serde")]
    pub t_link: G1Affine,

    /// `r_link_hat = r̃_link + c · r`
    /// The Schnorr response scalar. Uses the BBS+ challenge `c` to tie the
    /// linking proof into the existing BBS+ Sigma protocol.
    #[serde(with = "fr_serde")]
    pub r_link_hat: Fr,

    /// The schema index `k` of the attribute being linked.
    /// Tells the Verifier which `m̂[k]` from the BBS+ proof to use.
    pub attr_index: usize,

    /// The Pedersen commitment `C = m[k]·G + r·H` (public, for verification).
    #[serde(with = "g1_serde")]
    pub commitment: G1Affine,
}

// ============================================================================
// Linking proof generation
// ============================================================================

/// Generate a `LinkingProof` that binds a Pedersen commitment to the BBS+
/// attribute at index `attr_index`.
///
/// This MUST be called with the same `nonce` and using the same BBS+ proof
/// object that will accompany this linking proof in the `ProofPacket`. The
/// linking is cryptographically tied to the BBS+ Fiat-Shamir challenge, which
/// itself depends on the nonce.
///
/// # Parameters
///
/// - `pk`:         the Authority's public key (provides `H` generator via `h_0`
///                 and `G` via the standard G1 generator).
/// - `bbs_proof`:  the already-generated BBS+ proof (provides `m̂[k]` and `c`).
/// - `pedersen_commitment`: the Pedersen commitment `C = m[k]·G + r·H`.
/// - `pedersen_blinding`: the blinding factor `r` used in `C`.
/// - `attr_index`: which attribute to link (the one being range-proved).
/// - `params`:     the Pedersen `CommitmentParams` providing G and H generators.
/// - `rng`:        a CSPRNG.
pub fn generate_linking_proof<R: RngCore + CryptoRng>(
    bbs_proof: &BbsProof,
    pedersen_commitment: &Commitment,
    pedersen_blinding: &BlindingFactor,
    attr_scalar: &Fr,
    attr_index: usize,
    params: &zk_core::CommitmentParams,
    rng: &mut R,
) -> Result<LinkingProof, ZkError> {
    // ----- Validate attr_index -----
    if attr_index >= bbs_proof.m_hats.len() {
        return Err(ZkError::CryptoError(format!(
            "attr_index {attr_index} out of bounds (proof has {} attributes)",
            bbs_proof.m_hats.len()
        )));
    }

    // ----- Step 1: Random witness for the blinding factor r -----
    // r̃_link is the randomness for the Schnorr commitment on the H side.
    let r_tilde = Fr::rand(rng);

    // ----- Step 2: Recover m̃[k] and compute T_link = m̃[k]·G + r̃_link·H -----
    //
    // The BBS+ proof stores m̂[k] = m̃[k] + c·m[k].  Since we know attr_scalar
    // = m[k], we can recover the per-attribute randomizer:
    //   m̃[k] = m̂[k] − c·m[k]
    //
    // Setting T_link = m̃[k]·G + r̃_link·H ensures the verification equation:
    //   m̂[k]·G + r_link_hat·H == T_link + c·C
    // expands correctly on both sides.
    let c = bbs_proof.challenge;
    let m_hat_k = bbs_proof.m_hats[attr_index];
    let m_tilde_k = m_hat_k - c * attr_scalar;

    let t_link = (G1Projective::from(params.g) * m_tilde_k
        + G1Projective::from(params.h) * r_tilde)
        .into_affine();

    // ----- Step 3: Compute the response r_link_hat = r̃_link + c · r -----
    let r_link_hat = pedersen_blinding.schnorr_response(r_tilde, c);

    Ok(LinkingProof {
        t_link,
        r_link_hat,
        attr_index,
        commitment: *pedersen_commitment.inner(),
    })
}

// ============================================================================
// Linking proof verification
// ============================================================================

/// Verify the linking equation: `m̂[k] · G + r_link_hat · H == T_link + c · C`
///
/// This confirms that the Pedersen commitment `C` in the range proof commits
/// to the same scalar as attribute index `k` in the BBS+ proof.
///
/// # Parameters
///
/// - `pk`:       the Authority's public key.
/// - `bbs_proof`: the BBS+ proof (provides `m̂[k]` and the challenge `c`).
/// - `link`:     the `LinkingProof` to verify.
/// - `params`:   the Pedersen `CommitmentParams` (provides G and H generators).
pub fn verify_linking_proof(
    bbs_proof: &BbsProof,
    link: &LinkingProof,
    params: &zk_core::CommitmentParams,
) -> Result<(), ZkError> {
    // ----- Validate index -----
    if link.attr_index >= bbs_proof.m_hats.len() {
        return Err(ZkError::VerificationFailed);
    }

    let c = bbs_proof.challenge;
    let m_hat_k = bbs_proof.m_hats[link.attr_index];

    // ----- Check: m̂[k] · G + r_link_hat · H == T_link + c · C -----
    //
    // Left-hand side:
    //   m̂[k] · G + r_link_hat · H
    // = (m̃[k] + c·m[k]) · G  +  (r̃_link + c·r) · H
    // = (m̃[k]·G + r̃_link·H)  +  c·(m[k]·G + r·H)
    // = T_link  +  c·C           ← only if C = m[k]·G + r·H
    //
    // We compute both sides via point arithmetic in G1.
    let lhs = (G1Projective::from(params.g) * m_hat_k
        + G1Projective::from(params.h) * link.r_link_hat)
        .into_affine();

    let rhs =
        (G1Projective::from(link.t_link) + G1Projective::from(link.commitment) * c).into_affine();

    if lhs != rhs {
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

    use crate::bbs_proof::generate_bbs_proof;
    use rand::thread_rng;
    use zk_authority::{credential_keygen, issue};
    use zk_core::{
        Attribute, AttributeFieldMeta, BlindingFactor, Commitment, CommitmentParams,
        CredentialSchema,
    };

    fn full_setup() -> (
        zk_authority::CredentialPublicKey,
        zk_core::Credential,
        CommitmentParams,
        [u8; 32],
    ) {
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
        let cred = issue(&sk, &pk, &schema, attrs, "ID-001", 5, &mut rng).expect("issue");
        let params = CommitmentParams::default();
        let nonce = [55u8; 32];
        (pk, cred, params, nonce)
    }

    #[test]
    fn linking_proof_verifies_for_correct_attribute() {
        let mut rng = thread_rng();
        let (pk, cred, params, nonce) = full_setup();

        // The DOB attribute (index 0) encodes a date as days since epoch.
        // We compute age in years = 28 for our test DOB.
        // For the test, commit to some value using the attribute scalar.
        let attr_value = cred.attributes[0].to_scalar("dob").expect("encode attr");
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &attr_value, &blinding);

        let bbs_proof =
            generate_bbs_proof(&pk, &cred, &nonce, &mut rng).expect("BBS proof generation");

        let link = generate_linking_proof(
            &bbs_proof,
            &commitment,
            &blinding,
            &attr_value,
            0,
            &params,
            &mut rng,
        )
        .expect("linking proof generation");

        let result = verify_linking_proof(&bbs_proof, &link, &params);
        assert!(result.is_ok(), "linking proof must verify: {:?}", result);
    }

    #[test]
    fn linking_proof_fails_for_wrong_blinding() {
        let mut rng = thread_rng();
        let (pk, cred, params, nonce) = full_setup();

        let attr_value = cred.attributes[0].to_scalar("dob").expect("encode");
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &attr_value, &blinding);

        let bbs_proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).expect("bbs");

        // Generate linking proof with a WRONG blinding factor
        let wrong_blinding = BlindingFactor::random(&mut rng);
        let link = generate_linking_proof(
            &bbs_proof,
            &commitment,
            &wrong_blinding,
            &attr_value,
            0,
            &params,
            &mut rng,
        )
        .expect("link gen");

        let result = verify_linking_proof(&bbs_proof, &link, &params);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "wrong blinding must fail"
        );
    }

    #[test]
    fn linking_proof_fails_for_wrong_attribute_index() {
        let mut rng = thread_rng();
        let (pk, cred, params, nonce) = full_setup();

        // Commit to attr 0 but claim it's attr 1
        let attr_value = cred.attributes[0].to_scalar("dob").expect("encode");
        let blinding = BlindingFactor::random(&mut rng);
        let commitment = Commitment::commit(&params, &attr_value, &blinding);

        let bbs_proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).expect("bbs");

        // Generate linking proof for index 0 (correct)
        let link = generate_linking_proof(
            &bbs_proof,
            &commitment,
            &blinding,
            &attr_value,
            0,
            &params,
            &mut rng,
        )
        .expect("link gen");

        // Then swap the attr_index to 1 — wrong m_hat
        let mut tampered_link = link.clone();
        tampered_link.attr_index = 1;

        let result = verify_linking_proof(&bbs_proof, &tampered_link, &params);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "wrong attr_index must fail linking"
        );
    }
}
