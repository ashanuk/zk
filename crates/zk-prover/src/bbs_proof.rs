//! BBS+ Proof-of-Knowledge — Prover side.
//!
//! # The Problem Being Solved
//!
//! The Authority issued the Prover a BBS+ signature `σ = (A, e, s)` over the
//! attribute scalars `[m_0, ..., m_{L-1}]`. During verification, the Prover
//! must convince the Verifier of two things:
//!
//! 1. **Authenticity**: the attributes were signed by a legitimate Authority.
//! 2. **Knowledge**: the Prover actually possesses the signature — not just a
//!    public commitment someone else gave them.
//!
//! The naive approach (sending `A` and `e` directly) would let the Verifier:
//! - Correlate proofs from the same credential across different sessions.
//! - Recover the signature and potentially forge proofs.
//!
//! Instead, we generate a **Proof-of-Knowledge** — a zero-knowledge argument
//! that proves both facts without revealing `(A, e, s)` or any `m[i]`.
//!
//! # Protocol Overview
//!
//! The proof is a Sigma protocol (a 3-move interactive proof made non-interactive
//! via the Fiat-Shamir transform) built on top of BBS+ algebraic structure.
//!
//! ## Step A — Signature Randomisation
//!
//! The prover picks random scalars `r1, r3_rand` and computes:
//!
//! ```text
//! B     = P1 + h0·s + Σ(h[i]·m[i])   (recompute the signing accumulator)
//! A'    = A · r1                        (randomised signature point)
//! D     = B · r1                        (randomised accumulator)
//! r3    = r1⁻¹                          (modular inverse)
//! Abar  = D + A'·(-e)                   (the key linking element)
//! ```
//!
//! **Why does `Abar` matter?** Because:
//! ```text
//! Abar = B·r1 - e·A·r1 = r1·A·(sk + e - e) = r1·A·sk
//! ```
//! So: `e(Abar, G2) = e(r1·A·sk, G2) = e(A·r1, sk·G2) = e(A', w)`
//!
//! This means the Verifier can check `e(Abar, G2) == e(A', w)` to confirm
//! the signature is valid — **without the Verifier ever seeing `A`, `e`, or `sk`**.
//!
//! ## Step B — Two Schnorr Commitments
//!
//! **C1** proves knowledge of `e` such that `Abar + e·A' = D`:
//! ```text
//! C1 = ẽ · A'    (random witness for e)
//! ```
//!
//! **C2** proves knowledge of `(r3, s, m[i])` consistent with D:
//! ```text
//! C2 = (-r̃3)·D + s̃·h0 + Σ(m̃[i]·h[i])
//! ```
//! This commits to the hidden relation: `(-r3)·D + s·h0 + Σ(m[i]·h[i]) + P1 = 0`
//! (which holds because `-r3·D = -B` and `B = P1 + h0·s + Σ(h[i]·m[i])`).
//!
//! ## Step C — Fiat-Shamir Challenge
//!
//! The challenge folds in the Verifier's nonce, making the proof session-specific
//! (FR-3: nonce binding prevents replay attacks):
//! ```text
//! c = SHA-256(A' || Abar || D || C1 || C2 || nonce) mod q
//! ```
//!
//! ## Step D — Response Scalars
//!
//! ```text
//! ê     = ẽ  + c·e       (response for e,  used with C1)
//! r̂3    = r̃3 + c·r3      (response for r3, used with C2)
//! ŝ     = s̃  + c·s       (response for s,  used with C2)
//! m̂[i]  = m̃[i] + c·m[i] (response for each attribute scalar)
//! ```
//!
//! ## Verification Equations (implemented in zk-verifier, Step 6)
//!
//! 1. **Pairing**: `e(Abar, G2) == e(A', w)`
//! 2. **C1 check**: `ê·A' == C1 + c·(D − Abar)`
//! 3. **C2 check**: `(−r̂3)·D + ŝ·h0 + Σ(m̂[i]·h[i]) + c·P1 == C2`
//!
//! Equations 2 and 3 verify that the prover's witnesses are consistent with
//! their commitments — the core of any Sigma protocol.

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::{Field, PrimeField};
use ark_serialize::CanonicalSerialize;
use ark_std::UniformRand;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use zk_authority::keys::CredentialPublicKey;
use zk_core::{Credential, ZkError};

// ============================================================================
// Signature parsing helpers
// ============================================================================

/// The BBS+ signature parsed back from the raw bytes stored in a Credential.
///
/// This struct is ephemeral — it is created from `credential.bbs_signature_bytes`,
/// used to generate the proof, and then dropped (and zeroized). It is never
/// stored to disk or sent anywhere.
#[derive(Zeroize, ZeroizeOnDrop)]
struct ParsedSignature {
    /// A — the G1 signature point (48 bytes → G1Affine).
    a: G1Affine,
    /// e — the per-signature random scalar (32 bytes → Fr).
    e: Fr,
    /// s — the accumulator randomness scalar (32 bytes → Fr).
    s: Fr,
}

impl ParsedSignature {
    /// Parse the 112-byte flat serialisation produced by `zk-authority`.
    ///
    /// Layout: `[A: 48 bytes][e: 32 bytes][s: 32 bytes]`
    fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        use ark_serialize::CanonicalDeserialize;

        if bytes.len() != 112 {
            return Err(ZkError::CryptoError(format!(
                "signature must be 112 bytes, got {}",
                bytes.len()
            )));
        }

        let a = G1Affine::deserialize_compressed(&bytes[0..48])
            .map_err(|e| ZkError::CryptoError(format!("A point deserialization failed: {e}")))?;

        let e = Fr::deserialize_compressed(&bytes[48..80])
            .map_err(|e| ZkError::CryptoError(format!("e scalar deserialization failed: {e}")))?;

        let s = Fr::deserialize_compressed(&bytes[80..112])
            .map_err(|e| ZkError::CryptoError(format!("s scalar deserialization failed: {e}")))?;

        Ok(Self { a, e, s })
    }
}

// ============================================================================
// BBS+ Proof struct
// ============================================================================

/// A BBS+ Proof-of-Knowledge: proves the Prover holds a valid Authority-signed
/// credential without revealing any attribute values.
///
/// This struct is included in the `ProofPacket` sent to the Verifier.
/// Every field is public — the proof is zero-knowledge by construction,
/// meaning no raw attribute data can be extracted from it.
///
/// # Size estimate
///
/// | Field       | Size (compressed)           |
/// |-------------|----------------------------|
/// | a_prime     | 48 bytes (G1)              |
/// | a_bar       | 48 bytes (G1)              |
/// | d           | 48 bytes (G1)              |
/// | c1          | 48 bytes (G1)              |
/// | c2          | 48 bytes (G1)              |
/// | challenge   | 32 bytes (Fr)              |
/// | e_hat       | 32 bytes (Fr)              |
/// | r3_hat      | 32 bytes (Fr)              |
/// | s_hat       | 32 bytes (Fr)              |
/// | m_hats[i]   | 32 bytes × L (Fr each)     |
///
/// For L=6 attributes: 5×48 + (3+L)×32 = 240 + 288 = **528 bytes**.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BbsProof {
    // --- Randomised signature elements (public inputs to the Verifier) ---
    /// A' = A · r1  — the randomised signature point.
    /// Reveals nothing about A (r1 is secret and random).
    #[serde(with = "g1_serde")]
    pub a_prime: G1Affine,

    /// Abar = D − e·A' = r1·A·sk
    /// Used in the pairing check: `e(Abar, G2) == e(A', w)`.
    #[serde(with = "g1_serde")]
    pub a_bar: G1Affine,

    /// D = B · r1  — the randomised accumulator.
    /// The Verifier uses D in the C2 verification equation.
    #[serde(with = "g1_serde")]
    pub d: G1Affine,

    // --- Schnorr commitments (needed to verify the Fiat-Shamir challenge) ---
    /// C1 = ẽ · A'  — commits to the witness for `e`.
    #[serde(with = "g1_serde")]
    pub c1: G1Affine,

    /// C2 = (−r̃3)·D + s̃·h0 + Σ(m̃[i]·h[i])  — commits to witnesses for (r3, s, m[i]).
    #[serde(with = "g1_serde")]
    pub c2: G1Affine,

    // --- Fiat-Shamir challenge ---
    /// c = SHA-256(A' ‖ Abar ‖ D ‖ C1 ‖ C2 ‖ nonce) mod q
    /// Binds the proof to this exact session nonce (FR-3).
    #[serde(with = "fr_serde")]
    pub challenge: Fr,

    // --- Schnorr responses ---
    /// ê = ẽ + c·e
    #[serde(with = "fr_serde")]
    pub e_hat: Fr,

    /// r̂3 = r̃3 + c·r3
    #[serde(with = "fr_serde")]
    pub r3_hat: Fr,

    /// ŝ = s̃ + c·s
    #[serde(with = "fr_serde")]
    pub s_hat: Fr,

    /// m̂[i] = m̃[i] + c·m[i]  — one per attribute slot.
    #[serde(with = "fr_vec_serde")]
    pub m_hats: Vec<Fr>,
}

// ============================================================================
// Proof generation
// ============================================================================

/// Generate a BBS+ Proof-of-Knowledge from a stored credential and a Verifier nonce.
///
/// # Parameters
/// - `pk`:         the Authority's public key (embedded in the Prover app).
/// - `credential`: the signed credential loaded from secure storage.
/// - `nonce`:      the 32-byte fresh nonce from the Verifier's `ProofRequest`.
/// - `rng`:        a CSPRNG.
///
/// # Returns
/// A `BbsProof` that proves:
/// - The attributes were signed by the Authority whose public key is `pk`.
/// - The signature is valid (passes the pairing check).
/// - The proof is bound to the specific session `nonce` (replay prevention).
///
/// No raw attribute value is present anywhere in the returned struct.
pub fn generate_bbs_proof<R: RngCore + CryptoRng>(
    pk: &CredentialPublicKey,
    credential: &Credential,
    nonce: &[u8; 32],
    rng: &mut R,
) -> Result<BbsProof, ZkError> {
    generate_bbs_proof_internal(pk, credential, nonce, rng, None)
}

/// Generate a BBS+ proof whose Fiat-Shamir challenge also commits to the
/// device Schnorr commitment.
pub fn generate_bbs_proof_with_device_commitment<R: RngCore + CryptoRng>(
    pk: &CredentialPublicKey,
    credential: &Credential,
    nonce: &[u8; 32],
    device_commitment: &G1Affine,
    rng: &mut R,
) -> Result<BbsProof, ZkError> {
    generate_bbs_proof_internal(pk, credential, nonce, rng, Some(device_commitment))
}

fn generate_bbs_proof_internal<R: RngCore + CryptoRng>(
    pk: &CredentialPublicKey,
    credential: &Credential,
    nonce: &[u8; 32],
    rng: &mut R,
    device_commitment: Option<&G1Affine>,
) -> Result<BbsProof, ZkError> {
    // -----------------------------------------------------------------------
    // Step 1 — Parse the stored BBS+ signature from the credential.
    //
    // The credential stores (A, e, s) as a flat 112-byte vector. We parse it
    // back to typed values here, only inside the ZK core, never exported.
    // -----------------------------------------------------------------------
    let sig = ParsedSignature::from_bytes(&credential.bbs_signature_bytes)?;

    // -----------------------------------------------------------------------
    // Step 2 — Encode all attributes to BLS12-381 scalars.
    //
    // We must reproduce the exact same scalars the Authority used during signing.
    // The encoding is deterministic (same attribute → same scalar), so this
    // gives us back the m[i] values the Authority folded into the signature.
    //
    // The schema field name passed to `to_scalar` is only used for error messages.
    // -----------------------------------------------------------------------
    let mut message_scalars: Vec<Fr> = Vec::with_capacity(credential.attributes.len());
    for attr in &credential.attributes {
        // Using "attr" as the static field name (good enough for error context here).
        let scalar = attr.to_scalar("attr")?;
        message_scalars.push(scalar);
    }

    // -----------------------------------------------------------------------
    // Step 3 — Recompute the signing accumulator B.
    //
    // B = P1 + h0·s + Σ(h[i]·m[i])
    //
    // This is the same multi-scalar multiplication (MSM) the Authority ran
    // during signing. We need B to randomise it in the next step.
    //
    // Notation: we use Pippenger MSM (VariableBaseMSM) for efficiency.
    // -----------------------------------------------------------------------
    let b_proj = recompute_b(pk, &sig.s, &message_scalars)?;

    // -----------------------------------------------------------------------
    // Step 4 — Signature randomisation.
    //
    // We pick two random scalars r1 and r3_rand (the random witness for r3).
    // These make the proof unlinkable: the same credential generates a
    // completely different (A', D) every time because r1 is freshly random.
    //
    // r1    — randomises A and B into A' and D.
    // r3    — the modular inverse of r1, used in C2 to relate D back to B.
    // Abar  — the key linking element: Abar = D − e·A' = r1·A·sk
    // -----------------------------------------------------------------------
    let r1 = Fr::rand(rng);
    let a_proj = G1Projective::from(sig.a);

    let a_prime = (a_proj * r1).into_affine();
    let d_proj = b_proj * r1;
    let d = d_proj.into_affine();

    let r3 = r1
        .inverse()
        .ok_or_else(|| ZkError::CryptoError("r1 inverse undefined (r1 = 0)".into()))?;

    // Abar = D + A'·(−e) = D − e·A'
    let a_bar_proj = d_proj + G1Projective::from(a_prime) * (-sig.e);
    let a_bar = a_bar_proj.into_affine();

    // -----------------------------------------------------------------------
    // Step 5 — Generate random Schnorr witnesses.
    //
    // Each witness is an independent uniform random scalar from Fr. They are
    // the "randomized commitment" side of the Sigma protocol — the prover
    // commits to these random scalars, then the challenge binds them to the
    // real secret values via the response step.
    //
    // e_tilde     → witness for e   (used in C1)
    // r3_tilde    → witness for r3  (used in C2)
    // s_tilde     → witness for s   (used in C2)
    // m_tildes[i] → witness for m[i] (used in C2, one per attribute)
    // -----------------------------------------------------------------------
    let e_tilde = Fr::rand(rng);
    let r3_tilde = Fr::rand(rng);
    let s_tilde = Fr::rand(rng);
    let m_tildes: Vec<Fr> = (0..message_scalars.len()).map(|_| Fr::rand(rng)).collect();

    // -----------------------------------------------------------------------
    // Step 6 — Compute Schnorr commitments C1 and C2.
    //
    // C1 = ẽ·A'
    //   Commits to the witness for `e` via the point A'.
    //   The verifier will later check: ê·A' == C1 + c·(D − Abar)
    //
    // C2 = (−r̃3)·D + s̃·h0 + Σ(m̃[i]·h[i])
    //   Commits to the witnesses for (r3, s, m[i]) via the public generators.
    //   The verifier will later check:
    //   (−r̂3)·D + ŝ·h0 + Σ(m̂[i]·h[i]) + c·P1 == C2
    // -----------------------------------------------------------------------
    let c1 = (G1Projective::from(a_prime) * e_tilde).into_affine();

    // C2 via MSM: [(−r̃3), s̃, m̃[0], ..., m̃[L-1]] × [D, h0, h[0], ..., h[L-1]]
    let mut c2_scalars: Vec<Fr> = Vec::with_capacity(2 + m_tildes.len());
    let mut c2_points: Vec<G1Affine> = Vec::with_capacity(2 + m_tildes.len());

    c2_scalars.push(-r3_tilde); // negated because the relation uses (−r3)·D
    c2_points.push(d);

    c2_scalars.push(s_tilde);
    c2_points.push(pk.h_0);

    for (i, m_tilde) in m_tildes.iter().enumerate() {
        c2_scalars.push(*m_tilde);
        c2_points.push(pk.h[i]);
    }

    let c2 = G1Projective::msm(&c2_points, &c2_scalars)
        .map_err(|e| ZkError::CryptoError(format!("C2 MSM failed: {e:?}")))?
        .into_affine();

    // -----------------------------------------------------------------------
    // Step 7 — Fiat-Shamir challenge.
    //
    // We hash all the public proof elements together with the Verifier's nonce
    // to produce a single scalar challenge `c`. This is the non-interactive
    // transformation that replaces the Verifier's random challenge in the
    // interactive protocol.
    //
    // Security of Fiat-Shamir: the challenge is modelled as a random oracle.
    // The nonce (FR-3) makes the challenge unique per session — a replay of
    // the same proof against a different nonce produces a different `c`, and
    // the response scalars (which are tied to the original nonces's `c`) will
    // fail the verifier's equations.
    //
    // Hash-then-reduce: SHA-256 produces 32 bytes; we interpret them as a
    // big-endian integer and reduce mod q. The bias from this reduction is
    // at most 2^256 / q ≈ 2 in 2^255, negligible.
    // -----------------------------------------------------------------------
    let challenge =
        compute_fiat_shamir_challenge(&a_prime, &a_bar, &d, &c1, &c2, nonce, device_commitment)?;

    // -----------------------------------------------------------------------
    // Step 8 — Compute Schnorr responses.
    //
    // Each response binds the random witness to the real secret via the
    // challenge c. The verifier checks these against the commitments.
    //
    // e_hat  = ẽ + c·e        (binds C1 to the real e)
    // r3_hat = r̃3 + c·r3     (binds C2 to the real r3)
    // s_hat  = s̃ + c·s       (binds C2 to the real s)
    // m_hat[i] = m̃[i] + c·m[i] (binds C2 to the real m[i])
    //
    // The `+` sign (not `−`) is the convention we adopted. The verifier uses
    // the same convention in the consistency checks.
    // -----------------------------------------------------------------------
    let e_hat = e_tilde + challenge * sig.e;
    let r3_hat = r3_tilde + challenge * r3;
    let s_hat = s_tilde + challenge * sig.s;
    let m_hats: Vec<Fr> = m_tildes
        .iter()
        .zip(message_scalars.iter())
        .map(|(m_tilde, m)| *m_tilde + challenge * m)
        .collect();

    Ok(BbsProof {
        a_prime,
        a_bar,
        d,
        c1,
        c2,
        challenge,
        e_hat,
        r3_hat,
        s_hat,
        m_hats,
    })
}

// ============================================================================
// Internal helpers
// ============================================================================

/// Recompute the BBS+ signing accumulator B from the public key and attributes.
///
/// `B = P1 + h0·s + Σ(h[i]·m[i])`
///
/// This MSM is the same computation the Authority ran during signing. The Prover
/// must reproduce it exactly using the stored `s` from the signature and the
/// same `m[i]` scalars from the credential's attributes.
fn recompute_b(pk: &CredentialPublicKey, s: &Fr, messages: &[Fr]) -> Result<G1Projective, ZkError> {
    let mut scalars: Vec<Fr> = Vec::with_capacity(2 + messages.len());
    let mut points: Vec<G1Affine> = Vec::with_capacity(2 + messages.len());

    // P1·1
    scalars.push(Fr::from(1u64));
    points.push(pk.p1);

    // h0·s
    scalars.push(*s);
    points.push(pk.h_0);

    // h[i]·m[i]
    for (i, m) in messages.iter().enumerate() {
        scalars.push(*m);
        points.push(pk.h[i]);
    }

    G1Projective::msm(&points, &scalars)
        .map_err(|e| ZkError::CryptoError(format!("B recomputation MSM failed: {e:?}")))
}

/// Compute the Fiat-Shamir challenge scalar.
///
/// Serializes all proof elements to bytes, concatenates them with the nonce,
/// hashes with SHA-256, and reduces the output mod q.
///
/// The nonce is always the last element to ensure session binding is never
/// accidentally omitted from the pre-image.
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

    // Serialize each G1 point (48 bytes each) into the hash.
    // Using a fixed-size label prefix for each element prevents length-extension
    // ambiguity (even though SHA-256 is not vulnerable to classical length
    // extension, explicit domain separation is good practice).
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

    // Nonce goes in last — always present, always at end (easy to audit).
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

    // Reduce the 256-bit hash output mod q.
    // `from_be_bytes_mod_order` interprets the bytes as a big-endian integer
    // and reduces it modulo the BLS12-381 scalar field order q.
    Ok(Fr::from_be_bytes_mod_order(&hash_bytes))
}

// ============================================================================
// Serde helpers for arkworks types
// ============================================================================

mod g1_serde {
    use ark_bls12_381::G1Affine;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(p: &G1Affine, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = Vec::new();
        p.serialize_compressed(&mut buf)
            .map_err(serde::ser::Error::custom)?;
        s.serialize_bytes(&buf)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<G1Affine, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(d)?.into_vec();
        G1Affine::deserialize_compressed(bytes.as_slice()).map_err(serde::de::Error::custom)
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
        s.serialize_bytes(&buf)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fr, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(d)?.into_vec();
        Fr::deserialize_compressed(bytes.as_slice()).map_err(serde::de::Error::custom)
    }
}

mod fr_vec_serde {
    use ark_bls12_381::Fr;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[Fr], s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for f in v {
            let mut buf = Vec::new();
            f.serialize_compressed(&mut buf)
                .map_err(serde::ser::Error::custom)?;
            seq.serialize_element(&serde_bytes::Bytes::new(&buf))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Fr>, D::Error> {
        let raw: Vec<serde_bytes::ByteBuf> = Deserialize::deserialize(d)?;
        raw.iter()
            .map(|b| Fr::deserialize_compressed(b.as_ref()).map_err(serde::de::Error::custom))
            .collect()
    }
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

    fn setup() -> (CredentialPublicKey, Credential) {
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
        let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen failed");
        let cred =
            issue(&sk, &pk, &schema, attrs, "TEST-001", 5, &mut rng).expect("issuance failed");
        (pk, cred)
    }

    #[test]
    fn proof_generation_succeeds() {
        let mut rng = thread_rng();
        let (pk, cred) = setup();
        let nonce = [42u8; 32];

        let proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng)
            .expect("BBS+ proof generation must succeed");

        // The proof must contain one m_hat per attribute
        assert_eq!(proof.m_hats.len(), cred.attributes.len());
    }

    #[test]
    fn two_proofs_from_same_credential_are_unlinkable() {
        // Because r1 is freshly random each time, A' and D will differ.
        // A Verifier who sees two proofs cannot tell they came from the same credential.
        let mut rng = thread_rng();
        let (pk, cred) = setup();
        let nonce_1 = [1u8; 32];
        let nonce_2 = [2u8; 32];

        let proof_1 = generate_bbs_proof(&pk, &cred, &nonce_1, &mut rng).unwrap();
        let proof_2 = generate_bbs_proof(&pk, &cred, &nonce_2, &mut rng).unwrap();

        // A' must differ (randomised by fresh r1)
        assert_ne!(
            proof_1.a_prime, proof_2.a_prime,
            "A' must be different between sessions"
        );

        // Challenge must differ (different nonces produce different hashes)
        assert_ne!(
            proof_1.challenge, proof_2.challenge,
            "challenge must differ for different nonces"
        );
    }

    #[test]
    fn same_nonce_yields_different_proof_due_to_r1() {
        // Even with the same nonce, a fresh r1 randomises A' and D.
        // This means a Prover can generate multiple proofs for the same session
        // request without them being linkable (though in practice, one nonce
        // is consumed per verification).
        let mut rng = thread_rng();
        let (pk, cred) = setup();
        let nonce = [99u8; 32];

        let proof_1 = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).unwrap();
        let proof_2 = generate_bbs_proof(&pk, &cred, &nonce, &mut rng).unwrap();

        assert_ne!(proof_1.a_prime, proof_2.a_prime);
    }

    #[test]
    fn proof_generation_with_tampered_credential_succeeds_but_is_invalid() {
        // Adversarial test: Prover modifies their DOB in the credential struct
        // locally, attempting to forge an age proof.
        let mut rng = thread_rng();
        let (pk, mut cred) = setup();
        let nonce = [42u8; 32];

        // Tamper with the credential data AFTER issuance
        cred.attributes[0] = Attribute::Date("1980-01-01".into());

        // Generation succeeds because it blindly computes hashes based on what
        // is in the struct. The Prover doesn't do verification.
        let proof = generate_bbs_proof(&pk, &cred, &nonce, &mut rng);
        assert!(proof.is_ok(), "generation must not panic on tampered data");
        // NOTE: The Verifier will reject this proof because the computed
        // challenge hash will involve the tampered `m_hat`, but the original
        // signature (`A`) was over the real `m`. The pairing check will fail.
        // Full verification tests live in `zk-verifier`.
    }

    #[test]
    fn proof_generation_with_empty_credential_handles_gracefully() {
        // Even though Authority rejects keygen(0), we defensively ensure
        // Prover handles an empty credential without panicking.
        let mut rng = thread_rng();
        let (pk, mut cred) = setup();
        let nonce = [42u8; 32];

        // Empty out the attributes
        cred.attributes.clear();

        let result = generate_bbs_proof(&pk, &cred, &nonce, &mut rng);
        // It might fail gracefully (e.g., bounds checking) or succeed trivially,
        // but it MUST NOT panic.
        let _ = result;
    }
}
