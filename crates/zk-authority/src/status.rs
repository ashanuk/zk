//! Status object signing — the Authority's Schnorr signature over dynamic
//! status data (FR-1b, FR-9).
//!
//! # Why Schnorr, Not BBS+?
//!
//! See `keys.rs` module docs ("Status Key Structure"). A status object is a
//! single, fully-disclosed blob (`{ credential_id, is_revoked, issued_at }`)
//! — there is nothing to selectively disclose, so a plain Schnorr signature
//! is sufficient and far cheaper than BBS+.
//!
//! # The Signing Equation
//!
//! Given the status secret key `x` (with public key `P = x·G`) and a message
//! `m = credential_id || is_revoked || issued_at`:
//!
//! ```text
//! 1. Pick random scalar k ← Fr
//! 2. R = k·G
//! 3. e = H(DST || R || P || m)           (Fiat-Shamir challenge)
//! 4. s = k + e·x
//! 5. Output: signature = (R, s)
//! ```
//!
//! Verification (in `zk-verifier`) recomputes `e` the same way and checks
//! `s·G == R + e·P`.

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use ark_std::UniformRand;
use chrono::Utc;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use zk_core::{StatusObject, ZkError};

use crate::keys::StatusSecretKey;

/// Domain separator for the status-object Schnorr challenge hash.
const DST_STATUS_SIG: &[u8] = b"ZK-IDENTITY-STATUS-SCHNORR-BLS12381-v1";

/// Sign a fresh status object for `credential_id`.
///
/// # Parameters
/// - `sk`: the Authority's status-signing key (`StatusSecretKey`, independent
///   of the BBS+ credential key — see `keys.rs`).
/// - `credential_id`: which credential this status describes. Must match the
///   `Credential::id` the Prover holds.
/// - `is_revoked`: the Authority's current revocation flag for that credential.
/// - `rng`: a CSPRNG.
///
/// # Returns
/// A `StatusObject` timestamped `Utc::now()` and signed with `sk`, ready to
/// be cached by the Prover (FR-1b) and later checked by the Verifier (FR-9).
pub fn sign_status<R: RngCore + CryptoRng>(
    sk: &StatusSecretKey,
    credential_id: &str,
    is_revoked: bool,
    rng: &mut R,
) -> Result<StatusObject, ZkError> {
    sign_status_at(sk, credential_id, is_revoked, Utc::now(), rng)
}

/// Sign a status object with an explicit `issued_at` timestamp.
///
/// `sign_status` is the entry point for real Authority use (always
/// timestamps "now"). This variant exists so tests can construct a
/// status object that is already stale at signing time, without
/// mutating `issued_at` after the fact — which would invalidate the
/// signature, since `issued_at` is part of the signed message.
pub fn sign_status_at<R: RngCore + CryptoRng>(
    sk: &StatusSecretKey,
    credential_id: &str,
    is_revoked: bool,
    issued_at: chrono::DateTime<Utc>,
    rng: &mut R,
) -> Result<StatusObject, ZkError> {
    let k = Fr::rand(rng);
    let g1 = G1Affine::generator();
    let r_point = (G1Projective::from(g1) * k).into_affine();

    let pk_point = (G1Projective::from(g1) * sk.inner()).into_affine();

    let e = schnorr_challenge(&r_point, &pk_point, credential_id, is_revoked, issued_at)?;

    let s = k + e * sk.inner();

    let signature_bytes = encode_signature(&r_point, &s)?;

    Ok(StatusObject {
        credential_id: credential_id.to_string(),
        is_revoked,
        issued_at,
        signature_bytes,
    })
}

/// Serialize a Schnorr signature `(R, s)` to a flat byte vector: `[R (48) || s (32)]`.
pub(crate) fn encode_signature(r: &G1Affine, s: &Fr) -> Result<Vec<u8>, ZkError> {
    let mut buf = Vec::with_capacity(80);
    r.serialize_compressed(&mut buf).map_err(|e| {
        ZkError::CryptoError(format!("status signature R serialization failed: {e}"))
    })?;
    s.serialize_compressed(&mut buf).map_err(|e| {
        ZkError::CryptoError(format!("status signature s serialization failed: {e}"))
    })?;
    Ok(buf)
}

/// Compute the Fiat-Shamir challenge scalar for the status-object Schnorr
/// signature.
///
/// Kept private and duplicated (with an identical copy in
/// `zk-verifier/src/status_verify.rs`) rather than shared, mirroring the
/// codebase's existing convention for the BBS+ Fiat-Shamir challenge
/// (`zk-prover/src/bbs_proof.rs` / `zk-verifier/src/verify.rs`): divergence
/// between the two copies is caught immediately by the sign/verify
/// integration tests.
pub(crate) fn schnorr_challenge(
    r: &G1Affine,
    pk: &G1Affine,
    credential_id: &str,
    is_revoked: bool,
    issued_at: chrono::DateTime<Utc>,
) -> Result<Fr, ZkError> {
    let mut hasher = Sha256::new();

    hasher.update(DST_STATUS_SIG);

    hasher.update(b"R:");
    let mut r_buf = [0u8; 48];
    r.serialize_compressed(&mut r_buf[..])
        .map_err(|e| ZkError::CryptoError(format!("R serialization for challenge: {e}")))?;
    hasher.update(r_buf);

    hasher.update(b"P:");
    let mut pk_buf = [0u8; 48];
    pk.serialize_compressed(&mut pk_buf[..])
        .map_err(|e| ZkError::CryptoError(format!("P serialization for challenge: {e}")))?;
    hasher.update(pk_buf);

    // credential_id is length-prefixed so two different (credential_id,
    // is_revoked) pairs can never hash identically by shifting bytes across
    // the "C:"/"V:" boundary (e.g. a crafted credential_id ending in the
    // byte sequence used by the next field's marker).
    hasher.update(b"C:");
    hasher.update((credential_id.len() as u64).to_be_bytes());
    hasher.update(credential_id.as_bytes());

    hasher.update(b"V:");
    hasher.update([is_revoked as u8]);

    // Full sub-second precision, not just whole seconds: `StatusObject`
    // ships the complete `DateTime<Utc>` and `is_fresh_at` compares against
    // it directly, so truncating what's signed to whole seconds would let
    // the sub-second component be altered post-signature without
    // invalidating it.
    hasher.update(b"T:");
    let nanos = issued_at
        .timestamp_nanos_opt()
        .unwrap_or_else(|| issued_at.timestamp().saturating_mul(1_000_000_000));
    hasher.update(nanos.to_be_bytes());

    let hash_bytes = hasher.finalize();
    Ok(Fr::from_be_bytes_mod_order(&hash_bytes))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::status_keygen;
    use rand::thread_rng;

    #[test]
    fn sign_status_produces_expected_shape() {
        let mut rng = thread_rng();
        let (sk, _pk) = status_keygen(&mut rng);

        let status = sign_status(&sk, "CRED-001", false, &mut rng).expect("signing must succeed");

        assert_eq!(status.credential_id, "CRED-001");
        assert!(!status.is_revoked);
        assert_eq!(
            status.signature_bytes.len(),
            80,
            "R (48) + s (32) = 80 bytes"
        );
    }

    #[test]
    fn two_signatures_for_same_status_are_unlinkable() {
        // Fresh random k each time means R (and thus the whole signature) differs.
        let mut rng = thread_rng();
        let (sk, _pk) = status_keygen(&mut rng);

        let s1 = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();
        let s2 = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();

        assert_ne!(s1.signature_bytes, s2.signature_bytes);
    }

    #[test]
    fn revoked_flag_is_carried_through() {
        let mut rng = thread_rng();
        let (sk, _pk) = status_keygen(&mut rng);

        let status = sign_status(&sk, "CRED-002", true, &mut rng).unwrap();
        assert!(status.is_revoked);
    }
}
