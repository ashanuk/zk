//! Status object verification — the Verifier's checks for FR-9.
//!
//! Two responsibilities, kept separate:
//!
//! - `verify_status_signature`: pure cryptographic check that a
//!   `StatusObject` was actually signed by the Authority's status key.
//!   Failure is opaque (`ZkError::VerificationFailed`), matching the
//!   convention for every other signature check in this crate.
//! - `check_status`: the policy layer on top — decides what a (possibly
//!   absent) status object means for this verification, per SRS Section
//!   4.10's "cache + opportunistic refresh + explicit staleness
//!   disclosure" philosophy. A confirmed revocation is the one case that
//!   still hard-fails (`ZkError::CredentialRevoked`); staleness or absence
//!   is surfaced via `StatusCheckOutcome` instead of rejecting the proof.

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::AffineRepr;
use ark_serialize::CanonicalDeserialize;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use zk_authority::keys::StatusPublicKey;
use zk_core::{StatusCheckOutcome, StatusObject, ZkError};

/// Domain separator for the status-object Schnorr challenge hash.
///
/// Must match `zk_authority::status::DST_STATUS_SIG` exactly — see that
/// module's docs for why this constant is duplicated rather than shared.
const DST_STATUS_SIG: &[u8] = b"ZK-IDENTITY-STATUS-SCHNORR-BLS12381-v1";

/// Verify the Authority's Schnorr signature over a `StatusObject`.
///
/// Recomputes the Fiat-Shamir challenge and checks `s·G == R + e·pk`.
/// Any structural or cryptographic failure collapses to the single opaque
/// `ZkError::VerificationFailed`, per FR-8's "no information leakage"
/// principle (see `zk_core::error` module docs).
pub fn verify_status_signature(pk: &StatusPublicKey, status: &StatusObject) -> Result<(), ZkError> {
    if status.signature_bytes.len() != 80 {
        return Err(ZkError::VerificationFailed);
    }

    let r = G1Affine::deserialize_compressed(&status.signature_bytes[0..48])
        .map_err(|_| ZkError::VerificationFailed)?;
    let s = Fr::deserialize_compressed(&status.signature_bytes[48..80])
        .map_err(|_| ZkError::VerificationFailed)?;

    let e = schnorr_challenge(
        &r,
        &pk.pk,
        &status.credential_id,
        status.is_revoked,
        status.issued_at,
    )
    .map_err(|_| ZkError::VerificationFailed)?;

    let lhs = G1Projective::from(G1Affine::generator()) * s;
    let rhs = G1Projective::from(r) + G1Projective::from(pk.pk) * e;

    // Compare in projective form (cross-multiplication, no field inversion)
    // rather than converting both sides to affine first — cheaper and gives
    // the same answer.
    if lhs == rhs {
        Ok(())
    } else {
        Err(ZkError::VerificationFailed)
    }
}

/// Decide what a (possibly absent) status object means for this
/// verification.
///
/// # Parameters
/// - `pk`: the Authority's status-signing public key.
/// - `credential_id`: the credential being verified (from the proof packet).
/// - `status`: the status object echoed back in the proof packet, if any.
/// - `now`: the current time.
/// - `max_age_secs`: how old a status object may be before it's "stale"
///   rather than "fresh" (see `zk_core::status::DEFAULT_STATUS_MAX_AGE_SECS`).
///
/// # Errors
/// - `VerificationFailed` — a status object was present but its
///   `credential_id` didn't match, or its signature didn't verify.
/// - `CredentialRevoked` — a validly-signed status object says this
///   credential is revoked (regardless of freshness — a stale revocation is
///   still evidence of revocation).
pub fn check_status(
    pk: &StatusPublicKey,
    credential_id: &str,
    status: Option<&StatusObject>,
    now: DateTime<Utc>,
    max_age_secs: i64,
) -> Result<StatusCheckOutcome, ZkError> {
    let Some(status) = status else {
        return Ok(StatusCheckOutcome::Unknown);
    };

    if status.credential_id != credential_id {
        return Err(ZkError::VerificationFailed);
    }

    verify_status_signature(pk, status)?;

    if status.is_revoked {
        return Err(ZkError::CredentialRevoked);
    }

    if status.is_fresh_at(now, max_age_secs) {
        Ok(StatusCheckOutcome::Fresh)
    } else {
        Ok(StatusCheckOutcome::Stale)
    }
}

/// Compute the Fiat-Shamir challenge scalar for the status-object Schnorr
/// signature. Must stay byte-for-byte identical to
/// `zk_authority::status::schnorr_challenge` — divergence would make every
/// status signature fail to verify, which is caught immediately by the
/// sign/verify integration tests.
fn schnorr_challenge(
    r: &G1Affine,
    pk: &G1Affine,
    credential_id: &str,
    is_revoked: bool,
    issued_at: DateTime<Utc>,
) -> Result<Fr, ZkError> {
    use ark_ff::PrimeField;
    use ark_serialize::CanonicalSerialize;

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

    hasher.update(b"C:");
    hasher.update((credential_id.len() as u64).to_be_bytes());
    hasher.update(credential_id.as_bytes());

    hasher.update(b"V:");
    hasher.update([is_revoked as u8]);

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
    use rand::thread_rng;
    use zk_authority::keys::status_keygen;
    use zk_authority::status::sign_status;

    #[test]
    fn valid_signature_verifies() {
        let mut rng = thread_rng();
        let (sk, pk) = status_keygen(&mut rng);
        let status = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();

        assert!(verify_status_signature(&pk, &status).is_ok());
    }

    #[test]
    fn tampered_revocation_flag_fails_verification() {
        let mut rng = thread_rng();
        let (sk, pk) = status_keygen(&mut rng);
        let mut status = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();

        status.is_revoked = true; // flip after signing

        assert!(matches!(
            verify_status_signature(&pk, &status),
            Err(ZkError::VerificationFailed)
        ));
    }

    #[test]
    fn wrong_key_fails_verification() {
        let mut rng = thread_rng();
        let (sk, _pk) = status_keygen(&mut rng);
        let (_other_sk, other_pk) = status_keygen(&mut rng);
        let status = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();

        assert!(matches!(
            verify_status_signature(&other_pk, &status),
            Err(ZkError::VerificationFailed)
        ));
    }

    #[test]
    fn check_status_unknown_when_absent() {
        let mut rng = thread_rng();
        let (_sk, pk) = status_keygen(&mut rng);

        let outcome = check_status(&pk, "CRED-001", None, Utc::now(), 86_400).unwrap();
        assert_eq!(outcome, StatusCheckOutcome::Unknown);
    }

    #[test]
    fn check_status_fresh_when_recent_and_not_revoked() {
        let mut rng = thread_rng();
        let (sk, pk) = status_keygen(&mut rng);
        let status = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();

        let outcome = check_status(&pk, "CRED-001", Some(&status), Utc::now(), 86_400).unwrap();
        assert_eq!(outcome, StatusCheckOutcome::Fresh);
    }

    #[test]
    fn check_status_stale_when_older_than_max_age() {
        let mut rng = thread_rng();
        let (sk, pk) = status_keygen(&mut rng);
        let status = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();

        // Ask as if evaluated 10 seconds from now with a 1-second max age.
        let later = Utc::now() + chrono::Duration::seconds(10);
        let outcome = check_status(&pk, "CRED-001", Some(&status), later, 1).unwrap();
        assert_eq!(outcome, StatusCheckOutcome::Stale);
    }

    #[test]
    fn check_status_rejects_revoked_credential() {
        let mut rng = thread_rng();
        let (sk, pk) = status_keygen(&mut rng);
        let status = sign_status(&sk, "CRED-001", true, &mut rng).unwrap();

        let result = check_status(&pk, "CRED-001", Some(&status), Utc::now(), 86_400);
        assert!(matches!(result, Err(ZkError::CredentialRevoked)));
    }

    #[test]
    fn check_status_rejects_stale_revoked_credential() {
        // A stale revocation is still evidence of revocation — must not be
        // silently downgraded to "Stale" just because it's old.
        let mut rng = thread_rng();
        let (sk, pk) = status_keygen(&mut rng);
        let status = sign_status(&sk, "CRED-001", true, &mut rng).unwrap();

        let later = Utc::now() + chrono::Duration::seconds(10);
        let result = check_status(&pk, "CRED-001", Some(&status), later, 1);
        assert!(matches!(result, Err(ZkError::CredentialRevoked)));
    }

    #[test]
    fn check_status_rejects_credential_id_mismatch() {
        let mut rng = thread_rng();
        let (sk, pk) = status_keygen(&mut rng);
        let status = sign_status(&sk, "CRED-001", false, &mut rng).unwrap();

        let result = check_status(&pk, "CRED-999", Some(&status), Utc::now(), 86_400);
        assert!(matches!(result, Err(ZkError::VerificationFailed)));
    }
}
