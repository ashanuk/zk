//! Status objects — dynamic-attribute freshness and revocation data (FR-1b, FR-9).
//!
//! # What This Is
//!
//! Per SRS Section 2.3/4.10, not all Authority-signed data behaves the same
//! way. Static attributes (DOB, name, ...) are signed once and valid until
//! credential expiry. Dynamic attributes (revocation state, registration
//! status) can change at any time, so the Authority instead signs a small,
//! separate, timestamped `StatusObject` that the Prover opportunistically
//! refreshes and caches, and that the Verifier checks alongside the BBS+ proof.
//!
//! # Why a Separate Type (not a `Credential` field)?
//!
//! Revocation state changes far more often than the identity attributes it
//! describes. Bundling it into `Credential` would mean re-issuing (and
//! re-distributing) the whole credential every time status changes. A
//! separate, independently-signed object lets the Authority update status
//! cheaply — see `zk_authority::keys` for the dedicated Schnorr status key.
//!
//! # Staleness, Not Live Lookups
//!
//! `StatusObject` is a signed statement "as of `issued_at`, this credential's
//! status was X." Verifying it never contacts the Authority (NFR-4) — the
//! Verifier only checks the signature and how old the object is. See
//! `StatusCheckOutcome` for how staleness is surfaced rather than treated as
//! an outright failure.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// Default maximum age, in seconds, before a status object is considered
/// stale rather than fresh.
///
/// The SRS does not mandate a specific threshold — it only says the
/// Verifier "checks the timestamp to assess freshness" (Section 4.5). 24
/// hours is a reasonable default for an opportunistically-synced value;
/// callers that need a different policy pass their own `max_age_secs` to
/// `StatusObject::is_fresh_at` / the verifier's `check_status`.
pub const DEFAULT_STATUS_MAX_AGE_SECS: i64 = 86_400;

// ============================================================================
// StatusObject
// ============================================================================

/// A signed, timestamped statement about a credential's dynamic status
/// (e.g. revocation), issued by the Authority's status-signing key.
///
/// The signature is a Schnorr signature over
/// `(credential_id, is_revoked, issued_at)`, stored as raw bytes rather than
/// parsed curve-point fields — the same pattern used for
/// `Credential::bbs_signature_bytes`, keeping `zk-core` free of a second
/// curve-point serde helper for a value that is only ever parsed at
/// sign/verify time (in `zk-authority` / `zk-verifier`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusObject {
    /// The credential this status object describes. Must match
    /// `Credential::id` / `ProofPacket::credential_id`.
    pub credential_id: String,

    /// Whether the Authority has flagged this credential as revoked.
    pub is_revoked: bool,

    /// When the Authority signed this status object.
    pub issued_at: DateTime<Utc>,

    /// The Schnorr signature `(R || s)` over `(credential_id, is_revoked,
    /// issued_at)`, produced by `zk_authority::status::sign_status`.
    pub signature_bytes: Vec<u8>,
}

impl StatusObject {
    /// Returns true if this status object is no older than `max_age_secs`
    /// relative to `now`.
    pub fn is_fresh_at(&self, now: DateTime<Utc>, max_age_secs: i64) -> bool {
        now < self.issued_at + Duration::seconds(max_age_secs)
    }
}

// ============================================================================
// StatusCheckOutcome
// ============================================================================

/// The result of the Verifier's dynamic-status check.
///
/// Per SRS Section 4.10, staleness is *disclosed*, not treated as a
/// verification failure — only an explicitly revoked credential is rejected
/// outright (see `ZkError::CredentialRevoked`). This enum carries the
/// disclosure back to the caller.
///
/// Deliberately carries no timestamp or other raw value alongside the
/// classification — CLAUDE.md's data-minimization constraint says the
/// Verifier should learn predicate-style results, not raw attribute data,
/// and "fresh as of `checked_at`" vs. "stale as of `checked_at`" is exactly
/// that classification without the raw value attached.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum StatusCheckOutcome {
    /// No status object was available to check — the Prover never synced,
    /// or has been offline since credential issuance. Verification proceeds;
    /// the caller learns that revocation could not be ruled out.
    Unknown,

    /// A signed, non-revoked status object was present and within the
    /// freshness window.
    Fresh,

    /// A signed, non-revoked status object was present but older than the
    /// freshness window — still evidence of "not revoked as of last sync",
    /// just not necessarily current.
    Stale,
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_status(age_secs: i64, is_revoked: bool) -> StatusObject {
        StatusObject {
            credential_id: "CRED-001".into(),
            is_revoked,
            issued_at: Utc::now() - Duration::seconds(age_secs),
            signature_bytes: vec![0u8; 80],
        }
    }

    #[test]
    fn fresh_status_is_fresh() {
        let status = make_status(60, false);
        assert!(status.is_fresh_at(Utc::now(), DEFAULT_STATUS_MAX_AGE_SECS));
    }

    #[test]
    fn old_status_is_not_fresh() {
        let status = make_status(DEFAULT_STATUS_MAX_AGE_SECS + 3600, false);
        assert!(!status.is_fresh_at(Utc::now(), DEFAULT_STATUS_MAX_AGE_SECS));
    }

    #[test]
    fn status_object_cbor_roundtrip() {
        let original = make_status(120, true);
        let bytes = cbor4ii::serde::to_vec(Vec::new(), &original)
            .expect("CBOR serialization must succeed");
        let restored: StatusObject = cbor4ii::serde::from_slice(&bytes)
            .expect("CBOR deserialization must succeed");
        assert_eq!(restored, original);
    }
}
