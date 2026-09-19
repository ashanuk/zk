//! Credential and proof data structures.
//!
//! This module defines the data that flows between the three parties:
//!
//! ```text
//! Authority ──issues──► Credential ──stored on──► Prover Device
//!
//! Verifier ──sends──► ProofRequest ──to──► Prover
//!
//! Prover ──generates──► ProofPacket ──sends to──► Verifier
//!
//! Verifier ──checks──► ProofPacket ──returns──► PredicateResult
//! ```
//!
//! # Serialization
//!
//! All structs derive `serde::Serialize` / `Deserialize`. We use CBOR
//! (via `cbor4ii`) rather than JSON for the `ProofPacket` because CBOR is
//! binary and produces substantially smaller payloads. This matters for
//! QR code transport (FR-7a), where we have a hard byte-count ceiling.
//!
//! # Memory Safety
//!
//! `Credential` derives `Zeroize` because it contains raw attribute scalars
//! (including the numeric encoding of the date of birth). When the prover
//! finishes generating a proof, it should drop the credential struct and
//! let `ZeroizeOnDrop` clear the memory automatically.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::attribute::Attribute;
use crate::status::StatusObject;

// ============================================================================
// Credential Schema
// ============================================================================

/// The schema that defines what attributes a credential contains and in what
/// order. The order matters — BBS+ signs attributes positionally, so index 0
/// in the schema always corresponds to index 0 in the attribute array.
///
/// This schema is agreed between the Authority and the Prover/Verifier apps
/// at design time. All parties must use the same schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSchema {
    /// Human-readable name for each attribute slot, in order.
    /// Example: ["dob", "nic", "name", "citizenship", "expiry"]
    pub fields: Vec<AttributeFieldMeta>,
}

/// Metadata for a single attribute field in the schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributeFieldMeta {
    /// The canonical name for this field (e.g. "dob", "nic").
    pub name: String,

    /// Whether this attribute can be used in a range proof.
    ///
    /// Only `Attribute::Date` and `Attribute::Integer` variants support range
    /// proofs. Setting this to `true` for a `Text` attribute is a schema error
    /// and will be caught at proof generation time.
    pub range_provable: bool,
}

// ============================================================================
// Credential (Prover's device — sensitive, zeroized on drop)
// ============================================================================

/// A signed credential issued by the Authority to a Prover.
///
/// This is the most sensitive data structure in the system. It contains:
/// - The raw attribute values (the Prover's actual identity data).
/// - The BBS+ signature over those attributes.
///
/// It MUST be stored in hardware-backed secure storage (NFR-2) and MUST
/// be zeroized from RAM immediately after use.
///
/// The `#[zeroize(drop)]` annotation ensures that all fields are overwritten
/// with zeros the moment a `Credential` is dropped, preventing secret data
/// from lingering in memory pages.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Credential {
    /// Unique identifier for this credential (e.g., NIC number or a UUID).
    /// Used for revocation lookups in the status object.
    pub id: String,

    /// The schema version this credential was issued against.
    /// If the schema changes (e.g. a new field is added), old credentials
    /// can be detected and flagged for re-issuance.
    pub schema_version: u32,

    /// The ordered list of attribute values, matching the schema field order.
    /// Index i in this list corresponds to index i in `CredentialSchema.fields`.
    pub attributes: Vec<Attribute>,

    /// The Authority's BBS+ signature over the attributes, serialized as raw bytes.
    ///
    /// We store it as raw bytes (not a parsed curve point) because:
    /// 1. It avoids importing BBS+ types into the data model layer.
    /// 2. Serialization is straightforward.
    /// 3. It is parsed into an arkworks type only at proof generation time,
    ///    and zeroized immediately afterward.
    pub bbs_signature_bytes: Vec<u8>,

    /// The UTC timestamp when the Authority issued this credential.
    ///
    /// `#[zeroize(skip)]`: `DateTime<Utc>` does not implement `Zeroize` and
    /// does not need to — this is metadata, not a secret. The Authority also
    /// knows this value; it appears on the issued credential.
    #[zeroize(skip)]
    pub issued_at: DateTime<Utc>,

    /// The UTC timestamp after which this credential is no longer valid.
    /// The Verifier checks this field on every verification (FR-5).
    ///
    /// `#[zeroize(skip)]`: not a secret — deliberately included in the
    /// `ProofPacket` so the Verifier can check expiry without contacting
    /// the Authority (NFR-4).
    #[zeroize(skip)]
    pub expires_at: DateTime<Utc>,
}

impl Credential {
    /// Returns true if the credential has not yet expired.
    pub fn is_valid_at(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at
    }
}

// ============================================================================
// Predicate (what the Verifier asks the Prover to prove)
// ============================================================================

/// A single predicate that the Verifier requests the Prover to prove.
///
/// Supports both range predicates (numeric threshold checks) and text
/// equality predicates (hash-based comparison).
///
/// # Range predicates (AgeAtLeast, IntegerAtLeast)
///
/// The Verifier specifies the field by name (looked up against the schema),
/// the comparison operator, and the threshold value.
///
/// Example: `{ field: "dob", op: AgeAtLeast, threshold: 18 }`
/// This instructs the Prover to prove "age derived from DOB ≥ 18".
///
/// # Text equality predicates (TextEquals)
///
/// The Verifier specifies the field and the expected text value. The Prover
/// reveals the hashed scalar of that single attribute via BBS+ selective
/// disclosure. The Verifier independently hashes the expected text and
/// compares. No range proof or linking proof is needed.
///
/// Example: `{ field: "citizenship", op: TextEquals, expected_text: Some("LK") }`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Predicate {
    /// The name of the credential field to prove the predicate over.
    /// Must match a field name in `CredentialSchema`.
    pub field: String,

    /// The predicate operation.
    pub op: PredicateOp,

    /// The threshold value for range predicates.
    ///
    /// For `AgeAtLeast`: age in years (e.g. 18).
    /// For `IntegerAtLeast`: a raw integer threshold (e.g. 50000 for income).
    /// For `TextEquals`: ignored (use `expected_text` instead).
    pub threshold: u64,

    /// The expected text value for `TextEquals` predicates.
    ///
    /// The Prover hashes this to a scalar (`SHA-256 → Fr mod q`) and compares
    /// it against the credential's attribute scalar. If they match, the Prover
    /// reveals that scalar via BBS+ selective disclosure.
    ///
    /// Must be `Some(...)` when `op == TextEquals`; ignored for range predicates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_text: Option<String>,
}

/// The set of supported predicate operations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PredicateOp {
    /// Proves: age_in_years(DOB attribute) ≥ threshold.
    ///
    /// The prover computes `age - threshold`, generates a Bulletproof that
    /// the result is non-negative, and submits it. The raw age is never
    /// revealed.
    AgeAtLeast,

    /// Proves: integer_attribute ≥ threshold.
    ///
    /// Used for income checks, score thresholds, etc.
    IntegerAtLeast,

    /// Proves: text_attribute == expected_text (by hash comparison).
    ///
    /// Both text values are hashed to BLS12-381 scalars via SHA-256 → Fr.
    /// The Prover selectively discloses the hashed scalar for this one
    /// attribute. The Verifier hashes the expected text independently and
    /// compares. The zero-knowledge property comes from BBS+ hiding all
    /// *other* attributes.
    TextEquals,
}

// ============================================================================
// ProofRequest (Verifier → Prover)
// ============================================================================

/// A request from the Verifier to the Prover, initiating a verification session.
///
/// The Verifier generates this and sends it to the Prover (via QR or online).
/// It contains:
/// - The list of predicates to prove.
/// - A fresh nonce that binds the resulting proof to this exact session.
///
/// The Prover must NOT reuse a received `ProofRequest` — each verification
/// session requires a fresh request with a fresh nonce from the Verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofRequest {
    /// The Verifier's identifier (e.g. "SupermarketChain/SelfCheckout/0042").
    /// Informational — used for audit logging on the Prover side.
    pub verifier_id: String,

    /// The predicates the Prover must prove. All must be satisfied for the
    /// overall verification to succeed.
    pub predicates: Vec<Predicate>,

    /// A fresh, cryptographically random 32-byte nonce generated by the Verifier.
    ///
    /// This is the replay prevention mechanism (FR-3, FR-6). The nonce is
    /// incorporated into the BBS+ proof via the Schnorr challenge hash. A proof
    /// generated for nonce N cannot be replayed in a session with nonce M.
    pub nonce: [u8; 32],

    /// UTC timestamp when this request was generated.
    /// Used by the Prover to detect stale requests (optional, advisory).
    pub generated_at: DateTime<Utc>,
}

// ============================================================================
// ProofPacket (Prover → Verifier)
// ============================================================================

/// The proof packet assembled by the Prover and sent to the Verifier.
///
/// This is the ONLY thing the Verifier ever receives from the Prover.
/// It contains zero raw attribute values. The Verifier's `verify()` function
/// returns only a `PredicateResult` (true/false per predicate).
///
/// # What's inside
///
/// - `bbs_proof_bytes`: the BBS+ selective disclosure proof. Proves the Prover
///   holds a valid Authority-signed credential without revealing any attributes.
///
/// - `range_proof_bytes`: the Bulletproof range proof(s). Proves the numeric
///   predicate(s) hold over the committed attribute values.
///
/// - `commitments_bytes`: the Pedersen commitment(s) C = v·G + r·H, one per
///   range-proved attribute. These link the BBS+ proof to the Bulletproof —
///   the Verifier checks that the commitment used in the Bulletproof is the
///   same one referenced in the BBS+ proof (the cross-protocol binding check).
///
/// - `nonce`: echoed back so the Verifier can confirm this proof was generated
///   for the correct session.
///
/// - `credential_id`: echoed back so the Verifier can check the status object
///   (dynamic attribute / revocation) if it has connectivity.
///
/// - `expires_at`: the credential expiry, so the Verifier can check freshness
///   without needing to contact the Authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofPacket {
    /// BBS+ selective disclosure proof bytes (serialized arkworks type).
    pub bbs_proof_bytes: Vec<u8>,

    /// Bulletproof range proof bytes (one aggregated proof for all predicates).
    pub range_proof_bytes: Vec<u8>,

    /// Pedersen commitments, one per predicate, in the same order as the
    /// predicates in the original `ProofRequest`.
    pub commitments_bytes: Vec<Vec<u8>>,

    /// The predicates that were proved, echoed back from the `ProofRequest`.
    /// The Verifier checks these match what it asked for.
    pub predicates: Vec<Predicate>,

    /// The Verifier's nonce, echoed back from the `ProofRequest`.
    pub nonce: [u8; 32],

    /// The credential ID, used for optional status/revocation lookup.
    pub credential_id: String,

    /// The credential's expiry timestamp, included so the Verifier can check
    /// freshness locally without contacting the Authority (NFR-4).
    pub expires_at: DateTime<Utc>,

    /// The Prover's most recently cached dynamic-status object for this
    /// credential (FR-1b), if any. `None` means the Prover has never synced
    /// status (e.g. pure offline use per FR-7a) — the Verifier surfaces this
    /// as `StatusCheckOutcome::Unknown` rather than rejecting the proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusObject>,
}

// ============================================================================
// Verification Result
// ============================================================================

/// The result of verifying a `ProofPacket`.
///
/// This is the ONLY information the Verifier ever learns about the Prover.
/// Per FR-8, the Verifier must never receive raw attribute values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    /// The overall outcome: true only if ALL predicate checks passed.
    pub valid: bool,

    /// Per-predicate results, in the same order as `ProofPacket.predicates`.
    pub predicate_results: Vec<PredicateResult>,
}

/// The result of verifying a single predicate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredicateResult {
    /// The predicate that was checked.
    pub predicate: Predicate,

    /// Whether this predicate was satisfied.
    pub satisfied: bool,
}

/// The result of `zk_verifier::verify_assembled_packet` — per-predicate
/// results plus the dynamic-status disclosure (FR-9, SRS Section 4.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketVerificationOutcome {
    /// One `true` per predicate, in the same order as the packet's predicates.
    pub predicate_results: Vec<bool>,

    /// Whether the credential's dynamic status was known, fresh, or stale at
    /// verification time. An explicitly revoked credential never reaches
    /// this struct — it short-circuits to `Err(ZkError::CredentialRevoked)`.
    pub status: crate::status::StatusCheckOutcome,
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribute::Attribute;
    use chrono::Duration;

    fn make_credential(valid_for_secs: i64) -> Credential {
        let now = Utc::now();
        Credential {
            id: "TEST-001".into(),
            schema_version: 1,
            attributes: vec![Attribute::Text("Alice".into())],
            bbs_signature_bytes: vec![0u8; 112],
            issued_at: now,
            expires_at: now + Duration::seconds(valid_for_secs),
        }
    }

    #[test]
    fn valid_credential_is_accepted() {
        // A credential that expires far in the future must be accepted.
        let cred = make_credential(3600); // 1 hour validity
        assert!(
            cred.is_valid_at(Utc::now()),
            "fresh credential must be valid"
        );
    }

    #[test]
    fn expired_credential_is_rejected() {
        // A credential whose validity window is in the past must be rejected.
        let cred = make_credential(-1); // Already expired 1 second ago
        assert!(
            !cred.is_valid_at(Utc::now()),
            "expired credential must be rejected"
        );
    }

    fn make_proof_packet() -> ProofPacket {
        ProofPacket {
            bbs_proof_bytes: vec![1, 2, 3, 4],
            range_proof_bytes: vec![5, 6, 7, 8],
            commitments_bytes: vec![vec![9, 10]],
            predicates: vec![Predicate {
                field: "dob".into(),
                op: PredicateOp::AgeAtLeast,
                threshold: 18,
                expected_text: None,
            }],
            nonce: [0xABu8; 32],
            credential_id: "CRED-001".into(),
            expires_at: Utc::now() + Duration::hours(1),
            status: None,
        }
    }

    #[test]
    fn proof_packet_cbor_roundtrip() {
        // Serialize a ProofPacket to CBOR and back. This guards the QR transport
        // encoding (FR-7a) — if the CBOR schema changes, this test will catch it.
        let original = make_proof_packet();
        let bytes =
            cbor4ii::serde::to_vec(Vec::new(), &original).expect("CBOR serialization must succeed");
        assert!(!bytes.is_empty(), "CBOR output must not be empty");
        let restored: ProofPacket =
            cbor4ii::serde::from_slice(&bytes).expect("CBOR deserialization must succeed");
        assert_eq!(
            restored.nonce, original.nonce,
            "nonce must survive round-trip"
        );
        assert_eq!(restored.credential_id, original.credential_id);
        assert_eq!(restored.bbs_proof_bytes, original.bbs_proof_bytes);
        assert_eq!(restored.range_proof_bytes, original.range_proof_bytes);
    }

    #[test]
    fn proof_request_cbor_roundtrip() {
        let original = ProofRequest {
            verifier_id: "VendingMachine/001".into(),
            predicates: vec![Predicate {
                field: "dob".into(),
                op: PredicateOp::AgeAtLeast,
                threshold: 18,
                expected_text: None,
            }],
            nonce: [0xCDu8; 32],
            generated_at: Utc::now(),
        };
        let bytes =
            cbor4ii::serde::to_vec(Vec::new(), &original).expect("CBOR serialization must succeed");
        let restored: ProofRequest =
            cbor4ii::serde::from_slice(&bytes).expect("CBOR deserialization must succeed");
        assert_eq!(restored.verifier_id, original.verifier_id);
        assert_eq!(restored.nonce, original.nonce);
        assert_eq!(restored.predicates[0].threshold, 18);
    }
}
