//! Error types for the ZK Identity Verification Engine.
//!
//! # Design Principles
//!
//! 1. **No information leakage in error messages.**
//!    The `VerificationFailed` variant intentionally contains NO details about
//!    *why* verification failed. An attacker who can observe error messages
//!    could use them as an oracle — e.g. "nonce mismatch" vs "bad signature"
//!    tells them which part of the proof to manipulate. From the outside, all
//!    verification failures look identical.
//!
//! 2. **Structured variants for internal logic.**
//!    Inside the library, we use specific variants so that our own code can
//!    handle different failure modes correctly (e.g. expired credential needs
//!    re-issuance; invalid nonce needs a new session). These variants are
//!    internal; callers should pattern-match only on what they need.
//!
//! 3. **`thiserror` for libraries, not `anyhow`.**
//!    `thiserror` generates `std::error::Error` impls from the enum variants
//!    without boxing. This keeps error types concrete, inspectable, and zero-
//!    allocation — important on constrained mobile hardware.

use thiserror::Error;

/// The unified error type for all ZK engine operations.
#[derive(Error, Debug)]
pub enum ZkError {
    // -----------------------------------------------------------------
    // Verification errors — all surface identically to external callers
    // -----------------------------------------------------------------
    /// Proof verification failed.
    ///
    /// Intentionally opaque. Do NOT add detail variants here.
    /// See module-level docs for rationale.
    #[error("Proof verification failed")]
    VerificationFailed,

    // -----------------------------------------------------------------
    // Credential lifecycle errors
    // -----------------------------------------------------------------
    /// The credential's expiry date has passed.
    /// The Prover must re-enrol to get a fresh credential from the Authority.
    #[error("Credential has expired")]
    CredentialExpired,

    /// The credential's schema does not match the expected attribute count.
    /// Indicates a version mismatch between the Prover and the Authority.
    #[error("Credential schema mismatch: expected {expected} attributes, got {got}")]
    SchemaMismatch { expected: usize, got: usize },

    /// The Authority's status object for this credential says it has been
    /// revoked (FR-9). Unlike `VerificationFailed`, this is not an opaque
    /// cryptographic failure — the revoked/not-revoked state is the intended
    /// predicate-style result, not an oracle leak, and the credential holder
    /// already knows their own credential was revoked.
    #[error("Credential has been revoked")]
    CredentialRevoked,

    // -----------------------------------------------------------------
    // Nonce errors
    // -----------------------------------------------------------------
    /// The nonce embedded in the proof is unknown, expired, or already used.
    ///
    /// This is the replay prevention error (FR-6). A fresh session must be
    /// started with a new nonce from the Verifier.
    ///
    /// The `reason` field is for internal logging only — never surface it
    /// to the Prover or include it in a user-facing message.
    #[error("Nonce rejected")]
    InvalidNonce { reason: &'static str },

    // -----------------------------------------------------------------
    // Attribute / encoding errors
    // -----------------------------------------------------------------
    /// An attribute value could not be encoded into a BLS12-381 scalar.
    /// This should not occur with well-formed credential data.
    #[error("Attribute encoding failed for field '{field}': {reason}")]
    EncodingError { field: &'static str, reason: String },

    /// A predicate references an attribute index that does not exist in
    /// the credential.
    #[error("Attribute index {index} out of range (credential has {count} attributes)")]
    AttributeIndexOutOfRange { index: usize, count: usize },

    /// A numeric attribute could not satisfy the predicate because the
    /// value is below the required threshold.
    ///
    /// NOTE: This error is raised BEFORE proof generation — it does not
    /// leak information to the Verifier. The Verifier only ever sees
    /// `VerificationFailed`.
    #[error("Predicate cannot be satisfied: value is below threshold")]
    PredicateUnsatisfiable,

    // -----------------------------------------------------------------
    // Input validation errors
    // -----------------------------------------------------------------
    /// A caller passed an invalid or contradictory input to a public API.
    ///
    /// Examples: empty predicate field name, zero threshold for a numeric
    /// predicate, unknown field name that doesn't appear in the schema,
    /// empty `expected_text` for a `TextEquals` predicate.
    ///
    /// The `reason` field is for internal logging and developer feedback only.
    /// It is safe to surface to the Prover — these are caller errors, not
    /// cryptographic failures.
    #[error("invalid input: {reason}")]
    InvalidInput { reason: &'static str },

    // -----------------------------------------------------------------
    // Serialization errors
    // -----------------------------------------------------------------
    /// CBOR serialization or deserialization of a proof packet failed.
    #[error("Serialization error: {0}")]
    SerializationError(String),

    // -----------------------------------------------------------------
    // Cryptographic primitive errors
    // -----------------------------------------------------------------
    /// An arkworks cryptographic operation returned an unexpected error.
    /// This wraps low-level errors that are not expected under normal
    /// operation and indicate either a bug or data corruption.
    #[error("Cryptographic primitive error: {0}")]
    CryptoError(String),
}
