//! # zk-core
//!
//! The shared foundation of the Zero-Knowledge Identity Verification Engine.
//!
//! This crate provides:
//! - **Data types**: `Credential`, `ProofRequest`, `ProofPacket`,
//!   `VerificationResult`, and all related structs.
//! - **Error types**: `ZkError` — a structured, information-safe error enum.
//! - **Attribute encoding**: converting raw identity data (dates, strings,
//!   integers) into BLS12-381 scalars for use in BBS+ and Bulletproofs.
//!
//! # What this crate does NOT contain
//!
//! - No BBS+ signature operations (those are in `zk-authority` and `zk-prover`)
//! - No Bulletproof operations (those are in `zk-prover` and `zk-verifier`)
//! - No network or QR transport logic (that is in `zk-transport`)
//! - No FFI bindings (those are in `zk-mobile`)
//!
//! This separation ensures that `zk-core` can be compiled and tested
//! independently, and that every other crate has a single, stable dependency
//! to import types from.
//!
//! # Dependency direction
//!
//! ```text
//!   zk-authority ─┐
//!   zk-prover    ─┼──► zk-core
//!   zk-verifier  ─┘
//! ```
//!
//! No crate other than `zk-core` is ever imported by another non-leaf crate.
//! This keeps the dependency graph a DAG (directed acyclic graph) with no cycles.

pub mod attribute;
pub mod commitment;
pub mod error;
pub mod status;
pub mod types;

// Re-export the most commonly used items at the crate root for ergonomics.
// Consumers can write `use zk_core::ZkError` instead of `use zk_core::error::ZkError`.
pub use attribute::Attribute;
pub use commitment::{BlindingFactor, Commitment, CommitmentParams};
pub use error::ZkError;
pub use status::{StatusCheckOutcome, StatusObject, DEFAULT_STATUS_MAX_AGE_SECS};
pub use types::{
    AttributeFieldMeta, Credential, CredentialSchema, PacketVerificationOutcome, Predicate,
    PredicateOp, PredicateResult, ProofPacket, ProofRequest, VerificationResult,
};
