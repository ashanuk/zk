//! # zk-verifier
//!
//! Verifier-side operations for the ZK Identity Verification Engine.
//!
//! ## What this crate implements
//!
//! - **FR-5** — Proof verification: BBS+ PoK, range proof, linking proof.
//! - **FR-6** — Nonce lifecycle: single-use nonces with TTL.
//! - **FR-8** — Result-only output: opaque `VerificationFailed` errors.
//! - **FR-9** — Dynamic status/revocation check (`check_status`).

pub mod nonce;
pub mod packet_verify;
pub mod status_verify;
pub mod verify;

pub use nonce::NonceStore;
pub use packet_verify::{verify_assembled_packet, verify_packet_consuming_nonce};
pub use status_verify::{check_status, verify_status_signature};
pub use verify::{
    verify_aggregated_range, verify_bbs_proof, verify_bbs_proof_with_device_commitment,
    verify_range_proof,
};
