//! # zk-authority
//!
//! Authority-side operations for the ZK Identity Verification Engine.
//!
//! ## What this crate implements
//!
//! - **FR-1 (Credential Issuance)**: BBS+ key generation and signing of identity
//!   attributes into a `Credential` struct.
//!
//! ## What this crate does NOT contain
//!
//! - The BBS+ proof-of-knowledge protocol (that is in `zk-prover`)
//! - Proof verification (that is in `zk-verifier`)
//! - Transport logic (that is in `zk-transport`)
//!
//! ## Security boundary
//!
//! The `SecretKey` type only exists in this crate. It never appears in `zk-prover`
//! or `zk-verifier`. The only artefact that crosses the boundary from Authority
//! to Prover is the `Credential` struct (which contains the serialized signature).

pub mod issuance;
pub mod keys;

pub use issuance::issue;
pub use keys::{keygen, PublicKey, SecretKey};
