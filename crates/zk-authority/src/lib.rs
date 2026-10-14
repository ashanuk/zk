//! # zk-authority
//!
//! Authority-side operations for the ZK Identity Verification Engine.
//!
//! ## What this crate implements
//!
//! - **FR-1 (Credential Issuance)**: BBS+ key generation and signing of identity
//!   attributes into a `Credential` struct.
//! - **FR-1b/FR-9 (Status Signing)**: Schnorr key generation and signing of
//!   status objects (revocation, dynamic attributes) via `sign_status`.
//!
//! ## Key Hierarchy
//!
//! The Authority maintains two independent keypairs:
//! - `CredentialSecretKey` / `CredentialPublicKey` — BBS+ keypair for credential issuance
//! - `StatusSecretKey` / `StatusPublicKey` — Schnorr keypair for status object signing
//!
//! Use `authority_keygen()` to generate both keypairs at once, or
//! `credential_keygen()` / `status_keygen()` individually.
//!
//! ## What this crate does NOT contain
//!
//! - The BBS+ proof-of-knowledge protocol (that is in `zk-prover`)
//! - Proof verification (that is in `zk-verifier`)
//! - Transport logic (that is in `zk-transport`)
//!
//! ## Security boundary
//!
//! The `CredentialSecretKey` and `StatusSecretKey` types only exist in this crate.
//! They never appear in `zk-prover` or `zk-verifier`. Two artefacts cross the
//! boundary from Authority to Prover: the `Credential` struct (issued once,
//! contains the serialized BBS+ signature) and, opportunistically and
//! repeatedly per FR-1b, the `StatusObject` produced by `sign_status`
//! (contains the serialized Schnorr signature). Neither ever exposes the
//! secret key material used to produce it.

pub mod issuance;
pub mod keys;
pub mod public_params;
pub mod status;

pub use issuance::{issue, issue_with_device_key, DeviceIssuanceInput};
pub use keys::{
    authority_keygen, credential_keygen, status_keygen, AuthorityKeySet, CredentialPublicKey,
    CredentialSecretKey, StatusPublicKey, StatusSecretKey,
};
pub use public_params::IssuerPublicParams;
pub use status::{sign_status, sign_status_at};
