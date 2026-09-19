//! # zk-prover
//!
//! Prover-side operations for the ZK Identity Verification Engine.
//!
//! ## Implements
//!
//! - **FR-1b** — Local dynamic-status caching (`StatusCache`).
//! - **FR-2** — Selective disclosure: BBS+ Proof-of-Knowledge.
//! - **FR-3** — Nonce binding via Fiat-Shamir challenge.
//! - **FR-4** — Range proofs: logarithmic Bulletproof inner-product arguments.
//! - **FR-9** — Full ProofPacket assembly with value-linking proof.

pub mod bbs_proof;
pub mod device;
pub mod link;
pub mod packet;
pub mod range_proof;
pub mod status_cache;

pub use bbs_proof::{generate_bbs_proof, BbsProof};
pub use device::{DeviceProof, DeviceSecretKey};
pub use link::{generate_linking_proof, verify_linking_proof, LinkingProof};
pub use packet::{
    assemble_proof_packet, assemble_proof_packet_with_device, AssemblePacketInput, AssembledPacket,
    PredicateProofBundle,
};
pub use range_proof::{
    prove_aggregated_range, prove_range, verify_aggregated_range, verify_range_proof,
    AggregatedRangeProof, BitCommitmentProof, RangeProof,
};
pub use status_cache::StatusCache;
