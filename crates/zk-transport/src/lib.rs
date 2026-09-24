pub mod nfc;
pub mod qr;

use serde::{Deserialize, Serialize};
use zk_core::Predicate;

/// The Verifier's challenge — first message in every verification exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengePacket {
    /// Fresh random nonce (32 bytes). Must be single-use (FR-3, FR-6).
    pub nonce: [u8; 32],
    /// Predicates the Verifier requests (e.g. "age >= 18").
    pub predicates: Vec<Predicate>,
    /// Verifier identifier (display only; not cryptographically bound here).
    pub verifier_id: String,
}

impl ChallengePacket {
    pub fn to_cbor(
        &self,
    ) -> Result<Vec<u8>, cbor4ii::serde::EncodeError<std::collections::TryReserveError>> {
        cbor4ii::serde::to_vec(Vec::new(), self)
    }

    pub fn from_cbor(
        bytes: &[u8],
    ) -> Result<Self, cbor4ii::serde::DecodeError<std::convert::Infallible>> {
        cbor4ii::serde::from_slice(bytes)
    }
}
