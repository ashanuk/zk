use crate::ChallengePacket;
use thiserror::Error;

const NFC_TYPE4_MAX_BYTES: usize = 32_767;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NfcError {
    #[error("NFC channel is empty — no message waiting")]
    Empty,
    #[error("NFC payload cannot be empty")]
    EmptyPayload,
    #[error("Payload exceeds NFC Type 4 NDEF limit of {NFC_TYPE4_MAX_BYTES} bytes: got {size}")]
    PayloadTooLarge { size: usize },
    #[error("CBOR serialization error: {0}")]
    Cbor(String),
    #[error("Wrong record type: expected {expected:?}, got {actual:?}")]
    WrongType {
        expected: NdefRecordType,
        actual: NdefRecordType,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NdefRecordType {
    Challenge,
    Proof,
}

#[derive(Debug, Clone)]
pub struct NdefRecord {
    pub record_type: NdefRecordType,
    pub payload: Vec<u8>,
}

pub struct NfcTransport;

impl NfcTransport {
    pub fn encode_challenge(p: &ChallengePacket) -> Result<NdefRecord, NfcError> {
        let payload =
            cbor4ii::serde::to_vec(Vec::new(), p).map_err(|e| NfcError::Cbor(e.to_string()))?;
        if payload.len() > NFC_TYPE4_MAX_BYTES {
            return Err(NfcError::PayloadTooLarge {
                size: payload.len(),
            });
        }
        Ok(NdefRecord {
            record_type: NdefRecordType::Challenge,
            payload,
        })
    }

    pub fn decode_challenge(record: &NdefRecord) -> Result<ChallengePacket, NfcError> {
        if record.record_type != NdefRecordType::Challenge {
            return Err(NfcError::WrongType {
                expected: NdefRecordType::Challenge,
                actual: record.record_type.clone(),
            });
        }
        cbor4ii::serde::from_slice(&record.payload).map_err(|e| NfcError::Cbor(e.to_string()))
    }

    pub fn encode_proof_bytes(proof_bytes: &[u8]) -> Result<NdefRecord, NfcError> {
        if proof_bytes.is_empty() {
            return Err(NfcError::EmptyPayload);
        }
        if proof_bytes.len() > NFC_TYPE4_MAX_BYTES {
            return Err(NfcError::PayloadTooLarge {
                size: proof_bytes.len(),
            });
        }
        Ok(NdefRecord {
            record_type: NdefRecordType::Proof,
            payload: proof_bytes.to_vec(),
        })
    }

    pub fn decode_proof_bytes(record: &NdefRecord) -> Result<&[u8], NfcError> {
        if record.record_type != NdefRecordType::Proof {
            return Err(NfcError::WrongType {
                expected: NdefRecordType::Proof,
                actual: record.record_type.clone(),
            });
        }
        if record.payload.is_empty() {
            return Err(NfcError::EmptyPayload);
        }
        Ok(&record.payload)
    }
}

#[derive(Default)]
pub struct InMemoryNfcChannel {
    verifier_to_prover: Option<NdefRecord>,
    prover_to_verifier: Option<NdefRecord>,
}

impl InMemoryNfcChannel {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn has_verifier_message(&self) -> bool {
        self.verifier_to_prover.is_some()
    }
    pub fn has_prover_message(&self) -> bool {
        self.prover_to_verifier.is_some()
    }
    pub fn verifier_sends(&mut self, record: NdefRecord) {
        self.verifier_to_prover = Some(record);
    }
    pub fn prover_receives(&mut self) -> Result<NdefRecord, NfcError> {
        self.verifier_to_prover.take().ok_or(NfcError::Empty)
    }
    pub fn prover_sends(&mut self, record: NdefRecord) {
        self.prover_to_verifier = Some(record);
    }
    pub fn verifier_receives(&mut self) -> Result<NdefRecord, NfcError> {
        self.prover_to_verifier.take().ok_or(NfcError::Empty)
    }
}
