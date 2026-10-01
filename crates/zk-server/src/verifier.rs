//! The Verifier role over the online channel (FR-7b): nonces (FR-3, FR-6)
//! and proof-packet verification (FR-5, FR-8, FR-9).

use std::sync::Mutex;

use chrono::Utc;
use rand::rngs::OsRng;
use serde::Serialize;

use zk_authority::IssuerPublicParams;
use zk_core::{CommitmentParams, StatusObject, ZkError, DEFAULT_STATUS_MAX_AGE_SECS};
use zk_prover::AssembledPacket;
use zk_verifier::{check_status, verify_assembled_packet, NonceStore};

/// One predicate's outcome. Echoes back only what the Verifier itself asked
/// for plus yes/no — never an attribute value (FR-8).
#[derive(Debug, Serialize)]
pub struct PredicateResultOut {
    pub field: String,
    pub op: String,
    pub threshold: u64,
    pub satisfied: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyOutcome {
    pub valid: bool,
    pub results: Vec<PredicateResultOut>,
    /// `Unknown` / `Fresh` / `Stale` (SRS 4.10).
    pub status: String,
    /// True when the status came from a live Authority lookup at verification
    /// time (FR-9) rather than the Prover's cached copy (FR-1b).
    pub live_status_checked: bool,
    pub credential_id: String,
}

pub struct Verifier {
    params: IssuerPublicParams,
    nonces: Mutex<NonceStore>,
}

impl Verifier {
    /// A Verifier needs only the Authority's public parameters.
    pub fn new(params: IssuerPublicParams) -> Self {
        Self {
            params,
            nonces: Mutex::new(NonceStore::new()),
        }
    }

    /// Issue a fresh single-use session nonce (FR-3, FR-6).
    pub fn issue_nonce(&self) -> [u8; 32] {
        self.nonces
            .lock()
            .expect("nonce store lock poisoned")
            .generate(&mut OsRng)
    }

    /// Verify a decoded packet. The nonce is burned first, before any crypto,
    /// so a failed attempt can't be retried with the same nonce (FR-6).
    ///
    /// `live_status` is consulted only after the proof itself has verified,
    /// so a caller without a valid credential can't use this endpoint to
    /// probe someone else's revocation state (same reasoning as
    /// `verify_assembled_packet`'s check order).
    pub fn verify(
        &self,
        packet: &AssembledPacket,
        live_status: impl FnOnce(&str) -> Result<Option<StatusObject>, ZkError>,
    ) -> Result<VerifyOutcome, ZkError> {
        self.nonces
            .lock()
            .expect("nonce store lock poisoned")
            .consume(&packet.nonce)?;

        let outcome = verify_assembled_packet(
            &self.params.credential_pk,
            &self.params.status_pk,
            packet,
            &CommitmentParams::default(),
            DEFAULT_STATUS_MAX_AGE_SECS,
        )?;

        // FR-9: where there is connectivity, the Verifier refreshes status
        // against the Authority. A revoked result rejects even if the
        // Prover's cached copy still says "not revoked".
        let (status, live_status_checked) = match live_status(&packet.credential_id)? {
            Some(live) => (
                check_status(
                    &self.params.status_pk,
                    &packet.credential_id,
                    Some(&live),
                    Utc::now(),
                    DEFAULT_STATUS_MAX_AGE_SECS,
                )?,
                true,
            ),
            None => (outcome.status, false),
        };

        let results: Vec<PredicateResultOut> = packet
            .predicate_proofs
            .iter()
            .zip(outcome.predicate_results.iter())
            .map(|(bundle, satisfied)| PredicateResultOut {
                field: bundle.predicate.field.clone(),
                op: format!("{:?}", bundle.predicate.op),
                threshold: bundle.predicate.threshold,
                satisfied: *satisfied,
            })
            .collect();

        Ok(VerifyOutcome {
            valid: results.iter().all(|r| r.satisfied),
            results,
            status: format!("{status:?}"),
            live_status_checked,
            credential_id: packet.credential_id.clone(),
        })
    }
}
