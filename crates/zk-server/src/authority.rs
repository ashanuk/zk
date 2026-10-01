//! The Authority role: enrolment (FR-1), status sync (FR-1b), revocation (FR-9).

use std::collections::HashMap;
use std::sync::Mutex;

use ark_bls12_381::G1Affine;
use ark_serialize::CanonicalDeserialize;
use rand::rngs::OsRng;
use serde::Deserialize;

use zk_authority::{
    authority_keygen, issue_with_device_key, sign_status, AuthorityKeySet, DeviceIssuanceInput,
    IssuerPublicParams,
};
use zk_core::{Attribute, Credential, CredentialSchema, StatusObject, ZkError};

use crate::error::ApiError;

const MAX_HOLDER_ID_LEN: usize = 128;
const MAX_VALIDITY_YEARS: u32 = 50;

/// Enrolment request from the Prover app (FR-1). Sent over the
/// Prover–Authority secure channel (SRS 2.1); the Authority legitimately
/// sees these values because it is the party attesting to them.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueRequest {
    pub holder_id: String,
    pub dob: String,
    pub name: String,
    pub citizenship: String,
    pub income: u64,
    pub validity_years: u32,
    /// Compressed G1 device public key, hex-encoded (NFR-2). The private
    /// scalar never leaves the device.
    pub device_public_key: String,
}

pub struct Authority {
    keys: AuthorityKeySet,
    schema: CredentialSchema,
    /// credential id → revoked. The Authority keeps only what it needs for
    /// status signing (FR-9); attribute values are not retained after issuance.
    registry: Mutex<HashMap<String, bool>>,
}

impl Authority {
    pub fn generate(schema: CredentialSchema) -> Result<Self, ZkError> {
        let keys = authority_keygen(schema.fields.len(), &mut OsRng)?;
        Ok(Self {
            keys,
            schema,
            registry: Mutex::new(HashMap::new()),
        })
    }

    pub fn public_params(&self) -> IssuerPublicParams {
        IssuerPublicParams {
            credential_pk: self.keys.credential_pk.clone(),
            status_pk: self.keys.status_pk.clone(),
            schema: self.schema.clone(),
        }
    }

    /// Issue a device-bound credential (FR-1, NFR-2). Each holder id may be
    /// enrolled once, so a revoked credential can't be silently replaced.
    pub fn issue(&self, req: &IssueRequest) -> Result<Credential, ApiError> {
        let holder_id = req.holder_id.trim();
        if holder_id.is_empty() || holder_id.len() > MAX_HOLDER_ID_LEN {
            return Err(ApiError::bad_request(format!(
                "holderId must be 1–{MAX_HOLDER_ID_LEN} characters"
            )));
        }
        if !(1..=MAX_VALIDITY_YEARS).contains(&req.validity_years) {
            return Err(ApiError::bad_request(format!(
                "validityYears must be between 1 and {MAX_VALIDITY_YEARS}"
            )));
        }
        let device_public_key = parse_device_public_key(&req.device_public_key)?;

        let mut registry = self.registry.lock().expect("registry lock poisoned");
        if registry.contains_key(holder_id) {
            return Err(ApiError::conflict(format!(
                "a credential for holder '{holder_id}' has already been issued"
            )));
        }

        let credential = issue_with_device_key(
            DeviceIssuanceInput {
                sk: &self.keys.credential_sk,
                pk: &self.keys.credential_pk,
                schema: &self.schema,
                attributes: vec![
                    Attribute::Date(req.dob.clone()),
                    Attribute::Text(req.name.clone()),
                    Attribute::Text(req.citizenship.clone()),
                    Attribute::Integer(req.income),
                ],
                device_public_key: &device_public_key,
                holder_id,
                validity_years: req.validity_years,
            },
            &mut OsRng,
        )?;

        registry.insert(credential.id.clone(), false);
        Ok(credential)
    }

    /// Sign a fresh status object for a credential this Authority issued
    /// (FR-1b, FR-9). `None` if the id is unknown.
    pub fn current_status(&self, credential_id: &str) -> Result<Option<StatusObject>, ZkError> {
        let is_revoked = {
            let registry = self.registry.lock().expect("registry lock poisoned");
            match registry.get(credential_id) {
                Some(revoked) => *revoked,
                None => return Ok(None),
            }
        };
        sign_status(&self.keys.status_sk, credential_id, is_revoked, &mut OsRng).map(Some)
    }

    /// Mark a credential revoked (FR-9 hotline / lost-phone). Returns false
    /// if the id is unknown.
    pub fn revoke(&self, credential_id: &str) -> bool {
        let mut registry = self.registry.lock().expect("registry lock poisoned");
        match registry.get_mut(credential_id) {
            Some(revoked) => {
                *revoked = true;
                true
            }
            None => false,
        }
    }
}

fn parse_device_public_key(hex_str: &str) -> Result<G1Affine, ApiError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| ApiError::bad_request("devicePublicKey must be hex"))?;
    // Compressed deserialization validates the point is on-curve and in the
    // prime-order subgroup.
    G1Affine::deserialize_compressed(bytes.as_slice())
        .map_err(|_| ApiError::bad_request("devicePublicKey is not a valid G1 point"))
}
