//! # zk-wasm
//!
//! WebAssembly bindings for the on-device side of the demo frontend: the
//! Prover (FR-2, FR-3, FR-4, NFR-2) and an offline Verifier (FR-5, FR-7a).
//! This crate is a thin glue layer — it contains no cryptographic logic of
//! its own, only orchestration calls into `zk-prover` and `zk-verifier`.
//!
//! ## Where the other parties live
//!
//! The Authority (FR-1, FR-1b, FR-9) and the online Verifier (FR-7b) run in
//! `zk-server`. This crate only ever sees the Authority's *public*
//! parameters (`WasmIssuerParams`), plus the credential and status objects
//! the Authority hands the holder; it never holds a signing key.
//!
//! Wire encodings match `zk-server`: public params as JSON, credentials,
//! status objects and proof packets as base64 CBOR.

use rand::rngs::OsRng;
use wasm_bindgen::prelude::*;

use ark_serialize::CanonicalSerialize;
use zk_authority::IssuerPublicParams;
use zk_core::{Credential, Predicate, StatusObject};
use zk_prover::{
    assemble_proof_packet_with_device, AssemblePacketInput, AssembledPacket, DeviceSecretKey,
};
use zk_verifier::{verify_assembled_packet, NonceStore};

fn js_err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

#[wasm_bindgen(start)]
pub fn main() {
    console_error_panic_hook::set_once();
}

// ============================================================================
// Authority public parameters (fetched from zk-server)
// ============================================================================

/// The Authority's published public keys and schema. Cached by the app so
/// both proving and offline verification work without the network.
#[wasm_bindgen]
pub struct WasmIssuerParams {
    inner: IssuerPublicParams,
}

#[wasm_bindgen]
impl WasmIssuerParams {
    /// Parse the JSON body of `GET /api/authority/public-params`.
    #[wasm_bindgen(js_name = fromJson)]
    pub fn from_json(json: &str) -> Result<WasmIssuerParams, JsValue> {
        Ok(WasmIssuerParams {
            inner: serde_json::from_str(json).map_err(js_err)?,
        })
    }
}

// ============================================================================
// Prover-side handles
// ============================================================================

/// The holder's device keypair (NFR-2). In this demo the private scalar
/// lives in wasm linear memory for the life of the page, not hardware-backed
/// storage — a real Prover binding must replace this with the platform
/// Keystore / Secure Enclave.
#[wasm_bindgen]
pub struct WasmDeviceKey {
    inner: DeviceSecretKey,
}

#[wasm_bindgen]
impl WasmDeviceKey {
    #[wasm_bindgen(constructor)]
    pub fn generate() -> WasmDeviceKey {
        WasmDeviceKey {
            inner: DeviceSecretKey::generate(&mut OsRng),
        }
    }

    /// Compressed device public key, hex-encoded — the only part of the
    /// keypair sent to the Authority at enrolment (NFR-2).
    #[wasm_bindgen(js_name = publicKeyHex)]
    pub fn public_key_hex(&self) -> Result<String, JsValue> {
        let mut buf = Vec::new();
        self.inner
            .public_key()
            .serialize_compressed(&mut buf)
            .map_err(js_err)?;
        Ok(hex::encode(buf))
    }
}

#[wasm_bindgen]
pub struct WasmCredential {
    inner: Credential,
}

#[wasm_bindgen]
impl WasmCredential {
    /// Decode the base64 CBOR credential returned by the Authority (FR-1).
    #[wasm_bindgen(js_name = fromBase64)]
    pub fn from_base64(b64: &str) -> Result<WasmCredential, JsValue> {
        Ok(WasmCredential {
            inner: from_cbor_base64(b64)?,
        })
    }

    #[wasm_bindgen(js_name = expiresAt)]
    pub fn expires_at(&self) -> String {
        self.inner.expires_at.to_rfc3339()
    }
}

/// Generate a nonce-bound proof packet (FR-2, FR-3, FR-4, FR-9's linking
/// proof), base64 CBOR-encoded for either the copy/paste stand-in for QR
/// (FR-7a) or `POST /api/verifier/verify` (FR-7b).
///
/// `predicates_json` is a JSON array matching `zk_core::Predicate`'s wire
/// shape, e.g. `[{"field":"dob","op":"AgeAtLeast","threshold":18}]`.
/// `status_b64` is the Prover's cached status object from the last sync
/// (FR-1b), or `null` if it has never synced.
#[wasm_bindgen(js_name = generateProofPacket)]
pub fn generate_proof_packet(
    issuer: &WasmIssuerParams,
    credential: &WasmCredential,
    device_key: &WasmDeviceKey,
    nonce_hex: &str,
    predicates_json: &str,
    status_b64: Option<String>,
) -> Result<String, JsValue> {
    let nonce = decode_nonce(nonce_hex)?;
    let predicates: Vec<Predicate> = serde_json::from_str(predicates_json).map_err(js_err)?;
    let status: Option<StatusObject> = status_b64.as_deref().map(from_cbor_base64).transpose()?;
    let params = zk_core::CommitmentParams::default();

    let packet = assemble_proof_packet_with_device(
        AssemblePacketInput {
            pk: &issuer.inner.credential_pk,
            credential: &credential.inner,
            schema: &issuer.inner.schema,
            predicates: &predicates,
            nonce: &nonce,
            params: &params,
            status: status.as_ref(),
        },
        &device_key.inner,
        &mut OsRng,
    )
    .map_err(js_err)?;

    let cbor = cbor4ii::serde::to_vec(Vec::new(), &packet).map_err(js_err)?;
    Ok(base64_encode(&cbor))
}

// ============================================================================
// Verifier-side handles
// ============================================================================

#[wasm_bindgen]
pub struct WasmNonceStore {
    inner: NonceStore,
}

#[wasm_bindgen]
impl WasmNonceStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmNonceStore {
        WasmNonceStore {
            inner: NonceStore::new(),
        }
    }

    /// Issue a fresh session nonce (FR-3, FR-6), hex-encoded for display/copy.
    #[wasm_bindgen(js_name = generateNonce)]
    pub fn generate_nonce(&mut self) -> String {
        hex::encode(self.inner.generate(&mut OsRng))
    }
}

impl Default for WasmNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Offline verification (FR-5, FR-7a, NFR-3): verify a base64-encoded proof
/// packet against cached Authority public params and burn its nonce (FR-6).
/// Returns a JSON object: `{ valid, results: [{field, op, threshold,
/// satisfied}], status, credentialId }`. Never exposes a raw attribute value
/// (FR-8) — only the predicates that were asked and whether each held.
#[wasm_bindgen(js_name = verifyProofPacket)]
pub fn verify_proof_packet(
    issuer: &WasmIssuerParams,
    nonce_store: &mut WasmNonceStore,
    packet_base64: &str,
) -> Result<String, JsValue> {
    let cbor = base64_decode(packet_base64)?;
    let packet: AssembledPacket = cbor4ii::serde::from_slice(&cbor).map_err(js_err)?;

    // Burn the nonce before crypto verification, matching the workspace's
    // own end-to-end flow (crates/zk-verifier/tests/e2e_flow.rs).
    nonce_store.inner.consume(&packet.nonce).map_err(js_err)?;

    let params = zk_core::CommitmentParams::default();
    let outcome = verify_assembled_packet(
        &issuer.inner.credential_pk,
        &issuer.inner.status_pk,
        &packet,
        &params,
        zk_core::DEFAULT_STATUS_MAX_AGE_SECS,
    )
    .map_err(js_err)?;

    #[derive(serde::Serialize)]
    struct PredicateResultOut {
        field: String,
        op: String,
        threshold: u64,
        satisfied: bool,
    }

    #[derive(serde::Serialize)]
    struct VerifyOut {
        valid: bool,
        results: Vec<PredicateResultOut>,
        status: String,
        /// Always false offline: no Authority to ask (FR-7a). Same shape as
        /// zk-server's response so the UI renders both alike.
        #[serde(rename = "liveStatusChecked")]
        live_status_checked: bool,
        #[serde(rename = "credentialId")]
        credential_id: String,
    }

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

    let out = VerifyOut {
        valid: results.iter().all(|r| r.satisfied),
        results,
        status: format!("{:?}", outcome.status),
        live_status_checked: false,
        credential_id: packet.credential_id.clone(),
    };
    serde_json::to_string(&out).map_err(js_err)
}

// ============================================================================
// Encoding helpers
// ============================================================================

fn decode_nonce(nonce_hex: &str) -> Result<[u8; 32], JsValue> {
    let bytes = hex::decode(nonce_hex).map_err(js_err)?;
    bytes
        .try_into()
        .map_err(|_| JsValue::from_str("nonce must be exactly 32 bytes (64 hex characters)"))
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn from_cbor_base64<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, JsValue> {
    cbor4ii::serde::from_slice(&base64_decode(s)?).map_err(js_err)
}

fn base64_decode(s: &str) -> Result<Vec<u8>, JsValue> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(js_err)
}
