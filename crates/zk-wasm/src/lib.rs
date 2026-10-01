//! # zk-wasm
//!
//! WebAssembly bindings exposing the Prover and Verifier flows (FR-1 through
//! FR-6, FR-8) to the browser-based demo frontend. This crate is a thin glue
//! layer — it contains no cryptographic logic of its own, only orchestration
//! calls into `zk-authority`, `zk-prover`, and `zk-verifier`.
//!
//! ## Scope
//!
//! This is the demo/UI boundary, not a production mobile binding (that is
//! `zk-mobile`, per `zk-core`'s module docs — not yet implemented). It hard-
//! codes a single demo credential schema and skips dynamic status/revocation
//! (FR-1b/FR-9) and QR transport (FR-7a), which are only partially
//! implemented in the workspace (see `docs/todo.md`).
//!
//! ## Authority role
//!
//! There is no separate Authority UI. `WasmAuthority` runs the issuance step
//! (FR-1) in-browser so the demo has a credential to work with; the Authority
//! is otherwise uninvolved in verification, per the architecture in
//! `docs/srs.md`.

use rand::rngs::OsRng;
use wasm_bindgen::prelude::*;

use zk_authority::{authority_keygen, issue_with_device_key, AuthorityKeySet, DeviceIssuanceInput};
use zk_core::{Attribute, AttributeFieldMeta, Credential, CredentialSchema, Predicate};
use zk_prover::{
    assemble_proof_packet_with_device, AssemblePacketInput, AssembledPacket, DeviceSecretKey,
};
use zk_verifier::{verify_assembled_packet, NonceStore};

fn js_err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn demo_schema() -> CredentialSchema {
    CredentialSchema {
        fields: vec![
            AttributeFieldMeta {
                name: "dob".into(),
                range_provable: true,
            },
            AttributeFieldMeta {
                name: "name".into(),
                range_provable: false,
            },
            AttributeFieldMeta {
                name: "citizenship".into(),
                range_provable: false,
            },
            AttributeFieldMeta {
                name: "income".into(),
                range_provable: true,
            },
            AttributeFieldMeta {
                name: "device_pk".into(),
                range_provable: false,
            },
        ],
    }
}

#[wasm_bindgen(start)]
pub fn main() {
    console_error_panic_hook::set_once();
}

/// The demo schema's holder-supplied field names, in order (excludes the
/// Authority-appended `device_pk` slot). Lets the frontend render a form
/// without duplicating the schema definition.
#[wasm_bindgen]
pub fn demo_schema_fields() -> String {
    serde_json::to_string(&["dob", "name", "citizenship", "income"])
        .expect("static array always serializes")
}

// ============================================================================
// Authority (demo bootstrap only — see module docs)
// ============================================================================

#[wasm_bindgen]
pub struct WasmAuthority {
    keys: AuthorityKeySet,
    schema: CredentialSchema,
}

#[wasm_bindgen]
impl WasmAuthority {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmAuthority, JsValue> {
        let schema = demo_schema();
        let keys = authority_keygen(schema.fields.len(), &mut OsRng).map_err(js_err)?;
        Ok(WasmAuthority { keys, schema })
    }

    /// Issue a demo credential binding the holder's device public key
    /// (FR-1, NFR-2). `dob` must be `"YYYY-MM-DD"`.
    #[allow(clippy::too_many_arguments)] // wasm-bindgen JS boundary, one arg per form field
    #[wasm_bindgen(js_name = issueCredential)]
    pub fn issue_credential(
        &self,
        holder_id: &str,
        dob: &str,
        name: &str,
        citizenship: &str,
        income: u64,
        validity_years: u32,
        device_key: &WasmDeviceKey,
    ) -> Result<WasmCredential, JsValue> {
        let device_public_key = device_key.inner.public_key();
        let attributes = vec![
            Attribute::Date(dob.to_string()),
            Attribute::Text(name.to_string()),
            Attribute::Text(citizenship.to_string()),
            Attribute::Integer(income),
        ];
        let credential = issue_with_device_key(
            DeviceIssuanceInput {
                sk: &self.keys.credential_sk,
                pk: &self.keys.credential_pk,
                schema: &self.schema,
                attributes,
                device_public_key: &device_public_key,
                holder_id,
                validity_years,
            },
            &mut OsRng,
        )
        .map_err(js_err)?;
        Ok(WasmCredential { inner: credential })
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
}

#[wasm_bindgen]
pub struct WasmCredential {
    inner: Credential,
}

#[wasm_bindgen]
impl WasmCredential {
    #[wasm_bindgen(js_name = expiresAt)]
    pub fn expires_at(&self) -> String {
        self.inner.expires_at.to_rfc3339()
    }
}

/// Generate a nonce-bound proof packet (FR-2, FR-3, FR-4, FR-9's linking
/// proof) and CBOR/base64-encode it for the copy/paste transport used by the
/// demo in place of real QR transport (FR-7a, not yet implemented).
///
/// `predicates_json` is a JSON array matching `zk_core::Predicate`'s wire
/// shape, e.g. `[{"field":"dob","op":"AgeAtLeast","threshold":18}]`.
#[wasm_bindgen(js_name = generateProofPacket)]
pub fn generate_proof_packet(
    authority: &WasmAuthority,
    credential: &WasmCredential,
    device_key: &WasmDeviceKey,
    nonce_hex: &str,
    predicates_json: &str,
) -> Result<String, JsValue> {
    let nonce = decode_nonce(nonce_hex)?;
    let predicates: Vec<Predicate> = serde_json::from_str(predicates_json).map_err(js_err)?;
    let params = zk_core::CommitmentParams::default();

    let packet = assemble_proof_packet_with_device(
        AssemblePacketInput {
            pk: &authority.keys.credential_pk,
            credential: &credential.inner,
            schema: &authority.schema,
            predicates: &predicates,
            nonce: &nonce,
            params: &params,
            status: None,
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

/// Verify a base64-encoded proof packet (FR-5) and burn its nonce (FR-6).
/// Returns a JSON object: `{ valid, results: [{field, op, threshold,
/// satisfied}], status, credentialId }`. Never exposes a raw attribute value
/// (FR-8) — only the predicates that were asked and whether each held.
#[wasm_bindgen(js_name = verifyProofPacket)]
pub fn verify_proof_packet(
    authority: &WasmAuthority,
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
        &authority.keys.credential_pk,
        &authority.keys.status_pk,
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

fn base64_decode(s: &str) -> Result<Vec<u8>, JsValue> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(js_err)
}
