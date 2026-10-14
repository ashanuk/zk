//! HTTP routes. Opaque protocol objects (credentials, status objects, proof
//! packets) travel as base64 CBOR strings — see `encoding`. The public params
//! are plain JSON, the encoding `CredentialPublicKey::to_bytes` already uses
//! (its curve-point deserializers don't accept CBOR byte strings).

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use zk_authority::IssuerPublicParams;
use zk_prover::AssembledPacket;

use crate::authority::{Authority, IssueRequest};
use crate::encoding::{from_cbor_base64, to_cbor_base64};
use crate::error::ApiError;
use crate::verifier::{Verifier, VerifyOutcome};

#[derive(Clone)]
pub struct AppState {
    pub authority: Arc<Authority>,
    pub verifier: Arc<Verifier>,
}

impl AppState {
    /// Stand up an Authority and a Verifier that trusts it.
    pub fn new(authority: Authority) -> Self {
        let verifier = Verifier::new(authority.public_params());
        Self {
            authority: Arc::new(authority),
            verifier: Arc::new(verifier),
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(|| async { Json(json!({ "ok": true })) }))
        .route("/api/authority/public-params", get(public_params))
        .route("/api/authority/credentials", post(issue_credential))
        .route(
            "/api/authority/credentials/{id}/status",
            get(credential_status),
        )
        .route(
            "/api/authority/credentials/{id}/revoke",
            post(revoke_credential),
        )
        .route("/api/verifier/nonces", post(create_nonce))
        .route("/api/verifier/verify", post(verify_packet))
        .with_state(state)
}

/// Runs CPU-bound crypto off the async worker threads.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::internal("blocking task", e))?
}

async fn public_params(State(state): State<AppState>) -> Json<IssuerPublicParams> {
    Json(state.authority.public_params())
}

/// FR-1: enrol a holder and return their device-bound credential.
async fn issue_credential(
    State(state): State<AppState>,
    Json(req): Json<IssueRequest>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let credential = state.authority.issue(&req)?;
        Ok(Json(json!({
            "credential": to_cbor_base64(&credential)?,
            "credentialId": credential.id,
            "expiresAt": credential.expires_at.to_rfc3339(),
        })))
    })
    .await
}

/// FR-1b / FR-9: freshly signed status object for the Prover to cache.
async fn credential_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let status = state
            .authority
            .current_status(&id)?
            .ok_or_else(|| ApiError::not_found("unknown credential"))?;
        Ok(Json(json!({
            "status": to_cbor_base64(&status)?,
            "isRevoked": status.is_revoked,
            "issuedAt": status.issued_at.to_rfc3339(),
        })))
    })
    .await
}

/// FR-9: hotline / lost-phone revocation.
async fn revoke_credential(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !state.authority.revoke(&id) {
        return Err(ApiError::not_found("unknown credential"));
    }
    Ok(Json(json!({ "credentialId": id, "revoked": true })))
}

/// FR-3 / FR-6: fresh single-use session nonce.
async fn create_nonce(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "nonce": hex::encode(state.verifier.issue_nonce()) }))
}

#[derive(Deserialize)]
struct VerifyRequest {
    packet: String,
}

/// FR-5 / FR-7b / FR-8: verify a Prover's packet; predicate results only.
async fn verify_packet(
    State(state): State<AppState>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyOutcome>, ApiError> {
    blocking(move || {
        let packet: AssembledPacket = from_cbor_base64(&req.packet)?;
        let authority = state.authority.clone();
        let outcome = state
            .verifier
            .verify(&packet, |id| authority.current_status(id))?;
        Ok(Json(outcome))
    })
    .await
}
