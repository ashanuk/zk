//! HTTP error mapping.
//!
//! Verification failures keep `ZkError`'s deliberately opaque messages
//! (FR-8: no oracle leakage about *why* a proof failed). Internal crypto
//! errors are logged server-side and returned as a generic message.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use zk_core::ZkError;

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    pub fn internal(context: &str, e: impl std::fmt::Display) -> Self {
        eprintln!("internal error ({context}): {e}");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "internal server error".into(),
        }
    }
}

impl From<ZkError> for ApiError {
    fn from(e: ZkError) -> Self {
        match e {
            ZkError::VerificationFailed
            | ZkError::CredentialExpired
            | ZkError::CredentialRevoked
            | ZkError::InvalidNonce { .. }
            | ZkError::PredicateUnsatisfiable => Self {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: e.to_string(),
            },
            ZkError::SerializationError(_)
            | ZkError::EncodingError { .. }
            | ZkError::SchemaMismatch { .. }
            | ZkError::AttributeIndexOutOfRange { .. } => Self::bad_request(e.to_string()),
            other => Self::internal("crypto", other),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}
