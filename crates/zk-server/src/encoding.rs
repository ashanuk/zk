//! Wire encoding for opaque protocol objects: CBOR, then standard base64.
//!
//! This matches the proof-packet encoding `zk-wasm` already uses, and avoids
//! JSON's float-only numbers mangling `u64` attribute values in the browser.

use base64::Engine;
use serde::{de::DeserializeOwned, Serialize};

use zk_core::ZkError;

pub fn to_cbor_base64<T: Serialize>(value: &T) -> Result<String, ZkError> {
    let cbor = cbor4ii::serde::to_vec(Vec::new(), value)
        .map_err(|e| ZkError::SerializationError(e.to_string()))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(cbor))
}

pub fn from_cbor_base64<T: DeserializeOwned>(s: &str) -> Result<T, ZkError> {
    let cbor = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| ZkError::SerializationError(e.to_string()))?;
    cbor4ii::serde::from_slice(&cbor).map_err(|e| ZkError::SerializationError(e.to_string()))
}
