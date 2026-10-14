//! The Authority's published, non-secret parameters.
//!
//! The Prover needs the credential public key and schema to build a proof
//! (FR-2), and any Verifier needs both public keys to check one (FR-5, FR-9).
//! None of this is secret, so the Authority publishes it once and parties
//! cache it — which is what lets an offline Verifier (FR-7a, NFR-3) work
//! without ever contacting the Authority at verification time.

use serde::{Deserialize, Serialize};

use zk_core::CredentialSchema;

use crate::keys::{CredentialPublicKey, StatusPublicKey};

/// Everything a Prover or Verifier needs from the Authority, and nothing
/// the Authority must keep secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuerPublicParams {
    pub credential_pk: CredentialPublicKey,
    pub status_pk: StatusPublicKey,
    pub schema: CredentialSchema,
}
