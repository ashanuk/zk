//! # zk-server
//!
//! HTTP backend hosting the two network-facing parties of the three-party
//! model (`docs/srs.md`):
//!
//! - **Authority** (`/api/authority/*`): enrolment / credential issuance
//!   (FR-1), dynamic status sync (FR-1b) and revocation (FR-9). Holds the
//!   only copy of the signing keys.
//! - **Verifier** (`/api/verifier/*`): session nonce issuance (FR-3, FR-6)
//!   and proof-packet verification over the online channel (FR-5, FR-7b).
//!   Returns predicate results only, never raw attribute values (FR-8).
//!
//! The **Prover** is deliberately *not* here: proof generation stays on the
//! holder's device (`zk-wasm` in the frontend), so attribute values and the
//! device private key (NFR-2) never reach this server at proof time.
//!
//! The two roles share one process for the demo, but the Verifier only ever
//! holds the Authority's *public* parameters, exactly as a separately-run
//! Verifier would. Its one runtime touchpoint with the Authority is the
//! optional live revocation lookup (FR-9), passed in as a closure.
//!
//! ## Demo limitations
//!
//! - Authority keys are generated at startup and kept in memory, so a restart
//!   invalidates every issued credential.
//! - The revoke endpoint is unauthenticated (it stands in for the
//!   hotline/lost-phone operator console).
//! - TLS (FR-7b, SRS 4.8) is expected from a reverse proxy in front of this
//!   server; it serves plain HTTP itself.

pub mod authority;
pub mod encoding;
pub mod error;
pub mod routes;
pub mod schema;
pub mod verifier;

pub use routes::{router, AppState};
