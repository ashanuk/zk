# Project TODO

This document tracks implementation progress for the Zero-Knowledge Identity Verification Engine.

Status markers:

- `[x]` Complete in the current Rust prototype
- `[~]` Partially complete or demonstrated only in the prototype
- `[ ]` Not implemented or still required

The SRS and requirements documents remain the source of truth. This file is a practical progress tracker, not a replacement for either document.

## Completed Prototype Work

### Core data model and cryptographic foundation

- [x] Shared credential, schema, attribute, predicate, proof packet, and verification result types (`zk-core`)
- [x] BLS12-381 field and group operations using pinned `arkworks` dependencies
- [x] Attribute encoding for text, dates, and integers
- [x] Pedersen commitment support and blinding factors
- [x] Structured, information-safe error handling
- [x] CBOR serialization support for proof packets

### Authority and credential issuance

- [x] Authority credential key generation (FR-1)
- [x] Authority status key generation (FR-1b, FR-9)
- [x] Credential issuance with expiry metadata
- [x] Device public-key inclusion in the Authority-signed credential (FR-1, NFR-2)

### Prover proof generation

- [x] BBS+ proof-of-knowledge construction for selective predicate proofs (FR-2)
- [x] Nonce binding in the proof transcript (FR-3)
- [x] Logarithmic range proofs for numeric predicates (FR-4)
- [x] Same-group linking proof between the signed attribute and range commitment
- [x] Nonce-bound device proof of possession
- [x] Proof packet assembly with and without device binding

### Verifier and end-to-end flow

- [x] BBS+ proof verification (FR-5)
- [x] Range proof and linking proof verification (FR-5)
- [x] Signed device-key binding verification (FR-5, NFR-2)
- [x] Single-use nonce generation, expiry, and consumption (FR-6)
- [x] Result-only predicate output (FR-8)
- [x] End-to-end issuance, proof generation, CBOR round trip, and verification test
- [x] Replay rejection test
- [x] Wrong-device-public-key rejection test
- [x] Single-frame QR-size target check in the end-to-end test (FR-7a)

## Partially Complete

- [~] **FR-7a Offline QR exchange:** packet serialization and size are tested, but QR encoding, scanning, chunking policy, and application-level exchange are not implemented.
- [~] **FR-7b Online exchange:** proof objects are locally verifiable, but there is no TLS-backed network transport or session protocol.
- [~] **FR-1b / FR-9 Status and revocation:** status signing primitives are present, but status issuance, refresh, caching, freshness policy, and verifier-side revocation checks are not wired into the verification flow.
- [~] **NFR-2 Device-bound storage:** the protocol verifies a device key, but platform integration with Android Keystore, iOS Secure Enclave, and secure credential storage is not implemented.
- [~] **NFR-1 Performance:** the core has tests, but there are no benchmark results from a representative mid-range mobile device.
- [~] **Production BBS+ and range-proof confidence:** the current implementation uses custom proof constructions over `arkworks`; it requires independent cryptographic review before production use.

## Remaining Implementation TODOs

### Transport and session handling

- [ ] Add a QR transport crate or module for offline proof requests and responses (FR-7a).
- [ ] Define QR payload framing, encoding, size limits, and failure handling.
- [ ] Implement chunking and reassembly for packets that exceed one QR frame.
- [ ] Bind QR sessions to a fresh verifier nonce and reject incomplete or stale exchanges.
- [ ] Add an online request/response transport with TLS or an equivalent authenticated encrypted channel (FR-7b).
- [ ] Define a stable versioned wire format and compatibility policy for proof packets.

### Credential lifecycle and status

- [ ] Implement signed dynamic status objects for revocation and other changing attributes (FR-1b, FR-9).
- [ ] Add prover-side opportunistic status refresh and timestamped local caching.
- [ ] Add verifier-side status freshness and expiry checks.
- [ ] Define explicit offline behavior for stale dynamic status data.
- [ ] Implement lost-device and credential-revocation handling.
- [ ] Add credential expiration checks to the complete verification path.

### Secure device integration

- [ ] Add Android Keystore integration for device private keys (NFR-2).
- [ ] Add iOS Secure Enclave/Keychain integration for device private keys (NFR-2).
- [ ] Store credentials and cached status objects using platform-protected storage.
- [ ] Require local device authentication before key use where supported.
- [ ] Add mobile FFI/API bindings with information-safe error mapping.

### Protocol and API hardening

- [ ] Define public proof-request APIs and validate all predicate inputs.
- [ ] Ensure all proof verification paths consume or invalidate nonces after every attempt, including failures.
- [ ] Add transcript domain separation and protocol version fields where required.
- [ ] Review serialization limits, canonical encoding, malformed input handling, and denial-of-service behavior.
- [ ] Confirm that no API exposes raw attribute values or unnecessary credential contents (FR-8).

## Testing and Assurance TODOs

- [ ] Add negative tests for malformed credentials, malformed packets, expired credentials, expired nonces, unknown nonces, and mismatched predicates.
- [ ] Add property-based tests for attribute encoding, commitments, proof round trips, and serialization boundaries.
- [ ] Add tests covering multiple attributes and multiple simultaneous predicates.
- [ ] Add tests for stale and revoked dynamic status objects.
- [ ] Add QR transport integration tests, including chunk loss, reordering, duplication, and truncation.
- [ ] Add online transport integration tests with certificate and session failure cases.
- [ ] Benchmark proof generation and verification on representative mobile hardware (NFR-1).
- [ ] Run fuzzing and sanitization checks against deserialization and public verification APIs.
- [ ] Complete an independent cryptographic audit of the custom BBS+, range-proof, and linking-proof constructions.
- [ ] Document threat-model coverage and residual risks for release readiness.

## Architecture and Future Direction

- [ ] Decide the production cryptographic library strategy: retain the custom `arkworks` constructions or evaluate a mature BBS+/credential framework as described in the SRS.
- [ ] Complete the Phase 1 single-Authority deployment model and its operational key-management procedures.
- [ ] Design the future semi-trusted or threshold-Authority model described in SRS Section 6. This is out of scope for the current Phase 1 implementation.
- [ ] Keep `docs/srs.md`, `docs/requirements.md`, and the editor instruction files synchronized when an architectural decision changes.

## Suggested Next Milestone

1. Finish the status/revocation lifecycle and credential expiry checks.
2. Implement and test the QR transport boundary.
3. Add mobile secure-storage and FFI interfaces.
4. Benchmark on target hardware and complete the independent cryptographic review.
