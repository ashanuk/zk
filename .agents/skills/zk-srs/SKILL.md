---
name: zk-srs
description: >-
  Use this skill when working on architecture, cryptographic protocol design,
  credential issuance, selective disclosure, proof generation/verification,
  transport channels, or any implementation that touches the core ZK identity
  verification engine. Contains the full Software Requirements Specification.
---

# ZK Identity Verification Engine — SRS Reference

This skill provides the complete Software Requirements Specification for the
Zero-Knowledge Identity Verification Engine.

## When to Use

Activate this skill when:
- Implementing or modifying any functional requirement (FR-1 through FR-9)
- Working on cryptographic components (BBS+, Bulletproofs, nonce binding)
- Designing the credential issuance or verification flow
- Making decisions about offline vs online transport (FR-7a, FR-7b)
- Implementing the Prover, Verifier, or Authority components
- Evaluating implementation building blocks (pairing_crypto, AnonCreds, etc.)

## Full Specification

Read the complete SRS document for detailed requirements and design rationale:

[docs/srs.md](../../../docs/srs.md)

## Quick Reference — Functional Requirements

| ID | Summary |
|----|---------|
| FR-1 | Credential Issuance (static attributes plus appended signed device public key) |
| FR-1b | Status Sync (dynamic attributes, opportunistic refresh) |
| FR-2 | Selective Disclosure (ZK predicate proofs, no raw values) |
| FR-3 | Nonce Binding (fresh nonce in every proof) |
| FR-4 | Range Proofs (numeric predicates without revealing values) |
| FR-5 | Proof Verification (Authority public key plus signed-device-key PoK) |
| FR-6 | Nonce Lifecycle (one-time use, reject reused nonces) |
| FR-7a | Offline QR-based exchange (no network) |
| FR-7b | Online encrypted channel (TLS + nonce) |
| FR-8 | Result-Only Output (verifier gets yes/no only) |
| FR-9 | Revocation Check (dynamic status refresh) |

## Quick Reference — Non-Functional Requirements

| ID | Summary |
|----|---------|
| NFR-1 | Proof generation ≤ few seconds on mid-range phone |
| NFR-2 | Device private key + signed credential in hardware-backed storage; nonce-bound device PoK |
| NFR-3 | Offline mode requires zero network for static predicates |
| NFR-4 | Verifier runs checks locally, no phone-home to Authority |

## Crypto Stack Decision

**BBS+ signatures** (selective disclosure) + **Bulletproofs** (range proofs), no trusted setup.

**Open design item**: Binding Bulletproofs range proofs to BBS+ commitments across different curve groups (BLS12-381 vs Ristretto25519) — see Section 4.1.1 in the full SRS.
