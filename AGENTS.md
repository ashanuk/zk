# Project: Zero-Knowledge Identity Verification Engine

## Overview

This project implements a **Zero-Knowledge Identity Verification Engine** — a system where a Prover (credential holder) can cryptographically prove predicates about their identity attributes (e.g. "age ≥ 18") to a Verifier, without revealing the underlying attribute values.

## Key Documentation

Before implementing any feature, generating code, or making architectural decisions, you **MUST** read the relevant project documentation:

- **Software Requirements Specification**: See `docs/srs.md` — contains all functional requirements (FR-1 through FR-9), non-functional requirements (NFR-1 through NFR-4), design rationale, and cryptographic scheme decisions.
- **Requirements Analysis**: See `docs/requirements.md` — contains the problem statement, security requirements, threat model, and use cases.
- **Architecture Decisions**: See `docs/decisions/` for historical technical decisions, specifically `docs/decisions/0001-cbor-and-qr-transport-limits.md` regarding CBOR serialization and QR transport limits.

## Architecture (Three-Party Model)

1. **Prover** — Holds authority-signed credentials on-device; generates ZK proofs
2. **Verifier** — Requests and verifies proofs; only receives yes/no predicate results
3. **Authority** — Issues signed credentials; not involved during verification

## Cryptographic Stack

- **BBS+ Signatures** (over BLS12-381) for selective disclosure of attributes
- **Bulletproofs** for range proofs (e.g. "age ≥ 18") without revealing actual values
- **Schnorr-style proof-of-knowledge** for nonce binding
- Libraries to evaluate: `pairing_crypto` (MATTR), Hyperledger AnonCreds/Aries, `dalek-cryptography/bulletproofs`, `arkworks-rs`

## Key Constraints

- **Data minimization is non-negotiable**: The Verifier must NEVER receive raw attribute values — only predicate results (true/false)
- **No trusted setup**: We explicitly chose BBS+ and Bulletproofs to avoid trusted setup ceremonies
- **Offline-first**: The system MUST work offline via QR-based exchange (FR-7a) for static attributes
- **Device-bound keys**: The Authority signs an appended device public-key attribute into each credential; the private key remains in hardware-backed storage (Android Keystore / iOS Secure Enclave), and each proof includes a nonce-bound Schnorr proof of possession.
- **Nonce-based replay prevention**: Every proof must incorporate a fresh verifier-issued nonce

## ⚠️ Architecture Change Guard (MANDATORY)

If a user's request would change **any** of the following, you **MUST stop and warn them before proceeding**:

- **Actors / party model** (adding, removing, or changing Prover, Verifier, or Authority roles)
- **Cryptographic stack** (replacing BBS+, Bulletproofs, or Schnorr PoK; switching curve groups; adding/removing proof systems)
- **Core constraints** (data minimization policy, trusted setup stance, offline-first requirement, device-binding approach, nonce strategy)
- **Transport channels** (changing how offline/online exchange works, adding new channels)
- **Functional requirements** (adding, removing, or modifying FR-1 through FR-9)
- **Non-functional requirements** (changing NFR-1 through NFR-4)
- **Credential lifecycle** (issuance flow, status sync, revocation mechanism, attribute classification)

### What to do:

1. **STOP** — Do not implement the change yet
2. **Warn the user** — Explain what part of the current architecture would be affected, what the current design says (reference `docs/srs.md`), what the proposed change would look like, and any downstream impacts
3. **Ask for explicit confirmation** — The user must confirm they want to proceed
4. **If confirmed, update ALL workspace context files** — The following files MUST all be updated to reflect the change:
   - `docs/srs.md` (source of truth)
   - `docs/requirements.md` (if security requirements are affected)
   - `AGENTS.md` (this file)
   - `CLAUDE.md`
   - `.agents/rules/project-context.md`
   - `.agents/skills/zk-srs/SKILL.md`
   - `.agents/skills/zk-requirements/SKILL.md`
   - `.github/copilot-instructions.md`
   - `.cursor/rules/project-context.mdc`
   - `.cursor/rules/zk-srs.mdc`
   - `.cursor/rules/zk-requirements.mdc`
   - `.windsurfrules`

> **Never silently change the architecture.** Even if the change seems small, if it touches the items above, flag it.

## Project Rules

- Use local virtual environments (`venv`) when installing or using Python packages
- All code must follow the security requirements outlined in `docs/requirements.md`
- When in doubt about a requirement, refer to `docs/srs.md` first
