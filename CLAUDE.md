# CLAUDE.md — Zero-Knowledge Identity Verification Engine

## Project Overview

This project implements a **Zero-Knowledge Identity Verification Engine** — a cryptographic system where a Prover (credential holder) can prove predicates about their identity attributes (e.g. "age ≥ 18") to a Verifier, without revealing the underlying values.

## Required Reading

Before implementing features or making architectural decisions, read:
- `docs/srs.md` — Full Software Requirements Specification (FR-1 through FR-9, NFR-1 through NFR-4, design rationale, crypto scheme decisions)
- `docs/requirements.md` — Requirements analysis, security objectives, threat model, and real-world use cases

## Architecture

Three-party model:
- **Prover**: Holds authority-signed credentials on-device; generates ZK proofs
- **Verifier**: Requests and verifies proofs; receives only yes/no predicate results
- **Authority**: Issues signed credentials; not involved during verification

## Cryptographic Stack

- **BBS+ Signatures** (BLS12-381) — selective disclosure of attributes from a signed set
- **Bulletproofs** — range proofs for numeric predicates (e.g. "age ≥ 18")
- **Schnorr-style PoK** — nonce binding for replay prevention
- Evaluate: `pairing_crypto` (MATTR), Hyperledger AnonCreds, `arkworks-rs`, `dalek-cryptography/bulletproofs`

## Critical Constraints

- Verifier MUST NEVER receive raw attribute values — only predicate results (true/false)
- No trusted setup ceremonies (this ruled out zk-SNARKs)
- Must work offline via QR-based exchange for static attributes (FR-7a)
- Credentials contain an appended Authority-signed device public-key attribute; the corresponding private key stays in hardware-backed storage (Android Keystore / iOS Secure Enclave), and proofs include a nonce-bound Schnorr proof of possession.
- Every proof must incorporate a fresh verifier-issued nonce (FR-3, FR-6)

## Open Design Items

- Binding Bulletproofs to BBS+ across different curve groups (BLS12-381 vs Ristretto25519) — see SRS Section 4.1.1
- Tech stack / primary language not yet decided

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
   - `docs/srs.md` and `docs/requirements.md` (source of truth)
   - `AGENTS.md`, `CLAUDE.md` (this file)
   - `.agents/rules/project-context.md`, `.agents/skills/zk-srs/SKILL.md`, `.agents/skills/zk-requirements/SKILL.md`
   - `.github/copilot-instructions.md`
   - `.cursor/rules/project-context.mdc`, `.cursor/rules/zk-srs.mdc`, `.cursor/rules/zk-requirements.mdc`
   - `.windsurfrules`

> **Never silently change the architecture.** Even if the change seems small, if it touches the items above, flag it.

## Project Conventions

- Use local virtual environments when working with Python packages
- Reference `docs/srs.md` functional requirements by ID (e.g. FR-1, FR-7a) in code comments
- All security-sensitive code must trace back to a requirement in the SRS
