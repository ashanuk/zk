# Zero-Knowledge Identity Verification Engine — Copilot Instructions

## Project Overview

This project implements a Zero-Knowledge Identity Verification Engine — a cryptographic system where a Prover (credential holder) can prove predicates about their identity attributes (e.g. "age ≥ 18") to a Verifier, without revealing the underlying values.

## Required Documentation

Before implementing features or making architectural decisions, reference:
- `docs/srs.md` — Full SRS with functional requirements (FR-1 through FR-9), non-functional requirements (NFR-1 through NFR-4), and design rationale
- `docs/requirements.md` — Security requirements analysis, threat model, and use cases

## Architecture

Three-party model: **Prover** (holds credentials, generates ZK proofs), **Verifier** (requests/verifies proofs, gets only yes/no results), **Authority** (issues signed credentials, not involved at verification time).

## Cryptographic Stack

- **BBS+ Signatures** (BLS12-381) for selective disclosure
- **Bulletproofs** for range proofs without revealing values
- **Schnorr-style PoK** for nonce binding
- Libraries: `pairing_crypto`, Hyperledger AnonCreds, `arkworks-rs`, `dalek-cryptography/bulletproofs`

## Coding Guidelines

- The Verifier must NEVER receive raw attribute values — only predicate results
- No trusted setup ceremonies
- Must work offline via QR-based exchange for static attributes
- Credentials contain an appended Authority-signed device public-key attribute; the private key remains in hardware-backed storage and every proof includes a nonce-bound Schnorr proof of possession.
- Every proof must incorporate a fresh verifier-issued nonce
- Reference SRS requirements by ID (e.g. FR-1, FR-7a) in comments
- Use local virtual environments for Python packages
- All security-sensitive code must trace back to a documented requirement
- Device proof verification must use the device public key signed into the credential; a free-floating packet key is not sufficient.

## ⚠️ Architecture Change Guard

If a proposed change would affect the actors/party model, cryptographic stack (BBS+, Bulletproofs, Schnorr PoK), core constraints (data minimization, no trusted setup, offline-first, device binding, nonce strategy), transport channels, functional requirements (FR-1 through FR-9), non-functional requirements (NFR-1 through NFR-4), or credential lifecycle:

1. **STOP** — Do not implement the change yet
2. **Warn the user** — Explain what part of the architecture would be affected and what the current design says (reference `docs/srs.md`)
3. **Ask for explicit confirmation** before proceeding
4. **If confirmed**, update `docs/srs.md`, `docs/requirements.md` (if affected), and ALL editor config files: `AGENTS.md`, `CLAUDE.md`, `.agents/rules/project-context.md`, `.agents/skills/zk-srs/SKILL.md`, `.agents/skills/zk-requirements/SKILL.md`, `.github/copilot-instructions.md` (this file), `.cursor/rules/*.mdc`, `.windsurfrules`
