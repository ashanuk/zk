---
name: zk-requirements
description: >-
  Use this skill when working on security requirements, threat modeling,
  use case analysis, or when needing to understand the real-world problem
  that the ZK identity verification engine solves. Contains the full
  requirements analysis for conventional identity verification systems.
---

# ZK Identity Verification Engine — Requirements Analysis Reference

This skill provides the complete requirements study on conventional (manual)
identity and credential verification systems, which forms the foundation for
the ZK solution.

## When to Use

Activate this skill when:
- Analyzing or implementing security requirements
- Working on threat modeling or security review
- Designing user flows that mirror real-world verification processes
- Implementing data minimization or privacy features
- Working on the KYC use case or similar verification scenarios
- Evaluating whether a feature meets the identified security objectives

## Full Requirements Document

Read the complete requirements analysis:

[docs/requirements.md](../../../docs/requirements.md)

## Quick Reference — Security Requirements

| Requirement | Core Principle |
|------------|----------------|
| Data minimization | Verifier learns only the specific fact needed, not the full document |
| Holder-binding | Authority-signed device public key plus nonce-bound proof of possession must match the presenting device |
| Authenticity | Document must be provably issued by a legitimate authority |
| Freshness / Validity | Credential must be valid and not expired/revoked |
| Non-repudiation | Issuer can't deny having issued the credential |
| Verifier non-retention | Verifier should not store sensitive data it doesn't need |
| Replay prevention | Proof shown once should not be reusable by others |
| Unlinkability | Different verifiers can't build a combined profile from proofs |
| Usability / Low friction | Verification must be fast enough for real-world use |
| Trusted issuance chain | Small number of trusted authorities (government, banks, employers) |

## Three-Party Model

- **Prover** = the individual (e.g., customer in KYC)
- **Verifier** = the relying party (e.g., bank in KYC)
- **Authority** = the trusted issuer (e.g., government in KYC)
