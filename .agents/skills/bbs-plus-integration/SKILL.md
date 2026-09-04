---
name: bbs-plus-integration
description: >-
  Use this skill when implementing BBS+ signature operations — credential
  issuance, selective disclosure proof generation, or proof verification.
  Covers the pairing_crypto, bbs, and AnonCreds Rust libraries with
  usage patterns and API guidance.
---

# BBS+ Signatures Integration Guide

This skill covers implementing BBS+ signatures for credential issuance and
selective disclosure as specified in FR-1, FR-2, and FR-5.

## Library Options

| Library | Maintainer | Pros | Cons |
|---------|-----------|------|------|
| `pairing_crypto` | MATTR | Tracks IETF BBS draft, well-maintained | Lower-level, more wiring needed |
| `bbs` crate | Various | Higher-level API with Issuer/Prover/Verifier modules | Less actively maintained |
| `zkryptium` | Experimental | BBS+, blind signatures, per-verifier linkability | Experimental status |
| Hyperledger AnonCreds | Hyperledger | Full credential lifecycle, production-tested | Larger dependency, opinionated framework |

**Recommendation**: Start with `pairing_crypto` for core BBS+ operations,
evaluate AnonCreds if you want the full credential lifecycle managed for you.

## Core Workflow

### 1. Key Generation (Authority setup — one time)

```rust
// Authority generates a keypair
// The public key is distributed to all Verifiers
// The private key is kept by the Authority only
let (authority_sk, authority_pk) = bbs_keygen(message_count);
```

- `message_count` = number of attributes in the credential schema
- Public key must be distributed out-of-band (e.g. embedded in Verifier app)

### 2. Credential Issuance (FR-1)

```rust
// Authority signs the attribute set
let attributes = vec![
    encode("DOB", "1998-05-15"),
    encode("NIC", "199812345V"),
    encode("name", "Alice"),
    encode("citizenship", "LK"),
];

let signature = bbs_sign(&authority_sk, &attributes);
let credential = Credential { attributes, signature };
// Send credential to Prover's device over secure channel
```

- All attributes are signed together in a single BBS+ signature
- Attributes are encoded as field elements (scalars on the BLS12-381 curve)
- The credential is stored in the Prover's secure on-device storage (NFR-2)

### 3. Proof Generation (FR-2 — Selective Disclosure)

```rust
// Prover receives: predicate request + nonce from Verifier
// Prover decides which attributes to include in the proof

let disclosed_indices = vec![]; // No raw attributes disclosed!
let proof = bbs_create_proof(
    &authority_pk,
    &credential.signature,
    &credential.attributes,
    &disclosed_indices,  // Empty — we only prove predicates
    &verifier_nonce,
);
```

- **Critical**: In our system, `disclosed_indices` is always empty — we never
  reveal raw attribute values (FR-8). Instead, we prove predicates via
  Bulletproofs range proofs linked to the BBS+ commitment.
- The nonce from the Verifier is incorporated into the proof (FR-3).

### 4. Proof Verification (FR-5)

```rust
// Verifier checks the proof using the Authority's public key
let is_valid = bbs_verify_proof(
    &authority_pk,
    &proof,
    &disclosed_indices,
    &verifier_nonce,
);
```

- Verification confirms the attributes were signed by a known Authority
- The nonce check confirms freshness (prevents replay)
- Verification is **local** — no need to contact the Authority (NFR-4)

## Attribute Encoding

Attributes must be encoded as scalars (field elements) for BBS+:

| Attribute Type | Encoding Strategy |
|---------------|-------------------|
| String (name, NIC) | Hash to scalar: `H(attribute_bytes)` |
| Date (DOB) | Convert to epoch integer, then to scalar |
| Integer (age) | Direct scalar conversion |
| Boolean | 0 or 1 as scalar |

**Important for range proofs**: Numeric attributes used in range predicates
must be encoded as integers (not hashed), so that Bulletproofs can operate
on the committed value. See the `bulletproofs-integration` skill.

## Linking BBS+ to Bulletproofs (Section 4.1.1)

This is the **open design item** from the SRS. BBS+ operates over BLS12-381,
while standard Bulletproofs use Ristretto25519 — different groups.

Two approaches:

**(a) Same-group Bulletproofs** — Use `arkworks-rs` to instantiate Bulletproofs
over a BLS12-381-compatible group. This eliminates the cross-group problem.

**(b) Sigma linking proof** — Run Bulletproofs over Ristretto25519 (dalek),
then add a Schnorr-style equality proof showing the committed value matches
the hidden BBS+ attribute. More complex but uses battle-tested libraries.

Evaluate both approaches during implementation. Document the choice in
`docs/srs.md` Section 4.1.1 when decided.
