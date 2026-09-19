# ADR-0003: Device-Bound Key Holder Binding

## Status
Accepted

## Date
2026-09-17

## Context

NFR-2 and SRS Section 4.3 require a credential to be bound to the holder's physical device. A valid Authority signature alone is insufficient: a copied credential must not be reusable on another device.

The device private key must be generated and retained in hardware-backed storage such as Android Keystore or iOS Secure Enclave. It must never be exported to the Authority, serialized into a credential, or sent to a Verifier.

The existing BBS+ implementation signs scalar attributes, while a device public key is a BLS12-381 G1 point. The design therefore needs a canonical scalar representation for the Authority-signed credential attribute and a proof that the Prover controls the corresponding private key.

## Options Considered

### Option 1: Sign the device private scalar

The Authority could append the device private scalar as a BBS+ message and the Prover could later prove knowledge of it.

Rejected because ordinary BBS+ issuance is not blind in this implementation. The Authority would receive the private scalar in plaintext during issuance, violating NFR-2 and the non-exportable-key requirement. Making this option safe would require a blind BBS+ issuance protocol over a commitment, which is a substantially different issuance design.

### Option 2: Sign the device public-key encoding

The Prover can generate the private key locally, derive the public G1 point, and send only the public point to the Authority. The Authority signs a canonical encoding of that point as an appended credential attribute. The Prover later proves knowledge of the private key with Schnorr.

Selected. This preserves private-key non-exportability and reuses the existing scalar BBS+ and same-group Schnorr/linking machinery.

### Option 3: Send a free-floating public key with the proof

The packet could contain a public key and a Schnorr proof without putting the key into the Authority-signed credential.

Rejected because this provides co-presentation rather than issuance-time binding. An attacker could pair a valid credential with a different key. The verifier must use the device key linked to the signed credential attribute.

### Option 4: Add a separate device signature outside the BBS+ transcript

The device could sign the packet and nonce with a conventional signature scheme.

Rejected as the primary protocol because the signature would still require an explicit link to the Authority-signed credential attribute. It also adds another proof/signature format and does not improve the core binding over the same-group Schnorr proof used here.

## Decision

Use issuance-time binding through an appended signed public-key attribute.

### Credential issuance

1. The Prover generates `device_sk` locally using a CSPRNG and stores it in hardware-backed secure storage.
2. The Prover derives `device_pk = device_sk * G1`.
3. The Prover sends only the canonical compressed `device_pk` bytes to the Authority.
4. The Authority appends `Attribute::DevicePublicKey(device_pk_bytes)` to the existing attribute vector and signs it with BBS+.
5. The device-bound attribute is the final credential slot, preserving all existing attribute indices.

The scalar signed by BBS+ is the deterministic `Fr` encoding of the canonical compressed public-key bytes. The private scalar is never part of the issuance request.

### Proof generation

The device-bound packet includes:

- The device public key.
- A fresh Schnorr commitment `T = witness * G1`.
- A response `s = witness + c * device_sk`.
- A linking proof connecting the signed final BBS+ attribute to the public-key-derived commitment.

The device commitment is included in the BBS+ Fiat-Shamir transcript. The challenge is therefore bound to the verifier nonce, the BBS+ proof, and the device proof commitment rather than being an independent unchecked proof.

### Verification

The verifier:

1. Recomputes the BBS+ challenge including the device commitment and nonce.
2. Verifies the BBS+ proof.
3. Re-encodes the packet public key canonically and derives the expected signed device-attribute scalar.
4. Checks that the linking proof targets the final signed attribute slot and the expected commitment.
5. Checks the Schnorr equation:

```text
s · G1 = T + c · device_pk
```

A packet public key that is not the key signed into the credential, a response made with another private key, a modified commitment, or a different nonce is rejected. A free-floating packet key is never accepted as a substitute for the signed credential attribute.

## API and Compatibility

The existing `issue` and `assemble_proof_packet` APIs remain available for legacy credentials and tests. Device-bound deployments use `issue_with_device_key` and `assemble_proof_packet_with_device`. New device-bound credentials must use a schema with the appended `device_pk` field and a matching BBS+ public-key attribute count.

This compatibility layer supports migration while making the secure device-bound path explicit. Production device-bound credentials should require the device-aware APIs and hardware-backed key implementation.

## Consequences

Positive consequences:

- The device private key never leaves the holder device during issuance or verification.
- Credential theft alone is insufficient to produce a valid device-bound proof.
- The Authority-signed public-key attribute prevents substitution of a different packet key.
- The existing BLS12-381 scalar BBS+ implementation, linking proof, nonce lifecycle, and result-only verifier output are reused.
- The proof remains offline-compatible because verification uses only the packet, Authority public key, and issued nonce.
- Appending the attribute preserves existing attribute positions.

Trade-offs:

- Device-bound credentials require one additional BBS+ attribute slot and a matching public-key schema.
- Old credentials without the appended attribute cannot satisfy device-bound verification until reissued.
- Device public keys are linkable at the credential level if disclosed; the protocol should keep the key hidden from normal predicate output and expose only verification results.
- Hardware-backed key generation and use require platform-specific mobile integrations; the Rust core currently models the secret key with zeroization and expects the platform layer to keep the actual key non-exportable.
- The public-key encoding and hash-to-scalar rule are wire-format commitments and must not change without a credential-version migration.

## Validation

The implementation includes and passes:

- Device public-key attribute encoding tests.
- Device-bound issuance and proof generation.
- Successful device-bound packet verification.
- Negative verification test using a different public key.
- BBS+ challenge binding to the device commitment.
- Linking-proof verification against the final signed attribute slot.
- Full workspace `cargo test`, including existing BBS+, range, packet, verifier, and end-to-end tests.
