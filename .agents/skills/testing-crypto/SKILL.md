---
name: testing-crypto
description: >-
  Use this skill when writing tests for cryptographic components — proof
  generation, verification, credential issuance, range proofs, nonce lifecycle,
  or any ZK-related functionality. Provides testing strategies and patterns.
---

# Testing Cryptographic Code

Guidelines for testing the ZK identity verification engine's cryptographic
components. Crypto code requires special testing strategies beyond standard
unit tests.

## Testing Layers

### 1. Known-Answer Tests (KAT)

Use deterministic test vectors to verify correctness:

```
Given: fixed key, fixed attributes, fixed nonce, fixed blinding factor
Expected: specific proof bytes / verification result
```

- Generate test vectors from a trusted reference implementation
- Store vectors as JSON fixtures in `tests/fixtures/`
- Run KATs on every CI build — they catch regressions immediately
- Include vectors for: key generation, signing, proof generation, verification

### 2. Round-Trip Tests

Verify the full flow works end-to-end:

```
Authority signs → Prover generates proof → Verifier checks proof → true
```

Test cases to cover:

| Scenario | Expected |
|----------|----------|
| Valid credential, valid predicate (age=25, threshold=18) | Proof verifies ✓ |
| Valid credential, false predicate (age=16, threshold=18) | Proof generation succeeds, verification returns false |
| Expired credential | Verification rejects |
| Wrong Authority public key | Verification rejects |
| Tampered proof bytes | Verification rejects |
| Reused nonce | Verification rejects (FR-6) |
| Missing nonce | Verification rejects (FR-3) |

### 3. Property-Based Testing

Use property-based testing (e.g. `proptest` in Rust) to discover edge cases:

**Properties to test:**

- **Soundness**: A proof generated with attributes NOT satisfying the predicate
  should NEVER verify successfully
- **Completeness**: A proof generated with valid attributes and correct predicate
  should ALWAYS verify successfully
- **Zero-knowledge**: The proof output should be statistically independent of
  the hidden attribute values (test by checking proof bytes differ across runs
  with same inputs but different randomness)
- **Nonce binding**: Changing the nonce in a valid proof should cause rejection
- **Unlinkability**: Two proofs from the same prover for the same predicate
  should not be correlatable

### 4. Boundary Value Tests

Test numeric edge cases for range proofs (FR-4):

| Value | Predicate | Expected |
|-------|-----------|----------|
| 0 | age ≥ 0 | true |
| 17 | age ≥ 18 | false |
| 18 | age ≥ 18 | true |
| 19 | age ≥ 18 | true |
| 2^32 - 1 | age ≥ 18 | true |
| MAX_VALUE | any range | must not overflow |

### 5. Negative / Adversarial Tests

Simulate attacks:

- **Replay attack**: Capture a valid proof, replay it with same nonce → must reject
- **Proof forgery**: Random bytes as proof → must reject gracefully (no crash)
- **Attribute substitution**: Modify one attribute in a signed credential → signature check fails
- **Cross-credential**: Proof from credential A used with Authority B's public key → rejects

### 6. Performance Tests

Benchmark per NFR-1 (few seconds on mid-range phone):

- Proof generation time (target: < 3 seconds)
- Proof verification time (target: < 1 second)
- Proof size in bytes (relevant for QR transport, FR-7a)
- Memory usage during proof generation

## Test Organization

```
tests/
├── fixtures/          # KAT vectors, test credentials
│   ├── test_vectors.json
│   └── sample_credential.json
├── unit/              # Individual component tests
│   ├── test_bbs_sign.rs
│   ├── test_bulletproof_range.rs
│   └── test_nonce.rs
├── integration/       # Full-flow round-trip tests
│   ├── test_issuance_flow.rs
│   ├── test_verification_flow.rs
│   └── test_offline_qr_flow.rs
└── property/          # Property-based tests
    └── test_proof_properties.rs
```

## CI Rules

- All KATs must pass on every commit
- Property tests run with at least 1000 cases
- Performance benchmarks tracked over time (alert on regression > 20%)
- `cargo audit` runs on every PR
