---
name: bulletproofs-integration
description: >-
  Use this skill when implementing range proofs using Bulletproofs — proving
  numeric predicates like "age ≥ 18" without revealing the actual value.
  Covers dalek-cryptography and arkworks-rs libraries with usage patterns.
---

# Bulletproofs Integration Guide

This skill covers implementing range proofs for numeric predicates (FR-4)
using Bulletproofs — proving statements like "age ≥ 18" without revealing
the actual age value.

## Library Options

| Library | Curve | Pros | Cons |
|---------|-------|------|------|
| `dalek-cryptography/bulletproofs` | Ristretto25519 | Battle-tested, well-documented, fast | Different curve group than BBS+ (BLS12-381) — needs linking proof |
| `arkworks-rs` | Configurable (including BLS12-381) | Same group as BBS+ — no linking needed | More complex setup, less Bulletproofs-specific documentation |

**Decision depends on Section 4.1.1**: If using same-group approach → `arkworks-rs`.
If using linking-proof approach → `dalek-cryptography/bulletproofs`.

## Core Concepts

### Pedersen Commitments

Bulletproofs work on Pedersen commitments: `C = v·G + r·H`

- `v` = the secret value (e.g. age = 25)
- `r` = random blinding factor (from CSPRNG)
- `G`, `H` = generator points (public, fixed)
- The commitment `C` hides `v` but allows proving properties about it

### Range Proof

A range proof proves that `v ∈ [0, 2^n - 1]` for a committed value,
without revealing `v`.

## Usage with dalek-cryptography

### Setup

```toml
[dependencies]
bulletproofs = "4"
curve25519-dalek = "4"
merlin = "3"
rand = "0.8"
```

### Proving a Range (Prover side)

```rust
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;

let pc_gens = PedersenGens::default();
let bp_gens = BulletproofGens::new(64, 1); // 64-bit range, 1 proof

// Secret: age = 25
let secret_value: u64 = 25;
let blinding = Scalar::random(&mut rng);

// Create proof that secret_value is in [0, 2^32 - 1]
let mut transcript = Transcript::new(b"ZKIdentityRangeProof");
let (proof, commitment) = RangeProof::prove_single(
    &bp_gens, &pc_gens,
    &mut transcript,
    secret_value,
    &blinding,
    32,  // n = 32 bits → proves value in [0, 4294967295]
).expect("Proof generation failed");
```

### Verifying a Range (Verifier side)

```rust
let mut transcript = Transcript::new(b"ZKIdentityRangeProof");
let result = proof.verify_single(
    &bp_gens, &pc_gens,
    &mut transcript,
    &commitment,
    32,
);
assert!(result.is_ok());
```

### Proving "age ≥ threshold" Specifically

Bulletproofs prove `v ∈ [0, 2^n - 1]`. To prove `age ≥ 18`:

```rust
// Prove that (age - 18) is non-negative
// If age = 25: prove (25 - 18) = 7 is in [0, 2^32 - 1] → true
// If age = 16: (16 - 18) = -2 → underflows, not in range → false
let shifted_value = age.checked_sub(threshold)
    .expect("Age below threshold");

// Generate range proof on the shifted value
let (proof, commitment) = RangeProof::prove_single(
    &bp_gens, &pc_gens, &mut transcript,
    shifted_value, &blinding, 32,
)?;
```

## Aggregated Proofs

For multiple predicates (e.g. "age ≥ 18" AND "income ≥ 50000"):

```rust
let values = vec![age - 18, income - 50000];
let blindings = vec![blinding_age, blinding_income];

let (proof, commitments) = RangeProof::prove_multiple(
    &bp_gens, &pc_gens, &mut transcript,
    &values, &blindings, 32,
)?;
```

**Aggregated proofs are more compact** than individual proofs — a proof for
2 values is only slightly larger than for 1 value. Use aggregation for
multi-predicate verification to stay within QR size limits.

## Proof Sizes

| Bit-length (n) | Single proof size | Aggregated (2 values) | Aggregated (4 values) |
|----------------|------------------|-----------------------|-----------------------|
| 16 | ~416 bytes | ~480 bytes | ~544 bytes |
| 32 | ~544 bytes | ~608 bytes | ~672 bytes |
| 64 | ~672 bytes | ~736 bytes | ~800 bytes |

## Linking to BBS+ (Section 4.1.1)

The Bulletproof commitment `C` must be linked to the corresponding hidden
attribute inside the BBS+ proof. See the `bbs-plus-integration` skill for
the two approaches (same-group vs. Sigma linking proof).

**The blinding factor `r` is the critical linking element** — it proves that
the committed value in the Bulletproof matches the hidden attribute in BBS+.
