# ADR-0002: Logarithmic Bulletproof Range Proofs and Compact QR Packets

## Status
Accepted

## Date
2026-09-17

## Context

Issue #2 identified that the original range proof used one bit commitment and OR-proof per bit. Multi-predicate packets reached approximately 17 KB, exceeding the single-frame QR transport target defined by FR-7a and ADR-0001.

The implementation also needed to preserve the existing BBS+ credential proof, per-predicate linking proofs, verifier-issued nonce binding, and BLS12-381 compatibility.

## Decision

Replace the linear bit OR-proof with a Bulletproof-style logarithmic inner-product argument over BLS12-381 G1.

The range proof now:

- Commits to the bit vector with `A` and `S`.
- Commits to the polynomial coefficients with `T1` and `T2`.
- Opens the polynomial with `tau_x`, `mu`, and `t_hat`.
- Uses recursively folded `L` and `R` points, requiring `O(log N)` transcript elements.
- Derives fixed generator vectors deterministically with domain-separated hash-to-curve.
- Binds Fiat-Shamir challenges to the verifier nonce and proof transcript.
- Supports aggregate proofs across multiple predicates using block-specific `z` powers.

Aggregation follows the standard block semantics:

- Values use `z^(j+2)` commitment weights.
- Blinding terms in `tau_x` use the same weights.
- Each block's power-of-two vector receives its corresponding `z^j` weight.
- `delta(y,z)` subtracts the per-block `z^(j+3)` terms.
- Padded vector entries preserve `a_R = a_L - 1`.
- The transformed `H` basis uses global `y^(-i)` powers across the flattened vector.

The existing per-predicate linking proofs remain in place. The verifier checks the aggregated range proof once, then checks each linking proof and predicate-specific commitment relation.

The transported packet contains one optional `AggregatedRangeProof` for all
requested predicates. Each `PredicateProofBundle` retains its predicate and
linking proof, while its legacy individual range-proof slot is empty for the
aggregated path. The legacy single-range API remains available for focused
range-proof tests and compatibility.

## Serialization

Compressed curve points and scalars are encoded as CBOR byte strings. Collections of points remain CBOR arrays whose elements are byte strings. Serialization and deserialization use symmetric `serde_bytes` handling, including nested vectors, and canonical arkworks decoding continues to reject malformed values.

The prover pins `serde_bytes` to `=0.11.17`. This is an intentional wire-format
dependency: using ordinary `Vec<u8>` deserialization would interpret the CBOR
value as an array instead of accepting the compact byte-string representation.

This keeps the wire representation compact while preserving the existing typed proof structures and CBOR round trips.

## Verification

Range verification is exposed through `zk-verifier` and routed through the packet verifier. The verifier checks:

1. The aggregate polynomial commitment equation.
2. The logarithmic IPA folding equation.
3. The nonce-bound Fiat-Shamir transcript.
4. The existing BBS+ proof and per-predicate linking proofs.

All failures remain opaque `VerificationFailed` results.

## Consequences

Positive consequences:

- 16-bit range proofs use four IPA rounds rather than linear per-bit OR-proofs.
- Multi-predicate proof packets fit the single-frame target; the e2e packet measured 2,399 bytes, below the 2,500-byte test target.
- No new trusted setup is required.
- Existing nonce, BBS+, linking, and result-only verification constraints are preserved.
- CBOR serialization round-trips successfully through the complete prover-to-verifier flow.

Trade-offs:

- Generator derivation and IPA verification add curve arithmetic compared with the old linear proof.
- The aggregate transcript and block-weighting rules must remain synchronized between prover and verifier.
- Animated QR chunking remains a fallback for future packets that exceed the negotiated single-frame limit.

## Validation

The following checks pass:

- Full `cargo test` workspace suite.
- 16-bit range proof generation and verification.
- Wrong nonce rejection.
- Tampered IPA transcript rejection.
- Single-predicate packet verification.
- Multi-predicate packet verification.
- CBOR serialization/deserialization round trip.
- End-to-end packet size below 2.5 KB.
