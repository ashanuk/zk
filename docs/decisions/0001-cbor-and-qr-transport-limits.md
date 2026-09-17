# ADR-0001: CBOR Serialization and QR Transport Capacity Limitations

## Status
Superseded in part by ADR-0002

## Date
2026-09-10

ADR-0002 records the implemented logarithmic Bulletproof range proof and the
final compact CBOR byte-string representation. The historical observations
below describe the state before issue #2 was resolved.

## Context
The Zero-Knowledge Identity Verification Engine relies on the `arkworks-rs` ecosystem for underlying cryptography (BLS12-381 curve operations, BBS+ signatures, Bulletproofs). For offline exchange (FR-7a), the Software Requirements Specification mandates a compact binary format, explicitly choosing CBOR, transported via QR codes. QR codes have a physical limit of ~2,953 bytes (Version 40, Error Correction L).

During the implementation of Workspace-Level End-to-End integration tests (`test_end_to_end_lifecycle`), two critical issues were uncovered:

1. **Serialization Mismatch**: The `cbor4ii` crate encodes raw `Vec<u8>` bytes as a CBOR "byte string" (Major Type 2), but the standard Serde deserialization requested by `ark_serialize` (and implemented via `g1_serde`, `fr_serde`) attempts to deserialize them as a sequence/array (Major Type 4). This caused CBOR deserialization to fail with `Mismatch { name: "array", found: 88 }`.
2. **Proof Size Explosion**: Our current Bulletproofs implementation uses a linear OR-proof approach (`~O(N)`) rather than an optimized Inner-Product Argument (`O(log N)`). As a result, a proof packet for two predicates (Age & Income) serializes to approximately 17 KB.

## Decision
1. **Serialization Alignment**: We will use standard sequence serialization (`serde::Serialize::serialize(&buf, s)`) for cryptographic primitives in our custom serde modules (`g1_serde`, `fr_serde`, etc.) to perfectly align the CBOR serialization with Serde's array deserialization expectations.
2. **Compact Bulletproof**: The range proof now uses a logarithmic Bulletproof Inner-Product Argument, so the assembled packet targets the single-frame QR capacity in FR-7a. Animated QR / chunking remains the fallback for packets that exceed the negotiated transport limit.

## Consequences
- **Positive**: CBOR serialization now correctly round-trips complex nested structs containing `G1Affine` and `Fr` points across the entire system.
- **Negative (Trade-off)**: Serializing bytes as CBOR sequences rather than byte strings slightly increases the final payload size (as each byte becomes a separate CBOR integer element).
- **Architecture Requirement**: The Prover wallet (e.g., mobile app) and Verifier scanner must implement QR chunking protocols (like UR encoding / animated QRs) to handle payloads > 3KB. 
- **Future Work**: Measure packet sizes across mobile CBOR implementations and add animated QR chunking for packets that exceed the single-frame target.
