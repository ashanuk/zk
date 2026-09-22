---
name: qr-transport
description: >-
  Use this skill when implementing the offline QR-based proof exchange (FR-7a).
  Covers QR code capacity limits, encoding strategies, chunking for large proofs,
  and the nonce exchange protocol over QR.
---

# QR Transport — Offline Proof Exchange (FR-7a)

This skill covers the design and implementation of offline, same-location,
QR-based proof exchange as specified in FR-7a.

## QR Code Capacity Limits

| QR Version | Modules | Binary Capacity (Level L) | Binary Capacity (Level M) |
|------------|---------|--------------------------|--------------------------|
| 10 | 57×57 | 652 bytes | 513 bytes |
| 15 | 77×77 | 1,101 bytes | 871 bytes |
| 20 | 97×97 | 1,628 bytes | 1,292 bytes |
| 25 | 117×117 | 2,188 bytes | 1,732 bytes |
| 30 | 137×137 | 2,812 bytes | 2,216 bytes |
| 40 (max) | 177×177 | 2,953 bytes | 2,331 bytes |

**Practical limit**: ~2.5 KB at Error Correction Level L, ~2 KB at Level M.
Higher-density QR codes are harder to scan reliably under real-world conditions.

## Proof Size Budget

Estimated component sizes for a typical proof:

| Component | Estimated Size |
|-----------|---------------|
| BBS+ selective disclosure proof | 300–600 bytes |
| Bulletproof range proof (64-bit) | 672 bytes |
| Nonce (32 bytes) | 32 bytes |
| Device-bound signature | 64–96 bytes |
| Metadata (predicate, timestamps) | 50–100 bytes |
| **Total (single predicate)** | **~1.1–1.5 KB** |
| **Total (2 predicates, aggregated)** | **~1.5–2.0 KB** |

**Conclusion**: A single-predicate proof fits comfortably in one QR code.
Multi-predicate proofs may need chunking or aggregation.

## Exchange Protocol

The offline QR exchange has 3 steps:

```
Step 1: Verifier → Prover (QR displayed by Verifier)
┌──────────────────────────┐
│ Nonce + Predicate Request │
│ (e.g. "age ≥ 18")        │
│ + Verifier ID             │
└──────────────────────────┘
Prover scans this QR code.

Step 2: Prover generates proof locally (no network)

Step 3: Prover → Verifier (QR displayed by Prover)
┌──────────────────────────┐
│ ZK Proof + Nonce          │
│ + Device-bound signature  │
└──────────────────────────┘
Verifier scans this QR code.
```

## Encoding Format

Use a compact binary encoding (not JSON) to maximize QR capacity:

1. **Serialize** the proof using a compact format (CBOR or Protocol Buffers)
2. **Compress** if the proof exceeds 2 KB (zlib/deflate)
3. **Encode** using Base45 into Alphanumeric-mode QR. While binary mode is theoretically more space-efficient, Base45 prevents standard smartphone cameras from displaying raw binary garbage to users when scanned outside of our app, greatly improving UX. Note that Base45 expands the payload size by exactly 50%, so the max raw payload per frame should be around 400 bytes to keep QR version density manageable.

## Chunking Strategy (if needed)

If the proof exceeds single-QR capacity:

1. Split payload into chunks with headers: `[chunk_index, total_chunks, chunk_data]`
2. Display chunks as a sequence of QR codes (animated, ~500ms per frame)
3. Receiver scans all chunks and reassembles
4. Use a checksum (CRC32) in the final chunk for integrity verification

**Prefer proof aggregation over chunking** — aggregate multiple Bulletproofs
into a single proof (the library supports this natively) to reduce total size.

## Security Considerations

- The QR channel has **no confidentiality** — anyone who photographs the QR
  can read its contents. This is acceptable because the proof is zero-knowledge
  (no raw data is exposed).
- **Replay prevention** relies entirely on the nonce mechanism (FR-3, FR-6).
  There is no TLS in this path.
- The nonce in Step 1 must be fresh and single-use.
- Consider adding a short TTL to the nonce (e.g. 5 minutes) to prevent
  "scan now, prove later" attacks.
