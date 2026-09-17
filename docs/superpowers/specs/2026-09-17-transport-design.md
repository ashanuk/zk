
# ZK Transport Design Spec

# IPA Range Proof + QR Transport (FR-7a) + NFC Transport (FR-7c)

**Date:** 2026-09-17
**Status:** Approved for implementation
**Closes issues:** #2, #3
**Adds requirement:** FR-7c (NFC transport, Rust simulation only)

---

## 1. Problem Statement

Two issues block offline verification (FR-7a):

1. **Proof size** — the current O(n) bit-decomposition OR-proof in
   `zk-prover/src/range_proof.rs` produces ~3.5 KB for a 16-bit range, and
   ~11-17 KB for multi-predicate packets (ADR-0001). A standard QR code holds
   at most 2.9 KB (Version 40, Level L). Single-frame static QR is impossible
   until proof size drops below ~2.5 KB.
2. **No transport crate** -- there is no `zk-transport` crate. CBOR
   serialization lives inline in `e2e_flow.rs` and in a comment in
   `packet.rs`. QR encoding, chunking, and any NFC framing do not exist.

---

## 2. Scope

Three deliverables, in dependency order:

| ID | Deliverable                                                              | Closes  |
| -- | ------------------------------------------------------------------------ | ------- |
| D1 | Replace OR-proof with Bulletproof IPA in`zk-prover/src/range_proof.rs` | Issue#2 |
| D2 | New`crates/zk-transport` crate -- QR encode/decode + chunking          | Issue#3 |
| D3 | NFC NDEF channel added to`zk-transport` (pure Rust simulation)         | FR-7c   |

**Out of scope:** Android Kotlin HCE, iOS Core NFC, `zk-mobile` FFI.
Those are a separate project once this Rust core is stable.

---

## 3. Cryptographic Design -- Bulletproof IPA (D1)

### 3.1 Current construction

`BitCommitmentProof` (OR-proof per bit) x n_bits.
Size: n x (2 G1 affine + 4 Fr) = n x (96 + 128) = n x 224 bytes.
At n=16: 3,584 bytes; at n=16 with 2 predicates: ~7 KB.

### 3.2 IPA construction

The Inner-Product Argument (Bulletproofs s3) compresses n scalar-vector
inner products into O(log n) rounds of recursive folding.

Proof structure:

```rust
pub struct IpaRangeProof {
    pub commitment: G1Affine,   // 48 bytes compressed
    pub a: G1Affine,            // 48 bytes
    pub s: G1Affine,            // 48 bytes
    pub t1: G1Affine,           // 48 bytes
    pub t2: G1Affine,           // 48 bytes
    pub t_hat: Fr,              // 32 bytes
    pub tau_x: Fr,              // 32 bytes
    pub mu: Fr,                 // 32 bytes
    pub ipa_proof: InnerProductProof,
    pub n_bits: usize,
    pub lower_bound: u64,
}

pub struct InnerProductProof {
    pub l_vec: Vec<G1Affine>,   // log2(n) x 48 bytes
    pub r_vec: Vec<G1Affine>,   // log2(n) x 48 bytes
    pub a_final: Fr,            // 32 bytes
    pub b_final: Fr,            // 32 bytes
}
```

**Size at n=16 (log2(16) = 4 rounds):**

- Fixed: 5 G1 + 3 Fr = 5x48 + 3x32 = 336 bytes
- IPA: 4x2x48 + 2x32 = 448 bytes
- Metadata (lower_bound, n_bits): ~12 bytes
- **Total: ~796 bytes** -- under 2.5 KB single-frame QR budget.

### 3.3 Curve group

All operations on **BLS12-381 G1** -- same group as BBS+. Generator `G` =
`CommitmentParams.g`, blinding base `B` = `CommitmentParams.h`. No
cross-group protocol needed.

### 3.4 Fiat-Shamir transcript (domain-separated SHA-256)

```
y, z  <- Hash(b"ZK-IPA-RANGE-" || nonce || commitment || A || S)
x     <- Hash(b"ZK-IPA-T1T2-"  || y_bytes || z_bytes || T1 || T2)
u_j   <- Hash(b"ZK-IPA-FOLD-"  || round_index_byte || L_j || R_j)
```

### 3.5 Backward compatibility

- `RangeProof` / `BitCommitmentProof` renamed to `LegacyRangeProof` /
  `LegacyBitProof` and kept in a `legacy` sub-module for test comparison only.
- `PredicateProofBundle.range_proof` type changes to `IpaRangeProof`.
- `AssembledPacket` adds `proof_version: u8 = 2`. Old v1 packets are
  rejected at deserialization time with `ZkError::UnsupportedVersion`.

---

## 4. Transport Design -- `zk-transport` crate (D2, D3)

### 4.1 Crate structure

```
crates/zk-transport/
├── Cargo.toml
└── src/
    ├── lib.rs    -- Transport trait, ChallengePacket, re-exports
    ├── qr.rs     -- QR encode/decode, QrFrame, chunking protocol
    └── nfc.rs    -- NdefRecord, InMemoryNfcChannel
```

### 4.2 Core types

```rust
// lib.rs

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengePacket {
    pub nonce: [u8; 32],
    pub predicates: Vec<Predicate>,
    pub verifier_id: String,
}

pub trait Transport {
    type Error;
    fn encode_challenge(p: &ChallengePacket) -> Result<Vec<u8>, Self::Error>;
    fn decode_challenge(bytes: &[u8]) -> Result<ChallengePacket, Self::Error>;
    fn encode_proof(p: &AssembledPacket) -> Result<Vec<u8>, Self::Error>;
    fn decode_proof(bytes: &[u8]) -> Result<AssembledPacket, Self::Error>;
}
```

CBOR serialization (cbor4ii) is applied before passing to each transport.

### 4.3 QR transport (D2)

```rust
// qr.rs

pub const MAX_QR_BYTES: usize = 2_500;

pub struct QrFrame {
    pub chunk_index: u8,
    pub total_chunks: u8,
    pub crc32: u32,
    pub payload: Vec<u8>,
}

pub struct QrTransport;
impl QrTransport {
    pub fn encode(data: &[u8]) -> Result<Vec<Vec<u8>>, QrError>;   // Vec of PNG bytes
    pub fn decode_frame(png: &[u8]) -> Result<QrFrame, QrError>;
    pub fn reassemble(frames: Vec<QrFrame>) -> Result<Vec<u8>, QrError>;
}
```

Chunking header (8 bytes prepended per chunk):

```
byte 0:    chunk_index  (u8)
byte 1:    total_chunks (u8)
bytes 2-5: crc32 of this chunk's payload (u32 le)
bytes 6-7: payload_len  (u16 le)
bytes 8..: payload
```

### 4.4 NFC transport (D3)

```rust
// nfc.rs

pub enum NdefRecordType { Challenge, Proof }

pub struct NdefRecord {
    pub record_type: NdefRecordType,
    pub payload: Vec<u8>,   // CBOR bytes
}

pub struct InMemoryNfcChannel {
    verifier_to_prover: Option<NdefRecord>,
    prover_to_verifier: Option<NdefRecord>,
}

impl InMemoryNfcChannel {
    pub fn new() -> Self;
    pub fn verifier_sends(&mut self, r: NdefRecord);
    pub fn prover_receives(&mut self) -> Result<NdefRecord, NfcError>;
    pub fn prover_sends(&mut self, r: NdefRecord);
    pub fn verifier_receives(&mut self) -> Result<NdefRecord, NfcError>;
}
```

`InMemoryNfcChannel` enables complete 2-tap NFC flow tests with no hardware.
Real Android HCE replaces this with a Kotlin JNI bridge in `zk-mobile` (out
of scope here).

### 4.5 Size assertions

```rust
// NFC hard limit (NFC Type 4 NDEF max = 32,767 bytes)
assert!(proof_bytes.len() < 32_768, "proof exceeds NFC NDEF capacity");
```

---

## 5. Changes to Existing Crates

| Crate                             | Change                                                               |
| --------------------------------- | -------------------------------------------------------------------- |
| `zk-prover/src/range_proof.rs`  | Replace OR-proof with IPA; move old types to`legacy` mod           |
| `zk-verifier/src/verify.rs`     | Update`verify_range_proof` for IPA structure                       |
| `zk-verifier/tests/e2e_flow.rs` | Tighten size assert from`< 20_000` to `< 3_000`                  |
| `Cargo.toml` (workspace)        | Add`zk-transport` member; add `qrcode`, `image`, `crc32fast` |

---

## 6. New Dependencies

```toml
qrcode    = "=0.14.1"
image     = { version = "=0.25.6", default-features = false, features = ["png"] }
crc32fast = "=1.4.2"
```

No new crypto dependencies. NFC simulation needs nothing new.

---

## 7. Test Strategy

- **Unit:** IPA prove/verify round-trip (valid + tampered); QR chunk/reassemble;
  QrFrame CRC mismatch; NDEF encode/decode; missing chunk returns `Err`.
- **Size:** single-predicate CBOR packet < 2,500 bytes (QR budget).
- **Integration:** Full 3-step QR exchange (challenge QR -> proof generation ->
  proof QR -> verification) via simulated frame passing.
  Full 2-tap NFC exchange using `InMemoryNfcChannel`.
- **Negative:** wrong nonce, tampered proof, replay attack -- all rejected.
  NFC encoder rejects proof > 32 KB.
