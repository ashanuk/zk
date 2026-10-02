# Protocol & API Hardening + Test Suite Expansion

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden the ZK engine's public API surface and expand the test suite to cover the attack surface defined in `docs/todo.md` (Testing & Assurance TODOs and Protocol & API Hardening TODOs), so the codebase is ready for mobile FFI integration.

**Architecture:** Each task targets a single file or module pair. Tests are written first (TDD). No new crates are added — all changes live inside the existing workspace. The nonce-consumption-on-failure behaviour is the most safety-critical item and is tackled first.

**Tech Stack:** Rust workspace (`cargo`), `arkworks-rs` / BLS12-381, `cbor4ii`, `chrono`, `rand`

**Spec:** `docs/srs.md` (FR-2 through FR-9, NFR-1 through NFR-4), `docs/todo.md` (Testing & Assurance, Protocol & API Hardening sections)

## Global Constraints

- All `cargo test --workspace` must stay green after every commit. Current baseline: **121 tests, 0 failures** (verified 2026-09-25).
- Never use `#[allow(clippy::...)]` without an approved comment — the code-quality constraint test enforces this.
- No `unwrap()` in production code paths; use `expect("reason")` only in tests.
- Every new public function must have a doc comment (`///`).
- Domain separator strings follow the existing `DST_*` naming convention.
- Commit messages: `type(scope): description` (e.g. `fix(verifier): consume nonce on all failure paths`).

---

## Orientation: Current State (Read Before Starting)

Before coding, understand what **already exists** — don't re-implement:

| What you might assume is missing | What actually exists |
|----------------------------------|---------------------|
| Status wired into verifier | `packet_verify.rs:135-141` calls `check_status` |
| Credential expiry check | `packet_verify.rs:73-76` checks `expires_at` |
| Nonce single-use | `nonce.rs:160-184` — `NonceStore::consume()` works correctly |
| Status E2E tests | `tests/status_sync_e2e.rs` — 3 passing tests |
| Stale status test | `packet_verify.rs:755-808` — test exists |

What is **actually missing** (from `docs/todo.md`):

1. A single function that atomically consumes the nonce AND verifies — currently the caller must call `NonceStore::consume()` separately.
2. Negative tests: malformed packets, tampered proofs, expired nonces, unknown nonces, ID mismatches.
3. Input validation at assembly time (empty field names, unknown fields, zero thresholds).
4. FR-8 type-level audit: confirm `PacketVerificationOutcome` contains only `predicate_results: Vec<bool>` and `status: StatusCheckOutcome`.
5. QR transport edge-case tests (chunk loss, duplication, reordering).

---

## Task 1 — Atomic Nonce-Consuming Verify Function (FR-6)

**Why this first:** `verify_assembled_packet` does cryptographic checks but does NOT consume the nonce — the caller must call `NonceStore::consume()` first. If a caller forgets, nonces are never consumed. We need a combined function so no caller can accidentally skip consumption.

**Files:**
- Modify: `crates/zk-verifier/src/packet_verify.rs` — add `verify_packet_consuming_nonce`
- Modify: `crates/zk-verifier/src/lib.rs` — re-export the new function
- Test: `crates/zk-verifier/tests/e2e_flow.rs` — add two new tests at the bottom

**Interfaces:**
- Produces:
```rust
pub fn verify_packet_consuming_nonce(
    store: &mut NonceStore,
    pk: &CredentialPublicKey,
    status_pk: &StatusPublicKey,
    packet: &AssembledPacket,
    params: &CommitmentParams,
    status_max_age_secs: i64,
) -> Result<PacketVerificationOutcome, ZkError>
```
- Nonce is taken from `packet.nonce` internally and consumed BEFORE crypto checks.

- [ ] **Step 1: Write the failing tests — add at the bottom of `tests/e2e_flow.rs`**

First, check what imports are already at the top of `e2e_flow.rs` and add only what's missing. The tests use these imports:

```rust
// Add only if not already present in e2e_flow.rs:
use zk_verifier::NonceStore;
use zk_verifier::packet_verify::verify_packet_consuming_nonce;
use zk_core::DEFAULT_STATUS_MAX_AGE_SECS;
```

Add at the bottom of `tests/e2e_flow.rs`:

```rust
#[test]
fn verify_packet_consuming_nonce_rejects_replay() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = setup();

    let mut store = NonceStore::new();
    let nonce = store.generate(&mut rng);

    let predicate = Predicate {
        field: "dob".into(),
        op: PredicateOp::AgeAtLeast,
        threshold: 18,
        expected_text: None,
    };
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[predicate],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    // First call must succeed and consume the nonce.
    let result1 = verify_packet_consuming_nonce(
        &mut store,
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(result1.is_ok(), "first verification must succeed: {:?}", result1);

    // Second call with the same packet (same nonce) must fail with InvalidNonce.
    let result2 = verify_packet_consuming_nonce(
        &mut store,
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result2, Err(ZkError::InvalidNonce { .. })),
        "replay must be rejected with InvalidNonce, got: {:?}",
        result2
    );
}

#[test]
fn verify_packet_consuming_nonce_consumes_nonce_even_on_bad_proof() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = setup();

    let mut store = NonceStore::new();
    let nonce = store.generate(&mut rng);

    let predicate = Predicate {
        field: "dob".into(),
        op: PredicateOp::AgeAtLeast,
        threshold: 18,
        expected_text: None,
    };
    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[predicate],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    // Corrupt the BBS proof so crypto verification will fail.
    packet.bbs_proof.challenge = ark_bls12_381::Fr::from(0u64);

    // First call: bad proof → VerificationFailed, nonce must still be consumed.
    let result1 = verify_packet_consuming_nonce(
        &mut store,
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result1, Err(ZkError::VerificationFailed)),
        "corrupted proof must fail, got: {:?}",
        result1
    );

    // Second call with same nonce must get InvalidNonce — nonce was consumed above.
    let result2 = verify_packet_consuming_nonce(
        &mut store,
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result2, Err(ZkError::InvalidNonce { .. })),
        "nonce must be gone after failed attempt, got: {:?}",
        result2
    );
}
```

- [ ] **Step 2: Run tests to verify they fail**

```
cargo test -p zk-verifier --test e2e_flow verify_packet_consuming_nonce -- --nocapture
```

Expected: compile error — `verify_packet_consuming_nonce` does not exist yet.

- [ ] **Step 3: Add `verify_packet_consuming_nonce` to `packet_verify.rs`**

Add this function after `verify_assembled_packet` (after the closing `}` of that function, around line 277):

```rust
/// Atomically consume the nonce and verify the assembled proof packet.
///
/// This is the preferred top-level entry point for the Verifier. It ensures
/// the nonce is consumed **regardless** of whether the proof passes or fails
/// (FR-6: "discard/mark each nonce as used right after a verification attempt
/// (successful or not)"). Using `verify_assembled_packet` directly requires
/// the caller to call `NonceStore::consume()` first; this function removes
/// that obligation and closes the gap where a caller might forget.
///
/// # Errors
///
/// - `ZkError::InvalidNonce` — nonce is unknown, expired, or already used.
///   Returned before any cryptographic work is done.
/// - All errors from `verify_assembled_packet` — returned after nonce consumption.
pub fn verify_packet_consuming_nonce(
    store: &mut crate::nonce::NonceStore,
    pk: &zk_authority::keys::CredentialPublicKey,
    status_pk: &zk_authority::keys::StatusPublicKey,
    packet: &zk_prover::AssembledPacket,
    params: &zk_core::CommitmentParams,
    status_max_age_secs: i64,
) -> Result<zk_core::PacketVerificationOutcome, zk_core::ZkError> {
    // Consume the nonce first — even if the packet is garbage.
    store.consume(&packet.nonce)?;
    verify_assembled_packet(pk, status_pk, packet, params, status_max_age_secs)
}
```

- [ ] **Step 4: Re-export from `lib.rs`**

In `crates/zk-verifier/src/lib.rs`, add to the existing `pub use packet_verify::...` line:

```rust
pub use packet_verify::{verify_assembled_packet, verify_packet_consuming_nonce};
```

- [ ] **Step 5: Run tests to verify they pass**

```
cargo test -p zk-verifier --test e2e_flow verify_packet_consuming_nonce -- --nocapture
```

Expected: both tests PASS.

- [ ] **Step 6: Run full suite**

```
cargo test --workspace --quiet
```

Expected: all 121+ tests pass.

- [ ] **Step 7: Commit**

```
git add crates/zk-verifier/src/packet_verify.rs crates/zk-verifier/src/lib.rs crates/zk-verifier/tests/e2e_flow.rs
git commit -m "feat(verifier): add verify_packet_consuming_nonce — atomic nonce+verify (FR-6)"
```

---

## Task 2 — Negative Test Suite

**Goal:** Add a dedicated file of tests that MUST fail, covering the attack surface defined in `docs/todo.md`.

**Files:**
- Create: `crates/zk-verifier/tests/negative_tests.rs`

**Interfaces:**
- Consumes: `verify_assembled_packet` from `zk_verifier::packet_verify`, `verify_packet_consuming_nonce`, `NonceStore`, `AssembledPacket`, `assemble_proof_packet`, `AssemblePacketInput`.
- No new production code in this task.

- [ ] **Step 1: Create `crates/zk-verifier/tests/negative_tests.rs`**

```rust
//! Negative tests: every test here exercises a case that MUST fail.
//!
//! Coverage:
//! - Tampered BBS+ proof elements (m_hats count, challenge, A')
//! - Corrupted range proof commitment
//! - Dangling range proof with no predicates
//! - Credential ID mismatch in status object
//! - Expired credential
//! - Unknown nonce (never issued)
//! - Zero A' forgery guard

use ark_bls12_381::Fr;
use ark_ec::CurveGroup;
use ark_std::UniformRand;
use chrono::Utc;
use rand::thread_rng;

use zk_authority::issuance::issue;
use zk_authority::keys::{credential_keygen, status_keygen};
use zk_core::{
    Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
    ZkError, DEFAULT_STATUS_MAX_AGE_SECS,
};
use zk_prover::{assemble_proof_packet, AssemblePacketInput};
use zk_verifier::packet_verify::{verify_assembled_packet, verify_packet_consuming_nonce};
use zk_verifier::NonceStore;

fn make_cred() -> (
    zk_authority::keys::CredentialPublicKey,
    zk_authority::keys::StatusPublicKey,
    zk_core::Credential,
    CredentialSchema,
    CommitmentParams,
) {
    let mut rng = thread_rng();
    let attrs = vec![
        Attribute::Date("1998-05-15".into()),
        Attribute::Text("199812345V".into()),
        Attribute::Text("Alice".into()),
    ];
    let schema = CredentialSchema {
        fields: vec![
            AttributeFieldMeta { name: "dob".into(), range_provable: true },
            AttributeFieldMeta { name: "nic".into(), range_provable: false },
            AttributeFieldMeta { name: "name".into(), range_provable: false },
        ],
    };
    let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen");
    let cred = issue(&sk, &pk, &schema, attrs, "NEG-001", 5, &mut rng).expect("issue");
    let (_ssk, status_pk) = status_keygen(&mut rng);
    let params = CommitmentParams::default();
    (pk, status_pk, cred, schema, params)
}

fn age_pred() -> Predicate {
    Predicate { field: "dob".into(), op: PredicateOp::AgeAtLeast, threshold: 18, expected_text: None }
}

// ─── BBS+ tampering ──────────────────────────────────────────────────────────

#[test]
fn truncated_m_hats_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [11u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");
    packet.bbs_proof.m_hats.pop();

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::VerificationFailed)), "truncated m_hats must fail, got: {:?}", result);
}

#[test]
fn extra_m_hats_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [12u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");
    packet.bbs_proof.m_hats.push(Fr::rand(&mut rng));

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::VerificationFailed)), "extra m_hats must fail, got: {:?}", result);
}

#[test]
fn zero_a_prime_is_rejected() {
    use ark_ec::AffineRepr;
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [16u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[], nonce: &nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");
    packet.bbs_proof.a_prime = ark_bls12_381::G1Affine::zero();

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::VerificationFailed)), "zero A' must be rejected, got: {:?}", result);
}

#[test]
fn corrupted_challenge_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [17u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");
    packet.bbs_proof.challenge = Fr::rand(&mut rng);

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::VerificationFailed)), "corrupted challenge must fail, got: {:?}", result);
}

// ─── Range proof tampering ────────────────────────────────────────────────────

#[test]
fn corrupted_range_commitment_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [13u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");

    if let Some(range) = packet.aggregate_range_proof.as_mut() {
        if let Some(c) = range.commitments.first_mut() {
            let random_scalar = Fr::rand(&mut rng);
            *c = (ark_bls12_381::G1Projective::from(*c) * random_scalar).into_affine();
        }
    }

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::VerificationFailed)), "corrupted range commitment must fail, got: {:?}", result);
}

#[test]
fn dangling_range_proof_with_no_predicates_fails() {
    // Packet has no predicates but aggregate_range_proof is Some — structurally inconsistent.
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [14u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");

    // Remove predicates but keep the range proof.
    packet.predicate_proofs.clear();
    // aggregate_range_proof is still Some.

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::VerificationFailed)), "dangling range proof must fail, got: {:?}", result);
}

// ─── Status object mismatch ──────────────────────────────────────────────────

#[test]
fn status_object_for_different_credential_fails() {
    use zk_authority::status::sign_status;
    let mut rng = thread_rng();
    let (pk, _unused_spk, cred, schema, params) = make_cred();
    let (status_sk, status_pk) = status_keygen(&mut rng);

    // Status signed for a *different* credential ID.
    let status_for_other = sign_status(&status_sk, "OTHER-CRED-999", false, &mut rng).unwrap();
    let nonce = [15u8; 32];

    let packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &nonce, params: &params,
            status: Some(&status_for_other) },
        &mut rng,
    ).expect("assembly");

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::VerificationFailed)), "status for different credential must fail, got: {:?}", result);
}

// ─── Expiry ──────────────────────────────────────────────────────────────────

#[test]
fn expired_credential_is_rejected() {
    use chrono::Duration;
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [18u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");
    packet.expires_at = Utc::now() - Duration::seconds(1);

    let result = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS);
    assert!(matches!(result, Err(ZkError::CredentialExpired)), "expired credential must be rejected, got: {:?}", result);
}

// ─── Unknown nonce ────────────────────────────────────────────────────────────

#[test]
fn unknown_nonce_rejected_before_any_crypto() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();

    let foreign_nonce = [0xBBu8; 32]; // never issued by this store
    let packet = assemble_proof_packet(
        AssemblePacketInput { pk: &pk, credential: &cred, schema: &schema,
            predicates: &[age_pred()], nonce: &foreign_nonce, params: &params, status: None },
        &mut rng,
    ).expect("assembly");

    let mut store = NonceStore::new();
    // Deliberately do NOT issue the foreign nonce from this store.

    let result = verify_packet_consuming_nonce(
        &mut store, &pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(matches!(result, Err(ZkError::InvalidNonce { .. })), "unknown nonce must be rejected, got: {:?}", result);
}
```

- [ ] **Step 2: Run tests and verify they all fail correctly (compile + run)**

```
cargo test -p zk-verifier --test negative_tests -- --nocapture
```

Expected: all 9 tests PASS (each test exercises a case that the verifier correctly rejects). If any test returns `Ok` where it expects `Err`, that is a real gap in verification logic — stop and fix it.

- [ ] **Step 3: Run full suite**

```
cargo test --workspace --quiet
```

Expected: all tests pass.

- [ ] **Step 4: Commit**

```
git add crates/zk-verifier/tests/negative_tests.rs
git commit -m "test(verifier): add 9 negative tests covering tampered proofs, expired creds, unknown nonces (FR-5, FR-6, FR-8, FR-9)"
```

---

## Task 3 — Input Validation at Assembly Boundary

**Goal:** Validate predicate inputs at `assemble_proof_packet` so a caller with an empty field name, unknown field, or zero threshold gets a clear error instead of a panic or a misleading crypto failure downstream.

**Files:**
- Check then modify: `crates/zk-core/src/` — add `ZkError::InvalidInput` variant if absent
- Modify: `crates/zk-prover/src/packet.rs` — add validation at the top of `assemble_proof_packet`
- Test: add tests inline in `crates/zk-prover/src/packet.rs`

- [ ] **Step 1: Check whether `ZkError::InvalidInput` exists**

```
cargo grep "InvalidInput" crates/zk-core/src/
```

Or:
```
findstr /r /s "InvalidInput" crates\zk-core\src\
```

If NOT found, open `crates/zk-core/src/error.rs` (or wherever `ZkError` is defined) and add this variant to the enum:

```rust
/// A caller passed an invalid or contradictory input to a public API.
///
/// Examples: empty predicate field name, threshold zero for a numeric
/// predicate, unknown field name that doesn't appear in the schema.
InvalidInput { reason: &'static str },
```

Also derive/implement `Display` for it — check how existing variants are formatted (likely via `thiserror`). If using `thiserror`, add:

```rust
#[error("invalid input: {reason}")]
InvalidInput { reason: &'static str },
```

- [ ] **Step 2: Write failing tests inside `packet.rs`**

Find the `#[cfg(test)]` block in `crates/zk-prover/src/packet.rs`. Add these tests:

```rust
#[test]
fn empty_field_name_is_rejected_at_assembly() {
    use zk_authority::{credential_keygen, issue};
    use zk_core::{
        Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema,
        Predicate, PredicateOp, ZkError,
    };
    let mut rng = thread_rng();
    let attrs = vec![Attribute::Date("1998-05-15".into())];
    let schema = CredentialSchema {
        fields: vec![AttributeFieldMeta { name: "dob".into(), range_provable: true }],
    };
    let (sk, pk) = credential_keygen(attrs.len(), &mut rng).unwrap();
    let cred = issue(&sk, &pk, &schema, attrs, "VAL-001", 5, &mut rng).unwrap();
    let params = CommitmentParams::default();

    let result = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk, credential: &cred, schema: &schema,
            predicates: &[Predicate { field: "".into(), op: PredicateOp::AgeAtLeast, threshold: 18, expected_text: None }],
            nonce: &[0u8; 32], params: &params, status: None,
        },
        &mut rng,
    );
    assert!(matches!(result, Err(ZkError::InvalidInput { .. })), "empty field must fail, got: {:?}", result);
}

#[test]
fn unknown_field_name_is_rejected_at_assembly() {
    use zk_authority::{credential_keygen, issue};
    use zk_core::{
        Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema,
        Predicate, PredicateOp,
    };
    let mut rng = thread_rng();
    let attrs = vec![Attribute::Date("1998-05-15".into())];
    let schema = CredentialSchema {
        fields: vec![AttributeFieldMeta { name: "dob".into(), range_provable: true }],
    };
    let (sk, pk) = credential_keygen(attrs.len(), &mut rng).unwrap();
    let cred = issue(&sk, &pk, &schema, attrs, "VAL-002", 5, &mut rng).unwrap();
    let params = CommitmentParams::default();

    let result = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk, credential: &cred, schema: &schema,
            predicates: &[Predicate { field: "income".into(), op: PredicateOp::IntegerAtLeast, threshold: 50000, expected_text: None }],
            nonce: &[0u8; 32], params: &params, status: None,
        },
        &mut rng,
    );
    assert!(result.is_err(), "unknown field name must return an error, got: {:?}", result);
}

#[test]
fn zero_threshold_integer_predicate_is_rejected_at_assembly() {
    use zk_authority::{credential_keygen, issue};
    use zk_core::{
        Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema,
        Predicate, PredicateOp, ZkError,
    };
    let mut rng = thread_rng();
    let attrs = vec![
        Attribute::Date("1998-05-15".into()),
        Attribute::Integer(60000),
    ];
    let schema = CredentialSchema {
        fields: vec![
            AttributeFieldMeta { name: "dob".into(), range_provable: true },
            AttributeFieldMeta { name: "income".into(), range_provable: true },
        ],
    };
    let (sk, pk) = credential_keygen(attrs.len(), &mut rng).unwrap();
    let cred = issue(&sk, &pk, &schema, attrs, "VAL-003", 5, &mut rng).unwrap();
    let params = CommitmentParams::default();

    let result = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk, credential: &cred, schema: &schema,
            predicates: &[Predicate { field: "income".into(), op: PredicateOp::IntegerAtLeast, threshold: 0, expected_text: None }],
            nonce: &[0u8; 32], params: &params, status: None,
        },
        &mut rng,
    );
    assert!(matches!(result, Err(ZkError::InvalidInput { .. })), "zero threshold must be rejected, got: {:?}", result);
}
```

- [ ] **Step 3: Run to verify they fail**

```
cargo test -p zk-prover empty_field_name_is_rejected_at_assembly unknown_field_name_is_rejected_at_assembly zero_threshold_integer_predicate_is_rejected_at_assembly -- --nocapture
```

Expected: tests fail (either compile error or assertion failure).

- [ ] **Step 4: Add validation to `assemble_proof_packet` in `packet.rs`**

Find `pub fn assemble_proof_packet(...)` in `packet.rs`. Before any crypto work, add at the start of the function body:

```rust
// ── Input validation ─────────────────────────────────────────────────────────
for predicate in input.predicates {
    if predicate.field.is_empty() {
        return Err(ZkError::InvalidInput {
            reason: "predicate field name must not be empty",
        });
    }
    if !input.schema.fields.iter().any(|f| f.name == predicate.field) {
        return Err(ZkError::InvalidInput {
            reason: "predicate field name does not exist in the credential schema",
        });
    }
    match predicate.op {
        PredicateOp::IntegerAtLeast | PredicateOp::AgeAtLeast => {
            if predicate.threshold == 0 {
                return Err(ZkError::InvalidInput {
                    reason: "threshold must be > 0 for numeric predicates",
                });
            }
        }
        PredicateOp::TextEquals => {
            if predicate.expected_text.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
                return Err(ZkError::InvalidInput {
                    reason: "TextEquals predicate requires a non-empty expected_text",
                });
            }
        }
    }
}
```

Note: check whether `input` is the parameter name for `AssemblePacketInput` in the actual function signature — adjust `input.predicates` / `input.schema` to match the real variable name.

- [ ] **Step 5: Run tests to confirm they pass**

```
cargo test -p zk-prover empty_field_name_is_rejected_at_assembly unknown_field_name_is_rejected_at_assembly zero_threshold_integer_predicate_is_rejected_at_assembly -- --nocapture
```

Expected: all 3 PASS.

- [ ] **Step 6: Full suite**

```
cargo test --workspace --quiet
```

Expected: all tests pass.

- [ ] **Step 7: Commit**

```
git add crates/zk-core/src/error.rs crates/zk-prover/src/packet.rs
git commit -m "feat(prover): validate predicate inputs at assembly boundary — empty field, unknown field, zero threshold"
```

---

## Task 4 — FR-8 Type-Level Audit

**Goal:** Verify by test and destructuring that `PacketVerificationOutcome` contains ONLY `predicate_results: Vec<bool>` and `status: StatusCheckOutcome`, with no raw attribute values.

**Files:**
- Create: `crates/zk-verifier/tests/fr8_audit.rs`
- Audit: `zk_core::PacketVerificationOutcome` struct definition

- [ ] **Step 1: Read `PacketVerificationOutcome` definition**

```
findstr /r /s "PacketVerificationOutcome" crates\zk-core\src\
```

Confirm its fields. If it contains any `Vec<Attribute>`, raw bytes, or NIC/DOB fields, that is a FR-8 violation — fix it before proceeding by removing those fields and ensuring no public API returns them.

- [ ] **Step 2: Create `crates/zk-verifier/tests/fr8_audit.rs`**

```rust
//! FR-8 audit: verify that PacketVerificationOutcome contains only
//! predicate_results (Vec<bool>) and status (StatusCheckOutcome).
//!
//! The exhaustive struct destructuring at the end of each test is a
//! compile-time guard: if a raw-attribute field is added to
//! PacketVerificationOutcome, the destructuring pattern will fail to
//! compile, forcing a conscious review before merging.

use rand::thread_rng;
use zk_authority::issuance::issue;
use zk_authority::keys::{credential_keygen, status_keygen};
use zk_core::{
    Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema,
    PacketVerificationOutcome, Predicate, PredicateOp, StatusCheckOutcome,
    DEFAULT_STATUS_MAX_AGE_SECS,
};
use zk_prover::{assemble_proof_packet, AssemblePacketInput};
use zk_verifier::packet_verify::verify_assembled_packet;

fn setup() -> (
    zk_authority::keys::CredentialPublicKey,
    zk_authority::keys::StatusPublicKey,
    zk_core::Credential,
    CredentialSchema,
    CommitmentParams,
) {
    let mut rng = thread_rng();
    let attrs = vec![
        Attribute::Date("1990-06-15".into()),
        Attribute::Text("199900001X".into()),
        Attribute::Text("Bob".into()),
    ];
    let schema = CredentialSchema {
        fields: vec![
            AttributeFieldMeta { name: "dob".into(), range_provable: true },
            AttributeFieldMeta { name: "nic".into(), range_provable: false },
            AttributeFieldMeta { name: "name".into(), range_provable: false },
        ],
    };
    let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen");
    let cred = issue(&sk, &pk, &schema, attrs, "FR8-001", 5, &mut rng).expect("issue");
    let (_ssk, spk) = status_keygen(&mut rng);
    let params = CommitmentParams::default();
    (pk, spk, cred, schema, params)
}

#[test]
fn age_predicate_outcome_is_boolean_only() {
    // The outcome for an AgeAtLeast predicate must contain exactly one bool
    // result and a status — no raw DOB value, no attribute bytes.
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = setup();
    let nonce = [42u8; 32];

    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk, credential: &cred, schema: &schema,
            predicates: &[Predicate { field: "dob".into(), op: PredicateOp::AgeAtLeast, threshold: 18, expected_text: None }],
            nonce: &nonce, params: &params, status: None,
        },
        &mut rng,
    ).expect("assembly");

    let outcome = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS)
        .expect("verification");

    assert_eq!(outcome.predicate_results.len(), 1);
    assert!(outcome.predicate_results[0], "age >= 18 must be true for DOB 1990");
    assert_eq!(outcome.status, StatusCheckOutcome::Unknown);

    // Compile-time exhaustive guard: if PacketVerificationOutcome gains a
    // raw-attribute field, this destructuring will fail to compile.
    let PacketVerificationOutcome { predicate_results: _, status: _ } = outcome;
}

#[test]
fn text_equals_predicate_returns_boolean_not_nic_string() {
    // TextEquals proves the NIC matches without the verifier receiving the
    // actual NIC value. The outcome must only contain `true`.
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = setup();
    let nonce = [43u8; 32];

    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk, credential: &cred, schema: &schema,
            predicates: &[Predicate { field: "nic".into(), op: PredicateOp::TextEquals, threshold: 0, expected_text: Some("199900001X".into()) }],
            nonce: &nonce, params: &params, status: None,
        },
        &mut rng,
    ).expect("assembly");

    let outcome = verify_assembled_packet(&pk, &status_pk, &packet, &params, DEFAULT_STATUS_MAX_AGE_SECS)
        .expect("verification");

    assert_eq!(outcome.predicate_results.len(), 1);
    assert!(outcome.predicate_results[0], "NIC TextEquals must be true");

    // Compile-time exhaustive guard.
    let PacketVerificationOutcome { predicate_results: _, status: _ } = outcome;
}

#[test]
fn wrong_nic_text_equals_returns_false_not_the_real_nic() {
    // When the expected NIC doesn't match, the result is `false` — the
    // verifier still does not learn the actual NIC value.
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = setup();
    let nonce = [44u8; 32];

    // "WRONG-NIC" does not match "199900001X" in the credential.
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk, credential: &cred, schema: &schema,
            predicates: &[Predicate { field: "nic".into(), op: PredicateOp::TextEquals, threshold: 0, expected_text: Some("WRONG-NIC".into()) }],
            nonce: &nonce, params: &params, status: None,
        },
        &mut rng,
    );

    // Assembling with a wrong expected value may either fail at assembly
    // or succeed with a packet that fails verification. Both are acceptable.
    match packet {
        Err(_) => {
            // Assembly itself rejected the mismatch — acceptable.
        }
        Ok(p) => {
            let result = verify_assembled_packet(&pk, &status_pk, &p, &params, DEFAULT_STATUS_MAX_AGE_SECS);
            // Either verification fails (VerificationFailed) or returns false.
            match result {
                Err(zk_core::ZkError::VerificationFailed) => { /* expected */ }
                Ok(outcome) => {
                    assert!(!outcome.predicate_results[0], "wrong NIC must not match");
                }
                Err(e) => panic!("unexpected error: {:?}", e),
            }
        }
    }
}
```

- [ ] **Step 3: Run the FR-8 tests**

```
cargo test -p zk-verifier --test fr8_audit -- --nocapture
```

Expected: all 3 tests PASS. If the exhaustive destructuring fails to compile, a raw-attribute field was found — fix `PacketVerificationOutcome` before continuing.

- [ ] **Step 4: Full suite + commit**

```
cargo test --workspace --quiet
git add crates/zk-verifier/tests/fr8_audit.rs
git commit -m "test(verifier): FR-8 audit — exhaustive struct guard ensures no raw attribute values in outcome"
```

---

## Task 5 — QR Transport Edge Cases

**Goal:** Cover chunk-loss, empty payload, duplication, and out-of-order chunks for `zk-transport`.

**Files:**
- Read first: `crates/zk-transport/src/qr.rs` — understand the actual public API
- Create: `crates/zk-transport/tests/qr_edge_cases.rs`

- [ ] **Step 1: Read `qr.rs` and map the public API**

```
type crates\zk-transport\src\qr.rs
```

Identify:
- Function to split a payload into chunks/frames (its name and signature)
- Function to reassemble frames into a payload (its name and signature)
- Any `Assembler` or `Chunker` structs and their methods
- Error types for: missing chunk, invalid CRC, empty payload

Write down the exact public API before writing any test.

- [ ] **Step 2: Write `tests/qr_edge_cases.rs` using the real API**

Fill in the actual function/type names discovered in Step 1. Template structure:

```rust
//! QR transport edge-case tests (FR-7a).
//!
//! Tests: empty payload, single-frame round-trip, chunk loss,
//! chunk duplication, chunk reordering, CRC corruption.

use zk_transport::qr::{ /* fill in real exports */ };

// ─── Empty payload ────────────────────────────────────────────────────────────
#[test]
fn empty_payload_is_rejected_or_produces_zero_frames() {
    // Fill in based on actual API from qr.rs
    todo!("replace with real API — read qr.rs first");
}

// ─── Round-trip ───────────────────────────────────────────────────────────────
#[test]
fn small_payload_round_trips_in_single_frame() {
    todo!("replace with real API — read qr.rs first");
}

// ─── Chunk loss ───────────────────────────────────────────────────────────────
#[test]
fn missing_chunk_fails_reassembly_without_panic() {
    todo!("replace with real API — read qr.rs first");
}

// ─── Duplication ──────────────────────────────────────────────────────────────
#[test]
fn duplicate_chunk_does_not_corrupt_reassembly() {
    todo!("replace with real API — read qr.rs first");
}

// ─── Out-of-order ─────────────────────────────────────────────────────────────
#[test]
fn out_of_order_chunks_reassemble_correctly() {
    todo!("replace with real API — read qr.rs first");
}
```

> **Before committing:** Every `todo!()` must be replaced with real test code. Do not commit a file containing `todo!()`.

- [ ] **Step 3: Run QR edge-case tests**

```
cargo test -p zk-transport --test qr_edge_cases -- --nocapture
```

Expected: all tests PASS.

- [ ] **Step 4: Full suite + commit**

```
cargo test --workspace --quiet
git add crates/zk-transport/tests/qr_edge_cases.rs
git commit -m "test(transport): QR edge-case tests — chunk loss, duplication, out-of-order (FR-7a)"
```

---

## Suggested Next Steps After This Plan

Per `docs/todo.md` "Suggested Next Milestone":

1. ✅ **This plan** — protocol hardening + test suite
2. **Next plan** — Mobile secure storage & FFI (`mobile-secure-storage` skill)
3. **After that** — Benchmarks on target hardware (NFR-1) + cryptographic audit

## Self-Review Against Spec

| Requirement | Covered by |
|-------------|-----------|
| FR-6: nonce consumed on all paths | Task 1 |
| FR-5: tampered proof detection | Task 2 |
| FR-9: status ID mismatch | Task 2 |
| FR-2/FR-4: input validation | Task 3 |
| FR-8: no raw attributes in output | Task 4 |
| FR-7a: QR transport edge cases | Task 5 |
