//! End-to-end coverage for dynamic status sync & revocation (FR-1b, FR-9).
//!
//! Exercises the full pipeline across all four crates:
//!   Authority (keygen + issue + sign_status)
//!     -> Prover (StatusCache + assemble_proof_packet)
//!     -> CBOR transport round-trip (FR-7a)
//!     -> Verifier (verify_assembled_packet)
//!
//! for the three outcomes the design settled on: a fresh, non-revoked status
//! passes; an explicitly revoked credential is rejected outright; and a
//! missing status object never blocks verification (SRS Section 4.10).

use cbor4ii::serde::{from_slice, to_vec};
use rand::thread_rng;

use zk_authority::{
    issuance::issue,
    keys::{credential_keygen, status_keygen},
    status::sign_status,
};
use zk_core::{
    Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
    StatusCheckOutcome, ZkError, DEFAULT_STATUS_MAX_AGE_SECS,
};
use zk_prover::packet::assemble_proof_packet;
use zk_prover::{AssemblePacketInput, AssembledPacket, StatusCache};
use zk_verifier::packet_verify::verify_assembled_packet;

fn setup() -> (
    zk_authority::keys::CredentialSecretKey,
    zk_authority::keys::CredentialPublicKey,
    zk_authority::keys::StatusSecretKey,
    zk_authority::keys::StatusPublicKey,
    CredentialSchema,
    zk_core::Credential,
    CommitmentParams,
) {
    let mut rng = thread_rng();
    let schema = CredentialSchema {
        fields: vec![AttributeFieldMeta {
            name: "dob".into(),
            range_provable: true,
        }],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).expect("credential keygen");
    let (status_sk, status_pk) = status_keygen(&mut rng);
    let credential = issue(
        &sk,
        &pk,
        &schema,
        vec![Attribute::Date("1990-01-01".into())],
        "CRED-STATUS-E2E",
        5,
        &mut rng,
    )
    .expect("issuance");
    let params = CommitmentParams::default();
    (sk, pk, status_sk, status_pk, schema, credential, params)
}

fn age_predicate() -> Predicate {
    Predicate {
        field: "dob".into(),
        op: PredicateOp::AgeAtLeast,
        threshold: 18,
        expected_text: None,
    }
}

#[test]
fn fresh_not_revoked_status_passes_end_to_end() {
    let mut rng = thread_rng();
    let (_sk, pk, status_sk, status_pk, schema, credential, params) = setup();

    // Authority signs a fresh "not revoked" status; Prover opportunistically
    // syncs and caches it (FR-1b).
    let status = sign_status(&status_sk, &credential.id, false, &mut rng).expect("sign_status");
    let mut cache = StatusCache::new();
    cache.store(status);

    let nonce = [1u8; 32];
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &[age_predicate()],
            nonce: &nonce,
            params: &params,
            status: cache.get(&credential.id),
        },
        &mut rng,
    )
    .expect("packet assembly");

    // Simulate QR/CBOR transport (FR-7a).
    let bytes = to_vec(Vec::new(), &packet).expect("cbor encode");
    let received: AssembledPacket = from_slice(&bytes).expect("cbor decode");

    let outcome = verify_assembled_packet(
        &pk,
        &status_pk,
        &received,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    )
    .expect("verification must succeed");

    assert!(
        outcome.predicate_results[0],
        "age predicate must be satisfied"
    );
    assert_eq!(outcome.status, StatusCheckOutcome::Fresh);
}

#[test]
fn revoked_status_rejects_end_to_end() {
    let mut rng = thread_rng();
    let (_sk, pk, status_sk, status_pk, schema, credential, params) = setup();

    // Authority flags the credential as revoked (e.g. lost-phone hotline report).
    let status = sign_status(&status_sk, &credential.id, true, &mut rng).expect("sign_status");
    let mut cache = StatusCache::new();
    cache.store(status);

    let nonce = [2u8; 32];
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &[age_predicate()],
            nonce: &nonce,
            params: &params,
            status: cache.get(&credential.id),
        },
        &mut rng,
    )
    .expect("packet assembly");

    let bytes = to_vec(Vec::new(), &packet).expect("cbor encode");
    let received: AssembledPacket = from_slice(&bytes).expect("cbor decode");

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &received,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );

    assert!(
        matches!(result, Err(ZkError::CredentialRevoked)),
        "a valid BBS+ proof over a revoked credential must still be rejected"
    );
}

#[test]
fn missing_status_does_not_block_offline_verification() {
    let mut rng = thread_rng();
    let (_sk, pk, _status_sk, status_pk, schema, credential, params) = setup();

    // Prover has never had connectivity to sync a status object (pure FR-7a
    // offline use) — the cache is empty.
    let cache = StatusCache::new();

    let nonce = [3u8; 32];
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &[age_predicate()],
            nonce: &nonce,
            params: &params,
            status: cache.get(&credential.id),
        },
        &mut rng,
    )
    .expect("packet assembly");

    let bytes = to_vec(Vec::new(), &packet).expect("cbor encode");
    let received: AssembledPacket = from_slice(&bytes).expect("cbor decode");

    let outcome = verify_assembled_packet(
        &pk,
        &status_pk,
        &received,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    )
    .expect("missing status must not block verification per SRS 4.10");

    assert!(
        outcome.predicate_results[0],
        "age predicate must still be satisfied"
    );
    assert_eq!(outcome.status, StatusCheckOutcome::Unknown);
}
