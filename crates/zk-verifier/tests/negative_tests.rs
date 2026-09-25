//! Negative tests: every test here exercises a case that MUST fail.
//!
//! Coverage (docs/todo.md — Testing & Assurance section):
//! - Tampered BBS+ proof elements: truncated m_hats, extra m_hats, corrupted
//!   challenge, zero A' forgery guard
//! - Corrupted aggregate range proof commitment
//! - Dangling range proof with no predicates (structural inconsistency)
//! - Status object signed for a different credential ID
//! - Expired credential
//! - Unknown nonce (never issued by the store)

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
use zk_prover::{packet::assemble_proof_packet, AssemblePacketInput};
use zk_verifier::{
    nonce::NonceStore,
    packet_verify::{verify_assembled_packet, verify_packet_consuming_nonce},
};

/// Build a minimal 3-attribute credential for testing.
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
            AttributeFieldMeta {
                name: "dob".into(),
                range_provable: true,
            },
            AttributeFieldMeta {
                name: "nic".into(),
                range_provable: false,
            },
            AttributeFieldMeta {
                name: "name".into(),
                range_provable: false,
            },
        ],
    };
    let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen");
    let cred = issue(&sk, &pk, &schema, attrs, "NEG-001", 5, &mut rng).expect("issue");
    let (_ssk, status_pk) = status_keygen(&mut rng);
    let params = CommitmentParams::default();
    (pk, status_pk, cred, schema, params)
}

fn age_pred() -> Predicate {
    Predicate {
        field: "dob".into(),
        op: PredicateOp::AgeAtLeast,
        threshold: 18,
        expected_text: None,
    }
}

// ─── BBS+ proof element tampering ────────────────────────────────────────────

#[test]
fn truncated_m_hats_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [11u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    packet.bbs_proof.m_hats.pop(); // remove one attribute response scalar

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::VerificationFailed)),
        "truncated m_hats must fail, got: {:?}",
        result
    );
}

#[test]
fn extra_m_hats_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [12u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    packet.bbs_proof.m_hats.push(Fr::rand(&mut rng)); // inject extra scalar

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::VerificationFailed)),
        "extra m_hats must fail, got: {:?}",
        result
    );
}

#[test]
fn zero_a_prime_is_rejected() {
    use ark_ec::AffineRepr;
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [16u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    packet.bbs_proof.a_prime = ark_bls12_381::G1Affine::zero();

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::VerificationFailed)),
        "zero A' must be rejected, got: {:?}",
        result
    );
}

#[test]
fn corrupted_challenge_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [17u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    packet.bbs_proof.challenge = Fr::rand(&mut rng);

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::VerificationFailed)),
        "corrupted challenge must fail, got: {:?}",
        result
    );
}

// ─── Range proof tampering ────────────────────────────────────────────────────

#[test]
fn corrupted_range_commitment_fails() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [13u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    if let Some(range) = packet.aggregate_range_proof.as_mut() {
        if let Some(c) = range.commitments.first_mut() {
            let random_scalar = Fr::rand(&mut rng);
            *c = (ark_bls12_381::G1Projective::from(*c) * random_scalar).into_affine();
        }
    }

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::VerificationFailed)),
        "corrupted range commitment must fail, got: {:?}",
        result
    );
}

#[test]
fn dangling_range_proof_with_no_predicates_fails() {
    // Packet built with an age predicate, then predicate_proofs cleared but
    // aggregate_range_proof left attached — structurally inconsistent.
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [14u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    packet.predicate_proofs.clear();
    // aggregate_range_proof is still Some — mismatch with zero predicates.

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::VerificationFailed)),
        "dangling range proof must fail, got: {:?}",
        result
    );
}

// ─── Status object mismatch ──────────────────────────────────────────────────

#[test]
fn status_object_for_different_credential_fails() {
    use zk_authority::status::sign_status;
    let mut rng = thread_rng();
    let (pk, _unused_spk, cred, schema, params) = make_cred();
    let (status_sk, status_pk) = status_keygen(&mut rng);

    // Authority signs a status for a *different* credential ID.
    let status_for_other =
        sign_status(&status_sk, "OTHER-CRED-999", false, &mut rng).expect("sign_status");
    let nonce = [15u8; 32];

    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &nonce,
            params: &params,
            status: Some(&status_for_other),
        },
        &mut rng,
    )
    .expect("assembly");

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::VerificationFailed)),
        "status for different credential must fail, got: {:?}",
        result
    );
}

// ─── Credential expiry ───────────────────────────────────────────────────────

#[test]
fn expired_credential_is_rejected() {
    use chrono::Duration;
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();
    let nonce = [18u8; 32];

    let mut packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    // Backdate the expiry by 1 second so it is definitively expired.
    packet.expires_at = Utc::now() - Duration::seconds(1);

    let result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::CredentialExpired)),
        "expired credential must be rejected, got: {:?}",
        result
    );
}

// ─── Unknown nonce ────────────────────────────────────────────────────────────

#[test]
fn unknown_nonce_rejected_before_any_crypto() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = make_cred();

    let foreign_nonce = [0xBBu8; 32]; // never issued by this store
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &[age_pred()],
            nonce: &foreign_nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("assembly");

    let mut store = NonceStore::new();
    // Deliberately do NOT issue the foreign nonce from this store.

    let result = verify_packet_consuming_nonce(
        &mut store,
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        matches!(result, Err(ZkError::InvalidNonce { .. })),
        "unknown nonce must be rejected immediately, got: {:?}",
        result
    );
}
