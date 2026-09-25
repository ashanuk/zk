use cbor4ii::serde::{from_slice, to_vec};
use rand::thread_rng;

use zk_authority::{
    issuance::{issue, issue_with_device_key, DeviceIssuanceInput},
    keys::{credential_keygen, status_keygen},
    status::sign_status,
};
use zk_core::{
    Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
    StatusCheckOutcome, ZkError, DEFAULT_STATUS_MAX_AGE_SECS,
};
use zk_prover::packet::{assemble_proof_packet, assemble_proof_packet_with_device};
use zk_prover::{AssemblePacketInput, AssembledPacket, DeviceSecretKey};
use zk_verifier::{nonce::NonceStore, packet_verify::verify_assembled_packet};

#[test]
fn test_end_to_end_lifecycle() {
    let mut rng = thread_rng();
    let params = CommitmentParams::default();

    // =========================================================================
    // 1. Setup & Key Generation (Authority)
    // =========================================================================
    // We define a schema with 3 attributes: Name, DOB, Income
    let schema = CredentialSchema {
        fields: vec![
            AttributeFieldMeta {
                name: "name".into(),
                range_provable: false,
            },
            AttributeFieldMeta {
                name: "dob".into(),
                range_provable: true,
            },
            AttributeFieldMeta {
                name: "income".into(),
                range_provable: true,
            },
        ],
    };

    let (sk, pk) =
        credential_keygen(schema.fields.len(), &mut rng).expect("Authority keygen failed");
    let (status_sk, status_pk) = status_keygen(&mut rng);

    // =========================================================================
    // 2. Issuance (Authority -> User)
    // =========================================================================
    // The user's true attributes.
    // DOB is 1995-08-20, Income is $75,000.
    let user_attributes = vec![
        Attribute::Text("Alice Smith".into()),
        Attribute::Date("1995-08-20".into()),
        Attribute::Integer(75_000),
    ];

    let credential_id = "CRED-999";
    let expires_in_days = 30;

    let credential = issue(
        &sk,
        &pk,
        &schema,
        user_attributes,
        credential_id,
        expires_in_days,
        &mut rng,
    )
    .expect("Credential issuance failed");

    // =========================================================================
    // 2b. Dynamic Status Sync (Authority -> User, FR-1b/FR-9)
    // =========================================================================
    // The Authority signs a status object saying this credential is not
    // revoked. The Prover opportunistically fetches and caches it.
    let status =
        sign_status(&status_sk, credential_id, false, &mut rng).expect("Status signing failed");

    // =========================================================================
    // 3. Challenge Generation (Verifier)
    // =========================================================================
    let mut nonce_store = NonceStore::new();
    let nonce = nonce_store.generate(&mut rng);

    // =========================================================================
    // 4. Proof Generation (User/Prover)
    // =========================================================================
    // The Verifier asks for: age >= 21 AND income >= 50,000
    let predicates = vec![
        Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 21,
            expected_text: None,
        },
        Predicate {
            field: "income".into(),
            op: PredicateOp::IntegerAtLeast,
            threshold: 50_000,
            expected_text: None,
        },
        Predicate {
            field: "name".into(),
            op: PredicateOp::TextEquals,
            threshold: 0,
            expected_text: Some("Alice Smith".into()),
        },
    ];

    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &predicates,
            nonce: &nonce,
            params: &params,
            status: Some(&status),
        },
        &mut rng,
    )
    .expect("Proof assembly failed");

    // =========================================================================
    // 5. Serialization & Transport (FR-7a QR Code Simulation)
    // =========================================================================
    let packet_bytes = to_vec(Vec::new(), &packet).expect("CBOR serialization failed");

    // This packet carries a status object (FR-1b/FR-9) on top of the
    // device-binding and range-proof payload, so the budget is the actual
    // single-frame QR physical capacity from ADR-0001 (Version 40, EC-L:
    // ~2953 bytes), not the narrower per-feature target each branch tested
    // against in isolation.
    assert!(
        packet_bytes.len() < 2953,
        "Proof packet exceeds the single-frame QR capacity: {} bytes",
        packet_bytes.len()
    );

    let received_packet: AssembledPacket =
        from_slice(&packet_bytes).expect("CBOR deserialization failed");

    // =========================================================================
    // 6. Verification (Verifier)
    // =========================================================================
    // First, Verifier checks and consumes the nonce to prevent replay.
    nonce_store
        .consume(&received_packet.nonce)
        .expect("Nonce rejected");

    // Then, Verifier verifies the cryptographic proofs and the dynamic status.
    let outcome = verify_assembled_packet(
        &pk,
        &status_pk,
        &received_packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    )
    .expect("Verification must succeed");

    assert_eq!(outcome.predicate_results.len(), 3);
    assert!(outcome.predicate_results[0], "DOB predicate should pass");
    assert!(outcome.predicate_results[1], "Income predicate should pass");
    assert!(outcome.predicate_results[2], "Name predicate should pass");
    assert!(
        outcome.status == StatusCheckOutcome::Fresh,
        "freshly-synced, non-revoked status must report Fresh"
    );

    // =========================================================================
    // 7. Replay Prevention Check
    // =========================================================================
    // If the attacker captures `packet_bytes` and resubmits it, the NonceStore
    // should reject it.
    let replay_result = nonce_store.consume(&received_packet.nonce);
    assert!(
        matches!(replay_result, Err(ZkError::InvalidNonce { .. })),
        "Replay attack was not prevented!"
    );
}

#[test]
fn device_bound_proof_rejects_wrong_public_key() {
    let mut rng = thread_rng();
    let params = CommitmentParams::default();
    let schema = CredentialSchema {
        fields: vec![
            AttributeFieldMeta {
                name: "name".into(),
                range_provable: false,
            },
            AttributeFieldMeta {
                name: "device_pk".into(),
                range_provable: false,
            },
        ],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).expect("keygen");
    let (_status_sk, status_pk) = status_keygen(&mut rng);
    let device_key = DeviceSecretKey::generate(&mut rng);
    let credential = issue_with_device_key(
        DeviceIssuanceInput {
            sk: &sk,
            pk: &pk,
            schema: &schema,
            attributes: vec![Attribute::Text("Alice".into())],
            device_public_key: &device_key.public_key(),
            holder_id: "DEVICE-CRED",
            validity_years: 5,
        },
        &mut rng,
    )
    .expect("issue_with_device_key must succeed");
    let nonce = [19u8; 32];
    let mut packet = assemble_proof_packet_with_device(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &[],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &device_key,
        &mut rng,
    )
    .expect("device-bound proof");
    assert!(verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS
    )
    .is_ok());

    let wrong_key = DeviceSecretKey::generate(&mut rng);
    packet.device_proof.as_mut().unwrap().public_key = wrong_key.public_key();
    assert!(verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS
    )
    .is_err());
}

#[test]
fn device_binding_rejects_attacker_with_fresh_schnorr_proof() {
    // This test exercises the hardest attacker path: instead of naively swapping
    // the public_key field (which is rejected at the commitment mismatch check,
    // step 4), the attacker assembles a *complete and internally consistent*
    // proof for their own device key.
    //
    // The attacker is rejected at step 5 (verify_linking_proof) because the
    // BBS+ proof was generated for the *legitimate* device key attribute, which
    // was Authority-signed into the credential. The attacker's linking_proof
    // commits to a different scalar, which breaks the BBS+ binding.
    let mut rng = thread_rng();
    let params = CommitmentParams::default();
    let schema = CredentialSchema {
        fields: vec![
            AttributeFieldMeta {
                name: "name".into(),
                range_provable: false,
            },
            AttributeFieldMeta {
                name: "device_pk".into(),
                range_provable: false,
            },
        ],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).expect("keygen");
    let (_status_sk, status_pk) = status_keygen(&mut rng);

    // Authority issues a credential binding the *legitimate* device key.
    let legitimate_key = DeviceSecretKey::generate(&mut rng);
    let credential = issue_with_device_key(
        DeviceIssuanceInput {
            sk: &sk,
            pk: &pk,
            schema: &schema,
            attributes: vec![Attribute::Text("Alice".into())],
            device_public_key: &legitimate_key.public_key(),
            holder_id: "DEVICE-CRED",
            validity_years: 5,
        },
        &mut rng,
    )
    .expect("issue_with_device_key must succeed");

    let nonce = [21u8; 32];

    // Sanity: the legitimate prover can verify.
    let legit_packet = assemble_proof_packet_with_device(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &[],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &legitimate_key,
        &mut rng,
    )
    .expect("legitimate device-bound proof");
    assert!(
        verify_assembled_packet(
            &pk,
            &status_pk,
            &legit_packet,
            &params,
            DEFAULT_STATUS_MAX_AGE_SECS
        )
        .is_ok(),
        "legitimate packet must verify"
    );

    // Attacker: generates their own device key and assembles a fully valid,
    // internally-consistent proof for it. The attacker does NOT have access to
    // the Authority-signed credential, so they re-use the victim's credential
    // blob but supply their own device secret key.
    let attacker_key = DeviceSecretKey::generate(&mut rng);
    let attacker_packet = assemble_proof_packet_with_device(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &[],
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &attacker_key,
        &mut rng,
    )
    .expect("attacker packet assembly must not error locally");

    // Rejected: the BBS+ proof was generated for the legitimate key's scalar.
    // The attacker's linking_proof.commitment encodes a different scalar, so
    // verify_linking_proof fails regardless of the Schnorr proof's validity.
    assert!(
        verify_assembled_packet(
            &pk,
            &status_pk,
            &attacker_packet,
            &params,
            DEFAULT_STATUS_MAX_AGE_SECS
        )
        .is_err(),
        "attacker with a fresh Schnorr proof for their own key must be rejected"
    );
}

// ============================================================================
// verify_packet_consuming_nonce — atomic nonce + verify (FR-6)
// ============================================================================

fn setup_simple() -> (
    zk_authority::keys::CredentialPublicKey,
    zk_authority::keys::StatusPublicKey,
    zk_core::Credential,
    zk_core::CredentialSchema,
    zk_core::CommitmentParams,
) {
    let mut rng = thread_rng();
    let attrs = vec![
        Attribute::Date("1998-05-15".into()),
        Attribute::Text("199812345V".into()),
        Attribute::Text("Alice".into()),
    ];
    let schema = zk_core::CredentialSchema {
        fields: vec![
            zk_core::AttributeFieldMeta {
                name: "dob".into(),
                range_provable: true,
            },
            zk_core::AttributeFieldMeta {
                name: "nic".into(),
                range_provable: false,
            },
            zk_core::AttributeFieldMeta {
                name: "name".into(),
                range_provable: false,
            },
        ],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).expect("keygen");
    let cred = zk_authority::issuance::issue(&sk, &pk, &schema, attrs, "ATOMIC-001", 5, &mut rng)
        .expect("issue");
    let (_ssk, status_pk) = status_keygen(&mut rng);
    let params = CommitmentParams::default();
    (pk, status_pk, cred, schema, params)
}

#[test]
fn verify_packet_consuming_nonce_rejects_replay() {
    let mut rng = thread_rng();
    let (pk, status_pk, cred, schema, params) = setup_simple();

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
    let result1 = zk_verifier::packet_verify::verify_packet_consuming_nonce(
        &mut store,
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );
    assert!(
        result1.is_ok(),
        "first verification must succeed: {:?}",
        result1
    );

    // Second call with the same packet (same nonce) must fail with InvalidNonce.
    let result2 = zk_verifier::packet_verify::verify_packet_consuming_nonce(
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
    let (pk, status_pk, cred, schema, params) = setup_simple();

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

    // Corrupt the BBS proof so crypto verification fails.
    packet.bbs_proof.challenge = ark_bls12_381::Fr::from(0u64);

    // First call: bad proof → VerificationFailed, nonce must still be consumed.
    let result1 = zk_verifier::packet_verify::verify_packet_consuming_nonce(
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

    // Second call: nonce must already be consumed — even after a failed attempt.
    let result2 = zk_verifier::packet_verify::verify_packet_consuming_nonce(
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
