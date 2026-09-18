use rand::thread_rng;
use cbor4ii::serde::{from_slice, to_vec};

use zk_core::{
    Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
    StatusCheckOutcome, ZkError, DEFAULT_STATUS_MAX_AGE_SECS,
};
use zk_authority::{
    issuance::issue,
    keys::{credential_keygen, status_keygen},
    status::sign_status,
};
use zk_prover::packet::assemble_proof_packet;
use zk_prover::AssembledPacket;
use zk_verifier::{
    nonce::NonceStore,
    packet_verify::verify_assembled_packet,
};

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
            AttributeFieldMeta { name: "name".into(), range_provable: false },
            AttributeFieldMeta { name: "dob".into(), range_provable: true },
            AttributeFieldMeta { name: "income".into(), range_provable: true },
        ],
    };

    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).expect("Authority keygen failed");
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
    let status = sign_status(&status_sk, credential_id, false, &mut rng)
        .expect("Status signing failed");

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
        &pk,
        &credential,
        &schema,
        &predicates,
        &nonce,
        &params,
        Some(&status),
        &mut rng,
    )
    .expect("Proof assembly failed");

    // =========================================================================
    // 5. Serialization & Transport (FR-7a QR Code Simulation)
    // =========================================================================
    let packet_bytes = to_vec(Vec::new(), &packet).expect("CBOR serialization failed");
    
    // Currently, our RangeProof uses a linear OR-proof which is ~O(n).
    // A fully optimized Bulletproof with Inner-Product Argument is O(log n) and ~672 bytes.
    // Therefore, our packet is currently ~11KB instead of ~2KB. 
    // For FR-7a, we either need animated QR chunking or an upgraded Bulletproofs implementation.
    println!("Serialized Proof Packet Size: {} bytes (requires animated QR / chunking until Bulletproof IPA is implemented)", packet_bytes.len());
    assert!(
        packet_bytes.len() < 20000,
        "Packet is exceptionally large: {} bytes",
        packet_bytes.len()
    );

    let received_packet: AssembledPacket = from_slice(&packet_bytes).expect("CBOR deserialization failed");

    // =========================================================================
    // 6. Verification (Verifier)
    // =========================================================================
    // First, Verifier checks and consumes the nonce to prevent replay.
    nonce_store.consume(&received_packet.nonce).expect("Nonce rejected");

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
