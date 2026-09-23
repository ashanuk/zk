use zk_transport::nfc::{InMemoryNfcChannel, NdefRecord, NdefRecordType, NfcTransport};
use zk_transport::ChallengePacket;

fn test_challenge() -> ChallengePacket {
    ChallengePacket {
        nonce: [0xAB; 32],
        predicates: vec![],
        verifier_id: "test-verifier".into(),
    }
}

#[test]
fn challenge_ndef_roundtrips() {
    let challenge = test_challenge();
    let record = NfcTransport::encode_challenge(&challenge).expect("encode");
    assert_eq!(record.record_type, NdefRecordType::Challenge);
    let decoded = NfcTransport::decode_challenge(&record).expect("decode");
    assert_eq!(decoded.nonce, challenge.nonce);
    assert_eq!(decoded.verifier_id, challenge.verifier_id);
}

#[test]
fn in_memory_channel_two_tap_flow() {
    let mut channel = InMemoryNfcChannel::new();
    let challenge = test_challenge();

    let record = NfcTransport::encode_challenge(&challenge).expect("encode");
    channel.verifier_sends(record);
    let received = channel.prover_receives().expect("prover_receives");
    assert_eq!(received.record_type, NdefRecordType::Challenge);

    let proof_record = NdefRecord {
        record_type: NdefRecordType::Proof,
        payload: vec![0x01, 0x02, 0x03],
    };
    channel.prover_sends(proof_record);
    let result = channel.verifier_receives().expect("verifier_receives");
    assert_eq!(result.record_type, NdefRecordType::Proof);
    assert_eq!(result.payload, vec![0x01, 0x02, 0x03]);
}

#[test]
fn ndef_payload_over_limit_is_rejected() {
    let oversized = vec![0u8; 33_000];
    let result = NfcTransport::encode_proof_bytes(&oversized);
    assert!(
        result.is_err(),
        "payload > 32 KB must be rejected by NFC encoder"
    );
}

#[test]
fn full_nfc_two_tap_challenge_proof_flow() {
    use rand::thread_rng;
    use zk_authority::issuance::issue;
    use zk_authority::keys::{credential_keygen, status_keygen};
    use zk_core::{
        Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
    };
    use zk_prover::packet::{assemble_proof_packet, AssemblePacketInput};
    use zk_prover::status_cache::StatusCache;
    use zk_transport::nfc::{InMemoryNfcChannel, NfcTransport};
    use zk_transport::ChallengePacket;
    use zk_verifier::{nonce::NonceStore, packet_verify::verify_assembled_packet};

    let mut rng = thread_rng();
    let params = CommitmentParams::default();

    let schema = CredentialSchema {
        fields: vec![AttributeFieldMeta {
            name: "dob".into(),
            range_provable: true,
        }],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).unwrap();
    let (_status_sk, status_pk) = status_keygen(&mut rng);

    let attrs = vec![Attribute::Date("1998-05-15".into())];
    let credential = issue(&sk, &pk, &schema, attrs, "NFC-TEST-001", 30, &mut rng).unwrap();

    let mut nonce_store = NonceStore::new();
    let nonce = nonce_store.generate(&mut rng);
    let challenge = ChallengePacket {
        nonce,
        predicates: vec![Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        }],
        verifier_id: "nfc-verifier".into(),
    };

    let mut channel = InMemoryNfcChannel::new();
    let challenge_record = NfcTransport::encode_challenge(&challenge).unwrap();
    channel.verifier_sends(challenge_record);

    let received = channel.prover_receives().unwrap();
    let decoded_challenge = NfcTransport::decode_challenge(&received).unwrap();

    // Empty status cache for this test (simulating offline/no status sync yet)
    let cache = StatusCache::new();

    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &credential,
            schema: &schema,
            predicates: &decoded_challenge.predicates,
            nonce: &decoded_challenge.nonce,
            params: &params,
            status: cache.get(&credential.id),
        },
        &mut rng,
    )
    .unwrap();

    let proof_bytes = cbor4ii::serde::to_vec(Vec::new(), &packet).unwrap();
    let proof_record = NfcTransport::encode_proof_bytes(&proof_bytes).unwrap();
    channel.prover_sends(proof_record);

    let received_proof = channel.verifier_receives().unwrap();
    let received_packet: zk_prover::AssembledPacket =
        cbor4ii::serde::from_slice(&received_proof.payload).unwrap();

    nonce_store.consume(&received_packet.nonce).unwrap();

    // Use status_pk and status_max_age_secs
    let results =
        verify_assembled_packet(&pk, &status_pk, &received_packet, &params, 86400).unwrap();

    assert_eq!(results.predicate_results.len(), 1);
    assert!(
        results.predicate_results[0],
        "age >= 18 predicate must be satisfied"
    );
}
