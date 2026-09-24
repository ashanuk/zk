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
    let payload = NfcTransport::decode_proof_bytes(&result).expect("decode_proof_bytes");
    assert_eq!(payload, &[0x01, 0x02, 0x03]);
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
fn empty_proof_payload_is_rejected() {
    let result = NfcTransport::encode_proof_bytes(&[]);
    assert_eq!(
        result.unwrap_err(),
        zk_transport::nfc::NfcError::EmptyPayload
    );

    let empty_record = NdefRecord {
        record_type: NdefRecordType::Proof,
        payload: vec![],
    };
    let decode_result = NfcTransport::decode_proof_bytes(&empty_record);
    assert_eq!(
        decode_result.unwrap_err(),
        zk_transport::nfc::NfcError::EmptyPayload
    );
}

#[test]
fn wrong_record_type_returns_error() {
    use zk_transport::nfc::NfcError;

    let challenge = test_challenge();
    let challenge_record = NfcTransport::encode_challenge(&challenge).unwrap();

    // Trying to decode challenge as proof
    let proof_decode_err = NfcTransport::decode_proof_bytes(&challenge_record);
    assert!(matches!(
        proof_decode_err,
        Err(NfcError::WrongType {
            expected: NdefRecordType::Proof,
            actual: NdefRecordType::Challenge,
        })
    ));

    // Trying to decode proof as challenge
    let proof_record = NfcTransport::encode_proof_bytes(&[0x42]).unwrap();
    let challenge_decode_err = NfcTransport::decode_challenge(&proof_record);
    assert!(matches!(
        challenge_decode_err,
        Err(NfcError::WrongType {
            expected: NdefRecordType::Challenge,
            actual: NdefRecordType::Proof,
        })
    ));
}

#[test]
fn empty_channel_receives_return_error() {
    use zk_transport::nfc::NfcError;

    let mut channel = InMemoryNfcChannel::new();
    assert_eq!(channel.has_verifier_message(), false);
    assert_eq!(channel.has_prover_message(), false);

    assert!(matches!(channel.prover_receives(), Err(NfcError::Empty)));
    assert!(matches!(channel.verifier_receives(), Err(NfcError::Empty)));
}

#[test]
fn corrupt_cbor_challenge_fails_decode() {
    use zk_transport::nfc::NfcError;

    let corrupt_record = NdefRecord {
        record_type: NdefRecordType::Challenge,
        payload: vec![0xFF, 0xFE, 0x00],
    };
    let err = NfcTransport::decode_challenge(&corrupt_record);
    assert!(matches!(err, Err(NfcError::Cbor(_))));
}

#[test]
fn channel_inspection_helpers_reflect_state() {
    let mut channel = InMemoryNfcChannel::new();
    assert!(!channel.has_verifier_message());
    assert!(!channel.has_prover_message());

    let challenge = test_challenge();
    let challenge_record = NfcTransport::encode_challenge(&challenge).unwrap();
    channel.verifier_sends(challenge_record);

    assert!(channel.has_verifier_message());
    assert!(!channel.has_prover_message());

    let _ = channel.prover_receives().unwrap();
    assert!(!channel.has_verifier_message());

    let proof_record = NfcTransport::encode_proof_bytes(&[0x10, 0x20]).unwrap();
    channel.prover_sends(proof_record);

    assert!(channel.has_prover_message());
    let _ = channel.verifier_receives().unwrap();
    assert!(!channel.has_prover_message());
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
    let proof_payload = NfcTransport::decode_proof_bytes(&received_proof).unwrap();
    let received_packet: zk_prover::AssembledPacket =
        cbor4ii::serde::from_slice(proof_payload).unwrap();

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
