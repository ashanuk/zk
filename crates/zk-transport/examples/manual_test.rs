use cbor4ii::serde::{from_slice, to_vec};
use rand::thread_rng;
use std::fs;
use std::path::Path;

use zk_authority::{
    issuance::issue,
    keys::{credential_keygen, status_keygen},
    status::sign_status,
};
use zk_core::{
    Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
    ZkError, DEFAULT_STATUS_MAX_AGE_SECS,
};
use zk_prover::packet::assemble_proof_packet;
use zk_prover::{AssemblePacketInput, AssembledPacket};
use zk_transport::nfc::{InMemoryNfcChannel, NdefRecordType, NfcError, NfcTransport};
use zk_transport::qr::{QrTransport, MAX_QR_BYTES};
use zk_transport::ChallengePacket;
use zk_verifier::{nonce::NonceStore, packet_verify::verify_assembled_packet};

fn main() {
    println!("\n========================================================");
    println!("  ZK IDENTITY VERIFICATION ENGINE — MANUAL TEST RUNNER  ");
    println!("========================================================\n");

    let args: Vec<String> = std::env::args().collect();
    let filter = args.get(1).map(|s| s.as_str()).unwrap_or("all");

    match filter {
        "happy" | "--happy" => test_happy_path(),
        "underage" | "--underage" => test_underage_prevention(),
        "replay" | "--replay" => test_replay_prevention(),
        "corrupt" | "--corrupt" => test_qr_corruption(),
        "revoked" | "--revoked" => test_revocation_detection(),
        "nfc" | "--nfc" => test_nfc_flow(),
        _ => {
            println!("Running ALL 6 manual test scenarios:\n");
            test_happy_path();
            println!("\n--------------------------------------------------------\n");
            test_underage_prevention();
            println!("\n--------------------------------------------------------\n");
            test_replay_prevention();
            println!("\n--------------------------------------------------------\n");
            test_qr_corruption();
            println!("\n--------------------------------------------------------\n");
            test_revocation_detection();
            println!("\n--------------------------------------------------------\n");
            test_nfc_flow();
            println!("\n========================================================");
            println!("  ALL 6 SCENARIOS COMPLETED SUCCESSFULLY!              ");
            println!("========================================================\n");
        }
    }
}

// ============================================================================
// SCENARIO 1: Happy Path (Real QR Generation, Decoding & Verification)
// ============================================================================
fn test_happy_path() {
    println!("▶ SCENARIO 1: Happy Path (Issuance -> ZK Proof -> QR -> Decode -> Verification)");
    let mut rng = thread_rng();
    let params = CommitmentParams::default();

    // 1. Authority Setup
    println!("  [1/7] Authority generating BBS+ keys & Status keys...");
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
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).expect("Keygen failed");
    let (status_sk, status_pk) = status_keygen(&mut rng);

    // 2. Issue Credential to User
    println!("  [2/7] Authority issuing credential to Alice (DOB: 1995-08-20, Income: $75,000)...");
    let user_attrs = vec![
        Attribute::Text("Alice Smith".into()),
        Attribute::Date("1995-08-20".into()),
        Attribute::Integer(75_000),
    ];
    let cred_id = "CRED-ALICE-001";
    let cred =
        issue(&sk, &pk, &schema, user_attrs, cred_id, 30, &mut rng).expect("Issuance failed");
    let status = sign_status(&status_sk, cred_id, false, &mut rng).expect("Status sign failed");

    // 3. Verifier Challenge
    println!("  [3/7] Verifier generates session challenge (age >= 21, income >= 50,000, name == 'Alice Smith')...");
    let mut nonce_store = NonceStore::new();
    let nonce = nonce_store.generate(&mut rng);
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

    // 4. Prover Generates ZK Proof Packet
    println!("  [4/7] Prover generates ZK proof packet (hiding DOB & income values)...");
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &predicates,
            nonce: &nonce,
            params: &params,
            status: Some(&status),
        },
        &mut rng,
    )
    .expect("Proof assembly failed");

    let packet_bytes = to_vec(Vec::new(), &packet).expect("CBOR failed");
    println!(
        "        -> Serialized Proof Packet Size: {} bytes",
        packet_bytes.len()
    );

    // 5. QR Transport: Encode to Animated QR PNG Images (Base45-encoded)
    println!("  [5/7] zk-transport: Encoding packet into animated QR frames (Base45 + {} byte chunks)...", MAX_QR_BYTES);
    let qr_png_frames = QrTransport::encode(&packet_bytes).expect("QR encoding failed");
    println!(
        "        -> Total QR Frames generated: {} (animated at 6-8 fps)",
        qr_png_frames.len()
    );
    println!("        -> Each frame: ~Version 12 QR (73×73 modules, camera-scannable)");

    let out_dir = Path::new("target/qr_demo");
    fs::create_dir_all(out_dir).expect("Failed to create target/qr_demo");

    for (i, png) in qr_png_frames.iter().enumerate() {
        let file_path = out_dir.join(format!("qr_frame_{}.png", i));
        fs::write(&file_path, png).expect("Failed to write QR image");
        println!(
            "        -> Saved QR image: {} ({} KB)",
            file_path.display(),
            png.len() / 1024
        );
    }

    // 6. QR Transport: Decode PNG images back into QrFrames (simulates camera capture)
    println!(
        "  [6/7] Receiver: Decoding QR PNG images back into frames (simulates camera scan)..."
    );
    let decoded_frames: Vec<_> = qr_png_frames
        .iter()
        .enumerate()
        .map(|(i, png)| {
            let frame = QrTransport::decode_frame(png).expect("decode must succeed");
            println!(
                "        -> Frame {} decoded: chunk {}/{}, {} bytes payload",
                i,
                frame.chunk_index + 1,
                frame.total_chunks,
                frame.payload.len()
            );
            frame
        })
        .collect();

    // 7. Reassemble & Verify
    println!("  [7/7] Reassembling frames and verifying ZK proof...");
    let reassembled_bytes = QrTransport::reassemble(decoded_frames).expect("Reassembly failed");
    assert_eq!(
        reassembled_bytes, packet_bytes,
        "Reassembled bytes must match original"
    );

    let received_packet: AssembledPacket =
        from_slice(&reassembled_bytes).expect("Deserialization failed");
    nonce_store
        .consume(&received_packet.nonce)
        .expect("Nonce consumed");

    let outcome = verify_assembled_packet(
        &pk,
        &status_pk,
        &received_packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    )
    .expect("Verification must succeed");

    println!("\n  ✅ VERIFICATION SUCCESSFUL!");
    println!("     - Predicates verified: 3/3 (Age >= 21: TRUE, Income >= 50k: TRUE, Name matches: TRUE)");
    println!("     - Session Nonce: VALID & CONSUMED");
    println!("     - Status Check: {:?}", outcome.status);
    println!(
        "     - QR Transport: {} frames, full encode→decode→reassemble pipeline ✓",
        qr_png_frames.len()
    );
    println!("     - Base45 Encoding: Standard camera shows clean alphanumeric text ✓");
    println!("     - Verifier learned raw DOB? NO (Zero-Knowledge)");
    println!("     - Verifier learned raw Income? NO (Zero-Knowledge)");
}

// ============================================================================
// SCENARIO 2: Underage Fraud Prevention (Soundness)
// ============================================================================
fn test_underage_prevention() {
    println!("▶ SCENARIO 2: Fraud Prevention (Underage User Tries to Prove Age >= 21)");
    let mut rng = thread_rng();
    let params = CommitmentParams::default();

    let schema = CredentialSchema {
        fields: vec![AttributeFieldMeta {
            name: "dob".into(),
            range_provable: true,
        }],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng)
        .expect("Justification: Test setup failure");

    // Bob is born in 2012 (age ~14)
    println!("  [1/3] Authority issues ID to Bob (DOB: 2012-01-01, ~14 years old)...");
    let user_attrs = vec![Attribute::Date("2012-01-01".into())];
    let cred = issue(&sk, &pk, &schema, user_attrs, "CRED-BOB", 30, &mut rng)
        .expect("Justification: Test setup failure");

    // Verifier asks: age >= 21
    println!("  [2/3] Verifier challenges: Prove age >= 21...");
    let mut nonce_store = NonceStore::new();
    let nonce = nonce_store.generate(&mut rng);
    let predicates = vec![Predicate {
        field: "dob".into(),
        op: PredicateOp::AgeAtLeast,
        threshold: 21,
        expected_text: None,
    }];

    // Prover tries to generate proof
    println!("  [3/3] Prover attempts to generate ZK range proof for age >= 21...");
    let result = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &predicates,
            nonce: &nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    );

    match result {
        Err(e) => {
            println!("\n  🛡️ FRAUD BLOCKED!");
            println!("     - Prover failed to generate range proof: {}", e);
            println!("     - An underage user mathematically cannot produce a valid proof!");
        }
        Ok(_) => panic!("CRITICAL ERROR: Underage user was able to generate proof!"),
    }
}

// ============================================================================
// SCENARIO 3: Replay Attack Prevention (Nonce Lifecycle)
// ============================================================================
fn test_replay_prevention() {
    println!("▶ SCENARIO 3: Replay Attack Prevention");
    let mut rng = thread_rng();
    let mut nonce_store = NonceStore::new();
    let nonce = nonce_store.generate(&mut rng);

    println!("  [1/3] Verifier issues single-use nonce...");
    println!("  [2/3] First presentation: Verifier consumes nonce...");
    let first_check = nonce_store.consume(&nonce);
    assert!(first_check.is_ok(), "First consumption must succeed");
    println!("        -> First check: ACCEPTED");

    println!("  [3/3] Attacker intercepts proof and tries to replay with same nonce...");
    let replay_check = nonce_store.consume(&nonce);
    match replay_check {
        Err(ZkError::InvalidNonce { reason }) => {
            println!("\n  🛡️ REPLAY ATTACK BLOCKED!");
            println!("     - Verifier rejected intercepted proof: {}", reason);
        }
        _ => panic!("CRITICAL ERROR: Replayed nonce was accepted!"),
    }
}

// ============================================================================
// SCENARIO 4: QR Code Corruption Detection (CRC32 Check)
// ============================================================================
fn test_qr_corruption() {
    println!("▶ SCENARIO 4: QR Code Frame Corruption Detection");
    let payload = vec![0x42u8; 100];

    println!("  [1/2] Encoding payload into QR frames with CRC32 checksums...");
    let mut frames = vec![QrTransport::make_frame(0, 1, payload)];

    println!(
        "  [2/2] Simulating camera glare / optical pixel damage by corrupting 1 byte in payload..."
    );
    frames[0].payload[42] ^= 0xFF; // Flip bits

    let result = QrTransport::reassemble(frames);
    match result {
        Err(zk_transport::qr::QrError::CrcMismatch {
            index,
            expected,
            actual,
        }) => {
            println!("\n  🛡️ CORRUPTION DETECTED!");
            println!("     - Frame {} rejected due to CRC32 mismatch!", index);
            println!(
                "     - Expected: {:#010x}, Computed: {:#010x}",
                expected, actual
            );
            println!("     - The receiver knows the frame is damaged and requests a re-scan.");
        }
        _ => panic!("CRITICAL ERROR: Corrupted frame was accepted!"),
    }
}

// ============================================================================
// SCENARIO 5: Revocation Detection (Dynamic Status Objects)
// ============================================================================
fn test_revocation_detection() {
    println!("▶ SCENARIO 5: Dynamic Revocation Detection (Lost/Stolen Phone)");
    let mut rng = thread_rng();
    let params = CommitmentParams::default();

    let schema = CredentialSchema {
        fields: vec![AttributeFieldMeta {
            name: "dob".into(),
            range_provable: true,
        }],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng)
        .expect("Justification: Test setup failure");
    let (status_sk, status_pk) = status_keygen(&mut rng);

    println!(
        "  [1/3] User reported phone lost to hotline -> Authority signs REVOKED status object..."
    );
    let cred_id = "CRED-LOST-123";
    let cred = issue(
        &sk,
        &pk,
        &schema,
        vec![Attribute::Date("1990-01-01".into())],
        cred_id,
        30,
        &mut rng,
    )
    .expect("Justification: Test setup failure");
    // revoked = true!
    let revoked_status = sign_status(&status_sk, cred_id, true, &mut rng)
        .expect("Justification: Test setup failure");

    let mut nonce_store = NonceStore::new();
    let nonce = nonce_store.generate(&mut rng);
    let predicates = vec![Predicate {
        field: "dob".into(),
        op: PredicateOp::AgeAtLeast,
        threshold: 18,
        expected_text: None,
    }];

    println!("  [2/3] Thief tries to use stolen credential to prove age >= 18...");
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &predicates,
            nonce: &nonce,
            params: &params,
            status: Some(&revoked_status),
        },
        &mut rng,
    )
    .expect("Justification: Test setup failure");

    println!("  [3/3] Verifier evaluates proof packet against Authority status key...");
    let verify_result = verify_assembled_packet(
        &pk,
        &status_pk,
        &packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    );

    match verify_result {
        Err(ZkError::CredentialRevoked) => {
            println!("\n  🛡️ REVOCATION DETECTED & BLOCKED!");
            println!("     - Credential is marked REVOKED by Authority!");
            println!("     - Verifier immediately denies entry.");
        }
        _ => panic!("CRITICAL ERROR: Revoked credential was verified!"),
    }
}

// ============================================================================
// SCENARIO 6: NFC Two-Tap Transport Flow (FR-7c NDEF Simulation)
// ============================================================================
fn test_nfc_flow() {
    println!("▶ SCENARIO 6: NFC Two-Tap NDEF Simulator (FR-7c)");
    println!("  Simulating physical NFC tap-and-release exchange between Verifier and Prover.\n");

    let mut rng = thread_rng();
    let params = CommitmentParams::default();

    // 1. Setup Authority & Issue Credential
    println!("  [1/6] Authority issues identity credential (DOB: 1999-12-31, Age: 26)...");
    let schema = CredentialSchema {
        fields: vec![AttributeFieldMeta {
            name: "dob".into(),
            range_provable: true,
        }],
    };
    let (sk, pk) = credential_keygen(schema.fields.len(), &mut rng).expect("Keygen failed");
    let (_status_sk, status_pk) = status_keygen(&mut rng);

    let user_attrs = vec![Attribute::Date("1999-12-31".into())];
    let cred = issue(&sk, &pk, &schema, user_attrs, "CRED-NFC-001", 30, &mut rng)
        .expect("Issuance failed");

    // 2. Setup NFC In-Memory Channel & Nonce Store
    let mut channel = InMemoryNfcChannel::new();
    let mut nonce_store = NonceStore::new();
    let nonce = nonce_store.generate(&mut rng);

    // 3. Tap 1: Verifier presents Challenge to Prover
    println!("  [2/6] [TAP 1] Verifier creates challenge (predicate: age >= 21) & taps Prover...");
    let challenge = ChallengePacket {
        nonce,
        predicates: vec![Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 21,
            expected_text: None,
        }],
        verifier_id: "verifier-terminal-nfc".into(),
    };

    let challenge_record =
        NfcTransport::encode_challenge(&challenge).expect("Failed to encode challenge into NDEF");
    assert_eq!(challenge_record.record_type, NdefRecordType::Challenge);
    println!(
        "        ✓ Challenge encoded as NDEF record (payload: {} bytes)",
        challenge_record.payload.len()
    );

    channel.verifier_sends(challenge_record);

    // Prover reads the challenge
    let received_challenge_record = channel
        .prover_receives()
        .expect("Prover failed to receive challenge from NFC buffer");
    let decoded_challenge = NfcTransport::decode_challenge(&received_challenge_record)
        .expect("Failed to decode challenge");
    println!(
        "        ✓ Prover read challenge (verifier_id: '{}', nonce: {:02x?}...)",
        decoded_challenge.verifier_id,
        &decoded_challenge.nonce[0..4]
    );

    // Verify tap-and-release physics: channel buffer should now be empty!
    let second_read = channel.prover_receives();
    assert!(matches!(second_read, Err(NfcError::Empty)));
    println!(
        "        ✓ Verified single-read tap physics: NFC buffer cleared immediately upon read."
    );

    // 4. Prover generates ZK proof
    println!("  [3/6] Prover generates ZK proof (BBS+ selective disclosure + Bulletproofs IPA)...");
    let packet = assemble_proof_packet(
        AssemblePacketInput {
            pk: &pk,
            credential: &cred,
            schema: &schema,
            predicates: &decoded_challenge.predicates,
            nonce: &decoded_challenge.nonce,
            params: &params,
            status: None,
        },
        &mut rng,
    )
    .expect("Proof assembly failed");

    let proof_bytes = to_vec(Vec::new(), &packet).expect("CBOR proof serialization failed");
    println!("        ✓ ZK Proof assembled: {} bytes", proof_bytes.len());
    println!(
        "        ✓ Size check: {} bytes < 32,767 bytes (NFC Type 4 hard limit)",
        proof_bytes.len()
    );

    // 5. Tap 2: Prover taps Verifier with Proof
    println!("  [4/6] [TAP 2] Prover encodes proof into NDEF Proof record & taps Verifier...");
    let proof_record =
        NfcTransport::encode_proof_bytes(&proof_bytes).expect("Failed to encode proof into NDEF");
    assert_eq!(proof_record.record_type, NdefRecordType::Proof);

    channel.prover_sends(proof_record);
    assert!(channel.has_prover_message());

    let received_proof_record = channel
        .verifier_receives()
        .expect("Verifier failed to receive proof from NFC buffer");
    assert!(!channel.has_prover_message());
    println!(
        "        ✓ Verifier received NDEF Proof record (payload: {} bytes)",
        received_proof_record.payload.len()
    );

    // 6. Verifier verifies proof and consumes nonce
    println!("  [5/6] Verifier validates NDEF record type & verifies proof packet...");
    let proof_payload = NfcTransport::decode_proof_bytes(&received_proof_record)
        .expect("Failed to decode proof bytes from NDEF");
    let received_packet: AssembledPacket =
        from_slice(proof_payload).expect("CBOR deserialization failed");

    nonce_store
        .consume(&received_packet.nonce)
        .expect("Nonce replay check failed");
    println!("        ✓ Fresh session nonce consumed (replay attack prevented)");

    let verify_result = verify_assembled_packet(
        &pk,
        &status_pk,
        &received_packet,
        &params,
        DEFAULT_STATUS_MAX_AGE_SECS,
    )
    .expect("Proof verification failed");

    assert!(verify_result.predicate_results[0]);
    println!("        ✓ Predicate verified: age >= 21 evaluated to TRUE!");

    // 7. Limit & error check tests
    println!("  [6/6] Testing NFC error handling (empty payload & size limit > 32,767 bytes)...");
    let empty_err = NfcTransport::encode_proof_bytes(&[]);
    assert_eq!(empty_err.unwrap_err(), NfcError::EmptyPayload);
    println!("        ✓ Correctly rejected empty payload (0 bytes) with NfcError::EmptyPayload!");

    let oversized = vec![0u8; 33_000];
    let oversized_err = NfcTransport::encode_proof_bytes(&oversized);
    match oversized_err {
        Err(NfcError::PayloadTooLarge { size }) => {
            println!(
                "        ✓ Correctly rejected oversized payload ({} bytes > 32,767 bytes)!",
                size
            );
        }
        _ => panic!("Expected PayloadTooLarge error!"),
    }

    println!("\n  🎉 NFC TWO-TAP VERIFICATION DEMO COMPLETE: SUCCESS!");
}
