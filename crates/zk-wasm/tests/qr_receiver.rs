//! The browser scanning path (FR-7a): a real proof packet → zk-transport QR
//! frames → camera-style RGBA captures → `WasmQrReceiver` → identical bytes.

use rand::rngs::OsRng;

use zk_authority::{authority_keygen, issue_with_device_key, DeviceIssuanceInput};
use zk_core::{
    Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
};
use zk_prover::{assemble_proof_packet_with_device, AssemblePacketInput, DeviceSecretKey};
use zk_transport::qr::QrTransport;
use zk_wasm::WasmQrReceiver;

fn proof_packet_cbor() -> Vec<u8> {
    let field = |name: &str, range_provable: bool| AttributeFieldMeta {
        name: name.into(),
        range_provable,
    };
    let schema = CredentialSchema {
        fields: vec![
            field("dob", true),
            field("income", true),
            field("device_pk", false),
        ],
    };
    let keys = authority_keygen(schema.fields.len(), &mut OsRng).unwrap();
    let device = DeviceSecretKey::generate(&mut OsRng);
    let credential = issue_with_device_key(
        DeviceIssuanceInput {
            sk: &keys.credential_sk,
            pk: &keys.credential_pk,
            schema: &schema,
            attributes: vec![
                Attribute::Date("1998-05-15".into()),
                Attribute::Integer(75000),
            ],
            device_public_key: &device.public_key(),
            holder_id: "HOLDER-QR",
            validity_years: 5,
        },
        &mut OsRng,
    )
    .unwrap();
    let predicates = [
        Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        },
        Predicate {
            field: "income".into(),
            op: PredicateOp::IntegerAtLeast,
            threshold: 50000,
            expected_text: None,
        },
    ];
    let packet = assemble_proof_packet_with_device(
        AssemblePacketInput {
            pk: &keys.credential_pk,
            credential: &credential,
            schema: &schema,
            predicates: &predicates,
            nonce: &[7u8; 32],
            params: &CommitmentParams::default(),
            status: None,
        },
        &device,
        &mut OsRng,
    )
    .unwrap();
    cbor4ii::serde::to_vec(Vec::new(), &packet).unwrap()
}

fn rgba_frames(data: &[u8]) -> Vec<(u32, u32, Vec<u8>)> {
    QrTransport::encode(data)
        .unwrap()
        .iter()
        .map(|png| {
            let img = image::load_from_memory(png).unwrap().to_rgba8();
            let (w, h) = img.dimensions();
            (w, h, img.into_raw())
        })
        .collect()
}

#[test]
fn animated_proof_packet_reassembles_from_out_of_order_repeated_captures() {
    let packet = proof_packet_cbor();
    let frames = rgba_frames(&packet);
    assert!(
        frames.len() > 1,
        "a proof packet should need an animated QR"
    );

    let mut receiver = WasmQrReceiver::new();
    // Camera joins mid-loop and sees some frames twice.
    let order: Vec<usize> = (1..frames.len()).chain([1, 0]).collect();
    for i in order {
        let (w, h, rgba) = &frames[i];
        assert!(receiver.scan_rgba(*w, *h, rgba), "frame {i} should decode");
    }
    assert_eq!(receiver.received(), frames.len());
    assert_eq!(receiver.total(), frames.len());
    assert_eq!(receiver.payload().unwrap(), packet);
}

#[test]
fn frames_from_a_different_payload_restart_collection() {
    let mut receiver = WasmQrReceiver::new();
    let (w, h, rgba) = &rgba_frames(&proof_packet_cbor())[0];
    assert!(receiver.scan_rgba(*w, *h, rgba));

    // A new single-frame payload (e.g. the Prover regenerated) replaces it.
    let nonce = [9u8; 32];
    let (w, h, rgba) = &rgba_frames(&nonce)[0];
    assert!(receiver.scan_rgba(*w, *h, rgba));
    assert_eq!(receiver.total(), 1);
    assert_eq!(receiver.payload().unwrap(), nonce);

    // No QR at all is skipped, not an error.
    assert!(!receiver.scan_rgba(4, 4, &[255; 64]));
}
