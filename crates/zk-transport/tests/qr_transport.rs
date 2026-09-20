use zk_transport::qr::{QrFrame, QrTransport, MAX_QR_BYTES};

#[test]
fn small_payload_encodes_to_single_frame() {
    let data = vec![0x42u8; 100]; // 100 bytes — tiny
    let frames = QrTransport::encode(&data).expect("encode must succeed");
    assert_eq!(frames.len(), 1, "100 bytes must fit in a single QR frame");
}

#[test]
fn large_payload_splits_into_multiple_frames() {
    let data = vec![0xABu8; MAX_QR_BYTES * 3 + 1]; // 3 full frames + 1 byte
    let frames = QrTransport::encode(&data).expect("encode must succeed");
    assert!(
        frames.len() >= 4,
        "payload must be split into at least 4 frames"
    );
}

fn make_frames(data: &[u8]) -> Vec<QrFrame> {
    let chunk_size = MAX_QR_BYTES - 8; // HEADER_LEN = 8
    let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
    let total = chunks.len() as u8;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| QrTransport::make_frame(i as u8, total, chunk.to_vec()))
        .collect()
}

#[test]
fn frames_reassemble_to_original_payload() {
    let original = (0u8..=255).cycle().take(5_000).collect::<Vec<u8>>();
    let frames = make_frames(&original);
    let reassembled = QrTransport::reassemble(frames).expect("reassemble");
    assert_eq!(reassembled, original);
}

#[test]
fn missing_frame_returns_error() {
    let data = vec![0xCCu8; MAX_QR_BYTES * 2 + 1];
    let mut frames = make_frames(&data);
    frames.pop(); // remove last frame
    assert!(
        QrTransport::reassemble(frames).is_err(),
        "missing frame must fail"
    );
}

#[test]
fn crc_mismatch_is_detected() {
    let data = vec![0xDDu8; 100];
    let mut frames = make_frames(&data);
    frames[0].crc32 ^= 0xFFFF_FFFF; // corrupt CRC
    assert!(
        QrTransport::reassemble(frames).is_err(),
        "CRC mismatch must fail"
    );
}

#[test]
fn out_of_order_frames_are_sorted_and_reassembled() {
    let original = (0u8..=255).cycle().take(8_000).collect::<Vec<u8>>();
    let mut frames = make_frames(&original);
    frames.reverse(); // deliberately reverse order
    let reassembled = QrTransport::reassemble(frames).expect("out-of-order reassemble");
    assert_eq!(reassembled, original);
}

#[test]
fn empty_reassemble_returns_error() {
    assert!(QrTransport::reassemble(vec![]).is_err());
}
