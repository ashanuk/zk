//! Edge case tests for QR transport serialization and reconstruction.
//!
//! Validates:
//! - Reassembly of out-of-order chunks (should succeed, since reassemble sorts)
//! - CRC mismatch detection per chunk
//! - Incomplete frame sets (e.g. 3 of 4)
//! - Empty payloads and massive payloads exceeding 255 frames

use zk_transport::qr::{QrError, QrTransport};

#[test]
fn qr_reassemble_sorts_out_of_order_chunks_and_succeeds() {
    // encode handles chunking and header/Base45 rendering.
    // For this test we bypass encode() to build precise QrFrames manually
    // using make_frame, which is a cleaner unit test of reassemble().

    let chunk0 = QrTransport::make_frame(0, 3, b"hello ".to_vec());
    let chunk1 = QrTransport::make_frame(1, 3, b"world ".to_vec());
    let chunk2 = QrTransport::make_frame(2, 3, b"test".to_vec());

    // Provide them out of order (2, 0, 1)
    let frames = vec![chunk2, chunk0, chunk1];

    let reassembled = QrTransport::reassemble(frames).expect("reassemble must succeed");
    assert_eq!(reassembled, b"hello world test");
}

#[test]
fn qr_reassemble_detects_crc_mismatch() {
    let mut chunk = QrTransport::make_frame(0, 1, b"secure payload".to_vec());

    // Corrupt the payload without updating the CRC
    chunk.payload[0] = b'S';

    let frames = vec![chunk];
    let err = QrTransport::reassemble(frames).expect_err("must detect CRC mismatch");
    assert!(
        matches!(err, QrError::CrcMismatch { index: 0, .. }),
        "expected CrcMismatch, got {:?}",
        err
    );
}

#[test]
fn qr_reassemble_rejects_incomplete_frame_set() {
    let chunk0 = QrTransport::make_frame(0, 3, b"part1".to_vec());
    let chunk1 = QrTransport::make_frame(1, 3, b"part2".to_vec());
    // Missing chunk 2

    let frames = vec![chunk0, chunk1];
    let err = QrTransport::reassemble(frames).expect_err("must reject incomplete set");
    assert!(
        matches!(err, QrError::IncompleteFrames { have: 2, total: 3 }),
        "expected IncompleteFrames, got {:?}",
        err
    );
}

#[test]
fn qr_reassemble_rejects_empty_frames() {
    let frames = vec![];
    let err = QrTransport::reassemble(frames).expect_err("must reject empty frames vec");
    assert!(
        matches!(err, QrError::EmptyFrames),
        "expected EmptyFrames, got {:?}",
        err
    );
}

#[test]
fn qr_encode_rejects_empty_data() {
    let data: &[u8] = &[];
    let err = QrTransport::encode(data).expect_err("must reject empty encode");
    assert!(
        matches!(err, QrError::EmptyFrames),
        "expected EmptyFrames, got {:?}",
        err
    );
}

#[test]
fn qr_encode_rejects_massive_payload_exceeding_255_frames() {
    // MAX_QR_BYTES is 400. Header is 8. Payload per chunk is 392.
    // 256 chunks * 392 = 100352 bytes. Let's make it slightly larger.
    let massive_data = vec![0u8; 100_500];

    let err = QrTransport::encode(&massive_data).expect_err("must reject >255 frames");
    assert!(
        matches!(err, QrError::Encode(ref msg) if msg.contains("exceeding 255-frame limit")),
        "expected Encode error for >255 frames, got {:?}",
        err
    );
}
