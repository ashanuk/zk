use zk_transport::qr::{QrFrame, QrTransport, MAX_QR_BYTES};

#[test]
fn small_payload_encodes_to_single_frame() {
    let data = vec![0x42u8; 100]; // 100 bytes — tiny
    let frames = QrTransport::encode(&data).expect("encode must succeed");
    assert_eq!(frames.len(), 1, "100 bytes must fit in a single QR frame");
}

#[test]
fn large_payload_splits_into_multiple_frames() {
    // With MAX_QR_BYTES=400 and HEADER_LEN=8, chunk_size=392.
    // 3 * 400 + 1 = 1201 bytes → ceil(1201/392) = 4 chunks.
    let data = vec![0xABu8; MAX_QR_BYTES * 3 + 1];
    let frames = QrTransport::encode(&data).expect("encode must succeed");
    assert!(
        frames.len() >= 4,
        "payload must be split into at least 4 frames, got {}",
        frames.len()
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

// ========================================================================
// New tests for decode_frame and Base45 encoding
// ========================================================================

#[test]
fn encode_then_decode_single_frame_round_trips() {
    let data = vec![0x42u8; 100];
    let png_frames = QrTransport::encode(&data).expect("encode must succeed");
    assert_eq!(png_frames.len(), 1);

    // Decode the PNG back into a QrFrame
    let frame = QrTransport::decode_frame(&png_frames[0]).expect("decode must succeed");
    assert_eq!(frame.chunk_index, 0);
    assert_eq!(frame.total_chunks, 1);
    assert_eq!(frame.payload, data);
}

#[test]
fn encode_then_decode_multi_frame_round_trips() {
    // ~2400 bytes → should produce multiple frames at 400-byte chunk budget
    let original = (0u8..=255).cycle().take(2_400).collect::<Vec<u8>>();

    // Encode to PNG images
    let png_frames = QrTransport::encode(&original).expect("encode must succeed");
    assert!(
        png_frames.len() > 1,
        "2400 bytes should produce multiple frames, got {}",
        png_frames.len()
    );

    // Decode each PNG back into QrFrames
    let decoded_frames: Vec<QrFrame> = png_frames
        .iter()
        .map(|png| QrTransport::decode_frame(png).expect("decode must succeed"))
        .collect();

    // Reassemble and verify
    let reassembled = QrTransport::reassemble(decoded_frames).expect("reassemble must succeed");
    assert_eq!(
        reassembled, original,
        "full encode→decode→reassemble round-trip failed"
    );
}

#[test]
fn decode_invalid_image_returns_error() {
    let garbage = vec![0xFF, 0xFE, 0xFD, 0x00, 0x01];
    assert!(
        QrTransport::decode_frame(&garbage).is_err(),
        "garbage bytes must fail to decode"
    );
}

#[test]
fn decode_empty_image_returns_error() {
    assert!(
        QrTransport::decode_frame(&[]).is_err(),
        "empty bytes must fail to decode"
    );
}

#[test]
fn encode_empty_payload_returns_error() {
    assert!(
        QrTransport::encode(&[]).is_err(),
        "empty payload must return an error"
    );
}

#[test]
fn decode_frame_detects_crc_mismatch_immediately() {
    use image::ImageFormat;
    use qrcode::QrCode;
    use std::io::Cursor;

    // Craft a frame with a deliberately corrupted CRC in the header
    let payload = vec![0x55u8; 100];
    let bogus_crc = 0xDEADBEEFu32;
    let mut frame = Vec::new();
    frame.push(0u8); // chunk_index
    frame.push(1u8); // total_chunks
    frame.extend_from_slice(&bogus_crc.to_le_bytes()); // invalid crc
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(&payload);

    let b45_text = base45::encode(&frame);
    let code = QrCode::new(b45_text.as_bytes()).unwrap();
    let img = code.render::<image::Luma<u8>>().build();
    let mut png_bytes = Vec::new();
    img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .unwrap();

    let result = QrTransport::decode_frame(&png_bytes);
    assert!(
        matches!(
            result,
            Err(zk_transport::qr::QrError::CrcMismatch { index: 0, .. })
        ),
        "corrupted CRC must be rejected immediately at frame decode time"
    );
}

#[test]
fn text_frames_round_trip_and_match_png_frames() {
    let data: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
    let texts = QrTransport::encode_texts(&data).expect("encode_texts must succeed");
    assert_eq!(texts.len(), QrTransport::encode(&data).unwrap().len());
    assert_eq!(texts.len(), QrTransport::encode_svg(&data).unwrap().len());

    // Frames may arrive in any order from a camera.
    let frames = texts
        .iter()
        .rev()
        .map(|t| QrTransport::decode_text(t).expect("decode_text must succeed"))
        .collect();
    assert_eq!(QrTransport::reassemble(frames).unwrap(), data);
}

#[test]
fn luma_frame_decodes_like_a_camera_capture() {
    let data = b"nonce-sized payload: 32 bytes...".to_vec();
    let png = &QrTransport::encode(&data).unwrap()[0];
    let gray = image::load_from_memory(png).unwrap().to_luma8();
    let (w, h) = gray.dimensions();

    let frame = QrTransport::decode_frame_luma(w, h, gray.into_raw()).expect("luma decode");
    assert_eq!(QrTransport::reassemble(vec![frame]).unwrap(), data);

    assert!(QrTransport::decode_frame_luma(10, 10, vec![0; 5]).is_err());
}
