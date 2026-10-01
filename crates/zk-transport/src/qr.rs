use crc32fast::Hasher as Crc32Hasher;
use image::ImageFormat;
use qrcode::QrCode;
use rqrr::PreparedImage;
use std::io::Cursor;
use thiserror::Error;

/// Maximum raw payload bytes per QR frame (before Base45 encoding).
///
/// At 400 bytes, Base45 expansion produces ~600 alphanumeric characters,
/// fitting comfortably in QR Version 12 (capacity: 1,004 alphanumeric chars
/// at Error Correction Level M). This yields a ~73×73 module grid with
/// large, high-contrast dots that any phone camera can scan in <50ms.
///
/// For context: a typical 2,400-byte proof packet splits into ~7 frames,
/// cycled as an animated QR at 6–8 fps on the prover's screen. The verifier
/// camera captures all frames in ~1 second.
pub const MAX_QR_BYTES: usize = 400;

#[derive(Debug, Error)]
pub enum QrError {
    #[error("QR encoding failed: {0}")]
    Encode(String),
    #[error("QR decoding failed: {0}")]
    Decode(String),
    #[error("Chunk CRC mismatch (chunk {index}): expected {expected:#010x}, got {actual:#010x}")]
    CrcMismatch {
        index: u8,
        expected: u32,
        actual: u32,
    },
    #[error("Incomplete frame set: have {have} of {total} chunks")]
    IncompleteFrames { have: usize, total: usize },
    #[error("Empty frame set")]
    EmptyFrames,
}

#[derive(Debug, Clone)]
pub struct QrFrame {
    pub chunk_index: u8,
    pub total_chunks: u8,
    pub crc32: u32,
    pub payload: Vec<u8>,
}

const HEADER_LEN: usize = 8;

pub struct QrTransport;

impl QrTransport {
    /// Encode raw bytes into a sequence of QR code PNG images.
    ///
    /// Each chunk is wrapped in an 8-byte header, then Base45-encoded to produce
    /// clean alphanumeric text that standard camera apps can display without
    /// showing binary garbage. Only our application can decode the Base45 text
    /// back into a structured `QrFrame`.
    pub fn encode(data: &[u8]) -> Result<Vec<Vec<u8>>, QrError> {
        Self::encode_texts(data)?
            .iter()
            .map(|text| {
                let code = Self::qr_code(text)?;
                let image = code.render::<image::Luma<u8>>().build();
                let mut png_bytes = Vec::new();
                image
                    .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
                    .map_err(|e| QrError::Encode(e.to_string()))?;
                Ok(png_bytes)
            })
            .collect()
    }

    /// Encode raw bytes into one SVG document per QR frame — the same frames
    /// as `encode`, for displays that render vector graphics (the browser
    /// demo's animated QR, FR-7a).
    pub fn encode_svg(data: &[u8]) -> Result<Vec<String>, QrError> {
        Self::encode_texts(data)?
            .iter()
            .map(|text| {
                Ok(Self::qr_code(text)?
                    .render::<qrcode::render::svg::Color>()
                    .min_dimensions(256, 256)
                    .build())
            })
            .collect()
    }

    fn qr_code(text: &str) -> Result<QrCode, QrError> {
        QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
            .map_err(|e| QrError::Encode(e.to_string()))
    }

    /// Encode raw bytes into the Base45 text content of each QR frame
    /// (header + chunk), before any image rendering.
    pub fn encode_texts(data: &[u8]) -> Result<Vec<String>, QrError> {
        if data.is_empty() {
            return Err(QrError::EmptyFrames);
        }
        let chunk_size = MAX_QR_BYTES - HEADER_LEN;
        let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
        if chunks.len() > u8::MAX as usize {
            return Err(QrError::Encode(format!(
                "payload requires {} chunks, exceeding 255-frame limit",
                chunks.len()
            )));
        }
        let total = chunks.len() as u8;

        chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| {
                let crc32 = {
                    let mut h = Crc32Hasher::new();
                    h.update(chunk);
                    h.finalize()
                };

                let mut frame = Vec::with_capacity(HEADER_LEN + chunk.len());
                frame.push(i as u8); // chunk_index
                frame.push(total); // total_chunks
                frame.extend_from_slice(&crc32.to_le_bytes()); // crc32 (4 bytes)
                let plen = chunk.len() as u16;
                frame.extend_from_slice(&plen.to_le_bytes()); // payload_len (2 bytes)
                frame.extend_from_slice(chunk); // payload

                // Base45-encode the raw frame bytes into alphanumeric text.
                // This ensures standard QR scanners display clean text (not binary
                // garbage), while fitting QR's native Alphanumeric mode efficiently.
                Ok(base45::encode(&frame))
            })
            .collect()
    }

    /// Decode a QR code PNG image back into a structured `QrFrame`.
    ///
    /// This is the receiver side of the transport: the verifier's camera captures
    /// a QR code image, and this function extracts the chunk header + payload.
    ///
    /// Steps:
    /// 1. Load PNG bytes into a grayscale image
    /// 2. Detect and decode the QR grid using `rqrr`
    /// 3. Base45-decode the alphanumeric content back to raw bytes
    /// 4. Parse the 8-byte chunk header (index, total, CRC32, payload_len)
    /// 5. Return a `QrFrame` ready for `reassemble()`
    pub fn decode_frame(image_bytes: &[u8]) -> Result<QrFrame, QrError> {
        // Load the PNG image and convert to grayscale
        let img = image::load_from_memory_with_format(image_bytes, ImageFormat::Png)
            .map_err(|e| QrError::Decode(format!("failed to load PNG: {}", e)))?;
        Self::decode_gray(img.to_luma8())
    }

    /// Decode a QR frame from raw 8-bit grayscale pixels (row-major,
    /// `width * height` bytes) — e.g. a downscaled camera frame (FR-7a).
    pub fn decode_frame_luma(width: u32, height: u32, pixels: Vec<u8>) -> Result<QrFrame, QrError> {
        let gray = image::GrayImage::from_raw(width, height, pixels)
            .ok_or_else(|| QrError::Decode("pixel buffer does not match dimensions".into()))?;
        Self::decode_gray(gray)
    }

    fn decode_gray(gray: image::GrayImage) -> Result<QrFrame, QrError> {
        // Detect and decode the QR code
        let mut prepared = PreparedImage::prepare(gray);
        let grids = prepared.detect_grids();
        let grid = grids
            .first()
            .ok_or_else(|| QrError::Decode("no QR code detected in image".into()))?;
        let (_meta, content) = grid
            .decode()
            .map_err(|e| QrError::Decode(format!("QR decode failed: {}", e)))?;
        Self::decode_text(&content)
    }

    /// Parse the Base45 text content of one QR frame into a `QrFrame`,
    /// checking its CRC. Inverse of `encode_texts`.
    pub fn decode_text(content: &str) -> Result<QrFrame, QrError> {
        // Base45-decode the text content back to raw frame bytes
        let frame_bytes = base45::decode(content)
            .map_err(|e| QrError::Decode(format!("Base45 decode failed: {}", e)))?;

        // Parse the chunk header
        if frame_bytes.len() < HEADER_LEN {
            return Err(QrError::Decode(format!(
                "frame too short: {} bytes (need at least {})",
                frame_bytes.len(),
                HEADER_LEN
            )));
        }

        let chunk_index = frame_bytes[0];
        let total_chunks = frame_bytes[1];
        let crc32 = u32::from_le_bytes([
            frame_bytes[2],
            frame_bytes[3],
            frame_bytes[4],
            frame_bytes[5],
        ]);
        let payload_len = u16::from_le_bytes([frame_bytes[6], frame_bytes[7]]) as usize;

        if frame_bytes.len() < HEADER_LEN + payload_len {
            return Err(QrError::Decode(format!(
                "frame truncated: have {} bytes but header claims {} payload bytes",
                frame_bytes.len() - HEADER_LEN,
                payload_len
            )));
        }

        let payload = frame_bytes[HEADER_LEN..HEADER_LEN + payload_len].to_vec();

        // Verify CRC32 checksum immediately to reject corrupted frames at the camera boundary
        let actual_crc = {
            let mut h = Crc32Hasher::new();
            h.update(&payload);
            h.finalize()
        };
        if actual_crc != crc32 {
            return Err(QrError::CrcMismatch {
                index: chunk_index,
                expected: crc32,
                actual: actual_crc,
            });
        }

        Ok(QrFrame {
            chunk_index,
            total_chunks,
            crc32,
            payload,
        })
    }

    pub fn reassemble(mut frames: Vec<QrFrame>) -> Result<Vec<u8>, QrError> {
        if frames.is_empty() {
            return Err(QrError::EmptyFrames);
        }
        frames.sort_by_key(|f| f.chunk_index);

        let total = frames[0].total_chunks as usize;
        if frames.len() != total {
            return Err(QrError::IncompleteFrames {
                have: frames.len(),
                total,
            });
        }

        let mut result = Vec::new();
        for (expected_idx, frame) in frames.iter().enumerate() {
            if frame.total_chunks as usize != total || frame.chunk_index as usize != expected_idx {
                return Err(QrError::IncompleteFrames {
                    have: frames.len(),
                    total,
                });
            }
            let actual_crc = {
                let mut h = Crc32Hasher::new();
                h.update(&frame.payload);
                h.finalize()
            };
            if actual_crc != frame.crc32 {
                return Err(QrError::CrcMismatch {
                    index: frame.chunk_index,
                    expected: frame.crc32,
                    actual: actual_crc,
                });
            }
            result.extend_from_slice(&frame.payload);
        }
        Ok(result)
    }

    pub fn make_frame(chunk_index: u8, total_chunks: u8, payload: Vec<u8>) -> QrFrame {
        let crc32 = {
            let mut h = Crc32Hasher::new();
            h.update(&payload);
            h.finalize()
        };
        QrFrame {
            chunk_index,
            total_chunks,
            crc32,
            payload,
        }
    }
}
