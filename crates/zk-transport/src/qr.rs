use crc32fast::Hasher as Crc32Hasher;
use image::ImageFormat;
use qrcode::QrCode;
use std::io::Cursor;
use thiserror::Error;

pub const MAX_QR_BYTES: usize = 2_500;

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
    pub fn encode(data: &[u8]) -> Result<Vec<Vec<u8>>, QrError> {
        let chunk_size = MAX_QR_BYTES - HEADER_LEN;
        let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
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

                let code = QrCode::with_error_correction_level(&frame, qrcode::EcLevel::L)
                    .map_err(|e| QrError::Encode(e.to_string()))?;
                let image = code.render::<image::Luma<u8>>().build();
                let mut png_bytes = Vec::new();
                image
                    .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
                    .map_err(|e| QrError::Encode(e.to_string()))?;
                Ok(png_bytes)
            })
            .collect()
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
            if frame.chunk_index as usize != expected_idx {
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
