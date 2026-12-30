//! Streaming cryptographic/integrity checksums and per-block Shannon entropy profiling.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::JsObject;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::document::HexDocument;
use crate::error::{HexError, Result};
use crate::hex_util::format_hex_compact_lower;

const DEFAULT_MAX_ENTROPY_BLOCKS: usize = 4096;

/// Streaming checksum bundle computed over a document byte range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct Checksums {
    /// Starting byte offset hashed.
    pub offset: u64,
    /// Total number of bytes hashed.
    pub length: u64,
    /// Unsigned 32-bit CRC-32 (IEEE 802.3) checksum.
    pub crc32: u32,
    /// Lowercase 8-character hexadecimal CRC-32 string.
    pub crc32_hex: String,
    /// Lowercase 64-character hexadecimal SHA-256 digest.
    pub sha256: String,
    /// Lowercase 64-character hexadecimal BLAKE3 digest.
    pub blake3: String,
}

/// Shannon entropy measurement for a single contiguous block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct EntropyBlock {
    /// Starting byte offset of this block.
    pub offset: u64,
    /// Number of bytes measured in this block.
    pub length: u64,
    /// Shannon entropy in bits per byte (`0.0..=8.0`).
    pub entropy: f64,
}

/// Per-block Shannon entropy profile for detecting compressed or encrypted sections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct EntropyProfile {
    /// Configured block size in bytes.
    pub block_size: u64,
    /// Total bytes analyzed across the returned blocks.
    pub total_bytes: u64,
    /// Aggregate Shannon entropy across all analyzed bytes (`0.0..=8.0`).
    pub overall_entropy: f64,
    /// Lowest per-block entropy (`0.0` when no blocks were analyzed).
    pub min_entropy: f64,
    /// Highest per-block entropy (`0.0` when no blocks were analyzed).
    pub max_entropy: f64,
    /// `true` when the document contained more blocks than `max_blocks`.
    pub truncated: bool,
    /// Ordered per-block entropy measurements.
    pub blocks: Vec<EntropyBlock>,
}

/// Streams `[offset .. offset + length)` across piece-table spans and computes CRC32, SHA-256,
/// and BLAKE3 in a single pass.
pub fn checksums(doc: &HexDocument, offset: Option<u64>, length: Option<u64>) -> Result<Checksums> {
    let start = offset.unwrap_or(0);
    if start > doc.len() {
        return Err(HexError::OutOfBounds {
            offset: start,
            length: length.unwrap_or(0),
            doc_len: doc.len(),
        });
    }
    let remaining = doc.len() - start;
    let target_len = match length {
        Some(len) if len > remaining => {
            return Err(HexError::OutOfBounds {
                offset: start,
                length: len,
                doc_len: doc.len(),
            });
        },
        Some(len) => len,
        None => remaining,
    };

    let mut crc = crc32fast::Hasher::new();
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();

    doc.for_each_span(start, target_len, |_, span| {
        crc.update(span);
        sha.update(span);
        b3.update(span);
        Ok(true)
    })?;

    let crc32 = crc.finalize();
    let sha256_bytes = sha.finalize();
    let blake3_hash = b3.finalize();

    Ok(Checksums {
        offset: start,
        length: target_len,
        crc32,
        crc32_hex: format!("{crc32:08x}"),
        sha256: format_hex_compact_lower(&sha256_bytes),
        blake3: blake3_hash.to_hex().to_string(),
    })
}

/// Computes per-block Shannon entropy (`0.0..=8.0`) by streaming across piece-table spans.
pub fn entropy_profile(
    doc: &HexDocument,
    block_size: u64,
    max_blocks: Option<u32>,
) -> Result<EntropyProfile> {
    if block_size == 0 {
        return Err(HexError::InvalidArgument("entropy blockSize must be greater than 0".to_owned()));
    }
    let limit = max_blocks.map_or(DEFAULT_MAX_ENTROPY_BLOCKS, |v| v as usize);
    if doc.is_empty() || limit == 0 {
        return Ok(EntropyProfile {
            block_size,
            total_bytes: 0,
            overall_entropy: 0.0,
            min_entropy: 0.0,
            max_entropy: 0.0,
            truncated: !doc.is_empty() && limit == 0,
            blocks: Vec::new(),
        });
    }

    let mut blocks = Vec::new();
    let mut overall_counts = [0u64; 256];
    let mut overall_total = 0u64;
    let mut cur_counts = [0u64; 256];
    let mut cur_len = 0u64;
    let mut cur_offset = 0u64;
    let mut truncated = false;

    doc.for_each_span(0, doc.len(), |_, span| {
        let mut rem = span;
        while !rem.is_empty() {
            if blocks.len() >= limit {
                truncated = true;
                return Ok(false);
            }
            let take = (block_size - cur_len).min(rem.len() as u64) as usize;
            for &b in &rem[..take] {
                cur_counts[usize::from(b)] += 1;
                overall_counts[usize::from(b)] += 1;
            }
            cur_len += take as u64;
            overall_total += take as u64;
            rem = &rem[take..];

            if cur_len == block_size {
                let entropy = shannon_entropy(&cur_counts, cur_len);
                blocks.push(EntropyBlock {
                    offset: cur_offset,
                    length: cur_len,
                    entropy,
                });
                cur_offset += cur_len;
                cur_counts = [0u64; 256];
                cur_len = 0;
            }
        }
        Ok(true)
    })?;

    if cur_len > 0 && blocks.len() < limit {
        let entropy = shannon_entropy(&cur_counts, cur_len);
        blocks.push(EntropyBlock {
            offset: cur_offset,
            length: cur_len,
            entropy,
        });
    }

    let min_entropy = blocks.iter().map(|b| b.entropy).fold(f64::INFINITY, f64::min);
    let max_entropy = blocks.iter().map(|b| b.entropy).fold(0.0f64, f64::max);

    Ok(EntropyProfile {
        block_size,
        total_bytes: overall_total,
        overall_entropy: shannon_entropy(&overall_counts, overall_total),
        min_entropy: if blocks.is_empty() { 0.0 } else { min_entropy },
        max_entropy: if blocks.is_empty() { 0.0 } else { max_entropy },
        truncated,
        blocks,
    })
}

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`) from a 256-bin byte histogram.
pub fn shannon_entropy(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0f64;
    for &count in counts {
        if count > 0 {
            let p = count as f64 / total_f;
            entropy -= p * p.log2();
        }
    }
    entropy.clamp(0.0, 8.0)
}
