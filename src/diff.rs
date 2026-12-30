//! Streaming lockstep binary diff for [`HexDocument`] instances and raw byte slices.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::document::HexDocument;
use crate::error::{HexError, Result};
use crate::hex_util::format_hex_spaced;

const DIFF_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_HUNKS: usize = 1024;
const DEFAULT_MAX_PREVIEW_BYTES: usize = 64;

/// Classification of a contiguous difference region in a binary diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum DiffHunkKind {
    /// Bytes exist on both sides at this offset but have differing values.
    Modified,
    /// Bytes exist only on the right side past the end of the left range.
    Inserted,
    /// Bytes exist only on the left side past the end of the right range.
    Deleted,
}

/// Options controlling binary diff comparisons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct DiffOptions {
    /// Starting byte offset in the left input (defaults to `0`).
    pub left_offset: Option<u64>,
    /// Starting byte offset in the right input (defaults to `0`).
    pub right_offset: Option<u64>,
    /// Maximum number of bytes to compare from each side (defaults to full remaining length).
    pub max_bytes: Option<u64>,
    /// Maximum number of matching bytes between two modified regions to coalesce into one hunk
    /// (defaults to `0`).
    pub merge_gap: Option<u32>,
    /// Maximum number of diff hunks to collect (defaults to `1024`).
    pub max_hunks: Option<u32>,
    /// Maximum number of bytes to render in each hunk's `leftHex` / `rightHex` preview
    /// (defaults to `64`).
    pub max_hunk_preview_bytes: Option<u32>,
}

/// Contiguous differing region between two binary inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct BinaryDiffHunk {
    /// Relative byte offset from the start of the compared ranges.
    pub offset: u64,
    /// Length of the differing region in bytes.
    pub length: u64,
    /// Uppercase space-separated hex preview of the left bytes (empty for `inserted`).
    pub left_hex: String,
    /// Uppercase space-separated hex preview of the right bytes (empty for `deleted`).
    pub right_hex: String,
    /// Classification of this hunk (`modified`, `inserted`, or `deleted`).
    pub kind: DiffHunkKind,
}

/// Summary statistics and hunks returned by [`diff_documents`] or [`diff_bytes`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct BinaryDiffResult {
    /// Total compared byte length from the left input.
    pub left_len: u64,
    /// Total compared byte length from the right input.
    pub right_len: u64,
    /// Total number of differing or unmatched bytes.
    pub changed_bytes: u64,
    /// Total number of byte-for-byte identical positions.
    pub equal_bytes: u64,
    /// Total number of distinct differing regions found (including those omitted if truncated).
    pub changed_regions: u64,
    /// Similarity ratio in `0.0..=1.0` (`equal_bytes / max(left_len, right_len)`).
    pub similarity: f64,
    /// `true` if more hunks existed beyond `max_hunks`.
    pub truncated: bool,
    /// Collected diff hunks in ascending offset order.
    pub hunks: Vec<BinaryDiffHunk>,
}

struct ActiveHunk {
    offset: u64,
    length: u64,
    left_preview: Vec<u8>,
    right_preview: Vec<u8>,
    pending_gap_left: Vec<u8>,
    pending_gap_right: Vec<u8>,
    pending_gap_len: u64,
}

impl ActiveHunk {
    fn new(offset: u64) -> Self {
        Self {
            offset,
            length: 0,
            left_preview: Vec::new(),
            right_preview: Vec::new(),
            pending_gap_left: Vec::new(),
            pending_gap_right: Vec::new(),
            pending_gap_len: 0,
        }
    }

    fn flush_gap(&mut self, max_preview: usize) {
        if self.pending_gap_len == 0 {
            return;
        }
        self.length += self.pending_gap_len;
        let rem_left = max_preview.saturating_sub(self.left_preview.len());
        if rem_left > 0 {
            let take = self.pending_gap_left.len().min(rem_left);
            self.left_preview
                .extend_from_slice(&self.pending_gap_left[..take]);
        }
        let rem_right = max_preview.saturating_sub(self.right_preview.len());
        if rem_right > 0 {
            let take = self.pending_gap_right.len().min(rem_right);
            self.right_preview
                .extend_from_slice(&self.pending_gap_right[..take]);
        }
        self.pending_gap_left.clear();
        self.pending_gap_right.clear();
        self.pending_gap_len = 0;
    }

    fn push_diff(&mut self, left: u8, right: u8, max_preview: usize) {
        self.flush_gap(max_preview);
        self.length += 1;
        if self.left_preview.len() < max_preview {
            self.left_preview.push(left);
        }
        if self.right_preview.len() < max_preview {
            self.right_preview.push(right);
        }
    }

    fn push_gap(&mut self, left: u8, right: u8, max_preview: usize) {
        self.pending_gap_len += 1;
        if self.left_preview.len() + self.pending_gap_left.len() < max_preview {
            self.pending_gap_left.push(left);
        }
        if self.right_preview.len() + self.pending_gap_right.len() < max_preview {
            self.pending_gap_right.push(right);
        }
    }

    fn finish(self) -> BinaryDiffHunk {
        BinaryDiffHunk {
            offset: self.offset,
            length: self.length,
            left_hex: format_hex_spaced(&self.left_preview),
            right_hex: format_hex_spaced(&self.right_preview),
            kind: DiffHunkKind::Modified,
        }
    }
}

/// Compares two [`HexDocument`] instances in streaming lockstep without materializing either
/// document into memory.
pub fn diff_documents(
    left: &HexDocument,
    right: &HexDocument,
    options: DiffOptions,
) -> Result<BinaryDiffResult> {
    let left_offset = options.left_offset.unwrap_or(0);
    let right_offset = options.right_offset.unwrap_or(0);
    if left_offset > left.len() {
        return Err(HexError::OutOfBounds {
            offset: left_offset,
            length: 0,
            doc_len: left.len(),
        });
    }
    if right_offset > right.len() {
        return Err(HexError::OutOfBounds {
            offset: right_offset,
            length: 0,
            doc_len: right.len(),
        });
    }

    let left_avail = left.len() - left_offset;
    let right_avail = right.len() - right_offset;
    let left_len = options.max_bytes.map_or(left_avail, |m| left_avail.min(m));
    let right_len = options.max_bytes.map_or(right_avail, |m| right_avail.min(m));

    diff_readers(
        left_len,
        right_len,
        &options,
        |pos, buf| left.read_into(left_offset + pos, buf),
        |pos, buf| right.read_into(right_offset + pos, buf),
    )
}

/// Compares two byte slices and returns diff hunks and similarity statistics.
pub fn diff_bytes(left: &[u8], right: &[u8], options: DiffOptions) -> Result<BinaryDiffResult> {
    let left_offset = options.left_offset.unwrap_or(0);
    let right_offset = options.right_offset.unwrap_or(0);
    if left_offset > left.len() as u64 {
        return Err(HexError::OutOfBounds {
            offset: left_offset,
            length: 0,
            doc_len: left.len() as u64,
        });
    }
    if right_offset > right.len() as u64 {
        return Err(HexError::OutOfBounds {
            offset: right_offset,
            length: 0,
            doc_len: right.len() as u64,
        });
    }

    let left_slice = &left[left_offset as usize..];
    let right_slice = &right[right_offset as usize..];
    let left_len = options
        .max_bytes
        .map_or(left_slice.len() as u64, |m| (left_slice.len() as u64).min(m));
    let right_len = options
        .max_bytes
        .map_or(right_slice.len() as u64, |m| (right_slice.len() as u64).min(m));

    diff_readers(
        left_len,
        right_len,
        &options,
        |pos, buf| {
            let start = pos as usize;
            let n = buf.len().min(left_slice.len().saturating_sub(start));
            buf[..n].copy_from_slice(&left_slice[start..start + n]);
            n
        },
        |pos, buf| {
            let start = pos as usize;
            let n = buf.len().min(right_slice.len().saturating_sub(start));
            buf[..n].copy_from_slice(&right_slice[start..start + n]);
            n
        },
    )
}

fn diff_readers<FL, FR>(
    left_len: u64,
    right_len: u64,
    options: &DiffOptions,
    mut read_left: FL,
    mut read_right: FR,
) -> Result<BinaryDiffResult>
where
    FL: FnMut(u64, &mut [u8]) -> usize,
    FR: FnMut(u64, &mut [u8]) -> usize,
{
    let merge_gap = u64::from(options.merge_gap.unwrap_or(0));
    let max_hunks = options.max_hunks.map_or(DEFAULT_MAX_HUNKS, |v| v as usize);
    let max_preview = options
        .max_hunk_preview_bytes
        .map_or(DEFAULT_MAX_PREVIEW_BYTES, |v| v as usize);

    let common_len = left_len.min(right_len);
    let mut left_buf = vec![0u8; DIFF_CHUNK_BYTES];
    let mut right_buf = vec![0u8; DIFF_CHUNK_BYTES];

    let mut hunks = Vec::new();
    let mut active: Option<ActiveHunk> = None;
    let mut changed_bytes = 0u64;
    let mut equal_bytes = 0u64;
    let mut changed_regions = 0u64;
    let mut truncated = false;

    let mut pos = 0u64;
    while pos < common_len {
        let want = (common_len - pos).min(DIFF_CHUNK_BYTES as u64) as usize;
        let ln = read_left(pos, &mut left_buf[..want]);
        let rn = read_right(pos, &mut right_buf[..want]);
        let n = ln.min(rn);
        if n == 0 {
            break;
        }

        for i in 0..n {
            let lb = left_buf[i];
            let rb = right_buf[i];
            if lb == rb {
                equal_bytes += 1;
                if let Some(mut cur) = active.take() {
                    if cur.pending_gap_len < merge_gap {
                        cur.push_gap(lb, rb, max_preview);
                        active = Some(cur);
                    } else {
                        record_hunk(
                            cur.finish(),
                            max_hunks,
                            &mut hunks,
                            &mut changed_regions,
                            &mut truncated,
                        );
                    }
                }
            } else {
                changed_bytes += 1;
                let cur = active.get_or_insert_with(|| ActiveHunk::new(pos + i as u64));
                cur.push_diff(lb, rb, max_preview);
            }
        }
        pos += n as u64;
    }

    if let Some(cur) = active.take() {
        record_hunk(cur.finish(), max_hunks, &mut hunks, &mut changed_regions, &mut truncated);
    }

    // Handle trailing length delta as Inserted or Deleted hunk.
    if left_len != right_len {
        let tail_len = left_len.abs_diff(right_len);
        changed_bytes += tail_len;
        let preview_len = tail_len.min(max_preview as u64) as usize;
        let mut preview = vec![0u8; preview_len];

        let hunk = if right_len > left_len {
            let n = read_right(common_len, &mut preview);
            preview.truncate(n);
            BinaryDiffHunk {
                offset: common_len,
                length: tail_len,
                left_hex: String::new(),
                right_hex: format_hex_spaced(&preview),
                kind: DiffHunkKind::Inserted,
            }
        } else {
            let n = read_left(common_len, &mut preview);
            preview.truncate(n);
            BinaryDiffHunk {
                offset: common_len,
                length: tail_len,
                left_hex: format_hex_spaced(&preview),
                right_hex: String::new(),
                kind: DiffHunkKind::Deleted,
            }
        };
        record_hunk(hunk, max_hunks, &mut hunks, &mut changed_regions, &mut truncated);
    }

    let max_len = left_len.max(right_len);
    let similarity = if max_len == 0 {
        1.0
    } else {
        equal_bytes as f64 / max_len as f64
    };

    Ok(BinaryDiffResult {
        left_len,
        right_len,
        changed_bytes,
        equal_bytes,
        changed_regions,
        similarity,
        truncated,
        hunks,
    })
}

fn record_hunk(
    hunk: BinaryDiffHunk,
    max_hunks: usize,
    hunks: &mut Vec<BinaryDiffHunk>,
    changed_regions: &mut u64,
    truncated: &mut bool,
) {
    *changed_regions = changed_regions.saturating_add(1);
    if hunks.len() < max_hunks {
        hunks.push(hunk);
    } else {
        *truncated = true;
    }
}
