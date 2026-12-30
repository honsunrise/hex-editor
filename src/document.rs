//! `mmap`-backed piece-table binary document (`HexDocument`) with multi-step undo/redo,
//! row formatting, streaming chunk iteration, and atomic save.

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(feature = "nsh")]
use nsh_core::element::JsObject;
use serde::{Deserialize, Serialize};

use crate::error::{HexError, Result};
use crate::hex_util::{format_ascii_preview, format_byte_upper, format_hex_spaced, parse_hex};
use crate::storage::{OriginalBuffer, commit_temp_file, write_synced_temp_file};

const DEFAULT_MAX_HISTORY: usize = 1024;
const STREAM_IO_CHUNK: usize = 64 * 1024;
const MAX_FORMAT_ROWS: usize = 65_536;
const MAX_FORMAT_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PieceSource {
    Original,
    Add,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Piece {
    source: PieceSource,
    start: usize,
    len: usize,
}

#[derive(Debug, Clone)]
struct EditSnapshot {
    pieces: Vec<Piece>,
    total_len: u64,
    revision: u64,
}

/// Formatted hex dump row returned by [`HexDocument::format_rows`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct HexRow {
    /// Starting byte offset of this row in the document.
    pub offset: u64,
    /// Zero-padded hexadecimal offset label (e.g. `"00000010"`).
    pub offset_hex: String,
    /// Raw bytes present in this row (`Uint8Array` in JS/TS).
    pub bytes: Vec<u8>,
    /// Per-byte uppercase 2-digit hex tokens (e.g. `["7F", "45", "4C", "46"]`).
    pub hex_bytes: Vec<String>,
    /// Space-separated uppercase hex representation of this row.
    pub hex: String,
    /// Printable ASCII preview (non-printable bytes rendered as `'.'`).
    pub ascii: String,
    /// Per-byte flags indicating bytes introduced, overwritten, or shifted relative to the
    /// original unmodified file.
    pub modified: Vec<bool>,
    /// `true` when at least one byte in this row is marked modified.
    pub has_modified: bool,
}

/// High-performance `mmap`-backed binary document using a piece table for O(edits)
/// overwrite, insert, delete, and multi-step undo/redo without copying the original file.
pub struct HexDocument {
    original: OriginalBuffer,
    add_buffer: Vec<u8>,
    pieces: Vec<Piece>,
    total_len: u64,
    path: Option<PathBuf>,
    revision: u64,
    next_revision: u64,
    saved_revision: u64,
    undo_stack: Vec<EditSnapshot>,
    redo_stack: Vec<EditSnapshot>,
    max_history: usize,
}

impl std::fmt::Debug for HexDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HexDocument")
            .field("len", &self.total_len)
            .field("pieces", &self.pieces.len())
            .field("dirty", &self.is_dirty())
            .field("path", &self.path)
            .finish()
    }
}

impl HexDocument {
    /// Opens an existing file via read-only OS memory mapping (`memmap2`).
    ///
    /// Empty (0-byte) files are supported gracefully without invoking `mmap`.
    /// Callers must ensure external processes do not concurrently truncate or mutate `path`
    /// while this document is open.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = std::path::absolute(path.as_ref())?;
        let original = OriginalBuffer::open_file(&path_buf)?;
        Ok(Self::from_original(original, Some(path_buf)))
    }

    /// Creates an in-memory document initialized from raw bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let original = OriginalBuffer::from_bytes(bytes);
        Self::from_original(original, None)
    }

    /// Creates an in-memory document parsed from a hexadecimal string.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = parse_hex(hex)?;
        Ok(Self::from_bytes(bytes))
    }

    /// Creates an empty (0-byte) in-memory document.
    pub fn empty() -> Self {
        Self::from_original(OriginalBuffer::Empty, None)
    }

    fn from_original(original: OriginalBuffer, path: Option<PathBuf>) -> Self {
        let len = original.len();
        let pieces = if len > 0 {
            vec![Piece {
                source: PieceSource::Original,
                start: 0,
                len,
            }]
        } else {
            Vec::new()
        };
        Self {
            original,
            add_buffer: Vec::new(),
            pieces,
            total_len: len as u64,
            path,
            revision: 0,
            next_revision: 1,
            saved_revision: 0,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            max_history: DEFAULT_MAX_HISTORY,
        }
    }

    /// Returns the current logical document length in bytes.
    #[inline]
    pub fn len(&self) -> u64 {
        self.total_len
    }

    /// Returns `true` if the document contains zero bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Returns `true` if the document has unsaved edits relative to its last open/save state.
    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.revision != self.saved_revision
    }

    /// Returns the bound filesystem path, if opened from or saved to disk.
    #[inline]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns the current number of piece-table spans.
    #[inline]
    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    /// Returns `true` if at least one edit can be undone.
    #[inline]
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    /// Returns `true` if at least one undone edit can be redone.
    #[inline]
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Returns the number of available undo steps.
    #[inline]
    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    /// Returns the number of available redo steps.
    #[inline]
    pub fn redo_depth(&self) -> usize {
        self.redo_stack.len()
    }

    #[inline]
    fn piece_slice(&self, piece: Piece) -> &[u8] {
        match piece.source {
            PieceSource::Original => &self.original.as_slice()[piece.start..piece.start + piece.len],
            PieceSource::Add => &self.add_buffer[piece.start..piece.start + piece.len],
        }
    }

    /// Reads up to `length` bytes starting at `offset` into a newly allocated `Vec<u8>`.
    ///
    /// Returns [`HexError::OutOfBounds`] when `offset > self.len()`. If `offset + length`
    /// extends past EOF, the returned slice is clamped to the remaining bytes.
    pub fn read_slice(&self, offset: u64, length: usize) -> Result<Vec<u8>> {
        if offset > self.total_len {
            return Err(HexError::OutOfBounds {
                offset,
                length: length as u64,
                doc_len: self.total_len,
            });
        }
        let avail = (self.total_len - offset).min(length as u64) as usize;
        let mut out = vec![0u8; avail];
        let copied = self.read_into(offset, &mut out);
        out.truncate(copied);
        Ok(out)
    }

    /// Reads up to `length` bytes starting at `offset` and formats them as space-separated
    /// uppercase hexadecimal pairs.
    pub fn read_hex(&self, offset: u64, length: usize) -> Result<String> {
        let bytes = self.read_slice(offset, length)?;
        Ok(format_hex_spaced(&bytes))
    }

    /// Copies bytes starting at `offset` directly into `dest`, returning the number of bytes read.
    pub fn read_into(&self, offset: u64, dest: &mut [u8]) -> usize {
        if offset >= self.total_len || dest.is_empty() {
            return 0;
        }
        let mut doc_pos = 0u64;
        let mut written = 0usize;
        let target_end = offset.saturating_add(dest.len() as u64).min(self.total_len);

        for &piece in &self.pieces {
            let piece_len = piece.len as u64;
            let piece_end = doc_pos + piece_len;
            if piece_end <= offset {
                doc_pos = piece_end;
                continue;
            }
            if doc_pos >= target_end {
                break;
            }

            let copy_start = offset.saturating_sub(doc_pos) as usize;
            let copy_end = (target_end - doc_pos).min(piece_len) as usize;
            let span = &self.piece_slice(piece)[copy_start..copy_end];
            dest[written..written + span.len()].copy_from_slice(span);
            written += span.len();
            doc_pos = piece_end;
        }
        written
    }

    /// Streams contiguous slices over `[start .. start + length)` without materializing the
    /// document into memory.
    ///
    /// Callback `f(doc_offset, slice)` returns `Ok(true)` to continue or `Ok(false)` to stop early.
    pub fn for_each_span<F>(&self, start: u64, length: u64, mut f: F) -> Result<()>
    where
        F: FnMut(u64, &[u8]) -> Result<bool>,
    {
        if start > self.total_len {
            return Err(HexError::OutOfBounds {
                offset: start,
                length,
                doc_len: self.total_len,
            });
        }
        let end = start.saturating_add(length).min(self.total_len);
        if start == end {
            return Ok(());
        }

        let mut doc_pos = 0u64;
        for &piece in &self.pieces {
            let piece_len = piece.len as u64;
            let piece_end = doc_pos + piece_len;
            if piece_end <= start {
                doc_pos = piece_end;
                continue;
            }
            if doc_pos >= end {
                break;
            }

            let slice_start = start.saturating_sub(doc_pos) as usize;
            let slice_end = (end - doc_pos).min(piece_len) as usize;
            let span_offset = doc_pos + slice_start as u64;
            let span = &self.piece_slice(piece)[slice_start..slice_end];
            if !f(span_offset, span)? {
                break;
            }
            doc_pos = piece_end;
        }
        Ok(())
    }

    /// Overwrites `data.len()` bytes starting at `offset` without changing the document length.
    pub fn overwrite(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let len = data.len() as u64;
        let Some(end) = offset.checked_add(len) else {
            return Err(HexError::OutOfBounds {
                offset,
                length: len,
                doc_len: self.total_len,
            });
        };
        if end > self.total_len {
            return Err(HexError::OutOfBounds {
                offset,
                length: len,
                doc_len: self.total_len,
            });
        }
        if data.is_empty() {
            return Ok(());
        }

        let add_start = self.append_to_add_buffer(data);
        let replacement = Piece {
            source: PieceSource::Add,
            start: add_start,
            len: data.len(),
        };

        self.push_undo_snapshot();
        self.replace_range(offset, end, Some(replacement));
        Ok(())
    }

    /// Overwrites bytes starting at `offset` from a hexadecimal string.
    pub fn overwrite_hex(&mut self, offset: u64, hex: &str) -> Result<()> {
        let data = parse_hex(hex)?;
        self.overwrite(offset, &data)
    }

    /// Inserts `data` at `offset` (`0..=self.len()`), growing the document length by `data.len()`.
    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if offset > self.total_len {
            return Err(HexError::OutOfBounds {
                offset,
                length: data.len() as u64,
                doc_len: self.total_len,
            });
        }
        if data.is_empty() {
            return Ok(());
        }

        let add_start = self.append_to_add_buffer(data);
        let inserted = Piece {
            source: PieceSource::Add,
            start: add_start,
            len: data.len(),
        };

        self.push_undo_snapshot();
        self.replace_range(offset, offset, Some(inserted));
        Ok(())
    }

    /// Inserts bytes parsed from a hexadecimal string at `offset`.
    pub fn insert_hex(&mut self, offset: u64, hex: &str) -> Result<()> {
        let data = parse_hex(hex)?;
        self.insert(offset, &data)
    }

    /// Deletes `length` bytes starting at `offset`, shrinking the document length by `length`.
    pub fn delete(&mut self, offset: u64, length: u64) -> Result<()> {
        let Some(end) = offset.checked_add(length) else {
            return Err(HexError::OutOfBounds {
                offset,
                length,
                doc_len: self.total_len,
            });
        };
        if end > self.total_len {
            return Err(HexError::OutOfBounds {
                offset,
                length,
                doc_len: self.total_len,
            });
        }
        if length == 0 {
            return Ok(());
        }

        self.push_undo_snapshot();
        self.replace_range(offset, end, None);
        Ok(())
    }

    /// Reverts the most recent edit, returning `true` if an edit was undone.
    pub fn undo(&mut self) -> bool {
        let Some(prev) = self.undo_stack.pop() else {
            return false;
        };
        let current = EditSnapshot {
            pieces: std::mem::replace(&mut self.pieces, prev.pieces),
            total_len: self.total_len,
            revision: self.revision,
        };
        self.total_len = prev.total_len;
        self.revision = prev.revision;
        self.redo_stack.push(current);
        true
    }

    /// Re-applies the most recently undone edit, returning `true` if an edit was redone.
    pub fn redo(&mut self) -> bool {
        let Some(next) = self.redo_stack.pop() else {
            return false;
        };
        let current = EditSnapshot {
            pieces: std::mem::replace(&mut self.pieces, next.pieces),
            total_len: self.total_len,
            revision: self.revision,
        };
        self.total_len = next.total_len;
        self.revision = next.revision;
        self.undo_stack.push(current);
        true
    }

    /// Formats `row_count` hex dump rows starting at `offset` with `bytes_per_row` bytes per row.
    ///
    /// Each row includes its offset, raw bytes, uppercase hex strings, ASCII preview, and
    /// per-byte modification markers.
    pub fn format_rows(&self, offset: u64, row_count: usize, bytes_per_row: usize) -> Result<Vec<HexRow>> {
        if bytes_per_row == 0 || bytes_per_row > 256 {
            return Err(HexError::InvalidArgument(format!(
                "bytesPerRow must be between 1 and 256 (got {bytes_per_row})"
            )));
        }
        if row_count > MAX_FORMAT_ROWS {
            return Err(HexError::InvalidArgument(format!(
                "rowCount must not exceed {MAX_FORMAT_ROWS} (got {row_count})"
            )));
        }
        let total_requested = (row_count as u64).saturating_mul(bytes_per_row as u64);
        if total_requested > MAX_FORMAT_BYTES {
            return Err(HexError::InvalidArgument(format!(
                "requested formatRows byte window ({total_requested}) exceeds limit {MAX_FORMAT_BYTES}"
            )));
        }
        if offset > self.total_len {
            return Err(HexError::OutOfBounds {
                offset,
                length: 0,
                doc_len: self.total_len,
            });
        }
        if row_count == 0 || offset == self.total_len {
            return Ok(Vec::new());
        }

        let available = (self.total_len - offset).min(total_requested) as usize;
        let mut raw_bytes = Vec::with_capacity(available);
        let mut mod_flags = Vec::with_capacity(available);

        let end = offset + available as u64;
        let mut doc_pos = 0u64;
        for &piece in &self.pieces {
            let piece_len = piece.len as u64;
            let piece_end = doc_pos + piece_len;
            if piece_end <= offset {
                doc_pos = piece_end;
                continue;
            }
            if doc_pos >= end {
                break;
            }

            let slice_start = offset.saturating_sub(doc_pos) as usize;
            let slice_end = (end - doc_pos).min(piece_len) as usize;
            let span = &self.piece_slice(piece)[slice_start..slice_end];
            let span_doc_start = doc_pos + slice_start as u64;
            let is_modified = match piece.source {
                PieceSource::Add => true,
                PieceSource::Original => (piece.start + slice_start) as u64 != span_doc_start,
            };
            raw_bytes.extend_from_slice(span);
            mod_flags.resize(mod_flags.len() + span.len(), is_modified);
            doc_pos = piece_end;
        }

        let mut rows = Vec::with_capacity(raw_bytes.len().div_ceil(bytes_per_row));
        for (row_idx, chunk) in raw_bytes.chunks(bytes_per_row).enumerate() {
            let row_offset = offset + (row_idx * bytes_per_row) as u64;
            let flag_start = row_idx * bytes_per_row;
            let modified = mod_flags[flag_start..flag_start + chunk.len()].to_vec();
            let has_modified = modified.iter().any(|&m| m);
            let hex_bytes = chunk.iter().copied().map(format_byte_upper).collect();
            let hex = format_hex_spaced(chunk);
            let ascii = format_ascii_preview(chunk);
            let offset_hex = if self.total_len > u64::from(u32::MAX) {
                format!("{row_offset:016X}")
            } else {
                format!("{row_offset:08X}")
            };

            rows.push(HexRow {
                offset: row_offset,
                offset_hex,
                bytes: chunk.to_vec(),
                hex_bytes,
                hex,
                ascii,
                modified,
                has_modified,
            });
        }
        Ok(rows)
    }

    /// Atomically saves the document back to its associated file path via sibling temp file,
    /// `sync_all`, and atomic rename, then re-mmaps the saved file and clears dirty state.
    pub fn save(&mut self) -> Result<()> {
        let Some(target) = self.path.clone() else {
            return Err(HexError::NoPath);
        };
        self.save_as(target)
    }

    /// Atomically saves the document to `target_path` via sibling temp file, `sync_all`, and
    /// atomic rename, updates the bound path, re-mmaps the saved file, and clears dirty state.
    pub fn save_as(&mut self, target_path: impl AsRef<Path>) -> Result<()> {
        let target = std::path::absolute(target_path.as_ref())?;
        if target.is_dir() {
            return Err(HexError::InvalidArgument(format!(
                "cannot save to directory `{}`",
                target.display()
            )));
        }
        let tmp_path = write_synced_temp_file(&target, |file| {
            let mut io_buf = Vec::with_capacity(STREAM_IO_CHUNK);
            self.for_each_span(0, self.total_len, |_, span| {
                let mut rem = span;
                while !rem.is_empty() {
                    let space = STREAM_IO_CHUNK - io_buf.len();
                    let take = rem.len().min(space);
                    io_buf.extend_from_slice(&rem[..take]);
                    rem = &rem[take..];
                    if io_buf.len() == STREAM_IO_CHUNK {
                        file.write_all(&io_buf)?;
                        io_buf.clear();
                    }
                }
                Ok(true)
            })?;
            if !io_buf.is_empty() {
                file.write_all(&io_buf)?;
            }
            Ok(())
        })?;

        #[cfg(windows)]
        let released_mapping = {
            let should_release = matches!(self.original, OriginalBuffer::Mapped(_))
                && (self.path.as_ref().is_some_and(|existing| existing == &target) || target.exists());
            if should_release {
                self.original = OriginalBuffer::Empty;
            }
            if let Err(err) = commit_temp_file(&tmp_path, &target) {
                if should_release {
                    if let Some(prev) = self.path.as_ref()
                        && let Ok(restored) = OriginalBuffer::open_file(prev)
                    {
                        self.original = restored;
                    } else {
                        self.pieces.clear();
                        self.total_len = 0;
                        self.undo_stack.clear();
                        self.redo_stack.clear();
                    }
                }
                return Err(err);
            }
            should_release
        };
        #[cfg(not(windows))]
        commit_temp_file(&tmp_path, &target)?;

        let remapped = match OriginalBuffer::open_file(&target) {
            Ok(buf) => buf,
            Err(err) => {
                #[cfg(windows)]
                if released_mapping {
                    self.pieces.clear();
                    self.total_len = 0;
                    self.undo_stack.clear();
                    self.redo_stack.clear();
                }
                return Err(err);
            },
        };
        let new_len = remapped.len();
        self.original = remapped;
        self.add_buffer.clear();
        self.pieces = if new_len > 0 {
            vec![Piece {
                source: PieceSource::Original,
                start: 0,
                len: new_len,
            }]
        } else {
            Vec::new()
        };
        self.total_len = new_len as u64;
        self.path = Some(target);
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.revision = self.next_revision;
        self.next_revision += 1;
        self.saved_revision = self.revision;
        Ok(())
    }

    /// Searches this document for an exact byte sequence using streaming chunked scanning.
    pub fn search_bytes(
        &self,
        needle: &[u8],
        options: crate::search::SearchOptions,
    ) -> Result<crate::search::SearchResult> {
        crate::search::search_bytes(self, needle, options)
    }

    /// Searches this document for an IDA-style hex pattern with `??` wildcards.
    pub fn search_hex_pattern(
        &self,
        pattern: &str,
        options: crate::search::SearchOptions,
    ) -> Result<crate::search::SearchResult> {
        crate::search::search_hex_pattern(self, pattern, options)
    }

    /// Searches this document for UTF-8, UTF-16LE, or UTF-16BE text.
    pub fn search_text(
        &self,
        query: &str,
        encoding: crate::search::TextEncoding,
        options: crate::search::SearchOptions,
    ) -> Result<crate::search::SearchResult> {
        crate::search::search_text(self, query, encoding, options)
    }

    /// Compares this document against `other` in streaming lockstep.
    pub fn diff_with(
        &self,
        other: &HexDocument,
        options: crate::diff::DiffOptions,
    ) -> Result<crate::diff::BinaryDiffResult> {
        crate::diff::diff_documents(self, other, options)
    }

    /// Decodes primitive and structured type interpretations at `offset`.
    pub fn inspect_at(
        &self,
        offset: u64,
        endian: crate::inspect::Endian,
    ) -> Result<crate::inspect::TypeInspection> {
        crate::inspect::inspect_at(self, offset, endian)
    }

    /// Decodes a declarative [`crate::schema::StructSchema`] starting at `offset`.
    pub fn decode_schema(
        &self,
        offset: u64,
        schema: &crate::schema::StructSchema,
    ) -> Result<crate::schema::DecodedSchema> {
        crate::schema::decode_schema(self, offset, schema)
    }

    /// Parses a JSON struct schema string and decodes it starting at `offset`.
    pub fn decode_schema_json(&self, offset: u64, schema_json: &str) -> Result<crate::schema::DecodedSchema> {
        crate::schema::decode_schema_json(self, offset, schema_json)
    }

    /// Computes streaming CRC32, SHA-256, and BLAKE3 checksums over `[offset..offset+length)`.
    pub fn checksums(&self, offset: Option<u64>, length: Option<u64>) -> Result<crate::analysis::Checksums> {
        crate::analysis::checksums(self, offset, length)
    }

    /// Computes a per-block Shannon entropy profile (`0.0..=8.0`) across the document.
    pub fn entropy_profile(
        &self,
        block_size: u64,
        max_blocks: Option<u32>,
    ) -> Result<crate::analysis::EntropyProfile> {
        crate::analysis::entropy_profile(self, block_size, max_blocks)
    }

    fn append_to_add_buffer(&mut self, data: &[u8]) -> usize {
        let start = self.add_buffer.len();
        self.add_buffer.extend_from_slice(data);
        start
    }

    fn push_undo_snapshot(&mut self) {
        self.undo_stack.push(EditSnapshot {
            pieces: self.pieces.clone(),
            total_len: self.total_len,
            revision: self.revision,
        });
        if self.undo_stack.len() > self.max_history {
            let overflow = self.undo_stack.len() - self.max_history;
            self.undo_stack.drain(0..overflow);
        }
        self.redo_stack.clear();
        self.revision = self.next_revision;
        self.next_revision += 1;
    }

    /// Replaces logical byte range `[start..end)` with optional `replacement` piece.
    fn replace_range(&mut self, start: u64, end: u64, replacement: Option<Piece>) {
        let mut next_pieces = Vec::with_capacity(self.pieces.len() + 2);
        let mut doc_pos = 0u64;
        let mut inserted = false;

        for &piece in &self.pieces {
            let piece_len = piece.len as u64;
            let piece_end = doc_pos + piece_len;

            if piece_end <= start {
                push_coalesced(&mut next_pieces, piece);
                doc_pos = piece_end;
                continue;
            }

            if doc_pos >= end {
                if !inserted {
                    if let Some(rep) = replacement {
                        push_coalesced(&mut next_pieces, rep);
                    }
                    inserted = true;
                }
                push_coalesced(&mut next_pieces, piece);
                doc_pos = piece_end;
                continue;
            }

            // Left remainder before `start`
            if doc_pos < start {
                let left_len = (start - doc_pos) as usize;
                push_coalesced(
                    &mut next_pieces,
                    Piece {
                        source: piece.source,
                        start: piece.start,
                        len: left_len,
                    },
                );
            }

            if !inserted {
                if let Some(rep) = replacement {
                    push_coalesced(&mut next_pieces, rep);
                }
                inserted = true;
            }

            // Right remainder after `end`
            if piece_end > end {
                let skip = (end - doc_pos) as usize;
                let right_len = (piece_end - end) as usize;
                push_coalesced(
                    &mut next_pieces,
                    Piece {
                        source: piece.source,
                        start: piece.start + skip,
                        len: right_len,
                    },
                );
            }

            doc_pos = piece_end;
        }

        if !inserted && let Some(rep) = replacement {
            push_coalesced(&mut next_pieces, rep);
        }

        let removed = end - start;
        let added = replacement.map_or(0, |p| p.len as u64);
        self.total_len = self.total_len - removed + added;
        self.pieces = next_pieces;
    }
}

fn push_coalesced(pieces: &mut Vec<Piece>, next: Piece) {
    if next.len == 0 {
        return;
    }
    if let Some(last) = pieces.last_mut()
        && last.source == next.source
        && last.start + last.len == next.start
    {
        last.len += next.len;
        return;
    }
    pieces.push(next);
}
