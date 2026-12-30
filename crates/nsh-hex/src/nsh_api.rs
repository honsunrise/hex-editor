//! Native Shell (`nshm`) bindings exposing `Hex` and `HexDocument` to TSX, enforced by NSH's
//! `Access` capability sandbox (`capabilities.fs.read` / `capabilities.fs.write`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use hex_editor::{
    BinaryDiffResult, Checksums, DecodedSchema, DiffOptions, Endian, EngineInfo, EntropyProfile, HexError,
    HexRow, SearchOptions, SearchResult, StructSchema, TextEncoding, TypeInspection,
};
use nsh_core::access::FileRefusal;
use nsh_core::element::{Instance, JsError, System, class, module};

/// Authorizes and resolves a file path against `capabilities.fs.read` (when `write == false`)
/// or `capabilities.fs.write` (when `write == true`), blocking relative escapes, `..` traversal,
/// and symlinks resolving outside granted roots.
pub fn authorize_hex_path(sys: &System, path: &str, write: bool) -> Result<PathBuf, HexError> {
    if path.is_empty() || path.contains('\0') {
        return Err(HexError::InvalidArgument("invalid file path".to_owned()));
    }
    authorize_path_inner(sys, Path::new(path), path, write)
}

/// Authorizes an already-resolved filesystem path (preserving raw OS bytes without lossy UTF-8
/// conversion) against `capabilities.fs.read` or `capabilities.fs.write`.
pub fn authorize_resolved_path(sys: &System, path: &Path, write: bool) -> Result<PathBuf, HexError> {
    if path.as_os_str().is_empty() {
        return Err(HexError::InvalidArgument("invalid file path".to_owned()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if path.as_os_str().as_bytes().contains(&0) {
            return Err(HexError::InvalidArgument("invalid file path".to_owned()));
        }
    }
    let display = path.to_string_lossy();
    authorize_path_inner(sys, path, &display, write)
}

fn authorize_path_inner(
    sys: &System,
    path: &Path,
    display_target: &str,
    write: bool,
) -> Result<PathBuf, HexError> {
    if !nsh_core::access::native_files(sys.os) {
        return Err(HexError::Unsupported(
            "native filesystem access is unavailable on this platform".to_owned(),
        ));
    }

    let data_dir = sys.data_dir.clone().unwrap_or_default();
    let capability = if write { "fs.write" } else { "fs.read" };

    let resolved = sys
        .access
        .authorize_file_with_paths(path, &data_dir, &sys.paths, write)
        .map_err(|refusal| map_file_refusal(refusal, capability, display_target))?;

    // Re-verify canonical target directly as `&Path` (never via `to_string_lossy`) when the file
    // or its parent already exists on disk.
    let final_path = if let Ok(canonical) = std::fs::canonicalize(&resolved) {
        if canonical != resolved {
            sys.access
                .authorize_file_with_paths(&canonical, &data_dir, &sys.paths, write)
                .map_err(|refusal| map_file_refusal(refusal, capability, display_target))?;
        }
        canonical
    } else if let Some(parent) = resolved.parent()
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
        && let Some(file_name) = resolved.file_name()
    {
        let canonical_target = canon_parent.join(file_name);
        if canonical_target != resolved {
            sys.access
                .authorize_file_with_paths(&canonical_target, &data_dir, &sys.paths, write)
                .map_err(|refusal| map_file_refusal(refusal, capability, display_target))?;
        }
        canonical_target
    } else {
        resolved
    };

    // Atomic saves create a sibling temp file in `final_path.parent()` before renaming over
    // `final_path`, so write operations must target a non-directory whose parent is also within
    // granted `fs.write` roots.
    if write {
        if final_path.is_dir() {
            return Err(HexError::InvalidArgument(format!(
                "cannot save to directory `{display_target}`"
            )));
        }
        let Some(parent) = final_path.parent() else {
            return Err(HexError::InvalidArgument(format!(
                "target path `{display_target}` has no parent directory"
            )));
        };
        sys.access
            .authorize_file_with_paths(parent, &data_dir, &sys.paths, true)
            .map_err(|refusal| map_file_refusal(refusal, capability, display_target))?;
    }

    Ok(final_path)
}

fn map_file_refusal(refusal: FileRefusal, capability: &str, target: &str) -> HexError {
    let message = match refusal {
        FileRefusal::NotGranted(msg) => format!("nsh-hex {capability} access to `{target}` denied: {msg}"),
        FileRefusal::Invalid(msg) => format!("nsh-hex rejected path `{target}`: {msg}"),
        other => format!("nsh-hex {capability} access to `{target}` denied: {other}"),
    };
    HexError::AccessDenied {
        message,
        capability: capability.to_owned(),
        target: target.to_owned(),
    }
}

/// Top-level `Hex` module namespace exported from `"nsh-hex"`.
#[module]
#[derive(Default)]
#[non_exhaustive]
pub struct Hex;

#[module]
impl Hex {
    /// Returns metadata describing the embedded `hex-editor` engine.
    pub fn engine_info() -> EngineInfo {
        hex_editor::engine_info()
    }

    /// Opens an existing file via read-only OS memory mapping (requires `capabilities.fs.read`).
    pub fn open(path: String, sys: System) -> Result<HexDocument, JsError> {
        HexDocument::open(path, sys)
    }

    /// Creates an in-memory [`HexDocument`] from a `Uint8Array`.
    pub fn from_bytes(bytes: Vec<u8>) -> HexDocument {
        HexDocument::from_bytes(bytes)
    }

    /// Creates an in-memory [`HexDocument`] from a hexadecimal string.
    pub fn from_hex(hex: String) -> Result<HexDocument, JsError> {
        HexDocument::from_hex(hex)
    }

    /// Creates an empty (0-byte) in-memory [`HexDocument`].
    pub fn empty() -> HexDocument {
        HexDocument::empty()
    }

    /// Compares two open [`HexDocument`] instances in streaming lockstep.
    pub fn diff_documents(
        left: Instance<HexDocument>,
        right: Instance<HexDocument>,
        options: Option<DiffOptions>,
    ) -> Result<BinaryDiffResult, JsError> {
        if left.is_disposed() || right.is_disposed() {
            return Err(JsError::Type("cannot diff a disposed HexDocument".to_owned()));
        }
        let opts = options.unwrap_or_default();
        left.with(|l| right.with(|r| hex_editor::diff_documents(&l.inner, &r.inner, opts)))
            .map_err(Into::into)
    }

    /// Compares two raw `Uint8Array` buffers and returns diff hunks and summary statistics.
    pub fn diff_bytes(
        left: Vec<u8>,
        right: Vec<u8>,
        options: Option<DiffOptions>,
    ) -> Result<BinaryDiffResult, JsError> {
        hex_editor::diff_bytes(&left, &right, options.unwrap_or_default()).map_err(Into::into)
    }

    /// Opens two files with `capabilities.fs.read` and compares them via streaming `mmap` diff.
    pub fn diff_files(
        left_path: String,
        right_path: String,
        options: Option<DiffOptions>,
        sys: System,
    ) -> Result<BinaryDiffResult, JsError> {
        let resolved_left = authorize_hex_path(&sys, &left_path, false)?;
        let resolved_right = authorize_hex_path(&sys, &right_path, false)?;
        let left_doc = hex_editor::HexDocument::open(&resolved_left)?;
        let right_doc = hex_editor::HexDocument::open(&resolved_right)?;
        hex_editor::diff_documents(&left_doc, &right_doc, options.unwrap_or_default()).map_err(Into::into)
    }

    /// Returns the list of built-in preset binary struct schema names.
    pub fn preset_schemas() -> Vec<String> {
        hex_editor::preset_schema_names()
    }

    /// Returns the built-in PNG signature + `IHDR` struct schema.
    pub fn png_header_schema() -> StructSchema {
        hex_editor::png_header_schema()
    }

    /// Returns the built-in 64-bit ELF executable header struct schema.
    pub fn elf64_header_schema() -> StructSchema {
        hex_editor::elf64_header_schema()
    }

    /// Returns the built-in ZIP local file header struct schema.
    pub fn zip_local_file_header_schema() -> StructSchema {
        hex_editor::zip_local_file_header_schema()
    }

    /// Parses a hexadecimal string into raw bytes (`Uint8Array`).
    pub fn parse_hex(hex: String) -> Result<Vec<u8>, JsError> {
        hex_editor::parse_hex(&hex).map_err(Into::into)
    }

    /// Formats a `Uint8Array` as space-separated uppercase hexadecimal pairs.
    pub fn format_hex(bytes: Vec<u8>) -> String {
        hex_editor::format_hex_spaced(&bytes)
    }
}

/// Sandboxed `mmap`-backed binary hex document exposed to Native Shell JS/TSX applications.
#[class]
pub struct HexDocument {
    inner: hex_editor::HexDocument,
}

#[class]
impl HexDocument {
    /// Opens an existing file via read-only OS memory mapping (requires `capabilities.fs.read`).
    pub fn open(path: String, sys: System) -> Result<Self, JsError> {
        let resolved = authorize_hex_path(&sys, &path, false)?;
        let inner = hex_editor::HexDocument::open(&resolved)?;
        Ok(Self { inner })
    }

    /// Creates an in-memory document from a `Uint8Array`.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            inner: hex_editor::HexDocument::from_bytes(bytes),
        }
    }

    /// Creates an in-memory document parsed from a hexadecimal string.
    pub fn from_hex(hex: String) -> Result<Self, JsError> {
        let inner = hex_editor::HexDocument::from_hex(&hex)?;
        Ok(Self { inner })
    }

    /// Creates an empty (0-byte) in-memory document.
    pub fn empty() -> Self {
        Self {
            inner: hex_editor::HexDocument::empty(),
        }
    }

    /// Current logical byte length of the document.
    #[getter]
    pub fn len(&self) -> u64 {
        self.inner.len()
    }

    /// Whether the document contains zero bytes.
    #[getter]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Whether the document has unsaved modifications.
    #[getter]
    pub fn is_dirty(&self) -> bool {
        self.inner.is_dirty()
    }

    /// Associated file path on disk, or `null` for in-memory documents.
    #[getter]
    pub fn path(&self) -> Option<String> {
        self.inner.path().map(|p| p.to_string_lossy().into_owned())
    }

    /// Current number of piece-table spans.
    #[getter]
    pub fn piece_count(&self) -> u32 {
        u32::try_from(self.inner.piece_count()).unwrap_or(u32::MAX)
    }

    /// Whether at least one edit can be undone.
    #[getter]
    pub fn can_undo(&self) -> bool {
        self.inner.can_undo()
    }

    /// Whether at least one undone edit can be redone.
    #[getter]
    pub fn can_redo(&self) -> bool {
        self.inner.can_redo()
    }

    /// Number of available undo steps.
    #[getter]
    pub fn undo_depth(&self) -> u32 {
        self.inner.undo_depth() as u32
    }

    /// Number of available redo steps.
    #[getter]
    pub fn redo_depth(&self) -> u32 {
        self.inner.redo_depth() as u32
    }

    /// Reads up to `length` bytes starting at `offset` as a `Uint8Array`.
    pub fn read_slice(&self, offset: u64, length: u32) -> Result<Vec<u8>, JsError> {
        self.inner.read_slice(offset, length as usize).map_err(Into::into)
    }

    /// Reads up to `length` bytes starting at `offset` as space-separated uppercase hex.
    pub fn read_hex(&self, offset: u64, length: u32) -> Result<String, JsError> {
        self.inner.read_hex(offset, length as usize).map_err(Into::into)
    }

    /// Formats `rowCount` hex dump rows starting at `offset` with `bytesPerRow` (defaults to `16`).
    pub fn format_rows(
        &self,
        offset: u64,
        row_count: u32,
        bytes_per_row: Option<u32>,
    ) -> Result<Vec<HexRow>, JsError> {
        self.inner
            .format_rows(offset, row_count as usize, bytes_per_row.unwrap_or(16) as usize)
            .map_err(Into::into)
    }

    /// Overwrites bytes starting at `offset` without changing document length.
    pub fn overwrite(&mut self, offset: u64, bytes: Vec<u8>) -> Result<(), JsError> {
        self.inner.overwrite(offset, &bytes).map_err(Into::into)
    }

    /// Overwrites bytes starting at `offset` from a hexadecimal string.
    pub fn overwrite_hex(&mut self, offset: u64, hex: String) -> Result<(), JsError> {
        self.inner.overwrite_hex(offset, &hex).map_err(Into::into)
    }

    /// Inserts bytes at `offset`, growing document length.
    pub fn insert(&mut self, offset: u64, bytes: Vec<u8>) -> Result<(), JsError> {
        self.inner.insert(offset, &bytes).map_err(Into::into)
    }

    /// Inserts bytes parsed from a hexadecimal string at `offset`.
    pub fn insert_hex(&mut self, offset: u64, hex: String) -> Result<(), JsError> {
        self.inner.insert_hex(offset, &hex).map_err(Into::into)
    }

    /// Deletes `length` bytes starting at `offset`, shrinking document length.
    pub fn delete(&mut self, offset: u64, length: u64) -> Result<(), JsError> {
        self.inner.delete(offset, length).map_err(Into::into)
    }

    /// Reverts the most recent edit, returning `true` if undone.
    pub fn undo(&mut self) -> bool {
        self.inner.undo()
    }

    /// Re-applies the most recently undone edit, returning `true` if redone.
    pub fn redo(&mut self) -> bool {
        self.inner.redo()
    }

    /// Atomically saves the document back to its bound file path (requires `capabilities.fs.write`).
    pub fn save(&mut self, sys: System) -> Result<(), JsError> {
        let Some(bound) = self.inner.path().map(Path::to_path_buf) else {
            return Err(HexError::NoPath.into());
        };
        let authorized = authorize_resolved_path(&sys, &bound, true)?;
        self.inner.save_as(&authorized).map_err(Into::into)
    }

    /// Atomically saves the document to `path` (requires `capabilities.fs.write`) and returns the
    /// resolved path.
    pub fn save_as(&mut self, path: String, sys: System) -> Result<String, JsError> {
        let resolved = authorize_hex_path(&sys, &path, true)?;
        self.inner.save_as(&resolved)?;
        Ok(resolved.to_string_lossy().into_owned())
    }

    /// Searches for an exact byte sequence across piece-table spans without full materialization.
    pub fn search_bytes(
        &self,
        pattern: Vec<u8>,
        options: Option<SearchOptions>,
    ) -> Result<SearchResult, JsError> {
        self.inner
            .search_bytes(&pattern, options.unwrap_or_default())
            .map_err(Into::into)
    }

    /// Searches for an IDA-style hexadecimal pattern with `??` wildcards.
    pub fn search_hex_pattern(
        &self,
        pattern: String,
        options: Option<SearchOptions>,
    ) -> Result<SearchResult, JsError> {
        self.inner
            .search_hex_pattern(&pattern, options.unwrap_or_default())
            .map_err(Into::into)
    }

    /// Searches for UTF-8, UTF-16LE, or UTF-16BE text with optional case-insensitive matching.
    pub fn search_text(
        &self,
        query: String,
        encoding: Option<TextEncoding>,
        options: Option<SearchOptions>,
    ) -> Result<SearchResult, JsError> {
        self.inner
            .search_text(&query, encoding.unwrap_or_default(), options.unwrap_or_default())
            .map_err(Into::into)
    }

    /// Compares this document against another [`HexDocument`] in streaming lockstep.
    pub fn diff_with(
        &self,
        other: Instance<HexDocument>,
        options: Option<DiffOptions>,
    ) -> Result<BinaryDiffResult, JsError> {
        if other.is_disposed() {
            return Err(JsError::Type("cannot diff against a disposed HexDocument".to_owned()));
        }
        let opts = options.unwrap_or_default();
        other
            .with(|r| self.inner.diff_with(&r.inner, opts))
            .map_err(Into::into)
    }

    /// Decodes primitive and structured type interpretations at `offset`.
    pub fn inspect_at(&self, offset: u64, endian: Option<Endian>) -> Result<TypeInspection, JsError> {
        self.inner
            .inspect_at(offset, endian.unwrap_or_default())
            .map_err(Into::into)
    }

    /// Decodes a declarative [`StructSchema`] starting at `offset`.
    pub fn decode_schema(&self, offset: u64, schema: StructSchema) -> Result<DecodedSchema, JsError> {
        self.inner.decode_schema(offset, &schema).map_err(Into::into)
    }

    /// Parses a JSON [`StructSchema`] string and decodes it starting at `offset`.
    pub fn decode_schema_json(&self, offset: u64, schema_json: String) -> Result<DecodedSchema, JsError> {
        self.inner
            .decode_schema_json(offset, &schema_json)
            .map_err(Into::into)
    }

    /// Computes streaming CRC32, SHA-256, and BLAKE3 checksums over an optional byte range.
    pub fn checksums(&self, offset: Option<u64>, length: Option<u64>) -> Result<Checksums, JsError> {
        self.inner.checksums(offset, length).map_err(Into::into)
    }

    /// Computes a per-block Shannon entropy profile (`0.0..=8.0`) across the document.
    pub fn entropy_profile(
        &self,
        block_size: u64,
        max_blocks: Option<u32>,
    ) -> Result<EntropyProfile, JsError> {
        self.inner
            .entropy_profile(block_size, max_blocks)
            .map_err(Into::into)
    }
}
