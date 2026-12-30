//! Native Shell (`nshm`) `mmap`-backed binary hex editor, diff, and schema inspector module
//! backed by [`hex_editor`].
//!
//! `nsh-hex` re-exports the pure-Rust [`hex_editor`] API and wraps it with Native Shell capability
//! enforcement (`capabilities.fs.read` for opening/diffing files and `capabilities.fs.write` for
//! atomic `save`/`saveAs`, including canonicalized symlink escape checks), exporting `Hex` and
//! `HexDocument` under `"nsh-hex"`.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
pub mod nsh_api;

pub use hex_editor::{
    BinaryDiffHunk, BinaryDiffResult, BitflagDef, Checksums, DecodedField, DecodedSchema, DiffHunkKind,
    DiffOptions, Endian, EngineInfo, EntropyBlock, EntropyProfile, EnumVariantDef, FieldKind, HexDocument,
    HexError, HexRow, PatternByte, Result, SchemaField, SearchMatch, SearchOptions, SearchResult,
    SignedVarintValue, StructSchema, TextEncoding, TypeInspection, VarintValue, checksums, decode_schema,
    decode_schema_json, decode_sleb128, decode_uleb128, diff_bytes, diff_documents, elf64_header_schema,
    engine_info, entropy_profile, format_ascii_preview, format_byte_upper, format_hex_compact_lower,
    format_hex_spaced, format_unix_timestamp, inspect_at, inspect_bytes, parse_hex, parse_hex_pattern,
    png_header_schema, preset_schema_names, search_bytes, search_hex_pattern, search_text, shannon_entropy,
    zip_local_file_header_schema,
};
#[cfg(feature = "nsh")]
pub use nsh_api::{Hex, HexDocument as NshHexDocument, authorize_hex_path, authorize_resolved_path};

/// Native Shell (`nshm`) entry point exporting `Hex` and `HexDocument` under `"nsh-hex"`.
#[cfg(feature = "nsh")]
#[nsh_core::element::native_module("nsh-hex")]
fn native(registry: &mut nsh_core::element::Registry) {
    registry.module::<nsh_api::Hex>().class::<nsh_api::HexDocument>();
}
