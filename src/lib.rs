//! High-performance `mmap`-backed binary hex editor, wildcard search, binary diff,
//! entropy analyzer, and declarative binary struct schema decoder.
//!
//! `hex-editor` is a pure-Rust library with zero Native Shell (`nsh-core`) dependencies by default.
//! Enable the optional `nsh` feature to derive `nsh_core::element::{JsObject, PropEnum}` on
//! public data types.

#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod analysis;
pub mod diff;
pub mod document;
pub mod error;
pub mod hex_util;
pub mod inspect;
pub mod schema;
mod storage;

pub use analysis::{Checksums, EntropyBlock, EntropyProfile, checksums, entropy_profile, shannon_entropy};
pub use diff::{BinaryDiffHunk, BinaryDiffResult, DiffHunkKind, DiffOptions, diff_bytes, diff_documents};
pub use document::{HexDocument, HexRow};
pub use error::{HexError, Result};
pub use hex_util::{
    format_ascii_preview, format_byte_upper, format_hex_compact_lower, format_hex_spaced, parse_hex,
};
pub use inspect::{
    Endian, SignedVarintValue, TypeInspection, VarintValue, decode_sleb128, decode_uleb128,
    format_unix_timestamp, inspect_at, inspect_bytes,
};
#[cfg(feature = "nsh")]
use nsh_core::element::JsObject;
pub use schema::{
    BitflagDef, DecodedField, DecodedSchema, EnumVariantDef, FieldKind, SchemaField, StructSchema,
    decode_schema, decode_schema_json, elf64_header_schema, png_header_schema, preset_schema_names,
    zip_local_file_header_schema,
};
pub use search::{
    PatternByte, SearchMatch, SearchOptions, SearchResult, TextEncoding, parse_hex_pattern, search_bytes,
    search_hex_pattern, search_text,
};
use serde::{Deserialize, Serialize};

pub mod search;

/// Metadata describing the `hex-editor` binary editing and inspection engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct EngineInfo {
    /// Engine crate name (`"hex-editor"`).
    pub name: String,
    /// Engine semantic version.
    pub version: String,
    /// Whether read-only `mmap` backing is enabled.
    pub mmap_backed: bool,
    /// Supported streaming hash algorithms.
    pub hash_algorithms: Vec<String>,
    /// Built-in binary struct schema presets.
    pub preset_schemas: Vec<String>,
}

/// Returns metadata describing the embedded `hex-editor` engine.
pub fn engine_info() -> EngineInfo {
    EngineInfo {
        name: "hex-editor".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        mmap_backed: true,
        hash_algorithms: vec!["crc32".to_owned(), "sha256".to_owned(), "blake3".to_owned()],
        preset_schemas: preset_schema_names(),
    }
}
