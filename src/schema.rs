//! Declarative JSON-deserializable binary struct schema decoder and built-in format presets.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use std::cell::Cell;
use std::collections::HashMap;

#[cfg(feature = "nsh")]
use nsh_core::element::{JsHost, JsIn, JsKind, JsObject, JsOwned, JsValue, PropEnum, PropError, TsTypes};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::document::HexDocument;
use crate::error::{HexError, Result};
use crate::hex_util::{format_ascii_preview, format_hex_spaced, parse_hex};
use crate::inspect::Endian;

const MAX_NESTING_DEPTH: usize = 32;
const MAX_FIELD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARRAY_COUNT: u64 = 65_536;
const MAX_TOTAL_NODES: usize = 65_536;
const MAX_TOTAL_JSON_BYTES: usize = 32 * 1024 * 1024;
const RAW_HEX_PREVIEW_LIMIT: usize = 64;

/// Supported field types in a declarative [`StructSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum FieldKind {
    /// Unsigned 8-bit integer.
    U8,
    /// Signed 8-bit integer.
    I8,
    /// Unsigned 16-bit integer.
    U16,
    /// Signed 16-bit integer.
    I16,
    /// Unsigned 32-bit integer.
    U32,
    /// Signed 32-bit integer.
    I32,
    /// Unsigned 64-bit integer.
    U64,
    /// Signed 64-bit integer.
    I64,
    /// IEEE-754 32-bit float.
    F32,
    /// IEEE-754 64-bit float.
    F64,
    /// Raw byte sequence of fixed `length` or length taken from an earlier integer `lengthField`.
    Bytes,
    /// Fixed signature bytes verified against `expectedHex`.
    Magic,
    /// Fixed or `lengthField`-sized ASCII string.
    Ascii,
    /// NUL-terminated string bounded by `maxLength`.
    Cstring,
    /// Length-prefixed UTF-8 string (`prefixBytes`: 1, 2, or 4; defaults to 2).
    Utf8LenPrefixed,
    /// Unsigned integer bitmask decoded into active flag names (`width`: 1, 2, 4, or 8).
    Bitflags,
    /// Unsigned integer mapped to named enum variants (`width`: 1, 2, 4, or 8).
    EnumMap,
    /// Nested struct with child `fields` and optional `endian` override.
    Struct,
    /// Counted array (`count` or `countField`) of `elementKind` primitives or inline `fields` structs.
    Array,
}

impl FieldKind {
    fn type_label(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::I8 => "i8",
            Self::U16 => "u16",
            Self::I16 => "i16",
            Self::U32 => "u32",
            Self::I32 => "i32",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Bytes => "bytes",
            Self::Magic => "magic",
            Self::Ascii => "ascii",
            Self::Cstring => "cstring",
            Self::Utf8LenPrefixed => "utf8LenPrefixed",
            Self::Bitflags => "bitflags",
            Self::EnumMap => "enumMap",
            Self::Struct => "struct",
            Self::Array => "array",
        }
    }
}

/// Named bitmask entry inside a [`FieldKind::Bitflags`] field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct BitflagDef {
    /// Human-readable flag name (e.g. `"UTF8"`).
    pub name: String,
    /// Non-zero bitmask value (e.g. `0x0800`).
    pub mask: u64,
}

/// Named variant entry inside a [`FieldKind::EnumMap`] field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct EnumVariantDef {
    /// Integer discriminant value.
    pub value: u64,
    /// Human-readable variant label.
    pub name: String,
}

/// Single field specification in a [`StructSchema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaField {
    /// Field name.
    pub name: String,
    /// Field data kind.
    #[serde(alias = "type")]
    pub kind: FieldKind,
    /// Optional per-field endianness override (inherits parent schema endian when omitted).
    #[serde(default)]
    pub endian: Option<Endian>,
    /// Fixed byte length for `bytes` or `ascii`.
    #[serde(default)]
    pub length: Option<u32>,
    /// Earlier integer field name providing dynamic byte length for `bytes` or `ascii`.
    #[serde(default)]
    pub length_field: Option<String>,
    /// Maximum byte scan length for `cstring`.
    #[serde(default)]
    pub max_length: Option<u32>,
    /// Expected hex signature for `magic` (e.g. `"89 50 4E 47 0D 0A 1A 0A"`).
    #[serde(default)]
    pub expected_hex: Option<String>,
    /// Length-prefix byte width for `utf8LenPrefixed` (`1`, `2`, or `4`; defaults to `2`).
    #[serde(default)]
    pub prefix_bytes: Option<u16>,
    /// Integer byte width for `bitflags` or `enumMap` (`1`, `2`, `4`, or `8`; defaults to `4`).
    #[serde(default)]
    pub width: Option<u16>,
    /// Bitflag definitions for `bitflags`.
    #[serde(default)]
    pub flags: Option<Vec<BitflagDef>>,
    /// Variant mappings for `enumMap`.
    #[serde(default)]
    pub variants: Option<Vec<EnumVariantDef>>,
    /// Child field definitions for `struct` or inline struct elements of an `array`.
    #[serde(default)]
    pub fields: Option<Vec<SchemaField>>,
    /// Fixed element count for `array`.
    #[serde(default)]
    pub count: Option<u32>,
    /// Earlier integer field name providing dynamic element count for `array`.
    #[serde(default)]
    pub count_field: Option<String>,
    /// Primitive/scalar element kind for `array` when `fields` is omitted.
    #[serde(default)]
    pub element_kind: Option<FieldKind>,
}

impl SchemaField {
    /// Creates a minimal [`SchemaField`] with the given `name` and `kind`.
    pub fn new(name: impl Into<String>, kind: FieldKind) -> Self {
        Self {
            name: name.into(),
            kind,
            endian: None,
            length: None,
            length_field: None,
            max_length: None,
            expected_hex: None,
            prefix_bytes: None,
            width: None,
            flags: None,
            variants: None,
            fields: None,
            count: None,
            count_field: None,
            element_kind: None,
        }
    }
}

#[cfg(feature = "nsh")]
thread_local! {
    static SCHEMA_FIELD_JS_DEPTH: Cell<usize> = const { Cell::new(0) };
}

#[cfg(feature = "nsh")]
struct SchemaJsDepthGuard;

#[cfg(feature = "nsh")]
impl SchemaJsDepthGuard {
    fn enter() -> std::result::Result<Self, PropError> {
        SCHEMA_FIELD_JS_DEPTH.with(|cell| {
            let cur = cell.get();
            if cur > MAX_NESTING_DEPTH {
                return Err(PropError(format!(
                    "schema field nesting depth exceeds maximum of {MAX_NESTING_DEPTH}"
                )));
            }
            cell.set(cur + 1);
            Ok(Self)
        })
    }
}

#[cfg(feature = "nsh")]
impl Drop for SchemaJsDepthGuard {
    fn drop(&mut self) {
        SCHEMA_FIELD_JS_DEPTH.with(|cell| cell.set(cell.get().saturating_sub(1)));
    }
}

#[cfg(feature = "nsh")]
fn read_optional_js_field<T: JsValue>(obj: JsIn<'_>, key: &str) -> std::result::Result<Option<T>, PropError> {
    let raw = obj.field(key)?;
    if raw.get().is_nullish() {
        return Ok(None);
    }
    T::from_js(raw.get())
        .map(Some)
        .map_err(|err| PropError(format!("{key}: {err}")))
}

#[cfg(feature = "nsh")]
fn write_optional_js_field<T: JsValue>(
    host: &dyn JsHost,
    obj: nsh_core::element::JsRaw,
    key: &str,
    value: &Option<T>,
) -> std::result::Result<(), PropError> {
    if let Some(val) = value {
        let js_val = val.to_js(host)?;
        host.set_field(obj, key, js_val.into_raw())?;
    }
    Ok(())
}

#[cfg(feature = "nsh")]
impl JsValue for SchemaField {
    fn ts_type(types: &mut TsTypes) -> String {
        types.declare("SchemaField", |types| {
            let kind_ty = FieldKind::ts_type(types);
            let endian_ty = Endian::ts_type(types);
            let flag_ty = BitflagDef::ts_type(types);
            let variant_ty = EnumVariantDef::ts_type(types);
            format!(
                "export interface SchemaField {{\n  \
                 name: string;\n  \
                 kind: {kind_ty};\n  \
                 endian?: {endian_ty};\n  \
                 length?: number;\n  \
                 lengthField?: string;\n  \
                 maxLength?: number;\n  \
                 expectedHex?: string;\n  \
                 prefixBytes?: number;\n  \
                 width?: number;\n  \
                 flags?: ({flag_ty})[];\n  \
                 variants?: ({variant_ty})[];\n  \
                 fields?: (SchemaField)[];\n  \
                 count?: number;\n  \
                 countField?: string;\n  \
                 elementKind?: {kind_ty};\n\
                 }}"
            )
        })
    }

    fn from_js(value: JsIn<'_>) -> std::result::Result<Self, PropError> {
        if value.kind() != JsKind::Object {
            return Err(value.expected("a SchemaField object"));
        }
        let _guard = SchemaJsDepthGuard::enter()?;

        let name_raw = value.field("name")?;
        let name = String::from_js(name_raw.get()).map_err(|e| PropError(format!("name: {e}")))?;

        let kind_raw = value.field("kind")?;
        let kind = if !kind_raw.get().is_nullish() {
            FieldKind::from_js(kind_raw.get()).map_err(|e| PropError(format!("kind: {e}")))?
        } else {
            let type_raw = value.field("type")?;
            FieldKind::from_js(type_raw.get()).map_err(|e| PropError(format!("kind: {e}")))?
        };

        Ok(Self {
            name,
            kind,
            endian: read_optional_js_field(value, "endian")?,
            length: read_optional_js_field(value, "length")?,
            length_field: read_optional_js_field(value, "lengthField")?,
            max_length: read_optional_js_field(value, "maxLength")?,
            expected_hex: read_optional_js_field(value, "expectedHex")?,
            prefix_bytes: read_optional_js_field(value, "prefixBytes")?,
            width: read_optional_js_field(value, "width")?,
            flags: read_optional_js_field(value, "flags")?,
            variants: read_optional_js_field(value, "variants")?,
            fields: {
                let raw = value.field("fields")?;
                if raw.get().is_nullish() {
                    None
                } else {
                    let len = raw
                        .get()
                        .array_len()?
                        .ok_or_else(|| PropError(format!("fields: {}", raw.get().expected("an array"))))?;
                    let mut out = Vec::with_capacity(len.min(256));
                    for i in 0..len {
                        let item = raw.get().index(i)?;
                        out.push(SchemaField::from_js(item.get()).map_err(|err| {
                            if err.0.contains("nesting depth") {
                                err
                            } else {
                                PropError(format!("fields[{i}]: {err}"))
                            }
                        })?);
                    }
                    Some(out)
                }
            },
            count: read_optional_js_field(value, "count")?,
            count_field: read_optional_js_field(value, "countField")?,
            element_kind: read_optional_js_field(value, "elementKind")?,
        })
    }

    fn to_js<'a>(&self, host: &'a dyn JsHost) -> std::result::Result<JsOwned<'a>, PropError> {
        let _guard = SchemaJsDepthGuard::enter()?;
        let obj = host.new_object()?;
        let owned = JsOwned::new(host, obj);
        let raw = owned.get().raw();

        host.set_field(raw, "name", self.name.to_js(host)?.into_raw())?;
        host.set_field(raw, "kind", self.kind.to_js(host)?.into_raw())?;
        write_optional_js_field(host, raw, "endian", &self.endian)?;
        write_optional_js_field(host, raw, "length", &self.length)?;
        write_optional_js_field(host, raw, "lengthField", &self.length_field)?;
        write_optional_js_field(host, raw, "maxLength", &self.max_length)?;
        write_optional_js_field(host, raw, "expectedHex", &self.expected_hex)?;
        write_optional_js_field(host, raw, "prefixBytes", &self.prefix_bytes)?;
        write_optional_js_field(host, raw, "width", &self.width)?;
        write_optional_js_field(host, raw, "flags", &self.flags)?;
        write_optional_js_field(host, raw, "variants", &self.variants)?;
        write_optional_js_field(host, raw, "fields", &self.fields)?;
        write_optional_js_field(host, raw, "count", &self.count)?;
        write_optional_js_field(host, raw, "countField", &self.count_field)?;
        write_optional_js_field(host, raw, "elementKind", &self.element_kind)?;

        Ok(owned)
    }
}

/// Top-level declarative binary struct schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct StructSchema {
    /// Schema name (e.g. `"pngHeader"`).
    pub name: String,
    /// Default byte order for multi-byte fields (defaults to [`Endian::Little`]).
    #[serde(default)]
    pub endian: Option<Endian>,
    /// Ordered list of struct fields.
    pub fields: Vec<SchemaField>,
}

/// Decoded value tree node for a single field in a [`DecodedSchema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct DecodedField {
    /// Field name.
    pub name: String,
    /// Canonical type description (e.g. `"u32"`, `"bytes(7)"`, `"array[3]"`).
    pub type_name: String,
    /// Starting byte offset of this field in the document.
    pub offset: u64,
    /// Consumed byte length of this field.
    pub length: u64,
    /// Uppercase space-separated hex preview of the field bytes (clamped to 64 bytes).
    pub raw_hex: String,
    /// Compact JSON representation of the decoded value.
    pub value_json: String,
    /// Human-readable formatted summary of the decoded value.
    pub display: String,
    /// Decoded child fields for `struct` and `array` nodes.
    pub children: Vec<DecodedField>,
}

/// Result of decoding a [`StructSchema`] at a document offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct DecodedSchema {
    /// Schema name.
    pub name: String,
    /// Effective root byte order.
    pub endian: Endian,
    /// Starting byte offset.
    pub offset: u64,
    /// Total bytes consumed across all fields.
    pub total_bytes: u64,
    /// Decoded top-level fields.
    pub fields: Vec<DecodedField>,
}

/// Decodes a [`StructSchema`] starting at `offset` in `doc`.
pub fn decode_schema(doc: &HexDocument, offset: u64, schema: &StructSchema) -> Result<DecodedSchema> {
    if offset > doc.len() {
        return Err(HexError::OutOfBounds {
            offset,
            length: 0,
            doc_len: doc.len(),
        });
    }
    let endian = schema.endian.unwrap_or(Endian::Little);
    let mut cursor = offset;
    let mut scope: HashMap<String, i128> = HashMap::new();
    let mut budget = DecodeBudget::new();
    let fields = decode_field_list(doc, &mut cursor, endian, &schema.fields, &mut scope, 0, &mut budget)?;

    Ok(DecodedSchema {
        name: schema.name.clone(),
        endian,
        offset,
        total_bytes: cursor - offset,
        fields,
    })
}

/// Parses a JSON [`StructSchema`] string and decodes it at `offset` in `doc`.
pub fn decode_schema_json(doc: &HexDocument, offset: u64, schema_json: &str) -> Result<DecodedSchema> {
    let schema: StructSchema = serde_json::from_str(schema_json)
        .map_err(|err| HexError::InvalidSchema(format!("invalid schema JSON: {err}")))?;
    decode_schema(doc, offset, &schema)
}

struct DecodeBudget {
    remaining_nodes: usize,
    remaining_json_bytes: usize,
}

impl DecodeBudget {
    fn new() -> Self {
        Self {
            remaining_nodes: MAX_TOTAL_NODES,
            remaining_json_bytes: MAX_TOTAL_JSON_BYTES,
        }
    }

    fn consume_node(&mut self) -> Result<()> {
        if self.remaining_nodes == 0 {
            return Err(HexError::SchemaDecode(format!(
                "decoded schema exceeds maximum node limit of {MAX_TOTAL_NODES}"
            )));
        }
        self.remaining_nodes -= 1;
        Ok(())
    }

    fn consume_json(&mut self, bytes: usize) -> Result<()> {
        if bytes > self.remaining_json_bytes {
            return Err(HexError::SchemaDecode(format!(
                "decoded schema serialized output exceeds limit of {MAX_TOTAL_JSON_BYTES} bytes"
            )));
        }
        self.remaining_json_bytes -= bytes;
        Ok(())
    }
}

fn decode_field_list(
    doc: &HexDocument,
    cursor: &mut u64,
    default_endian: Endian,
    fields: &[SchemaField],
    scope: &mut HashMap<String, i128>,
    depth: usize,
    budget: &mut DecodeBudget,
) -> Result<Vec<DecodedField>> {
    if depth > MAX_NESTING_DEPTH {
        return Err(HexError::InvalidSchema(format!(
            "schema nesting depth exceeds maximum of {MAX_NESTING_DEPTH}"
        )));
    }
    let mut decoded = Vec::with_capacity(fields.len().min(256));
    for field in fields {
        let item = decode_single_field(doc, cursor, default_endian, field, scope, depth, budget)?;
        decoded.push(item);
    }
    Ok(decoded)
}

fn decode_single_field(
    doc: &HexDocument,
    cursor: &mut u64,
    default_endian: Endian,
    field: &SchemaField,
    scope: &mut HashMap<String, i128>,
    depth: usize,
    budget: &mut DecodeBudget,
) -> Result<DecodedField> {
    if depth > MAX_NESTING_DEPTH {
        return Err(HexError::InvalidSchema(format!(
            "schema nesting depth exceeds maximum of {MAX_NESTING_DEPTH}"
        )));
    }
    budget.consume_node()?;
    let endian = field.endian.unwrap_or(default_endian);
    let start = *cursor;

    match field.kind {
        FieldKind::U8 => {
            let b = read_exact(doc, cursor, 1, &field.name)?;
            let v = b[0];
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "u8", start, &b, json!(v), format!("{v} (0x{v:02X})")))
        },
        FieldKind::I8 => {
            let b = read_exact(doc, cursor, 1, &field.name)?;
            let v = b[0] as i8;
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "i8", start, &b, json!(v), v.to_string()))
        },
        FieldKind::U16 => {
            let b = read_exact(doc, cursor, 2, &field.name)?;
            let v = read_u16(&b, endian);
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "u16", start, &b, json!(v), format!("{v} (0x{v:04X})")))
        },
        FieldKind::I16 => {
            let b = read_exact(doc, cursor, 2, &field.name)?;
            let v = match endian {
                Endian::Little => i16::from_le_bytes([b[0], b[1]]),
                Endian::Big => i16::from_be_bytes([b[0], b[1]]),
            };
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "i16", start, &b, json!(v), v.to_string()))
        },
        FieldKind::U32 => {
            let b = read_exact(doc, cursor, 4, &field.name)?;
            let v = read_u32(&b, endian);
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "u32", start, &b, json!(v), format!("{v} (0x{v:08X})")))
        },
        FieldKind::I32 => {
            let b = read_exact(doc, cursor, 4, &field.name)?;
            let v = match endian {
                Endian::Little => i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                Endian::Big => i32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            };
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "i32", start, &b, json!(v), v.to_string()))
        },
        FieldKind::U64 => {
            let b = read_exact(doc, cursor, 8, &field.name)?;
            let v = read_u64(&b, endian);
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "u64", start, &b, json!(v), format!("{v} (0x{v:016X})")))
        },
        FieldKind::I64 => {
            let b = read_exact(doc, cursor, 8, &field.name)?;
            let arr: [u8; 8] = b.as_slice().try_into().unwrap_or([0; 8]);
            let v = match endian {
                Endian::Little => i64::from_le_bytes(arr),
                Endian::Big => i64::from_be_bytes(arr),
            };
            scope.insert(field.name.clone(), i128::from(v));
            Ok(make_leaf(field, "i64", start, &b, json!(v), v.to_string()))
        },
        FieldKind::F32 => {
            let b = read_exact(doc, cursor, 4, &field.name)?;
            let v = match endian {
                Endian::Little => f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                Endian::Big => f32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            };
            let jval = if v.is_finite() {
                json!(v)
            } else {
                json!(v.to_string())
            };
            Ok(make_leaf(field, "f32", start, &b, jval, format!("{v}")))
        },
        FieldKind::F64 => {
            let b = read_exact(doc, cursor, 8, &field.name)?;
            let arr: [u8; 8] = b.as_slice().try_into().unwrap_or([0; 8]);
            let v = match endian {
                Endian::Little => f64::from_le_bytes(arr),
                Endian::Big => f64::from_be_bytes(arr),
            };
            let jval = if v.is_finite() {
                json!(v)
            } else {
                json!(v.to_string())
            };
            Ok(make_leaf(field, "f64", start, &b, jval, format!("{v}")))
        },
        FieldKind::Bytes => {
            let len = resolve_dynamic_len(field.length, field.length_field.as_deref(), scope, &field.name)?;
            let b = read_exact(doc, cursor, len, &field.name)?;
            let hex = format_hex_spaced(&b[..b.len().min(RAW_HEX_PREVIEW_LIMIT)]);
            let type_name = format!("bytes({len})");
            Ok(make_leaf(
                field,
                &type_name,
                start,
                &b,
                json!(hex),
                format!("{len} bytes [{hex}]"),
            ))
        },
        FieldKind::Magic => {
            let expected_str = field.expected_hex.as_deref().ok_or_else(|| {
                HexError::InvalidSchema(format!("magic field `{}` requires `expectedHex`", field.name))
            })?;
            let expected = parse_hex(expected_str).map_err(|err| {
                HexError::InvalidSchema(format!(
                    "magic field `{}` has invalid `expectedHex`: {err}",
                    field.name
                ))
            })?;
            if expected.is_empty() {
                return Err(HexError::InvalidSchema(format!(
                    "magic field `{}` must have non-empty `expectedHex`",
                    field.name
                )));
            }
            let actual = read_exact(doc, cursor, expected.len() as u64, &field.name)?;
            if actual != expected {
                return Err(HexError::SchemaDecode(format!(
                    "magic mismatch for `{}` at offset {start}: expected [{}], found [{}]",
                    field.name,
                    format_hex_spaced(&expected),
                    format_hex_spaced(&actual)
                )));
            }
            let hex = format_hex_spaced(&actual);
            let ascii = format_ascii_preview(&actual);
            let type_name = format!("magic({})", actual.len());
            Ok(make_leaf(
                field,
                &type_name,
                start,
                &actual,
                json!(hex),
                format!("{hex} (\"{ascii}\")"),
            ))
        },
        FieldKind::Ascii => {
            let len = resolve_dynamic_len(field.length, field.length_field.as_deref(), scope, &field.name)?;
            let b = read_exact(doc, cursor, len, &field.name)?;
            let text = format_ascii_preview(&b);
            let type_name = format!("ascii({len})");
            let leaf = make_leaf(field, &type_name, start, &b, json!(text), format!("\"{text}\""));
            budget.consume_json(leaf.value_json.len())?;
            Ok(leaf)
        },
        FieldKind::Cstring => {
            let max_len = u64::from(field.max_length.unwrap_or(256));
            if max_len == 0 || max_len > MAX_FIELD_BYTES {
                return Err(HexError::InvalidSchema(format!(
                    "cstring field `{}` maxLength must be in 1..={MAX_FIELD_BYTES}",
                    field.name
                )));
            }
            let avail = (doc.len() - *cursor).min(max_len) as usize;
            let raw = doc.read_slice(*cursor, avail)?;
            let Some(nul) = raw.iter().position(|&b| b == 0) else {
                return Err(HexError::SchemaDecode(format!(
                    "unterminated cstring `{}` at offset {start} (no NUL byte within {avail} bytes)",
                    field.name
                )));
            };
            let consumed = nul + 1;
            let text_bytes = &raw[..nul];
            *cursor += consumed as u64;
            let text = String::from_utf8_lossy(text_bytes).into_owned();
            let type_name = format!("cstring({max_len})");
            let leaf =
                make_leaf(field, &type_name, start, &raw[..consumed], json!(text), format!("\"{text}\""));
            budget.consume_json(leaf.value_json.len())?;
            Ok(leaf)
        },
        FieldKind::Utf8LenPrefixed => {
            let prefix_bytes = field.prefix_bytes.unwrap_or(2);
            if !matches!(prefix_bytes, 1 | 2 | 4) {
                return Err(HexError::InvalidSchema(format!(
                    "utf8LenPrefixed field `{}` prefixBytes must be 1, 2, or 4 (got {prefix_bytes})",
                    field.name
                )));
            }
            let str_len = read_width_uint(doc, cursor, prefix_bytes, endian, &field.name)?;
            if str_len > MAX_FIELD_BYTES {
                return Err(HexError::SchemaDecode(format!(
                    "utf8LenPrefixed field `{}` length {str_len} exceeds limit {MAX_FIELD_BYTES}",
                    field.name
                )));
            }
            let payload = read_exact(doc, cursor, str_len, &field.name)?;
            let text = std::str::from_utf8(&payload).map_err(|err| {
                HexError::SchemaDecode(format!(
                    "invalid UTF-8 in field `{}` at offset {start}: {err}",
                    field.name
                ))
            })?;
            let total_len = u64::from(prefix_bytes) + str_len;
            let raw_preview = doc.read_slice(start, (total_len as usize).min(RAW_HEX_PREVIEW_LIMIT))?;
            let value_json = json!(text).to_string();
            budget.consume_json(value_json.len())?;
            Ok(DecodedField {
                name: field.name.clone(),
                type_name: format!("utf8LenPrefixed({prefix_bytes})"),
                offset: start,
                length: total_len,
                raw_hex: format_hex_spaced(&raw_preview),
                value_json,
                display: format!("\"{text}\""),
                children: Vec::new(),
            })
        },
        FieldKind::Bitflags => {
            let width = field.width.unwrap_or(4);
            let raw_val = read_width_uint(doc, cursor, width, endian, &field.name)?;
            scope.insert(field.name.clone(), i128::from(raw_val));
            let raw_bytes = doc.read_slice(start, usize::from(width))?;
            let mut active = Vec::new();
            if let Some(defs) = &field.flags {
                for flag in defs {
                    if flag.mask != 0 && (raw_val & flag.mask) == flag.mask {
                        active.push(flag.name.clone());
                    }
                }
            }
            let hex_val = format!("0x{raw_val:0width$X}", width = usize::from(width) * 2);
            let display = if active.is_empty() {
                format!("{hex_val} (none)")
            } else {
                format!("{hex_val} ({})", active.join(" | "))
            };
            let jval = json!({ "raw": raw_val, "flags": active });
            let type_name = format!("bitflags(u{})", width * 8);
            Ok(make_leaf(field, &type_name, start, &raw_bytes, jval, display))
        },
        FieldKind::EnumMap => {
            let width = field.width.unwrap_or(4);
            let raw_val = read_width_uint(doc, cursor, width, endian, &field.name)?;
            scope.insert(field.name.clone(), i128::from(raw_val));
            let raw_bytes = doc.read_slice(start, usize::from(width))?;
            let label = field
                .variants
                .as_ref()
                .and_then(|vs| vs.iter().find(|v| v.value == raw_val))
                .map(|v| v.name.clone());
            let display = match &label {
                Some(name) => format!("{name} ({raw_val})"),
                None => format!("Unknown({raw_val})"),
            };
            let jval = json!({ "value": raw_val, "name": label });
            let type_name = format!("enumMap(u{})", width * 8);
            Ok(make_leaf(field, &type_name, start, &raw_bytes, jval, display))
        },
        FieldKind::Struct => {
            let sub_fields = field.fields.as_deref().ok_or_else(|| {
                HexError::InvalidSchema(format!("struct field `{}` requires `fields`", field.name))
            })?;
            let mut child_scope = scope.clone();
            let children =
                decode_field_list(doc, cursor, endian, sub_fields, &mut child_scope, depth + 1, budget)?;
            let length = *cursor - start;
            let raw_preview = doc.read_slice(start, (length as usize).min(RAW_HEX_PREVIEW_LIMIT))?;
            let obj_json = build_struct_value_json(&children, budget)?;
            Ok(DecodedField {
                name: field.name.clone(),
                type_name: "struct".to_owned(),
                offset: start,
                length,
                raw_hex: format_hex_spaced(&raw_preview),
                value_json: obj_json,
                display: format!("{{ {} fields, {} bytes }}", children.len(), length),
                children,
            })
        },
        FieldKind::Array => decode_array_field(doc, cursor, endian, field, scope, depth, budget),
    }
}

fn decode_array_field(
    doc: &HexDocument,
    cursor: &mut u64,
    endian: Endian,
    field: &SchemaField,
    scope: &mut HashMap<String, i128>,
    depth: usize,
    budget: &mut DecodeBudget,
) -> Result<DecodedField> {
    let start = *cursor;
    let count = resolve_dynamic_count(field.count, field.count_field.as_deref(), scope, &field.name)?;
    if count > MAX_ARRAY_COUNT {
        return Err(HexError::SchemaDecode(format!(
            "array field `{}` count {count} exceeds maximum {MAX_ARRAY_COUNT}",
            field.name
        )));
    }

    let initial_cap = (count as usize).min(256);
    let mut children = Vec::with_capacity(initial_cap);
    let mut json_elems = Vec::with_capacity(initial_cap);

    if let Some(struct_fields) = &field.fields {
        for idx in 0..count {
            budget.consume_node()?;
            let elem_start = *cursor;
            let mut elem_scope = scope.clone();
            let elem_children =
                decode_field_list(doc, cursor, endian, struct_fields, &mut elem_scope, depth + 1, budget)?;
            let elem_len = *cursor - elem_start;
            let preview = doc.read_slice(elem_start, (elem_len as usize).min(RAW_HEX_PREVIEW_LIMIT))?;
            let elem_json = build_struct_value_json(&elem_children, budget)?;
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&elem_json) {
                json_elems.push(parsed);
            }
            children.push(DecodedField {
                name: format!("[{idx}]"),
                type_name: "struct".to_owned(),
                offset: elem_start,
                length: elem_len,
                raw_hex: format_hex_spaced(&preview),
                value_json: elem_json,
                display: format!("{{ {} fields }}", elem_children.len()),
                children: elem_children,
            });
        }
    } else if let Some(elem_kind) = field.element_kind {
        if matches!(elem_kind, FieldKind::Struct | FieldKind::Array) {
            return Err(HexError::InvalidSchema(format!(
                "array field `{}` with struct/nested elements must provide `fields`",
                field.name
            )));
        }
        for idx in 0..count {
            let mut elem_spec = field.clone();
            elem_spec.name = format!("[{idx}]");
            elem_spec.kind = elem_kind;
            elem_spec.count = None;
            elem_spec.count_field = None;
            elem_spec.element_kind = None;
            let mut elem_scope = scope.clone();
            let decoded =
                decode_single_field(doc, cursor, endian, &elem_spec, &mut elem_scope, depth + 1, budget)?;
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&decoded.value_json) {
                json_elems.push(parsed);
            }
            children.push(decoded);
        }
    } else {
        return Err(HexError::InvalidSchema(format!(
            "array field `{}` requires either `elementKind` or `fields`",
            field.name
        )));
    }

    let length = *cursor - start;
    let raw_preview = doc.read_slice(start, (length as usize).min(RAW_HEX_PREVIEW_LIMIT))?;
    let elem_label = if field.fields.is_some() {
        "struct"
    } else {
        field.element_kind.map_or("struct", FieldKind::type_label)
    };
    let est_size: usize = children
        .iter()
        .map(|c| c.value_json.len().saturating_add(1))
        .fold(2usize, usize::saturating_add);
    if est_size > budget.remaining_json_bytes {
        return Err(HexError::SchemaDecode(format!(
            "decoded schema serialized output exceeds limit of {MAX_TOTAL_JSON_BYTES} bytes"
        )));
    }
    let arr_json = serde_json::Value::Array(json_elems).to_string();
    budget.consume_json(arr_json.len())?;

    Ok(DecodedField {
        name: field.name.clone(),
        type_name: format!("array<{elem_label}>[{count}]"),
        offset: start,
        length,
        raw_hex: format_hex_spaced(&raw_preview),
        value_json: arr_json,
        display: format!("[{count} items, {length} bytes]"),
        children,
    })
}

fn build_struct_value_json(children: &[DecodedField], budget: &mut DecodeBudget) -> Result<String> {
    let est_size: usize = children
        .iter()
        .map(|c| c.name.len().saturating_add(c.value_json.len()).saturating_add(4))
        .fold(2usize, usize::saturating_add);
    if est_size > budget.remaining_json_bytes {
        return Err(HexError::SchemaDecode(format!(
            "decoded schema serialized output exceeds limit of {MAX_TOTAL_JSON_BYTES} bytes"
        )));
    }
    let mut map = serde_json::Map::with_capacity(children.len());
    for child in children {
        let val = serde_json::from_str(&child.value_json)
            .unwrap_or_else(|_| serde_json::Value::String(child.display.clone()));
        map.insert(child.name.clone(), val);
    }
    let serialized = serde_json::Value::Object(map).to_string();
    budget.consume_json(serialized.len())?;
    Ok(serialized)
}

fn make_leaf(
    field: &SchemaField,
    type_name: &str,
    offset: u64,
    bytes: &[u8],
    value_json: serde_json::Value,
    display: String,
) -> DecodedField {
    let preview_len = bytes.len().min(RAW_HEX_PREVIEW_LIMIT);
    DecodedField {
        name: field.name.clone(),
        type_name: type_name.to_owned(),
        offset,
        length: bytes.len() as u64,
        raw_hex: format_hex_spaced(&bytes[..preview_len]),
        value_json: value_json.to_string(),
        display,
        children: Vec::new(),
    }
}

fn read_exact(doc: &HexDocument, cursor: &mut u64, len: u64, field_name: &str) -> Result<Vec<u8>> {
    if len > MAX_FIELD_BYTES {
        return Err(HexError::SchemaDecode(format!(
            "field `{field_name}` requests {len} bytes (exceeds limit {MAX_FIELD_BYTES})"
        )));
    }
    let Some(end) = cursor.checked_add(len) else {
        return Err(HexError::SchemaDecode(format!(
            "field `{field_name}` offset overflow at {}",
            *cursor
        )));
    };
    if end > doc.len() {
        return Err(HexError::SchemaDecode(format!(
            "unexpected EOF decoding `{field_name}` at offset {} (needed {len} bytes, {} remaining)",
            *cursor,
            doc.len().saturating_sub(*cursor)
        )));
    }
    let bytes = doc.read_slice(*cursor, len as usize)?;
    *cursor = end;
    Ok(bytes)
}

fn read_width_uint(
    doc: &HexDocument,
    cursor: &mut u64,
    width: u16,
    endian: Endian,
    field_name: &str,
) -> Result<u64> {
    match width {
        1 => Ok(u64::from(read_exact(doc, cursor, 1, field_name)?[0])),
        2 => Ok(u64::from(read_u16(&read_exact(doc, cursor, 2, field_name)?, endian))),
        4 => Ok(u64::from(read_u32(&read_exact(doc, cursor, 4, field_name)?, endian))),
        8 => Ok(read_u64(&read_exact(doc, cursor, 8, field_name)?, endian)),
        other => Err(HexError::InvalidSchema(format!(
            "field `{field_name}` width must be 1, 2, 4, or 8 bytes (got {other})"
        ))),
    }
}

fn resolve_dynamic_len(
    fixed: Option<u32>,
    field_ref: Option<&str>,
    scope: &HashMap<String, i128>,
    field_name: &str,
) -> Result<u64> {
    if let Some(ref_name) = field_ref {
        let Some(&val) = scope.get(ref_name) else {
            return Err(HexError::InvalidSchema(format!(
                "field `{field_name}` references unknown integer field `{ref_name}`"
            )));
        };
        u64::try_from(val).map_err(|_| {
            HexError::SchemaDecode(format!(
                "field `{field_name}` referenced negative length {val} from `{ref_name}`"
            ))
        })
    } else if let Some(n) = fixed {
        Ok(u64::from(n))
    } else {
        Err(HexError::InvalidSchema(format!(
            "field `{field_name}` requires `length` or `lengthField`"
        )))
    }
}

fn resolve_dynamic_count(
    fixed: Option<u32>,
    field_ref: Option<&str>,
    scope: &HashMap<String, i128>,
    field_name: &str,
) -> Result<u64> {
    if let Some(ref_name) = field_ref {
        let Some(&val) = scope.get(ref_name) else {
            return Err(HexError::InvalidSchema(format!(
                "array field `{field_name}` references unknown integer field `{ref_name}`"
            )));
        };
        u64::try_from(val).map_err(|_| {
            HexError::SchemaDecode(format!(
                "array field `{field_name}` referenced negative count {val} from `{ref_name}`"
            ))
        })
    } else if let Some(n) = fixed {
        Ok(u64::from(n))
    } else {
        Err(HexError::InvalidSchema(format!(
            "array field `{field_name}` requires `count` or `countField`"
        )))
    }
}

fn read_u16(b: &[u8], endian: Endian) -> u16 {
    match endian {
        Endian::Little => u16::from_le_bytes([b[0], b[1]]),
        Endian::Big => u16::from_be_bytes([b[0], b[1]]),
    }
}

fn read_u32(b: &[u8], endian: Endian) -> u32 {
    match endian {
        Endian::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        Endian::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
    }
}

fn read_u64(b: &[u8], endian: Endian) -> u64 {
    let arr: [u8; 8] = b.try_into().unwrap_or([0; 8]);
    match endian {
        Endian::Little => u64::from_le_bytes(arr),
        Endian::Big => u64::from_be_bytes(arr),
    }
}

/// Returns the list of built-in preset schema names.
pub fn preset_schema_names() -> Vec<String> {
    vec![
        "pngHeader".to_owned(),
        "elf64Header".to_owned(),
        "zipLocalFileHeader".to_owned(),
    ]
}

/// Built-in declarative schema for a PNG signature + `IHDR` chunk header (33 bytes, Big Endian).
pub fn png_header_schema() -> StructSchema {
    let mut signature = SchemaField::new("signature", FieldKind::Magic);
    signature.expected_hex = Some("89 50 4E 47 0D 0A 1A 0A".to_owned());

    let mut chunk_type = SchemaField::new("chunkType", FieldKind::Magic);
    chunk_type.expected_hex = Some("49 48 44 52".to_owned());

    let mut color_type = SchemaField::new("colorType", FieldKind::EnumMap);
    color_type.width = Some(1);
    color_type.variants = Some(vec![
        EnumVariantDef {
            value: 0,
            name: "Grayscale".to_owned(),
        },
        EnumVariantDef {
            value: 2,
            name: "Truecolor".to_owned(),
        },
        EnumVariantDef {
            value: 3,
            name: "Indexed".to_owned(),
        },
        EnumVariantDef {
            value: 4,
            name: "GrayscaleAlpha".to_owned(),
        },
        EnumVariantDef {
            value: 6,
            name: "TruecolorAlpha".to_owned(),
        },
    ]);

    let mut interlace = SchemaField::new("interlace", FieldKind::EnumMap);
    interlace.width = Some(1);
    interlace.variants = Some(vec![
        EnumVariantDef {
            value: 0,
            name: "None".to_owned(),
        },
        EnumVariantDef {
            value: 1,
            name: "Adam7".to_owned(),
        },
    ]);

    let mut ihdr = SchemaField::new("ihdr", FieldKind::Struct);
    ihdr.fields = Some(vec![
        SchemaField::new("length", FieldKind::U32),
        chunk_type,
        SchemaField::new("width", FieldKind::U32),
        SchemaField::new("height", FieldKind::U32),
        SchemaField::new("bitDepth", FieldKind::U8),
        color_type,
        SchemaField::new("compression", FieldKind::U8),
        SchemaField::new("filter", FieldKind::U8),
        interlace,
        SchemaField::new("crc32", FieldKind::U32),
    ]);

    StructSchema {
        name: "pngHeader".to_owned(),
        endian: Some(Endian::Big),
        fields: vec![signature, ihdr],
    }
}

/// Built-in declarative schema for a 64-bit little-endian ELF executable header (`Elf64_Ehdr`, 64 bytes).
pub fn elf64_header_schema() -> StructSchema {
    let mut magic = SchemaField::new("magic", FieldKind::Magic);
    magic.expected_hex = Some("7F 45 4C 46".to_owned());

    let mut class = SchemaField::new("class", FieldKind::EnumMap);
    class.width = Some(1);
    class.variants = Some(vec![
        EnumVariantDef {
            value: 1,
            name: "ELF32".to_owned(),
        },
        EnumVariantDef {
            value: 2,
            name: "ELF64".to_owned(),
        },
    ]);

    let mut data = SchemaField::new("data", FieldKind::EnumMap);
    data.width = Some(1);
    data.variants = Some(vec![
        EnumVariantDef {
            value: 1,
            name: "LittleEndian".to_owned(),
        },
        EnumVariantDef {
            value: 2,
            name: "BigEndian".to_owned(),
        },
    ]);

    let mut os_abi = SchemaField::new("osAbi", FieldKind::EnumMap);
    os_abi.width = Some(1);
    os_abi.variants = Some(vec![
        EnumVariantDef {
            value: 0,
            name: "SystemV".to_owned(),
        },
        EnumVariantDef {
            value: 3,
            name: "Linux".to_owned(),
        },
        EnumVariantDef {
            value: 9,
            name: "FreeBSD".to_owned(),
        },
    ]);

    let mut padding = SchemaField::new("padding", FieldKind::Bytes);
    padding.length = Some(7);

    let mut ident = SchemaField::new("ident", FieldKind::Struct);
    ident.fields = Some(vec![
        magic,
        class,
        data,
        SchemaField::new("version", FieldKind::U8),
        os_abi,
        SchemaField::new("abiVersion", FieldKind::U8),
        padding,
    ]);

    let mut elf_type = SchemaField::new("elfType", FieldKind::EnumMap);
    elf_type.width = Some(2);
    elf_type.variants = Some(vec![
        EnumVariantDef {
            value: 0,
            name: "None".to_owned(),
        },
        EnumVariantDef {
            value: 1,
            name: "Relocatable".to_owned(),
        },
        EnumVariantDef {
            value: 2,
            name: "Executable".to_owned(),
        },
        EnumVariantDef {
            value: 3,
            name: "Shared".to_owned(),
        },
        EnumVariantDef {
            value: 4,
            name: "Core".to_owned(),
        },
    ]);

    let mut machine = SchemaField::new("machine", FieldKind::EnumMap);
    machine.width = Some(2);
    machine.variants = Some(vec![
        EnumVariantDef {
            value: 3,
            name: "x86".to_owned(),
        },
        EnumVariantDef {
            value: 40,
            name: "ARM".to_owned(),
        },
        EnumVariantDef {
            value: 62,
            name: "x86_64".to_owned(),
        },
        EnumVariantDef {
            value: 183,
            name: "AArch64".to_owned(),
        },
        EnumVariantDef {
            value: 243,
            name: "RISC-V".to_owned(),
        },
    ]);

    let mut flags = SchemaField::new("flags", FieldKind::Bitflags);
    flags.width = Some(4);
    flags.flags = Some(vec![
        BitflagDef {
            name: "EF_RVC".to_owned(),
            mask: 0x0001,
        },
        BitflagDef {
            name: "EF_FLOAT_ABI_DOUBLE".to_owned(),
            mask: 0x0004,
        },
    ]);

    StructSchema {
        name: "elf64Header".to_owned(),
        endian: Some(Endian::Little),
        fields: vec![
            ident,
            elf_type,
            machine,
            SchemaField::new("version", FieldKind::U32),
            SchemaField::new("entry", FieldKind::U64),
            SchemaField::new("phoff", FieldKind::U64),
            SchemaField::new("shoff", FieldKind::U64),
            flags,
            SchemaField::new("ehsize", FieldKind::U16),
            SchemaField::new("phentsize", FieldKind::U16),
            SchemaField::new("phnum", FieldKind::U16),
            SchemaField::new("shentsize", FieldKind::U16),
            SchemaField::new("shnum", FieldKind::U16),
            SchemaField::new("shstrndx", FieldKind::U16),
        ],
    }
}

/// Built-in declarative schema for a ZIP local file header (`PK\x03\x04`, Little Endian),
/// including dynamic `fileName` and `extraField` slices driven by earlier length fields.
pub fn zip_local_file_header_schema() -> StructSchema {
    let mut signature = SchemaField::new("signature", FieldKind::Magic);
    signature.expected_hex = Some("50 4B 03 04".to_owned());

    let mut flags = SchemaField::new("flags", FieldKind::Bitflags);
    flags.width = Some(2);
    flags.flags = Some(vec![
        BitflagDef {
            name: "Encrypted".to_owned(),
            mask: 0x0001,
        },
        BitflagDef {
            name: "DataDescriptor".to_owned(),
            mask: 0x0008,
        },
        BitflagDef {
            name: "Utf8".to_owned(),
            mask: 0x0800,
        },
    ]);

    let mut compression = SchemaField::new("compression", FieldKind::EnumMap);
    compression.width = Some(2);
    compression.variants = Some(vec![
        EnumVariantDef {
            value: 0,
            name: "Stored".to_owned(),
        },
        EnumVariantDef {
            value: 8,
            name: "Deflated".to_owned(),
        },
        EnumVariantDef {
            value: 14,
            name: "LZMA".to_owned(),
        },
        EnumVariantDef {
            value: 93,
            name: "Zstd".to_owned(),
        },
    ]);

    let mut file_name = SchemaField::new("fileName", FieldKind::Ascii);
    file_name.length_field = Some("fileNameLength".to_owned());

    let mut extra_field = SchemaField::new("extraField", FieldKind::Bytes);
    extra_field.length_field = Some("extraFieldLength".to_owned());

    StructSchema {
        name: "zipLocalFileHeader".to_owned(),
        endian: Some(Endian::Little),
        fields: vec![
            signature,
            SchemaField::new("versionNeeded", FieldKind::U16),
            flags,
            compression,
            SchemaField::new("modTime", FieldKind::U16),
            SchemaField::new("modDate", FieldKind::U16),
            SchemaField::new("crc32", FieldKind::U32),
            SchemaField::new("compressedSize", FieldKind::U32),
            SchemaField::new("uncompressedSize", FieldKind::U32),
            SchemaField::new("fileNameLength", FieldKind::U16),
            SchemaField::new("extraFieldLength", FieldKind::U16),
            file_name,
            extra_field,
        ],
    }
}
