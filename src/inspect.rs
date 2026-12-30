//! Endian-aware primitive and structured binary type inspector.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::document::HexDocument;
use crate::error::Result;
use crate::hex_util::format_hex_spaced;

const INSPECT_WINDOW_BYTES: usize = 64;

/// Byte order used for multi-byte numeric and UTF-16 decoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum Endian {
    /// Least-significant byte first (default on x86_64 / AArch64).
    #[default]
    Little,
    /// Most-significant byte first (network byte order, PNG, etc.).
    Big,
}

/// Decoded unsigned LEB128 variable-length integer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct VarintValue {
    /// Decoded unsigned 64-bit value.
    pub value: u64,
    /// Exact decimal string representation (preserves full 64-bit precision in JS).
    pub value_str: String,
    /// Number of bytes consumed from the stream.
    pub byte_length: u32,
}

/// Decoded signed LEB128 variable-length integer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct SignedVarintValue {
    /// Decoded signed 64-bit value.
    pub value: i64,
    /// Exact decimal string representation (preserves full 64-bit precision in JS).
    pub value_str: String,
    /// Number of bytes consumed from the stream.
    pub byte_length: u32,
}

/// Multi-representation interpretation of bytes at a document offset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct TypeInspection {
    /// Inspected byte offset.
    pub offset: u64,
    /// Endianness used for multi-byte fields.
    pub endian: Endian,
    /// Number of bytes available from `offset` up to 64 bytes.
    pub available_bytes: u32,
    /// Uppercase space-separated hex preview of up to 16 bytes at `offset`.
    pub raw_hex: String,
    /// Unsigned 8-bit integer (widened to `u16` for JS compatibility).
    pub uint8: Option<u16>,
    /// Signed 8-bit integer (widened to `i32` for JS compatibility).
    pub int8: Option<i32>,
    /// Unsigned 16-bit integer.
    pub uint16: Option<u16>,
    /// Signed 16-bit integer (widened to `i32` for JS compatibility).
    pub int16: Option<i32>,
    /// Unsigned 32-bit integer.
    pub uint32: Option<u32>,
    /// Signed 32-bit integer.
    pub int32: Option<i32>,
    /// Unsigned 64-bit integer.
    pub uint64: Option<u64>,
    /// Signed 64-bit integer.
    pub int64: Option<i64>,
    /// Exact decimal string for `uint64` (lossless beyond `2^53 - 1`).
    pub uint64_str: Option<String>,
    /// Exact decimal string for `int64` (lossless beyond `2^53 - 1`).
    pub int64_str: Option<String>,
    /// IEEE-754 32-bit floating-point value.
    pub float32: Option<f32>,
    /// IEEE-754 64-bit floating-point value.
    pub float64: Option<f64>,
    /// Unsigned LEB128 varint starting at `offset` (if valid within 64-bit bounds).
    pub uleb128: Option<VarintValue>,
    /// Signed LEB128 varint starting at `offset` (if valid within 64-bit bounds).
    pub sleb128: Option<SignedVarintValue>,
    /// 8-bit binary string of the first byte (e.g. `"01111111"`).
    pub bits: Option<String>,
    /// Space-grouped 32-bit binary string of `uint32` when at least 4 bytes are available.
    pub bits_u32: Option<String>,
    /// Decoded UTF-8 snippet (up to 32 bytes, stopped at NUL or invalid trailing bytes).
    pub utf8_snippet: Option<String>,
    /// Decoded UTF-16 snippet in the requested endianness (up to 32 bytes, stopped at NUL).
    pub utf16_snippet: Option<String>,
    /// Dotted-quad IPv4 address when at least 4 bytes are available.
    pub ipv4: Option<String>,
    /// Canonical RFC 4122 UUID string (`8-4-4-4-12`) when at least 16 bytes are available.
    pub uuid: Option<String>,
    /// UTC ISO-8601 timestamp interpreted from `uint32` Unix seconds.
    pub unix_timestamp_u32: Option<String>,
    /// UTC ISO-8601 timestamp interpreted from `int64` Unix seconds (when within year `0000..=9999`).
    pub unix_timestamp_i64: Option<String>,
}

/// Decodes primitive and structured interpretations at `offset` in `doc`.
pub fn inspect_at(doc: &HexDocument, offset: u64, endian: Endian) -> Result<TypeInspection> {
    let slice = doc.read_slice(offset, INSPECT_WINDOW_BYTES)?;
    Ok(inspect_bytes(&slice, offset, endian))
}

/// Decodes primitive and structured interpretations from a raw byte slice.
pub fn inspect_bytes(bytes: &[u8], offset: u64, endian: Endian) -> TypeInspection {
    let raw_hex = format_hex_spaced(&bytes[..bytes.len().min(16)]);
    let uint8 = bytes.first().map(|&b| u16::from(b));
    let int8 = bytes.first().map(|&b| i32::from(b as i8));
    let bits = bytes.first().map(|&b| format!("{b:08b}"));

    let (uint16, int16) = if bytes.len() >= 2 {
        let arr = [bytes[0], bytes[1]];
        let u = match endian {
            Endian::Little => u16::from_le_bytes(arr),
            Endian::Big => u16::from_be_bytes(arr),
        };
        let i = match endian {
            Endian::Little => i16::from_le_bytes(arr),
            Endian::Big => i16::from_be_bytes(arr),
        };
        (Some(u), Some(i32::from(i)))
    } else {
        (None, None)
    };

    let (uint32, int32, float32, bits_u32, ipv4, unix_timestamp_u32) = if bytes.len() >= 4 {
        let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let u = match endian {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        };
        let i = match endian {
            Endian::Little => i32::from_le_bytes(arr),
            Endian::Big => i32::from_be_bytes(arr),
        };
        let f = match endian {
            Endian::Little => f32::from_le_bytes(arr),
            Endian::Big => f32::from_be_bytes(arr),
        };
        let b32 = format!(
            "{:08b} {:08b} {:08b} {:08b}",
            (u >> 24) & 0xFF,
            (u >> 16) & 0xFF,
            (u >> 8) & 0xFF,
            u & 0xFF
        );
        let ip = format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
        let ts = format_unix_timestamp(i64::from(u));
        (Some(u), Some(i), Some(f), Some(b32), Some(ip), ts)
    } else {
        (None, None, None, None, None, None)
    };

    let (uint64, int64, uint64_str, int64_str, float64, unix_timestamp_i64) = if bytes.len() >= 8 {
        let arr: [u8; 8] = bytes[0..8].try_into().unwrap_or([0; 8]);
        let u = match endian {
            Endian::Little => u64::from_le_bytes(arr),
            Endian::Big => u64::from_be_bytes(arr),
        };
        let i = match endian {
            Endian::Little => i64::from_le_bytes(arr),
            Endian::Big => i64::from_be_bytes(arr),
        };
        let f = match endian {
            Endian::Little => f64::from_le_bytes(arr),
            Endian::Big => f64::from_be_bytes(arr),
        };
        let ts = format_unix_timestamp(i);
        (Some(u), Some(i), Some(u.to_string()), Some(i.to_string()), Some(f), ts)
    } else {
        (None, None, None, None, None, None)
    };

    let uuid = if bytes.len() >= 16 {
        Some(format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[0],
            bytes[1],
            bytes[2],
            bytes[3],
            bytes[4],
            bytes[5],
            bytes[6],
            bytes[7],
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15],
        ))
    } else {
        None
    };

    let uleb128 = decode_uleb128(bytes);
    let sleb128 = decode_sleb128(bytes);
    let utf8_snippet = decode_utf8_snippet(bytes);
    let utf16_snippet = decode_utf16_snippet(bytes, endian);

    TypeInspection {
        offset,
        endian,
        available_bytes: bytes.len() as u32,
        raw_hex,
        uint8,
        int8,
        uint16,
        int16,
        uint32,
        int32,
        uint64,
        int64,
        uint64_str,
        int64_str,
        float32,
        float64,
        uleb128,
        sleb128,
        bits,
        bits_u32,
        utf8_snippet,
        utf16_snippet,
        ipv4,
        uuid,
        unix_timestamp_u32,
        unix_timestamp_i64,
    }
}

/// Decodes a 64-bit unsigned LEB128 integer from the prefix of `bytes`.
pub fn decode_uleb128(bytes: &[u8]) -> Option<VarintValue> {
    if bytes.is_empty() {
        return None;
    }
    let mut result = 0u64;
    let mut shift = 0u32;
    for (idx, &byte) in bytes.iter().take(10).enumerate() {
        let low = u64::from(byte & 0x7F);
        if shift == 63 && low > 1 {
            return None;
        }
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Some(VarintValue {
                value: result,
                value_str: result.to_string(),
                byte_length: (idx + 1) as u32,
            });
        }
        shift += 7;
    }
    None
}

/// Decodes a 64-bit signed LEB128 integer from the prefix of `bytes`.
pub fn decode_sleb128(bytes: &[u8]) -> Option<SignedVarintValue> {
    if bytes.is_empty() {
        return None;
    }
    let mut result = 0i64;
    let mut shift = 0u32;
    for (idx, &byte) in bytes.iter().take(10).enumerate() {
        let low = i64::from(byte & 0x7F);
        if shift == 63 && (byte & 0x7F) != 0 && (byte & 0x7F) != 0x7F {
            return None;
        }
        result |= low << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Some(SignedVarintValue {
                value: result,
                value_str: result.to_string(),
                byte_length: (idx + 1) as u32,
            });
        }
    }
    None
}

fn decode_utf8_snippet(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let capped = &bytes[..bytes.len().min(32)];
    let nul_pos = capped.iter().position(|&b| b == 0).unwrap_or(capped.len());
    let slice = &capped[..nul_pos];
    if slice.is_empty() {
        return Some(String::new());
    }
    let valid = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if valid_up_to == 0 {
                return None;
            }
            std::str::from_utf8(&slice[..valid_up_to]).ok()?
        },
    };
    Some(sanitize_snippet(valid))
}

fn decode_utf16_snippet(bytes: &[u8], endian: Endian) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let capped = &bytes[..bytes.len().min(32)];
    let mut units = Vec::with_capacity(capped.len() / 2);
    for &pair in capped.as_chunks::<2>().0 {
        let u = match endian {
            Endian::Little => u16::from_le_bytes(pair),
            Endian::Big => u16::from_be_bytes(pair),
        };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return Some(String::new());
    }
    let mut out = String::new();
    for decoded in char::decode_utf16(units) {
        match decoded {
            Ok(ch) => out.push(ch),
            Err(_) => {
                if out.is_empty() {
                    return None;
                }
                break;
            },
        }
    }
    Some(sanitize_snippet(&out))
}

fn sanitize_snippet(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() {
            match ch {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ => out.push('.'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats a Unix timestamp in seconds as an RFC 3339 / ISO-8601 UTC string when the date
/// lies within year `0000..=9999`.
pub fn format_unix_timestamp(secs: i64) -> Option<String> {
    // Bounds for 0000-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z
    const MIN_SECS: i64 = -62_167_219_200;
    const MAX_SECS: i64 = 253_402_300_799;
    if !(MIN_SECS..=MAX_SECS).contains(&secs) {
        return None;
    }

    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    Some(format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"))
}
