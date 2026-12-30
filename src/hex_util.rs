//! Fast hexadecimal formatting and parsing utilities.

#![forbid(unsafe_code)]

use crate::error::{HexError, Result};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Formats `bytes` as uppercase space-separated hex pairs (e.g. `"7F 45 4C 46"`).
pub fn format_hex_spaced(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len() * 3 - 1);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 0x0F) as usize] as char);
    }
    out
}

/// Formats `bytes` as compact lowercase hex (e.g. `"7f454c46"`).
pub fn format_hex_compact_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0F) as usize] as char);
    }
    out
}

/// Formats a single byte as a 2-character uppercase hex string.
pub fn format_byte_upper(byte: u8) -> String {
    let mut out = String::with_capacity(2);
    out.push(HEX_UPPER[(byte >> 4) as usize] as char);
    out.push(HEX_UPPER[(byte & 0x0F) as usize] as char);
    out
}

/// Decodes a hex digit ASCII byte into its `0..=15` nibble value.
#[inline]
pub fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a hex string into bytes, ignoring whitespace, underscores, colons, hyphens, and
/// optional `0x`/`0X` prefixes on whitespace-delimited tokens.
pub fn parse_hex(input: &str) -> Result<Vec<u8>> {
    let mut nibbles = Vec::with_capacity(input.len());

    for token in input.split(|c: char| c.is_ascii_whitespace() || matches!(c, '_' | ':' | '-' | ',')) {
        if token.is_empty() {
            continue;
        }
        let body = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if body.is_empty() {
            return Err(HexError::InvalidArgument(format!("empty hex token `{token}`")));
        }
        for &ch in body.as_bytes() {
            let Some(nibble) = decode_hex_nibble(ch) else {
                return Err(HexError::InvalidArgument(format!(
                    "invalid hex character `{}` in `{token}`",
                    ch as char
                )));
            };
            nibbles.push(nibble);
        }
    }

    if nibbles.len() % 2 != 0 {
        return Err(HexError::InvalidArgument(format!(
            "hex input must contain an even number of digits (got {})",
            nibbles.len()
        )));
    }

    let mut bytes = Vec::with_capacity(nibbles.len() / 2);
    for &[hi, lo] in nibbles.as_chunks::<2>().0 {
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

/// Formats `bytes` as printable ASCII, replacing non-printable bytes with `'.'`.
pub fn format_ascii_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}
