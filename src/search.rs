//! Streaming chunked binary pattern, IDA-style wildcard, and UTF-8 / UTF-16 text search.

#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

use crate::document::HexDocument;
use crate::error::{HexError, Result};
use crate::hex_util::{decode_hex_nibble, format_hex_spaced};

const SEARCH_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_RESULTS: usize = 1000;
const PREVIEW_MAX_BYTES: usize = 32;

/// Text encoding used by [`search_text`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum TextEncoding {
    /// UTF-8 encoded text (default).
    #[default]
    Utf8,
    /// Little-endian UTF-16 encoded text.
    Utf16Le,
    /// Big-endian UTF-16 encoded text.
    Utf16Be,
}

/// Options controlling streaming binary or text searches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct SearchOptions {
    /// Inclusive starting byte offset (defaults to `0`).
    pub start_offset: Option<u64>,
    /// Exclusive ending byte offset (defaults to document length).
    pub end_offset: Option<u64>,
    /// Maximum number of matches to return (defaults to `1000`).
    pub max_results: Option<u32>,
    /// Whether text searches are case-sensitive (defaults to `true`).
    pub case_sensitive: Option<bool>,
}

/// Single search hit inside a [`HexDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct SearchMatch {
    /// Starting byte offset of the match.
    pub offset: u64,
    /// Matched byte length.
    pub length: u32,
    /// Uppercase space-separated hex preview of the matched bytes (clamped to 32 bytes).
    pub preview_hex: String,
}

/// Aggregated search outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct SearchResult {
    /// All matches found in ascending offset order.
    pub matches: Vec<SearchMatch>,
    /// Total bytes scanned within the requested range.
    pub total_scanned: u64,
    /// `true` when matching stopped early because `max_results` was reached.
    pub truncated: bool,
}

/// Compiled masked byte atom (`(byte & mask) == value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternByte {
    /// Expected masked value (`expected & mask`).
    pub value: u8,
    /// Bitmask (`0x00` for `??`, `0xFF` for exact byte, `0xF0`/`0x0F` for nibble wildcards).
    pub mask: u8,
}

/// Parses an IDA-style hex pattern such as `"7F 45 4C 46 ?? 01"`, `"7F45??01"`, or `"4? ?F"`.
pub fn parse_hex_pattern(pattern: &str) -> Result<Vec<PatternByte>> {
    let mut atoms = Vec::new();
    for raw_token in pattern.split(|c: char| c.is_ascii_whitespace() || matches!(c, '_' | ':' | '-' | ',')) {
        if raw_token.is_empty() {
            continue;
        }
        if raw_token == "?" {
            atoms.push(PatternByte { value: 0, mask: 0 });
            continue;
        }
        let token = raw_token
            .strip_prefix("0x")
            .or_else(|| raw_token.strip_prefix("0X"))
            .unwrap_or(raw_token);
        if token.is_empty() {
            return Err(HexError::InvalidPattern(format!("empty hex pattern token `{raw_token}`")));
        }
        let bytes = token.as_bytes();
        if bytes.len() % 2 != 0 {
            return Err(HexError::InvalidPattern(format!(
                "hex pattern token `{raw_token}` must contain an even number of hex/wildcard characters"
            )));
        }
        for &[hi, lo] in bytes.as_chunks::<2>().0 {
            let (hi_val, hi_mask) = parse_pattern_nibble(hi, raw_token)?;
            let (lo_val, lo_mask) = parse_pattern_nibble(lo, raw_token)?;
            atoms.push(PatternByte {
                value: (hi_val << 4) | lo_val,
                mask: (hi_mask << 4) | lo_mask,
            });
        }
    }

    if atoms.is_empty() {
        return Err(HexError::InvalidPattern("hex pattern must not be empty".to_owned()));
    }
    Ok(atoms)
}

fn parse_pattern_nibble(ch: u8, token: &str) -> Result<(u8, u8)> {
    if ch == b'?' {
        return Ok((0, 0));
    }
    let Some(val) = decode_hex_nibble(ch) else {
        return Err(HexError::InvalidPattern(format!(
            "invalid pattern character `{}` in `{token}`",
            ch as char
        )));
    };
    Ok((val, 0x0F))
}

/// Searches `doc` for an exact byte sequence using streaming chunked scanning.
pub fn search_bytes(doc: &HexDocument, needle: &[u8], options: SearchOptions) -> Result<SearchResult> {
    if needle.is_empty() {
        return Err(HexError::InvalidPattern("search byte sequence must not be empty".to_owned()));
    }
    let pattern: Vec<PatternByte> = needle
        .iter()
        .map(|&b| PatternByte { value: b, mask: 0xFF })
        .collect();
    search_masked_pattern(doc, &pattern, options)
}

/// Searches `doc` for an IDA-style hexadecimal pattern with `??` (or nibble `?`) wildcards.
pub fn search_hex_pattern(doc: &HexDocument, pattern: &str, options: SearchOptions) -> Result<SearchResult> {
    let compiled = parse_hex_pattern(pattern)?;
    search_masked_pattern(doc, &compiled, options)
}

/// Searches `doc` for UTF-8, UTF-16LE, or UTF-16BE text with optional case-insensitive matching.
pub fn search_text(
    doc: &HexDocument,
    query: &str,
    encoding: TextEncoding,
    options: SearchOptions,
) -> Result<SearchResult> {
    if query.is_empty() {
        return Err(HexError::InvalidPattern("search text query must not be empty".to_owned()));
    }
    let case_sensitive = options.case_sensitive.unwrap_or(true);
    match encoding {
        TextEncoding::Utf8 => {
            if case_sensitive {
                search_bytes(doc, query.as_bytes(), options)
            } else if query.is_ascii() && !query.bytes().any(|b| matches!(b, b'k' | b'K')) {
                // Only U+212A (KELVIN SIGN 'K') lowercases to an ASCII character ('k');
                // all other pure-ASCII queries can use the fast byte-wise ASCII matcher.
                let lower: Vec<u8> = query.bytes().map(|b| b.to_ascii_lowercase()).collect();
                search_streaming_window(doc, lower.len(), options, |window| {
                    window
                        .iter()
                        .zip(&lower)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
                })
            } else {
                search_utf8_unicode_ci(doc, query, options)
            }
        },
        TextEncoding::Utf16Le => search_utf16(doc, query, false, case_sensitive, options),
        TextEncoding::Utf16Be => search_utf16(doc, query, true, case_sensitive, options),
    }
}

fn resolve_range(doc: &HexDocument, options: &SearchOptions) -> Result<(u64, u64, usize)> {
    let start = options.start_offset.unwrap_or(0);
    if start > doc.len() {
        return Err(HexError::OutOfBounds {
            offset: start,
            length: 0,
            doc_len: doc.len(),
        });
    }
    let end = options.end_offset.unwrap_or(doc.len()).min(doc.len());
    if end < start {
        return Err(HexError::InvalidArgument(format!(
            "endOffset ({end}) must be >= startOffset ({start})"
        )));
    }
    let max_results = options.max_results.map_or(DEFAULT_MAX_RESULTS, |v| v as usize);
    Ok((start, end, max_results))
}

fn search_masked_pattern(
    doc: &HexDocument,
    pattern: &[PatternByte],
    options: SearchOptions,
) -> Result<SearchResult> {
    let pat_len = pattern.len();
    let (start, end, max_results) = resolve_range(doc, &options)?;
    if max_results == 0 || end - start < pat_len as u64 {
        return Ok(SearchResult {
            matches: Vec::new(),
            total_scanned: end - start,
            truncated: false,
        });
    }

    // Find first fixed (non-zero mask) byte to accelerate inner scan.
    let anchor = pattern
        .iter()
        .enumerate()
        .find(|(_, atom)| atom.mask != 0)
        .map(|(i, atom)| (i, *atom));

    search_streaming_window(doc, pat_len, options, |window| {
        if let Some((idx, atom)) = anchor
            && (window[idx] & atom.mask) != atom.value
        {
            return false;
        }
        window
            .iter()
            .zip(pattern)
            .all(|(&b, atom)| (b & atom.mask) == atom.value)
    })
}

fn search_streaming_window<F>(
    doc: &HexDocument,
    pat_len: usize,
    options: SearchOptions,
    mut matches_window: F,
) -> Result<SearchResult>
where
    F: FnMut(&[u8]) -> bool,
{
    let (start, end, max_results) = resolve_range(doc, &options)?;
    if max_results == 0 || end - start < pat_len as u64 {
        return Ok(SearchResult {
            matches: Vec::new(),
            total_scanned: end - start,
            truncated: false,
        });
    }

    let overlap = pat_len - 1;
    let mut matches = Vec::new();
    let mut truncated = false;
    let mut buffer = Vec::with_capacity(SEARCH_CHUNK_BYTES + overlap);
    let mut buf_start_offset = start;
    let mut scanned_end = start;

    doc.for_each_span(start, end - start, |span_offset, span| {
        if buffer.is_empty() {
            buf_start_offset = span_offset;
        }

        let mut remaining = span;
        while !remaining.is_empty() {
            let take = remaining.len().min(SEARCH_CHUNK_BYTES);
            buffer.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];

            if buffer.len() >= pat_len {
                let limit = buffer.len() - pat_len;
                for i in 0..=limit {
                    let window = &buffer[i..i + pat_len];
                    if matches_window(window) {
                        if matches.len() >= max_results {
                            truncated = true;
                            scanned_end = buf_start_offset + i as u64 + pat_len as u64;
                            return Ok(false);
                        }
                        let preview_len = pat_len.min(PREVIEW_MAX_BYTES);
                        matches.push(SearchMatch {
                            offset: buf_start_offset + i as u64,
                            length: pat_len as u32,
                            preview_hex: format_hex_spaced(&window[..preview_len]),
                        });
                    }
                }
                let advance = buffer.len() - overlap;
                buffer.drain(0..advance);
                buf_start_offset += advance as u64;
                scanned_end = buf_start_offset + buffer.len() as u64;
            } else {
                scanned_end = buf_start_offset + buffer.len() as u64;
            }
        }
        Ok(true)
    })?;

    Ok(SearchResult {
        matches,
        total_scanned: scanned_end.saturating_sub(start),
        truncated,
    })
}

fn search_utf16(
    doc: &HexDocument,
    query: &str,
    big_endian: bool,
    case_sensitive: bool,
    options: SearchOptions,
) -> Result<SearchResult> {
    if case_sensitive {
        let mut needle = Vec::with_capacity(query.len() * 2);
        for unit in query.encode_utf16() {
            let bytes = if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            };
            needle.extend_from_slice(&bytes);
        }
        return search_bytes(doc, &needle, options);
    }

    search_utf16_unicode_ci(doc, query, big_endian, options)
}

fn search_utf16_unicode_ci(
    doc: &HexDocument,
    query: &str,
    big_endian: bool,
    options: SearchOptions,
) -> Result<SearchResult> {
    let (start, end, max_results) = resolve_range(doc, &options)?;
    if max_results == 0 || start == end {
        return Ok(SearchResult {
            matches: Vec::new(),
            total_scanned: end - start,
            truncated: false,
        });
    }

    let query_chars: Vec<char> = query.chars().flat_map(char::to_lowercase).collect();
    // Each matched Unicode scalar takes at most 2 UTF-16 code units (4 bytes).
    let max_match_bytes = query_chars.len().saturating_mul(4).max(4);
    let overlap = max_match_bytes;

    let mut matches = Vec::new();
    let mut truncated = false;
    let mut buffer = Vec::with_capacity(SEARCH_CHUNK_BYTES + overlap);
    let mut buf_start_offset = start;
    let mut last_scanned = start;

    doc.for_each_span(start, end - start, |span_offset, span| {
        if buffer.is_empty() {
            buf_start_offset = span_offset;
        }

        let mut remaining = span;
        while !remaining.is_empty() {
            let take = remaining.len().min(SEARCH_CHUNK_BYTES);
            buffer.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];

            let is_eof = buf_start_offset + buffer.len() as u64 >= end && remaining.is_empty();
            let scan_limit = if is_eof {
                buffer.len()
            } else {
                buffer.len().saturating_sub(overlap)
            };

            let mut idx = 0usize;
            while idx < scan_limit {
                if let Some(byte_len) = match_utf16_ci_at(&buffer[idx..], &query_chars, big_endian) {
                    if matches.len() >= max_results {
                        truncated = true;
                        last_scanned = buf_start_offset + idx as u64 + byte_len as u64;
                        return Ok(false);
                    }
                    let preview_len = byte_len.min(PREVIEW_MAX_BYTES);
                    matches.push(SearchMatch {
                        offset: buf_start_offset + idx as u64,
                        length: byte_len as u32,
                        preview_hex: format_hex_spaced(&buffer[idx..idx + preview_len]),
                    });
                }
                idx += 1;
            }

            if scan_limit > 0 {
                buffer.drain(0..scan_limit);
                buf_start_offset += scan_limit as u64;
            }
            last_scanned = buf_start_offset + buffer.len() as u64;
        }
        Ok(true)
    })?;

    Ok(SearchResult {
        matches,
        total_scanned: last_scanned.saturating_sub(start),
        truncated,
    })
}

fn match_utf16_ci_at(slice: &[u8], expected_lower: &[char], big_endian: bool) -> Option<usize> {
    let mut byte_pos = 0usize;
    let mut matched_chars = 0usize;

    while matched_chars < expected_lower.len() {
        let rest = &slice[byte_pos..];
        let (ch, ch_len) = decode_one_utf16_char(rest, big_endian)?;
        for lc in ch.to_lowercase() {
            if matched_chars >= expected_lower.len() || expected_lower[matched_chars] != lc {
                return None;
            }
            matched_chars += 1;
        }
        byte_pos += ch_len;
    }

    Some(byte_pos)
}

fn decode_one_utf16_char(bytes: &[u8], big_endian: bool) -> Option<(char, usize)> {
    if bytes.len() < 2 {
        return None;
    }
    let first = if big_endian {
        u16::from_be_bytes([bytes[0], bytes[1]])
    } else {
        u16::from_le_bytes([bytes[0], bytes[1]])
    };

    if (0xD800..=0xDBFF).contains(&first) {
        if bytes.len() < 4 {
            return None;
        }
        let second = if big_endian {
            u16::from_be_bytes([bytes[2], bytes[3]])
        } else {
            u16::from_le_bytes([bytes[2], bytes[3]])
        };
        if !(0xDC00..=0xDFFF).contains(&second) {
            return None;
        }
        let cp = 0x10000 + ((u32::from(first - 0xD800) << 10) | u32::from(second - 0xDC00));
        return char::from_u32(cp).map(|ch| (ch, 4));
    }

    if (0xDC00..=0xDFFF).contains(&first) {
        return None;
    }

    char::from_u32(u32::from(first)).map(|ch| (ch, 2))
}

fn search_utf8_unicode_ci(doc: &HexDocument, query: &str, options: SearchOptions) -> Result<SearchResult> {
    let (start, end, max_results) = resolve_range(doc, &options)?;
    if max_results == 0 || start == end {
        return Ok(SearchResult {
            matches: Vec::new(),
            total_scanned: end - start,
            truncated: false,
        });
    }

    let query_chars: Vec<char> = query.chars().flat_map(char::to_lowercase).collect();
    let max_match_bytes = query_chars.len().saturating_mul(4).max(4);
    let overlap = max_match_bytes;

    let mut matches = Vec::new();
    let mut truncated = false;
    let mut buffer = Vec::with_capacity(SEARCH_CHUNK_BYTES + overlap);
    let mut buf_start_offset = start;
    let mut last_scanned = start;

    doc.for_each_span(start, end - start, |span_offset, span| {
        if buffer.is_empty() {
            buf_start_offset = span_offset;
        }

        let mut remaining = span;
        while !remaining.is_empty() {
            let take = remaining.len().min(SEARCH_CHUNK_BYTES);
            buffer.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];

            let is_eof = buf_start_offset + buffer.len() as u64 >= end && remaining.is_empty();
            let scan_limit = if is_eof {
                buffer.len()
            } else {
                buffer.len().saturating_sub(overlap)
            };

            let mut idx = 0usize;
            while idx < scan_limit {
                if let Some(byte_len) = match_utf8_ci_at(&buffer[idx..], &query_chars) {
                    if matches.len() >= max_results {
                        truncated = true;
                        last_scanned = buf_start_offset + idx as u64 + byte_len as u64;
                        return Ok(false);
                    }
                    let preview_len = byte_len.min(PREVIEW_MAX_BYTES);
                    matches.push(SearchMatch {
                        offset: buf_start_offset + idx as u64,
                        length: byte_len as u32,
                        preview_hex: format_hex_spaced(&buffer[idx..idx + preview_len]),
                    });
                }
                idx += 1;
            }

            if scan_limit > 0 {
                buffer.drain(0..scan_limit);
                buf_start_offset += scan_limit as u64;
            }
            last_scanned = buf_start_offset + buffer.len() as u64;
        }
        Ok(true)
    })?;

    Ok(SearchResult {
        matches,
        total_scanned: last_scanned.saturating_sub(start),
        truncated,
    })
}

fn match_utf8_ci_at(slice: &[u8], expected_lower: &[char]) -> Option<usize> {
    let mut byte_pos = 0usize;
    let mut matched_chars = 0usize;

    while matched_chars < expected_lower.len() {
        let rest = &slice[byte_pos..];
        let (ch, ch_len) = decode_one_utf8_char(rest)?;
        for lc in ch.to_lowercase() {
            if matched_chars >= expected_lower.len() || expected_lower[matched_chars] != lc {
                return None;
            }
            matched_chars += 1;
        }
        byte_pos += ch_len;
    }

    Some(byte_pos)
}

fn decode_one_utf8_char(bytes: &[u8]) -> Option<(char, usize)> {
    let first = *bytes.first()?;
    let width = if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else if (first & 0xF8) == 0xF0 {
        4
    } else {
        return None;
    };
    if bytes.len() < width {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..width]).ok()?;
    let ch = s.chars().next()?;
    Some((ch, width))
}
