# hex-editor

High-performance `mmap`-backed binary hex editor, streaming pattern search, binary diff, entropy analyzer, and declarative binary struct schema inspector for Rust and [Native Shell (`nshm`)](https://github.com/honsunrise/nsh).

## Workspace Crates

| Crate | Path | Purpose |
| --- | --- | --- |
| `hex-editor` | `.` | Pure-Rust `mmap` piece-table hex engine (`default = []`, zero `nsh-core` dependency by default; optional `nsh` feature for `JsObject`/`PropEnum` derives) |
| `nsh-hex` | [`crates/nsh-hex`](crates/nsh-hex) | Native Shell (`nshm`) module wrapper (`#![forbid(unsafe_code)]`) exporting `Hex` and `HexDocument` with `Access` capability enforcement |

## Capabilities

- **`mmap`-Backed Piece Table (`HexDocument`)**: Opens arbitrarily large files read-only via `memmap2` (with graceful empty-file and in-memory `fromBytes`/`fromHex` support), supports O(edits) `overwrite`, `insert`, `delete`, multi-step `undo`/`redo`, dirty tracking, `formatRows` with modified-byte markers, and atomic `save`/`saveAs` (sibling temp file + `sync_all` + atomic rename).
- **Streaming Pattern & Text Search**: Chunked piece-table search without full-file materialization for exact byte sequences, IDA-style hex patterns with `??` and nibble `?` wildcards (e.g. `"7F 45 4C 46 ?? 01"`), UTF-8 (case-sensitive / case-insensitive), and UTF-16LE / UTF-16BE text.
- **Streaming Binary Diff**: Lockstep comparison of two `HexDocument` instances, raw byte slices, or sandboxed files returning structured diff hunks (`modified`, `inserted`, `deleted`) and similarity statistics.
- **Endian-Aware Type Inspector (`inspectAt`)**: Decodes Little/Big Endian integers (`u8`..`u64`, `i8`..`i64` with lossless 64-bit decimal strings), `f32`/`f64`, ULEB128/SLEB128 varints, binary bit strings, UTF-8/UTF-16 snippets, IPv4, RFC 4122 UUID, and UTC ISO-8601 Unix timestamps.
- **Declarative Binary Struct Schema Decoder (`decodeSchema`)**: JSON-deserializable `StructSchema` supporting `u8`/`i8`/`u16`/`i16`/`u32`/`i32`/`u64`/`i64`/`f32`/`f64`, `bytes`, `magic`, `ascii`, `cstring`, `utf8LenPrefixed`, `bitflags`, `enumMap`, nested `struct`, and fixed or field-referenced `array`/`bytes`/`ascii` lengths. Ships with `pngHeader`, `elf64Header`, and `zipLocalFileHeader` presets.
- **Checksums & Entropy Analysis**: Single-pass streaming CRC32, SHA-256, and BLAKE3 checksums over arbitrary ranges plus per-block Shannon entropy (`0.0..=8.0`) profiling.
- **Capability Security**: `nsh-hex` enforces `capabilities.fs.read` for opening and diffing files and `capabilities.fs.write` for `save` / `saveAs`, rejecting path traversals and symlinks resolving outside granted roots.

## Pure-Rust Usage (`hex-editor`)

```rust
use hex_editor::{Endian, HexDocument, SearchOptions, png_header_schema};

let mut doc = HexDocument::open("image.png")?;
let header = doc.decode_schema(0, &png_header_schema())?;
let info = doc.inspect_at(16, Endian::Big)?;
let matches = doc.search_hex_pattern("49 48 ?? 52", SearchOptions::default())?;
let sums = doc.checksums(None, None)?;
let entropy = doc.entropy_profile(4096, Some(256))?;

doc.overwrite(16, &1280u32.to_be_bytes())?;
doc.undo();
# Ok::<(), hex_editor::HexError>(())
```

## Native Shell Usage (`nsh-hex`)

```tsx
import { Hex } from "nsh-hex";

const doc = Hex.open("${dataDir}/sample.bin");
const rows = doc.formatRows(0, 16, 16);
const hits = doc.searchHexPattern("7F 45 4C 46 ?? 01", { maxResults: 32 });
const elf = doc.decodeSchema(0, Hex.elf64HeaderSchema());
const sums = doc.checksums();

doc.overwriteHex(24, "00 20 40 00 00 00 00 00");
doc.save();
```

## Development & Verification

```bash
devenv shell -- bash -lc '
  taplo format --check
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo clippy -p hex-editor --no-default-features --all-targets -- -D warnings
  cargo clippy -p nsh-hex --no-default-features --all-targets -- -D warnings
  cargo test --workspace
  cargo test -p hex-editor --no-default-features
  cargo test -p nsh-hex --no-default-features
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
  cargo publish --workspace --dry-run --allow-dirty
'
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE-APACHE).
