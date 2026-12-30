//! Comprehensive zero-mock integration tests for `hex-editor`.

use std::io::Write;

use hex_editor::{
    DiffHunkKind, DiffOptions, Endian, HexDocument, HexError, SearchOptions, TextEncoding, diff_bytes,
    diff_documents, elf64_header_schema, engine_info, png_header_schema, zip_local_file_header_schema,
};

fn build_real_png_header(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    // PNG signature
    out.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    // IHDR length = 13
    out.extend_from_slice(&13u32.to_be_bytes());
    let mut ihdr_body = Vec::with_capacity(17);
    ihdr_body.extend_from_slice(b"IHDR");
    ihdr_body.extend_from_slice(&width.to_be_bytes());
    ihdr_body.extend_from_slice(&height.to_be_bytes());
    ihdr_body.push(8); // bitDepth
    ihdr_body.push(6); // TruecolorAlpha
    ihdr_body.push(0); // compression
    ihdr_body.push(0); // filter
    ihdr_body.push(0); // interlace = None
    let crc = crc32fast::hash(&ihdr_body);
    out.extend_from_slice(&ihdr_body);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

fn build_real_elf64_header() -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    // e_ident (16 bytes)
    out.extend_from_slice(&[0x7F, b'E', b'L', b'F']);
    out.push(2); // ELFCLASS64
    out.push(1); // ELFDATA2LSB
    out.push(1); // EV_CURRENT
    out.push(3); // ELFOSABI_LINUX
    out.push(0); // abiVersion
    out.extend_from_slice(&[0u8; 7]); // padding
    out.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out.extend_from_slice(&1u32.to_le_bytes()); // version
    out.extend_from_slice(&0x0040_1000u64.to_le_bytes()); // entry
    out.extend_from_slice(&64u64.to_le_bytes()); // phoff
    out.extend_from_slice(&4096u64.to_le_bytes()); // shoff
    out.extend_from_slice(&0x0005u32.to_le_bytes()); // flags (EF_RVC | EF_FLOAT_ABI_DOUBLE)
    out.extend_from_slice(&64u16.to_le_bytes()); // ehsize
    out.extend_from_slice(&56u16.to_le_bytes()); // phentsize
    out.extend_from_slice(&4u16.to_le_bytes()); // phnum
    out.extend_from_slice(&64u16.to_le_bytes()); // shentsize
    out.extend_from_slice(&12u16.to_le_bytes()); // shnum
    out.extend_from_slice(&11u16.to_le_bytes()); // shstrndx
    assert_eq!(out.len(), 64);
    out
}

fn build_real_zip_local_header(file_name: &str, extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]); // PK\x03\x04
    out.extend_from_slice(&20u16.to_le_bytes()); // versionNeeded
    out.extend_from_slice(&0x0808u16.to_le_bytes()); // DataDescriptor | Utf8
    out.extend_from_slice(&8u16.to_le_bytes()); // Deflated
    out.extend_from_slice(&0x4A20u16.to_le_bytes()); // modTime
    out.extend_from_slice(&0x5821u16.to_le_bytes()); // modDate
    out.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // crc32
    out.extend_from_slice(&128u32.to_le_bytes()); // compressedSize
    out.extend_from_slice(&256u32.to_le_bytes()); // uncompressedSize
    out.extend_from_slice(&(file_name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(file_name.as_bytes());
    out.extend_from_slice(extra);
    out
}

#[test]
fn engine_info_reports_capabilities() {
    let info = engine_info();
    assert_eq!(info.name, "hex-editor");
    assert!(info.mmap_backed);
    assert!(info.hash_algorithms.contains(&"crc32".to_owned()));
    assert!(info.hash_algorithms.contains(&"sha256".to_owned()));
    assert!(info.hash_algorithms.contains(&"blake3".to_owned()));
    assert_eq!(info.preset_schemas, vec!["pngHeader", "elf64Header", "zipLocalFileHeader"]);
}

#[test]
fn mmap_large_file_piece_table_edits_undo_redo_and_atomic_save() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file_path = tmp.path().join("large.bin");

    // Write a 3 MiB real file on disk
    let total_size = 3 * 1024 * 1024usize;
    let mut initial = vec![0u8; total_size];
    for (i, byte) in initial.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    // Embed an ELF signature right across a 64 KiB boundary
    let boundary_offset = 65_534usize;
    initial[boundary_offset..boundary_offset + 6].copy_from_slice(&[0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01]);
    std::fs::write(&file_path, &initial).expect("write 3MiB file");

    let mut doc = HexDocument::open(&file_path).expect("mmap open");
    assert_eq!(doc.len(), total_size as u64);
    assert!(!doc.is_dirty());
    assert_eq!(doc.piece_count(), 1);

    // Overwrite, insert, delete across the mapped file
    doc.overwrite(16, b"PATCHED!").expect("overwrite");
    assert!(doc.is_dirty());
    assert_eq!(doc.len(), total_size as u64);
    assert_eq!(doc.read_slice(16, 8).expect("read"), b"PATCHED!");

    let insert_pos = 1_048_576u64;
    doc.insert(insert_pos, &[0xDE, 0xAD, 0xBE, 0xEF]).expect("insert");
    assert_eq!(doc.len(), (total_size + 4) as u64);
    assert_eq!(
        doc.read_slice(insert_pos, 4).expect("read inserted"),
        vec![0xDE, 0xAD, 0xBE, 0xEF]
    );

    doc.delete(2_000_000, 100).expect("delete");
    assert_eq!(doc.len(), (total_size + 4 - 100) as u64);
    assert_eq!(doc.undo_depth(), 3);
    assert!(doc.can_undo());
    assert!(!doc.can_redo());

    // Format rows around offset 16 and verify modified byte markers
    let rows = doc.format_rows(0, 2, 16).expect("format rows");
    assert_eq!(rows.len(), 2);
    assert!(!rows[0].has_modified);
    assert!(rows[1].has_modified);
    assert_eq!(rows[1].offset, 16);
    assert!(rows[1].modified[0..8].iter().all(|&m| m));
    assert!(rows[1].modified[8..16].iter().all(|&m| !m));
    assert!(rows[1].ascii.starts_with("PATCHED!"));

    // Multi-step undo all the way back clears dirty state
    assert!(doc.undo());
    assert_eq!(doc.len(), (total_size + 4) as u64);
    assert!(doc.undo());
    assert_eq!(doc.len(), total_size as u64);
    assert!(doc.undo());
    assert!(!doc.is_dirty());
    assert!(!doc.can_undo());
    assert_eq!(doc.redo_depth(), 3);
    assert_eq!(doc.read_slice(16, 8).expect("read restored"), &initial[16..24]);

    // Redo all 3 edits
    assert!(doc.redo());
    assert!(doc.redo());
    assert!(doc.redo());
    assert!(doc.is_dirty());
    assert_eq!(doc.len(), (total_size + 4 - 100) as u64);

    let checksum_before_save = doc.checksums(None, None).expect("checksums before save");

    // Atomic save in place + verify re-open matches byte-for-byte and no temp files remain
    doc.save().expect("atomic save");
    assert!(!doc.is_dirty());
    assert_eq!(doc.piece_count(), 1);

    let reopened = HexDocument::open(&file_path).expect("reopen");
    assert_eq!(reopened.len(), (total_size + 4 - 100) as u64);
    assert_eq!(reopened.read_slice(16, 8).expect("read reopened"), b"PATCHED!");
    assert_eq!(
        reopened.read_slice(insert_pos, 4).expect("read reopened insert"),
        vec![0xDE, 0xAD, 0xBE, 0xEF]
    );
    let checksum_after_reopen = reopened.checksums(None, None).expect("checksums after reopen");
    assert_eq!(checksum_before_save, checksum_after_reopen);

    // Atomic saveAs to a new path
    let copy_path = tmp.path().join("saved-copy.bin");
    doc.save_as(&copy_path).expect("save_as");
    assert_eq!(doc.path(), Some(copy_path.as_path()));
    let copy_doc = HexDocument::open(&copy_path).expect("open copy");
    assert_eq!(copy_doc.checksums(None, None).expect("copy checksums"), checksum_after_reopen);

    // Ensure no orphaned temporary files exist
    let entries: Vec<_> = std::fs::read_dir(tmp.path())
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !entries.iter().any(|name| name.contains(".hex-editor.")),
        "found leaked temp files: {entries:?}"
    );
}

#[test]
fn empty_file_and_in_memory_documents_work_gracefully() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let empty_path = tmp.path().join("empty.bin");
    std::fs::File::create(&empty_path).expect("create empty");

    let mut doc = HexDocument::open(&empty_path).expect("open empty file");
    assert_eq!(doc.len(), 0);
    assert!(doc.is_empty());
    assert!(doc.format_rows(0, 4, 16).expect("rows").is_empty());

    doc.insert(0, b"hello").expect("insert into empty");
    assert_eq!(doc.len(), 5);
    doc.save().expect("save previously empty file");
    assert_eq!(std::fs::read(&empty_path).expect("read"), b"hello");

    let mem = HexDocument::from_hex("DE AD BE EF").expect("from_hex");
    assert_eq!(mem.read_hex(0, 4).expect("read_hex"), "DE AD BE EF");
    assert!(matches!(mem.read_slice(5, 1), Err(HexError::OutOfBounds { .. })));
}

#[test]
fn streaming_search_finds_ida_wildcards_utf8_and_utf16_across_piece_and_chunk_boundaries() {
    // Build a 140 KiB document so matches cross both 64 KiB chunk boundaries and piece splits
    let mut base = vec![0x11u8; 140 * 1024];
    // Place UTF-8 mixed-case text spanning 65534..
    base[65_534..65_546].copy_from_slice(b"HeLLo_WoRLd!");
    // Place UTF-16LE "AbC" at an odd byte offset 100_001
    let utf16le: Vec<u8> = "AbC".encode_utf16().flat_map(u16::to_le_bytes).collect();
    base[100_001..100_001 + utf16le.len()].copy_from_slice(&utf16le);
    // Place UTF-16BE "XyZ" at offset 120_000
    let utf16be: Vec<u8> = "XyZ".encode_utf16().flat_map(u16::to_be_bytes).collect();
    base[120_000..120_000 + utf16be.len()].copy_from_slice(&utf16be);

    let mut doc = HexDocument::from_bytes(base);
    // Split a pattern across original + add + original piece boundaries around offset 200
    doc.overwrite(198, &[0x7F, 0x45]).expect("patch left");
    doc.overwrite(200, &[0x4C, 0x46]).expect("patch mid");
    doc.overwrite(202, &[0x99, 0x01]).expect("patch right");
    // Add a second wildcard match later
    doc.overwrite(70_000, &[0x7F, 0x45, 0x4C, 0x46, 0x2A, 0x01])
        .expect("patch second");

    // IDA-style wildcard search spanning pieces and chunks
    let wild = doc
        .search_hex_pattern("7F 45 4C 46 ?? 01", SearchOptions::default())
        .expect("wildcard search");
    assert_eq!(wild.matches.len(), 2);
    assert_eq!(wild.matches[0].offset, 198);
    assert_eq!(wild.matches[0].length, 6);
    assert_eq!(wild.matches[1].offset, 70_000);

    // Nibble wildcard & max_results + start_offset
    let limited = doc
        .search_hex_pattern(
            "7F 45 4? ?6 ?? 01",
            SearchOptions {
                start_offset: Some(198),
                max_results: Some(1),
                ..SearchOptions::default()
            },
        )
        .expect("limited search");
    assert_eq!(limited.matches.len(), 1);
    assert!(limited.truncated);
    assert_eq!(limited.matches[0].offset, 198);

    // Case-insensitive UTF-8 search across 64 KiB boundary
    let utf8_ci = doc
        .search_text(
            "hello_world!",
            TextEncoding::Utf8,
            SearchOptions {
                case_sensitive: Some(false),
                ..SearchOptions::default()
            },
        )
        .expect("utf8 ci");
    assert_eq!(utf8_ci.matches.len(), 1);
    assert_eq!(utf8_ci.matches[0].offset, 65_534);
    assert_eq!(utf8_ci.matches[0].length, 12);

    // Case-sensitive UTF-8 search should miss lowercase query
    let utf8_cs = doc
        .search_text("hello_world!", TextEncoding::Utf8, SearchOptions::default())
        .expect("utf8 cs");
    assert!(utf8_cs.matches.is_empty());

    // UTF-16LE case-insensitive at odd offset
    let u16le_res = doc
        .search_text(
            "abc",
            TextEncoding::Utf16Le,
            SearchOptions {
                case_sensitive: Some(false),
                ..SearchOptions::default()
            },
        )
        .expect("utf16le ci");
    assert_eq!(u16le_res.matches.len(), 1);
    assert_eq!(u16le_res.matches[0].offset, 100_001);
    assert_eq!(u16le_res.matches[0].length, 6);

    // UTF-16BE exact search
    let u16be_res = doc
        .search_text("XyZ", TextEncoding::Utf16Be, SearchOptions::default())
        .expect("utf16be");
    assert_eq!(u16be_res.matches.len(), 1);
    assert_eq!(u16be_res.matches[0].offset, 120_000);
    assert_eq!(u16be_res.matches[0].length, 6);
}

#[test]
fn binary_diff_computes_modified_inserted_deleted_hunks_and_similarity() {
    let left = HexDocument::from_bytes(vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let mut right = HexDocument::from_bytes(vec![0, 1, 0xAA, 0xBB, 4, 5, 6, 7, 8, 9]);
    right.insert(10, &[0xCC, 0xDD]).expect("append");

    let diff = diff_documents(&left, &right, DiffOptions::default()).expect("diff");
    assert_eq!(diff.left_len, 10);
    assert_eq!(diff.right_len, 12);
    assert_eq!(diff.changed_bytes, 4);
    assert_eq!(diff.equal_bytes, 8);
    assert_eq!(diff.changed_regions, 2);
    assert!((diff.similarity - (8.0 / 12.0)).abs() < 1e-9);
    assert_eq!(diff.hunks.len(), 2);
    assert_eq!(diff.hunks[0].kind, DiffHunkKind::Modified);
    assert_eq!(diff.hunks[0].offset, 2);
    assert_eq!(diff.hunks[0].length, 2);
    assert_eq!(diff.hunks[0].left_hex, "02 03");
    assert_eq!(diff.hunks[0].right_hex, "AA BB");
    assert_eq!(diff.hunks[1].kind, DiffHunkKind::Inserted);
    assert_eq!(diff.hunks[1].offset, 10);
    assert_eq!(diff.hunks[1].right_hex, "CC DD");

    // Deleted tail via diff_bytes
    let deleted = diff_bytes(&[1, 2, 3, 4, 5], &[1, 2, 3], DiffOptions::default()).expect("diff_bytes");
    assert_eq!(deleted.hunks.len(), 1);
    assert_eq!(deleted.hunks[0].kind, DiffHunkKind::Deleted);
    assert_eq!(deleted.hunks[0].offset, 3);
    assert_eq!(deleted.hunks[0].left_hex, "04 05");
}

#[test]
fn endian_aware_type_inspector_decodes_primitives_varints_uuid_ipv4_and_timestamps() {
    // 2024-01-01T00:00:00Z == 1704067200 == 0x65920080
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1_704_067_200u32.to_le_bytes()); // offset 0..4
    bytes.extend_from_slice(&3.5f32.to_le_bytes()); // offset 4..8
    bytes.extend_from_slice(&[0xE5, 0x8E, 0x26]); // offset 8..11: ULEB128 = 624485
    bytes.extend_from_slice(&[0xC0, 0xBB, 0x78]); // offset 11..14: SLEB128 = -123456
    bytes.extend_from_slice(&[192, 168, 1, 42]); // offset 14..18: IPv4
    let uuid_bytes: [u8; 16] = [
        0x55, 0x0E, 0x84, 0x00, 0xE2, 0x9B, 0x41, 0xD4, 0xA7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00,
    ];
    bytes.extend_from_slice(&uuid_bytes); // offset 18..34

    let doc = HexDocument::from_bytes(bytes);

    let le0 = doc.inspect_at(0, Endian::Little).expect("inspect LE");
    assert_eq!(le0.uint32, Some(1_704_067_200));
    assert_eq!(le0.unix_timestamp_u32.as_deref(), Some("2024-01-01T00:00:00Z"));
    assert_eq!(le0.bits.as_deref(), Some("10000000")); // 0x80

    let be0 = doc.inspect_at(0, Endian::Big).expect("inspect BE");
    assert_eq!(be0.uint32, Some(0x8000_9265));
    assert_ne!(be0.uint32, le0.uint32);

    let f32_insp = doc.inspect_at(4, Endian::Little).expect("inspect f32");
    assert_eq!(f32_insp.float32, Some(3.5));

    let uleb_insp = doc.inspect_at(8, Endian::Little).expect("inspect uleb");
    let uleb = uleb_insp.uleb128.expect("uleb128");
    assert_eq!(uleb.value, 624_485);
    assert_eq!(uleb.byte_length, 3);

    let sleb_insp = doc.inspect_at(11, Endian::Little).expect("inspect sleb");
    let sleb = sleb_insp.sleb128.expect("sleb128");
    assert_eq!(sleb.value, -123_456);
    assert_eq!(sleb.byte_length, 3);

    let ip_insp = doc.inspect_at(14, Endian::Little).expect("inspect ip");
    assert_eq!(ip_insp.ipv4.as_deref(), Some("192.168.1.42"));

    let uuid_insp = doc.inspect_at(18, Endian::Little).expect("inspect uuid");
    assert_eq!(uuid_insp.uuid.as_deref(), Some("550e8400-e29b-41d4-a716-446655440000"));
}

#[test]
fn declarative_schema_decoder_handles_png_elf64_zip_and_custom_json_schemas() {
    // 1. PNG header preset
    let png_doc = HexDocument::from_bytes(build_real_png_header(1920, 1080));
    let png = png_doc
        .decode_schema(0, &png_header_schema())
        .expect("decode PNG header");
    assert_eq!(png.total_bytes, 33);
    let ihdr = &png.fields[1];
    assert_eq!(ihdr.name, "ihdr");
    assert_eq!(ihdr.children[2].name, "width");
    assert_eq!(ihdr.children[2].value_json, "1920");
    assert_eq!(ihdr.children[3].name, "height");
    assert_eq!(ihdr.children[3].value_json, "1080");
    assert!(ihdr.children[5].display.contains("TruecolorAlpha"));

    // 2. ELF64 header preset
    let elf_doc = HexDocument::from_bytes(build_real_elf64_header());
    let elf = elf_doc
        .decode_schema(0, &elf64_header_schema())
        .expect("decode ELF64 header");
    assert_eq!(elf.total_bytes, 64);
    assert!(elf.fields[0].children[1].display.contains("ELF64"));
    assert!(elf.fields[1].display.contains("Executable"));
    assert!(elf.fields[2].display.contains("x86_64"));
    assert_eq!(elf.fields[4].name, "entry");
    assert_eq!(elf.fields[4].value_json, "4198400"); // 0x401000
    assert!(elf.fields[7].display.contains("EF_RVC | EF_FLOAT_ABI_DOUBLE"));

    // 3. ZIP local file header preset (dynamic lengthField)
    let zip_doc = HexDocument::from_bytes(build_real_zip_local_header("src/main.rs", &[0x01, 0x02, 0x03]));
    let zip = zip_doc
        .decode_schema(0, &zip_local_file_header_schema())
        .expect("decode ZIP header");
    let fname = zip
        .fields
        .iter()
        .find(|f| f.name == "fileName")
        .expect("fileName");
    assert_eq!(fname.value_json, "\"src/main.rs\"");
    let extra = zip
        .fields
        .iter()
        .find(|f| f.name == "extraField")
        .expect("extraField");
    assert_eq!(extra.raw_hex, "01 02 03");
    let flags = zip.fields.iter().find(|f| f.name == "flags").expect("flags");
    assert!(flags.display.contains("DataDescriptor | Utf8"));

    // 4. Custom JSON schema with cstring, utf8LenPrefixed, f32, and dynamic countField array
    let schema_json = r#"{
      "name": "CustomPacket",
      "endian": "little",
      "fields": [
        { "name": "magic", "kind": "magic", "expectedHex": "50 4B 54 31" },
        { "name": "label", "kind": "cstring", "maxLength": 16 },
        { "name": "note", "kind": "utf8LenPrefixed", "prefixBytes": 2 },
        { "name": "scale", "kind": "f32" },
        { "name": "itemCount", "kind": "u16" },
        {
          "name": "items",
          "kind": "array",
          "countField": "itemCount",
          "fields": [
            { "name": "id", "kind": "u16" },
            { "name": "delta", "kind": "i8" }
          ]
        }
      ]
    }"#;

    let mut packet = Vec::new();
    packet.extend_from_slice(b"PKT1");
    packet.extend_from_slice(b"demo\0");
    let note = "héllo";
    packet.extend_from_slice(&(note.len() as u16).to_le_bytes());
    packet.extend_from_slice(note.as_bytes());
    packet.extend_from_slice(&2.25f32.to_le_bytes());
    packet.extend_from_slice(&2u16.to_le_bytes());
    packet.extend_from_slice(&100u16.to_le_bytes());
    packet.push((-5i8) as u8);
    packet.extend_from_slice(&200u16.to_le_bytes());
    packet.push(12u8);

    let pkt_doc = HexDocument::from_bytes(packet);
    let decoded = pkt_doc
        .decode_schema_json(0, schema_json)
        .expect("decode custom json schema");
    assert_eq!(decoded.fields[1].value_json, "\"demo\"");
    assert_eq!(decoded.fields[2].value_json, "\"héllo\"");
    assert_eq!(decoded.fields[3].value_json, "2.25");
    let items = &decoded.fields[5];
    assert_eq!(items.children.len(), 2);
    assert_eq!(items.children[0].children[0].value_json, "100");
    assert_eq!(items.children[0].children[1].value_json, "-5");
    assert_eq!(items.children[1].children[0].value_json, "200");
    assert_eq!(items.children[1].children[1].value_json, "12");

    // Magic mismatch produces SchemaDecode error
    let bad_doc = HexDocument::from_bytes(b"NOPE".to_vec());
    assert!(matches!(
        bad_doc.decode_schema(0, &png_header_schema()),
        Err(HexError::SchemaDecode(_))
    ));
}

#[test]
fn streaming_checksums_and_entropy_distinguish_low_and_high_entropy_sections() {
    // Known IEEE CRC32 vector: "123456789" => 0xcbf43926
    let vec_doc = HexDocument::from_bytes(b"123456789".to_vec());
    let crc = vec_doc.checksums(None, None).expect("crc32 vector");
    assert_eq!(crc.crc32, 0xCBF4_3926);
    assert_eq!(crc.crc32_hex, "cbf43926");

    // Known NIST SHA-256 vector: "abc"
    let abc_doc = HexDocument::from_bytes(b"abc".to_vec());
    let abc = abc_doc.checksums(None, None).expect("sha256 vector");
    assert_eq!(abc.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(abc.blake3.len(), 64);

    // Entropy: 4096 bytes of 0x00 (0.0 bits/byte) + 4096 bytes of deterministic high-entropy stream
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("entropy.bin");
    let mut file = std::fs::File::create(&path).expect("create");
    file.write_all(&vec![0u8; 4096]).expect("write zeros");
    // Deterministic SplitMix64 stream producing near-uniform byte distribution (~7.95 bits/byte)
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut high = Vec::with_capacity(4096);
    for _ in 0..512 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        high.extend_from_slice(&z.to_le_bytes());
    }
    file.write_all(&high).expect("write high entropy");
    drop(file);

    let doc = HexDocument::open(&path).expect("open entropy file");
    let profile = doc.entropy_profile(4096, None).expect("entropy profile");
    assert_eq!(profile.blocks.len(), 2);
    assert!(!profile.truncated);
    assert_eq!(profile.blocks[0].entropy, 0.0);
    assert!(
        profile.blocks[1].entropy > 7.8,
        "expected high entropy > 7.8, got {}",
        profile.blocks[1].entropy
    );
    assert_eq!(profile.min_entropy, 0.0);
    assert!(profile.max_entropy > 7.8);
}

#[test]
fn regression_storage_save_permissions_directory_and_absolute_path() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let target_dir = tmp.path().join("adir");
    std::fs::create_dir_all(&target_dir).expect("create dir");

    // Saving an in-memory document onto an existing directory must fail cleanly without corrupting buffer.
    let mut mem = HexDocument::from_bytes(b"KEEP-ME-INTACT".to_vec());
    assert!(matches!(mem.save_as(&target_dir), Err(HexError::InvalidArgument(_))));
    assert_eq!(
        mem.read_slice(0, 14).expect("buffer intact after failed save_as"),
        b"KEEP-ME-INTACT"
    );

    // Opening a file stores an absolute path so later saves do not depend on CWD.
    let secret_path = tmp.path().join("secret.bin");
    std::fs::write(&secret_path, b"TOP-SECRET").expect("write secret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    let mut opened = HexDocument::open(&secret_path).expect("open secret");
    assert!(opened.path().expect("bound path").is_absolute());
    opened.overwrite(0, b"NEW").expect("overwrite");
    opened.save().expect("save secret");
    assert_eq!(std::fs::read(&secret_path).expect("read saved"), b"NEW-SECRET");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secret_path)
            .expect("stat saved")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "save must preserve 0600 file permissions");
    }

    // format_rows enforces both row_count and total rendered byte window limits.
    assert!(matches!(opened.format_rows(0, 100_000, 16), Err(HexError::InvalidArgument(_))));
    assert!(matches!(opened.format_rows(0, 65_536, 256), Err(HexError::InvalidArgument(_))));

    // entropy_profile handles block_size >= 2^32 without truncation/infinite loop.
    let huge_block = opened.entropy_profile(1u64 << 32, None).expect("huge block_size");
    assert_eq!(huge_block.blocks.len(), 1);
    assert_eq!(huge_block.total_bytes, 10);

    // Unix FIFO must be rejected immediately without blocking File::open.
    #[cfg(unix)]
    {
        let fifo_path = tmp.path().join("pipe.fifo");
        let status = std::process::Command::new("mkfifo").arg(&fifo_path).status();
        if let Ok(st) = status
            && st.success()
        {
            assert!(
                matches!(HexDocument::open(&fifo_path), Err(HexError::InvalidArgument(_))),
                "opening a FIFO must fail immediately as non-regular file"
            );
        }
    }
}

#[test]
fn regression_unicode_ci_search_and_pattern_validation() {
    // Reject empty 0x prefix tokens while preserving valid wildcard syntax.
    let sample = HexDocument::from_bytes(vec![0x7F, 0x45, 0x4C, 0x46]);
    assert!(matches!(
        sample.search_hex_pattern("7F 0x 4C", SearchOptions::default()),
        Err(HexError::InvalidPattern(_))
    ));
    assert!(matches!(
        sample.search_hex_pattern("0x?", SearchOptions::default()),
        Err(HexError::InvalidPattern(_))
    ));
    assert_eq!(
        sample
            .search_hex_pattern("0x7F ? 4C 46", SearchOptions::default())
            .expect("valid pattern")
            .matches
            .len(),
        1
    );

    // UTF-8 case-insensitive: ASCII 'k' matches Kelvin sign 'K' (U+212A) symmetrically.
    let kelvin_doc = HexDocument::from_bytes("temp=K".as_bytes().to_vec());
    let ci_opts = SearchOptions {
        case_sensitive: Some(false),
        ..SearchOptions::default()
    };
    let hit = kelvin_doc
        .search_text("k", TextEncoding::Utf8, ci_opts.clone())
        .expect("utf8 ci kelvin");
    assert_eq!(hit.matches.len(), 1);
    assert_eq!(hit.matches[0].offset, 5);
    assert_eq!(hit.matches[0].length, 3);

    // UTF-16LE case-insensitive: 'İ' (U+0130, 1 UTF-16 code unit -> 2 lowercase chars) matches itself (2 bytes).
    let utf16_bytes: Vec<u8> = "AİB".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let utf16_doc = HexDocument::from_bytes(utf16_bytes);
    let u16_hit = utf16_doc
        .search_text("İ", TextEncoding::Utf16Le, ci_opts)
        .expect("utf16 ci dotted I");
    assert_eq!(u16_hit.matches.len(), 1);
    assert_eq!(u16_hit.matches[0].offset, 2);
    assert_eq!(u16_hit.matches[0].length, 2);
}

#[test]
fn regression_schema_node_budget_cstring_shadowing_and_prefix_validation() {
    // 1. Nested arrays of empty structs on a 0-byte document must hit the node budget, not OOM.
    let empty_doc = HexDocument::empty();
    let bomb_schema = r#"{
      "name": "NestedBomb",
      "fields": [
        {
          "name": "outer",
          "kind": "array",
          "count": 1000,
          "fields": [
            { "name": "inner", "kind": "array", "count": 1000, "fields": [] }
          ]
        }
      ]
    }"#;
    assert!(matches!(
        empty_doc.decode_schema_json(0, bomb_schema),
        Err(HexError::SchemaDecode(_))
    ));

    // 2. Unterminated cstring at EOF or maxLength must return SchemaDecode.
    let cstr_schema = r#"{
      "name": "CStr",
      "fields": [{ "name": "s", "kind": "cstring", "maxLength": 4 }]
    }"#;
    assert!(matches!(
        empty_doc.decode_schema_json(0, cstr_schema),
        Err(HexError::SchemaDecode(_))
    ));
    let no_nul = HexDocument::from_bytes(b"ABCD".to_vec());
    assert!(matches!(
        no_nul.decode_schema_json(0, cstr_schema),
        Err(HexError::SchemaDecode(_))
    ));
    let has_nul = HexDocument::from_bytes(b"AB\0Z".to_vec());
    let decoded_cstr = has_nul.decode_schema_json(0, cstr_schema).expect("valid cstring");
    assert_eq!(decoded_cstr.fields[0].value_json, "\"AB\"");
    assert_eq!(decoded_cstr.total_bytes, 3);

    // 3. Negative inner signed integer must shadow outer positive field of same name.
    let shadow_schema = r#"{
      "name": "Shadow",
      "fields": [
        { "name": "n", "kind": "u8" },
        {
          "name": "inner",
          "kind": "struct",
          "fields": [
            { "name": "n", "kind": "i8" },
            { "name": "payload", "kind": "bytes", "lengthField": "n" }
          ]
        }
      ]
    }"#;
    let shadow_doc = HexDocument::from_bytes(vec![1u8, 0xFFu8, 0xAAu8]);
    assert!(matches!(
        shadow_doc.decode_schema_json(0, shadow_schema),
        Err(HexError::SchemaDecode(_))
    ));

    // 4. utf8LenPrefixed rejects prefixBytes outside {1, 2, 4}.
    let bad_prefix_schema = r#"{
      "name": "BadPrefix",
      "fields": [{ "name": "s", "kind": "utf8LenPrefixed", "prefixBytes": 8 }]
    }"#;
    let zeros = HexDocument::from_bytes(vec![0u8; 16]);
    assert!(matches!(
        zeros.decode_schema_json(0, bad_prefix_schema),
        Err(HexError::InvalidSchema(_))
    ));

    // 5. Deeply nested structs around a large escaped string hit the serialized JSON byte budget.
    let mut payload = Vec::with_capacity(4 + 2_000_000);
    payload.extend_from_slice(&2_000_000u32.to_le_bytes());
    payload.resize(4 + 2_000_000, 0x01); // 0x01 escapes to "\u0001" (6x = 12 MiB per layer)
    let large_doc = HexDocument::from_bytes(payload);
    let mut leaf = hex_editor::SchemaField::new("blob", hex_editor::FieldKind::Utf8LenPrefixed);
    leaf.prefix_bytes = Some(4);
    let mut wrapped = leaf;
    for level in 0..8 {
        let mut s = hex_editor::SchemaField::new(format!("s{level}"), hex_editor::FieldKind::Struct);
        s.fields = Some(vec![wrapped]);
        wrapped = s;
    }
    let nested_schema = hex_editor::StructSchema {
        name: "JsonAmp".to_owned(),
        endian: Some(Endian::Little),
        fields: vec![wrapped],
    };
    assert!(matches!(
        large_doc.decode_schema(0, &nested_schema),
        Err(HexError::SchemaDecode(_))
    ));
}
