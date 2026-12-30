//! Integration tests for the `nsh-hex` Native Shell module wrapper (zero mocks).
//!
//! Verifies standalone `hex-editor` re-exports, capability sandboxing (`capabilities.fs.read`,
//! `capabilities.fs.write`, path traversal and symlink escape blocking), atomic persistence
//! through `NshHexDocument`, and generated TypeScript declarations.

use nsh_hex::{Endian, HexDocument, SearchOptions, engine_info, png_header_schema};

#[test]
fn reexported_hex_editor_engine_works_standalone() {
    let info = engine_info();
    assert_eq!(info.name, "hex-editor");
    assert!(info.mmap_backed);

    let mut doc = HexDocument::from_hex("89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52").expect("hex");
    doc.insert(16, &[0, 0, 1, 0, 0, 0, 0, 128, 8, 2, 0, 0, 0, 0x11, 0x22, 0x33, 0x44])
        .expect("insert");
    let decoded = doc.decode_schema(0, &png_header_schema()).expect("decode png");
    assert_eq!(decoded.total_bytes, 33);
    assert_eq!(decoded.fields[1].children[2].value_json, "256");

    let insp = doc.inspect_at(16, Endian::Big).expect("inspect");
    assert_eq!(insp.uint32, Some(256));

    let found = doc
        .search_hex_pattern("49 48 ?? 52", SearchOptions::default())
        .expect("search");
    assert_eq!(found.matches.len(), 1);
    assert_eq!(found.matches[0].offset, 12);
}

#[cfg(feature = "nsh")]
mod nsh_sandbox_tests {
    use std::path::Path;
    use std::sync::Arc;

    use nsh_core::access::{Access, Capabilities, FileGrants, TrustedPaths};
    use nsh_core::element::{Instance, Quotas, System, declarations};
    use nsh_hex::{Hex, NshHexDocument, authorize_hex_path};

    fn make_restricted_system(root: &Path, read: Vec<&str>, write: Vec<&str>) -> System {
        let mut declared = Capabilities::default();
        declared.fs = FileGrants::default();
        declared.fs.read = read.into_iter().map(str::to_owned).collect();
        declared.fs.write = write.into_iter().map(str::to_owned).collect();

        let mut paths = TrustedPaths::default();
        paths.plugin_dir = Some(root.to_path_buf());
        paths.home_dir = Some(root.to_path_buf());
        paths.cache_dir = Some(root.join("cache"));

        System::new(
            Arc::new(Access {
                declared,
                granted: None,
            }),
            Some(root.join("data")),
            paths,
            Quotas::default(),
        )
    }

    #[test]
    fn capability_enforcement_and_symlink_escape_blocking() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let readonly_dir = tmp.path().join("readonly");
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&data_dir).expect("create data");
        std::fs::create_dir_all(&readonly_dir).expect("create readonly");
        std::fs::create_dir_all(&outside_dir).expect("create outside");

        let sample_a = data_dir.join("sample-a.bin");
        let sample_b = data_dir.join("sample-b.bin");
        let ro_file = readonly_dir.join("locked.bin");
        let outside_file = outside_dir.join("secret.bin");
        std::fs::write(&sample_a, b"HELLO-HEX-01").expect("write a");
        std::fs::write(&sample_b, b"HELLO-HEX-02").expect("write b");
        std::fs::write(&ro_file, b"READONLY").expect("write ro");
        std::fs::write(&outside_file, b"SECRET").expect("write outside");

        let sys_none = make_restricted_system(tmp.path(), vec![], vec![]);
        let sys_ro = make_restricted_system(tmp.path(), vec!["${dataDir}"], vec![]);
        let sys_rw =
            make_restricted_system(tmp.path(), vec!["${dataDir}", "${homeDir}/readonly"], vec!["${dataDir}"]);

        // No grants: open and diffFiles must fail
        assert!(Hex::open("${dataDir}/sample-a.bin".to_owned(), sys_none.clone()).is_err());
        assert!(
            Hex::diff_files(
                "${dataDir}/sample-a.bin".to_owned(),
                "${dataDir}/sample-b.bin".to_owned(),
                None,
                sys_none,
            )
            .is_err()
        );

        // Read-only grant: open & diffFiles succeed, save & saveAs must fail
        let mut ro_doc =
            Hex::open("${dataDir}/sample-a.bin".to_owned(), sys_ro.clone()).expect("open with fs.read");
        assert_eq!(ro_doc.len(), 12);
        ro_doc.overwrite(10, b"99".to_vec()).expect("in-memory edit");
        assert!(ro_doc.is_dirty());
        assert!(ro_doc.save(sys_ro.clone()).is_err(), "save requires fs.write");
        assert!(
            ro_doc
                .save_as("${dataDir}/out.bin".to_owned(), sys_ro.clone())
                .is_err(),
            "saveAs requires fs.write"
        );

        let file_diff = Hex::diff_files(
            "${dataDir}/sample-a.bin".to_owned(),
            "${dataDir}/sample-b.bin".to_owned(),
            None,
            sys_ro,
        )
        .expect("diffFiles with fs.read");
        assert_eq!(file_diff.changed_bytes, 1);

        // Read-write grant: save succeeds in ${dataDir} and fails in readonly dir
        ro_doc.save(sys_rw.clone()).expect("save with fs.write");
        assert!(!ro_doc.is_dirty());
        assert_eq!(std::fs::read(&sample_a).expect("read saved"), b"HELLO-HEX-99");
        assert!(
            ro_doc
                .save_as("${homeDir}/readonly/blocked.bin".to_owned(), sys_rw.clone())
                .is_err(),
            "saveAs inside read-only grant must fail"
        );

        // Diff open document instances via Hex.diffDocuments
        let left_inst = Instance::new(NshHexDocument::from_bytes(b"ABCD".to_vec()));
        let right_inst = Instance::new(NshHexDocument::from_bytes(b"ABEF".to_vec()));
        let inst_diff = Hex::diff_documents(left_inst, right_inst, None).expect("diffDocuments");
        assert_eq!(inst_diff.changed_bytes, 2);

        // Path traversal escapes must be denied
        assert!(authorize_hex_path(&sys_rw, "${dataDir}/../outside/secret.bin", false).is_err());
        assert!(authorize_hex_path(&sys_rw, "../outside/secret.bin", false).is_err());
        assert!(authorize_hex_path(&sys_rw, &outside_file.display().to_string(), false).is_err());

        // Symlink escapes (direct file and parent directory) must be denied
        #[cfg(unix)]
        {
            let file_link = data_dir.join("link-secret.bin");
            let dir_link = data_dir.join("link-outside");
            std::os::unix::fs::symlink(&outside_file, &file_link).expect("symlink file");
            std::os::unix::fs::symlink(&outside_dir, &dir_link).expect("symlink dir");

            assert!(
                authorize_hex_path(&sys_rw, "${dataDir}/link-secret.bin", false).is_err(),
                "file symlink escaping root must be denied for read"
            );
            assert!(
                authorize_hex_path(&sys_rw, "${dataDir}/link-secret.bin", true).is_err(),
                "file symlink escaping root must be denied for write"
            );
            assert!(
                authorize_hex_path(&sys_rw, "${dataDir}/link-outside/new.bin", true).is_err(),
                "parent dir symlink escaping root must be denied for saveAs"
            );

            // Non-UTF-8 file opened via ASCII symlink inside dataDir must save back to the exact
            // original non-UTF-8 target rather than writing a lossy U+FFFD sibling.
            // macOS APFS rejects non-UTF-8 filenames at the VFS layer with EILSEQ.
            #[cfg(not(target_os = "macos"))]
            {
                use std::ffi::OsStr;
                use std::os::unix::ffi::OsStrExt;
                let raw_name = OsStr::from_bytes(b"raw-\xff-file.bin");
                let raw_path = data_dir.join(raw_name);
                let lossy_path = data_dir.join("raw-\u{FFFD}-file.bin");
                std::fs::write(&raw_path, b"ORIG").expect("write non-utf8 file");
                std::fs::write(&lossy_path, b"DO-NOT-TOUCH").expect("write lossy sibling");
                let raw_link = data_dir.join("raw-link.bin");
                std::os::unix::fs::symlink(&raw_path, &raw_link).expect("symlink non-utf8 file");

                let mut non_utf8_doc =
                    Hex::open("${dataDir}/raw-link.bin".to_owned(), sys_rw.clone()).expect("open via link");
                non_utf8_doc.overwrite(0, b"EDIT".to_vec()).expect("overwrite");
                non_utf8_doc.save(sys_rw.clone()).expect("save non-utf8 target");
                assert_eq!(std::fs::read(&raw_path).expect("read non-utf8"), b"EDIT");
                assert_eq!(std::fs::read(&lossy_path).expect("read lossy sibling"), b"DO-NOT-TOUCH");
            }
        }

        // Saving directly onto the granted root directory must be denied without creating a
        // sibling temp file in the parent directory outside the sandbox.
        assert!(
            ro_doc.save_as("${dataDir}".to_owned(), sys_rw).is_err(),
            "saveAs targeting granted root directory must be denied"
        );
        let root_entries: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read tmp root")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !root_entries.iter().any(|name| name.contains(".hex-editor.")),
            "temp file leaked outside sandbox root: {root_entries:?}"
        );
    }

    #[test]
    fn typescript_declarations_export_hex_and_hex_document_api() {
        let ui_set = nsh_hex::registry();
        let dts = declarations(&ui_set, &[]);
        for symbol in [
            "Hex",
            "HexDocument",
            "engineInfo",
            "fromBytes",
            "fromHex",
            "formatRows",
            "overwriteHex",
            "insertHex",
            "searchBytes",
            "searchHexPattern",
            "searchText",
            "diffDocuments",
            "diffBytes",
            "diffFiles",
            "diffWith",
            "inspectAt",
            "decodeSchema",
            "decodeSchemaJson",
            "pngHeaderSchema",
            "elf64HeaderSchema",
            "zipLocalFileHeaderSchema",
            "checksums",
            "entropyProfile",
            "StructSchema",
            "DecodedField",
            "TypeInspection",
            "BinaryDiffResult",
            "EntropyProfile",
        ] {
            assert!(dts.contains(symbol), "generated declarations must export `{symbol}`:\n{dts}");
        }
    }
}
