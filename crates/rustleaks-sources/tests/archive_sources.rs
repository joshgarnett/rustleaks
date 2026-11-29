//! Archive source tests with the committed archive fixtures.
#![cfg(feature = "archives")]
#![forbid(unsafe_code)]

#[path = "../fuzz/support/archive_frame.rs"]
#[allow(dead_code, reason = "shared fuzz support; this binary uses part of it")]
mod archive_frame;
#[path = "../fuzz/support/archive_seeds.rs"]
#[allow(dead_code, reason = "shared fuzz support; this binary uses part of it")]
mod archive_seeds;

use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use archive_seeds::synthetic_tar as tar;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::Fragment;
use rustleaks_sources::{
    ArchiveLimits, ArchiveOptions, ArchiveSource, Cancellation, CancellationToken,
    DirectoryOptions, DirectorySource, FileOptions, LogicalPath, Source, SourceControl,
    SourceError, SourceEvent, SourceIssueKind, SourceStage,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/upstream/testdata/archives")
        .join(name)
}

fn collect(source: &mut dyn Source) -> Result<(Vec<Fragment>, Vec<SourceIssueKind>), SourceError> {
    let mut fragments = Vec::new();
    let mut issues = Vec::new();
    source.visit(&CancellationToken::new(), &mut |event| {
        match event {
            SourceEvent::Fragment { fragment, issue } => {
                fragments.push(*fragment);
                if let Some(issue) = issue {
                    issues.push(issue.kind());
                }
            }
            SourceEvent::Issue(issue) => issues.push(issue.kind()),
            _ => unreachable!("future source event"),
        }
        Ok(SourceControl::Continue)
    })?;
    Ok((fragments, issues))
}

fn collect_issues(
    source: &mut dyn Source,
) -> Result<Vec<(SourceStage, SourceIssueKind)>, SourceError> {
    let mut issues = Vec::new();
    source.visit(&CancellationToken::new(), &mut |event| {
        match event {
            SourceEvent::Fragment {
                issue: Some(issue), ..
            }
            | SourceEvent::Issue(issue) => {
                issues.push((issue.stage(), issue.kind()));
            }
            SourceEvent::Fragment { issue: None, .. } => {}
            _ => unreachable!("future source event"),
        }
        Ok(SourceControl::Continue)
    })?;
    Ok(issues)
}

fn source_for_fixture(name: &str, logical: &str, depth: usize) -> ArchiveSource {
    let bytes = fs::read(fixture(name)).expect("read committed archive fixture");
    let limits = ArchiveLimits::new(depth, 10_000, 64 << 20, 256 << 20, 64 << 20)
        .expect("valid archive limits");
    ArchiveSource::with_options(
        Cursor::new(bytes),
        logical,
        FileOptions::default(),
        ArchiveOptions::new(limits),
    )
}

#[test]
fn committed_container_matrix_preserves_backend_paths() {
    for name in [
        "files.tar",
        "files.tar.xz",
        "files.tar.zst",
        "files.zip",
        "files.7z",
    ] {
        let logical = format!("archives/{name}");
        let mut source = source_for_fixture(name, &logical, 8);
        let (fragments, issues) = collect(&mut source).expect("archive scan succeeds");
        assert!(issues.is_empty(), "{name}: {issues:?}");
        assert_eq!(fragments.len(), 4, "{name}");
        assert!(fragments.iter().all(|fragment| {
            fragment
                .file_path()
                .as_bytes()
                .starts_with(format!("{logical}!").as_bytes())
        }));
    }
}

#[test]
fn single_stream_matrix_retains_outer_name() {
    for name in ["files/main.go.gz", "files/main.go.xz", "files/main.go.zst"] {
        let logical = format!("archives/{name}");
        let mut source = source_for_fixture(name, &logical, 8);
        let (fragments, issues) = collect(&mut source).expect("stream scan succeeds");
        assert!(issues.is_empty(), "{name}: {issues:?}");
        assert_eq!(fragments.len(), 1, "{name}");
        assert_eq!(fragments[0].file_path().as_bytes(), logical.as_bytes());
        assert!(
            fragments[0]
                .content()
                .as_bytes()
                .starts_with(b"package main")
        );
    }

    let zlib = miniz_oxide::deflate::compress_to_vec_zlib(b"zlib payload", 6);
    let mut source = ArchiveSource::new(Cursor::new(zlib), "archives/payload.zz");
    let (fragments, issues) = collect(&mut source).expect("zlib scan succeeds");
    assert!(issues.is_empty());
    assert_eq!(fragments.len(), 1);
    assert_eq!(fragments[0].content().as_bytes(), b"zlib payload");
    assert_eq!(fragments[0].file_path().as_bytes(), b"archives/payload.zz");
}

#[test]
fn concatenated_gzip_members_are_decoded_in_order() {
    let member = fs::read(fixture("files/main.go.gz")).expect("gzip fixture");
    let mut single = ArchiveSource::new(Cursor::new(member.clone()), "single.go.gz");
    let (single_fragments, single_issues) = collect(&mut single).expect("single gzip member");
    assert!(single_issues.is_empty());

    let mut concatenated = member.clone();
    concatenated.extend_from_slice(&member);
    let mut source = ArchiveSource::new(Cursor::new(concatenated), "combined.go.gz");
    let (fragments, issues) = collect(&mut source).expect("concatenated gzip members");
    assert!(issues.is_empty());
    assert_eq!(fragments.len(), 1);
    let mut expected = single_fragments[0].content().as_bytes().to_vec();
    expected.extend_from_slice(single_fragments[0].content().as_bytes());
    assert_eq!(fragments[0].content().as_bytes(), expected);
}

/// `first stream\n` and `second stream\n`, each compressed on its own with
/// Python's `bz2.compress(data, 9)`.
const BZIP2_FIRST: &[u8] = &[
    0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x2a, 0x04, 0x5d, 0x38, 0x00, 0x00,
    0x02, 0x51, 0x80, 0x00, 0x10, 0x40, 0x00, 0x23, 0x22, 0x1c, 0x00, 0x20, 0x00, 0x31, 0x00, 0x30,
    0x20, 0x1a, 0x62, 0x73, 0x0b, 0x49, 0x08, 0x27, 0x1e, 0x2e, 0xe4, 0x8a, 0x70, 0xa1, 0x20, 0x54,
    0x08, 0xba, 0x70,
];
const BZIP2_SECOND: &[u8] = &[
    0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x84, 0x52, 0x90, 0x94, 0x00, 0x00,
    0x05, 0xd1, 0x80, 0x00, 0x10, 0x40, 0x00, 0x2e, 0x03, 0x9c, 0x00, 0x20, 0x00, 0x22, 0x00, 0xd0,
    0xd0, 0x40, 0xd0, 0x34, 0x05, 0x04, 0xbd, 0x38, 0x4f, 0x1e, 0x1e, 0x2e, 0xe4, 0x8a, 0x70, 0xa1,
    0x21, 0x08, 0xa5, 0x21, 0x28,
];

#[test]
fn concatenated_bzip2_streams_are_decoded_in_order() {
    let mut concatenated = BZIP2_FIRST.to_vec();
    concatenated.extend_from_slice(BZIP2_SECOND);
    let mut source = ArchiveSource::new(Cursor::new(concatenated), "combined.txt.bz2");
    let (fragments, issues) = collect(&mut source).expect("concatenated bzip2 streams");
    assert!(issues.is_empty());
    assert_eq!(fragments.len(), 1);
    assert_eq!(
        fragments[0].content().as_bytes(),
        b"first stream\nsecond stream\n"
    );
}

#[test]
fn identification_is_name_only_case_insensitive_and_substring_based() {
    let zip = fs::read(fixture("files.zip")).expect("zip fixture");
    for logical in ["archives/FILES.ZIP", "archives/files.zip.backup"] {
        let mut source = ArchiveSource::new(Cursor::new(zip.clone()), logical);
        let (fragments, issues) = collect(&mut source).expect("recognized zip");
        assert_eq!(fragments.len(), 4);
        assert!(issues.is_empty());
    }

    let mut magic_only = ArchiveSource::new(Cursor::new(zip), "archives/blob");
    let (fragments, issues) = collect(&mut magic_only).expect("ordinary file fallback");
    assert!(fragments.is_empty());
    assert!(issues.is_empty());
}

#[test]
fn compressed_tar_consumes_one_depth_and_recurses_synchronously() {
    let config = Arc::new(
        ConfigLoader::new()
            .load_toml(
                r#"
        [[rules]]
        id = "unused"
        regex = '''never'''
        [[allowlists]]
        paths = ['''\.env\.prod$''']
        "#,
            )
            .expect("valid config"),
    );
    for (depth, expected) in [(0, 0), (1, 3), (2, 26), (8, 26)] {
        let bytes = fs::read(fixture("nested.tar.gz")).expect("nested fixture");
        let limits =
            ArchiveLimits::new(depth, 10_000, 64 << 20, 256 << 20, 64 << 20).expect("limits");
        let mut source = ArchiveSource::with_options(
            Cursor::new(bytes),
            "archives/nested.tar.gz",
            FileOptions::default(),
            ArchiveOptions::new(limits).path_config(Arc::clone(&config)),
        );
        let (fragments, issues) = collect(&mut source).expect("nested scan succeeds");
        assert!(issues.is_empty(), "depth {depth}: {issues:?}");
        assert_eq!(fragments.len(), expected, "depth {depth}");
    }
}

#[test]
fn identified_nested_archive_over_depth_emits_a_recoverable_limit_issue() {
    let nested = tar(&[("secret.txt", b"nested")]);
    let outer = tar(&[("plain.txt", b"plain"), ("nested.tar", &nested)]);
    let options =
        ArchiveOptions::new(ArchiveLimits::new(1, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits"))
            .emit_limit_issues(true);
    let mut source = ArchiveSource::with_options(
        Cursor::new(outer),
        "outer.tar",
        FileOptions::default(),
        options,
    );

    assert_eq!(
        collect_issues(&mut source).expect("depth limit is recoverable"),
        [(SourceStage::Limit, SourceIssueKind::Limit)]
    );
}

#[test]
fn first_level_allowlist_is_not_propagated_to_nested_members() {
    let nested = tar(&[("skip/deep.txt", b"deep")]);
    let outer = tar(&[("skip/first.txt", b"first"), ("nested.tar", &nested)]);
    let config = ConfigLoader::new()
        .load_toml(
            r#"
        [[rules]]
        id = "unused"
        regex = '''never'''
        [[allowlists]]
        paths = ['''(?:^|/)skip(?:/|$)''']
        "#,
        )
        .expect("valid config");
    let options =
        ArchiveOptions::new(ArchiveLimits::new(2, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits"))
            .path_config(Arc::new(config));
    let mut source = ArchiveSource::with_options(
        Cursor::new(outer),
        "outer.tar",
        FileOptions::default(),
        options,
    );
    let (fragments, issues) = collect(&mut source).expect("nested allowlist scan");
    assert!(issues.is_empty());
    assert_eq!(fragments.len(), 1);
    assert_eq!(
        fragments[0].file_path().as_bytes(),
        b"outer.tar!nested.tar!skip/deep.txt"
    );
}

#[test]
fn corrupt_and_limit_failures_are_structured() {
    // The header ends after its USTAR magic.
    let short = tar(&[("value.txt", b"value")])[..300].to_vec();
    let mut corrupt = ArchiveSource::new(Cursor::new(short), "broken.tar");
    let (fragments, issues) = collect(&mut corrupt).expect("corrupt is recoverable");
    assert!(fragments.is_empty());
    assert_eq!(issues, [SourceIssueKind::CorruptArchive]);

    let rar = b"Rar!\x1a\x07\x00payload".to_vec();
    let mut malformed_rar = ArchiveSource::new(Cursor::new(rar), "data.rar");
    let (_, issues) = collect(&mut malformed_rar).expect("malformed RAR is recoverable");
    assert_eq!(issues, [SourceIssueKind::CorruptArchive]);

    let lzip = b"LZIPpayload".to_vec();
    let mut malformed_lzip = ArchiveSource::new(Cursor::new(lzip), "data.lz");
    assert_eq!(
        collect_issues(&mut malformed_lzip).expect("malformed LZIP is recoverable"),
        [(SourceStage::Decode, SourceIssueKind::Decode)]
    );

    let bytes = fs::read(fixture("files.zip")).expect("zip fixture");
    let options =
        ArchiveOptions::new(ArchiveLimits::new(8, 100, 8, 1 << 20, 1 << 20).expect("limits"));
    let mut limited = ArchiveSource::with_options(
        Cursor::new(bytes),
        "files.zip",
        FileOptions::default(),
        options,
    );
    let (_, issues) = collect(&mut limited).expect("limit is recoverable");
    assert!(issues.contains(&SourceIssueKind::Limit));

    let bytes = fs::read(fixture("files.zip")).expect("zip fixture");
    let options =
        ArchiveOptions::new(ArchiveLimits::new(8, 100, 1 << 20, 1 << 20, 8).expect("limits"));
    let mut spool_limited = ArchiveSource::with_options(
        Cursor::new(bytes),
        "files.zip",
        FileOptions::default(),
        options,
    );
    let (_, issues) = collect(&mut spool_limited).expect("spool limit is recoverable");
    assert_eq!(issues, [SourceIssueKind::Limit]);

    let bytes = fs::read(fixture("files.tar")).expect("tar fixture");
    let options =
        ArchiveOptions::new(ArchiveLimits::new(8, 1, 1 << 20, 4 << 20, 4 << 20).expect("limits"));
    let mut entry_limited = ArchiveSource::with_options(
        Cursor::new(bytes),
        "files.tar",
        FileOptions::default(),
        options,
    );
    let (_, issues) = collect(&mut entry_limited).expect("entry limit is recoverable");
    assert!(issues.contains(&SourceIssueKind::Limit));

    let bytes = tar(&[("first", b"1234"), ("second", b"5678")]);
    let options = ArchiveOptions::new(ArchiveLimits::new(8, 10, 8, 6, 1 << 20).expect("limits"));
    let mut total_limited = ArchiveSource::with_options(
        Cursor::new(bytes),
        "values.tar",
        FileOptions::default(),
        options,
    );
    let (_, issues) = collect(&mut total_limited).expect("cumulative limit is recoverable");
    assert!(issues.contains(&SourceIssueKind::Limit));
}

/// Names that give each archive and stream format, with the format.
const FORMAT_NAMES: [&str; 16] = [
    "x.target.yml",    // TAR
    "x.zip.txt",       // ZIP
    "x.7z.txt",        // 7z
    "notes.rare.txt",  // RAR
    "x.branch.yml",    // Brotli
    "x.bz2.txt",       // bzip2
    "x.gz.txt",        // gzip
    "x.lz",            // LZIP
    "x.lz4.txt",       // LZ4
    "x.mz",            // MinLZ
    "font.size.json",  // Snappy
    "x.xz.txt",        // XZ
    "x.zst.txt",       // Zstandard
    "x.zz.txt",        // zlib
    "x.target.gz.txt", // gzip TAR
    "x.tgz",           // gzip TAR, by its last suffix
];

/// The content and path of each fragment.
fn contents(fragments: &[Fragment]) -> Vec<(Vec<u8>, Vec<u8>)> {
    fragments
        .iter()
        .map(|fragment| {
            (
                fragment.content().as_bytes().to_vec(),
                fragment.file_path().as_bytes().to_vec(),
            )
        })
        .collect()
}

#[test]
fn text_named_like_an_archive_is_scanned_as_a_plain_file() {
    let limits = ArchiveLimits::new(1, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits");
    let options = ArchiveOptions::new(limits).emit_limit_issues(true);
    for name in FORMAT_NAMES {
        let line = format!("plain text, not an archive, in {name}\n");
        // A short file, and one longer than the first bytes read to check
        // its format.
        for text in [line.clone(), line.repeat(40)] {
            let text = text.into_bytes();
            // Below the depth limit, where an archive is read.
            let mut source = ArchiveSource::with_options(
                Cursor::new(text.clone()),
                name,
                FileOptions::default(),
                options.clone(),
            );
            let (fragments, issues) = collect(&mut source).expect(name);
            assert!(issues.is_empty(), "{name}: {issues:?}");
            assert_eq!(
                contents(&fragments),
                [(text.clone(), name.as_bytes().to_vec())],
                "{name}"
            );

            // At the depth limit, where an archive is skipped.
            let outer = tar(&[(name, &text)]);
            let mut source = ArchiveSource::with_options(
                Cursor::new(outer),
                "outer.tar",
                FileOptions::default(),
                options.clone(),
            );
            let (fragments, issues) = collect(&mut source).expect(name);
            assert!(issues.is_empty(), "{name} at the limit: {issues:?}");
            let path = format!("outer.tar!{name}").into_bytes();
            assert_eq!(contents(&fragments), [(text, path)], "{name} at the limit");
        }
    }
}

#[test]
fn compressed_text_named_like_a_tar_is_scanned_as_one_stream() {
    let text = b"plain text, not a TAR\n".to_vec();
    let mut source = ArchiveSource::new(
        Cursor::new(archive_seeds::gzip_stored(&text)),
        "x.target.gz",
    );
    let (fragments, issues) = collect(&mut source).expect("gzip stream");
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(contents(&fragments), [(text, b"x.target.gz".to_vec())]);
}

#[test]
fn an_archive_that_starts_like_its_format_reports_later_damage() {
    let mut bad_checksum = tar(&[("value.txt", b"value")]);
    bad_checksum[148] ^= 1;
    let mut seven = b"7z\xbc\xaf'\x1c\x00\x04".to_vec();
    seven.resize(32, 0);
    let damaged: [(&str, Vec<u8>); 10] = [
        ("x.tar", bad_checksum),
        ("x.zip", b"PK\x03\x04 damaged".to_vec()),
        ("x.7z", seven),
        ("x.rar", b"Rar!\x1a\x07\x01\x00 damaged".to_vec()),
        ("x.gz", b"\x1f\x8b damaged".to_vec()),
        ("x.xz", b"\xfd7zXZ\x00 damaged".to_vec()),
        ("x.zst", b"\x28\xb5\x2f\xfd damaged".to_vec()),
        ("x.lz4", b"\x04\x22\x4d\x18 damaged".to_vec()),
        ("x.sz", b"\xff\x06\x00\x00sNaPpY damaged".to_vec()),
        // A Brotli block of five stored bytes, and no last block.
        ("x.br", b"\x40\x00\x10hello".to_vec()),
    ];
    for (name, bytes) in damaged {
        let mut source = ArchiveSource::new(Cursor::new(bytes), name);
        let (fragments, issues) = collect(&mut source).expect(name);
        // The bytes decoded before the damage are scanned.
        let decoded: &[u8] = if name == "x.br" { b"hello" } else { b"" };
        assert_eq!(
            fragments
                .iter()
                .flat_map(|fragment| fragment.content().as_bytes().to_vec())
                .collect::<Vec<_>>(),
            decoded,
            "{name}"
        );
        assert_eq!(issues.len(), 1, "{name}: {issues:?}");
    }
}

/// The recorded RAR3 fixture, whose one member is a PPMd block, with the
/// model size byte of that block set to `model_byte` (the size in MiB minus
/// one). The member holds a short text, so the model size does not change the
/// decoded bytes.
fn rar3_ppmd_fixture(model_byte: u8) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/archives/rar-test-files-16b785c/testfile.rar3.rar");
    let mut bytes = fs::read(path).expect("read RAR3 fixture");
    let header_size =
        |offset: usize| usize::from(u16::from_le_bytes([bytes[offset + 5], bytes[offset + 6]]));
    let file_header = 7 + header_size(7);
    assert_eq!(bytes[file_header + 2], 0x74, "file header");
    let packed = file_header + header_size(file_header);
    assert_eq!(bytes[packed] & 0xa0, 0xa0, "PPMd block that builds a model");
    assert_eq!(bytes[packed + 1], 24, "the fixture sets a 25 MiB model");
    bytes[packed + 1] = model_byte;
    bytes
}

#[test]
fn rar3_ppmd_model_over_the_limit_is_skipped_with_a_limit_warning() {
    let scan = |bytes: Vec<u8>| {
        let mut source = ArchiveSource::new(Cursor::new(bytes), "model.rar");
        let mut fragments = Vec::new();
        let mut issues = Vec::new();
        source
            .visit(&CancellationToken::new(), &mut |event| {
                match event {
                    SourceEvent::Fragment { fragment, issue } => {
                        fragments.push(fragment.content().as_bytes().to_vec());
                        issues.extend(issue.map(|issue| (issue.stage(), issue.kind())));
                    }
                    SourceEvent::Issue(issue) => issues.push((issue.stage(), issue.kind())),
                    _ => unreachable!("future source event"),
                }
                Ok(SourceControl::Continue)
            })
            .expect("RAR limits are recoverable");
        (fragments, issues)
    };

    // 25 MiB as recorded, and 64 MiB, the largest model that is read.
    for model_byte in [24, 63] {
        let (fragments, issues) = scan(rar3_ppmd_fixture(model_byte));
        assert_eq!(
            fragments,
            [b"Testing 123\n".to_vec()],
            "model byte {model_byte}"
        );
        assert!(issues.is_empty(), "model byte {model_byte}: {issues:?}");
    }
    // 65 MiB, and 256 MiB, the largest model the format can set.
    for model_byte in [64, 255] {
        let (fragments, issues) = scan(rar3_ppmd_fixture(model_byte));
        assert!(fragments.is_empty(), "model byte {model_byte}");
        assert_eq!(
            issues,
            [(SourceStage::Limit, SourceIssueKind::Limit)],
            "model byte {model_byte}"
        );
    }
}

#[test]
fn seven_zip_declared_header_range_is_rejected_before_backend_parsing() {
    let mut bytes = vec![0_u8; 32];
    bytes[..6].copy_from_slice(b"7z\xbc\xaf'\x1c");
    bytes[6] = 0;
    bytes[7] = 4;
    bytes[8..12].copy_from_slice(&1_u32.to_le_bytes());
    bytes[20..28].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut source = ArchiveSource::new(Cursor::new(bytes), "hostile.7z");
    let (fragments, issues) = collect(&mut source).expect("7z preflight is recoverable");
    assert!(fragments.is_empty());
    assert_eq!(issues, [SourceIssueKind::Limit]);
}

#[test]
fn cancellation_stops_before_archive_work() {
    let bytes = fs::read(fixture("nested.tar.gz")).expect("nested fixture");
    let mut source = ArchiveSource::new(Cursor::new(bytes), "nested.tar.gz");
    let token = CancellationToken::new();
    token.cancel();
    let error = source
        .visit(&token, &mut |_| Ok(SourceControl::Continue))
        .expect_err("cancelled");
    assert_eq!(error, SourceError::Cancelled);
}

#[test]
fn cancellation_is_observed_while_building_the_seekable_spool() {
    struct CancellingReader {
        bytes: Cursor<Vec<u8>>,
        token: CancellationToken,
        cancelled: bool,
    }
    impl Read for CancellingReader {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let requested = output.len().min(1);
            let count = self.bytes.read(&mut output[..requested])?;
            if count != 0 && !self.cancelled {
                self.cancelled = true;
                self.token.cancel();
            }
            Ok(count)
        }
    }

    let token = CancellationToken::new();
    let reader = CancellingReader {
        bytes: Cursor::new(fs::read(fixture("files.zip")).expect("zip fixture")),
        token: token.clone(),
        cancelled: false,
    };
    let mut source = ArchiveSource::new(reader, "files.zip");
    let error = source
        .visit(&token, &mut |_| Ok(SourceControl::Continue))
        .expect_err("cancelled");
    assert_eq!(error, SourceError::Cancelled);
}

#[test]
fn cancellation_is_observed_during_deflate_decoding() {
    struct CountdownCancellation {
        checks: AtomicUsize,
    }
    // Cancelled from the seventh check on, like a token cancelled while the
    // stream is decoded and scanned.
    impl Cancellation for CountdownCancellation {
        fn is_cancelled(&self) -> bool {
            self.checks
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                    left.checked_sub(1)
                })
                .is_err()
        }
    }

    let payload = vec![b'x'; 256 * 1024];
    let encoded = miniz_oxide::deflate::compress_to_vec_zlib(&payload, 6);
    let mut source = ArchiveSource::new(Cursor::new(encoded), "payload.zz");
    let cancellation = CountdownCancellation {
        checks: AtomicUsize::new(6),
    };
    let error = source
        .visit(&cancellation, &mut |_| Ok(SourceControl::Continue))
        .expect_err("cancelled during incremental DEFLATE decoding");
    assert_eq!(error, SourceError::Cancelled);
}

#[test]
fn directory_source_can_opt_into_archive_decoration() {
    let unique = format!("rustleaks-archive-test-{}", std::process::id());
    let root = std::env::temp_dir().join(unique);
    fs::create_dir(&root).expect("create temporary directory");
    fs::copy(fixture("files.zip"), root.join("files.zip")).expect("copy fixture");
    let options = DirectoryOptions::default().archives(ArchiveOptions::default());
    let mut source = DirectorySource::with_options(&root, options);
    let result = collect(&mut source);
    let _ = fs::remove_dir_all(&root);
    let (fragments, issues) = result.expect("directory archive scan");
    assert_eq!(fragments.len(), 4);
    assert!(issues.is_empty());
}

#[test]
fn directory_archive_paths_preserve_identity_and_remapped_roots() {
    let unique = format!("rustleaks-archive-path-test-{}", std::process::id());
    let root = std::env::temp_dir().join(unique);
    fs::create_dir(&root).expect("create temporary directory");
    fs::write(
        root.join("files.tar"),
        tar(&[("nested/item", b"value\n\n")]),
    )
    .expect("write synthetic archive");
    let physical_root = LogicalPath::from_native(&root);
    let root_bytes = physical_root.normalized().as_bytes();
    #[cfg(windows)]
    // The completed outer path uses slashes, but the current TAR member keeps
    // native separators. The outer slashes do not match the physical root's
    // backslashes, so logical-root translation retains the physical spelling.
    let expected_windows_path = [root_bytes, br"/files.tar!nested\item"].concat();
    for (logical_root, expected_path) in [
        (
            root.clone(),
            [root_bytes, b"/files.tar!nested/item"].concat(),
        ),
        (
            root.join("."),
            [root_bytes, b"/./files.tar!nested/item"].concat(),
        ),
        (
            PathBuf::from("repo"),
            b"repo/files.tar!nested/item".to_vec(),
        ),
        (PathBuf::from("."), b"files.tar!nested/item".to_vec()),
    ] {
        let options = DirectoryOptions::default()
            .archives(ArchiveOptions::default())
            .logical_root(&logical_root);
        let mut source = DirectorySource::with_options(&root, options);
        let (fragments, issues) = collect(&mut source).expect("directory archive scan");
        assert_eq!(fragments.len(), 1);
        assert!(issues.is_empty());
        assert_eq!(
            fragments[0].file_path().as_bytes(),
            expected_path,
            "logical root: {logical_root:?}"
        );
        assert_eq!(fragments[0].content().as_bytes(), b"value\n\n");
        assert_eq!(fragments[0].start_line(), 1);
        assert!(fragments[0].symlink_file().is_empty());
        #[cfg(windows)]
        {
            assert_eq!(
                fragments[0].windows_file_path().as_bytes(),
                expected_windows_path,
                "logical root: {logical_root:?}"
            );
        }
        #[cfg(not(windows))]
        assert!(fragments[0].windows_file_path().is_empty());
    }
    fs::remove_dir_all(root).expect("remove temporary directory");
}
