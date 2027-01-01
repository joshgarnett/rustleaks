//! Archive source tests with the committed archive fixtures.
#![cfg(feature = "archives")]
#![forbid(unsafe_code)]

#[path = "../fuzz/support/archive_frame.rs"]
#[allow(dead_code, reason = "shared fuzz support; this binary uses part of it")]
mod archive_frame;
#[path = "../fuzz/support/archive_seeds.rs"]
#[allow(dead_code, reason = "shared fuzz support; this binary uses part of it")]
mod archive_seeds;
mod support;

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
    SourceError, SourceEvent, SourceIssueDisposition, SourceIssueKind, SourceStage,
};
use support::TempTree;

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

/// A Brotli stream of one stored meta-block that holds `payload` (1 to
/// 65,536 bytes), then an empty last meta-block.
fn brotli_stored(payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len() - 1).expect("small payload");
    assert!(
        length < 1 << 16,
        "a stored meta-block holds up to 65,536 bytes"
    );
    // A 16-bit window, not last, four length nibbles, then uncompressed.
    let header = (length << 4) | (1 << 20);
    [&header.to_le_bytes()[..3], payload, b"\x03"].concat()
}

#[test]
fn bytes_after_a_zlib_or_brotli_stream_give_a_warning_after_the_scan() {
    // A Brotli stream that ends in its first 512 bytes, with other bytes
    // after it, is read as text, so this one is longer.
    let long = [vec![b'.'; 600], b"brotli payload\n".to_vec()].concat();
    let cases = [
        (
            "payload.zz",
            miniz_oxide::deflate::compress_to_vec_zlib(b"zlib payload\n", 6),
            b"zlib payload\n".to_vec(),
            "zlib",
        ),
        (
            "empty.zz",
            miniz_oxide::deflate::compress_to_vec_zlib(b"", 6),
            Vec::new(),
            "zlib",
        ),
        ("payload.br", brotli_stored(&long), long, "brotli"),
    ];
    for (name, stream, payload, format) in cases {
        let mut source = ArchiveSource::new(
            Cursor::new([stream.as_slice(), b"other bytes\n"].concat()),
            name,
        );
        let mut content = Vec::new();
        let mut issues = Vec::new();
        source
            .visit(&CancellationToken::new(), &mut |event| {
                match event {
                    SourceEvent::Fragment { fragment, issue } => {
                        assert_eq!(fragment.file_path().as_bytes(), name.as_bytes());
                        assert!(issues.is_empty(), "{name}: a fragment after the warning");
                        assert!(issue.is_none(), "{name}");
                        // The bytes that the next fragment repeats count once.
                        let fresh = fragment.content().as_bytes();
                        content
                            .extend_from_slice(&fresh[..fresh.len() - fragment.continued_bytes()]);
                    }
                    SourceEvent::Issue(issue) => {
                        issues.push((issue.kind(), issue.message().to_owned()));
                    }
                    _ => unreachable!("future source event"),
                }
                Ok(SourceControl::Continue)
            })
            .expect("a decode failure is recoverable");
        // The decoded bytes are scanned; the bytes after the stream are not.
        assert_eq!(content, payload, "{name}");
        assert_eq!(issues.len(), 1, "{name}: {issues:?}");
        assert_eq!(issues[0].0, SourceIssueKind::Decode, "{name}");
        let message = format!("{format} stream is followed by other data");
        assert!(issues[0].1.ends_with(&message), "{name}: {issues:?}");

        // Without other bytes, there is no warning.
        let mut source = ArchiveSource::new(Cursor::new(stream), name);
        let (fragments, issues) = collect(&mut source).expect(name);
        assert!(issues.is_empty(), "{name}: {issues:?}");
        assert_eq!(
            fragments
                .iter()
                .flat_map(|fragment| fragment.content().as_bytes().to_vec())
                .collect::<Vec<_>>(),
            payload,
            "{name}"
        );
    }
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
fn zip_prefixes_end_before_the_earliest_local_header_including_directories() {
    let prefix = b"text before the ZIP\nsecond line\n";
    let body = b"member text\n";
    let tree = TempTree::new("zip-prefix");
    for (zip64, absolute_offsets) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut bytes = archive_seeds::prefixed_zip(
            &[(b"empty/", b"", false), (b"leaf.txt", body, false)],
            prefix,
            zip64,
            absolute_offsets,
        );
        // Put the file first in the directory, while its local header
        // remains after the directory entry's local header.
        let directory = prefix.len() + 30 + 6 + 30 + 8 + body.len();
        bytes[directory..directory + 46 + 6 + 46 + 8].rotate_left(46 + 6);
        tree.write("prefixed.zip", &bytes);
        let mut reader = ArchiveSource::new(Cursor::new(bytes), "prefixed.zip");
        let mut file = DirectorySource::with_options(
            tree.path(),
            DirectoryOptions::default()
                .logical_root(".")
                .archives(ArchiveOptions::default()),
        );
        for source in [&mut reader as &mut dyn Source, &mut file] {
            let (fragments, issues) = collect(source).expect("prefixed ZIP scan");
            assert!(
                issues.is_empty(),
                "ZIP64={zip64}, absolute={absolute_offsets}"
            );
            assert_eq!(fragments.len(), 2);
            for (path, expected) in [
                (b"prefixed.zip".as_slice(), prefix.as_slice()),
                (b"prefixed.zip!leaf.txt".as_slice(), body.as_slice()),
            ] {
                let fragment = fragments
                    .iter()
                    .find(|fragment| fragment.file_path().as_bytes() == path)
                    .expect("prefix or member path");
                assert_eq!(fragment.content().as_bytes(), expected);
                assert_eq!(fragment.start_line(), 1);
            }
        }
    }
}

#[test]
fn empty_zip_prefixes_are_text_and_zero_prefixes_add_no_target() {
    for (zip64, prefix) in [
        (false, b"".as_slice()),
        (false, b"standalone prefix\n".as_slice()),
        (true, b"standalone prefix\n".as_slice()),
    ] {
        // Classic ZIP has no locator or entry from which to infer the
        // shift of an empty directory, so give its absolute offset.
        let bytes = archive_seeds::prefixed_zip(&[], prefix, zip64, !zip64);
        let (fragments, issues) =
            collect(&mut ArchiveSource::new(Cursor::new(bytes), "empty.zip")).unwrap();
        assert!(
            issues.is_empty(),
            "ZIP64={zip64}, prefix bytes={}: {issues:?}",
            prefix.len()
        );
        assert_eq!(fragments.len(), usize::from(!prefix.is_empty()));
        if !prefix.is_empty() {
            assert_eq!(fragments[0].content().as_bytes(), prefix);
            assert_eq!(fragments[0].file_path().as_bytes(), b"empty.zip");
        }
    }
    for zip64 in [false, true] {
        let bytes =
            archive_seeds::prefixed_zip(&[(b"leaf.txt", b"leaf", false)], b"", zip64, false);
        let (fragments, issues) =
            collect(&mut ArchiveSource::new(Cursor::new(bytes), "plain.zip")).unwrap();
        assert!(issues.is_empty());
        assert_eq!(fragments.len(), 1);
        assert_eq!(fragments[0].file_path().as_bytes(), b"plain.zip!leaf.txt");
        assert_eq!(fragments[0].content().as_bytes(), b"leaf");
    }
}

#[test]
fn binary_zip_prefix_is_skipped_without_hiding_text_members() {
    let mut prefix = [0; 512];
    prefix[..2].copy_from_slice(b"MZ");
    let bytes = archive_seeds::prefixed_zip(
        &[(b"leaf.txt", b"readable member", false)],
        &prefix,
        true,
        false,
    );
    let (fragments, issues) =
        collect(&mut ArchiveSource::new(Cursor::new(bytes), "binary.zip")).unwrap();
    assert!(issues.is_empty());
    assert_eq!(fragments.len(), 1);
    assert_eq!(fragments[0].file_path().as_bytes(), b"binary.zip!leaf.txt");
    assert_eq!(fragments[0].content().as_bytes(), b"readable member");
}

#[test]
fn zip_prefixes_are_original_bytes_outside_the_decoded_member_budgets() {
    let prefix = b"a prefix longer than the decoded member limits\n";
    let bytes = archive_seeds::prefixed_zip(&[(b"leaf.txt", b"leaf", false)], prefix, true, false);
    for (member_limit, total_limit, member_scanned) in [(4, 4, true), (3, 4, false), (4, 3, false)]
    {
        let mut source = ArchiveSource::with_options(
            Cursor::new(bytes.clone()),
            "limited.zip",
            FileOptions::default(),
            ArchiveOptions::new(ArchiveLimits::new(1, 1, member_limit, total_limit, 4096).unwrap()),
        );
        let (fragments, issues) = collect(&mut source).unwrap();
        assert_eq!(fragments[0].file_path().as_bytes(), b"limited.zip");
        assert_eq!(fragments[0].content().as_bytes(), prefix);
        assert_eq!(fragments.len(), 1 + usize::from(member_scanned));
        if member_scanned {
            assert!(issues.is_empty());
            assert_eq!(fragments[1].content().as_bytes(), b"leaf");
            assert_eq!(fragments[1].file_path().as_bytes(), b"limited.zip!leaf.txt");
        } else {
            assert_eq!(issues, [SourceIssueKind::Limit]);
        }
    }
}

#[test]
fn stopping_or_cancelling_on_a_zip_prefix_prevents_member_publication() {
    let bytes =
        archive_seeds::prefixed_zip(&[(b"leaf.txt", b"member", false)], b"prefix\n", true, false);
    for cancel in [false, true] {
        let token = CancellationToken::new();
        let mut events = 0;
        let result = ArchiveSource::new(Cursor::new(bytes.clone()), "stop.zip").visit(
            &token,
            &mut |event| {
                events += 1;
                let SourceEvent::Fragment {
                    fragment,
                    issue: None,
                } = event
                else {
                    panic!("expected only the prefix fragment");
                };
                assert_eq!(fragment.file_path().as_bytes(), b"stop.zip");
                assert_eq!(fragment.content().as_bytes(), b"prefix\n");
                if cancel {
                    token.cancel();
                    Ok(SourceControl::Continue)
                } else {
                    Ok(SourceControl::Stop)
                }
            },
        );
        assert_eq!(events, 1);
        assert_eq!(
            result,
            if cancel {
                Err(SourceError::Cancelled)
            } else {
                Ok(SourceControl::Stop)
            }
        );
    }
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

/// A first-level member is skipped unread only when the path alone hides
/// every finding in it. Under AND beside `regexes` the member is read.
#[test]
fn first_level_allowlist_follows_its_condition() {
    let outer = tar(&[("skip/first.txt", b"first"), ("keep.txt", b"keep")]);
    for (fields, expected) in [
        ("", &["outer.tar!keep.txt"][..]),
        ("condition = 'AND'", &["outer.tar!keep.txt"][..]),
        (
            "condition = 'AND'\nregexes = ['EXAMPLE']",
            &["outer.tar!skip/first.txt", "outer.tar!keep.txt"][..],
        ),
    ] {
        let config = ConfigLoader::new()
            .load_toml(&format!(
                "[[rules]]\nid = 'unused'\nregex = 'never'\n\
                 [[allowlists]]\npaths = ['(?:^|/)skip(?:/|$)']\n{fields}\n"
            ))
            .expect("valid config");
        let options = ArchiveOptions::new(
            ArchiveLimits::new(1, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits"),
        )
        .path_config(Arc::new(config));
        let mut source = ArchiveSource::with_options(
            Cursor::new(outer.clone()),
            "outer.tar",
            FileOptions::default(),
            options,
        );
        let (fragments, issues) = collect(&mut source).expect("allowlist scan");
        assert!(issues.is_empty(), "{fields:?}");
        let paths = fragments
            .iter()
            .map(|fragment| String::from_utf8(fragment.file_path().as_bytes().to_vec()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(paths, expected, "{fields:?}");
    }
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

/// Each archive and stream format, a name that gives it, and bytes that
/// start like the format and are damaged later.
fn formats() -> [(&'static str, &'static str, Vec<u8>); 16] {
    let mut bad_checksum = tar(&[("value.txt", b"value")]);
    bad_checksum[148] ^= 1;
    let mut seven = b"7z\xbc\xaf'\x1c\x00\x04".to_vec();
    seven.resize(32, 0);
    let gzip = b"\x1f\x8b damaged".to_vec();
    [
        ("TAR", "x.target.yml", bad_checksum),
        ("ZIP", "x.zip.txt", b"PK\x03\x04 damaged".to_vec()),
        ("7z", "x.7z.txt", seven),
        (
            "RAR",
            "notes.rare.txt",
            b"Rar!\x1a\x07\x01\x00 damaged".to_vec(),
        ),
        // A block of five stored bytes, and no last block.
        ("Brotli", "x.branch.yml", b"\x40\x00\x10hello".to_vec()),
        ("bzip2", "x.bz2.txt", b"BZh damaged".to_vec()),
        ("gzip", "x.gz.txt", gzip.clone()),
        ("LZIP", "x.lz", b"LZIP damaged".to_vec()),
        ("LZ4", "x.lz4.txt", b"\x04\x22\x4d\x18 damaged".to_vec()),
        (
            "MinLZ",
            "x.mz",
            b"\xff\x06\x00\x00MinLz\x00 damaged".to_vec(),
        ),
        (
            "Snappy",
            "x.sz.txt",
            b"\xff\x06\x00\x00sNaPpY damaged".to_vec(),
        ),
        ("XZ", "x.xz.txt", b"\xfd7zXZ\x00 damaged".to_vec()),
        (
            "Zstandard",
            "x.zst.txt",
            b"\x28\xb5\x2f\xfd damaged".to_vec(),
        ),
        ("zlib", "x.zz.txt", b"\x78\x9c damaged".to_vec()),
        ("gzip TAR", "x.target.gz.txt", gzip.clone()),
        ("gzip TAR, by its last suffix", "x.tgz", gzip),
    ]
}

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
    for (_, name, _) in formats() {
        // `;` and odd digits are each a whole empty Brotli stream, so text
        // that starts with one is checked for other bytes after the stream.
        for start in ["plain text, not an archive", "; settings", "7 days"] {
            let line = format!("{start}, in {name}\n");
            // A short file, and one longer than the first bytes read to
            // check its format.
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
}

#[test]
fn text_named_like_an_archive_is_scanned_with_archives_off() {
    let limits = ArchiveLimits::new(0, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits");
    let options = ArchiveOptions::new(limits).emit_limit_issues(true);
    for (_, name, damaged) in formats() {
        let text = format!("plain text, not an archive, in {name}\n").into_bytes();
        let mut source = ArchiveSource::with_options(
            Cursor::new(text.clone()),
            name,
            FileOptions::default(),
            options.clone(),
        );
        let (fragments, issues) = collect(&mut source).expect(name);
        assert!(issues.is_empty(), "{name}: {issues:?}");
        assert_eq!(contents(&fragments), [(text, name.as_bytes().to_vec())]);

        // Bytes that start like the format are skipped without an issue.
        let mut source = ArchiveSource::with_options(
            Cursor::new(damaged),
            name,
            FileOptions::default(),
            options.clone(),
        );
        let (fragments, issues) = collect(&mut source).expect(name);
        assert!(fragments.is_empty(), "{name}");
        assert!(issues.is_empty(), "{name}: {issues:?}");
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
    // Each name gives the format that its bytes start like. A name that
    // gives another format, or none, is scanned as a plain file without an
    // issue, and fails here.
    let ends_inside_the_signature = [
        ("ZIP", "x.zip", b"PK\x03".to_vec()),
        ("RAR", "x.rar", b"Rar!\x1a".to_vec()),
        ("gzip", "x.gz", b"\x1f".to_vec()),
    ];
    for (format, name, bytes) in formats().into_iter().chain(ends_inside_the_signature) {
        let mut source = ArchiveSource::new(Cursor::new(bytes), name);
        let (fragments, issues) = collect(&mut source).expect(name);
        // The bytes decoded before the damage are scanned.
        let decoded: &[u8] = if format == "Brotli" { b"hello" } else { b"" };
        assert_eq!(
            fragments
                .iter()
                .flat_map(|fragment| fragment.content().as_bytes().to_vec())
                .collect::<Vec<_>>(),
            decoded,
            "{format} in {name}"
        );
        assert_eq!(issues.len(), 1, "{format} in {name}: {issues:?}");
    }
}

/// What a source gives, in order. Consecutive fragments of one path are
/// joined into one target, which keeps the start line of its first
/// fragment.
#[derive(PartialEq, Eq)]
enum Seen {
    Target {
        path: Vec<u8>,
        start_line: usize,
        content: Vec<u8>,
    },
    Issue(SourceStage, SourceIssueKind, SourceIssueDisposition),
}

/// Shows the length and start of a target's content, which can be large.
impl std::fmt::Debug for Seen {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Target {
                path,
                start_line,
                content,
            } => formatter
                .debug_struct("Target")
                .field("path", &String::from_utf8_lossy(path))
                .field("start_line", start_line)
                .field("bytes", &content.len())
                .field(
                    "start",
                    &String::from_utf8_lossy(&content[..content.len().min(64)]),
                )
                .finish(),
            Self::Issue(stage, kind, disposition) => formatter
                .debug_tuple("Issue")
                .field(stage)
                .field(kind)
                .field(disposition)
                .finish(),
        }
    }
}

fn seen(source: &mut dyn Source) -> Result<Vec<Seen>, SourceError> {
    let mut seen = Vec::new();
    source.visit(&CancellationToken::new(), &mut |event| {
        let issue = match event {
            SourceEvent::Fragment { fragment, issue } => {
                let path = fragment.file_path().as_bytes();
                match seen.last_mut() {
                    Some(Seen::Target {
                        path: last,
                        content,
                        ..
                    }) if last == path => {
                        // The bytes that the next fragment repeats count once.
                        let fresh = fragment.content().as_bytes();
                        content
                            .extend_from_slice(&fresh[..fresh.len() - fragment.continued_bytes()]);
                    }
                    _ => {
                        let fresh = fragment.content().as_bytes();
                        seen.push(Seen::Target {
                            path: path.to_vec(),
                            start_line: fragment.start_line(),
                            content: fresh[..fresh.len() - fragment.continued_bytes()].to_vec(),
                        });
                    }
                }
                issue
            }
            SourceEvent::Issue(issue) => Some(issue),
            _ => unreachable!("future source event"),
        };
        if let Some(issue) = issue {
            seen.push(Seen::Issue(
                issue.stage(),
                issue.kind(),
                issue.disposition(),
            ));
        }
        Ok(SourceControl::Continue)
    })?;
    Ok(seen)
}

/// The issue that skips the members of an archive at the depth limit.
const DEPTH_LIMIT: Seen = Seen::Issue(
    SourceStage::Limit,
    SourceIssueKind::Limit,
    SourceIssueDisposition::Excluded,
);

#[test]
fn a_zip_or_rar_after_a_program_is_a_plain_file_at_the_depth_limit() {
    // Text in place of the program that extracts the archive. The RAR
    // signature after the short one is in the first bytes that are checked,
    // and after the long one it is not.
    let short = b"#!/bin/sh\n".to_vec();
    let long = b"a program that extracts the archive\n".repeat(20);
    let rar = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/archives/rar-test-files-16b785c/testfile.rar5.rar");
    let limits = |depth| ArchiveLimits::new(depth, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits");
    let options = ArchiveOptions::new(limits(1)).emit_limit_issues(true);
    for program in [short, long] {
        for (name, archive) in [("x.zip", fixture("files.zip")), ("x.rar", rar.clone())] {
            let bytes = [program.clone(), fs::read(archive).expect(name)].concat();
            let case = format!("{name} after {} bytes", program.len());
            // Below the depth limit, the program and the members are
            // scanned.
            let mut source = ArchiveSource::with_options(
                Cursor::new(bytes.clone()),
                name,
                FileOptions::default(),
                options.clone(),
            );
            let (fragments, issues) = collect(&mut source).expect(&case);
            assert!(issues.is_empty(), "{case}: {issues:?}");
            assert!(!fragments.is_empty(), "{case}");
            let member = format!("{name}!");
            for (index, (content, path)) in contents(&fragments).into_iter().enumerate() {
                if index == 0 {
                    assert_eq!(path, name.as_bytes());
                    assert_eq!(content, program);
                } else {
                    assert!(path.starts_with(member.as_bytes()), "{case}");
                }
            }

            // With a depth limit of 0, the file is a plain file.
            let mut source = ArchiveSource::with_options(
                Cursor::new(bytes.clone()),
                name,
                FileOptions::default(),
                ArchiveOptions::new(limits(0)).emit_limit_issues(true),
            );
            let whole = |path: String| Seen::Target {
                path: path.into_bytes(),
                start_line: 1,
                content: bytes.clone(),
            };
            assert_eq!(
                seen(&mut source).expect(&case),
                [whole(name.to_owned())],
                "{case}"
            );

            // At the depth limit, it is a plain file too. Then its members
            // are skipped with the issue.
            let outer = tar(&[(name, &bytes)]);
            for emit_limit_issues in [true, false] {
                let mut source = ArchiveSource::with_options(
                    Cursor::new(outer.clone()),
                    "outer.tar",
                    FileOptions::default(),
                    options.clone().emit_limit_issues(emit_limit_issues),
                );
                let mut expected = vec![whole(format!("outer.tar!{name}"))];
                if emit_limit_issues {
                    expected.push(DEPTH_LIMIT);
                }
                assert_eq!(seen(&mut source).expect(&case), expected, "{case}");
            }
        }
    }
}

fn rar_fixture(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/fixtures/archives/rar-test-files-16b785c")
            .join(name),
    )
    .expect("read committed RAR fixture")
}

/// The line feeds in `bytes`, so the line after them is this plus one.
fn line_feeds(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| **byte == b'\n').count()
}

/// A ZIP with one stored member and `comment` as its archive comment.
fn zip_with_comment(member: &[u8], comment: &[u8]) -> Vec<u8> {
    let mut zip = archive_seeds::stored_zip(&[(b"leaf.txt", member, false)]);
    // The end of central directory record is the last 22 bytes, and its
    // last field is the comment length.
    let length = zip.len();
    zip[length - 2..].copy_from_slice(&u16::try_from(comment.len()).unwrap().to_le_bytes());
    zip.extend_from_slice(comment);
    zip
}

#[test]
fn data_before_and_after_an_opened_zip_or_rar_is_read_with_its_input_lines() {
    let program = b"#!/bin/sh\nexport FIRST=value\nexit 0\n".to_vec();
    let trailer = b"\nexport LAST=value\nmore text\n".to_vec();
    let options =
        ArchiveOptions::new(ArchiveLimits::new(2, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits"))
            .emit_limit_issues(true);
    let archives = [
        (
            "x.zip",
            archive_seeds::stored_zip(&[(b"leaf.txt", b"member text\n", false)]),
        ),
        ("x.rar", rar_fixture("testfile.rar3.rar")),
        ("x.rar", rar_fixture("testfile.rar5.rar")),
        ("x.rar", rar_fixture("testfile.rar5.solid.rar")),
    ];
    for (name, archive) in archives {
        for prefix in [Vec::new(), program.clone()] {
            let bytes = [prefix.clone(), archive.clone(), trailer.clone()].concat();
            let trailer_line = line_feeds(&prefix) + line_feeds(&archive) + 1;
            for nested in [false, true] {
                let case = format!(
                    "{name} of {} bytes, prefix {}, nested {nested}",
                    archive.len(),
                    prefix.len()
                );
                let (input, path) = if nested {
                    (tar(&[(name, &bytes)]), format!("outer.tar!{name}"))
                } else {
                    (bytes.clone(), name.to_owned())
                };
                let mut source = ArchiveSource::with_options(
                    Cursor::new(input),
                    if nested { "outer.tar" } else { name },
                    FileOptions::default(),
                    options.clone(),
                );
                let seen = seen(&mut source).expect(&case);
                let own = |content: &[u8], start_line| Seen::Target {
                    path: path.clone().into_bytes(),
                    start_line,
                    content: content.to_vec(),
                };
                let mut expected_own = Vec::new();
                if !prefix.is_empty() {
                    expected_own.push(own(&prefix, 1));
                }
                expected_own.push(own(&trailer, trailer_line));
                let (own_seen, members): (Vec<_>, Vec<_>) = seen.into_iter().partition(
                    |item| matches!(item, Seen::Target { path: seen, .. } if seen == path.as_bytes()),
                );
                assert_eq!(own_seen, expected_own, "{case}");
                assert!(!members.is_empty(), "{case}");
                let member = format!("{path}!");
                assert!(
                    members.iter().all(|item| matches!(
                        item,
                        Seen::Target { path, .. } if path.starts_with(member.as_bytes())
                    )),
                    "{case}: {members:?}"
                );
            }
        }
    }
}

#[test]
fn a_zip_comment_is_read_with_the_data_after_the_zip() {
    let comment = b"archive comment\nTOKEN=value\n";
    let trailer = b"after the comment\n";
    for with_trailer in [false, true] {
        let zip = zip_with_comment(b"member text\n", comment);
        let mut bytes = zip.clone();
        let mut expected = comment.to_vec();
        if with_trailer {
            bytes.extend_from_slice(trailer);
            expected.extend_from_slice(trailer);
        }
        let comment_start = zip.len() - comment.len();
        let seen = seen(&mut ArchiveSource::new(Cursor::new(bytes), "c.zip")).unwrap();
        assert_eq!(
            seen,
            [
                Seen::Target {
                    path: b"c.zip!leaf.txt".to_vec(),
                    start_line: 1,
                    content: b"member text\n".to_vec(),
                },
                Seen::Target {
                    path: b"c.zip".to_vec(),
                    start_line: line_feeds(&zip[..comment_start]) + 1,
                    content: expected,
                },
            ],
            "trailer {with_trailer}"
        );
    }
}

#[test]
fn opening_a_zip_or_rar_after_a_program_finds_every_line_of_the_plain_file() {
    // Each depth reads the program and the trailing text, as the
    // reproductions of issues 284 and 285 need.
    let program = b"#!/bin/sh\nexport GH_TOKEN=first\nexit 0\n".to_vec();
    let trailer = b"\nexport GH_TOKEN=last\n".to_vec();
    for (name, archive) in [
        (
            "sfx.zip",
            archive_seeds::stored_zip(&[(b"readme.txt", b"hello world\n", false)]),
        ),
        ("sfx.rar", rar_fixture("testfile.rar5.rar")),
        ("sfx.rar", rar_fixture("testfile.rar3.rar")),
    ] {
        let bytes = [program.clone(), archive, trailer.clone()].concat();
        for (outer, logical) in [
            (bytes.clone(), name.to_owned()),
            (tar(&[(name, &bytes)]), format!("outer.tar!{name}")),
        ] {
            for depth in 0..=2 {
                let case = format!("{logical} at depth {depth}");
                let mut source = ArchiveSource::with_options(
                    Cursor::new(outer.clone()),
                    if logical.starts_with("outer.tar") {
                        "outer.tar"
                    } else {
                        name
                    },
                    FileOptions::default(),
                    ArchiveOptions::new(
                        ArchiveLimits::new(depth, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits"),
                    ),
                );
                let (fragments, _) = collect(&mut source).expect(&case);
                let own: Vec<u8> = fragments
                    .iter()
                    .filter(|fragment| fragment.file_path().as_bytes() == logical.as_bytes())
                    .flat_map(|fragment| fragment.content().as_bytes().to_vec())
                    .collect();
                // At depth 0 the TAR is not opened, so nothing is read under
                // the inner path.
                if depth == 0 && logical.starts_with("outer.tar") {
                    assert!(own.is_empty(), "{case}");
                    continue;
                }
                for needle in [b"GH_TOKEN=first".as_slice(), b"GH_TOKEN=last"] {
                    assert!(
                        own.windows(needle.len()).any(|window| window == needle),
                        "{case}: {}",
                        String::from_utf8_lossy(needle)
                    );
                }
            }
        }
    }
}

#[test]
fn a_prefixed_zip_inside_an_archive_at_the_depth_limit_is_a_plain_file() {
    let script = b"#!/bin/sh\nexec unzip \"$0\"\n";
    let stored = b"stored member text\n";
    let options =
        ArchiveOptions::new(ArchiveLimits::new(1, 20, 8 << 20, 32 << 20, 8 << 20).expect("limits"))
            .emit_limit_issues(true);
    // A small ZIP is copied to memory, and one over 1 MiB to a temporary
    // file, before it is opened.
    for filler in [0, 1 << 20] {
        let body = stored.repeat(1 + filler / stored.len());
        for (zip64, absolute_offsets) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let case = format!(
                "ZIP64={zip64}, absolute={absolute_offsets}, bytes={}",
                body.len()
            );
            let zip = archive_seeds::prefixed_zip(
                &[(b"leaf.txt", &body, false)],
                script,
                zip64,
                absolute_offsets,
            );
            for (outer, name) in [
                (
                    archive_seeds::stored_zip(&[(b"prefixed.zip", &zip, false)]),
                    "outer.zip",
                ),
                (tar(&[("prefixed.zip", &zip)]), "outer.tar"),
            ] {
                let mut source = ArchiveSource::with_options(
                    Cursor::new(outer),
                    name,
                    FileOptions::default(),
                    options.clone(),
                );
                // The script, the headers and the stored member bytes, under
                // the ZIP's own path from its first byte.
                let expected = [
                    Seen::Target {
                        path: format!("{name}!prefixed.zip").into_bytes(),
                        start_line: 1,
                        content: zip.clone(),
                    },
                    DEPTH_LIMIT,
                ];
                assert_eq!(
                    seen(&mut source).expect(&case),
                    expected,
                    "{case} in {name}"
                );
            }
        }
    }

    // The binary check skips a Windows program in front of the ZIP.
    let mut program = [0; 512];
    program[..2].copy_from_slice(b"MZ");
    let zip = archive_seeds::prefixed_zip(&[(b"leaf.txt", stored, false)], &program, true, false);
    let mut source = ArchiveSource::with_options(
        Cursor::new(tar(&[("program.zip", &zip)])),
        "outer.tar",
        FileOptions::default(),
        options.clone(),
    );
    assert_eq!(seen(&mut source).expect("program"), [DEPTH_LIMIT]);

    // A stop on the plain file ends the scan before the issue.
    let zip = archive_seeds::prefixed_zip(&[(b"leaf.txt", stored, false)], script, true, false);
    let mut events = 0;
    let result = ArchiveSource::with_options(
        Cursor::new(tar(&[("prefixed.zip", &zip)])),
        "outer.tar",
        FileOptions::default(),
        options,
    )
    .visit(&CancellationToken::new(), &mut |event| {
        events += 1;
        assert!(matches!(event, SourceEvent::Fragment { issue: None, .. }));
        Ok(SourceControl::Stop)
    });
    assert_eq!(result, Ok(SourceControl::Stop));
    assert_eq!(events, 1);
}

/// One TAR entry: a USTAR header with the first 100 bytes of `name`,
/// `typeflag` and the size field `size`, then `body` padded to a block.
fn tar_entry(name: &[u8], typeflag: u8, size: usize, body: &[u8]) -> Vec<u8> {
    let mut header = [0_u8; 512];
    let name = &name[..name.len().min(100)];
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: usize = header.iter().map(|&byte| usize::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    let mut entry = header.to_vec();
    entry.extend_from_slice(body);
    entry.resize(entry.len().div_ceil(512) * 512, 0);
    entry
}

/// A PAX header entry of type `typeflag` that holds `records`, written as
/// Python's `tarfile` writes them: each record is `<length> <key>=<value>\n`,
/// and the length counts its own digits.
fn pax_entry(typeflag: u8, records: &[(&str, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    for (key, value) in records {
        let rest = key.len() + value.len() + 3;
        let mut length = 0;
        while rest + length.to_string().len() != length {
            length = rest + length.to_string().len();
        }
        data.extend_from_slice(format!("{length} {key}=").as_bytes());
        data.extend_from_slice(value);
        data.push(b'\n');
    }
    tar_entry(b"././@PaxHeader", typeflag, data.len(), &data)
}

/// The content and path of each fragment of a TAR named `outer.tar`.
fn tar_members(entries: &[Vec<u8>]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut bytes = entries.concat();
    bytes.resize(bytes.len() + 1024, 0);
    let mut source = ArchiveSource::new(Cursor::new(bytes), "outer.tar");
    let (fragments, issues) = collect(&mut source).expect("TAR scan");
    assert!(issues.is_empty(), "{issues:?}");
    contents(&fragments)
}

#[test]
fn pax_headers_give_the_path_and_size_of_the_next_member() {
    let long = format!("{}/value.txt", "folder".repeat(25)).into_bytes();
    assert!(long.len() > 100);
    let accented = "dir/caf\u{e9}.txt".as_bytes();
    let members = tar_members(&[
        pax_entry(b'g', &[("comment", b"global records name no member")]),
        // Python writes the first 100 bytes of a long path in the header.
        pax_entry(b'x', &[("mtime", b"0"), ("path", &long)]),
        tar_entry(&long, b'0', 4, b"long"),
        // Python writes `?` for each character that is not ASCII.
        pax_entry(b'x', &[("path", accented)]),
        tar_entry(b"dir/caf?.txt", b'0', 6, b"accent"),
        // A size too large for the header field is only in the record.
        pax_entry(b'x', &[("size", b"5")]),
        tar_entry(b"sized.txt", b'0', 0, b"sized"),
        tar_entry(b"plain.txt", b'0', 5, b"plain"),
    ]);
    let path = |name: &[u8]| [b"outer.tar!".as_slice(), name].concat();
    assert_eq!(
        members,
        [
            (b"long".to_vec(), path(&long)),
            (b"accent".to_vec(), path(accented)),
            (b"sized".to_vec(), path(b"sized.txt")),
            (b"plain".to_vec(), path(b"plain.txt")),
        ]
    );
}

#[test]
fn gnu_long_names_name_the_next_member_and_long_link_names_name_none() {
    let long = format!("{}/value.txt", "gnu".repeat(40)).into_bytes();
    let mut long_field = long.clone();
    long_field.push(0);
    let members = tar_members(&[
        tar_entry(b"././@LongLink", b'L', long_field.len(), &long_field),
        tar_entry(&long, b'0', 4, b"long"),
        tar_entry(b"././@LongLink", b'K', 18, b"linked/target.txt\0"),
        tar_entry(b"link", b'2', 0, b""),
        tar_entry(b"after.txt", b'0', 5, b"after"),
    ]);
    assert_eq!(
        members,
        [
            (b"long".to_vec(), [b"outer.tar!".as_slice(), &long].concat()),
            (b"after".to_vec(), b"outer.tar!after.txt".to_vec()),
        ]
    );
}

/// `entry` with `field` as the size field of its header, and the header
/// checksum written again.
fn with_size_field(mut entry: Vec<u8>, field: [u8; 12]) -> Vec<u8> {
    entry[124..136].copy_from_slice(&field);
    entry[148..156].fill(b' ');
    let checksum: usize = entry[..512].iter().map(|&byte| usize::from(byte)).sum();
    entry[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    entry
}

/// A size field in the GNU base-256 form: the high bit of the first byte
/// is set, and the field is a big-endian number.
fn base_256(size: u64) -> [u8; 12] {
    let mut field = [0_u8; 12];
    field[4..].copy_from_slice(&size.to_be_bytes());
    field[0] = 0x80;
    field
}

#[test]
fn gnu_base_256_tar_sizes_are_read() {
    let members = tar_members(&[
        with_size_field(tar_entry(b"first.txt", b'0', 0, b"first"), base_256(5)),
        tar_entry(b"second.txt", b'0', 6, b"second"),
    ]);
    assert_eq!(
        members,
        [
            (b"first".to_vec(), b"outer.tar!first.txt".to_vec()),
            (b"second".to_vec(), b"outer.tar!second.txt".to_vec()),
        ]
    );

    let limits = ArchiveLimits::new(1, 20, 1 << 20, 4 << 20, 4 << 20).expect("limits");
    let scan = |size_field: [u8; 12]| {
        let mut bytes = [
            with_size_field(tar_entry(b"large.txt", b'0', 0, b"large"), size_field),
            tar_entry(b"after.txt", b'0', 5, b"after"),
        ]
        .concat();
        bytes.resize(bytes.len() + 1024, 0);
        let mut source = ArchiveSource::with_options(
            Cursor::new(bytes),
            "outer.tar",
            FileOptions::default(),
            ArchiveOptions::new(limits),
        );
        collect(&mut source).expect("TAR issues are recoverable")
    };
    // A member of 8 GiB is over the member limit, like any large member, and
    // the rest of the TAR is skipped.
    let (fragments, issues) = scan(base_256(8 << 30));
    assert!(fragments.is_empty());
    assert_eq!(issues, [SourceIssueKind::Limit]);
    // A second-highest bit that is set makes the size negative.
    let mut negative = base_256(5);
    negative[0] = 0xc0;
    let (fragments, issues) = scan(negative);
    assert!(fragments.is_empty());
    assert_eq!(issues, [SourceIssueKind::CorruptArchive]);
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
    let tree = TempTree::new("archive");
    tree.write(
        "files.zip",
        fs::read(fixture("files.zip")).expect("read fixture"),
    );
    let options = DirectoryOptions::default().archives(ArchiveOptions::default());
    let mut source = DirectorySource::with_options(tree.path(), options);
    let (fragments, issues) = collect(&mut source).expect("directory archive scan");
    assert_eq!(fragments.len(), 4);
    assert!(issues.is_empty());
}

#[test]
fn directory_archive_paths_preserve_identity_and_remapped_roots() {
    let tree = TempTree::new("archive-path");
    let root = tree.path();
    tree.write("files.tar", tar(&[("nested/item", b"value\n\n")]));
    let physical_root = LogicalPath::from_native(root);
    let root_bytes = physical_root.normalized().as_bytes();
    #[cfg(windows)]
    // The completed outer path uses slashes, but the current TAR member keeps
    // native separators. The outer slashes do not match the physical root's
    // backslashes, so logical-root translation retains the physical spelling.
    let expected_windows_path = [root_bytes, br"/files.tar!nested\item"].concat();
    for (logical_root, expected_path) in [
        (
            root.to_path_buf(),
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
        let mut source = DirectorySource::with_options(root, options);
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
}
