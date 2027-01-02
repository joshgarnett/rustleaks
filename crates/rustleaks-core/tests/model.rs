//! Golden tests for byte-preserving core models.
#![forbid(unsafe_code)]

use std::fmt::Debug;
use std::sync::atomic::AtomicBool;

use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{
    ByteRange, ByteText, CommitMetadata, Finding, FindingRange, Fragment, Location, ModelError,
    RequiredFinding, ScanOptions,
};
use rustleaks_core::session::{Baseline, ScanSession, SessionPolicy};
use rustleaks_core::{Engine, ScanControl};

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn byte_text_and_ranges_preserve_arbitrary_bytes() {
    let raw = [b'a', 0x00, 0xff, 0x80, b'z'];
    let text = ByteText::from(&raw);

    assert_eq!(text.as_bytes(), raw);
    assert_eq!(text.len(), raw.len());
    assert!(!text.is_empty());
    assert!(text.as_str().is_err());
    assert_eq!(text.to_string_lossy(), "a\0��z");
    assert_eq!(text.clone().into_bytes(), raw);
    assert_eq!(format!("{text:?}"), "ByteText([97, 0, 255, 128, 122])");

    let range = ByteRange::new(1, 4).expect("ordered byte range");
    assert_eq!(range.start(), 1);
    assert_eq!(range.end(), 4);
    assert_eq!(range.len(), 3);
    assert_eq!(&raw[range.as_range()], [0x00, 0xff, 0x80]);
    assert_eq!(RangeLike::from(range).0, 1..4);
    let exact = FindingRange::Exact(range);
    assert!(exact.is_exact());
    assert_eq!(exact.exact(), Some(range));
    assert!(!FindingRange::Unavailable.is_exact());
    assert_eq!(FindingRange::Unavailable.exact(), None);
    assert!(ByteRange::new(3, 3).expect("empty range").is_empty());
    assert_eq!(
        ByteRange::new(4, 3),
        Err(ModelError::InvalidByteRange { start: 4, end: 3 })
    );
    assert_eq!(
        ByteRange::from_start_len(usize::MAX, 1),
        Err(ModelError::ByteRangeOverflow {
            start: usize::MAX,
            len: 1,
        })
    );

    let fragment = Fragment::new(raw);
    assert_eq!(fragment.content().as_bytes(), raw);
    assert_eq!(fragment.start_line(), 1);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the complete public disclosure regression adjacent"
)]
fn public_debug_and_detected_secret_removal_do_not_disclose_finding_bytes() {
    const SECRET: &[u8] = b"synthetic-debug-secret-71f4";
    const REQUIRED_SECRET: &[u8] = b"synthetic-required-secret-9d28";
    const SENSITIVE: &[&[u8]] = &[SECRET, REQUIRED_SECRET];
    const COMPOSITE: &[u8] =
        b"PRIMARY=synthetic-debug-secret-71f4 AUX=synthetic-required-secret-9d28";
    let location = Location::new(2, 2, 3, 31).unwrap();
    let range = FindingRange::Exact(ByteRange::new(4, 31).unwrap());

    let metadata_builder = CommitMetadata::builder()
        .sha(SECRET)
        .author_name(SECRET)
        .author_email(SECRET)
        .date(SECRET)
        .message(SECRET);
    assert_debug_omits_all(&metadata_builder, SENSITIVE);
    let metadata = metadata_builder.build();
    assert_debug_omits_all(&metadata, SENSITIVE);

    let fragment_builder = Fragment::builder(SECRET)
        .file_path(SECRET)
        .symlink_file(SECRET)
        .windows_file_path(SECRET)
        .commit(SECRET)
        .commit_metadata(metadata);
    assert_debug_omits_all(&fragment_builder, SENSITIVE);
    let fragment = fragment_builder.build();
    assert_debug_omits_all(&fragment, SENSITIVE);

    let required_builder = RequiredFinding::builder()
        .rule_id("debug-required-rule")
        .location(location)
        .match_range(range)
        .secret_range(range)
        .line(REQUIRED_SECRET)
        .match_text(REQUIRED_SECRET)
        .secret(REQUIRED_SECRET);
    assert_debug_omits_all(&required_builder, SENSITIVE);
    let required = required_builder.build().unwrap();
    assert_debug_omits_all(&required, SENSITIVE);

    let finding_builder = Finding::builder()
        .rule_id("debug-rule")
        .description(SECRET)
        .location(location)
        .match_range(range)
        .secret_range(range)
        .line(SECRET)
        .match_text(SECRET)
        .secret(SECRET)
        .file("debug/path.env")
        .symlink_file(SECRET)
        .commit(SECRET)
        .link(SECRET)
        .author(SECRET)
        .email(SECRET)
        .date(SECRET)
        .message(SECRET)
        .tags([SECRET])
        .fingerprint(SECRET)
        .fragment(fragment)
        .required_findings([required]);
    assert_debug_omits_all(&finding_builder, SENSITIVE);
    let finding = finding_builder.build().unwrap();
    assert_debug_omits_all(&finding, SENSITIVE);
    // Debug names the rule, the file and the position, as the Go, Python
    // and Node.js forms do.
    let shown = format!("{finding:?}");
    assert!(shown.starts_with("Finding { rule_id: \"debug-rule\", file: \"debug/path.env\", "));
    assert!(shown.contains(
        "location: Location { start_line: 2, end_line: 2, start_column: 3, end_column: 31,"
    ));
    assert!(shown.contains("secret_range: Exact(ByteRange { start: 4, end: 31 })"));
    assert!(
        format!("{:?}", finding.required_findings()[0])
            .starts_with("RequiredFinding { rule_id: \"debug-required-rule\", ")
    );

    let baseline = Baseline::from_findings(std::slice::from_ref(&finding));
    assert_debug_omits_all(&baseline, SENSITIVE);
    assert_debug_omits_all(&baseline.entries()[0], SENSITIVE);
    let policy_builder = SessionPolicy::builder().baseline(baseline);
    assert_debug_omits_all(&policy_builder, SENSITIVE);
    let policy = policy_builder.build();
    assert_debug_omits_all(&policy, SENSITIVE);
    let classified = policy.classify(finding.clone());
    assert_debug_omits_all(&classified, SENSITIVE);
    assert_debug_omits_all(classified.outcome(), SENSITIVE);
    let mut batch = policy.new_batch();
    batch.add_finding(finding.clone());
    assert_debug_omits_all(&batch, SENSITIVE);
    let mut session = ScanSession::new(policy);
    session.add_finding(finding.clone());
    assert_debug_omits_all(&session, SENSITIVE);

    let engine = Engine::new(
        ConfigLoader::new()
            .load_toml(
                r#"
[[rules]]
id = "primary"
regex = '''PRIMARY=(synthetic-debug-secret-71f4)'''
secretGroup = 1
  [[rules.required]]
  id = "required"

[[rules]]
id = "required"
regex = '''AUX=(synthetic-required-secret-9d28)'''
secretGroup = 1
skipReport = true
"#,
            )
            .unwrap(),
    )
    .unwrap();
    let complete = engine.scan_fragment(&Fragment::new(COMPOSITE), &ScanOptions::default());
    assert_eq!(complete.findings()[0].required_findings().len(), 1);
    assert_debug_omits_all(&complete, SENSITIVE);
    let cancelled = AtomicBool::new(true);
    let partial = engine.scan_fragment_controlled(
        &Fragment::new(COMPOSITE),
        &ScanOptions::default(),
        &ScanControl::cancellable(&cancelled),
    );
    assert!(!partial.is_complete());
    assert_debug_omits_all(&partial, SENSITIVE);

    let sanitized = finding.without_detected_secrets();
    assert!(sanitized.secret().is_empty());
    assert!(sanitized.fragment().is_none());
    assert!(
        sanitized
            .required_findings()
            .iter()
            .all(|finding| finding.secret().is_empty())
    );
    let mut texts = vec![
        sanitized.rule_id(),
        sanitized.description(),
        sanitized.line(),
        sanitized.match_text(),
        sanitized.secret(),
        sanitized.file(),
        sanitized.symlink_file(),
        sanitized.commit(),
        sanitized.link(),
        sanitized.author(),
        sanitized.email(),
        sanitized.date(),
        sanitized.message(),
        sanitized.fingerprint(),
    ];
    texts.extend(sanitized.tags());
    for required in sanitized.required_findings() {
        texts.extend([
            required.rule_id(),
            required.line(),
            required.match_text(),
            required.secret(),
        ]);
    }
    for text in texts {
        assert!(!contains_bytes(text.as_bytes(), SECRET));
        assert!(!contains_bytes(text.as_bytes(), REQUIRED_SECRET));
    }
    assert_debug_omits_all(&sanitized, SENSITIVE);
}

fn assert_debug_omits_all(value: &impl Debug, sensitive_values: &[&[u8]]) {
    for sensitive in sensitive_values {
        assert_debug_omits(value, sensitive);
    }
}

#[test]
fn detected_secret_removal_does_not_recreate_known_sequences_at_deletion_boundaries() {
    type RemovalCase<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8]);
    let cases: &[RemovalCase<'_>] = &[
        (b"aba", b"", b"XaababaY", b"XY"),
        (b"abcd", b"X", b"PabXcdQ", b"PQ"),
        // Deleting the longer `ABCD` first already leaves a clean result.
        (b"ABCD", b"BC", b"xABCDy", b"xy"),
        (
            &[0xff, b'b', 0x80],
            b"x",
            &[1, 0xff, b'x', b'b', 0x80, 2],
            &[1, 2],
        ),
    ];
    let location = Location::new(1, 1, 2, 4).unwrap();
    let range = FindingRange::Exact(ByteRange::new(1, 4).unwrap());
    for (index, &(primary, required_secret, value, expected)) in cases.iter().enumerate() {
        let required = RequiredFinding::builder()
            .rule_id(value)
            .location(location)
            .match_range(range)
            .secret_range(range)
            .line(value)
            .match_text(value)
            .secret(required_secret)
            .build()
            .unwrap();
        let finding = Finding::builder()
            .rule_id(value)
            .description(value)
            .location(location)
            .match_range(range)
            .secret_range(range)
            .line(value)
            .match_text(value)
            .secret(primary)
            .file(value)
            .symlink_file(value)
            .commit(value)
            .link(value)
            .author(value)
            .email(value)
            .date(value)
            .message(value)
            .fingerprint(value)
            .tags([value, value])
            .fragment(Fragment::new(value))
            .required_findings([required])
            .build()
            .unwrap()
            .without_detected_secrets();
        for actual in [
            finding.rule_id(),
            finding.description(),
            finding.line(),
            finding.match_text(),
            finding.file(),
            finding.symlink_file(),
            finding.commit(),
            finding.link(),
            finding.author(),
            finding.email(),
            finding.date(),
            finding.message(),
            finding.fingerprint(),
            &finding.tags()[0],
            &finding.tags()[1],
            finding.required_findings()[0].rule_id(),
            finding.required_findings()[0].line(),
            finding.required_findings()[0].match_text(),
        ] {
            assert!(
                actual.as_bytes() == expected,
                "case {index}: retained bytes differ"
            );
            assert!(
                !contains_bytes(actual.as_bytes(), primary),
                "case {index}: primary sequence remains"
            );
            if !required_secret.is_empty() {
                assert!(
                    !contains_bytes(actual.as_bytes(), required_secret),
                    "case {index}: required sequence remains"
                );
            }
        }
        assert!(finding.secret().is_empty());
        assert!(finding.required_findings()[0].secret().is_empty());
        assert!(finding.fragment().is_none());
        assert_eq!(finding.location(), location);
        assert_eq!(finding.match_range(), range);
        assert_eq!(finding.secret_range(), range);
        assert_eq!(finding.tags().len(), 2);
        assert_eq!(finding.clone().without_detected_secrets(), finding);
    }
}

#[test]
fn detected_secret_removal_handles_many_nested_deletion_joins() {
    let depth = 32 * 1024;
    let mut content = vec![b'a'; depth];
    content.extend(std::iter::repeat_n(b'b', depth));
    let finding = Finding::builder()
        .rule_id("structured")
        .location(Location::new(1, 1, 1, content.len()).unwrap())
        .line(content)
        .secret(b"ab".as_slice())
        .build()
        .unwrap()
        .without_detected_secrets();
    assert!(finding.line().is_empty());
    assert_eq!(finding.rule_id().as_bytes(), b"structured");
}

#[test]
fn detected_secret_removal_preserves_a_secret_free_subsequence_for_small_byte_words() {
    let secrets: &[&[u8]] = &[b"A", b"B", b"AA", b"AB", b"BA", b"BB", b"ABA", b"BAB"];
    for length in 0..=7 {
        for bits in 0..(1 << length) {
            let content = (0..length)
                .map(|bit| if bits & (1 << bit) == 0 { b'A' } else { b'B' })
                .collect::<Vec<_>>();
            let location = Location::new(1, 1, 1, content.len().max(1)).unwrap();
            for &primary in secrets {
                for secondary in std::iter::once(b"".as_slice()).chain(secrets.iter().copied()) {
                    let required = RequiredFinding::builder()
                        .rule_id("auxiliary")
                        .location(location)
                        .secret(secondary)
                        .build()
                        .unwrap();
                    let finding = Finding::builder()
                        .rule_id("structured")
                        .location(location)
                        .line(content.as_slice())
                        .secret(primary)
                        .required_findings([required])
                        .build()
                        .unwrap()
                        .without_detected_secrets();
                    let output = finding.line().as_bytes();
                    assert!(!contains_bytes(output, primary));
                    assert!(secondary.is_empty() || !contains_bytes(output, secondary));
                    let mut original = content.iter();
                    assert!(
                        output
                            .iter()
                            .all(|byte| original.any(|candidate| candidate == byte))
                    );
                    assert_eq!(finding.clone().without_detected_secrets(), finding);
                }
            }
        }
    }
}

fn assert_debug_omits(value: &impl Debug, sensitive: &[u8]) {
    let debug = format!("{value:?}");
    let text = std::str::from_utf8(sensitive).unwrap();
    let byte_debug = format!("{sensitive:?}");
    assert!(
        !debug.contains(text),
        "Debug output contains sensitive text"
    );
    assert!(
        !debug.contains(&byte_debug),
        "Debug output contains sensitive byte values"
    );
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

struct RangeLike(std::ops::Range<usize>);

impl From<ByteRange> for RangeLike {
    fn from(value: ByteRange) -> Self {
        Self(value.into())
    }
}

#[test]
fn fragment_builder_preserves_zero_start_lines_paths_and_commit_metadata() {
    let metadata = CommitMetadata::builder()
        .sha([b'1', b'2', 0xff])
        .author_name([b'J', 0x80, b'n'])
        .author_email(b"author@example.test")
        .date(b"2026-07-22T09:50:33-07:00")
        .message([b'm', b's', b'g', 0xff])
        .build();

    let direct = Fragment::builder([0xff, b'\n', b'x'])
        .file_path([b's', b'r', b'c', b'/', 0xff])
        .symlink_file(b"link/to/source")
        .windows_file_path(br"src\file.txt")
        .commit([b'a', b'b', 0x80])
        .start_line(0)
        .commit_metadata(metadata.clone())
        .inherited_from_finding(true)
        .build();

    assert_eq!(direct.content().as_bytes(), [0xff, b'\n', b'x']);
    assert_eq!(
        direct.file_path().as_bytes(),
        [b's', b'r', b'c', b'/', 0xff]
    );
    assert_eq!(direct.symlink_file().as_bytes(), b"link/to/source");
    assert_eq!(direct.windows_file_path().as_bytes(), br"src\file.txt");
    assert_eq!(direct.commit().as_bytes(), [b'a', b'b', 0x80]);
    assert_eq!(direct.start_line(), 0);
    assert!(direct.inherited_from_finding());
    assert_eq!(direct.commit_metadata(), Some(&metadata));
    assert_eq!(metadata.sha().as_bytes(), [b'1', b'2', 0xff]);
    assert_eq!(metadata.author_name().as_bytes(), [b'J', 0x80, b'n']);
    assert_eq!(metadata.author_email().as_bytes(), b"author@example.test");
    assert_eq!(metadata.date().as_bytes(), b"2026-07-22T09:50:33-07:00");
    assert_eq!(metadata.message().as_bytes(), [b'm', b's', b'g', 0xff]);

    let file_fragment = Fragment::builder(b"contents").start_line(1).build();
    assert_eq!(file_fragment.start_line(), 1);
    assert!(file_fragment.commit_metadata().is_none());
}

#[test]
fn fragment_source_path_replacement_reuses_content_and_preserves_metadata() {
    let metadata = CommitMetadata::builder().sha("abc123").build();
    let fragment = Fragment::builder(vec![b'x'; 32 * 1024])
        .file_path("physical/file.txt")
        .symlink_file("physical/link.txt")
        .windows_file_path(r"physical\file.txt")
        .commit("abc123")
        .start_line(7)
        .commit_metadata(metadata.clone())
        .inherited_from_finding(true)
        .build();
    let content_pointer = fragment.content().as_bytes().as_ptr();

    let translated = fragment.with_source_paths(
        ByteText::from("logical/file.txt"),
        ByteText::from("logical/link.txt"),
        ByteText::from(r"logical\file.txt"),
    );

    assert_eq!(translated.content().as_bytes().as_ptr(), content_pointer);
    assert_eq!(translated.content().len(), 32 * 1024);
    assert_eq!(translated.file_path().as_bytes(), b"logical/file.txt");
    assert_eq!(translated.symlink_file().as_bytes(), b"logical/link.txt");
    assert_eq!(
        translated.windows_file_path().as_bytes(),
        br"logical\file.txt"
    );
    assert_eq!(translated.commit().as_bytes(), b"abc123");
    assert_eq!(translated.start_line(), 7);
    assert_eq!(translated.commit_metadata(), Some(&metadata));
    assert!(translated.inherited_from_finding());
}

#[test]
fn findings_preserve_coordinates_entropy_tags_metadata_and_duplicates() {
    let direct_location = Location::new(0, 0, 2, 6).expect("direct location");
    assert_eq!(direct_location.start_line(), 0);
    assert_eq!(direct_location.end_line(), 0);
    assert_eq!(direct_location.start_column(), 2);
    assert_eq!(direct_location.end_column(), 6);
    // A location made with `new` ends at its end line and column.
    assert_eq!(direct_location.last_line(), 0);
    assert_eq!(direct_location.last_column(), 6);
    assert_eq!(
        Location::new(3, 2, 0, 0),
        Err(ModelError::InvalidLineRange { start: 3, end: 2 })
    );
    assert_eq!(
        Location::new(3, 3, 7, 6),
        Err(ModelError::InvalidColumnRange { start: 7, end: 6 })
    );
    // An end column before the start column is valid across different lines.
    assert!(Location::new(3, 4, 7, 2).is_ok());

    let auxiliary = RequiredFinding::builder()
        .rule_id("aux-rule")
        .location(Location::new(0, 0, 8, 11).expect("auxiliary location"))
        .line([b'l', 0xff])
        .match_text([b'm', 0x80])
        .secret([b's', 0xfe])
        .build()
        .expect("complete required finding");

    let entropy = f32::from_bits(0x4049_0fdb);
    let fragment = Fragment::builder([b'x', 0xff]).start_line(0).build();
    let mut finding = Finding::builder()
        .rule_id("primary-rule")
        .description("description")
        .location(direct_location)
        .line([b'l', 0xff])
        .match_text([b'm', 0x80])
        .secret([b's', 0xfe])
        .file([b'f', b'/', 0xff])
        .symlink_file("link")
        .commit("abc123")
        .link("https://example.test/repo")
        .entropy(entropy)
        .author([b'a', 0xff])
        .email("author@example.test")
        .date("2026-07-22")
        .message([b'm', 0x80])
        .tags(["decoded:base64", "decoded:base64", "decode-depth:2"])
        .fingerprint("abc123:f:primary-rule:0")
        .fragment(fragment.clone())
        .required_findings([auxiliary.clone(), auxiliary.clone()])
        .build()
        .expect("complete finding");

    finding.add_required_findings([auxiliary.clone()]);

    assert_eq!(finding.rule_id().as_bytes(), b"primary-rule");
    assert_eq!(finding.description().as_bytes(), b"description");
    assert_eq!(finding.location(), direct_location);
    assert_eq!(finding.line().as_bytes(), [b'l', 0xff]);
    assert_eq!(finding.match_text().as_bytes(), [b'm', 0x80]);
    assert_eq!(finding.secret().as_bytes(), [b's', 0xfe]);
    assert_eq!(finding.file().as_bytes(), [b'f', b'/', 0xff]);
    assert_eq!(finding.symlink_file().as_bytes(), b"link");
    assert_eq!(finding.commit().as_bytes(), b"abc123");
    assert_eq!(finding.link().as_bytes(), b"https://example.test/repo");
    assert_eq!(finding.entropy().to_bits(), 0x4049_0fdb);
    assert_eq!(finding.author().as_bytes(), [b'a', 0xff]);
    assert_eq!(finding.email().as_bytes(), b"author@example.test");
    assert_eq!(finding.date().as_bytes(), b"2026-07-22");
    assert_eq!(finding.message().as_bytes(), [b'm', 0x80]);
    assert_eq!(finding.tags()[0], finding.tags()[1]);
    assert_eq!(finding.tags().len(), 3);
    assert_eq!(finding.fingerprint().as_bytes(), b"abc123:f:primary-rule:0");
    assert_eq!(finding.fragment(), Some(&fragment));
    assert_eq!(
        finding.required_findings(),
        &[auxiliary.clone(), auxiliary.clone(), auxiliary]
    );

    assert_eq!(
        Finding::builder()
            .location(direct_location)
            .build()
            .expect_err("rule ID is required"),
        ModelError::MissingField {
            model: "Finding",
            field: "rule_id",
        }
    );
    assert_eq!(
        RequiredFinding::builder()
            .rule_id("aux")
            .build()
            .expect_err("location is required"),
        ModelError::MissingField {
            model: "RequiredFinding",
            field: "location",
        }
    );
}

#[test]
fn finding_redaction_uses_go_bytes_round_to_even_and_keeps_auxiliaries() {
    let location = Location::new(0, 0, 1, 1).unwrap();
    let range = FindingRange::Exact(ByteRange::new(0, 6).unwrap());
    let auxiliary = RequiredFinding::builder()
        .rule_id("auxiliary")
        .location(location)
        .match_range(range)
        .secret_range(range)
        .line("aux-secret")
        .match_text("aux-secret")
        .secret("aux-secret")
        .build()
        .unwrap();
    let finding = Finding::builder()
        .rule_id("primary")
        .location(location)
        .match_range(range)
        .secret_range(range)
        .line("secret and secret")
        .match_text("secret")
        .secret("secret")
        .required_findings([auxiliary])
        .build()
        .unwrap();

    for (percent, expected) in [
        (10, b"secre...".as_slice()),
        (75, b"se...".as_slice()),
        (90, b"s...".as_slice()),
    ] {
        let redacted = finding.clone().redacted(percent);
        assert_eq!(redacted.secret().as_bytes(), expected);
        assert_eq!(redacted.match_range(), range);
        assert_eq!(redacted.secret_range(), range);
        assert_eq!(
            redacted.required_findings()[0].secret().as_bytes(),
            b"aux-secret"
        );
        assert_eq!(redacted.required_findings()[0].match_range(), range);
        assert_eq!(redacted.required_findings()[0].secret_range(), range);
    }
    let fully = finding.redacted(1_000);
    assert_eq!(fully.secret().as_bytes(), b"REDACTED");
    assert_eq!(
        fully.line().as_bytes(),
        b"REDACTED and REDACTED",
        "every occurrence uses the original secret"
    );

    let short = Finding::builder()
        .rule_id("short")
        .location(location)
        .match_text("ss")
        .secret("ss")
        .build()
        .unwrap()
        .redacted(75);
    assert_eq!(short.secret().as_bytes(), b"...");

    let empty = Finding::builder()
        .rule_id("empty")
        .location(location)
        .line([b'A', 0xc3, 0xa9, 0xff])
        .match_text(Vec::<u8>::new())
        .secret(Vec::<u8>::new())
        .build()
        .unwrap();
    assert_eq!(empty.clone().redacted(75), empty);
    let empty_full = empty.redacted(100);
    assert_eq!(empty_full.secret().as_bytes(), b"REDACTED");
    assert_eq!(
        empty_full.line().as_bytes(),
        [
            b"REDACTED".as_slice(),
            b"A",
            b"REDACTED",
            &[0xc3, 0xa9],
            b"REDACTED",
            &[0xff],
            b"REDACTED",
        ]
        .concat()
    );
    assert_eq!(empty_full.match_text().as_bytes(), b"REDACTED");
}

#[test]
fn scan_options_keep_their_values_and_models_are_send_sync() {
    let defaults = ScanOptions::default();
    assert_eq!(defaults.decode_depth(), 0);
    assert_eq!(defaults.max_target_bytes(), None);
    assert_eq!(defaults.redaction_percent(), 0);
    assert!(defaults.allow_comments());
    assert!(defaults.keep_lines());

    let options = ScanOptions::builder()
        .decode_depth(5)
        .max_target_bytes(Some(1_000_000))
        .redaction_percent(75)
        .allow_comments(false)
        .keep_lines(false)
        .build();
    assert_eq!(options.decode_depth(), 5);
    assert_eq!(options.max_target_bytes(), Some(1_000_000));
    assert_eq!(options.redaction_percent(), 75);
    assert!(!options.allow_comments());
    assert!(!options.keep_lines());
    let oversized = ScanOptions::builder().redaction_percent(1_000).build();
    assert_eq!(oversized.redaction_percent(), 1_000);

    assert_send_sync::<ByteText>();
    assert_send_sync::<ByteRange>();
    assert_send_sync::<FindingRange>();
    assert_send_sync::<Fragment>();
    assert_send_sync::<CommitMetadata>();
    assert_send_sync::<Location>();
    assert_send_sync::<Finding>();
    assert_send_sync::<RequiredFinding>();
    assert_send_sync::<ScanOptions>();
    assert_send_sync::<ModelError>();
}

/// A required finding masks its secret as `Finding::redacted` masks the
/// primary secret: the first `round_ties_even(len * (100 - percent) / 100)`
/// bytes and `...`, or `REDACTED` at 100 and above. The 14-byte secret keeps
/// 13, 7 and 0 bytes at 10, 50 and 99.
#[test]
fn required_findings_are_masked_like_the_primary_secret() {
    let location = Location::new(1, 1, 3, 16).unwrap();
    let required = RequiredFinding::builder()
        .rule_id("helper")
        .location(location)
        .line("x helperclient42 y helperclient42")
        .match_text("helperclient42 y")
        .secret("helperclient42")
        .build()
        .unwrap();
    for (percent, expected) in [
        (10, "helperclient4..."),
        (50, "helperc..."),
        (99, "..."),
        (100, "REDACTED"),
        (250, "REDACTED"),
    ] {
        let redacted = required.clone().redacted(percent);
        assert_eq!(
            redacted.secret().as_bytes(),
            expected.as_bytes(),
            "{percent}"
        );
        assert_eq!(
            redacted.line().as_bytes(),
            format!("x {expected} y {expected}").as_bytes(),
            "{percent}"
        );
        assert_eq!(
            redacted.match_text().as_bytes(),
            format!("{expected} y").as_bytes(),
            "{percent}"
        );
        assert_eq!(redacted.rule_id(), required.rule_id());
        assert_eq!(redacted.location(), location);
    }
}

/// A required finding from a decoded pass has the line of the encoded text,
/// which holds its secret only in encoded form. Masking replaces that whole
/// line, as `Finding::redacted` does for a finding with a `decoded:` tag.
#[test]
fn required_findings_from_decoded_text_mask_the_whole_line() {
    use base64::Engine as _;

    let config = ConfigLoader::new()
        .load_toml(
            r#"
[[rules]]
id = "primary"
regex = '''password=([A-Za-z0-9]{9})'''
secretGroup = 1
[[rules.required]]
id = "helper"
[[rules]]
id = "helper"
regex = '''client=([a-z0-9]{14})'''
secretGroup = 1
skipReport = true
"#,
        )
        .unwrap();
    let engine = Engine::new(config).unwrap();
    let helper = ["helper", "client", "42"].concat();
    let decoded = format!("client={helper} password={}", "Primary9Z");
    let encoded = base64::engine::general_purpose::STANDARD.encode(&decoded);
    let line = format!("value: {encoded}");
    let outcome = engine.scan_fragment(
        &Fragment::new(line.as_bytes()),
        &ScanOptions::builder().decode_depth(1).build(),
    );
    assert!(outcome.is_complete());
    assert_eq!(outcome.findings().len(), 1);
    let finding = &outcome.findings()[0];
    assert!(
        finding
            .tags()
            .iter()
            .any(|tag| tag.as_bytes() == b"decoded:base64")
    );
    let required = finding.required_findings()[0].clone();
    assert_eq!(required.secret().as_bytes(), helper.as_bytes());
    assert_eq!(required.line().as_bytes(), line.as_bytes());

    for (percent, expected) in [(50, "helperc..."), (100, "REDACTED")] {
        assert_eq!(
            required.redacted_secret(percent).as_bytes(),
            expected.as_bytes()
        );
        let redacted = required.clone().redacted(percent);
        assert_eq!(redacted.secret().as_bytes(), expected.as_bytes());
        assert_eq!(redacted.line().as_bytes(), expected.as_bytes());
        // The primary finding masks its own line the same way.
        assert_eq!(
            finding.clone().redacted(percent).line().as_bytes(),
            finding.clone().redacted(percent).secret().as_bytes()
        );
    }

    // The same input without encoding keeps the line and masks the secret
    // in it.
    let plain = engine.scan_fragment(&Fragment::new(decoded.as_bytes()), &ScanOptions::default());
    let required = plain.findings()[0].required_findings()[0].clone();
    assert_eq!(
        required.redacted(50).line().as_bytes(),
        b"client=helperc... password=Primary9Z"
    );
}

/// A scan that redacts masks the required findings as
/// `RequiredFinding::redacted` does, so no secret of a composite finding is
/// left in full at 100.
#[test]
fn scan_redaction_masks_required_findings() {
    let engine = Engine::new(
        ConfigLoader::new()
            .load_toml(
                r#"
[[rules]]
id = "primary"
regex = '''PRIMARY=([a-z0-9-]{12})'''
secretGroup = 1
  [[rules.required]]
  id = "helper"

[[rules]]
id = "helper"
regex = '''AUX=([a-z0-9-]{12})'''
secretGroup = 1
skipReport = true
"#,
            )
            .unwrap(),
    )
    .unwrap();
    let helper_secret = [b"other".as_slice(), b"-secret"].concat();
    let input = [b"PRIMARY=first-secret\nAUX=".as_slice(), &helper_secret].concat();
    let scan = |percent: usize| {
        let options = ScanOptions::builder().redaction_percent(percent).build();
        let outcome = engine.scan_fragment(&Fragment::new(input.clone()), &options);
        assert!(outcome.is_complete());
        assert_eq!(outcome.findings().len(), 1);
        outcome.findings()[0].required_findings()[0].clone()
    };

    let raw = scan(0);
    assert!(raw.secret().as_bytes().eq(helper_secret.as_slice()));

    let full = scan(100);
    assert_eq!(full.secret().as_bytes(), b"REDACTED");
    assert_eq!(full.match_text().as_bytes(), b"AUX=REDACTED");
    assert!(!contains_bytes(full.line().as_bytes(), &helper_secret));
    // The ranges still point at the secret in the input.
    assert_eq!(full.secret_range(), raw.secret_range());

    // Below 100 the start of the secret stays: 12 bytes at 50 keep 6.
    let half = scan(50);
    assert_eq!(half.secret().as_bytes(), b"other-...");
    assert_eq!(half.match_text().as_bytes(), b"AUX=other-...");

    // The result is the same as masking one required finding by itself.
    assert_eq!(raw.clone().redacted(100), full);
}

/// When a finding and its required finding are on one line, a scan that
/// redacts masks every secret of the line in the line of each, by position,
/// and the required match by position too.
#[test]
fn scan_redaction_masks_every_secret_in_the_lines_of_required_findings() {
    let engine = Engine::new(
        ConfigLoader::new()
            .load_toml(
                r#"
[[rules]]
id = "primary"
regex = '''PRIMARY=([a-z0-9-]{12})'''
secretGroup = 1
  [[rules.required]]
  id = "helper"

[[rules]]
id = "helper"
regex = '''AUX=([a-z0-9-]{12})'''
secretGroup = 1
skipReport = true
"#,
            )
            .unwrap(),
    )
    .unwrap();
    let input = [
        b"PRIMARY=".as_slice(),
        b"first-secret AUX=",
        b"other-secret",
    ]
    .concat();
    for (percent, line, helper_match) in [
        (
            100,
            b"PRIMARY=REDACTED AUX=REDACTED".as_slice(),
            b"AUX=REDACTED".as_slice(),
        ),
        // Each 12-byte secret keeps 6 bytes at 50.
        (50, b"PRIMARY=first-... AUX=other-...", b"AUX=other-..."),
    ] {
        let options = ScanOptions::builder().redaction_percent(percent).build();
        let outcome = engine.scan_fragment(&Fragment::new(input.clone()), &options);
        let finding = &outcome.findings()[0];
        assert_eq!(finding.line().as_bytes(), line, "percent {percent}");
        let helper = &finding.required_findings()[0];
        assert_eq!(helper.line().as_bytes(), line, "percent {percent}");
        assert_eq!(
            helper.match_text().as_bytes(),
            helper_match,
            "percent {percent}"
        );
    }
}

/// A scan that redacts masks a finding's match by position, so a match that
/// holds the secret of another finding does not show it.
#[test]
fn scan_redaction_masks_other_secrets_inside_a_match() {
    let engine = Engine::new(
        ConfigLoader::new()
            .load_toml(
                r#"
[[rules]]
id = "outer"
regex = '''pair=([A-Z]{4}):([a-z]{4})'''
secretGroup = 2

[[rules]]
id = "inner"
regex = '''pair=([A-Z]{4})'''
secretGroup = 1
"#,
            )
            .unwrap(),
    )
    .unwrap();
    let input = [b"pair=".as_slice(), b"QZXW:", b"mnbv"].concat();
    for (percent, outer, inner) in [
        (
            100,
            b"pair=REDACTED:REDACTED".as_slice(),
            b"pair=REDACTED".as_slice(),
        ),
        // Each 4-byte secret keeps 2 bytes at 50.
        (50, b"pair=QZ...:mn...", b"pair=QZ..."),
    ] {
        let options = ScanOptions::builder().redaction_percent(percent).build();
        let outcome = engine.scan_fragment(&Fragment::new(input.clone()), &options);
        let mut matches = outcome
            .findings()
            .iter()
            .map(|finding| {
                (
                    finding.rule_id().to_string_lossy().into_owned(),
                    finding.match_text().as_bytes().to_vec(),
                )
            })
            .collect::<Vec<_>>();
        matches.sort();
        assert_eq!(
            matches,
            [
                ("inner".to_owned(), inner.to_vec()),
                ("outer".to_owned(), outer.to_vec()),
            ],
            "percent {percent}"
        );
    }
}
